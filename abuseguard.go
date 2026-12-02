package main

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"
)

// Abuse guard: hosting providers (Hetzner, OVH, Netcup...) lock a server after abuse
// reports, and on a VPN exit those come from users' traffic: mail sent straight to port 25
// (spam reports), packets to private ranges leaving the public NIC (Hetzner "netscan") and
// BitTorrent (copyright notices). Every foreign server gets a small iptables chain
// (TP_ABUSE, IPv4 and IPv6) on OUTPUT/FORWARD for the public interface that blocks those,
// plus a timer that puts it back if something flushes the chains. Ports 465/587 stay open:
// users' mail apps use them. `touch /etc/tp-abuse-guard.off` on a server turns it off there
// (the next run removes the chain and the panel leaves it alone).

const abuseGuardVer = "v2"

// abuseGuardScript is /usr/local/sbin/tp-abuse-guard (apply | remove | status). apply exits 1
// when a required rule could not be added; missing BitTorrent matches are only a warning.
// TP_ABUSE_OFF / TP_ABUSE_LOCK override the opt-out file and lock path (tests).
const abuseGuardScript = `#!/bin/bash
# tp-abuse-guard ` + abuseGuardVer + `
# Installed by the tunnel panel. Blocks outgoing traffic that makes hosting providers send
# abuse notices: SMTP port 25, private/CGNAT destinations on the public NIC, BitTorrent.
# Turn off on this server: touch /etc/tp-abuse-guard.off (the timer then removes it).
set -u
C=TP_ABUSE
OFF=${TP_ABUSE_OFF:-/etc/tp-abuse-guard.off}
LOCK=${TP_ABUSE_LOCK:-/run/tp-abuse-guard.lock}
dev=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
dev6=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
if exec 9>"$LOCK"; then
  flock -w 60 9 || { echo "tp-abuse-guard: busy, another run holds $LOCK"; exit 1; }
fi
rc=0 warn=""

have() { command -v "$1" >/dev/null 2>&1 && "$1" -w -L -n >/dev/null 2>&1; }

unhook() { # every jump to the chain, whatever interface it was hooked on
  local t=$1 ch r
  for ch in OUTPUT FORWARD; do
    while r=$($t -w -S $ch 2>/dev/null | grep -m1 -- "-j $C\$"); [ -n "$r" ]; do
      $t -w ${r/#-A /-D } >/dev/null 2>&1 || break
    done
  done
}

need() { "$@" || { echo "tp-abuse-guard: failed: ${*:2}" >&2; rc=1; }; }

build() { # $1=iptables|ip6tables $2=dev
  local t=$1 d=$2 gw ns n ch cb s
  $t -w -N $C 2>/dev/null; need $t -w -F $C
  if [ "$t" = iptables ]; then
    for gw in $(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="via") print $(i+1)}' | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u); do
      need $t -w -A $C -d "$gw" -j RETURN
    done
    for ns in $(awk '/^nameserver/{print $2}' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u); do
      need $t -w -A $C -d "$ns" -j RETURN
    done
    need $t -w -A $C -d 169.254.0.0/16 -j RETURN
    for n in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10; do
      need $t -w -A $C -d $n -j REJECT --reject-with icmp-net-prohibited
    done
  else
    need $t -w -A $C -d fe80::/10 -j RETURN
    need $t -w -A $C -d fc00::/7 -j REJECT
  fi
  need $t -w -A $C -p tcp --dport 25 -j REJECT --reject-with tcp-reset
  # BitTorrent: only the first packets of each flow are looked at (cheap)
  cb="-m connbytes --connbytes 0:6 --connbytes-dir both --connbytes-mode packets"
  for s in "tcp BitTorrent protocol" "tcp info_hash=" "udp d1:ad2:id20:" "udp BitTorrent protocol"; do
    $t -w -A $C -p ${s%% *} $cb -m string --algo bm --string "${s#* }" -j DROP 2>/dev/null || warn="BitTorrent rules unavailable (no connbytes/string match)"
  done
  need $t -w -A $C -j RETURN
  for ch in OUTPUT FORWARD; do
    need $t -w -I $ch 1 -o "$d" -j $C
  done
}

drop() { # $1=iptables|ip6tables: unhook and delete the chain
  have $1 || return 0
  unhook $1; $1 -w -F $C 2>/dev/null; $1 -w -X $C 2>/dev/null
  return 0
}

case "${1:-}" in
  apply)
    if [ -f "$OFF" ]; then drop iptables; drop ip6tables; echo "tp-abuse-guard: off ($OFF)"; exit 0; fi
    [ -n "$dev$dev6" ] || { echo "tp-abuse-guard: no default route, nothing to do"; exit 0; }
    if [ -n "$dev" ] && have iptables; then unhook iptables; build iptables "$dev"; else drop iptables; fi
    if [ -n "$dev6" ] && have ip6tables; then unhook ip6tables; build ip6tables "$dev6"; else drop ip6tables; fi
    if [ $rc -ne 0 ]; then echo "tp-abuse-guard: some rules could not be added (see above)"; exit 1; fi
    echo "tp-abuse-guard applied on ${dev:--}/${dev6:--}${warn:+; $warn}" ;;
  remove) drop iptables; drop ip6tables; echo "tp-abuse-guard removed" ;;
  status) iptables -w -L $C -n -v 2>/dev/null; ip6tables -w -L $C -n -v 2>/dev/null ;;
  *) echo "usage: $0 apply|remove|status"; exit 1 ;;
esac
`

// abuseGuardInstall puts the guard, its service and its timer on a host; it does nothing
// when the same version is already there and running, or when the server opted out.
const abuseGuardInstall = `[ -f /etc/tp-abuse-guard.off ] && { echo "abuse guard: off on this server (/etc/tp-abuse-guard.off)"; exit 0; }
command -v iptables >/dev/null 2>&1 || { echo "abuse guard: skipped, no iptables"; exit 0; }
command -v systemctl >/dev/null 2>&1 || { echo "abuse guard: skipped, no systemd"; exit 0; }
if grep -qx '# tp-abuse-guard ` + abuseGuardVer + `' /usr/local/sbin/tp-abuse-guard 2>/dev/null && systemctl is-active -q tp-abuse-guard.timer \
   && { iptables -w -S OUTPUT 2>/dev/null; ip6tables -w -S OUTPUT 2>/dev/null; } | grep -- '-j TP_ABUSE' >/dev/null; then
  echo "abuse guard: up to date"; exit 0
fi
mkdir -p /usr/local/sbin
cat > /usr/local/sbin/tp-abuse-guard.new <<'TPAG_EOF'
` + abuseGuardScript + `TPAG_EOF
chmod 755 /usr/local/sbin/tp-abuse-guard.new && mv -f /usr/local/sbin/tp-abuse-guard.new /usr/local/sbin/tp-abuse-guard
cat > /etc/systemd/system/tp-abuse-guard.service <<'TPAG_EOF'
[Unit]
Description=Block outgoing traffic that causes hosting abuse notices (SMTP 25, private ranges, BitTorrent)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tp-abuse-guard apply
TPAG_EOF
cat > /etc/systemd/system/tp-abuse-guard.timer <<'TPAG_EOF'
[Unit]
Description=Re-apply tp-abuse-guard
[Timer]
OnBootSec=60
OnUnitActiveSec=10min
[Install]
WantedBy=timers.target
TPAG_EOF
systemctl daemon-reload
systemctl enable --now tp-abuse-guard.timer >/dev/null 2>&1
if r=$(/usr/local/sbin/tp-abuse-guard apply 2>&1); then
  case "$r" in
    *unavailable*) echo "abuse guard: installed ` + abuseGuardVer + ` (port 25 and private ranges blocked; BitTorrent rules unavailable on this kernel)" ;;
    *) echo "abuse guard: installed ` + abuseGuardVer + ` (port 25, private ranges, BitTorrent blocked)" ;;
  esac
else
  echo "abuse guard: installed but applying failed: $(echo "$r" | grep 'failed:' | tail -1)"
fi
`

const (
	abuseGuardFirst = 7 * time.Minute
	abuseGuardEvery = 6 * time.Hour
)

var abuseGuardBusy sync.Map

// ensureAbuseGuard installs the guard on a foreign server (srv nil: this panel host). h may
// be nil (the server is reached here). j (may be nil) gets the result line; without a job
// only a change goes to the panel log.
func (a *App) ensureAbuseGuard(ctx context.Context, srv *Server, h Host, j *Job) {
	key, name := "local", "this panel host"
	if srv != nil {
		if srv.Role != "foreign" {
			return
		}
		key, name = srv.ID, srv.Name
	}
	if _, busy := abuseGuardBusy.LoadOrStore(key, true); busy {
		if j != nil {
			j.log("abuse guard: another check of %s is running, skipped here", name)
		}
		return
	}
	defer abuseGuardBusy.Delete(key)
	if h == nil {
		if srv == nil {
			h = LocalHost{}
		} else {
			hh, _, err := a.reach(ctx, srv, nil)
			if err != nil {
				if j != nil {
					j.log("abuse guard: cannot reach %s: %v", name, err)
				}
				return
			}
			h = hh
		}
	}
	out, err := h.Run(ctx, abuseGuardInstall, nil)
	line := lastOutLine(out)
	if err != nil {
		if line != "" {
			line = "abuse guard: failed: " + err.Error() + " (" + line + ")"
		} else {
			line = "abuse guard: failed: " + err.Error()
		}
	}
	if line == "" {
		return
	}
	if j != nil {
		j.log("%s", line)
	} else if !strings.HasSuffix(line, "up to date") && !strings.Contains(line, "off on this server") {
		log.Printf("%s: %s", name, line)
	}
}

// lastOutLine is the last non-empty line of a script's output ("" when there is none).
func lastOutLine(out string) string {
	out = strings.TrimSpace(out)
	if i := strings.LastIndex(out, "\n"); i >= 0 {
		out = out[i+1:]
	}
	return strings.TrimSpace(out)
}

func (a *App) abuseGuardLoop() {
	time.Sleep(abuseGuardFirst)
	for {
		a.abuseGuardSweep()
		time.Sleep(abuseGuardEvery)
	}
}

// abuseGuardSweep: this panel host and every foreign server the monitor sees up, one at a
// time, so a server added any way (or one whose guard was flushed) gets it.
func (a *App) abuseGuardSweep() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	a.ensureAbuseGuard(ctx, nil, LocalHost{}, nil)
	cancel()
	var list []*Server
	a.store.View(func(st *State) {
		for _, x := range st.Servers {
			if x.Role == "foreign" {
				list = append(list, x)
			}
		}
	})
	for _, x := range list {
		if !a.serverReachable(x.ID) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		a.ensureAbuseGuard(ctx, x, nil, nil)
		cancel()
	}
}
