package main

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"
)

// The kernel-buffer guard. On 2026-12-05 22:38 UTC the England foreign server (3.7 GB) ran out
// of memory and the kernel killed the users' core: its processes held ~1.1 GB, while ~2.4 GB sat
// in TCP socket buffers. Something had set net.ipv4.tcp_mem to 134217728 268435456 536870912
// pages (no ceiling) and tcp_rmem/tcp_wmem to 128 MB per socket at runtime, and a load test
// filled them. The panel's own files in /etc/sysctl.d were right, but they are only applied at
// boot and at a tunnel's start, so nothing noticed: the same values were found on England's
// Iran server too. Other things change these keys live as well: Backhaul Premium sets
// rmem_max/wmem_max to 256 MB at every start, installers and hand tests leave their own.
//
// So every server runs a small guard every 2 minutes. It only puts back what can cost memory
// or speed, and only when it is outside the safe range:
//   - tcp_mem (all TCP buffers of the host together): its ceiling may not pass 1/4 of RAM. That
//     is the panel's value (sysctlBBR, buildSysctl): 1/8, 3/16, 1/4 of RAM in 4 KB pages. With it
//     the England case tops out at ~950 MB of buffers next to ~1.1 GB of processes on 3.7 GB.
//   - tcp_rmem/tcp_wmem (one socket's buffer ceiling): at most 8 MB under 1 GB of RAM, 16 MB
//     under 2 GB, 32 MB under 3.5 GB and 64 MB above. The highest speed per flow seen on our
//     routes is ~500 Mbit/s at ~110 ms, a bandwidth-delay product of ~7 MB, and the Independent
//     relay's stream window is 8 MB: 32 MB already leaves 4x room. A lower value set on purpose
//     is left alone, as are the middle (default) numbers.
//   - congestion control: the panel's choice in its files (bbr), or the one an emulated TP core
//     needs (tpkCCFile, read last), when the kernel has it.
//
// rmem_max/wmem_max and rmem_default/wmem_default are left as they are: they size buffers a
// program asks for itself and UDP/unix sockets, which udp_mem and tcp_mem cap already, and
// BackPack's UDP carriers rely on the large defaults it set. Each fix is one line in
// /var/log/tp-kbuf-guard.log; the panel reads the last one into the server card.
// Turn off on a server (for a test that needs other values): touch /etc/tp-kbuf-guard.off.
const kbufGuardVer = "v1"

const kbufGuardScript = `#!/bin/bash
# tp-kbuf-guard ` + kbufGuardVer + `
# Keeps the kernel's TCP buffer limits inside a safe share of RAM (tunnel panel).
# Off on this server: touch /etc/tp-kbuf-guard.off
# (TP_KB_* point it at other files: tests only)
LOG=${TP_KB_LOG:-/var/log/tp-kbuf-guard.log}
SD=${TP_KB_SD:-/etc/sysctl.d}
MI=${TP_KB_MEMINFO:-/proc/meminfo}
AV=${TP_KB_AVAIL:-/proc/sys/net/ipv4/tcp_available_congestion_control}
[ -f "${TP_KB_OFF:-/etc/tp-kbuf-guard.off}" ] && { echo "KB off"; exit 0; }
case "${1:-apply}" in
  report)
    l=$(tail -n 1 "$LOG" 2>/dev/null)
    if [ -n "$l" ]; then echo "KB last $l"; else echo "KB clean"; fi
    exit 0 ;;
  apply) ;;
  *) echo "usage: $0 apply|report"; exit 1 ;;
esac
pg=$(awk '/MemTotal/{print int($2/4)}' "$MI" 2>/dev/null)
[ "${pg:-0}" -gt 0 ] 2>/dev/null || { echo "KB no meminfo"; exit 0; }
mb=$((pg / 256))
cap=67108864
if [ $mb -lt 1000 ]; then cap=8388608
elif [ $mb -lt 1900 ]; then cap=16777216
elif [ $mb -lt 3500 ]; then cap=33554432
fi
fixed=""
note() {
  # $1 key, $2 old, $3 new
  fixed="$fixed; $1 $2 -> $3"
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $1: $2 -> $3" >>"$LOG"
}
# last value of a key in the panel's own files ("" = none)
want() {
  cat $SD/zzz-tunnel-panel-base.conf $SD/zzz-tunnel-panel-optz.conf $SD/zzz-tunnel-panel-tpcc.conf 2>/dev/null \
    | sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" | tail -n 1 | tr -s ' \t' '  '
}
# all TCP buffers of the host: the ceiling may not pass 1/4 of RAM
cur=$(sysctl -n net.ipv4.tcp_mem 2>/dev/null | tr -s ' \t' '  ')
set -- $cur
if [ -n "$3" ] && [ "$3" -gt $((pg / 4 + pg / 50)) ] 2>/dev/null; then
  new=$(want 'net\.ipv4\.tcp_mem')
  set -- $new
  if [ -z "$3" ] || [ "$3" -gt $((pg / 4 + pg / 50)) ] 2>/dev/null; then
    new="$((pg / 8)) $((pg * 3 / 16)) $((pg / 4))"
  fi
  sysctl -q -w net.ipv4.tcp_mem="$new" >/dev/null 2>&1 && note tcp_mem "$cur" "$new"
fi
# one socket's buffer ceiling
for k in tcp_rmem tcp_wmem; do
  cur=$(sysctl -n net.ipv4.$k 2>/dev/null | tr -s ' \t' '  ')
  set -- $cur
  if [ -n "$3" ] && [ "$3" -gt $cap ] 2>/dev/null; then
    mid=$2; [ "$mid" -gt $((cap / 4)) ] 2>/dev/null && mid=87380
    new="$1 $mid $cap"
    sysctl -q -w net.ipv4.$k="$new" >/dev/null 2>&1 && note $k "$cur" "$new"
  fi
done
# congestion control: the panel's choice, when the kernel has it
cc=$(want 'net\.ipv4\.tcp_congestion_control')
cur=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
if [ -n "$cc" ] && [ -n "$cur" ] && [ "$cc" != "$cur" ] && grep -qw -- "$cc" "$AV" 2>/dev/null; then
  sysctl -q -w net.ipv4.tcp_congestion_control="$cc" >/dev/null 2>&1 && note congestion "$cur" "$cc"
fi
if [ -n "$fixed" ]; then echo "KB fixed${fixed}"; else echo "KB ok"; fi
`

// kbufGuardInstall puts the guard, its service and its 2-minute timer on a host (when it is not
// there in this version), runs it once and prints its report line.
const kbufGuardInstall = `[ -f /etc/tp-kbuf-guard.off ] && { echo "KB off"; exit 0; }
command -v systemctl >/dev/null 2>&1 || { echo "KB no systemd"; exit 0; }
if ! { grep -qx '# tp-kbuf-guard ` + kbufGuardVer + `' /usr/local/sbin/tp-kbuf-guard 2>/dev/null && systemctl is-active -q tp-kbuf-guard.timer; }; then
  mkdir -p /usr/local/sbin
  cat > /usr/local/sbin/tp-kbuf-guard.new <<'TPKB_EOF'
` + kbufGuardScript + `TPKB_EOF
  chmod 755 /usr/local/sbin/tp-kbuf-guard.new && mv -f /usr/local/sbin/tp-kbuf-guard.new /usr/local/sbin/tp-kbuf-guard
  cat > /etc/systemd/system/tp-kbuf-guard.service <<'TPKB_EOF'
[Unit]
Description=Keep the kernel's TCP buffer limits inside a safe share of RAM (tunnel panel)
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tp-kbuf-guard apply
TPKB_EOF
  cat > /etc/systemd/system/tp-kbuf-guard.timer <<'TPKB_EOF'
[Unit]
Description=Run tp-kbuf-guard every 2 minutes
[Timer]
OnBootSec=90
OnUnitActiveSec=2min
AccuracySec=10s
[Install]
WantedBy=timers.target
TPKB_EOF
  systemctl daemon-reload
  systemctl enable --now tp-kbuf-guard.timer >/dev/null 2>&1
  echo "KB installed ` + kbufGuardVer + `"
fi
/usr/local/sbin/tp-kbuf-guard apply >/dev/null 2>&1
/usr/local/sbin/tp-kbuf-guard report
`

// KBufState is what the guard last reported for a server (the server card shows it).
type KBufState struct {
	Read  int64  `json:"read"`            // when the panel read it
	State string `json:"state"`           // ok | fixed | off | none
	Fixed int64  `json:"fixed,omitempty"` // time of the last fix the guard logged
	Note  string `json:"note,omitempty"`  // that fix: "tcp_mem: 134217728 … -> 122106 …"
}

// parseKBufReport reads the install script's output into a state ("" State: nothing usable).
func parseKBufReport(out string, now int64) KBufState {
	st := KBufState{Read: now}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "KB off":
			st.State = "off"
		case l == "KB clean":
			st.State = "ok"
		case strings.HasPrefix(l, "KB no "):
			st.State = "none"
		case strings.HasPrefix(l, "KB last "):
			rest := strings.TrimPrefix(l, "KB last ")
			ts, note, _ := strings.Cut(rest, " ")
			st.State, st.Note = "ok", strings.TrimSpace(note)
			if t, err := time.Parse("2006-01-02T15:04:05Z", ts); err == nil {
				st.Fixed = t.Unix()
				if now-st.Fixed < int64(kbufRecent/time.Second) {
					st.State = "fixed"
				}
			}
		}
	}
	return st
}

const (
	kbufGuardFirst = 5 * time.Minute
	kbufGuardEvery = 30 * time.Minute
	kbufRecent     = 3 * 24 * time.Hour // a fix this recent shows as a warning on the card
)

var kbufGuardBusy sync.Map

// ensureKBufGuard installs (or refreshes) the guard on a server, runs it once and keeps its
// report on the server. h may be nil (the server is reached here).
func (a *App) ensureKBufGuard(ctx context.Context, srv *Server, h Host, j *Job) {
	if _, busy := kbufGuardBusy.LoadOrStore(srv.ID, true); busy {
		return
	}
	defer kbufGuardBusy.Delete(srv.ID)
	if h == nil {
		hh, _, err := a.reach(ctx, srv, nil)
		if err != nil {
			return
		}
		h = hh
	}
	out, err := h.Run(ctx, kbufGuardInstall, nil)
	if err != nil && !strings.Contains(out, "KB ") {
		if j != nil {
			j.log("kernel buffer guard: failed: %v", err)
		}
		return
	}
	st := parseKBufReport(out, time.Now().Unix())
	if st.State == "" {
		return
	}
	if strings.Contains(out, "KB installed") {
		log.Printf("%s: kernel buffer guard installed %s", srv.Name, kbufGuardVer)
	}
	var prev KBufState
	_ = a.store.Update(func(s *State) error {
		for _, x := range s.Servers {
			if x.ID == srv.ID {
				if x.KBuf != nil {
					prev = *x.KBuf
				}
				x.KBuf = &st
			}
		}
		return nil
	})
	if st.Fixed > 0 && st.Fixed != prev.Fixed {
		log.Printf("%s: kernel buffer limits were changed and put back (%s): %s", srv.Name, time.Unix(st.Fixed, 0).UTC().Format("01-02 15:04"), st.Note)
	}
	if j != nil {
		j.log("kernel buffer guard: %s", kbufLine(st))
	}
}

func kbufLine(st KBufState) string {
	switch st.State {
	case "off":
		return "off on this server (/etc/tp-kbuf-guard.off)"
	case "none":
		return "not available (no systemd)"
	case "fixed":
		return "put back " + time.Unix(st.Fixed, 0).UTC().Format("01-02 15:04") + " UTC: " + st.Note
	}
	return "ok"
}

func (a *App) kbufGuardLoop() {
	time.Sleep(kbufGuardFirst)
	for {
		a.kbufGuardSweep()
		time.Sleep(kbufGuardEvery)
	}
}

// kbufGuardSweep: every server the monitor sees up, one at a time (Iran and foreign alike:
// both ends hold the users' TCP connections).
func (a *App) kbufGuardSweep() {
	var list []*Server
	a.store.View(func(st *State) { list = append(list, st.Servers...) })
	for _, x := range list {
		if !a.serverReachable(x.ID) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		a.ensureKBufGuard(ctx, x, nil, nil)
		cancel()
	}
}

// kbufCap is the per-socket ceiling the guard keeps for a RAM size (same tiers as its script).
func kbufCap(ramMB int) int {
	switch {
	case ramMB < 1000:
		return 8 << 20
	case ramMB < 1900:
		return 16 << 20
	case ramMB < 3500:
		return 32 << 20
	}
	return 64 << 20
}
