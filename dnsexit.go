package main

// DNS of a foreign server as a DNS-leak test (dnsleaktest.com, bash.ws, ipleak) sees it. A
// user who tests the VPN is shown the exit IP and the resolvers that looked the test's names
// up. What a customer wants to see is one or two resolvers, in the exit's own country; a
// list of twenty Cloudflare / Google addresses, some in the USA, reads as "DNS leak" (on
// 2026-12-03 every one of our servers showed 8 to 20 resolvers, Google's in the USA among
// them, and the USA server once showed Germany).
//
// Names reach the world two ways:
//   - a client in proxy mode sends the name and the server's Xray resolves it with the
//     system resolver (/etc/resolv.conf or systemd-resolved);
//   - a client in TUN mode sends its own DNS packets (UDP 53 to 8.8.8.8, 1.1.1.1, ... as set
//     in the app) through the VPN, and the server just forwards them.
//
// The pin makes both end at one place: unbound, a small recursive resolver on the server
// itself (127.0.0.1, IPv4 only, no cache sharing with anyone), the system resolver pointed at
// it, and a nat OUTPUT rule that hands every UDP-53 packet the server sends (except unbound's
// own and the Golden-GRE "DNS" carrier to our Iran servers) to it. A leak test then shows
// exactly one resolver: the server's own IPv4, its own country and provider, the same line as
// the exit IP. Names are answered from where the user exits, so CDNs pick the nearest site,
// and no third party sees users' names. The IG agent's catch is by SNI on every server (the
// "wide" catch), so its routes do not depend on which resolver answered.
//
// The check runs a bash.ws leak test on the server: six names through the users' relay
// (proxy mode) and six UDP queries to 8.8.8.8 / 1.1.1.1 (TUN mode), then reads which
// resolvers asked bash.ws for them. "Run checks" shows it as the DNS line; the loop pins every
// server (the admin's and owners') by itself and tells the owner when a server still fails.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dnsExitTick  = 12 * time.Hour
	dnsExitFirst = 25 * time.Minute   // the first pass after a start (an update must settle first)
	dnsExitAlert = 7 * 24 * time.Hour // the same server is reported at most this often
	dnsExitBad   = 2                  // rounds in a row before it is reported
	dnsPinRetry  = 3 * 24 * time.Hour // a failed automatic pin is tried again after this
	dnsPinMax    = 2                  // resolvers a leak test may show
	dnsPinTmo    = 330 * time.Second  // apt-get may have to fetch the package lists first
	dnsPinMark   = "/etc/tp-dns/pin"  // on the server while the pin is on
	dnsPinOff    = "/etc/tp-dns/off"  // the owner put the old DNS back: no automatic pin
	dnsOldEntry  = "/etc/systemd/resolved.conf.d/90-tp-exit-dns.conf"

	// dnsQuery: dnq <resolver> <name> [port] sends one A query over UDP, as a phone's VPN app in TUN
	// mode sends it through the server, and prints the size of the answer (0 = none).
	dnsQuery = `dnq(){ local s="" l
  for l in ${2//./ }; do s="$s\\x$(printf %02x ${#l})$l"; done
  { printf "\\x$(printf %02x $((RANDOM%256)))\\x$(printf %02x $((RANDOM%256)))\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00$s\\x00\\x00\\x01\\x00\\x01" >&3 && timeout 4 dd bs=1500 count=1 status=none <&3; } 3<>/dev/udp/$1/${3:-53} 2>/dev/null | wc -c
}
`
	// dnsExitProbe prints "D <pin>[,<ad zones>] <bash.ws json>": pin = 1 the panel's pin is on, 2 the
	// older public-resolver entry, 3 the owner turned the pin off, 0 none; ad zones = how many ad
	// domains the server's resolver refuses (dnsAdsScript), left out when it blocks none.
	dnsExitProbe = dnsQuery + `dnx(){ local id i j m=0
  id=$(curl -s -m 8 https://bash.ws/id 2>/dev/null | tr -dc 0-9 | head -c 24)
  [ -n "$id" ] || { printf 'D\t0\t\n'; return; }
  for i in 1 2 3 4 5 6; do curl -s -o /dev/null -m 6 -x socks5h://127.0.0.1:12370 "http://$i.$id.bash.ws/" 2>/dev/null & done
  for i in 7 8 9; do dnq 8.8.8.8 $i.$id.bash.ws >/dev/null & done
  for i in 10 11 12; do dnq 1.1.1.1 $i.$id.bash.ws >/dev/null & done
  wait; sleep 1
  j=$(curl -s -m 12 "https://bash.ws/dnsleak/test/$id?json" 2>/dev/null | tr -d '\t\r\n' | head -c 12000)
  if [ -f ` + dnsPinMark + ` ]; then m=1; elif [ -f ` + dnsPinOff + ` ]; then m=3; elif [ -f ` + dnsOldEntry + ` ] || [ -f /etc/resolv.conf.tp-bak ]; then m=2; fi
  [ -f ` + dnsAdsMark + ` ] && m="$m,$(grep -c local-zone ` + dnsAdsConf + ` 2>/dev/null)"
  printf 'D\t%s\t%s\n' "$m" "$j"
}
`
	dnsExitScript = "#dnsexit\n" + dnsExitProbe + "dnx\necho __RC=0\n"

	// dnsPinScript: set before it UNDO=0|1, AUTO=0|1 (1 = leave a server the owner turned off
	// alone) and SKIP='<IPv4 ...>' (our Iran servers: a Golden-GRE "DNS" carrier sends to their
	// port 53 and must not be answered here).
	// rc 4 = names stopped resolving and the old setting is back, 5 = resolv.conf can't be
	// written, 6 = unbound could not be installed, 7 = unbound refused its settings, 8 = other
	// programs hold both 53 and 5335 on 127.0.0.1, 9 = the UDP-53 rule could not be set, 10 =
	// turned off by the owner (AUTO only).
	// Port 53 held by another program (a DNS VPN server such as MasterDnsVPN listens on *:53):
	// unbound takes 127.0.0.1:5335, resolv.conf says 127.0.0.2 and only that address (and users'
	// UDP DNS) is redirected to 5335; the program's own port 53 is not touched.
	dnsPinScript = `#dnspin
S=/etc/tp-dns; P=/usr/local/sbin/tp-dns-pin; UN=/etc/systemd/system/tp-dns-pin.service
UC=/etc/unbound/unbound.conf.d/tp-local.conf; UD=/etc/systemd/system/unbound.service.d/tp.conf
F=` + dnsOldEntry + `; B=/etc/resolv.conf.tp-bak
export DEBIAN_FRONTEND=noninteractive
` + dnsQuery + `chk(){ local n=0 h; for h in www.google.com i.instagram.com www.cloudflare.com; do timeout 6 getent ahostsv4 $h >/dev/null 2>&1 && n=$((n+1)); done; [ $n -ge 2 ]; }
wres(){ # wres <file>: its text becomes /etc/resolv.conf; a file locked by hand (chattr +i, so DHCP can't rewrite it) is unlocked for the write and locked again
  local i=0 r=0
  lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}' | grep -q i && i=1
  [ $i = 1 ] && chattr -i /etc/resolv.conf 2>/dev/null
  cat "$1" > /etc/resolv.conf 2>/dev/null || r=1
  [ $i = 1 ] && chattr +i /etc/resolv.conf 2>/dev/null
  return $r
}
setres(){ # 1: the system resolver asks unbound; 0: the setting from before the panel
  if [ "$1" = 0 ]; then
    if [ -f $F ]; then rm -f $F; systemctl restart systemd-resolved; fi
    if [ -f $S/reslink ]; then # resolv.conf was a link (systemd-resolved's): the link comes back
      rm -f /etc/resolv.conf && ln -s "$(cat $S/reslink)" /etc/resolv.conf && rm -f $S/reslink $B
    elif [ -f $B ]; then wres $B && rm -f $B; fi
    return 0
  fi
  if [ "$PORT" = 53 ] && systemctl is-active -q systemd-resolved 2>/dev/null && grep -q '^nameserver 127\.0\.0\.53' /etc/resolv.conf; then
    mkdir -p ${F%/*}
    printf '%s\n' '# tunnel-panel: names are resolved by this server itself (unbound on 127.0.0.1): a DNS-leak test shows only this server' \
      '# undo: the panel (IG Routing > Tests > Run checks > DNS > Put the old DNS back)' '[Resolve]' 'DNS=' 'DNS=127.0.0.1' 'Domains=~.' > $F # ~. : before the link's (DHCP) resolvers too
    systemctl restart systemd-resolved; sleep 1
  else
    local nb=0 ns=127.0.0.1; [ "$PORT" = 53 ] || ns=127.0.0.2
    [ -f $B ] || { cp -L /etc/resolv.conf $B 2>/dev/null || return 5; nb=1; }
    { grep -E '^(options|search|domain) ' $B; echo "nameserver $ns"; } > /etc/resolv.conf.tp-new
    if [ -L /etc/resolv.conf ]; then # a link (resolved writes its target): a plain file in its place
      readlink /etc/resolv.conf > $S/reslink && rm -f /etc/resolv.conf || { rm -f /etc/resolv.conf.tp-new $S/reslink; [ $nb = 1 ] && rm -f $B; return 5; }
    fi
    wres /etc/resolv.conf.tp-new || { rm -f /etc/resolv.conf.tp-new; [ $nb = 1 ] && rm -f $B; return 5; }
    rm -f /etc/resolv.conf.tp-new
  fi
}
off(){ # everything the pin added goes (unbound stays installed, but stopped if the panel installed it)
  [ -x $P ] && $P down
  systemctl disable -q --now tp-dns-pin 2>/dev/null; rm -f $UN $P $UC $UD $S/skip $S/pin $S/port ` + dnsAdsConf + ` ` + dnsAdsMark + `
  [ -f $S/ours ] && systemctl disable -q --now unbound 2>/dev/null
  systemctl daemon-reload
}
if [ "$UNDO" = 1 ]; then
  setres 0; off; mkdir -p $S; date +%s > $S/off
  echo "the old DNS setting is back"; echo __RC=0; exit 0
fi
[ "$AUTO" = 1 ] && [ -f $S/off ] && { echo "the owner put the old DNS back on this server: left alone"; echo __RC=10; exit 0; }
held(){ ss -Hlnup "sport = :$1" 2>/dev/null | grep -v '"unbound"' | awk '{print $4}' | grep -qE "^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]):$1"'$'; }
PORT=53
if held 53; then
  PORT=5335; echo "port 53 is another program's: unbound answers on 127.0.0.1:5335"
  held 5335 && { ss -Hlnup 'sport = :53' | grep -v '"unbound"' | head -2; echo __RC=8; exit 0; }
fi
mkdir -p $S ${UC%/*} ${UD%/*}; echo $PORT > $S/port
printf '%s\n' '# tunnel-panel: this server answers its own (and its users'"'"') names; IPv4 only, so a DNS-leak test shows one address' \
  'server:' '  interface: 127.0.0.1' "  port: $PORT" '  access-control: 0.0.0.0/0 allow' '  do-ip6: no' '  module-config: "iterator"' \
  '  prefetch: yes' '  serve-expired: yes' '  serve-expired-ttl: 3600' '  serve-expired-client-timeout: 1500' \
  '  msg-cache-size: 8m' '  rrset-cache-size: 16m' '  key-cache-size: 1m' '  neg-cache-size: 1m' '  num-threads: 1' \
  '  edns-buffer-size: 1232' '  hide-identity: yes' '  hide-version: yes' '  verbosity: 0' > $UC # 127.0.0.1 only: unreachable from outside, so any source may ask (the redirected packets keep the server's public address)
printf '[Service]\nRestart=always\nRestartSec=2\n' > $UD
if ! command -v unbound >/dev/null 2>&1; then
  touch $S/ours
  ai(){ timeout 220 apt-get -o DPkg::Lock::Timeout=100 -o Dpkg::Options::=--force-confold install -y -q unbound </dev/null >/tmp/tp-dns-apt.log 2>&1; }
  ai || { timeout 150 apt-get -o DPkg::Lock::Timeout=60 update -q </dev/null >/dev/null 2>&1; ai; } || {
    tail -2 /tmp/tp-dns-apt.log; rm -f $UC $UD $S/ours; echo __RC=6; exit 0; }
fi
id unbound >/dev/null 2>&1 || { echo "no 'unbound' user after the install"; rm -f $UC $UD; echo __RC=6; exit 0; }
systemctl disable -q --now unbound-resolvconf 2>/dev/null
unbound-checkconf >/dev/null 2>&1 || { unbound-checkconf 2>&1 | tail -2; rm -f $UC $UD; echo __RC=7; exit 0; }
systemctl daemon-reload; systemctl enable -q unbound 2>/dev/null; systemctl restart unbound
ok=0; for i in 1 2 3 4 5 6 7 8; do [ "$(dnq 127.0.0.1 www.google.com $PORT)" -gt 12 ] && { ok=1; break; }; sleep 1; done
[ $ok = 1 ] || { echo "unbound does not answer on 127.0.0.1"; off; echo __RC=4; exit 0; }
printf '%s\n' $SKIP > $S/skip
cat > $P <<'PIN'
#!/bin/sh
# tunnel-panel: UDP DNS this server sends (users' VPN apps in TUN mode ask 8.8.8.8, 1.1.1.1, ...)
# is answered by unbound on 127.0.0.1; unbound's own queries, the Iran servers and tunnels are left alone
C=TPDNS; Q=$(cat /etc/tp-dns/port 2>/dev/null); Q=${Q:-53}
case "$1" in
up)
  iptables -w -t nat -N $C 2>/dev/null; iptables -w -t nat -F $C || exit 1
  if [ "$Q" != 53 ]; then # port 53 is another program's: the system resolver asks 127.0.0.2, sent on to unbound
    iptables -w -t nat -A $C -d 127.0.0.2 -p udp -j REDIRECT --to-ports $Q || exit 1
    iptables -w -t nat -C OUTPUT -d 127.0.0.2 -p tcp --dport 53 -j REDIRECT --to-ports $Q 2>/dev/null ||
      iptables -w -t nat -I OUTPUT 1 -d 127.0.0.2 -p tcp --dport 53 -j REDIRECT --to-ports $Q || exit 1
  fi
  iptables -w -t nat -A $C -d 127.0.0.0/8 -j RETURN || exit 1
  iptables -w -t nat -A $C -m owner --uid-owner unbound -j RETURN || exit 1
  for ip in $(cat /etc/tp-dns/skip 2>/dev/null); do iptables -w -t nat -A $C -d "$ip" -j RETURN; done
  # tunnels' own addresses: private ranges (inner tunnel IPs) and the far end of every tunnel link
  for ip in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 $(ip -d -o link 2>/dev/null | grep -oE 'remote [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | cut -d' ' -f2 | sort -u); do
    iptables -w -t nat -A $C -d "$ip" -j RETURN; done
  iptables -w -t nat -A $C -p udp -j REDIRECT --to-ports $Q || exit 1
  iptables -w -t nat -C OUTPUT -p udp --dport 53 -j $C 2>/dev/null || iptables -w -t nat -I OUTPUT 1 -p udp --dport 53 -j $C ;;
down)
  while iptables -w -t nat -D OUTPUT -p udp --dport 53 -j $C 2>/dev/null; do :; done
  while iptables -w -t nat -D OUTPUT -d 127.0.0.2 -p tcp --dport 53 -j REDIRECT --to-ports $Q 2>/dev/null; do :; done
  iptables -w -t nat -F $C 2>/dev/null; iptables -w -t nat -X $C 2>/dev/null; true ;;
esac
PIN
chmod 755 $P
printf '%s\n' '[Unit]' "Description=tunnel-panel: users' DNS answered by this server" 'After=network-online.target unbound.service' 'Wants=unbound.service' \
  '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' "ExecStart=$P up" "ExecStop=$P down" '[Install]' 'WantedBy=multi-user.target' > $UN
systemctl daemon-reload; systemctl enable -q tp-dns-pin 2>/dev/null
systemctl restart tp-dns-pin || { off; echo __RC=9; exit 0; }
setres 1 || { off; echo __RC=5; exit 0; }
chk || { setres 0; off; echo __RC=4; exit 0; }
command -v conntrack >/dev/null 2>&1 && conntrack -D -p udp --dport 53 >/dev/null 2>&1
ok=0; for i in 1 2 3; do [ "$(dnq 8.8.8.8 www.google.com)" -gt 12 ] && { ok=1; break; }; sleep 1; done
[ $ok = 1 ] || { echo "a redirected query got no answer"; setres 0; off; echo __RC=4; exit 0; }
rm -f $S/off; date +%s > $S/pin
echo "unbound answers on 127.0.0.1, the system resolver and users' UDP DNS go to it"
echo __RC=0
`
)

// DNSRes is one resolver a leak test saw.
type DNSRes struct {
	IP      string `json:"ip"`
	CC      string `json:"cc"`      // ISO-3166 alpha-2, lower case
	Country string `json:"country"` // "Germany"
	ISP     string `json:"isp"`     // "AS197540 netcup GmbH"
}

// DNSExit is one reading: the exit IP and the resolvers that asked for the test's names.
type DNSExit struct {
	Exit        string   `json:"exit"`   // the exit IP
	ExitCC      string   `json:"exitCC"` // its country, lower case
	ExitCountry string   `json:"exitCountry"`
	Res         []DNSRes `json:"res"`
	DNS         []string `json:"dns"`            // one line per resolver, for the page
	Mine        bool     `json:"mine,omitempty"` // the panel's pin is on the server
	Old         bool     `json:"old,omitempty"`  // the older public-resolver entry is (the undo puts it back)
	Off         bool     `json:"off,omitempty"`  // the owner put the old DNS back: no automatic pin
	Ads         int      `json:"ads,omitempty"`  // ad domains the server's resolver refuses (0 = no ad blocking)
}

func (r DNSRes) line() string {
	s := r.IP
	if r.Country != "" {
		s += " · " + r.Country
	}
	if r.ISP != "" {
		s += " · " + r.ISP
	}
	return s
}

// dnsExitParse reads the probe's D line; false when it carries no reading (bash.ws did not
// answer, or saw no resolver).
func dnsExitParse(lines []string) (DNSExit, bool) {
	for _, l := range lines {
		f := strings.SplitN(strings.TrimRight(l, "\r"), "\t", 3)
		if f[0] != "D" || len(f) < 3 {
			continue
		}
		pin, ads, _ := strings.Cut(f[1], ",")
		d := DNSExit{Mine: pin == "1", Old: pin == "2", Off: pin == "3", Res: []DNSRes{}, DNS: []string{}}
		d.Ads, _ = strconv.Atoi(ads)
		var rows []struct {
			IP          string `json:"ip"`
			Country     string `json:"country"`
			CountryName string `json:"country_name"`
			ASN         string `json:"asn"`
			Type        string `json:"type"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(f[2])), &rows) != nil {
			return d, false
		}
		seen := map[string]bool{}
		for _, r := range rows {
			ip := strings.TrimSpace(r.IP)
			switch r.Type {
			case "ip":
				if d.Exit == "" {
					d.Exit, d.ExitCC, d.ExitCountry = ip, strings.ToLower(strings.TrimSpace(r.Country)), strings.TrimSpace(r.CountryName)
				}
			case "dns":
				if ip == "" || seen[ip] {
					continue
				}
				seen[ip] = true
				d.Res = append(d.Res, DNSRes{IP: ip, CC: strings.ToLower(strings.TrimSpace(r.Country)), Country: strings.TrimSpace(r.CountryName), ISP: strings.TrimSpace(r.ASN)})
			}
		}
		sort.SliceStable(d.Res, func(i, j int) bool { return d.Res[i].IP < d.Res[j].IP })
		for _, r := range d.Res {
			d.DNS = append(d.DNS, r.line())
		}
		return d, d.ExitCC != "" && len(d.Res) > 0
	}
	return DNSExit{}, false
}

// Verdict: "ok" when 1..dnsPinMax resolvers were seen, all in the exit's country; "many" when
// all are in the exit's country but there are more; "bad" when one is elsewhere; "" without
// a reading.
func (d DNSExit) Verdict() string {
	if d.ExitCC == "" || len(d.Res) == 0 {
		return ""
	}
	for _, r := range d.Res {
		if r.CC != d.ExitCC {
			return "bad"
		}
	}
	if len(d.Res) > dnsPinMax {
		return "many"
	}
	return "ok"
}

// elsewhere: the resolvers outside the exit's country, "USA (3), Belgium (1)".
func (d DNSExit) elsewhere() string {
	n, order := map[string]int{}, []string{}
	for _, r := range d.Res {
		if r.CC == d.ExitCC {
			continue
		}
		c := r.Country
		if c == "" {
			c = strings.ToUpper(r.CC)
		}
		if n[c] == 0 {
			order = append(order, c)
		}
		n[c]++
	}
	for i, c := range order {
		order[i] = fmt.Sprintf("%s (%d)", c, n[c])
	}
	return strings.Join(order, ", ")
}

func (d DNSExit) why() string {
	switch d.Verdict() {
	case "bad":
		return fmt.Sprintf("a DNS-leak test shows %d resolvers, some outside %s: %s. Users who test the VPN read that as a leak", len(d.Res), d.ExitCountry, d.elsewhere())
	case "many":
		return fmt.Sprintf("a DNS-leak test shows %d resolvers (all in %s); at most %d look like a clean VPN", len(d.Res), d.ExitCountry, dnsPinMax)
	}
	return ""
}

// dnsExitCheck is the DNS line of "Run checks".
func dnsExitCheck(d DNSExit) IgHCheck {
	loc := d.DNS
	if len(loc) > 4 {
		loc = append(append([]string{}, loc[:3]...), fmt.Sprintf("and %d more", len(d.DNS)-3))
	}
	ip := d.Exit
	if d.ExitCountry != "" {
		ip += " · " + d.ExitCountry
	}
	c := IgHCheck{K: "DNS", OK: true, Loc: strings.Join(loc, ", "), IP: ip, Mine: d.Mine || d.Old, Pin: d.Mine, Ads: d.Ads}
	switch d.Verdict() {
	case "bad":
		c.OK, c.Why = false, d.why()
	case "many":
		c.Warn, c.Why = true, d.why()
	}
	return c
}

func (a *App) dnsExitRead(ctx context.Context, srv *Server) (DNSExit, error) {
	rc, lines, err := a.igShell(ctx, srv, dnsExitScript, 60*time.Second)
	if rc != 0 {
		if err == nil {
			err = errors.New("the server answered with code " + strconv.Itoa(rc))
		}
		return DNSExit{}, err
	}
	d, ok := dnsExitParse(lines)
	if !ok {
		return d, errors.New("no reading (the bash.ws leak test did not answer from this server)")
	}
	return d, nil
}

// dnsPinSkip: our Iran servers' IPv4 addresses (a Golden-GRE "DNS" carrier talks to their port 53).
func (a *App) dnsPinSkip() string {
	seen := map[string]bool{}
	var out []string
	a.store.View(func(s *State) {
		for _, x := range s.Servers {
			if x.Role == "foreign" {
				continue
			}
			for _, v := range []string{x.IPv4, x.SSHHost} {
				if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil && ip.To4() != nil && !seen[ip.String()] {
					seen[ip.String()] = true
					out = append(out, ip.String())
				}
			}
		}
	})
	sort.Strings(out)
	return strings.Join(out, " ")
}

// dnsPinPrefix is what goes before dnsPinScript.
func dnsPinPrefix(undo, auto bool, skip string) string {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	return fmt.Sprintf("UNDO=%s\nAUTO=%s\nSKIP='%s'\n", b(undo), b(auto), strings.ReplaceAll(skip, "'", ""))
}

// dnsPinErr turns the script's code (and its last words) into an error; nil for 0.
func dnsPinErr(rc int, lines []string, err error) error {
	last := ""
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			last = s
			break
		}
	}
	msg := map[int]string{
		4:  "names stopped resolving with the server's own resolver, so the old DNS setting was put back",
		5:  "/etc/resolv.conf can't be written on this server (it is locked or managed by something else)",
		6:  "unbound (the local resolver) could not be installed",
		7:  "unbound refused its settings",
		8:  "another program already answers DNS on 127.0.0.1:53",
		9:  "the rule for users' DNS could not be set, so the old DNS setting was put back",
		10: "the owner put the old DNS back on this server; the panel leaves it alone",
	}[rc]
	switch {
	case rc == 0:
		return nil
	case msg != "":
		if last != "" && rc != 10 {
			msg += " (" + last + ")"
		}
		return errors.New(msg)
	case err != nil:
		return err
	}
	return errors.New("the server answered with code " + strconv.Itoa(rc))
}

// dnsExitFix pins (or with undo, puts back) the server's DNS and reads the result.
func (a *App) dnsExitFix(ctx context.Context, srv *Server, undo bool) (DNSExit, error) {
	rc, lines, err := a.igShell(ctx, srv, dnsPinPrefix(undo, false, a.dnsPinSkip())+dnsPinScript, dnsPinTmo)
	if e := dnsPinErr(rc, lines, err); e != nil {
		return DNSExit{}, e
	}
	return a.dnsExitRead(ctx, srv)
}

// ensureDNSPin: every newly prepared foreign server gets the pin, the admin's and an owner's
// (a server the owner turned it off on is left alone).
func (a *App) ensureDNSPin(ctx context.Context, srv *Server, h Host, j *Job) {
	if srv == nil || srv.Role != "foreign" || h == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, dnsPinTmo)
	defer cancel()
	rc := 255
	var lines []string
	_, err := h.Run(ctx, dnsPinPrefix(false, true, a.dnsPinSkip())+dnsPinScript, func(l string) {
		l = igClean(l)
		if strings.HasPrefix(l, "__RC=") {
			rc, _ = strconv.Atoi(strings.TrimPrefix(l, "__RC="))
			return
		}
		lines = append(lines, l)
	})
	if rc == 255 && err == nil {
		err = errors.New("no answer from the server")
	}
	if j == nil {
		return
	}
	if e := dnsPinErr(rc, lines, err); e != nil {
		j.log("DNS: not pinned: %v", e)
	} else {
		j.log("DNS: names are resolved by the server itself (one resolver in a DNS-leak test, in the server's country)")
	}
}

type dnsExitState struct {
	bad    int
	sent   time.Time
	pinTry time.Time
}

// dnsExitStep folds one verdict into a server's state; true = report it now.
func dnsExitStep(st *dnsExitState, v string, now time.Time) bool {
	switch v {
	case "ok":
		st.bad = 0
	case "bad", "many":
		st.bad++
		if st.bad >= dnsExitBad && now.Sub(st.sent) >= dnsExitAlert {
			st.sent = now
			return true
		}
	}
	return false
}

// dnsPinWanted: the loop pins this server now (any owner's: failing, not turned off by the
// owner, not tried in the last dnsPinRetry).
func dnsPinWanted(srv *Server, d DNSExit, st *dnsExitState, now time.Time) bool {
	v := d.Verdict()
	return srv != nil && (v == "bad" || v == "many") && !d.Off && now.Sub(st.pinTry) >= dnsPinRetry
}

func (a *App) dnsExitLoop() {
	states := map[string]*dnsExitState{}
	time.Sleep(dnsExitFirst)
	for ; ; time.Sleep(dnsExitTick) {
		var list []*Server
		a.store.View(func(s *State) {
			seen := map[string]bool{} // one machine can be on the page twice (an owner's copy): the admin's entry first
			for _, own := range []bool{true, false} {
				for _, x := range s.Servers {
					if x.Igproxy && x.Role == "foreign" && x.IPv4 != "" && (x.Owner == "") == own && !seen[x.IPv4] {
						seen[x.IPv4] = true
						list = append(list, x)
					}
				}
			}
		})
		out := make([]DNSExit, len(list))
		errs := make([]error, len(list))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 2)
		now := time.Now()
		for i, s := range list {
			st := states[s.IPv4]
			if st == nil {
				st = &dnsExitState{}
				states[s.IPv4] = st
			}
			wg.Add(1)
			go func(i int, s *Server, st *dnsExitState) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				out[i], errs[i] = a.dnsExitRead(context.Background(), s)
				if errs[i] == nil && dnsPinWanted(s, out[i], st, now) {
					st.pinTry = now
					var d DNSExit
					if d, errs[i] = a.dnsExitFix(context.Background(), s, false); errs[i] == nil {
						out[i] = d
					}
				}
			}(i, s, st)
		}
		wg.Wait()
		for i, s := range list {
			st := states[s.IPv4]
			if dnsExitStep(st, out[i].Verdict(), now) {
				msg := fmt.Sprintf("🧭 DNS of %s: %s.", igLabel(s), out[i].why())
				if errs[i] != nil {
					msg += " The panel could not pin it: " + errs[i].Error() + "."
				}
				a.pushTo(s.Owner, msg+fmt.Sprintf(" Fix: IG Routing → %s → Tests → Run checks → DNS → \"Resolve on this server\" (it can be put back).", s.Name))
			}
		}
	}
}

// POST /api/igproxy/dns {id, fix, undo, ads} : read the server's DNS as a leak test sees it; fix
// pins it to the server's own resolver, undo puts the old setting back, ads "on" / "off" turns
// ad blocking on its resolver on or off (dnsads.go).
func (s *Server2) igDNS(w http.ResponseWriter, r *http.Request) {
	user, admin := s.who(r)
	var in struct {
		ID        string
		Fix, Undo bool
		Ads       string
	}
	if err := readJSON(r, &in); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	x, err := s.igServer(user, admin, in.ID)
	ads := in.Ads == "on" || in.Ads == "off"
	if err == nil && (in.Fix || in.Undo || ads) && s.igReadOnly(admin, x) {
		err = errIGShared
	}
	if err != nil {
		igErr(w, 404, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dnsPinTmo+70*time.Second)
	defer cancel()
	var d DNSExit
	msg := ""
	if ads {
		s.app.adsSetChoice(x, in.Ads) // a hand choice: kept, and the night loop holds it
		d, err = s.app.dnsAdsSet(ctx, x, in.Ads == "on")
		if err == nil {
			n := d.Ads
			adsNote(x.IPv4, func(a *adsSeen) { a.N, a.Why, a.Next, a.At = n, "", 0, time.Now().Unix() })
		}
		msg = dnsAdsMsg(in.Ads == "on", d)
	} else if in.Fix || in.Undo {
		d, err = s.app.dnsExitFix(ctx, x, in.Undo)
	} else {
		d, err = s.app.dnsExitRead(ctx, x)
	}
	if err != nil {
		httpErr(w, 502, err.Error())
		return
	}
	// the kept "Run checks" result follows, so the page shows the new line without a re-run
	c := dnsExitCheck(d)
	igHLast.Lock()
	if h, ok := igHLast.m[x.ID]; ok {
		svcs := make([]IgHCheck, 0, len(h.Svcs)+1)
		for _, o := range h.Svcs {
			if o.K != "DNS" {
				svcs = append(svcs, o)
			}
		}
		h.Svcs = append(svcs, c)
		igHLast.m[x.ID] = h
	}
	igHLast.Unlock()
	writeJSON(w, map[string]any{"dns": d, "verdict": d.Verdict(), "check": c, "msg": msg})
}
