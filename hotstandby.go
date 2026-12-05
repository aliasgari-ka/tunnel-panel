package main

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Hot standby: a tunnel keeps every compatible method (both address families when the
// route has them) running at once, each as its own path with its own index (interface,
// subnet, ports). Users' ports on Iran go through one selector chain (TP_S<id>): kernel
// DNAT into the active L3 path, or REDIRECT to the internal port an active forwarder
// listens on. A switcher on the Iran server itself (no SSH, no panel needed) checks every
// path end to end every few seconds against a probe server on the foreign side, moves the
// users to the best working path within seconds when the active one fails, and back to a
// better one once it has been stable for hsFailback. The panel only reads its state.

const (
	hsEvery    = 2  // seconds between checks on the Iran server
	hsFails    = 3  // failed checks in a row before the active path is abandoned (one lost check is no outage)
	hsFailback = 60 // seconds a better path must work before the users move back
	// hsGrace: seconds the users' path must stay down before they are moved. Short blips (the
	// Iran side's IPv4 drops for 20-22 s at a time, several servers at once, seen live all
	// night) used to move everyone twice — away, then back a minute later; 15 s still moved
	// them during every blip ("down for 18s"). Meanwhile every path is checked each round
	// with pings, so the move goes to the steadiest, least lossy one.
	hsGrace = 30
	// hsSteady: seconds a path must have worked without a break to count as steady
	hsSteady = 30
	// hsNoBack: seconds auto mode won't take the users back to a path it moved them off,
	// unless their current path degrades (the users' path is measured loaded, the others idle,
	// so the one just left always looks better: paths swapped every 30-60 min, seen live)
	hsNoBack = 21600
)

// hsOnly limits the methods hot standby uses (tests).
var hsOnly []string

// HSPath is one always-on path of a hot-standby tunnel.
type HSPath struct {
	Method string            `json:"method"`
	Family string            `json:"family"`
	Index  int               `json:"index"`
	Opts   map[string]string `json:"opts,omitempty"`   // its own options (a tunnel port the preflight moved…)
	Failed string            `json:"failed,omitempty"` // why it couldn't be deployed on the last apply
	// when it failed: the monitor tries it again every hsRetryEvery (a reverse method
	// refused by a passing filter stayed "failed" for good — seen live: England, outbound)
	FailedAt int64 `json:"failedAt,omitempty"`
	// how many tries in a row failed: each one doubles the wait before the next (hsRetryWait)
	FailedN int `json:"failedN,omitempty"`
}

func (p HSPath) label() string { return methodTitle(p.Method) + " (" + p.Family + ")" }

// hsProbePort is where the foreign side's permanent probe server listens for the checks.
func hsProbePort(t *Tunnel) int { return 49000 + t.Index }

func hsTag(t *Tunnel) string { return "S" + t.ID }

func hsDir(t *Tunnel) string { return tunnelDir(t) + "hs" }

// hsInternal is the internal Iran port a forwarder path listens on for the j-th users'
// port (j = 19: the probe port the switcher checks it through).
func hsInternal(p HSPath, j int) int { return 50000 + p.Index*20 + j }

// pathTunnel is the pseudo tunnel a path is built and deployed as.
func pathTunnel(t *Tunnel, p HSPath) *Tunnel {
	opts := map[string]map[string]string{}
	for k, v := range t.Options {
		cp := map[string]string{}
		for a, b := range v {
			cp[a] = b
		}
		opts[k] = cp
	}
	// a port pinned on the tunnel (by hand, or by an earlier preflight) is its own family's:
	// the other family's path of the same method would bind [::]:P next to 0.0.0.0:P and
	// never start, so it listens on its own port (its preflight may move it again)
	if p.Family != t.Family && opts[p.Method] != nil {
		if m := methodByID[p.Method]; m != nil {
			for _, k := range []string{"tunnel_port", "bind_port", "port"} {
				if methodField(m, k) != nil {
					delete(opts[p.Method], k)
				}
			}
			// a transport or carrier that exists on IPv4 only is the IPv4 path's choice: the
			// same method's IPv6 path runs on the method's default instead of never building
			// (and instead of making the option itself unsaveable while that path runs)
			if p.Family == "v6" {
				for k, v4only := range map[string][]string{"transport": {"pck", "xdi"}, "carrier": {"pck", "sni", "xdi"}} {
					if strings.HasPrefix(m.ID, "bp") && methodField(m, k) != nil && inList(v4only, opts[p.Method][k]) {
						delete(opts[p.Method], k)
					}
				}
			}
		}
	}
	if len(p.Opts) > 0 {
		if opts[p.Method] == nil {
			opts[p.Method] = map[string]string{}
		}
		for a, b := range p.Opts {
			if !t.manualOpt(p.Method, a) { // a value set by hand wins over the path's own
				opts[p.Method][a] = b
			}
		}
	}
	pt := &Tunnel{ID: t.ID + "x" + strconv.Itoa(p.Index), Name: t.Name + " · " + p.label(), ServerID: t.ServerID, ForeignID: t.ForeignID,
		Family: p.Family, Index: p.Index, Options: opts, Secrets: t.Secrets, Active: p.Method}
	if n, ok := t.PathNet[p.Method+"|"+p.Family]; ok && !n.zero() {
		pt.Net = &n
	}
	m := methodByID[p.Method]
	if m != nil && !benchIsL3(m, opts[m.ID]) {
		var specs []string
		for j, s := range splitPorts(t.Ports) {
			specs = append(specs, fmt.Sprintf("%d=%s", hsInternal(p, j), s.dst))
		}
		specs = append(specs, fmt.Sprintf("%d=127.0.0.1:%d", hsInternal(p, 19), hsProbePort(t)))
		pt.Ports = strings.Join(specs, ",")
	}
	return pt
}

// movedOpts is a path's own options after a preflight moved one of them (a reverse tunnel
// port): what the path held plus only the keys the preflight changed. Storing every option
// froze the tunnel's other settings into the path, and later changes never reached it.
func movedOpts(prev, base, after map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range prev {
		out[k] = v
	}
	for k, v := range after {
		cur, ok := prev[k]
		if !ok {
			cur, ok = base[k]
		}
		if !ok || cur != v {
			out[k] = v
		}
	}
	return out
}

// hsUsable: hot standby forwards single ports or small ranges per path.
func hsForwarderOK(t *Tunnel) bool {
	ps := splitPorts(t.Ports)
	if len(ps) == 0 || len(ps) > 18 {
		return false
	}
	for _, p := range ps {
		if _, err := strconv.Atoi(p.listen); err != nil {
			return false
		}
	}
	return true
}

// hsRouteOptsForward: the benchmark's options ro would turn path p of t from an L3 path into
// a port forwarder (Premium: ipx -> tcpmux) on a tunnel whose ports a forwarder can't take
// (a range, or more than 18). hsMethodOK and hsCandidateBase judge the method by the tunnel's
// own options, so such a path was built with a REDIRECT rule iptables refuses ("2000-2010").
func hsRouteOptsForward(t *Tunnel, p HSPath, ro map[string]string) bool {
	m := methodByID[p.Method]
	if m == nil || hsForwarderOK(t) {
		return false
	}
	now := pathTunnel(t, p).Options[m.ID]
	if !benchIsL3(m, now) {
		return false
	}
	with := map[string]string{}
	for k, v := range ro {
		with[k] = v
	}
	for k, v := range now {
		if _, set := p.Opts[k]; set || t.manualOpt(m.ID, k) {
			with[k] = v // what is already on the path, or set by hand, wins over ro
		}
	}
	return !benchIsL3(m, with)
}

// hsMethodOK: m can be the chosen (first) path of a hot-standby tunnel. A port forwarder there
// is held to the same rule as a standby path: the selector REDIRECTs single ports to internal
// ones (50000+index*20+n, the probe at +19), so a range never gets a valid rule and a 19th
// port would land on the probe's.
func hsMethodOK(t *Tunnel, m *Method) error {
	if m == nil || benchIsL3(m, t.Options[m.ID]) || hsForwarderOK(t) {
		return nil
	}
	return fmt.Errorf("hot standby with %s (it forwards ports) takes single ports only, at most 18 — list the ports one by one, pick a kernel method (GRE, IPsec, WireGuard), or turn hot standby off", m.Title)
}

// hsCandidate: auto mode makes m over f a standby path of t — hsCandidateBase, and not left
// out for its cost on this route (hscost.go: an emulated core on a 2-core server, while
// cheaper paths work; never one that runs or one the user asked for by hand).
func (a *App) hsCandidate(t *Tunnel, m *Method, f string) bool {
	if !a.hsCandidateBase(t, m, f) {
		return false
	}
	have := map[string]bool{}
	want := false
	a.store.View(func(*State) {
		for _, p := range t.Paths {
			have[p.Method+"|"+p.Family] = true
		}
		want = contains(t.HSWant, m.ID+"|"+f)
	})
	// picked by hand only (ApplyRoute adds it), then kept like any other path. Put back after
	// a removal (HSWant) is picked by hand too: it used to stay out for good, though the card
	// said it starts.
	if m.OptIn && !have[m.ID+"|"+f] && !want {
		return false
	}
	return a.hsLeaveOutForCost(t, m, f, have) == ""
}

// hsCandidateBase: m over f can be a standby path of t (the user didn't leave it out on this
// route or remove it from this tunnel).
func (a *App) hsCandidateBase(t *Tunnel, m *Method, f string) bool {
	if !supportsFamily(m, f) || m.ID == "spoof" || (hsOnly != nil && !contains(hsOnly, m.ID)) || a.hsExcluded(t, m.ID, f) {
		return false
	}
	return benchIsL3(m, t.Options[m.ID]) || hsForwarderOK(t)
}

// hsPlan lists the paths: the chosen method first, then every compatible method over every
// family the route has, best benchmark score first. Indices of existing paths are kept.
func (a *App) hsPlan(t *Tunnel, mid, fam string) []HSPath {
	have := map[string]HSPath{}
	for _, p := range t.Paths {
		have[p.Method+"|"+p.Family] = p
	}
	score := map[string]float64{}
	for _, f := range a.routeFamilies(t) {
		for _, r := range a.benchResults(t.ServerID, t.ForeignID, f) {
			if r.OK {
				score[r.Method+"|"+f] = r.Score
			} else if r.Error != "" && !r.Skipped {
				// failed on this route: keep, but last (not one only skipped — switched off or
				// in live use at the time: it was never measured, so it ranks as unmeasured)
				score[r.Method+"|"+f] = -1
			}
		}
	}
	type cand struct {
		p   HSPath
		s   float64
		pos int
	}
	var cs []cand
	pos := 0
	for _, f := range a.routeFamilies(t) {
		for _, m := range methods {
			pos++
			if (m.ID == mid && f == fam) || !a.hsCandidate(t, m, f) {
				continue
			}
			s, ok := score[m.ID+"|"+f]
			if !ok {
				s = -0.5
			}
			cs = append(cs, cand{HSPath{Method: m.ID, Family: f}, s, pos})
		}
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].s != cs[j].s {
			return cs[i].s > cs[j].s
		}
		return cs[i].pos < cs[j].pos
	})
	out := []HSPath{{Method: mid, Family: fam}}
	for _, c := range cs {
		out = append(out, c.p)
	}
	// indices: the primary path keeps the tunnel's own; others keep theirs or get a free one
	_ = a.store.Update(func(st *State) error {
		used := pendingIndices(st)
		for _, o := range st.Tunnels {
			used[o.Index] = true
			if o.ID != t.ID {
				for _, p := range o.Paths {
					used[p.Index] = true
				}
			}
		}
		for i := range out {
			if i == 0 {
				// the chosen path keeps its own options too: the carrier the automatic
				// switch moved it to was dropped here, so every Apply put it back on the
				// carrier the route drops
				out[i].Index = t.Index
				if p, ok := have[out[i].Method+"|"+out[i].Family]; ok {
					out[i].Opts = p.Opts
				}
				continue
			}
			if p, ok := have[out[i].Method+"|"+out[i].Family]; ok && p.Index != 0 && p.Index != t.Index {
				out[i].Index, out[i].Opts = p.Index, p.Opts
				used[p.Index] = true
			}
		}
		for i := range out {
			if out[i].Index != 0 {
				continue
			}
			out[i].Index = hsFreeIndex(used)
		}
		var keep []HSPath
		for _, p := range out {
			if p.Index != 0 {
				keep = append(keep, p)
			}
		}
		t.Paths = keep
		return nil
	})
	// the carrier the benchmark found working on this route, where the default passes nothing
	// (outside the store lock: routeOpts reads the store); options already on a path stay
	ro := make([]map[string]string, len(t.Paths))
	for i, p := range t.Paths {
		ro[i] = a.routeOpts(t, p.Method, p.Family)
	}
	_ = a.store.Update(func(*State) error {
		for i := range t.Paths {
			if i >= len(ro) || len(ro[i]) == 0 {
				continue
			}
			if hsRouteOptsForward(t, t.Paths[i], ro[i]) {
				continue
			}
			opts := map[string]string{}
			for k, v := range ro[i] {
				opts[k] = v
			}
			for k, v := range t.Paths[i].Opts {
				opts[k] = v
			}
			t.Paths[i].Opts = opts
		}
		return nil
	})
	return t.Paths
}

// hsSelectUp makes path p the one new users' connections go to: the selector chain
// (TP_S<id> in nat PREROUTING) is replaced in one iptables-restore transaction, so there is
// no moment without a rule, and only new connections are affected (NAT is decided once per
// connection). Old iptables without restore fall back to flush + add.
func hsSelectUp(t *Tunnel, p HSPath, srv, fsrv *Server, set Settings) string {
	rules := hsSelectRules(t, p, srv, fsrv, set)
	nat := "TP_" + hsTag(t)
	var fb strings.Builder
	fmt.Fprintf(&fb, "  iptables -w -t nat -N %[1]s 2>/dev/null || iptables -w -t nat -F %[1]s\n", nat)
	for _, r := range rules {
		fmt.Fprintf(&fb, "  iptables -w -t nat %s\n", r)
	}
	return fmt.Sprintf(`printf '%%s\n' '*nat' ':%[1]s - [0:0]' %[2]s 'COMMIT' > /tmp/.tp-sel-%[3]s
if ! iptables-restore -w -n /tmp/.tp-sel-%[3]s 2>/dev/null && ! iptables-restore -n /tmp/.tp-sel-%[3]s 2>/dev/null; then
%[4]sfi
rm -f /tmp/.tp-sel-%[3]s
iptables -w -t nat -C PREROUTING -j %[1]s 2>/dev/null || iptables -w -t nat -I PREROUTING -j %[1]s
`, nat, shqAll(rules), t.ID, fb.String())
}

func shqAll(rules []string) string {
	var q []string
	for _, r := range rules {
		q = append(q, shq(r))
	}
	return strings.Join(q, " ")
}

// hsSelectRules are the selector chain's rules for path p (iptables-restore syntax).
func hsSelectRules(t *Tunnel, p HSPath, srv, fsrv *Server, set Settings) []string {
	nat := "TP_" + hsTag(t)
	pt := pathTunnel(t, p)
	m := methodByID[p.Method]
	var out []string
	if m != nil && benchIsL3(m, pt.Options[m.ID]) {
		target := deriveFor(pt, srv, fsrv, set).KHv4
		for _, spec := range splitPorts(t.Ports) {
			dport := strings.ReplaceAll(spec.listen, "-", ":")
			dst := target
			if spec.dst != spec.listen {
				dst = target + ":" + spec.dst
			}
			for _, proto := range []string{"tcp", "udp"} {
				out = append(out, fmt.Sprintf("-A %s -m addrtype --dst-type LOCAL -p %s --dport %s -j DNAT --to-destination %s", nat, proto, dport, dst))
			}
		}
		return out
	}
	for j, sp := range splitPorts(t.Ports) {
		for _, proto := range []string{"tcp", "udp"} {
			out = append(out, fmt.Sprintf("-A %s -m addrtype --dst-type LOCAL -p %s --dport %s -j REDIRECT --to-ports %d", nat, proto, sp.listen, hsInternal(p, j)))
		}
	}
	return out
}

// hsBase is what every path needs whichever one is selected, kept for as long as the
// switcher runs: forwarding, NAT on the way out and MSS clamping on each L3 path's
// interface — so connections still on a path the users just left keep working.
func hsBase(t *Tunnel, paths []HSPath) string {
	tag := hsTag(t)
	nat, post, fwd, mss := "TP_"+tag, "TP_"+tag+"_P", "TPF_"+tag, "TPM_"+tag
	var b strings.Builder
	fmt.Fprintf(&b, "iptables -w -t nat -N %[1]s 2>/dev/null\n", nat)
	fmt.Fprintf(&b, "iptables -w -t nat -N %[1]s 2>/dev/null || iptables -w -t nat -F %[1]s\n", post)
	fmt.Fprintf(&b, "iptables -w -N %[1]s 2>/dev/null || iptables -w -F %[1]s\n", fwd)
	fmt.Fprintf(&b, "iptables -w -t mangle -N %[1]s 2>/dev/null || iptables -w -t mangle -F %[1]s\n", mss)
	for _, p := range paths {
		pt := pathTunnel(t, p)
		m := methodByID[p.Method]
		if m == nil {
			continue
		}
		if ifc := l3Iface(m, pt); ifc != "" {
			fmt.Fprintf(&b, "iptables -w -t nat -A %s -o %s -j MASQUERADE\n", post, ifc)
			fmt.Fprintf(&b, "iptables -w -A %[1]s -o %[2]s -j ACCEPT\niptables -w -A %[1]s -i %[2]s -j ACCEPT\n", fwd, ifc)
			mssv := 0 // the path's own TCP MSS when one is set (path settings), else its MTU's
			if pt.Net != nil {
				mssv = pt.Net.MSS
			}
			b.WriteString(pathNetMSSRule(mss, ifc, mssv))
		}
	}
	fmt.Fprintf(&b, "iptables -w -t nat -C PREROUTING -j %[1]s 2>/dev/null || iptables -w -t nat -I PREROUTING -j %[1]s\n", nat)
	fmt.Fprintf(&b, "iptables -w -t nat -C POSTROUTING -j %[1]s 2>/dev/null || iptables -w -t nat -A POSTROUTING -j %[1]s\n", post)
	fmt.Fprintf(&b, "iptables -w -C FORWARD -j %[1]s 2>/dev/null || iptables -w -I FORWARD -j %[1]s\n", fwd)
	fmt.Fprintf(&b, "iptables -w -t mangle -C FORWARD -j %[1]s 2>/dev/null || iptables -w -t mangle -A FORWARD -j %[1]s\n", mss)
	return b.String()
}

// hsFlush clears the connections on path p (it died): for an L3 path the ones NATed to its
// far tunnel address, for a forwarder the ones REDIRECTed to its internal ports.
func hsFlush(t *Tunnel, p HSPath, srv, fsrv *Server, set Settings) string {
	var b strings.Builder
	pt := pathTunnel(t, p)
	if m := methodByID[p.Method]; m != nil && benchIsL3(m, pt.Options[m.ID]) {
		ip := deriveFor(pt, srv, fsrv, set).KHv4
		// forwarded connections: drop their NAT entries, so the next packet takes the new path
		// (where the far end answers it with a reset and the app reconnects). Without the
		// conntrack tool, reset them here on their next packet instead, for a while.
		fmt.Fprintf(&b, `if command -v conntrack >/dev/null 2>&1; then
  conntrack -D --reply-src %[1]s >/dev/null 2>&1
else
  r="-p tcp -m conntrack --ctstate ESTABLISHED --ctreplsrc %[1]s -m comment --comment %[2]s -j REJECT --reject-with tcp-reset"
  iptables -w -C FORWARD $r 2>/dev/null || iptables -w -I FORWARD $r
  (sleep 50; iptables -w -D FORWARD $r 2>/dev/null) >/dev/null 2>&1 &
fi
`, ip, hsFlushTag(t))
	} else {
		// users' connections end on this server, on the forwarder's own sockets: close them
		// now. An app waiting for a push (a chat app's open connection) sends nothing and would
		// otherwise sit on the dead path until its own keepalive gives up, a minute or more.
		var sp []string
		for j := range splitPorts(t.Ports) {
			sp = append(sp, fmt.Sprintf("sport = :%d", hsInternal(p, j)))
		}
		fmt.Fprintf(&b, "ss -K -t state established '( %s )' >/dev/null 2>&1 || true\n", strings.Join(sp, " or "))
		b.WriteString("if command -v conntrack >/dev/null 2>&1; then\n")
		for j := range splitPorts(t.Ports) {
			for _, proto := range []string{"tcp", "udp"} {
				fmt.Fprintf(&b, "  conntrack -D -p %s --reply-port-src %d >/dev/null 2>&1\n", proto, hsInternal(p, j))
			}
		}
		b.WriteString("fi\n")
	}
	b.WriteString("exit 0\n")
	return b.String()
}

func hsFlushTag(t *Tunnel) string { return "tp-hsflush-" + t.ID }

func hsSelectDown(t *Tunnel) string {
	return portForwardDownV4(hsTag(t)) + fmt.Sprintf("iptables -w -S FORWARD 2>/dev/null | grep -- '--comment %s ' | sed 's/^-A/-D/' | while read -r r; do iptables -w $r; done\ntrue\n", hsFlushTag(t))
}

// hsTarget is where the switcher checks path p end to end (through the tunnel).
func hsTarget(t *Tunnel, p HSPath, srv, fsrv *Server, set Settings) string {
	pt := pathTunnel(t, p)
	m := methodByID[p.Method]
	if m != nil && benchIsL3(m, pt.Options[m.ID]) {
		return fmt.Sprintf("%s:%d", deriveFor(pt, srv, fsrv, set).KHv4, hsProbePort(t))
	}
	return fmt.Sprintf("127.0.0.1:%d", hsInternal(p, 19))
}

// Auto mode (Tunnel.HSAuto, the "mode" file on the Iran server, so it can be switched
// without a re-apply): besides failing over, the switcher keeps each path's latency and
// packet loss (a few pings per check), measures the active path's download speed every six
// hours (hsSpeedMB, capped), and when the active path degrades — loss ≥ 5 %, speed down to
// half of its recent best or under 1 Mbit/s — or another path is clearly cheaper, it measures
// the active path and up to three stable candidates the same way and moves the users to a
// clearly better one (heavy loss ≥ 15 % loses to a clean path of at least 30 % of its speed or 20 Mbit/s, even if it measures faster).
// A comparison pings every path it measures 20 times right then (loss and latency of the same
// moment, not old few-ping readings), and 5 min after a move the new path is measured under
// the users' traffic: clearly worse than the old one was before the move = back at once. After a move it holds for hsHold; a comparison that changed nothing
// backs off (30 min, doubling to 2 h), so a bad hour costs little traffic. Standby paths
// are checked every hsStandby checks (the active one every check), for the same reason.
const (
	hsStandby  = 5     // standby paths are checked every this many checks (active: every check)
	hsSpeedMB  = 2     // one speed measurement (download, foreign → Iran)
	hsSpeedSec = 21600 // the active path's speed is measured this often (auto mode; 6 h — each test is traffic on the servers)
	hsHold     = 1800  // seconds after an automatic move before the next one (two paths of similar worth otherwise swap every 10-15 min, seen live)
	hsPlanMax  = 3     // planned moves (back to the chosen path, auto improvements) per hour
	hsLossBad  = 50    // ‰: active path loss that counts as degraded (5 %)
	hsSpeedMin = 1000  // kbit/s: active path speed that counts as degraded
)

// hsSwitcher is the switcher's loop (bash, on the Iran server); settings come from conf.
const hsSwitcher = `#!/bin/bash
# tp-switcher 17
# Hot-standby switcher (mode file: auto | manual). Checks every path end to end and keeps
# the users' ports on the best working one. Events go to events.log (epoch kind from to reason).
# A new path list (conf, targets, keys) is taken on SIGHUP, without a restart: what is known
# of each path that stays moves with it to its new index and the users stay on their path.
# The panel sends it only to a switcher running this very script (the "running" file).
cd "$(dirname "$0")" || exit 1
# load: the path list. A path's own files are named by its key ("method|family" →
# up-method.family.sh), so a path added or removed before it leaves them as they are.
load() {
  . ./conf; A=(); H=(); PK=(); PF=()
  mapfile -t TL < targets; [ -s keys ] && mapfile -t PK < keys
  for ((k=0; k<N; k++)); do read -r A[$k] H[$k] <<< "${TL[$k]}"; PF[$k]=${PK[$k]//|/.}; [ -n "${PF[$k]}" ] || PF[$k]=$k; done
}
# pinnew: the panel's pin.new becomes pin unless pin already names that path (then its press
# stamp stays: a choice made in the panel moments before, not acted on yet, isn't wiped)
pinnew() { [ -s pin.new ] || return 0; { [ -s pin ] && [ "$(cut -d' ' -f1 pin)" = "$(cat pin.new)" ]; } || cp pin.new pin; rm -f pin.new; }
load; pinnew
echo "$$ $(sha256sum < switch.sh | cut -c1-64)" > running
ev() { echo "$(date +%s) $*" >> events.log; tail -n 300 events.log > events.tmp && mv events.tmp events.log; }
tune() {
  # without the conntrack tool, connections on a path that died wait for their own timeout
  if [ -z "$ctwarn" ] && ! command -v conntrack >/dev/null 2>&1; then
    ctwarn=1; ev kernel - - "the conntrack tool is missing (apt install conntrack): after a switch, users of the dead path reconnect only when their app times out"
  fi
  # what the tunnels need from the kernel, kept in place while they run
  [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || sysctl -qw net.ipv4.ip_forward=1
  for f in /proc/sys/net/ipv4/conf/*/rp_filter; do [ "$(cat $f 2>/dev/null)" = 1 ] && echo 2 > $f 2>/dev/null; done
  [ "$(cat /proc/sys/net/ipv4/tcp_mtu_probing 2>/dev/null)" = 0 ] && sysctl -qw net.ipv4.tcp_mtu_probing=1
  # (reported only when the kernel took it; not retried where it refuses, e.g. in a container)
  if [ -r /proc/sys/net/netfilter/nf_conntrack_max ] && [ -z "$ctfixed" ]; then
    m=$(cat /proc/sys/net/netfilter/nf_conntrack_max); c=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0); want=0
    if [ "$m" -lt 262144 ]; then want=262144
    elif [ $((c * 10)) -gt $((m * 9)) ] && [ "$m" -lt 4194304 ]; then want=$((m * 2)); fi
    if [ $want -gt 0 ]; then
      sysctl -qw net.netfilter.nf_conntrack_max=$want 2>/dev/null
      if [ "$(cat /proc/sys/net/netfilter/nf_conntrack_max)" = $want ]; then ev kernel - - "nf_conntrack_max $m → $want (table ${c}/${m})"; else ctfixed=1; fi
    fi
  fi
}
use() { # use <k> <reason>: make-before-break — one atomic swap of the selector; only new
  # connections take the new path, the ones already open finish on the old one (it keeps
  # running). A dead path's own connections are cleared (flush) once it has stayed down
  # FLUSHAFTER s, so clients reconnect — see the check loop.
  bash up-${PF[$1]}.sh >/dev/null 2>&1
  ev switch "$active" "$1" "$2"; active=$1; activeat=$(date +%s); echo "$1 $activeat" > active
}
flush() { bash flush-${PF[$1]}.sh >/dev/null 2>&1; flushed[$1]=1; }
cost() { echo $(( ${qr[$1]:-999} + ${ql[$1]:-0} * 5 / 2 )); } # ms, 1 % loss ≈ 25 ms
mb() { printf '%d.%d' $(($1 / 1000)) $((($1 % 1000) / 100)); }
pc() { printf '%d.%d' $((${1:-0} / 10)) $((${1:-0} % 10)); }
# a path that keeps dropping must stay up longer before users go (back) to it: BACK, doubled
# for every drop in the last 30 min (at most 30 min)
drops() { local t c=0 keep=""; for t in ${dropat[$1]}; do [ $((now - t)) -lt 1800 ] && { keep="$keep $t"; c=$((c + 1)); }; done; dropat[$1]=$keep; echo $c; }
need() { local c=$(drops $1) w=$BACK; while [ $c -gt 1 ] && [ $w -lt 1800 ]; do w=$((w * 2)); c=$((c - 1)); done; [ $w -gt 1800 ] && w=1800; echo $w; }
stable() { [ "${ok[$1]}" = 1 ] && [ $((now - ${since[$1]:-$now})) -ge $(need $1) ]; }
# clean: no measured loss above LOSSBAD (a path never pinged counts as clean)
clean() { [ ${ql[$1]:-0} -lt ${LOSSBAD:-50} ]; }
# recentleft: auto mode moved the users off this path less than NOBACK s ago. The users' path
# is measured under their traffic and the others idle, so the path just left looks better
# again at once: without this, two paths of similar worth swapped every 30-60 min all night
# (seen live: xe108 BackPack v4 <-> Direct v6). It is skipped unless the current path degrades.
recentleft() { [ -n "${leftat[$1]}" ] && [ $((now - ${leftat[$1]})) -lt ${NOBACK:-21600} ]; }
# pick: where users go when theirs is down — a path that hasn't been dropping (stable: up as
# long as its recent drops ask) before one merely up for STEADY s, before one that just came
# up; then the least lossy and fastest (cost). Seen live on تانل ایران به هلند 1: BackPack
# blipped, the users went to Paqet (lowest ping) which kept dropping on that route, and every
# blip became a ~2 min outage while Direct v6 and GRE stayed up the whole time.
pick() {
  local k s b=-1 bs=0
  for ((k=0; k<N; k++)); do
    [ "${ok[$k]}" = 1 ] || continue
    s=0; [ $((now - ${since[$k]:-$now})) -ge ${STEADY:-30} ] && s=1
    stable $k && s=2
    if [ $b -lt 0 ] || [ $s -gt $bs ] || { [ $s = $bs ] && [ $(cost $k) -lt $(cost $b) ]; }; then b=$k; bs=$s; fi
  done
  echo $b
}
# planned moves (back to the chosen path, auto improvements) at most PLANMAX an hour; a
# failure is always handled
budget() { local t c=0 keep=""; for t in $planat; do [ $((now - t)) -lt 3600 ] && { keep="$keep $t"; c=$((c + 1)); }; done; planat=$keep; [ $c -lt $PLANMAX ]; }
planned() { planat="$planat $now"; use "$@"; }
backmsg() { local c=$(drops $1); echo "path $1 worked for $(need $1)s$([ $c -gt 0 ] && echo " (it dropped ${c}× in the last 30 min)")"; }
measure() { # measure <kind> <from> <why> <k...>: speed tests in the background
  # a comparison (cmp, verify) also pings each path 20 times first, all at the same moment:
  # loss from the few pings of the routine checks (one lost of 6 reads as 17 %) and old
  # readings of idle paths sent users to paths that were worse than theirs
  # each run has its own number (cmpid) and result file: a run cancelled by a press in the
  # panel still finishes in the background, and its results used to be read as the next
  # run's — they moved the users straight off the path just chosen
  local kind=$1 from=$2 why=$3; shift 3
  cmpcancel; cmpid=$((cmpid + 1))
  echo "$kind $from $why" > cmp.run
  ( for k in "$@"; do
      q="- -"
      if [ $kind != speed ] && [ -n "${H[$k]}" ]; then
        read -r r rt jt ls <<< "$(timeout 15 $P probe check -addr ${A[$k]} -n 3 -ping ${H[$k]} -pn 20 2>/dev/null)"
        [ "$r" = ok ] && q="$rt ${ls:--1}"
      fi
      s=$(timeout 20 $P probe speed -addr ${A[$k]} -max $SPMB -secs 10 2>/dev/null); echo "$k ${s:-0} $q"
    done > cmp.tmp.$cmpid
    # loss on the users' path is read a second time before it can move them: the 20 pings are
    # one moment, and the paths are measured one after another, so a burst on the route during
    # the first path's pings read as that path's loss alone (seen live, xe107: 55 % on a path
    # whose speed test right after gave 156 Mbit/s and that read 0 % minutes later; the users
    # were moved to a path at 24 Mbit/s). The lower of the two readings counts.
    if [ $kind = cmp ]; then
      read -r k s frt fls < cmp.tmp.$cmpid
      if [ "$k" = "$from" ] && [ -n "${H[$k]}" ] && [ "${fls:--}" != - ] && [ $((fls * 10)) -ge $LOSSBAD ] 2>/dev/null; then
        read -r r rt jt ls <<< "$(timeout 15 $P probe check -addr ${A[$k]} -n 3 -ping ${H[$k]} -pn 20 2>/dev/null)"
        if [ "$r" = ok ] && [ "${ls:--1}" -ge 0 ] 2>/dev/null && [ "$ls" -lt "$fls" ]; then
          { echo "$k $s $rt $ls"; tail -n +2 cmp.tmp.$cmpid; } > cmp.tmp.$cmpid.2 && mv cmp.tmp.$cmpid.2 cmp.tmp.$cmpid
        fi
      fi
    fi
    mv cmp.tmp.$cmpid cmp.done.$cmpid ) &
  cmppid=$!
}
# cmpcancel: drop the run in flight (and whatever an older one left)
cmpcancel() { # (killed only while it is still this shell's job: a finished one's pid may be reused)
  [ -n "$cmppid" ] && jobs -p | grep -qx "$cmppid" && kill $cmppid 2>/dev/null
  cmppid=""; rm -f cmp.run cmp.done cmp.done.* cmp.tmp.*
}
# reload (SIGHUP, handled at the top of a round): the new path list. mp[old index] = new
# index (-1: gone). The users stay on their path; when theirs is gone they go to the best one
# left, as from a dead path, and its connections are cleared. reload.done answers the panel
# with its reload.req: "<req> ok", or "<req> fail" (the list can't be matched: exit, and the
# panel restarts the unit).
remap() { local -n _r=$1; local -a _b=(); local k; for k in "${!_r[@]}"; do [ "${mp[$k]:--1}" -ge 0 ] && _b[${mp[$k]}]=${_r[$k]}; done; _r=(); for k in "${!_b[@]}"; do _r[$k]=${_b[$k]}; done; }
mapix() { if [ -n "$1" ] && [ "$1" -ge 0 ] 2>/dev/null; then echo "${mp[$1]:--1}"; else echo -1; fi; }
reload() {
  reload=""; local rq="" k v s b old=$active; [ -s reload.req ] && read -r rq < reload.req
  local -a ok_=("${PK[@]}") of_=("${PF[@]}"); local -A at_=()
  cmpcancel; load
  if [ ${#PK[@]} -lt $N ] || [ ${#ok_[@]} = 0 ]; then echo "$rq fail" > reload.done; exit 0; fi
  for ((k=0; k<N; k++)); do at_[${PK[$k]}]=$k; done
  mp=(); for k in "${!ok_[@]}"; do mp[$k]=${at_[${ok_[$k]}]:--1}; done
  for v in ok since fails qr ql sp spb spat flushed dropat leftat; do remap $v; done
  active=$(mapix $active); failfrom=$(mapix $failfrom); vfrom=$(mapix $vfrom); vto=$(mapix $vto)
  [ $vfrom -ge 0 ] && [ $vto -ge 0 ] || verifyat=0
  lastpin=""; rm -f c[0-9]*; pinnew
  bash base.sh >/dev/null 2>&1
  if [ $active -ge 0 ]; then
    # the same selector again (one atomic swap, open connections untouched): its rules may be new
    bash up-${PF[$active]}.sh >/dev/null 2>&1
    s=""; [ -s active ] && read -r _ s < active; echo "$active ${s:-$(date +%s)}" > active
  else
    now=$(date +%s); b=$(pick); [ $b -ge 0 ] || b=0
    use $b "path $old left the list — took path $b"
    [ "$old" -ge 0 ] 2>/dev/null && [ -n "${of_[$old]}" ] && bash flush-${of_[$old]}.sh >/dev/null 2>&1
  fi
  echo "$rq ok" > reload.done
}
# nap: sleep that a SIGHUP cuts short; waitall: the round's checks, all ended (a SIGHUP
# interrupts wait, and a check still running would write its result under an old index)
nap() { sleep $1 & local s=$!; wait $s 2>/dev/null; kill $s 2>/dev/null; }
waitall() { local p; for p in "$@"; do while kill -0 $p 2>/dev/null; do wait $p; done; done; }
reload=""; declare -a mp; trap 'reload=1' HUP
declare -a ok since fails qr ql sp spb spat flushed dropat leftat
active=-1; cmpid=0; cmppid=""
# failfrom: the path an outage moved the users off (auto mode takes them back to it, see below)
failfrom=-1
rm -f cmp.run cmp.done cmp.tmp cmp.done.* cmp.tmp.*
bash base.sh >/dev/null 2>&1
# activeat: when the users went to their path (the active file's stamp survives a restart)
activeat=0
if [ -f active ]; then read -r a s < active; [ -n "$a" ] && [ "$a" -lt $N ] && { bash up-${PF[$a]}.sh >/dev/null 2>&1; active=$a; [ "$s" -gt 0 ] 2>/dev/null && activeat=$s; }; fi
# a fresh start (a rebuild wiped this directory): on the path chosen in the panel (pin), not on
# path 0 — a rebuild put the users on a dead Plain GRE and the choice was never acted on (seen
# live on تانل آمریکا, 2026-11-14). For FRESH s after it, nobody being on any path yet, a path
# that doesn't answer is left at once, and the chosen one taken as soon as it answers.
fresh=0
if [ $active -lt 0 ]; then
  s0=0; [ -s pin ] && read -r s0 _ < pin; [ -n "$s0" ] && [ "$s0" -ge 0 ] 2>/dev/null && [ "$s0" -lt $N ] || s0=0
  use $s0 "start"; fresh=$(date +%s)
fi
# backoff: after a comparison that changed nothing, the next waits 30 min, doubling to 2 h
tune; n=0; cmpat=0; backoff=1800; hold=0; badsince=0; cmploss=0
# after an automatic move: VERIFY s later the new path is measured under the users' traffic and
# set against what the old one measured under the same load before the move (vso speed, vlo
# loss, vco cost); clearly worse = back at once. (Measuring the old path now, idle, would
# always favour it — the bias that made the move look good in the first place.)
FLUSHAFTER=$(( ${GRACE:-0} + 15 ))
VERIFY=${VERIFY:-300}; verifyat=0; vfrom=-1; vto=-1; vso=0; vlo=0; vco=0
pindone=""; [ -s pin.done ] && read -r pindone < pin.done
while true; do
  [ -n "$reload" ] && reload
  M=manual; [ -s mode ] && read -r M < mode
  P0=0; PN=""; [ -s pin ] && read -r P0 PN < pin; [ -n "$P0" ] && [ "$P0" -ge 0 ] 2>/dev/null && [ "$P0" -lt $N ] || P0=0
  all=0; [ "${fails[$active]:-0}" -gt 0 ] && all=1
  pids=()
  for ((k=0; k<N; k++)); do
    rm -f c$k
    if [ $k = $active ] || [ $all = 1 ] || [ $((n % SBY)) = 0 ]; then
      pa=""
      if [ "$M" = auto ] && [ -n "${H[$k]}" ] && { { [ $k = $active ] && [ $((n % 5)) = 0 ]; } || [ $((n % (SBY * 3))) = 0 ]; }; then pa="-ping ${H[$k]} -pn 6"; fi
      # the users' path is failing: every path's loss, to pick where they go; off the chosen
      # path: its loss now and then, so they go back only once it is clean again
      if [ -z "$pa" ] && [ -n "${H[$k]}" ] && { { [ $all = 1 ] && [ $k != $active ]; } || { [ $k = $P0 ] && [ $active != $P0 ] && [ $((n % 5)) = 0 ]; }; }; then pa="-ping ${H[$k]} -pn 4"; fi
      # 3 s per check (5 with pings): a dead path must not hold the whole round up
      to=3; [ -n "$pa" ] && to=5
      ( r=$(timeout $to $P probe check -addr ${A[$k]} -n 2 $pa 2>/dev/null); echo "${r:-down}" > c$k ) &
      pids+=($!)
    fi
  done
  waitall "${pids[@]}"
  now=$(date +%s); : > status.tmp
  for ((k=0; k<N; k++)); do
    if [ -f c$k ]; then
      read -r r rt jt ls < c$k
      if [ "$r" = ok ]; then
        [ "${ok[$k]}" = 1 ] || since[$k]=$now; ok[$k]=1; fails[$k]=0; flushed[$k]=0
        if [ -z "${qr[$k]}" ]; then qr[$k]=$rt; else qr[$k]=$(( (3 * qr[$k] + rt) / 4 )); fi
        if [ "${ls:--1}" -ge 0 ]; then if [ -z "${ql[$k]}" ]; then ql[$k]=$((ls * 10)); else ql[$k]=$(( (ql[$k] + ls * 10) / 2 )); fi; fi
      else
        [ "${ok[$k]}" = 0 ] || since[$k]=$now; ok[$k]=0; fails[$k]=$(( ${fails[$k]:-0} + 1 ))
        [ ${fails[$k]} = $FAILS ] && dropat[$k]="${dropat[$k]} $now"
        # connections on a path that died: clear them, so they reconnect — only once it has been
        # down FLUSHAFTER s. A path whose checks time out under a burst of the users' traffic
        # (a video loading) is usually back within seconds, and clearing it at once cut every
        # video and download still running on it.
        [ $k != $active ] && [ ${fails[$k]} -ge $FAILS ] && [ "${flushed[$k]}" != 1 ] && [ $((now - ${since[$k]:-$now})) -ge $FLUSHAFTER ] && flush $k
      fi
    fi
    st=down; [ "${ok[$k]}" = 1 ] && st=ok
    echo "$k $st ${since[$k]:-$now} ${qr[$k]:--} ${ql[$k]:--} ${sp[$k]:--}" >> status.tmp
  done
  mv status.tmp status
  # a path chosen in the panel or the bot: each press carries its own stamp (pin = "<path>
  # <stamp>"), done once carried out (pin.done) — so pressing the same path again counts, and
  # so does a press the switcher restarted before acting on. It waits up to a minute for the
  # path to answer; failures are handled meanwhile as usual. (A pin with no stamp: the old way.)
  pinmove=0
  if [ -n "$PN" ] && [ "$PN" != "$pindone" ]; then
    if [ "$P0" = "$active" ]; then pindone=$PN; echo "$PN" > pin.done
    elif [ "${ok[$P0]}" = 1 ]; then pindone=$PN; echo "$PN" > pin.done; pinmove=1
    elif [ $((now - PN)) -gt 60 ]; then pindone=$PN; echo "$PN" > pin.done; ev keep "$active" "$active" "path $P0 chosen in the panel doesn't answer — staying"
    fi
  elif [ -z "$PN" ] && [ "$P0" != "${lastpin:-$P0}" ] && [ "$P0" != "$active" ] && [ "${ok[$P0]}" = 1 ]; then pinmove=1
  fi
  freshmv=0
  if [ $fresh -gt 0 ]; then
    if [ $((now - fresh)) -gt ${FRESH:-120} ] || { [ $active = $P0 ] && [ "${ok[$active]}" = 1 ]; }; then fresh=0
    elif [ $active != $P0 ] && [ "${ok[$P0]}" = 1 ]; then
      use $P0 "path $P0 (chosen) answers — the users go there after the start"; fresh=0; freshmv=1; hold=$((now + HOLD))
    elif [ "${ok[$active]}" != 1 ]; then
      b=$(pick); [ $b -ge 0 ] && { use $b "path $active doesn't answer at the start — took path $b until path $P0 (chosen) does"; freshmv=1; }
    fi
  fi
  if [ $freshmv = 1 ]; then
    : # moved at the start: the rest waits for the next round
  elif [ $pinmove = 1 ]; then
    use $P0 "chosen in the panel"
    # a choice made by hand holds for HOLD against auto mode's comparisons (it moved the users
    # straight back off a lossy path someone picked on purpose); a path that dies is still left
    hold=$((now + HOLD)); cmpcancel; failfrom=-1
  elif [ "${ok[$active]}" != 1 ] && [ "${fails[$active]:-0}" -ge $FAILS ] && [ $((now - ${since[$active]:-$now})) -ge ${GRACE:-0} ]; then
    # down for GRACE s (a blip shorter than that moves nobody): to the steadiest, cleanest path
    best=$(pick); was=$active; held=$((now - ${activeat:-0})); quick=""
    # it dropped less than LOADDROP s after the users went to it: it doesn't hold their
    # traffic, so it is not "their path" to go back to after this outage, and auto mode's
    # comparisons leave it for NOBACK (unless theirs degrades). Seen live on تانل xe100-xe101
    # (BackPack Multi v6) and uk (BackPack PCK-FEC): back to the slow path, down again 40-370 s
    # later, back again — 94 times in 24 h, every planned move of the hour spent on it.
    [ $best -ge 0 ] && [ $held -lt ${LOADDROP:-600} ] && quick=" — it dropped ${held}s after the users went to it: they don't go back to it"
    [ $best -ge 0 ] && use $best "path $was down for $((now - ${since[$was]:-$now}))s — took path $best: loss $(pc ${ql[$best]})%, rtt ${qr[$best]:-?} ms, up $((now - ${since[$best]:-$now}))s$quick"
    # remember the first path of a run of outages; landing back on it ends the run
    if [ $best -ge 0 ]; then
      if [ -n "$quick" ]; then [ $failfrom = $was ] && failfrom=-1; leftat[$was]=$now
      else [ $failfrom -ge 0 ] || failfrom=$was; fi
      [ $best = $failfrom ] && failfrom=-1
    fi
    # it has been down GRACE s already, past any traffic burst: its stuck connections are
    # cleared now, not FLUSHAFTER s after it died (apps hung ~15 s longer on the dead path)
    [ $best -ge 0 ] && [ ${GRACE:-0} -ge 15 ] && [ "${flushed[$was]}" != 1 ] && flush $was
  elif [ "${ok[$active]}" = 1 ] && [ "$M" != auto ]; then
    # manual: back to the chosen path (the pinned one, else the first) once it is stable and clean
    if [ $active != $P0 ] && stable $P0 && clean $P0 && budget; then planned $P0 "$(backmsg $P0)"
    elif [ "${ok[$P0]}" != 1 ]; then
      for ((k=0; k<active; k++)); do
        [ $k != $P0 ] && stable $k && clean $k && budget && { planned $k "$(backmsg $k)"; break; }
      done
    fi
  elif [ "${ok[$active]}" = 1 ] && [ $failfrom -ge 0 ] && [ $failfrom != $active ] && stable $failfrom && clean $failfrom && budget; then
    # auto: an outage moved the users, auto mode didn't choose it — back to the path they were
    # on once it is stable and clean again. NOBACK and the comparisons don't apply: they keep
    # auto mode from undoing its own choices. Without this the users stayed on a slower path
    # (seen live: ger1, 6 h on the qemu-emulated Backhaul v1 after a 34 s blip of TP Tunnel).
    o=$failfrom; failfrom=-1; cmpcancel
    planned $o "back to path $o after its outage: $(backmsg $o)"
    hold=$((now + HOLD))
  elif [ "${ok[$active]}" = 1 ] && [ -f cmp.run ] && [ -f cmp.done.$cmpid ]; then
    read -r kind from why < cmp.run; rm -f cmp.run; mv -f cmp.done.$cmpid cmp.done; cmppid=""
    while read -r k s frt fls; do
      [ -n "$k" ] || continue; sp[$k]=$s; spat[$k]=$now
      [ -n "$frt" ] && [ "$frt" != - ] && qr[$k]=$frt
      [ -n "$fls" ] && [ "$fls" != - ] && [ "$fls" -ge 0 ] 2>/dev/null && ql[$k]=$((fls * 10))
      if [ "${s:-0}" -gt 0 ]; then
        if [ -z "${spb[$k]}" ] || [ $s -gt $((spb[$k] * 15 / 16)) ]; then spb[$k]=$s; else spb[$k]=$((spb[$k] * 15 / 16)); fi
      fi
    done < cmp.done
    if [ "$kind" = cmp ] && [ "$from" = "$active" ]; then
      a=$active; sa=${sp[$a]:-0}; best=-1; bs=0
      while read -r c _; do
        [ "$c" != "$a" ] && [ "${ok[$c]}" = 1 ] || continue
        sc=${sp[$c]:-0}; [ $sc -gt 0 ] || continue
        [ -z "$why" ] && recentleft $c && continue # just left it, and nothing is wrong here
        win=0
        if [ $sa = 0 ]; then win=1
        elif [ $((sc * 10)) -ge $((sa * 15)) ] && [ ${ql[$c]:-0} -le ${ql[$a]:-0} ] && [ ${qr[$c]:-999} -le $(( ${qr[$a]:-0} * 13 / 10 + 20 )) ]; then win=1 # faster, and no lossier or much slower to answer
        elif [ ${ql[$a]:-0} -ge $LOSSBAD ] && [ $(( ${ql[$c]:-0} * 2 )) -le ${ql[$a]:-0} ] && [ $((sc * 10)) -ge $((sa * 8)) ]; then win=1
        elif [ ${ql[$a]:-0} -ge $((LOSSBAD * 3)) ] && [ ${ql[$c]:-0} -le 20 ] && { [ $((sc * 10)) -ge $((sa * 3)) ] || [ $sc -ge 20000 ]; }; then win=1 # heavy loss breaks uploads and handshakes even where the download test still looks fast
        elif [ $(( $(cost $c) * 10 )) -le $(( $(cost $a) * 7 )) ] && [ $((sc * 10)) -ge $((sa * 9)) ]; then win=1
        elif [ $c = $P0 ] && [ $(( $(cost $c) * 10 )) -le $(( $(cost $a) * 11 )) ] && [ $((sc * 10)) -ge $((sa * 9)) ]; then win=1
        fi
        [ $win = 1 ] && [ $sc -gt $bs ] && { best=$c; bs=$sc; }
      done < cmp.done
      if [ $best -ge 0 ] && [ $now -lt $hold ]; then
        : # a path chosen in the panel (or just gone back to) holds for HOLD; compared again later
      elif [ $best -ge 0 ] && budget; then
        planned $best "auto: $(mb $bs) vs $(mb $sa) Mbit/s, loss $(pc ${ql[$best]})% vs $(pc ${ql[$a]})%, rtt ${qr[$best]:-?} vs ${qr[$a]:-?} ms${why:+ — $why}"
        leftat[$a]=$now; failfrom=-1
        vfrom=$a; vto=$best; vso=$sa; vlo=${ql[$a]:-0}; vco=$(cost $a); verifyat=$((now + VERIFY))
        hold=$((now + HOLD)); backoff=1800
        # the connections already open stay on the old path until they end: clearing them (as a
        # move off a lossy path used to, 15 s later) broke videos playing on Instagram / YouTube
      else
        if [ $best -ge 0 ]; then ev keep "$a" "$a" "path $best is better, but $PLANMAX planned moves this hour already — staying"
        else ev keep "$a" "$a" "compared ${why:-paths}: none clearly better ($(mb $sa) Mbit/s here)"; fi
        cmpat=$((now + backoff)); backoff=$((backoff * 2)); [ $backoff -gt 7200 ] && backoff=7200; cmploss=${ql[$a]:-0}
      fi
    fi
    if [ "$kind" = verify ] && [ "$from" = "$active" ] && [ $active = $vto ] && [ "${ok[$vfrom]}" = 1 ]; then
      a=$active; o=$vfrom; sa=${sp[$a]:-0}; worse=""
      if [ $sa = 0 ] && [ $vso -gt 0 ]; then worse="no data passes on it"
      elif [ $((sa * 10)) -lt $((vso * 8)) ] && [ ${ql[$a]:-0} -ge $vlo ]; then worse="slower"
      elif [ ${ql[$a]:-0} -ge $LOSSBAD ] && [ ${ql[$a]:-0} -ge $((vlo + 20)) ] && [ $((sa * 10)) -lt $((vso * 12)) ]; then worse="lossier"
      elif [ $(( $(cost $a) * 10 )) -ge $((vco * 15)) ] && [ $((sa * 10)) -lt $((vso * 12)) ]; then worse="slower to answer"
      fi
      if [ -n "$worse" ]; then
        use $o "auto: back to path $o — path $a turned out $worse after the move: $(mb $sa) vs $(mb $vso) Mbit/s, loss $(pc ${ql[$a]})% vs $(pc $vlo)%, cost $(cost $a) vs $vco"
        leftat[$o]=""; leftat[$a]=$now; hold=$((now + HOLD))
      else
        ev keep "$a" "$a" "auto: path $a checked after the move — $(mb $sa) Mbit/s (path $o had $(mb $vso)), loss $(pc ${ql[$a]})% (was $(pc $vlo)%) — staying"
      fi
    fi
    rm -f cmp.done
  elif [ "${ok[$active]}" = 1 ] && [ "$M" = auto ] && [ ! -f cmp.run ] && [ $verifyat -gt 0 ] && [ $now -ge $verifyat ]; then
    verifyat=0
    [ $active = $vto ] && [ "${ok[$vfrom]}" = 1 ] && measure verify $vto "" $vto
  elif [ "${ok[$active]}" = 1 ] && [ ! -f cmp.run ] && [ $((n % 5)) = 0 ]; then
    a=$active; why=""; better=0
    [ ${ql[$a]:-0} -ge $LOSSBAD ] && why="loss $(pc ${ql[$a]})%"
    if [ -n "${sp[$a]}" ] && [ -n "${spb[$a]}" ] && [ $((sp[$a] * 2)) -lt ${spb[$a]} ]; then why="${why:+$why, }speed $(mb ${sp[$a]}) of $(mb ${spb[$a]}) Mbit/s"
    elif [ -n "${sp[$a]}" ] && [ ${sp[$a]} -lt $SPMIN ]; then why="${why:+$why, }speed $(mb ${sp[$a]}) Mbit/s"; fi
    list=""
    for ((k=0; k<N; k++)); do
      [ $k != $a ] && stable $k || continue
      list="$list$(cost $k) $k"$'\n'
      recentleft $k && continue # a path just left doesn't start a comparison by looking cheaper
      [ $(( $(cost $k) * 10 )) -lt $(( $(cost $a) * 7 )) ] && better=1
      [ $k = $P0 ] && [ $(( $(cost $k) * 10 )) -le $(( $(cost $a) * 11 )) ] && better=1
    done
    # degraded only counts once it has lasted 30 s (one bad reading is not a reason to measure)
    if [ -n "$why" ]; then [ $badsince -gt 0 ] || badsince=$now; else badsince=0; fi
    [ -n "$why" ] && [ $((now - badsince)) -lt 30 ] && why=""
    # much worse loss than at the last "none better": compare again without waiting
    worse=0; [ ${ql[$a]:-0} -ge $((LOSSBAD * 3)) ] && [ ${ql[$a]:-0} -ge $((cmploss * 2)) ] && worse=1
    if [ -n "$list" ] && { [ -n "$why" ] || [ $better = 1 ]; } && { [ $now -ge $cmpat ] || [ $worse = 1 ]; } && [ $now -ge $hold ]; then
      measure cmp $a "$why" $a $(printf '%s' "$list" | sort -n | head -2 | cut -d' ' -f2) # the 2 likeliest: each one measured is traffic
    elif [ $((now - ${spat[$a]:-0})) -ge $SPEVERY ]; then
      measure speed $a "" $a
    fi
  fi
  lastpin=$P0
  n=$((n + 1)); [ $((n % 20)) = 0 ] && { tune; bash base.sh >/dev/null 2>&1; for ((k=0; k<N; k++)); do drops $k >/dev/null; done; }
  # the users' path just missed a check: look again at once instead of after EVERY, so a dead
  # path is left within seconds (still FAILS misses in a row, so a single lost check isn't one)
  # (then every EVERY s through the grace: each round pings every path, which takes a while)
  if [ "${ok[$active]}" != 1 ] && [ "${fails[$active]:-0}" -gt 0 ] && [ "${fails[$active]}" -lt $FAILS ]; then nap 0.3; else nap $EVERY; fi
done
`

// hsSwitcherPlan is the Iran side's switcher unit with its files.
func (a *App) hsSwitcherPlan(t *Tunnel, paths []HSPath) SidePlan {
	srv, fsrv, set := a.store.Server(t.ServerID), a.store.Server(t.ForeignID), a.settings()
	dir := hsDir(t)
	var ports []string
	for _, s := range splitPorts(t.Ports) {
		ports = append(ports, strings.ReplaceAll(s.listen, "-", ":"))
	}
	conf := fmt.Sprintf("# tunnel %q\nP=%s\nN=%d\nEVERY=%d\nFAILS=%d\nBACK=%d\nPORTS=%q\nSBY=%d\nSPMB=%d\nSPEVERY=%d\nHOLD=%d\nLOSSBAD=%d\nSPMIN=%d\nPLANMAX=%d\nGRACE=%d\nSTEADY=%d\nNOBACK=%d\n",
		t.Name, probeBin, len(paths), hsEvery, hsFails, hsFailback, strings.Join(ports, " "), hsStandby, hsSpeedMB, hsSpeedSec, hsHold, hsLossBad, hsSpeedMin, hsPlanMax, hsGrace, hsSteady, hsNoBack)
	files := map[string]FileSpec{
		dir + "/switch.sh": {Content: []byte(hsSwitcher), Mode: 0o755},
		dir + "/conf":      {Content: []byte(conf), Mode: 0o644},
		dir + "/mode":      {Content: []byte(hsModeName(t) + "\n"), Mode: 0o644},
		dir + "/down.sh":   {Content: []byte("#!/bin/bash\n" + hsSelectDown(t)), Mode: 0o755},
	}
	files[dir+"/base.sh"] = FileSpec{Content: []byte("#!/bin/bash\n" + hsBase(t, paths) + "exit 0\n"), Mode: 0o755}
	// each path's own files are named by its key, not its place in the list: removing one path
	// leaves every other path's files byte for byte as they were (named by index, all those
	// after it changed — 19 of 22 files rewritten to take one path out)
	var targets []string
	for _, p := range paths {
		f := hsPathFile(p)
		files[dir+"/up-"+f+".sh"] = FileSpec{Content: []byte("#!/bin/bash\n" + hsSelectUp(t, p, srv, fsrv, set) + "exit 0\n"), Mode: 0o755}
		files[dir+"/flush-"+f+".sh"] = FileSpec{Content: []byte("#!/bin/bash\n" + hsFlush(t, p, srv, fsrv, set)), Mode: 0o755}
		targets = append(targets, hsTarget(t, p, srv, fsrv, set)+" "+hsPingTarget(t, p, srv, fsrv, set))
	}
	files[dir+"/targets"] = FileSpec{Content: []byte(strings.Join(targets, "\n") + "\n"), Mode: 0o644}
	// keys.new and pin.new are made by the setup, not written as files: both are used up on
	// the server (keys.new → keys, pin.new → pin), so as files they counted as changed on
	// every deploy. The switcher comes back on the path in "active", by its index: a list with
	// a path added or removed before it would put the users on another path, so the index
	// follows its path (keys: "method|family" per index; gone = it starts without one). The
	// chosen path goes to pin.new; the switcher keeps the pin already there when it names the
	// same path, so a reinstall never wipes a choice (with its press stamp) not acted on yet.
	keysNew := fmt.Sprintf("printf '%%s\\n' %s > %s/keys.new\nprintf '%%s\\n' %s > %s/pin.new\n",
		shqAll(hsKeys(paths)), shq(dir), hsPinIndex(t, paths), shq(dir))
	return SidePlan{Files: files, Artifacts: []Artifact{probeArt}, Setup: keysNew + hsKeepActive(dir) + panelPortsSetup + hsConntrackSetup, Unit: Unit{
		Desc: "Hot standby switcher " + t.Name, ExecStart: "/bin/bash " + dir + "/switch.sh", ExecStopPost: dir + "/down.sh"}}
}

// hsKeepActive moves the switcher's "active" index to where its path is in keys.new.
func hsKeepActive(dir string) string {
	return fmt.Sprintf(`( cd %s || exit 0
if [ -s keys ] && [ -s active ]; then
  read -r a s < active; k=""; n=""
  [ "$a" -ge 0 ] 2>/dev/null && k=$(sed -n "$((a + 1))p" keys)
  [ -n "$k" ] && n=$(grep -nxF -- "$k" keys.new | head -1 | cut -d: -f1)
  if [ -n "$n" ]; then echo "$((n - 1)) $s" > active; else rm -f active; fi
fi
mv -f keys.new keys ) || true
`, shq(dir))
}

// hsConntrackSetup installs the conntrack tool the switcher clears a dead path's
// connections with (without it they wait for the client's own timeout).
// It installs in the background, so a slow mirror never holds up the apply.
const hsConntrackSetup = `if ! command -v conntrack >/dev/null 2>&1; then
  echo "note: installing the conntrack tool in the background (until then users of a failed path reconnect on their own timeout)"
  # (a stale or empty package list made the install fail for good — seen live on
  # netherlands-iran: the switcher warned after every restart): refresh it once and retry
  nohup sh -c '(command -v apt-get >/dev/null 2>&1 && { DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq conntrack || { timeout 300 apt-get update -qq && DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq conntrack; }; }) || (command -v dnf >/dev/null 2>&1 && timeout 300 dnf install -y conntrack-tools)' >/dev/null 2>&1 &
fi
true
`

// hsPinIndex is the switcher index of the path chosen in the panel.
//
// No pin means the tunnel's own method: its index among the running paths (not "", which
// with the press stamp made the pin file read " <stamp>" — the switcher took the stamp for
// the path, found it out of range and never moved the users back to the tunnel's own
// method; seen live on تانل فنلاند).
func hsPinIndex(t *Tunnel, paths []HSPath) string {
	want := t.HSPin
	if want == "" {
		want = t.Active + "|" + t.Family
	}
	for k, p := range paths {
		if p.Method+"|"+p.Family == want {
			return strconv.Itoa(k)
		}
	}
	// the chosen path didn't come up in this deploy: the tunnel's own method, else the first
	for k, p := range paths {
		if p.Method == t.Active && p.Family == t.Family {
			return strconv.Itoa(k)
		}
	}
	return "0"
}

func hsModeName(t *Tunnel) string {
	if t.HSAuto {
		return "auto"
	}
	return "manual"
}

// hsPingTarget is what the switcher pings for path p's packet loss: the far tunnel address
// of an L3 path, the foreign server's address on the path's family for a forwarder.
func hsPingTarget(t *Tunnel, p HSPath, srv, fsrv *Server, set Settings) string {
	pt := pathTunnel(t, p)
	d := deriveFor(pt, srv, fsrv, set)
	if m := methodByID[p.Method]; m != nil && benchIsL3(m, pt.Options[m.ID]) {
		return d.KHv4
	}
	return strings.Trim(d.KHPub, "[]")
}

// setHSMode switches a tunnel between manual and auto; a running switcher picks it up
// within seconds (it reads the mode file every check), no re-apply needed.
func (a *App) setHSMode(ctx context.Context, t *Tunnel, auto bool) (string, error) {
	_ = a.store.Update(func(*State) error { t.HSAuto = auto; return nil })
	if !t.HotStandby || t.Active == "" {
		return "saved — it takes effect when hot standby runs", nil
	}
	return a.pushHSMode(ctx, t)
}

func (a *App) pushHSMode(ctx context.Context, t *Tunnel) (string, error) {
	srv := a.store.Server(t.ServerID)
	if srv == nil {
		return "", fmt.Errorf("Iran server not found")
	}
	h, _, err := a.reach(ctx, srv, nil)
	if err != nil {
		return "", fmt.Errorf("saved, but the Iran server can't be reached now (%v) — it takes effect on the next apply", err)
	}
	dir := hsDir(t)
	out, _ := h.Run(ctx, fmt.Sprintf("cd %s 2>/dev/null || { echo NODIR; exit 0; }; echo %s > mode; grep -q 'mode file' switch.sh && echo OK || echo OLD", dir, hsModeName(t)), nil)
	switch {
	case strings.Contains(out, "OK"):
		return "switcher is now " + hsModeName(t), nil
	case strings.Contains(out, "OLD"):
		return "saved — this switcher is from an older panel version: press Re-apply once", nil
	}
	return "saved — it takes effect on the next apply", nil
}

// hsProbePlan is the foreign side's permanent probe server the checks go to, reachable only
// from inside the tunnels (10.10.x.x) and loopback (the forwarders' delivery address).
func hsProbePlan(t *Tunnel) SidePlan {
	hp, ch := hsProbePort(t), "TPHP_"+t.ID
	dir := hsDir(t)
	up := fmt.Sprintf(`iptables -w -N %[1]s 2>/dev/null || iptables -w -F %[1]s
iptables -w -A %[1]s -s 127.0.0.0/8 -j RETURN
iptables -w -A %[1]s -s 10.10.0.0/16 -j RETURN
iptables -w -A %[1]s -j DROP
iptables -w -C INPUT -p tcp --dport %[2]d -j %[1]s 2>/dev/null || iptables -w -I INPUT -p tcp --dport %[2]d -j %[1]s
ip6tables -w -C INPUT -p tcp --dport %[2]d ! -s ::1 -j DROP 2>/dev/null || ip6tables -w -I INPUT -p tcp --dport %[2]d ! -s ::1 -j DROP 2>/dev/null
iptables -w -C INPUT -i tp+ -p tcp --dport %[2]d -j ACCEPT 2>/dev/null || iptables -w -I INPUT -i tp+ -p tcp --dport %[2]d -j ACCEPT
iptables -w -C INPUT -i bhp+ -p tcp --dport %[2]d -j ACCEPT 2>/dev/null || iptables -w -I INPUT -i bhp+ -p tcp --dport %[2]d -j ACCEPT
exit 0
`, ch, hp)
	down := fmt.Sprintf(`while iptables -w -D INPUT -p tcp --dport %[2]d -j %[1]s 2>/dev/null; do :; done
iptables -w -F %[1]s 2>/dev/null; iptables -w -X %[1]s 2>/dev/null
while ip6tables -w -D INPUT -p tcp --dport %[2]d ! -s ::1 -j DROP 2>/dev/null; do :; done
while iptables -w -D INPUT -i tp+ -p tcp --dport %[2]d -j ACCEPT 2>/dev/null; do :; done
while iptables -w -D INPUT -i bhp+ -p tcp --dport %[2]d -j ACCEPT 2>/dev/null; do :; done
exit 0
`, ch, hp)
	return SidePlan{Files: map[string]FileSpec{
		dir + "/fw-up.sh":   {Content: []byte("#!/bin/bash\n" + up), Mode: 0o755},
		dir + "/fw-down.sh": {Content: []byte("#!/bin/bash\n" + down), Mode: 0o755},
	}, Artifacts: []Artifact{probeArt}, Setup: panelPortsSetup + freePort(hp), Unit: Unit{Desc: "Hot standby probe " + t.Name,
		ExecStartPre: dir + "/fw-up.sh", ExecStart: fmt.Sprintf("%s probe serve -listen :%d -life 315360000", probeBin, hp), ExecStopPost: dir + "/fw-down.sh"}}
}

// hsUnitTunnel is the pseudo tunnel the switcher (Iran) / probe server (foreign) runs as.
func hsUnitTunnel(t *Tunnel) *Tunnel { return &Tunnel{ID: t.ID + "hs", Name: t.Name} }

// hsTeardown stops every path, the switcher and the probe server of t (both sides run it).
func hsTeardown(t *Tunnel) string {
	var b strings.Builder
	b.WriteString(teardownScript(hsUnitTunnel(t)))
	for _, p := range t.Paths {
		b.WriteString(teardownScript(pathTunnel(t, p)))
	}
	b.WriteString(teardownScript(t))
	b.WriteString(hsSelectDown(t))
	b.WriteString(hsAcctDown(t))
	return b.String()
}

// applyHot deploys every path, the probe server and the switcher. Paths that fail are left
// out (the tunnel works as long as one does); the result lists them.
func (a *App) applyHot(ctx context.Context, j *Job, t *Tunnel, m *Method, srv *Server, irHost, khHost Host, fail func(string, ...any)) bool {
	if err := hsMethodOK(t, m); err != nil {
		fail("%v", err)
		return false
	}
	old := *t
	old.Paths = append([]HSPath(nil), t.Paths...)
	paths := a.hsPlan(t, m.ID, t.Family)
	j.log("hot standby: %d paths, in this order (benchmark score first):", len(paths))
	for k, p := range paths {
		j.log("  %d. %s", k+1, p.label())
	}
	j.log("stopping what ran before on both servers")
	a.setApplying(t, m.ID)
	okIR := a.applyTeardown(ctx, j, "IR", irHost, t.ServerID, t, hsTeardown(&old))
	okKH := a.applyTeardown(ctx, j, "KH", khHost, t.ForeignID, t, hsTeardown(&old))
	// old paths the new plan doesn't reuse leave t.Paths: where their teardown didn't finish
	// they keep cleanups of their own (the reused ones are redeployed below anyway)
	var gone []HSPath
	for _, o := range old.Paths {
		reused := false
		for _, p := range paths {
			reused = reused || p.Index == o.Index
		}
		if !reused {
			gone = append(gone, o)
		}
	}
	a.deferHSLeftovers(&old, gone, !okIR, !okKH, false)
	j.tornDown.Store(t.Active != "")
	a.setActive(t, "")

	j.log("== probe server on the foreign side (port %d, reachable only through the tunnels) ==", hsProbePort(t))
	if err := a.deploy(ctx, j, "KH", khHost, hsUnitTunnel(t), hsProbePlan(t)); err != nil {
		// a half-installed probe unit would keep starting at boot with nothing to serve
		a.applyTeardown(ctx, j, "KH", khHost, t.ForeignID, t, teardownScript(hsUnitTunnel(t)))
		fail("foreign probe server: %v", err)
		return false
	}
	var good, kept []HSPath
	for k := range paths {
		p := paths[k]
		pt := pathTunnel(t, p)
		pm := methodByID[p.Method]
		if k > 0 && a.hsExcluded(t, p.Method, p.Family) {
			// switched off on the Routes page while this Start runs
			j.log("== path %d: %s — switched off on this route, not started ==", k+1, p.label())
			continue
		}
		j.log("== path %d: %s ==", k+1, p.label())
		err := func() error {
			if pm == nil {
				return fmt.Errorf("unknown method")
			}
			a.learnArch(ctx, pm, t, irHost, khHost)
			irP, khP, err := a.build(pm, pt, srv)
			if err != nil {
				return err
			}
			if changed, err := a.reversePreflight(ctx, j, pt, pm, irHost, khHost); err != nil {
				return err
			} else if changed {
				if irP, khP, err = a.build(pm, pt, srv); err != nil {
					return err
				}
				p.Opts = movedOpts(p.Opts, t.Options[pm.ID], pt.Options[pm.ID])
			}
			if err := a.deploy(ctx, j, "KH", khHost, pt, khP); err != nil {
				return fmt.Errorf("foreign: %w", err)
			}
			if err := a.deploy(ctx, j, "IR", irHost, pt, irP); err != nil {
				return fmt.Errorf("Iran: %w", err)
			}
			return nil
		}()
		if err != nil {
			j.log("  ✕ left out: %v", err)
			p.Failed, p.FailedAt = err.Error(), time.Now().Unix()
			p.FailedN++
			_, _ = irHost.Run(ctx, teardownScript(pt), nil)
			_, _ = khHost.Run(ctx, teardownScript(pt), nil)
		} else {
			j.log("  ✓ %s is up", p.label())
			p.Failed, p.FailedN = "", 0
			good = append(good, p)
		}
		kept = append(kept, p)
	}
	paths = kept
	_ = a.store.Update(func(*State) error { t.Paths = paths; return nil })
	if len(good) == 0 {
		fail("no path could be deployed")
		return false
	}
	j.log("== switcher on the Iran server (checks every %ds; switches after %ds down, to the steadiest path with the least loss; back after %ds stable and clean) ==", hsEvery, hsGrace, hsFailback)
	if err := a.deploy(ctx, j, "IR", irHost, hsUnitTunnel(t), a.hsSwitcherPlan(t, good)); err != nil {
		// without a switcher nothing moves the users onto a path: take the paths, the probe
		// server and what the switcher got down again instead of leaving them running
		j.log("taking the paths down again on both servers")
		a.applyTeardown(ctx, j, "IR", irHost, t.ServerID, t, hsTeardown(t))
		a.applyTeardown(ctx, j, "KH", khHost, t.ForeignID, t, hsTeardown(t))
		fail("switcher: %v", err)
		return false
	}
	a.setActive(t, m.ID)
	// the switcher starts the users on the chosen path (pin.new), not on the first one: the
	// log said "Plain GRE" while they were meant for (and, now, put on) BackPack reverse
	first := good[0]
	if k, err := strconv.Atoi(hsPinIndex(t, good)); err == nil && k >= 0 && k < len(good) {
		first = good[k]
	}
	j.log("DONE — hot standby: %d of %d paths running; users start on %s (another one at once if it doesn't answer)", len(good), len(paths), first.label())
	j.finish("ok")
	a.pushTInfo(t, fmt.Sprintf("✅ %s: hot standby with %d paths (active: %s)", t.Name, len(good), first.label()))
	return true
}

// running paths in switcher order (the ones that deployed)
func hsGood(t *Tunnel) []HSPath {
	var out []HSPath
	for _, p := range t.Paths {
		if p.Failed == "" {
			out = append(out, p)
		}
	}
	return out
}

// hsGoodNow is hsGood and the chosen path, read under the store lock (an apply rewrites
// Paths while the health monitor and the bot read them).
func (a *App) hsGoodNow(t *Tunnel) (good []HSPath, pin string) {
	a.store.View(func(*State) {
		good, pin = hsGood(t), t.HSPin
		if pin == "" { // no pin = the tunnel's own method is the chosen one (hsPinIndex)
			pin = t.Active + "|" + t.Family
		}
	})
	return
}

// hsView is the switcher's state as the panel last read it.
type hsView struct {
	Active int       `json:"active"`
	Since  int64     `json:"since"`
	Paths  []string  `json:"paths"` // label of each running path, switcher order
	OK     []bool    `json:"ok"`
	Read   int64     `json:"read"`
	Auto   bool      `json:"auto"`
	RTT    []int     `json:"rtt"`  // ms, smoothed (-1 = not measured yet)
	Loss   []float64 `json:"loss"` // %, smoothed (-1 = unknown: ICMP filtered or manual mode)
	Kbps   []int     `json:"kbps"` // last download measurement (-1 = none yet)
	Keys   []string  `json:"keys"` // "method|family" of each path
	Pin    int       `json:"pin"`  // the chosen path's index; no pin = the tunnel's own (-1 = not running)
	// Changed: when each path last went up or down (switcher clock; 0 = unknown). Why: for a
	// path that is down, what is known about it — its core on the Iran server not running,
	// or the last error that core logged since it started ("" = it runs and logged nothing:
	// the tunnel is up on the server but no answer comes through it). A ✕ with no reason
	// read as a panel bug (seen live: Finland, Backhaul Premium ipx/tun).
	Changed []int64  `json:"changed"`
	Why     []string `json:"why"`
	// Clock: the switcher's own clock when this was read (Changed is on it)
	Clock int64 `json:"clock,omitempty"`
	// Sw24: how many times the users were moved to another path in the last 24 h (events.log,
	// which keeps its last 300 lines; -1 = not read yet); SwFail24: of those, how many because
	// the path they were on failed (not auto mode's "better path" or the move back)
	Sw24     int `json:"sw24"`
	SwFail24 int `json:"swFail24"`
	// Cause: what the cause finder proved about each down path (downcause.go); filled in a
	// copy for the page, never in the cached view
	Cause []*DownCause `json:"cause,omitempty"`
	// IdleIR, IdleKH: % of one core each standby path's cores burned on the Iran / foreign
	// server while the users were elsewhere (-1 = not measured; standbytrim.go). Filled in a
	// copy for the page, like Cause.
	IdleIR []int `json:"idleIr,omitempty"`
	IdleKH []int `json:"idleKh,omitempty"`
}

// hsRead reads the switcher's state and the events since `after` from the Iran server.
func (a *App) hsRead(ctx context.Context, h Host, t *Tunnel, after int64) (*hsView, []string, error) {
	dir := hsDir(t)
	good, pin := a.hsGoodNow(t)
	out, err := h.Run(ctx, fmt.Sprintf(`cd %s 2>/dev/null || exit 3
echo "K $(cat keys 2>/dev/null | tr '\n' ' ')"
echo "A $(cat active 2>/dev/null)"
echo "M $(cat mode 2>/dev/null || echo manual)"
echo "C $(date +%%s)"
sed 's/^/S /' status 2>/dev/null
awk -v s=%d '$1 > s' events.log 2>/dev/null | sed 's/^/E /' | tail -n 50
awk -v d=$(( $(date +%%s) - 86400 )) '$1 > d && $2 == "switch" && $3 != "-1" { n++; if ($0 !~ / auto: / && $0 !~ /worked for /) f++ } END { print "X", n+0, f+0 }' events.log 2>/dev/null
systemctl is-active %s >/dev/null 2>&1 && echo "U active" || echo "U down"
%s`, dir, after, unitName(hsUnitTunnel(t)), hsWhyScript(t, good)), nil)
	if err != nil && !strings.Contains(out, "A ") {
		return nil, nil, fmt.Errorf("switcher state unreadable: %v", err)
	}
	// the switcher's indices are in its own order (keys): while a "paths" job redeploys it,
	// t.Paths already has the new order and the old switcher still runs
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "K" {
			good = a.hsOrderByKeys(t, good, f[1:])
		}
	}
	v := &hsView{Active: -1, Read: time.Now().Unix(), Sw24: -1, SwFail24: -1}
	for _, p := range good {
		v.Paths = append(v.Paths, p.label())
	}
	v.OK = make([]bool, len(v.Paths))
	v.Pin = -1
	for k, p := range good {
		v.Keys = append(v.Keys, p.Method+"|"+p.Family)
		if pin == p.Method+"|"+p.Family {
			v.Pin = k
		}
	}
	v.RTT, v.Loss, v.Kbps = make([]int, len(v.Paths)), make([]float64, len(v.Paths)), make([]int, len(v.Paths))
	v.Changed, v.Why = make([]int64, len(v.Paths)), make([]string, len(v.Paths))
	for k := range v.Paths {
		v.RTT[k], v.Loss[k], v.Kbps[k] = -1, -1, -1
	}
	num := func(f []string, i int) (int, bool) {
		if i >= len(f) {
			return 0, false
		}
		n, err := strconv.Atoi(f[i])
		return n, err == nil
	}
	var events []string
	unit := ""
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "A":
			v.Active, _ = strconv.Atoi(f[1])
			if len(f) > 2 {
				v.Since, _ = strconv.ParseInt(f[2], 10, 64)
			}
		case "S":
			if k, err := strconv.Atoi(f[1]); err == nil && k < len(v.OK) && len(f) > 2 {
				v.OK[k] = f[2] == "ok"
				if len(f) > 3 {
					v.Changed[k], _ = strconv.ParseInt(f[3], 10, 64)
				}
				if n, ok := num(f, 4); ok {
					v.RTT[k] = n
				}
				if n, ok := num(f, 5); ok {
					v.Loss[k] = float64(n) / 10
				}
				if n, ok := num(f, 6); ok {
					v.Kbps[k] = n
				}
			}
		case "M":
			v.Auto = f[1] == "auto"
		case "C":
			v.Clock, _ = strconv.ParseInt(f[1], 10, 64)
		case "E":
			events = append(events, strings.Join(f[1:], " "))
		case "U":
			unit = f[1]
		case "X": // switches in the last 24 h: all, and those away from a failed path
			if len(f) > 2 {
				v.Sw24, _ = strconv.Atoi(f[1])
				v.SwFail24, _ = strconv.Atoi(f[2])
			}
		case "W":
			if k, err := strconv.Atoi(f[1]); err == nil && k >= 0 && k < len(v.Why) && len(f) > 2 {
				v.Why[k] = hsWhyTextAt(f[2], f[3:], time.Now())
			}
		}
	}
	for k := range v.Why { // a reason only for a path that is down now
		if v.OK[k] {
			v.Why[k] = ""
		}
	}
	if unit != "active" {
		return v, events, fmt.Errorf("the switcher isn't running on the Iran server")
	}
	return v, events, nil
}

// hsWhyScript: for each path the switcher has down, one line "W <k> <state> <last error>":
// the state of the path's own unit on the Iran server (none = the path has no unit there)
// and the last error/warning that unit logged since it last started (its earlier runs are
// left out: their shutdown errors would read as today's reason). Within a run, a core that
// restarts its own transport closes its readers too ("read tun: file already closed", every
// Backhaul Premium ipx/tun path on 2026-11-11): that noise is skipped, so the reason is
// what made it restart.
func hsWhyScript(t *Tunnel, good []HSPath) string {
	if len(good) == 0 {
		return ""
	}
	// by key, in the switcher's own order (its keys file): while a "paths" job redeploys the
	// switcher, t.Paths already has the new order and the old switcher still runs, and a
	// reason by index went to the wrong path. No keys file (an old switcher): the panel's order.
	var ku, keys strings.Builder
	for _, p := range good {
		key := p.Method + "|" + p.Family
		fmt.Fprintf(&ku, " %s", shq(key+"="+unitName(&Tunnel{ID: t.ID + "x" + strconv.Itoa(p.Index)})))
		fmt.Fprintf(&keys, " %s", shq(key))
	}
	return `{ [ -s keys ] && cat keys || printf '%s\n'` + keys.String() + `; } | { k=-1; while read -r key; do
  k=$((k+1)); u=""
  for ku in` + ku.String() + `; do [ "${ku%%=*}" = "$key" ] && u=${ku#*=}; done
  awk -v k="$k" '$1 == k && $2 == "down" {f=1} END {exit !f}' status 2>/dev/null || continue
  if [ -z "$u" ] || ! systemctl cat "$u" >/dev/null 2>&1; then echo "W $k none"; continue; fi
  s=$(systemctl is-active "$u" 2>/dev/null); i=$(systemctl show -p InvocationID --value "$u" 2>/dev/null); l=""
  [ -n "$i" ] && l=$(journalctl _SYSTEMD_INVOCATION_ID="$i" -o short-unix --no-pager -n 400 2>/dev/null | sed -E 's/^([0-9]+)(\.[0-9]+)? [^ ]+ [^ :]+: /@\1 /' | grep -aiE 'error|warn|fail|timeout|refused|denied|disconnect|unreachable' | grep -aviE 'file already closed|use of closed' | tail -n 1 | sed 's/\x1b\[[0-9;]*m//g' | tr -cd '[:print:]' | cut -c1-232)
  echo "W $k ${s:-unknown} $l"
done; }`
}

// hsSecretRe: anything in a core's log line that looks like a secret is cut out before the
// line reaches the page or the admin chat. Whole words only: it used to cut "no such host"
// after a hostname with "license" in it, and "tokenizer: unexpected EOF". A quoted value is
// hidden whole. psk/token/secret/password also hide a value after a plain space ("bad psk
// "X"", "token X rejected"), which used to reach the page and the chat. Words common in a
// log line (license, key) hide only what follows "=" or ":".
var hsSecretRe = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(psk|token|secret|passw(?:or)?d)\b(\s*[=:]\s*|\s+)("[^"]*"|\S+)`),
	regexp.MustCompile(`(?i)\b((?:license|api)[_-]?key|license|key|[a-z]+_key)\b(\s*[=:]\s*)("[^"]*"|\S+)`),
}

// hsRedact cuts addresses (aiRedact) and secrets out of a log line.
func hsRedact(line string) string {
	line = aiRedact(line)
	for _, re := range hsSecretRe {
		line = re.ReplaceAllString(line, "$1$2***")
	}
	return line
}

var hsPaqetLossRe = regexp.MustCompile(`BOTTLENECK: (?:packet_loss|kcp_lost)\W*([0-9.]+% retransmission|[0-9]+ lost segments)`)

// hsWhyTextAt is hsWhyText for a W line's words after the state: "@<unix time>" first
// (when the log line had its time) and then the line. An error that is minutes old says
// how old it is: a core that logged it and then reconnected is not down because of it.
func hsWhyTextAt(state string, rest []string, now time.Time) string {
	var age time.Duration
	if len(rest) > 0 && strings.HasPrefix(rest[0], "@") {
		if at, err := strconv.ParseInt(rest[0][1:], 10, 64); err == nil {
			age = now.Sub(time.Unix(at, 0))
			rest = rest[1:]
		}
	}
	why := hsWhyText(state, strings.Join(rest, " "))
	if age < 2*time.Minute || why == "" {
		return why
	}
	if r, ok := strings.CutPrefix(why, "last error: "); ok {
		if age >= 10*time.Minute && (state == "active" || state == "reloading") {
			// an old error doesn't explain why the path is down now
			return "running on the Iran server, but no answer comes through it — its last error was " + hsAgo(age) + " ago: " + r
		}
		return "last error (" + hsAgo(age) + " ago): " + r
	}
	return why + " (" + hsAgo(age) + " ago)"
}

// hsAgo: "3 min", "2 h 5 min", "3 days".
func hsAgo(d time.Duration) string {
	switch {
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " min"
	case d < 48*time.Hour:
		h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
		if m == 0 {
			return strconv.Itoa(h) + " h"
		}
		return fmt.Sprintf("%d h %d min", h, m)
	default:
		return strconv.Itoa(int(d/(24*time.Hour))) + " days"
	}
}

// hsWhyText makes the reason a down path shows from its unit's state and last logged error.
func hsWhyText(state, line string) string {
	line = strings.TrimSpace(hsRedact(line))
	// paqet-plus logs its losses as "[ALERT] BOTTLENECK: packet_loss — 82% retransmission"
	// or "kcp_lost — 894 lost segments": the core runs, but the route drops its frames —
	// that, not a vague "last error", is what the path shows
	if m := hsPaqetLossRe.FindStringSubmatch(line); m != nil && (state == "active" || state == "reloading") {
		return "the route drops most of its raw TCP frames (" + strings.TrimSpace(m[1]) + ") — try other TCP flags in Paqet's settings"
	}
	switch state {
	case "active", "none", "reloading":
		if line != "" {
			r := "last error: " + line
			if strings.Contains(strings.ToLower(line), "heartbeat timeout") {
				r += " — the cores on the two servers stopped hearing each other (the core keeps retrying)"
				if strings.Contains(line, "control.go") { // frps: frpc's pings stopped coming for 90 s
					r += "; FRP's control link got no ping from the foreign server for 90 s — the route stalled"
				}
			}
			return r
		}
		if state == "none" {
			return ""
		}
		return "running on the Iran server, but no answer comes through it"
	default: // failed, inactive, activating (a restart loop)…
		r := "its core on the Iran server is " + state
		if state == "activating" {
			r = "its core on the Iran server keeps restarting"
		}
		if line != "" {
			r += " — " + line
		}
		return r
	}
}

// hsEventText turns "epoch switch from to reason…" into a message line.
func hsEventText(t *Tunnel, good []HSPath, e string) (int64, string) {
	f := strings.Fields(e)
	if len(f) < 4 {
		return 0, ""
	}
	at, _ := strconv.ParseInt(f[0], 10, 64)
	name := func(s string) string {
		if k, err := strconv.Atoi(s); err == nil && k >= 0 && k < len(good) {
			return good[k].label()
		}
		return "—"
	}
	reason := strings.Join(f[4:], " ")
	switch f[1] {
	case "switch":
		if f[2] == "-1" {
			return at, ""
		}
		if strings.HasPrefix(reason, "auto: ") {
			return at, fmt.Sprintf("⚡ %s: auto mode moved the users to %s — better than %s (%s), %s (Tehran)", t.Name, name(f[3]), name(f[2]), strings.TrimPrefix(reason, "auto: "), clock(time.Unix(at, 0)))
		}
		if i := strings.Index(reason, "worked for "); i >= 0 {
			return at, fmt.Sprintf("↩ %s back on %s (it was stable for %s) — from %s, %s (Tehran)", t.Name, name(f[3]), reason[i+len("worked for "):], name(f[2]), clock(time.Unix(at, 0)))
		}
		return at, fmt.Sprintf("🔀 %s switched to %s — %s (%s), %s (Tehran)", t.Name, name(f[3]), name(f[2]), strings.ReplaceAll(reason, "path "+f[2]+" ", ""), clock(time.Unix(at, 0)))
	case "kernel":
		return at, fmt.Sprintf("⚙ %s (Iran server): %s", t.Name, reason)
	case "keep":
		// a path chosen in the panel or the bot that didn't answer within a minute: the press
		// did nothing, and that was said nowhere
		if k := hsRefusedPin(e); k >= 0 {
			return at, fmt.Sprintf("📌 %s: %s was chosen but doesn't answer — the users stay on %s, %s (Tehran)", t.Name, name(strconv.Itoa(k)), name(f[3]), clock(time.Unix(at, 0)))
		}
	}
	return at, ""
}

// hsAcct counts users' traffic by the connections' original port (the same whichever path
// carries it, DNAT or REDIRECT), in mangle so nothing else is affected. The jumps are put
// back on every read (a firewall reload can drop them and keep the chains).
func hsAcct(t *Tunnel) string {
	in, out := "TPHA_"+t.ID, "TPHB_"+t.ID
	var rules strings.Builder
	for _, s := range splitPorts(t.Ports) {
		p := strings.ReplaceAll(s.listen, "-", ":")
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&rules, "    iptables -w -t mangle -A %s -p %s -m conntrack --ctdir ORIGINAL --ctorigdstport %s\n", in, proto, p)
			fmt.Fprintf(&rules, "    iptables -w -t mangle -A %s -p %s -m conntrack --ctdir REPLY --ctorigdstport %s\n", out, proto, p)
		}
	}
	// The rules go in only when this read made the chains (a listing that failed once added
	// them a second time: every byte counted twice), and the chains get a new mark then
	// (/run/tp-acct/<id>.hs, see acctScript). A failed listing prints "-", never 0.
	return fmt.Sprintf(`ad=${TP_ACCT_DIR:-/run/tp-acct}; mk=$ad/%[3]s.hs
if iptables -w -t mangle -N %[1]s 2>/dev/null; then
    iptables -w -t mangle -N %[2]s 2>/dev/null; iptables -w -t mangle -F %[2]s
%[4]s    mkdir -p $ad; echo "$(date +%%s).$$" > $mk
elif ! iptables -w -t mangle -nL %[2]s >/dev/null 2>&1 && iptables -w -t mangle -N %[2]s 2>/dev/null; then
    iptables -w -t mangle -F %[1]s
%[4]s    mkdir -p $ad; echo "$(date +%%s).$$" > $mk
fi
m=$(cat $mk 2>/dev/null); [ -n "$m" ] || { mkdir -p $ad; m=0; echo 0 > $mk; }
%[5]s%[6]sd=$(iptables -w -t mangle -nvxL %[2]s 2>/dev/null | awk 'NR>2{s+=$2}END{if(NR<2)print "-";else printf "%%.0f", s+0}')
u=$(iptables -w -t mangle -nvxL %[1]s 2>/dev/null | awk 'NR>2{s+=$2}END{if(NR<2)print "-";else printf "%%.0f", s+0}')
echo "T %[3]s ${d:--} ${u:--} ep $m"
`, in, out, t.ID, rules.String(), jumpOnce("iptables -t mangle", "PREROUTING", in), jumpOnce("iptables -t mangle", "POSTROUTING", out))
}

func hsAcctDown(t *Tunnel) string {
	in, out := "TPHA_"+t.ID, "TPHB_"+t.ID
	return fmt.Sprintf(`while iptables -w -t mangle -D PREROUTING -j %[1]s 2>/dev/null; do :; done
while iptables -w -t mangle -D POSTROUTING -j %[2]s 2>/dev/null; do :; done
iptables -w -t mangle -F %[1]s 2>/dev/null; iptables -w -t mangle -X %[1]s 2>/dev/null
iptables -w -t mangle -F %[2]s 2>/dev/null; iptables -w -t mangle -X %[2]s 2>/dev/null
rm -f ${TP_ACCT_DIR:-/run/tp-acct}/%[3]s.hs
true
`, in, out, t.ID)
}

// hsReport keeps the switcher's view for the UI and sends its new events to Telegram.
func (a *App) hsReport(t *Tunnel, v *hsView, events []string) {
	if v != nil {
		a.healthMu.Lock()
		if a.hsViews == nil {
			a.hsViews = map[string]*hsView{}
		}
		a.hsViews[t.ID] = v
		a.healthMu.Unlock()
		a.dcSchedule(t, v)
	}
	good, _ := a.hsGoodNow(t)
	if v != nil { // the events' indices are the switcher's (its keys), as v's are
		good = a.hsOrderByKeys(t, good, v.Keys)
	}
	var seen int64
	a.store.View(func(*State) { seen = t.HSSeen })
	newest := seen
	for _, e := range events {
		at, msg := hsEventText(t, good, e)
		if at > newest {
			newest = at
		}
		if msg != "" && at > seen {
			a.pushTInfo(t, msg) // users stay connected through a switch
			if k := hsRefusedPin(e); k >= 0 && k < len(good) && v != nil && v.Auto {
				// auto mode: a choice the switcher refused means nothing more, and a 📌 on a
				// dead path read as if the users were held there
				key := good[k].Method + "|" + good[k].Family
				_ = a.store.Update(func(*State) error {
					if t.HSPin == key {
						t.HSPin = ""
					}
					return nil
				})
			}
		}
	}
	if newest > seen {
		_ = a.store.Update(func(*State) error {
			if newest > t.HSSeen {
				t.HSSeen = newest
			}
			return nil
		})
	}
}

func (a *App) hsViewOf(id string) *hsView {
	a.healthMu.Lock()
	defer a.healthMu.Unlock()
	return a.hsViews[id]
}

// hsIndex is path (method, family)'s switcher index among the running paths, or -1.
func hsIndex(t *Tunnel, mid, fam string) int {
	for k, p := range hsGood(t) {
		if p.Method == mid && p.Family == fam {
			return k
		}
	}
	return -1
}

// hsPinTo moves the users of a hot-standby tunnel to one of its running paths without a
// re-apply: the switcher swaps the selector (new connections there, open ones finish where
// they are), so nobody is cut. pin "" = back to the tunnel's own method.
func (a *App) hsPinTo(ctx context.Context, t *Tunnel, pin string) (string, error) {
	if pin == t.Active+"|"+t.Family {
		pin = ""
	}
	// the index for the new pin, worked out on a copy: t.HSPin changes only once the switcher
	// took the press — saved before, a press that failed still showed as chosen and took
	// effect at the next re-apply (pin.new), at some unrelated moment
	var idx string
	a.store.View(func(*State) {
		c := *t
		c.HSPin = pin
		idx = hsPinIndex(&c, hsGood(t))
	})
	srv := a.store.Server(t.ServerID)
	if srv == nil {
		return "", fmt.Errorf("Iran server not found")
	}
	h, _, err := a.reach(ctx, srv, nil)
	if err != nil {
		return "", fmt.Errorf("the Iran server can't be reached now: %v", err)
	}
	// a switcher that knows press stamps (pin.done) gets "<path> <stamp>", so pressing the same
	// path again, or a restart before it acted, still moves the users; older ones the bare index
	out, _ := h.Run(ctx, fmt.Sprintf("cd %s 2>/dev/null || { echo NODIR; exit 0; }; if grep -q pin.done switch.sh; then echo %s $(date +%%s) > pin; else echo %s > pin; fi; grep -q 'chosen in the panel' switch.sh && echo OK || echo OLD", hsDir(t), shq(idx), shq(idx)), nil)
	switch {
	case strings.Contains(out, "OLD"):
		return "", fmt.Errorf("this switcher is from an older panel version — press Re-apply once")
	case !strings.Contains(out, "OK"):
		return "", fmt.Errorf("hot standby isn't running on the Iran server — press Re-apply")
	}
	_ = a.store.Update(func(*State) error { t.HSPin = pin; return nil })
	name := methodTitle(t.Active) + " (" + t.Family + ")"
	if pin != "" {
		f := strings.SplitN(pin, "|", 2)
		name = methodTitle(f[0]) + " (" + f[1] + ")"
	}
	// wait for the switcher to act (it reads the pin every round): the panel's view of the
	// users' path is otherwise up to a minute old, and the page reloaded right after the press
	// still showed the users on the old path — it looked as if "use" did nothing
	want, _ := strconv.Atoi(idx)
	for end := time.Now().Add(hsPinWait); time.Now().Before(end) && ctx.Err() == nil; {
		time.Sleep(time.Second)
		var seen int64
		a.store.View(func(*State) { seen = t.HSSeen })
		v, events, err := a.hsRead(ctx, h, t, seen)
		if err != nil {
			break
		}
		a.hsReport(t, v, events)
		if v.Active == want {
			return "users are on " + name + " now — open connections finish where they were, nobody is cut", nil
		}
	}
	return "the switcher hasn't moved the users to " + name + " yet — it waits up to a minute for that path to answer its checks", nil
}

// hsPinWait is how long a press waits to see the switcher move the users.
var hsPinWait = 10 * time.Second

// hsSwitchJob is Apply for a path that already runs: a short job around hsPinTo.
func (a *App) hsSwitchJob(t *Tunnel, mid, fam string) (*Job, error) {
	j, err := a.jobs.start(t.ID, "switch")
	if err != nil {
		return nil, err
	}
	go func() {
		defer a.jobs.done(j)
		ctx, cancel := j.context(time.Minute)
		defer cancel()
		// a path that runs but is down on the switcher: pinning it alone did nothing (the
		// switcher waits a minute for it to answer, then keeps the users where they are) and
		// the only way to restart it was a re-apply that cuts everyone — restart only its core
		if p, down := a.hsPathDown(t, mid, fam); down {
			j.log("%s is running but down on the switcher — restarting only its core on both servers first; the users stay where they are", p.label())
			a.hsKickNoted(t, mid+"|"+fam, time.Now())
			if err := a.hsRestartPath(ctx, t, p); err != nil {
				j.log("WARN: restarting it: %v", err)
			}
		} else {
			j.log("%s %s is already running as a hot-standby path — switching the users over, no restart", methodTitle(mid), fam)
		}
		msg, err := a.hsPinTo(ctx, t, mid+"|"+fam)
		if err != nil {
			j.log("ERROR: %v", err)
			j.finish("error")
			return
		}
		j.log("DONE — %s", msg)
		j.finish("ok")
	}()
	return j, nil
}

// hsAddJob is Apply for a path the route allows but that doesn't run: only that path is
// (re)deployed, then the users move to it like hsSwitchJob — the other paths keep running.
// standby: the path is only started and the users stay where they are (AddStandby).
func (a *App) hsAddJob(t *Tunnel, mid, fam string, standby bool) (*Job, error) {
	j, err := a.jobs.start(t.ID, "switch")
	if err != nil {
		return nil, err
	}
	go func() {
		defer a.jobs.done(j)
		ctx, cancel := j.context(20 * time.Minute)
		defer cancel()
		p := HSPath{Method: mid, Family: fam}
		a.hsWantPath(t, mid+"|"+fam, true) // chosen by hand: auto mode keeps it (hscost.go)
		var drop []HSPath
		a.store.View(func(*State) {
			for _, o := range t.Paths {
				if o.Method == mid && o.Family == fam {
					drop = append(drop, o) // it failed on the last apply: replaced by a fresh one
				}
			}
		})
		j.log("%s isn't running as a hot-standby path — starting only it; the other paths and their users are left alone", p.label())
		if err := a.hsUpdatePathsRun(ctx, j, t, drop, []HSPath{p}, false); err != nil {
			j.log("ERROR: %v", err)
			j.finish("error")
			return
		}
		up := false
		a.store.View(func(*State) { up = hsIndex(t, mid, fam) >= 0 })
		if !up {
			j.log("ERROR: %s could not start (see above) — the users stay where they are", p.label())
			j.finish("error")
			return
		}
		if standby {
			j.log("DONE — %s runs as a hot-standby path; the users stay on their path", p.label())
			j.finish("ok")
			return
		}
		if m := methodByID[mid]; m != nil && methodWarmup(m, t) > 0 {
			// a path that takes users in its first seconds would hang their connections
			j.log("%s needs %d s after its start before it carries traffic well — waiting before the users move", p.label(), methodWarmup(m, t))
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(methodWarmup(m, t)) * time.Second):
			}
		}
		msg, err := a.hsPinTo(ctx, t, mid+"|"+fam)
		if err != nil {
			j.log("ERROR: %v", err)
			j.finish("error")
			return
		}
		j.log("DONE — %s", msg)
		j.finish("ok")
	}()
	return j, nil
}

// panelPorts are the ports the panel's tunnels listen on: 40000+index*4… (methods, the bench
// slot), 49000+index (hot-standby probe servers) and 50000+index*20+j (forwarder paths).
const panelPorts = "40000-41023,49000-49255,50000-55000"

// panelPortsSetup keeps panelPorts out of the ephemeral range (added to what is reserved
// already, and kept across reboots): on a default server outgoing connections take local
// ports 32768-60999, and one that got a probe port blocked the probe server (seen live: usa,
// "listen tcp :49056: bind: address already in use", the tunnel left down by a repair). The
// file sorts last (zzz-), after other panels' files that set their own reserved ports.
var panelPortsSetup = fmt.Sprintf(`cur=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null)
case ",$cur," in *",49000-49255,"*) ;; *) sysctl -qw net.ipv4.ip_local_reserved_ports="${cur:+$cur,}%[1]s" 2>/dev/null || true ;; esac
tp_pf=/etc/sysctl.d/zzz-tunnel-panel-ports.conf; [ -f /etc/sysctl.d/98-tunnel-panel-ports.conf ] && mv -f /etc/sysctl.d/98-tunnel-panel-ports.conf $tp_pf
[ -f $tp_pf ] || echo "net.ipv4.ip_local_reserved_ports=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null)" > $tp_pf 2>/dev/null || true
`, panelPorts)

// freePort closes connections that use port p as their local port while nothing listens on
// it (an outgoing connection that got it before the port was reserved): they reconnect, and
// the service that needs p can start.
func freePort(p int) string {
	// (every state, not only established: a socket half-closed or still connecting holds the
	// port too, and the default view of ss doesn't list it — seen live: 41002 on nl)
	return fmt.Sprintf(`if ! ss -Hltn "( sport = :%[1]d )" 2>/dev/null | grep -q . && ss -Htan "( sport = :%[1]d )" 2>/dev/null | grep -v LISTEN | grep -q .; then
  echo "port %[1]d is the local port of a connection — closing it so the probe server can listen"
  ss -K "( sport = :%[1]d )" >/dev/null 2>&1 || true; sleep 1
fi
`, p)
}
