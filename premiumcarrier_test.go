package main

import (
	"strings"
	"testing"
	"time"
)

func TestPcNext(t *testing.T) {
	cases := []struct {
		cur    string
		tried  []string
		hasGRE bool
		want   string
	}{
		{"tcp", []string{"tcp"}, false, "udp"},
		{"udp", []string{"tcp", "udp"}, false, "ipip"},
		{"bip", []string{"tcp", "udp", "ipip", "bip"}, true, "icmp"}, // gre: the tunnel has a GRE path
		{"bip", []string{"tcp", "udp", "ipip", "bip"}, false, "gre"},
		{"gre", []string{"tcp", "udp", "ipip", "bip", "gre"}, false, "icmp"}, // icmp only once every other failed
		{"icmp", []string{"tcp", "udp", "ipip", "bip", "gre", "icmp"}, false, ""},
		{"icmp", []string{"udp", "ipip", "bip", "gre", "icmp"}, false, "tcp"}, // wraps round
		{"", nil, false, "udp"}, // an unknown value: from the default
	}
	for _, c := range cases {
		if got := pcNext(c.cur, c.tried, c.hasGRE); got != c.want {
			t.Errorf("pcNext(%q, %v, %v) = %q, want %q", c.cur, c.tried, c.hasGRE, got, c.want)
		}
	}
}

// 2026-12-03, تانل فنلاند: Iran → Finland TCP 443 -> 443 never arrived; the cause finder
// named the route, and the panel moves the path to the next carrier — only when nothing was
// set by hand, once per pcGap, never back to a carrier that failed.
func TestPcPick(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	tn := &Tunnel{ID: "t1", Name: "fi", ServerID: "s1", ForeignID: "s2", Family: "v4", Ports: "443", Index: 3, HotStandby: true, Active: "bp_reverse",
		Paths: []HSPath{{Method: "bp_reverse", Family: "v4", Index: 3}, {Method: "premium", Family: "v4", Index: 57}, {Method: "gre", Family: "v4", Index: 60}}}
	_ = st.Update(func(s *State) error {
		s.Servers = []*Server{{ID: "s1", Name: "ir", IPv4: "192.0.2.1", Role: "iran"}, {ID: "s2", Name: "fi", IPv4: "198.51.100.2", Role: "foreign"}}
		s.Tunnels = []*Tunnel{tn}
		return nil
	})
	a := &App{store: st, jobs: newJobs(), agents: newAgentHub()}
	p := HSPath{Method: "premium", Family: "v4", Index: 57}
	drop := &DownCause{Code: "l3_drop_out"}

	if _, _, next, _ := a.pcPick(tn, p, &DownCause{Code: "proc_dead"}); next != "" {
		t.Fatalf("a cause that isn't the route: switched to %q", next)
	}
	if _, _, next, _ := a.pcPick(tn, HSPath{Method: "frp", Family: "v4", Index: 58}, drop); next != "" {
		t.Fatalf("not Premium: switched to %q", next)
	}
	path, cur, next, undo := a.pcPick(tn, p, drop)
	if cur != "tcp" || next != "udp" || path.Index != 57 {
		t.Fatalf("first switch: %q -> %q (path %d), want tcp -> udp", cur, next, path.Index)
	}
	if _, _, again, _ := a.pcPick(tn, p, drop); again != "" {
		t.Fatalf("a second switch within pcGap: %q", again)
	}
	undo() // no job could start: the next hunt may try again
	if _, _, again, _ := a.pcPick(tn, p, drop); again != "udp" {
		t.Fatalf("after undo: %q, want udp", again)
	}

	// the path now runs on udp and the route drops that too: ipip, never tcp again
	_ = st.Update(func(*State) error { tn.Paths[1].Opts = map[string]string{"profile": "udp"}; return nil })
	a.healthMu.Lock()
	a.dc.carrier["t1|premium|v4"].at = time.Now().Add(-pcGap - time.Minute)
	a.healthMu.Unlock()
	if _, cur, next, _ := a.pcPick(tn, p, &DownCause{Code: "l3_inner"}); cur != "udp" || next != "ipip" {
		t.Fatalf("second switch: %q -> %q, want udp -> ipip", cur, next)
	}

	// set by hand: never changed
	_ = st.Update(func(*State) error { tn.markManual("premium", []string{"profile"}, false); return nil })
	a.healthMu.Lock()
	a.dc.carrier["t1|premium|v4"].at = time.Time{}
	a.healthMu.Unlock()
	if _, _, next, _ := a.pcPick(tn, p, drop); next != "" {
		t.Fatalf("a hand-set carrier was switched to %q", next)
	}

	// not ipx (anytls): no carrier to change
	_ = st.Update(func(*State) error {
		tn.OptsManual = nil
		tn.Options = map[string]map[string]string{"premium": {"mode": "anytls"}}
		return nil
	})
	if _, _, next, _ := a.pcPick(tn, p, drop); next != "" {
		t.Fatalf("anytls: switched to %q", next)
	}
}

// the cause finder names Premium's carrier and reads its interface's counters (they showed
// "sent ?, received ?" because bhpN wasn't sampled)
func TestDownCausePremiumCarrier(t *testing.T) {
	ir := dcActive + "IF up 300 600\nIF2 300 624\nINNER 100\n"
	kh := dcActive + "PROBE 1\nIF up 0 250\nIF2 0 268\n"
	in := dcSides(ir, kh)
	in.Method, in.Title, in.Proto, in.L3, in.IfaceKnown, in.FwdPort = "premium", "Backhaul Premium (ipx/tun)", "TCP (IPX carrier)", true, true, 0
	c := dcCheck(t, in, "l3_drop_out", "route", "TCP (IPX carrier) packets from Iran", "sent 24")
	if !pcRouteDrop(c.Code) {
		t.Fatalf("%s is not a route drop for the carrier switch", c.Code)
	}
	for _, e := range c.Evidence {
		if strings.Contains(e, "?") {
			t.Errorf("unread counter in %q", e)
		}
	}
	m := methodByID["premium"]
	if got := l3Iface(m, &Tunnel{Index: 57}); got != "bhp57" {
		t.Errorf("premium interface = %q, want bhp57", got)
	}
}
