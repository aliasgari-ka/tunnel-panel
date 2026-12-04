package main

import (
	"strings"
	"testing"
)

// The bp_reverse preset must change the foreign side's pool: BackPack reads only the values,
// and a pool of 8 made every new user connection wait on a busy stealth tunnel.
func TestBackpackReversePresetPool(t *testing.T) {
	cases := []struct {
		preset, tr, pool, aggressive string
	}{
		{"turbo", "stealth", "32", "true"},
		{"aggressive", "stealth", "64", "true"},
		{"balance", "stealth", "8", "false"},
		{"throughput", "tcp", "32", "true"},
		{"turbo", "wsmux", "8", "false"},
		{"aggressive", "tcpmux", "16", "true"},
	}
	for i, k := range cases {
		tn := &Tunnel{ID: "tp" + string(rune('a'+i)), Name: "us", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 3 + i,
			Options: map[string]map[string]string{"bp_reverse": {"preset": k.preset, "transport": k.tr}}}
		s, c := bpMultiConfs(t, methodBackpackReverse, tn)
		mustHave(t, k.preset+"/"+k.tr+" foreign", c, "[client]", "connection_pool = "+k.pool, "aggressive_pool = "+k.aggressive,
			`preset = "`+k.preset+`"`, "retry_interval = 3")
		if strings.Count(c, "connection_pool") != 1 || strings.Contains(s, "connection_pool") || strings.Contains(s, "aggressive_pool") {
			t.Errorf("%s/%s: pool keys belong once, on the foreign side:\n%s\n%s", k.preset, k.tr, s, c)
		}
	}
}

// A pinned tunnel port that is one of the tunnel's own users' ports made BackPack bind one
// port twice; it is refused by name now, and a free one still passes.
func TestTunnelPortNotOwnUsersPort(t *testing.T) {
	st := &State{}
	for _, mid := range []string{"bp_reverse", "bp_multi", "bp_pckfec", "bp2_reverse"} {
		tn := &Tunnel{ID: "t1", Name: "x", ServerID: "ir", Family: "v4", Ports: "443,8443=2053", Index: 7, Selected: mid,
			Options: map[string]map[string]string{mid: {"tunnel_port": "443"}}}
		if err := portClash(st, tn, mid); err == nil || !strings.Contains(err.Error(), "own users' ports") {
			t.Errorf("%s: tunnel port 443 = users' port 443 was accepted (%v)", mid, err)
		}
		tn.Options[mid]["tunnel_port"] = "8443"
		if err := portClash(st, tn, mid); err == nil {
			t.Errorf("%s: tunnel port 8443 = users' port 8443 was accepted", mid)
		}
		tn.Options[mid]["tunnel_port"] = "2053" // the foreign side's port of a mapping: free on Iran
		if err := portClash(st, tn, mid); err != nil {
			t.Errorf("%s: %v", mid, err)
		}
		tn.Options[mid]["tunnel_port"] = ""
		if err := portClash(st, tn, mid); err != nil {
			t.Errorf("%s automatic port: %v", mid, err)
		}
	}
}

// BackPack's own failure lines are named, and "+443" is not a port.
func TestBackpackLinesAndPlusPort(t *testing.T) {
	for line, code := range map[string]string{
		"tunnel port 0.0.0.0:41000: something else is listening":          "port_in_use",
		"forwarded port :47852: something else on THIS server is already listening there.": "port_in_use",
		"pck: another process may still own this tunnel's firewall rules": "pck_owner",
		"13-Nov 00:46:53 [ERROR] failed to receive control channel response: failed to read message length from net.Conn: timeout": "dial_timeout",
	} {
		got := ""
		if p := dcMatch("bp2_rpck", line); p != nil {
			got = p.Code
		}
		if got != code {
			t.Errorf("%q: code %q, want %q", line, got, code)
		}
	}
	if err := validateOptions(map[string]map[string]string{"bp_reverse": {"tunnel_port": "+443"}}); err == nil {
		t.Error("+443 accepted as a tunnel port")
	}
	if err := validateOptions(map[string]map[string]string{"bp_reverse": {"tunnel_port": "443"}}); err != nil {
		t.Error(err)
	}
}

// v2 reverse with the pck transport is the same tunnel as v2 reverse TCP + PCK: same warm-up.
func TestBP2ReversePckWarmup(t *testing.T) {
	tn := &Tunnel{Options: map[string]map[string]string{"bp2_reverse": {"transport": "pck"}}}
	if w := methodWarmup(methodBackpack2Reverse, tn); w != methodBackpack2RPck.Warmup || w == 0 {
		t.Errorf("warm-up %d, want %d", w, methodBackpack2RPck.Warmup)
	}
	if w := methodWarmup(methodBackpack2Reverse, &Tunnel{}); w != 0 {
		t.Errorf("stealth: warm-up %d", w)
	}
	if w := methodWarmup(methodBackpack2RPck, &Tunnel{}); w != 45 {
		t.Errorf("rpck: %d", w)
	}
}

// An IPv4-only transport or carrier set on the tunnel is the IPv4 path's: the same method's
// IPv6 standby path builds on the default, the IPv4 one keeps the choice.
func TestV4OnlyOptionNotOnV6Path(t *testing.T) {
	srv := &Server{ID: "ir", IPv4: "192.0.2.10", IPv6: "2001:db8::10"}
	fsrv := &Server{ID: "kh", IPv4: "198.51.100.20", IPv6: "2001:db8::20", Role: "foreign"}
	for _, c := range [][3]string{{"bp_reverse", "transport", "pck"}, {"bp_reverse", "transport", "xdi"}, {"bp_l3", "carrier", "sni"}, {"bp2_reverse", "transport", "pck"}} {
		tn := &Tunnel{ID: "t1", Name: "x", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 2,
			Options: map[string]map[string]string{c[0]: {c[1]: c[2]}}}
		m := methodByID[c[0]]
		p6 := pathTunnel(tn, HSPath{Method: c[0], Family: "v6", Index: 5})
		if _, _, err := buildPlans(m, p6, srv, fsrv, Settings{}); err != nil {
			t.Errorf("%s %s=%s: the v6 path doesn't build: %v", c[0], c[1], c[2], err)
		}
		p4 := pathTunnel(tn, HSPath{Method: c[0], Family: "v4", Index: 6})
		if p4.Options[c[0]][c[1]] != c[2] || tn.Options[c[0]][c[1]] != c[2] {
			t.Errorf("%s: the v4 path lost %s=%s", c[0], c[1], c[2])
		}
	}
}
