package main

import (
	"strings"
	"testing"
)

func premTuneApp(t *testing.T, tn *Tunnel) (*App, *Tunnel) {
	t.Helper()
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	_ = st.Update(func(s *State) error {
		s.Servers = []*Server{{ID: "i", IPv4: "192.0.2.1"}, {ID: "k", IPv4: "192.0.2.2", Role: "foreign"}}
		s.Tunnels = []*Tunnel{tn}
		return nil
	})
	return &App{store: st, jobs: newJobs(), benchRes: map[string][]BenchResult{}}, st.Tunnel(tn.ID)
}

// The automatic carrier switch stores the new carrier on the path. On the tunnel's own
// (first) path an Apply dropped it, and the path went back to the carrier the route drops.
func TestHSPlanKeepsChosenPathOpts(t *testing.T) {
	a, tn := premTuneApp(t, &Tunnel{ID: "x", ServerID: "i", ForeignID: "k", Family: "v4", Ports: "443", Index: 3, HotStandby: true,
		Paths: []HSPath{{Method: "premium", Family: "v4", Index: 3, Opts: map[string]string{"profile": "icmp"}}}})
	paths := a.hsPlan(tn, "premium", "v4")
	if len(paths) == 0 || paths[0].Method != "premium" || paths[0].Opts["profile"] != "icmp" {
		t.Fatalf("the chosen path lost its carrier: %+v", paths[0])
	}
	if got := pathTunnel(tn, paths[0]).Options["premium"]["profile"]; got != "icmp" {
		t.Errorf("built with carrier %q, want icmp", got)
	}
}

// A benchmark that found Premium working only as a port forwarder (mode tcpmux) must not turn
// the ipx standby path of a port-range tunnel into one: its REDIRECT rule ("--dport
// 2000-2010") is refused by iptables and the selector chain stays empty.
func TestHSPlanRouteOptsKeepL3(t *testing.T) {
	for ports, wantMode := range map[string]string{"2000-2010": "", "443,8443": "tcpmux"} {
		a, tn := premTuneApp(t, &Tunnel{ID: "x", ServerID: "i", ForeignID: "k", Family: "v4", Ports: ports, Index: 3, HotStandby: true})
		a.benchRes[benchKey("i", "k", "v4")] = []BenchResult{{Method: "premium", OK: true, Score: 5, Opts: map[string]string{"mode": "tcpmux"}}}
		found := false
		for _, p := range a.hsPlan(tn, "gre", "v4") {
			if p.Method != "premium" {
				continue
			}
			found = true
			if p.Opts["mode"] != wantMode {
				t.Errorf("ports %s: Premium path mode %q, want %q", ports, p.Opts["mode"], wantMode)
			}
			if wantMode == "" && !benchIsL3(methodPremium, pathTunnel(tn, p).Options["premium"]) {
				t.Errorf("ports %s: the path became a forwarder", ports)
			}
		}
		if !found {
			t.Errorf("ports %s: no Premium path planned", ports)
		}
	}
}

// An IPX carrier set by hand keeps ipx: the benchmark's "mode tcpmux" left it unused.
func TestRouteOptsKeepsHandCarrierMode(t *testing.T) {
	a, tn := premTuneApp(t, &Tunnel{ID: "x", ServerID: "i", ForeignID: "k", Family: "v4", Ports: "443", Index: 3,
		Options: map[string]map[string]string{"premium": {"profile": "icmp"}}, OptsManual: map[string][]string{"premium": {"profile"}}})
	a.benchRes[benchKey("i", "k", "v4")] = []BenchResult{{Method: "premium", OK: true, Opts: map[string]string{"mode": "tcpmux"}}}
	if ro := a.routeOpts(tn, "premium", "v4"); ro["mode"] != "" {
		t.Errorf("route options %v override the hand-set carrier's mode", ro)
	}
	_ = a.store.Update(func(*State) error { tn.OptsManual = nil; return nil })
	if ro := a.routeOpts(tn, "premium", "v4"); ro["mode"] != "tcpmux" {
		t.Errorf("without a hand-set carrier the route's mode applies: %v", ro)
	}
}

// The cause finder names the licence lines the apply check names, and tells the vendor's
// failing licence service from a refused licence.
func TestDCPremiumLicenceLines(t *testing.T) {
	for line, code := range map[string]string{
		"[ERROR] License status is unknown":                 "license",
		"[ERROR] Unknown license status":                    "license",
		"[ERROR] License issue detected":                    "license",
		"[ERROR] License IP mismatch":                       "license",
		"[ERROR] License rejected":                          "license",
		"[ERROR] License server returned failure":           "license_server",
		"[ERROR] License verification API failed":           "license_server",
		"[INFO] starting 4 workers with channel size 10000": "",
	} {
		got := ""
		if p := dcMatch("premium", line); p != nil {
			got = p.Code
		}
		if got != code {
			t.Errorf("%q: code %q, want %q", line, got, code)
		}
	}
}

// The ipx core's receive ring: the default profile maps 128 MB per core on both servers,
// standby paths included; the small one is written on both sides. Other modes have no ring.
func TestPremiumIpxSmallRing(t *testing.T) {
	srv := &Server{ID: "ir", IPv4: "192.0.2.1"}
	fsrv := &Server{ID: "kh", IPv4: "198.51.100.2"}
	toml := func(p SidePlan) string {
		for path, f := range p.Files {
			if strings.HasSuffix(path, ".toml") {
				return string(f.Content)
			}
		}
		return ""
	}
	tn := &Tunnel{ID: "t1", Name: "t", Family: "v4", Ports: "443", Index: 3, Secrets: map[string]string{}}
	ir, kh, err := buildPlans(methodPremium, tn, srv, fsrv, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	for side, p := range map[string]SidePlan{"iran": ir, "foreign": kh} {
		c := toml(p)
		i := strings.Index(c, "[tuning]")
		if i < 0 || !strings.Contains(c[i:], "\ntpacket_profile = \"low_latency\"\n") {
			t.Errorf("%s: no small ring in [tuning]:\n%s", side, c)
		}
	}
	tn.Options = map[string]map[string]string{"premium": {"mode": "tcpmux"}}
	if ir, _, err = buildPlans(methodPremium, tn, srv, fsrv, Settings{}); err != nil || strings.Contains(toml(ir), "tpacket_profile") {
		t.Errorf("tcpmux has no packet ring: %v", err)
	}
}

// On an ARM server the panel's box64 is checked against GitHub once a day, not at every
// apply; the stamp is written only after the checksum matched.
func TestIpxEmuCheckDaily(t *testing.T) {
	s := ipxEmuCheck("ipx", "")
	skip := strings.Index(s, ".box64-tp-checked -mmin -1440")
	ask := strings.Index(s, "curl -fsSL")
	if skip < 0 || ask < 0 || skip > ask {
		t.Fatalf("the daily stamp must be read before GitHub is asked:\n%s", s)
	}
	if strings.Count(s, "touch /usr/local/bin/.box64-tp-checked") != 2 {
		t.Errorf("the stamp is written where the checksum matched (installed, or just downloaded):\n%s", s)
	}
	if !strings.Contains(s, "[ -x /usr/local/bin/box64 ] && [ -n \"$(find") {
		t.Error("no box64, no skip")
	}
}
