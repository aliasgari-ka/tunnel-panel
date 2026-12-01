package main

import (
	"strings"
	"testing"
	"time"
)

func TestTPKARMWhy(t *testing.T) {
	arm := &Server{Name: "NL1", Arch: "aarch64"}
	x86 := &Server{Name: "IRAN", Arch: "x86_64"}
	for _, c := range []struct {
		m         *Method
		srv, fsrv *Server
		host      string
		want      bool
	}{
		{methodByID["tpk"], x86, arm, "amd64", true},
		{methodByID["tpk_rev"], x86, arm, "amd64", true},
		{methodByID["tpk"], arm, x86, "amd64", true},
		{methodByID["tpk"], x86, &Server{Name: "y", Arch: "arm64"}, "amd64", true},
		{methodByID["tpk"], x86, x86, "amd64", false},
		{methodByID["tpk"], x86, &Server{Name: "unknown"}, "amd64", false},
		{methodByID["tpk"], x86, nil, "arm64", true}, // ends on an ARM panel host
		{methodByID["tpk"], x86, nil, "amd64", false},
		{methodByID["bp_reverse"], x86, arm, "amd64", false},
		{methodPremium, x86, arm, "amd64", false}, // the 2-core cost rule covers it, not this one
	} {
		why := tpkARMWhy(c.m, c.srv, c.fsrv, c.host)
		if (why != "") != c.want {
			t.Errorf("%s %v→%v host %s: %q, want left out %v", c.m.ID, c.srv, c.fsrv, c.host, why, c.want)
		}
		if why != "" && !strings.Contains(why, "emulator") {
			t.Errorf("reason %q doesn't say emulator", why)
		}
	}
}

// Nothing automatic adds the TP core where a side is ARM, whatever its size and whether or not
// cheaper paths worked; a running path and a hand choice stay.
func TestHSLeavesOutTPKOnARM(t *testing.T) {
	a, st := hsRemoveFixture(t)
	tun := st.Tunnel("aaaaaaaaaaaa")
	_ = st.Update(func(s *State) error {
		for _, sv := range s.Servers {
			if sv.ID == "kh1" {
				sv.Arch, sv.HW = "aarch64", &Hardware{Cores: 4} // big: the cost rule wouldn't fire
			}
			if sv.ID == "ir1" {
				sv.Arch = "x86_64"
			}
		}
		return nil
	})
	a.benchRes = map[string][]BenchResult{benchKey("ir1", "kh1", "v4"): {
		{Method: "tpk", OK: true, Score: 200}, {Method: "tpk_rev", OK: true, Score: 190}, // best on the bench, still not added
	}}
	for _, mid := range []string{"tpk", "tpk_rev"} {
		if a.hsCandidate(tun, methodByID[mid], "v4") {
			t.Errorf("%s on an ARM route is an automatic standby", mid)
		}
		if !a.hsCandidateBase(tun, methodByID[mid], "v4") {
			t.Errorf("%s: the base check (a hand choice) leaves it out", mid)
		}
	}
	for _, p := range a.hsPlan(tun, "gre", "v4") {
		if p.Method == "tpk" || p.Method == "tpk_rev" {
			t.Fatalf("hsPlan planned %s on an ARM route", p.Method)
		}
	}
	if _, add := a.hsPathDiff(tun); len(add) > 0 {
		for _, p := range add {
			if strings.HasPrefix(p.Method, "tpk") {
				t.Fatalf("Repair's path update would add %s", p.Method)
			}
		}
	}
	// the users' own choice: kept
	a.hsWantPath(tun, "tpk|v4", true)
	if !a.hsCandidate(tun, methodByID["tpk"], "v4") {
		t.Fatal("a TP path the user asked for is left out")
	}
	// the tunnel's own (chosen) method is always the first path
	if p := a.hsPlan(tun, "tpk_rev", "v4"); p[0].Method != "tpk_rev" {
		t.Fatalf("a hand-applied TP method is not the first path: %v", p)
	}
	a.hsWantPath(tun, "tpk|v4", false)
	// running already: kept, and Repair doesn't drop it
	_ = st.Update(func(*State) error {
		tun.Paths = append(tun.Paths, HSPath{Method: "tpk", Family: "v4", Index: 9})
		return nil
	})
	if !a.hsCandidate(tun, methodByID["tpk"], "v4") {
		t.Fatal("a running TP path is left out")
	}
	if drop, _ := a.hsPathDiff(tun); len(drop) != 0 {
		t.Fatalf("Repair's path update would drop %v", drop)
	}
	// both sides x86: back to normal
	_ = st.Update(func(s *State) error {
		tun.Paths = tun.Paths[:len(tun.Paths)-1]
		for _, sv := range s.Servers {
			if sv.ID == "kh1" {
				sv.Arch = "x86_64"
			}
		}
		return nil
	})
	if !a.hsCandidate(tun, methodByID["tpk"], "v4") {
		t.Fatal("TP left out on an x86 route")
	}
}

func TestFailoverSkipsTPKOnARM(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	_ = st.Update(func(s *State) error {
		s.Servers = []*Server{{ID: "i", IPv4: "192.0.2.1", Arch: "x86_64"}, {ID: "k", IPv4: "192.0.2.2", Role: "foreign", Arch: "aarch64"}}
		s.Tunnels = []*Tunnel{{ID: "x", ServerID: "i", ForeignID: "k", Family: "v4", Active: "gre", Ports: "443", Index: 3}}
		s.BenchHistory = []BenchRecord{{IranID: "i", ForeignID: "k", Family: "v4", Results: []BenchResult{
			{Method: "tpk", OK: true, Score: 300}, {Method: "tpk_rev", OK: true, Score: 250}, {Method: "frp", OK: true, Score: 90}}}}
		return nil
	})
	a := &App{store: st, jobs: newJobs()}
	c := a.failoverCandidates(st.Tunnel("x"))
	if len(c) == 0 || c[0] != (pathChoice{"frp", "v4"}) {
		t.Fatalf("failover order %v", c)
	}
	for _, p := range c {
		if strings.HasPrefix(p.method, "tpk") {
			t.Fatalf("failover tries %v on an ARM route", p)
		}
	}
	_ = st.Update(func(s *State) error { s.Servers[1].Arch = "x86_64"; return nil })
	if c := a.failoverCandidates(st.Tunnel("x")); c[0] != (pathChoice{"tpk", "v4"}) {
		t.Fatalf("x86 route: failover order %v", c)
	}
}

// The weekly benchmark (a plan without "Every method") leaves TP out on an ARM route and
// says why; "Every method" still measures it.
func TestBenchPlanTPKOnARM(t *testing.T) {
	st := &State{Servers: []*Server{{ID: "ir", Name: "iran", Arch: "x86_64"}, {ID: "kh", Name: "NL1", Arch: "aarch64"}}}
	p := benchPlanLocked(st, "ir", "kh", "v4", false)
	for _, mid := range []string{"tpk", "tpk_rev"} {
		if planHas(p, mid) {
			t.Errorf("weekly plan measures %s on an ARM route", mid)
		}
		if w := planWhy(p, mid); !strings.Contains(w, "emulator") || !strings.Contains(w, "NL1") {
			t.Errorf("%s: why = %q", mid, w)
		}
	}
	if !planHas(p, "bp_reverse") {
		t.Error("bp_reverse left out")
	}
	p = benchPlanLocked(st, "ir", "kh", "v4", true)
	if !planHas(p, "tpk") || !planHas(p, "tpk_rev") {
		t.Errorf("Every method skips TP: %v", p.Methods)
	}
}

// The resource read stores uname -m on the server (NL1 had no arch and read as x86).
func TestResReadStoresArch(t *testing.T) {
	if !strings.Contains(resRead, "uname -m") {
		t.Fatal("resRead doesn't print the arch")
	}
	out := "C 1 2 3 4 5 6 7 8 2\nM 2000000 1000000 0 0\nA aarch64\n"
	s := parseRes(out)
	if s.arch != "aarch64" {
		t.Fatalf("arch %q", s.arch)
	}
	a, st := hsRemoveFixture(t)
	hw := hwOf(s, time.Now())
	if hw == nil || hw.Arch != "aarch64" {
		t.Fatalf("hw %+v", hw)
	}
	a.saveHW(map[string]*Hardware{"kh1": hw}, time.Now())
	if got := st.Server("kh1").Arch; got != "aarch64" {
		t.Fatalf("server arch %q after a read", got)
	}
	// a read with the same size and arch later doesn't rewrite; an arch change does
	hw2 := *hw
	hw2.Arch = "x86_64"
	a.saveHW(map[string]*Hardware{"kh1": &hw2}, time.Now())
	if got := st.Server("kh1").Arch; got != "x86_64" {
		t.Fatalf("server arch %q after a changed read", got)
	}
}
