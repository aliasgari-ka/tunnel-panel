package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The saved runs are one list for all routes. With many routes in use the daily runs pushed a
// route's weekly run of every method (and a quiet route's only run) out of it within days: the
// route then looked never fully measured, so every method was measured again each interval
// instead of weekly, and after a restart a quiet route had no results at all.
func TestBenchHistoryKeepsEachRoutesNewestAndFullRun(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	_ = st.Update(func(s *State) error {
		s.Servers = []*Server{{ID: "ir", IPv4: "192.0.2.1"}, {ID: "k1", IPv4: "198.51.100.1", Role: "foreign"}, {ID: "quiet", IPv4: "198.51.100.9", Role: "foreign"}}
		s.Tunnels = []*Tunnel{{ID: "a", ServerID: "ir", ForeignID: "k1", Family: "v4", Active: "gre"}}
		return nil
	})
	a := &App{store: st}
	ok := []BenchResult{{Method: "gre", OK: true, DownMbps: 10}}
	a.recordBench(BenchRequest{IranID: "ir", ForeignID: "quiet", Family: "v4"}, ok, true) // measured once by hand
	a.recordBench(BenchRequest{IranID: "ir", ForeignID: "k1", Family: "v4"}, ok, true)    // the weekly run of every method
	for i := 0; i < benchHistoryMax+30; i++ {                                             // then the daily runs of this and other routes
		f := "k1"
		if i%3 != 0 {
			f = "other" + string(rune('a'+i%7))
		}
		a.recordBench(BenchRequest{IranID: "ir", ForeignID: f, Family: "v4"}, ok, false)
	}
	n := 0
	st.View(func(s *State) { n = len(s.BenchHistory) })
	if n > benchHistoryMax {
		t.Errorf("history holds %d runs, want at most %d", n, benchHistoryMax)
	}
	for _, u := range a.routesInUse() {
		if u.lastFull == 0 {
			t.Errorf("route %v: its run of every method was dropped from the history", u.benchRoute)
		}
		if _, full := u.next(24 * time.Hour); full {
			t.Errorf("route %v: every method is due again right after a full run", u.benchRoute)
		}
	}
	if len(a.dueRoutes(24*time.Hour)) != 0 {
		t.Errorf("due right after its runs: %v", a.dueRoutes(24*time.Hour))
	}
	if len(a.benchResults("ir", "quiet", "v4")) == 0 {
		t.Error("a quiet route lost its only results")
	}
}

// A run of every method leaves some methods out for a reason of the moment (a tunnel runs
// Golden-GRE there, an opt-in method, TP on an ARM route). Only "left out on this route" kept
// its earlier result; the others were saved as "skipped" over a real measurement, so the
// weekly automatic run wiped the result of the very method the users were on.
func TestBenchLeftOutKeepsEarlierResult(t *testing.T) {
	earlier := []BenchResult{{Method: "golden", OK: true, DownMbps: 46, At: 100}, {Method: "bp2_pck", Error: "no traffic passes", At: 200},
		{Method: "wg", Skipped: true, Error: "excluded on this route"}}
	for mid, why := range map[string]string{"golden": `tunnel "x" runs Golden-GRE on this route: a test copy would take its DNS packets`, "bp2_pck": benchOptIn, "wg": benchRouteOff} {
		r, kept := benchLeftOut(BenchResult{Method: mid, At: 999}, why, earlier, 50)
		switch mid {
		case "wg": // nothing real to keep
			if kept || !r.Skipped || r.Error != "excluded on this route" {
				t.Errorf("%s: %+v kept=%v", mid, r, kept)
			}
		default:
			if !kept || r.Skipped || r.At == 999 || r.At == 0 {
				t.Errorf("%s: its earlier result was replaced: %+v kept=%v", mid, r, kept)
			}
		}
	}
	if r, kept := benchLeftOut(BenchResult{Method: "tpk", At: 999}, "why", nil, 0); kept || !r.Skipped || r.Error != "why" {
		t.Errorf("never measured: %+v", r)
	}
}

// A saved run says when it began: the page marks a result as carried from an earlier run by
// that, not by "older than 5 minutes" (a run of every method takes longer than that itself).
func TestBenchRecordStart(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	a := &App{store: st}
	a.recordBench(BenchRequest{IranID: "ir", ForeignID: "k1", Family: "v4", started: 1234}, []BenchResult{{Method: "gre", OK: true, At: 1300}}, true)
	var rec BenchRecord
	st.View(func(s *State) { rec = s.BenchHistory[0] })
	if rec.Start != 1234 || rec.At < rec.Start {
		t.Fatalf("start %d at %d", rec.Start, rec.At)
	}
}

// A route where only Golden-GRE runs has nothing the daily automatic run can measure. That is
// not a failed benchmark: saved as one, the page showed a healthy route as failed, every day.
func TestBenchNothingToMeasureIsNotAFailure(t *testing.T) {
	ir, kh := &h2Host{name: "ir"}, &h2Host{name: "kh"}
	tn := &Tunnel{ID: "t1", Name: "one", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 1, Active: "golden", Selected: "golden"}
	a, _ := h2App(t, tn, ir, kh)
	_, err := a.Bench(BenchRequest{IranID: "ir", ForeignID: "kh", Family: "v4", Running: true, Seconds: 3, MaxMB: autoBenchMB, Auto: true})
	if err == nil || !errors.Is(err, errBenchNothing) || !strings.Contains(err.Error(), "Golden-GRE") {
		t.Fatalf("err: %v", err)
	}
	if fl := a.benchFailList(); len(fl) != 0 {
		t.Errorf("listed as a failed benchmark: %+v", fl)
	}
	// a real failure is still kept
	if _, err := a.Bench(BenchRequest{IranID: "ir", ForeignID: "kh", Family: "v4", Methods: []string{"no-such-method"}}); err == nil || len(a.benchFailList()) != 1 {
		t.Errorf("a run that can't start: err %v, fails %+v", err, a.benchFailList())
	}
}

// "Clear history" while a benchmark runs: the run held the route's earlier results to carry
// over and wrote them back (into memory and the new history) when it finished. The failed
// attempts go with the history too.
func TestBenchClearDuringRunStaysCleared(t *testing.T) {
	gate := make(chan struct{})
	ir, kh := &h2Host{name: "ir"}, &h2Host{name: "kh"}
	ir.fn = func(_ context.Context, s string) (string, error, bool) {
		if strings.Contains(s, "probe bw") {
			<-gate
		}
		return "", nil, false
	}
	tn := &Tunnel{ID: "t1", Name: "one", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 1}
	a, st := h2App(t, tn, ir, kh)
	old := []BenchResult{{Method: "wg", OK: true, DownMbps: 99, UpMbps: 99, Mbps: 99, Score: 199, At: 1000}}
	a.recordBench(BenchRequest{IranID: "ir", ForeignID: "kh", Family: "v4"}, old, true)
	a.setBench("ir", "kh", "v4", old)
	a.benchFailed(BenchRequest{IranID: "ir", ForeignID: "other", Family: "v4"}, "unreachable")
	j, err := a.Bench(BenchRequest{IranID: "ir", ForeignID: "kh", Family: "v4", Methods: []string{"gre"}})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	a.benchClear() // POST /api/bench/history {Clear:true}
	if len(a.benchFailList()) != 0 {
		t.Error("the failed attempts stayed after Clear history")
	}
	close(gate)
	waitJob(t, j)
	for _, r := range a.benchResults("ir", "kh", "v4") {
		if r.Method == "wg" {
			t.Errorf("the cleared result is back after the run: %+v", r)
		}
	}
	st.View(func(s *State) {
		for _, h := range s.BenchHistory {
			for _, r := range h.Results {
				if r.Method == "wg" {
					t.Errorf("the cleared result is back in the history: %+v", r)
				}
				// the saved run says when it began: its own results are not older than that
				if h.Start == 0 || r.At < h.Start || h.At < h.Start {
					t.Errorf("%s measured at %d, the run began %d and ended %d", r.Method, r.At, h.Start, h.At)
				}
			}
		}
	})
}

// A route that passes only a few protocols: the automatic run of every method measured the
// same 18 dead methods each week (half an hour, hundreds of MB). After benchGiveUp failed
// measurements in a row with nothing passing, it leaves a method out — for a month, and never
// one that worked, was only skipped, or failed for another reason.
func TestBenchGivesUpOnMethodsThatNeverPass(t *testing.T) {
	now := time.Now().Unix()
	dead := "deployed, but no traffic passes the tunnel"
	for name, c := range map[string]struct {
		r    BenchResult
		want bool
	}{
		"failed every time":       {BenchResult{Method: "wg", Error: dead, Fails: benchGiveUp, At: now - 3600}, true},
		"failed twice":            {BenchResult{Method: "wg", Error: dead, Fails: benchGiveUp - 1, At: now - 3600}, false},
		"works":                   {BenchResult{Method: "wg", OK: true, Fails: 0, At: now}, false},
		"only skipped":            {BenchResult{Method: "wg", Skipped: true, Error: dead, Fails: 9, At: now}, false},
		"a start error":           {BenchResult{Method: "wg", Error: "install failed: apt", Fails: 9, At: now}, false},
		"a month on: tried again": {BenchResult{Method: "wg", Error: dead, Fails: 9, At: now - int64(benchGiveUpRetry.Seconds()) - 60}, false},
	} {
		if got := benchGivenUp(c.r, now); got != c.want {
			t.Errorf("%s: given up = %v, want %v", name, got, c.want)
		}
	}
	// the count: one more than before; a result saved before the count was kept takes it from the saved runs
	earlier := []BenchResult{{Method: "wg", Error: dead, Fails: 2}, {Method: "gre", Error: dead}, {Method: "frp", OK: true}, {Method: "icmp", Skipped: true, Error: "x"}}
	streak := map[string]int{"gre": 3, "frp": 5}
	for mid, want := range map[string]int{"wg": 2, "gre": 3, "frp": 0, "icmp": 0, "new": 0} {
		if got := benchFailsBefore(earlier, streak, mid); got != want {
			t.Errorf("fails before, %s: %d, want %d", mid, got, want)
		}
	}
	if got := benchFailsBefore([]BenchResult{{Method: "gre", Error: dead}}, nil, "gre"); got != 1 {
		t.Errorf("an old failed result with no saved runs counts once: %d", got)
	}
}

func TestBenchFailStreaksFromSavedRuns(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	bad := func(m string, at int64) BenchResult {
		return BenchResult{Method: m, Error: "no traffic passes", At: at}
	}
	_ = st.Update(func(s *State) error {
		s.BenchHistory = []BenchRecord{
			{IranID: "ir", ForeignID: "k", Family: "v4", At: 100, Results: []BenchResult{bad("wg", 90), {Method: "gre", OK: true, At: 91}, bad("frp", 92)}},
			{IranID: "ir", ForeignID: "k", Family: "v4", At: 200, Results: []BenchResult{bad("wg", 190), bad("gre", 191), bad("frp", 92)}}, // frp carried
			{IranID: "ir", ForeignID: "k", Family: "v6", At: 250, Results: []BenchResult{bad("wg", 240)}},                                  // another family
			{IranID: "ir", ForeignID: "k", Family: "v4", At: 300, Results: []BenchResult{bad("wg", 290), bad("gre", 191), bad("frp", 92), {Method: "icmp", Skipped: true}}},
		}
		return nil
	})
	got := (&App{store: st}).benchFailStreaks("ir", "k", "v4")
	if got["wg"] != 3 || got["gre"] != 1 || got["frp"] != 1 || got["icmp"] != 0 {
		t.Fatalf("streaks: %v", got)
	}
}

// A panel update waits for the running jobs to end. The automatic benchmark's runs follow one
// another (each up to half an hour), so the update never got its turn: while one waits, no
// automatic run starts, and a running one ends after the method it is measuring.
func TestAutoBenchMakesWayForPanelUpdate(t *testing.T) {
	gate := make(chan struct{})
	ir, kh := &h2Host{name: "ir"}, &h2Host{name: "kh"}
	ir.fn = func(_ context.Context, s string) (string, error, bool) {
		if strings.Contains(s, "probe bw") {
			<-gate
		}
		return "", nil, false
	}
	tn := &Tunnel{ID: "t1", Name: "one", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 1, Active: "gre", Selected: "gre"}
	a, st := h2App(t, tn, ir, kh)
	defer updWaiting.Store(false)

	// 1. no new automatic run
	updWaiting.Store(true)
	if len(a.dueRoutes(24*time.Hour)) == 0 {
		t.Fatal("setup: the route should be due")
	}
	a.autoBenchRound()
	if n := a.jobs.runningCount(); n != 0 || len(a.benchFailList()) != 0 {
		t.Fatalf("an automatic run started while an update waits: %d job(s), fails %v", n, a.benchFailList())
	}
	// 2. a running automatic run stops after the method it is on; a hand-started one goes on
	for _, auto := range []bool{true, false} {
		updWaiting.Store(false)
		gate = make(chan struct{})
		_ = st.Update(func(s *State) error { s.BenchHistory = nil; return nil })
		a.setBench("ir", "kh", "v4", nil)
		j, err := a.Bench(BenchRequest{IranID: "ir", ForeignID: "kh", Family: "v4", Methods: []string{"gre", "wg"}, Auto: auto})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond) // the first method is being measured
		updWaiting.Store(true)
		close(gate)
		waitJob(t, j)
		n := len(a.benchResults("ir", "kh", "v4"))
		if auto && n != 1 {
			t.Errorf("automatic run: %d methods measured, want 1 (then way for the update)", n)
		}
		if !auto && n != 2 {
			t.Errorf("run started by hand: %d methods measured, want both", n)
		}
	}
}
