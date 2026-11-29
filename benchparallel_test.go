package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Benchmarks of routes with no server in common run at the same time; the same route twice,
// or a route sharing a server with a running one, is refused with a message saying why (the
// user's bug: while one route was measured, no other route's benchmark could start).
func TestBenchRoutesRunInParallel(t *testing.T) {
	gate := make(chan struct{})
	hold := func(_ context.Context, s string) (string, error, bool) {
		if strings.Contains(s, "probe bw") {
			<-gate // keeps each benchmark running until the test lets it go
		}
		return "", nil, false
	}
	hosts := map[string]*h2Host{}
	for _, id := range []string{"ir", "kh", "ir2", "kh2", "ir3"} {
		hosts[id] = &h2Host{name: id, fn: hold}
	}
	tn := &Tunnel{ID: "t1", Name: "one", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 1}
	a, st := h2App(t, tn, hosts["ir"], hosts["kh"])
	_ = st.Update(func(s *State) error {
		s.Servers = append(s.Servers, &Server{ID: "ir2", Name: "iran2", IPv4: "192.0.2.2"},
			&Server{ID: "kh2", Name: "foreign2", IPv4: "198.51.100.2", Role: "foreign"},
			&Server{ID: "ir3", Name: "iran3", IPv4: "192.0.2.3"})
		return nil
	})
	a.hostFor = func(s *Server) Host { return hosts[s.ID] }
	released := false
	release := func() {
		if !released {
			released = true
			close(gate)
		}
	}
	defer release()
	req := func(iran, foreign string) BenchRequest {
		return BenchRequest{IranID: iran, ForeignID: foreign, Family: "v4", Methods: []string{"gre"}, Seconds: 1}
	}

	j1, err := a.Bench(req("ir", "kh"))
	if err != nil {
		t.Fatal(err)
	}
	j2, err := a.Bench(req("ir2", "kh2"))
	if err != nil {
		t.Fatalf("a second route with no server in common was refused: %v", err)
	}
	if j1.snapshot().Status != "running" || j2.snapshot().Status != "running" {
		t.Fatalf("both should run: %s %s", j1.snapshot().Status, j2.snapshot().Status)
	}
	if n := len(a.activeBenches()); n != 2 {
		t.Errorf("active benchmarks: %d, want 2", n)
	}

	// the same route again: refused, it is being measured
	if _, err := a.Bench(req("ir", "kh")); !errors.Is(err, errBenchBusy) || !strings.Contains(err.Error(), "already being measured") {
		t.Errorf("same route twice: %v", err)
	}
	// its other family: refused too (the same two servers)
	v6 := req("ir", "kh")
	v6.Family = "v6"
	if _, err := a.Bench(v6); err == nil {
		t.Error("the same route's other family started beside it")
	}
	// a route sharing the Iran server with a running one: refused, naming the server and the run
	if _, err := a.Bench(req("ir", "kh2")); !errors.Is(err, errBenchBusy) || !strings.Contains(err.Error(), "iran is in another benchmark (iran → foreign)") {
		t.Errorf("shared Iran server: %v", err)
	}
	// and one sharing only the foreign server
	if _, err := a.Bench(req("ir3", "kh")); !errors.Is(err, errBenchBusy) || !strings.Contains(err.Error(), "foreign is in another benchmark (iran → foreign)") {
		t.Errorf("shared foreign server: %v", err)
	}
	// a busy refusal is not a failed run of that route
	if fs := a.benchFailList(); len(fs) != 0 {
		t.Errorf("busy refusals recorded as failures: %+v", fs)
	}
	// a fail-back check waits for a benchmark on its servers too
	if j, _ := a.jobs.startSlots("bench", "failback-check", benchSlots("ir", "kh")); j != nil {
		t.Error("a fail-back check took a server in a benchmark")
	}

	release()
	waitJob(t, j1)
	waitJob(t, j2)
	for _, j := range []*Job{j1, j2} {
		if s := j.snapshot(); s.Status != "ok" {
			t.Errorf("job %s ended %s: %s", j.ID, s.Status, strings.Join(s.Lines, "\n"))
		}
	}
	if rs := a.benchResults("ir2", "kh2", "v4"); len(rs) != 1 || !rs[0].OK {
		t.Errorf("second route's results: %+v", rs)
	}
	// both finished: their servers are free again
	j3, err := a.Bench(req("ir", "kh2"))
	if err != nil {
		t.Fatalf("after both finished: %v", err)
	}
	waitJob(t, j3)
	if h := a.jobs.slotHolder(benchSlots("ir", "kh2")); h != "" {
		t.Errorf("slot still held by %s", h)
	}
}

// A cancelled benchmark keeps its servers until it has torn its tunnel down, then frees them.
func TestBenchSlotsFreedAfterCancel(t *testing.T) {
	js := newJobs()
	j, _ := js.startSlots("bench", "bench", benchSlots("ir", ""))
	if j == nil {
		t.Fatal("not started")
	}
	if _, err := js.cancel(j.ID); err != nil {
		t.Fatal(err)
	}
	if h := js.slotHolder(benchSlots("ir2", "")); h != j.ID {
		t.Errorf("panel host freed before the teardown: %q", h)
	}
	js.done(j)
	if h := js.slotHolder(benchSlots("ir", "")); h != "" {
		t.Errorf("still held after done: %q", h)
	}
	if !strings.HasPrefix(benchSlots("x", "")[1], "bench@") {
		t.Error("slot names")
	}
}
