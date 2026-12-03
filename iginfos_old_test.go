package main

import (
	"context"
	"testing"
	"time"
)

// a host whose agent answers only after a while
type igSlowFake struct{ igFake }

func (h *igSlowFake) Run(ctx context.Context, script string, log func(string)) (string, error) {
	select {
	case <-time.After(2 * time.Second):
	case <-ctx.Done():
	}
	return h.igFake.Run(ctx, script, log)
}

// 2026-12-03: the IG Routing page waited for every server's agent each time its 20 s cache had
// run out. A cached info up to igInfoOld is now answered at once and read again behind.
func TestIgInfosOldAnswersAtOnce(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	app := &App{store: st, jobs: newJobs(), agents: newAgentHub()}
	slow := &igSlowFake{igFake{name: "slow"}}
	app.hostFor = func(*Server) Host { return slow }
	a := &Server{ID: "a", Name: "a", IPv4: "198.51.100.1", Igproxy: true}
	b := &Server{ID: "b", Name: "b", IPv4: "198.51.100.2", Igproxy: true}
	app.ig.mu.Lock()
	app.ig.m = map[string]igEntry{
		"a": {info: map[string]string{"state": "OK", "ig": "warp6"}, at: time.Now().Add(-time.Minute)}, // run out
		"b": {info: map[string]string{"state": "OK"}, at: time.Now()},                                  // fresh
	}
	app.ig.mu.Unlock()

	t0 := time.Now()
	res, behind := app.igInfosOld([]*Server{a, b}, false, igInfoOld)
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("the list waited %v for a server it had cached", d)
	}
	if res["a"]["ig"] != "warp6" || behind != 1 {
		t.Fatalf("a = %v, behind = %d; want the cached info and 1 read behind", res["a"], behind)
	}
	// the read behind fills the cache
	deadline := time.Now().Add(5 * time.Second)
	for {
		app.ig.mu.Lock()
		e := app.ig.m["a"]
		app.ig.mu.Unlock()
		if time.Since(e.at) < 3*time.Second {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the read behind never filled the cache")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, behind := app.igInfosOld([]*Server{a, b}, false, igInfoOld); behind != 0 {
		t.Fatalf("after the read: %d behind, want 0", behind)
	}

	// too old (or "fresh" asked): read and waited for, as before
	app.ig.mu.Lock()
	app.ig.m["a"] = igEntry{info: map[string]string{"state": "OK"}, at: time.Now().Add(-igInfoOld - time.Minute)}
	app.ig.mu.Unlock()
	t0 = time.Now()
	if _, behind := app.igInfosOld([]*Server{a}, false, igInfoOld); behind != 0 || time.Since(t0) < time.Second {
		t.Fatalf("a too old info: behind %d after %v, want a read that is waited for", behind, time.Since(t0))
	}
}
