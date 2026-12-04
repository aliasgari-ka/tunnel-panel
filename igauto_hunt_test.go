package main

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Bug hunt 2026-12-04 (Instagram through usa-kharej): a repair cut short left a rejected
// candidate on the server, a repair that found nothing climbed again every ~12 minutes, twins
// acted beside their driver and showed no live reading, and twins' alerts came twice.

// igRouteFake: an agent whose Instagram route is held and changed by "route IG <via>".
type igRouteFake struct {
	mu  sync.Mutex
	ig  string
	ran []string
}

func (h *igRouteFake) Label() string { return "fake" }
func (h *igRouteFake) Run(ctx context.Context, script string, log func(string)) (string, error) {
	h.mu.Lock()
	h.ran = append(h.ran, script)
	if i := strings.Index(script, "igproxy 'route' 'IG' '"); i >= 0 {
		r := script[i+len("igproxy 'route' 'IG' '"):]
		h.ig = r[:strings.Index(r, "'")]
	}
	out := "ig=" + h.ig + " router=active redirect=ON sum=-\n__RC=0"
	h.mu.Unlock()
	for _, l := range strings.Split(out, "\n") {
		if log != nil {
			log(l)
		}
	}
	return out, nil
}
func (h *igRouteFake) WriteFile(string, []byte, os.FileMode) error { return nil }

func igHuntApp(t *testing.T, srvs ...*Server) *App {
	t.Helper()
	st0, err := LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st0, jobs: newJobs(), agents: newAgentHub()}
	_ = a.store.Update(func(st *State) error { st.Servers = append(st.Servers, srvs...); return nil })
	return a
}

// A repair that kept no candidate puts the old route back even when its own context has run out.
func TestIgAutoRestoreAfterCut(t *testing.T) {
	srv := &Server{ID: "us", Name: "usa-kharej", IPv4: "198.51.100.7", Role: "foreign", Igproxy: true}
	a := igHuntApp(t, srv)
	fake := &igRouteFake{ig: "proxy3"} // the candidate under test when the repair was cut
	a.hostFor = func(*Server) Host { return fake }
	a.igAutoRestore(srv, "warp6")
	if fake.ig != "warp6" {
		t.Fatalf("route left on %q, want warp6", fake.ig)
	}
	n := len(fake.ran)
	a.igForget(srv.ID)
	a.igAutoRestore(srv, "warp6") // already there: the router is not rebuilt again
	for _, sc := range fake.ran[n:] {
		if strings.Contains(sc, "'route'") {
			t.Error("route set again while already on it")
		}
	}
}

func TestIgAutoFixPause(t *testing.T) {
	for _, c := range []struct {
		n    int
		want time.Duration
	}{{0, 30 * time.Minute}, {1, 30 * time.Minute}, {2, time.Hour}, {3, 2 * time.Hour}, {5, 6 * time.Hour}, {50, 6 * time.Hour}} {
		if got := igAutoFixPause(c.n); got != c.want {
			t.Errorf("fails %d: %s, want %s", c.n, got, c.want)
		}
	}
}

// A check started from a twin's card acts on the driver (one busy guard per machine).
func TestIgDriverOf(t *testing.T) {
	drv := &Server{ID: "d", IPv4: "198.51.100.8", Igproxy: true}
	tw := &Server{ID: "t", IPv4: "198.51.100.8", Owner: "arshad", Igproxy: true}
	solo := &Server{ID: "s", IPv4: "198.51.100.9", Igproxy: true}
	a := igHuntApp(t, tw, drv, solo)
	if got := a.igDriverOf(a.store.Server("t")); got.ID != "d" {
		t.Errorf("twin maps to %s, want d", got.ID)
	}
	if got := a.igDriverOf(a.store.Server("d")); got.ID != "d" {
		t.Errorf("driver maps to %s", got.ID)
	}
	if got := a.igDriverOf(a.store.Server("s")); got.ID != "s" {
		t.Errorf("solo maps to %s", got.ID)
	}
}

// The twin's card shows the driver's live Instagram reading.
func TestIgTwinSyncLive(t *testing.T) {
	drv := &Server{ID: "d2", IPv4: "198.51.100.10", Igproxy: true}
	tw := &Server{ID: "t2", IPv4: "198.51.100.10", Owner: "arshad", Igproxy: true}
	a := igHuntApp(t, drv, tw)
	igAutoMem.Lock()
	igAutoMem.live["d2"] = &igAutoLive{CC: "US", Mus: "ok", At: time.Now()}
	delete(igAutoMem.live, "t2")
	igAutoMem.Unlock()
	a.igTwinSync()
	if cc, ok := igLiveCC("t2"); !ok || cc != "US" {
		t.Errorf("twin live cc %q %v, want US", cc, ok)
	}
	igAutoMem.Lock()
	if igAutoMem.live["t2"] == igAutoMem.live["d2"] {
		t.Error("live reading shared, not copied")
	}
	delete(igAutoMem.live, "d2")
	delete(igAutoMem.live, "t2")
	igAutoMem.Unlock()
}
