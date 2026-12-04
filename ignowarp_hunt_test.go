package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Bug hunt 2026-12-04 (usa-kharej: Google pinned to proxy 9 and marked "WARP refuses signed-in
// users"): every path that could still put a marked Google on a WARP, and the twin add that
// wiped the pins and the mark.

func noWarpApp(t *testing.T) *App {
	t.Helper()
	st0, err := LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st0, jobs: newJobs(), agents: newAgentHub()}
	_ = a.store.Update(func(st *State) error {
		st.Servers = append(st.Servers, &Server{ID: "us", Name: "usa-kharej", IPv4: "159.0.0.75", Role: "foreign", Igproxy: true})
		return nil
	})
	return a
}

// "route ALL warp6" moves the marked Google too.
func TestIgNoWarpBadAll(t *testing.T) {
	a := noWarpApp(t)
	if a.igNoWarpBad("us", "ALL", "warp6") {
		t.Fatal("refused before any mark")
	}
	a.igAutoPut("us", "GOOGLE", func(s *IgAutoSvc) { s.NoWarp = true })
	if !a.igNoWarpBad("us", "ALL", "warp6") || !a.igNoWarpBad("us", "all", "warp") {
		t.Error("route ALL onto a WARP passes a marked Google")
	}
	if a.igNoWarpBad("us", "ALL", "proxy9") || a.igNoWarpBad("us", "ALL", "direct") {
		t.Error("route ALL onto a non-WARP exit refused")
	}
}

// Setting the mark forgets a WARP the ladder had picked or wants back.
func TestIgNoWarpClear(t *testing.T) {
	s := IgAutoSvc{Want: "direct", Cur: "warp6", Why: "x", Since: 5, Next: 9, Tries: 3}
	igNoWarpClear(&s)
	if s.Cur != "" || s.Tries != 0 || s.Next != 0 || s.Want != "direct" {
		t.Errorf("WARP Cur kept: %+v", s)
	}
	s = IgAutoSvc{Want: "warp6", Cur: "proxy9"}
	igNoWarpClear(&s)
	if s.Want != "" || s.Cur != "proxy9" {
		t.Errorf("WARP Want kept or proxy Cur dropped: %+v", s)
	}
}

// Every automatic move goes through igExSet: a WARP is refused there before the agent is asked.
func TestIgExSetRefusesMarkedWarp(t *testing.T) {
	a := noWarpApp(t)
	a.igAutoPut("us", "GOOGLE", func(s *IgAutoSvc) { s.NoWarp = true })
	srv := a.store.Server("us")
	for _, via := range []string{"warp6", "warp", "warp6+"} {
		if _, _, err := a.igExSet(context.Background(), srv, "GOOGLE", via); err == nil || !strings.Contains(err.Error(), "WARP refuses") {
			t.Errorf("%s: %v", via, err)
		}
	}
}

// A donor's users' route that is itself a WARP is no relay for a marked service.
func TestIgExRelayCandsMarked(t *testing.T) {
	us := &Server{ID: "us", IPv4: "1.0.0.1", Country: "US"}
	fi := &Server{ID: "fi", IPv4: "2.0.0.2", Country: "FI"}
	de := &Server{ID: "de", IPv4: "3.0.0.3", Country: "DE"}
	infs := map[string]map[string]string{"fi": {"google": "warp6"}, "de": {"google": "ipv6"}}
	port := func(c []igExCand, id string) []int {
		var out []int
		for _, x := range c {
			if x.D.ID == id {
				out = append(out, x.Port)
			}
		}
		return out
	}
	got := igExRelayCands(us, []*Server{fi, de}, infs, "GOOGLE", true)
	if p := port(got, "fi"); len(p) != 1 || p[0] != gemRelayPort+1 {
		t.Errorf("marked: fi offers %v, want its own IP only", p)
	}
	// a donor whose route is no WARP now may move to one later: its own IP only as well
	if p := port(got, "de"); len(p) != 1 || p[0] != gemRelayPort+1 {
		t.Errorf("marked: de offers %v, want its own IP only", p)
	}
	if p := port(igExRelayCands(us, []*Server{fi}, infs, "GOOGLE", false), "fi"); len(p) != 2 {
		t.Errorf("unmarked: fi offers %v, want both", p)
	}
}

// Adding the second entry of a machine keeps the first one's pins and mark, whichever drives.
func TestIgTwinAdoptKeepsPins(t *testing.T) {
	for _, newOwner := range []string{"arshad", ""} { // a user's entry (twin) and the admin's (new driver)
		st := &State{Servers: []*Server{
			{ID: "old", IPv4: "159.0.0.75", Owner: "x", Igproxy: true},
			{ID: "new", IPv4: "159.0.0.75", Owner: newOwner},
		}}
		if newOwner == "arshad" {
			st.Servers[0].Owner = ""
		}
		st.IgAuto = map[string]map[string]*IgAutoSvc{"old": {
			"GOOGLE": {Pin: "proxy9", NoWarp: true, Want: "proxy9"},
			"YTM":    {Pin: "warp6"},
		}}
		st.WarpPool = map[string]*WarpPool{"old": {Off: true}}
		if !igTwinAdopt(st, "new") {
			t.Fatal("the machine is on the page already")
		}
		st.Servers[1].Igproxy = true
		igTwinCopy(st)
		for _, id := range []string{"old", "new"} {
			g := st.IgAuto[id]["GOOGLE"]
			if g == nil || g.Pin != "proxy9" || !g.NoWarp || st.IgAuto[id]["YTM"].Pin != "warp6" || st.WarpPool[id] == nil || !st.WarpPool[id].Off {
				t.Errorf("owner %q: %s lost its records: %+v", newOwner, id, g)
			}
		}
		if st.IgAuto["new"]["GOOGLE"] == st.IgAuto["old"]["GOOGLE"] {
			t.Error("records shared, not copied")
		}
	}
	st := &State{Servers: []*Server{{ID: "solo", IPv4: "9.9.9.9"}, {ID: "other", IPv4: "8.8.8.8", Igproxy: true}}}
	if igTwinAdopt(st, "solo") {
		t.Error("another machine counted as a twin")
	}
}

// The route action (one server, or all of them, svc GOOGLE or ALL) refuses a WARP for a marked Google.
func TestIgActionRouteNoWarp(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	pw, _ := bcrypt.GenerateFromPassword([]byte("password1"), bcrypt.MinCost)
	_ = st.Update(func(s *State) error {
		s.Users = []User{{Username: "boss", Hash: string(pw)}}
		s.Servers = []*Server{{ID: "a1", Name: "usa-kharej", IPv4: "198.51.100.1", Role: "foreign", Igproxy: true}}
		return nil
	})
	app := &App{store: st, jobs: newJobs(), agents: newAgentHub()}
	fake := &igFake{name: "a1"}
	app.hostFor = func(s *Server) Host { return fake }
	s := &Server2{app: app, failures: map[string][]time.Time{}}
	w := httptest.NewRecorder()
	s.login(w, httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"boss","password":"password1"}`)))
	var ck *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == "tp_session" {
			ck = k
		}
	}
	if ck == nil {
		t.Fatal("no session")
	}
	call := func(body string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/igproxy/action", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(ck)
		s.igAction(w, r)
		return w.Code
	}
	app.igAutoPut("a1", "GOOGLE", func(x *IgAutoSvc) { x.NoWarp = true })
	for _, b := range []string{
		`{"srv":"a1","action":"route","svc":"GOOGLE","via":"warp6"}`,
		`{"srv":"a1","action":"route","svc":"ALL","via":"warp"}`,
		`{"srv":"all","action":"route","svc":"ALL","via":"warp6","view":""}`,
	} {
		if c := call(b); c != 400 {
			t.Errorf("%s: %d, want 400", b, c)
		}
	}
	if c := call(`{"srv":"a1","action":"route","svc":"GOOGLE","via":"proxy9"}`); c != 200 {
		t.Errorf("route GOOGLE proxy9: %d, want 200", c)
	}
	n := fake.count()
	for i := 0; i < 50 && n == 0; i++ {
		time.Sleep(50 * time.Millisecond)
		n = fake.count()
	}
	fake.mu.Lock()
	ran := append([]string{}, fake.ran...)
	fake.mu.Unlock()
	for _, sc := range ran {
		if strings.Contains(sc, "warp") && strings.Contains(sc, "route") {
			t.Errorf("a WARP route reached the agent: %q", clipTo(sc, 120))
		}
	}
}
