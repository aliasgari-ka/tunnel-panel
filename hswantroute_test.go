package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A path chosen by hand (HSWant) that the route leaves out on the Routes page never runs —
// the route wins. The tunnel list names it (routeOff) so the card can say so, and a put back
// of such a path answers with that note instead of a silent "put back".
func TestHSWantRouteOff(t *testing.T) {
	a, st := hsRemoveFixture(t)
	tun := st.Tunnel("aaaaaaaaaaaa")
	_ = st.Update(func(s *State) error {
		tun.HSWant = []string{"tpk_rev|v4", "bp_pckturbo|v4", "wg|v4"}
		tun.HSOff = []string{"paqet|v4"}
		s.RouteSkip = map[string][]string{routeKey("ir1", "kh1"): {"tpk_rev|v4", "bp_pckturbo|v4", "paqet|v4"}}
		return nil
	})
	st.View(func(s *State) {
		got := hsWantRouteOffLocked(s, tun)
		// wg isn't off on the route; paqet is removed by hand (listed under removed paths)
		if strings.Join(got, ",") != "tpk_rev|v4,bp_pckturbo|v4" {
			t.Fatalf("routeOff = %v", got)
		}
	})

	// put back a removed path that the route leaves out: put back, with the note, no job
	j, err := a.hsRestorePath(tun, "paqet", "v4")
	if j != nil || err != errHSRouteOff {
		t.Fatalf("put back of a route-off path: job %v, err %v", j, err)
	}
	st.View(func(*State) {
		if contains(tun.HSOff, "paqet|v4") || !contains(tun.HSWant, "paqet|v4") {
			t.Fatalf("not put back: off %v want %v", tun.HSOff, tun.HSWant)
		}
	})

	// the API: /api/tunnels carries routeOff, /api/tunnels/hsrestore answers the note (200)
	s := &Server2{app: a, failures: map[string][]time.Time{}}
	w := httptest.NewRecorder()
	s.login(w, httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"boss","password":"password1"}`)))
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == "tp_session" {
			c = k
		}
	}
	mux := a.routes()
	call := func(method, path, body string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(c)
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	code, body := call("GET", "/api/tunnels", "")
	var list []struct {
		ID       string   `json:"id"`
		RouteOff []string `json:"routeOff"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil {
		t.Fatalf("/api/tunnels: %d %s", code, body)
	}
	for _, x := range list {
		if x.ID == "aaaaaaaaaaaa" && strings.Join(x.RouteOff, ",") != "tpk_rev|v4,bp_pckturbo|v4,paqet|v4" {
			t.Errorf("routeOff in the list = %v", x.RouteOff)
		}
		if x.ID == "bbbbbbbbbbbb" && len(x.RouteOff) != 0 {
			t.Errorf("a tunnel on another route got routeOff %v", x.RouteOff)
		}
	}
	_ = st.Update(func(*State) error { tun.HSOff = append(tun.HSOff, "tpk_rev|v4"); return nil })
	if code, body := call("POST", "/api/tunnels/hsrestore", `{"ID":"aaaaaaaaaaaa","Path":"tpk_rev|v4"}`); code != 200 || !strings.Contains(body, "switched off for this route") {
		t.Errorf("hsrestore of a route-off path: %d %s", code, body)
	}

	// switched on for the route: no longer listed
	a.setRouteSkip("ir1", "kh1", "tpk_rev", "v4", false)
	st.View(func(s *State) {
		if contains(hsWantRouteOffLocked(s, tun), "tpk_rev|v4") {
			t.Error("still listed after it was switched on for the route")
		}
	})
}
