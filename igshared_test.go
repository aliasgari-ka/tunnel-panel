package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// An account that lists a machine the admin also lists (Arshad's "nl" = هلند1) sees its IG
// Routing read-only: every change answers 403; its own machines and the admin stay as before.
func TestIgSharedMachineReadOnly(t *testing.T) {
	dataDir = t.TempDir()
	st, _ := LoadStore(dataDir)
	h, _ := bcrypt.GenerateFromPassword([]byte("password1"), bcrypt.MinCost)
	_ = st.Update(func(s *State) error {
		s.Users = []User{{Username: "boss", Hash: string(h)}, {Username: "arshad", Hash: string(h), Role: roleUser}}
		s.Servers = []*Server{
			{ID: "a-nl", Name: "هلند1", IPv4: "192.0.2.10", Role: "foreign", Igproxy: true},
			{ID: "u-nl", Name: "nl", IPv4: "192.0.2.10", Role: "foreign", Owner: "arshad", Igproxy: true},
			// the same machine named only by its SSH host on one side
			{ID: "a-usa", Name: "usa-kharej", IPv4: "192.0.2.20", Role: "foreign", Igproxy: true},
			{ID: "u-usa", Name: "usa", SSHHost: "192.0.2.20", Role: "foreign", Owner: "arshad", Igproxy: true},
			{ID: "u-own", Name: "his own", IPv4: "198.51.100.30", Role: "foreign", Owner: "arshad", Igproxy: true},
		}
		return nil
	})
	app := &App{store: st, jobs: newJobs(), agents: newAgentHub()}
	app.ig.m = map[string]igEntry{}
	for _, id := range []string{"a-nl", "u-nl", "a-usa", "u-usa", "u-own"} {
		app.ig.m[id] = igEntry{info: map[string]string{"state": "OK"}, at: time.Now()}
	}
	s := &Server2{app: app, failures: map[string][]time.Time{}}
	cookie := func(u string) *http.Cookie {
		w := httptest.NewRecorder()
		s.login(w, httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+u+`","password":"password1"}`)))
		for _, k := range w.Result().Cookies() {
			if k.Name == "tp_session" {
				return k
			}
		}
		t.Fatalf("no session for %s", u)
		return nil
	}
	boss, arshad := cookie("boss"), cookie("arshad")
	call := func(c *http.Cookie, h http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "/api/igproxy/x", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(c)
		h(w, r)
		return w
	}

	// the WARP switch (store only, no SSH): shared → 403 with the message; own → 200; admin → 200
	for _, c := range []struct {
		who  *http.Cookie
		id   string
		want int
	}{
		{arshad, "u-nl", 403},
		{arshad, "u-usa", 403},
		{arshad, "u-own", 200},
		{boss, "a-nl", 200},
		{boss, "u-nl", 200},
	} {
		w := call(c.who, s.igAutoSet, "POST", `{"id":"`+c.id+`","svc":"WARP","mode":"off"}`)
		if w.Code != c.want {
			t.Errorf("auto WARP on %s: %d %s, want %d", c.id, w.Code, w.Body.String(), c.want)
		}
		if c.want == 403 && !strings.Contains(w.Body.String(), "shared with the panel owner") {
			t.Errorf("403 without the message: %s", w.Body.String())
		}
	}

	// every other change on a shared machine is refused before it reaches the server
	for name, h := range map[string]struct {
		h    http.HandlerFunc
		body string
	}{
		"auto pin":  {s.igAutoSet, `{"id":"u-nl","svc":"IG","mode":"pin","via":"warp6"}`},
		"auto IG":   {s.igAutoSet, `{"id":"u-nl","svc":"IG","mode":"auto"}`},
		"svc":       {s.igSvcSet, `{"id":"u-nl","set":{"IG":"auto"}}`},
		"action":    {s.igAction, `{"srv":"u-nl","action":"restart"}`},
		"action []": {s.igAction, `{"srv":["u-own","u-nl"],"action":"restart"}`},
		"routes":    {s.igRoutesApply, `{"changes":[{"srv":"u-nl","svc":"IG","via":"direct"}]}`},
		"opts":      {s.igOptsSave, `{"srv":"u-nl","set":{"minspeed":"5"}}`},
		"proxy cmd": {s.igProxyCmd, `{"srv":"u-nl","do":"del","n":"1"}`},
		"bulk":      {s.igProxyBulk, `{"srv":"u-nl","do":"test"}`},
		"sites add": {s.igSitesAdd, `{"srv":"u-nl","site":"example.com","route":"direct"}`},
		"sites del": {s.igSitesDel, `{"id":"u-nl","site":"example.com"}`},
		"enable":    {s.igEnable, `{"id":"u-nl","on":false}`},
		"dns fix":   {s.igDNS, `{"id":"u-nl","fix":true}`},
		"copy":      {s.igCopy, `{"from":"u-own","to":"u-nl"}`},
		"restore":   {s.igRestore, `{"file":"x.igpx","srv":"u-nl"}`},
	} {
		if w := call(arshad, h.h, "POST", h.body); w.Code != 403 {
			t.Errorf("%s on the shared machine: %d %s, want 403", name, w.Code, w.Body.String())
		}
	}

	// the actions that only look still run there
	if w := call(arshad, s.igAction, "POST", `{"srv":"u-nl","action":"logs"}`); w.Code == 403 {
		t.Errorf("logs on the shared machine: 403 %s", w.Body.String())
	}

	// "all" for the user leaves the shared machines out
	tl, err := s.igTargetsW("arshad", false, "all", "")
	if err != nil || len(tl) != 1 || tl[0].ID != "u-own" {
		t.Errorf("all for the user: %v %v", tl, err)
	}
	if tl, err := s.igTargetsW("", true, "all", ""); err != nil || len(tl) != 5 {
		t.Errorf("all for the admin: %d %v", len(tl), err)
	}

	// the list shows the user its shared machines, marked read-only with the reason
	ro := func(c *http.Cookie) map[string]string {
		var v struct {
			Servers []struct {
				ID          string
				ReadOnly    bool
				ReadOnlyWhy string
			}
		}
		_ = json.Unmarshal(call(c, s.igServers, "GET", "").Body.Bytes(), &v)
		out := map[string]string{}
		for _, x := range v.Servers {
			out[x.ID] = "rw"
			if x.ReadOnly {
				out[x.ID] = "ro"
				if !strings.Contains(x.ReadOnlyWhy, "only the owner") {
					t.Errorf("%s: no reason given", x.ID)
				}
			}
		}
		return out
	}
	if got := ro(arshad); got["u-nl"] != "ro" || got["u-usa"] != "ro" || got["u-own"] != "rw" || len(got) != 3 {
		t.Errorf("user's list: %v", got)
	}
	if got := ro(boss); len(got) != 5 || got["u-nl"] != "rw" || got["a-nl"] != "rw" {
		t.Errorf("admin's list: %v", got)
	}

	// the automatic agent update runs a machine once, through the admin's entry
	var list []string
	st.View(func(x *State) {
		for _, d := range igDrivers(x.Servers) {
			if !igSharedLocked(x, d) {
				list = append(list, d.ID)
			}
		}
	})
	if strings.Join(list, ",") != "a-nl,a-usa,u-own" {
		t.Errorf("agent update entries: %v", list)
	}
}
