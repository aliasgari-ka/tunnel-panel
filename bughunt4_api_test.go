package main

import (
	"net"
	"testing"
)

// A user follows the admin's benchmark on a route that carries one of their tunnels, but can't stop it.
func TestBH4AdminBenchNotCancelledByUser(t *testing.T) {
	e := newHunt2Env(t, func(s *State) {
		s.Servers = append(s.Servers, &Server{ID: "s4", Name: "admin-de", IPv4: "198.51.100.4", Role: "foreign"})
		s.Tunnels = append(s.Tunnels, &Tunnel{ID: "t1", Name: "ali-t", Owner: "ali", ServerID: "s1", ForeignID: "s4"})
	})
	j, _ := e.a.jobs.start("bench", "bench")
	e.a.benchRuns = map[string]*benchActive{j.ID: {Job: j.ID, Req: BenchRequest{IranID: "s1", ForeignID: "s4", Family: "v4"}}}
	ali := e.cookie("ali")
	if c := e.call(ali, e.s.guard("job", e.s.job), "GET", "/api/jobs?id="+j.ID, "").Code; c != 200 {
		t.Errorf("ali should still follow it: %d", c)
	}
	if c := e.call(ali, e.s.guard("job", e.s.jobCancel), "POST", "/api/jobs/cancel", `{"ID":"`+j.ID+`"}`).Code; c != 404 {
		t.Errorf("ali cancelled the admin's benchmark: %d", c)
	}
	if c := e.call(e.cookie("boss"), e.s.guard("job", e.s.jobCancel), "POST", "/api/jobs/cancel", `{"ID":"`+j.ID+`"}`).Code; c != 200 {
		t.Errorf("the admin can't cancel: %d", c)
	}
}

// Wrong guesses of the current password are limited like sign-in.
func TestBH4PasswordGuessLimited(t *testing.T) {
	e := newHunt2Env(t, nil)
	ali := e.cookie("ali")
	got429 := false
	for i := 0; i < 30; i++ {
		w := e.call(ali, e.s.password, "POST", "/api/password", `{"old":"guess","new":"newpassword1"}`)
		if w.Code == 429 {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("30 wrong current passwords and never 429")
	}
}

// A user's server or proxy can't be on a private / internal network.
func TestBH4UserHostsPrivate(t *testing.T) {
	e := newHunt2Env(t, nil)
	for _, h := range []string{"10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fd00::1"} {
		if e.a.userHostsOK(&Server{SSHHost: h}) == nil {
			t.Errorf("SSH address %s accepted", h)
		}
		if e.a.userHostsOK(&Server{IPv4: "203.0.113.9", Proxy: "socks5://" + net.JoinHostPort(h, "1080")}) == nil {
			t.Errorf("proxy %s accepted", h)
		}
	}
	if err := e.a.userHostsOK(&Server{SSHHost: "203.0.113.9"}); err != nil {
		t.Errorf("a public address refused: %v", err)
	}
}
