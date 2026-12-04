package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// Bug hunt 2026-12-04 (xe108-kharej: Google pinned to proxy5 = another server's own IP, marked
// "WARP refuses signed-in users"; the test account's own exit).

// Adding a server back to IG Routing keeps the person's pins and marks.
func TestIgAutoStartKeepsPinsAndMark(t *testing.T) {
	a := noWarpApp(t)
	a.igAutoPut("us", "GOOGLE", func(s *IgAutoSvc) {
		s.Pin, s.Want, s.NoWarp, s.Cur, s.Tries = "proxy5", "proxy5", true, "proxy3", 2
	})
	a.igAutoPut("us", "YTM", func(s *IgAutoSvc) { s.Off = true; s.Cur = "warp" })
	a.igAutoPut("us", "IG", func(s *IgAutoSvc) { s.Want, s.Cur = "warp6", "proxy1" })
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no live checks
	var lines []string
	a.igAutoStart(ctx, a.store.Server("us"), func(l string) { lines = append(lines, l) })
	recs := a.igSvcRecs("us")
	g := recs["GOOGLE"]
	if g == nil || g.Pin != "proxy5" || g.Want != "proxy5" || !g.NoWarp || g.Cur != "" || g.Tries != 0 {
		t.Errorf("GOOGLE after a re-add: %+v", g)
	}
	if !a.igNoWarpBad("us", "GOOGLE", "warp6") {
		t.Error("the mark no longer refuses a WARP after a re-add")
	}
	if y := recs["YTM"]; y == nil || !y.Off || y.Cur != "" {
		t.Errorf("YTM (repair off by hand) after a re-add: %+v", y)
	}
	if ig := recs["IG"]; ig == nil || !ig.Auto || ig.Want != "" || ig.Cur != "" {
		t.Errorf("IG (nothing by hand) is not on fresh Auto: %+v", ig)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "pins and marks are kept") {
		t.Errorf("the job does not say the pins were kept: %q", lines)
	}
	// a server that was never on the page: everything on Auto, as before
	b := noWarpApp(t)
	b.igAutoStart(ctx, b.store.Server("us"), func(string) {})
	if g := b.igSvcRecs("us")["GOOGLE"]; g == nil || !g.Auto || g.Pin != "" || g.NoWarp {
		t.Errorf("new server: %+v", g)
	}
}

// One error page in the test browser is not two bad readings: a bad place reading is reused only
// once a second probe agreed.
func TestIgExPlaceNegativeNeedsTwoProbes(t *testing.T) {
	old := igExPlaceProbe
	defer func() { igExPlaceProbe = old }()
	calls, bad := 0, true
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		calls++
		if bad {
			return "refused", gemPage{URL: gemURL, Input: true, Text: "Gemini isn’t currently supported in your country."}, nil
		}
		return "ok", gemPage{URL: gemURL, Input: true, SignIn: true, Text: "Settings\nNuremberg, Germany\nFrom your IP address\nSign in"}, nil
	}
	a := &App{}
	srv := &Server{ID: "neg-test", IPv4: "9.9.9.8"}
	read := func() string {
		r := &igExRead{Code: "200", Dom: "de", Route: "proxy5"}
		a.igExPlace(context.Background(), srv, r, false)
		v, _ := igExVerdict("GOOGLE", r)
		return v
	}
	if v := read(); v != "bad" || calls != 1 {
		t.Fatalf("first: %s calls %d", v, calls)
	}
	bad = false // the error passed
	if v := read(); v != "ok" || calls != 2 {
		t.Fatalf("an unconfirmed refusal was reused: %s calls %d", v, calls)
	}
	// another exit, refused twice: confirmed, then reused
	bad = true
	read2 := func() string {
		r := &igExRead{Code: "200", Dom: "de", Route: "proxy4"}
		a.igExPlace(context.Background(), srv, r, false)
		v, _ := igExVerdict("GOOGLE", r)
		return v
	}
	read2()
	read2() // confirmed now
	if v := read2(); v != "bad" || calls != 4 {
		t.Fatalf("a confirmed refusal is reused: %s calls %d", v, calls)
	}
}

// Google's passing 5xx / 429 error page is no refusal of the exit; its 403 page is.
func TestGemVerdictErrorPages(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"403. That’s an error.\n\nYour client does not have permission to get URL /app from this server.", "refused"},
		{"502. That’s an error.\n\nThe server encountered a temporary error and could not complete your request. Please try again in 30 seconds.", ""},
		{"429. That's an error.\nWe're sorry, but you have sent too many requests.", ""},
		{"500. That’s an error.", ""},
		{"That’s an error.", "refused"}, // no code read: as before
	} {
		if v := gemVerdict(gemPage{URL: gemURL, Text: c.text}); v != c.want {
			t.Errorf("%q: %q, want %q", c.text[:12], v, c.want)
		}
	}
}

// The account's exit with its IPv6 not known: no Google name goes out through the IPv4 relay.
func TestGemOwnNoV6RefusesGoogle(t *testing.T) {
	// a fake upstream that records what it was asked for
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	asked := make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			asked <- "conn"
			c.Close()
		}
	}()
	defer func(v int64) { gemHomeV6Last.Store(v) }(gemHomeV6Last.Load())
	gemHomeV6Last.Store(time.Now().UnixNano()) // no Ensure from the test
	f := &gemFwdT{up: l.Addr().String(), src: func() net.IP { return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, h := range []string{"accounts.google.com", "gemini.google.com", "www.gstatic.com", "ocsp.pki.goog", "lb.1e100.net", "142.250.185.78"} {
		if c, err := f.dial(ctx, h, net.JoinHostPort(h, "443")); err == nil {
			c.Close()
			t.Errorf("%s went out through the IPv4 relay", h)
		}
	}
	select {
	case <-asked:
		t.Error("the IPv4 relay was dialed for a Google name")
	default:
	}
	// a site without IPv6 that is no Google may still use the relay (the old way)
	if gemOwnVia("example.org", false) != "v4" {
		t.Error("a non-Google site lost its IPv4 way")
	}
}
