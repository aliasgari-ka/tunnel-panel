package main

import (
	"testing"
	"time"
)

func TestIgProxyRenum(t *testing.T) {
	for _, c := range []struct {
		route string
		n     int
		want  string
		gone  bool
	}{
		{"proxy5", 3, "proxy4", false},
		{"proxy5", 5, "", true},
		{"proxy2", 3, "proxy2", false},
		{"proxy12", 3, "proxy11", false},
		{"warp6", 3, "warp6", false},
		{"proxy", 3, "proxy", false}, // all proxies
		{"", 3, "", false},
		{"proxyx", 1, "proxyx", false},
	} {
		got, gone := igProxyRenum(c.route, c.n)
		if got != c.want || gone != c.gone {
			t.Errorf("igProxyRenum(%q, %d) = %q %v, want %q %v", c.route, c.n, got, gone, c.want, c.gone)
		}
	}
}

// xe108: Google pinned to proxy5 and marked; proxy 3 removed -> the pin follows to proxy4, the
// mark stays; a removed pinned proxy drops the pin; Auto Want / Cur follow too.
func TestIgPinsAfterDel(t *testing.T) {
	a := noWarpApp(t)
	srv := a.store.Server("us")
	a.igAutoPut("us", "GOOGLE", func(s *IgAutoSvc) { s.Pin, s.Want, s.NoWarp = "proxy5", "proxy5", true })
	a.igAutoPut("us", "YTM", func(s *IgAutoSvc) { s.Want, s.Cur, s.Tries = "warp6", "proxy3", 2 })
	a.igAutoPut("us", "IG", func(s *IgAutoSvc) { s.Want, s.Cur = "proxy1", "proxy4" })
	a.igPinsAfterDel(srv, 3)
	r := a.igSvcRecs("us")
	if g := r["GOOGLE"]; g.Pin != "proxy4" || g.Want != "proxy4" || !g.NoWarp {
		t.Errorf("GOOGLE: %+v", g)
	}
	if y := r["YTM"]; y.Cur != "" || y.Tries != 0 || y.Want != "warp6" {
		t.Errorf("YTM (its Cur was the removed proxy): %+v", y)
	}
	if ig := r["IG"]; ig.Want != "proxy1" || ig.Cur != "proxy3" {
		t.Errorf("IG: %+v", ig)
	}
	a.igPinsAfterDel(srv, 4) // Google's pinned proxy itself
	if g := a.igSvcRecs("us")["GOOGLE"]; g.Pin != "" || g.Want != "" || !g.NoWarp {
		t.Errorf("GOOGLE after its proxy went: %+v", g)
	}
}

// A marked Google may not go onto a relay to another server's users' route (port 12370): that
// route can be on a WARP. A relay to another server's own IP (12371) stays fine.
func TestIgNoWarpUsersRelay(t *testing.T) {
	a := noWarpApp(t)
	a.ig.mu.Lock()
	if a.ig.m == nil {
		a.ig.m = map[string]igEntry{}
	}
	a.ig.m["us"] = igEntry{info: map[string]string{"proxies": "5", "prelay": "4:159.195.204.56:12370,5:159.195.204.56:12371"}, at: time.Now()}
	a.ig.mu.Unlock()
	if a.igNoWarpBad("us", "GOOGLE", "proxy4") {
		t.Fatal("refused before any mark")
	}
	a.igAutoPut("us", "GOOGLE", func(s *IgAutoSvc) { s.NoWarp = true })
	if !a.igNoWarpBad("us", "GOOGLE", "proxy4") {
		t.Error("a marked Google may go onto another server's users' route")
	}
	if a.igNoWarpBad("us", "GOOGLE", "proxy5") || a.igNoWarpBad("us", "GOOGLE", "proxy1") || a.igNoWarpBad("us", "GOOGLE", "direct") {
		t.Error("own-IP relay, a plain proxy or direct refused")
	}
	if a.igNoWarpBad("us", "YTM", "proxy4") {
		t.Error("an unmarked service refused")
	}
	if !igUsersRelay(map[string]string{"prelay": "4:1.2.3.4:12370"}, "proxy4") || igUsersRelay(map[string]string{}, "proxy4") {
		t.Error("igUsersRelay")
	}
}
