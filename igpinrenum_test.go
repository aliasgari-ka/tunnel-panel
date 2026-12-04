package main

import (
	"strings"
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
	a.igPinsEach(srv, func(s *IgAutoSvc) string { return igPinsRenum(s, 3) })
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
	a.igPinsEach(srv, func(s *IgAutoSvc) string { return igPinsRenum(s, 4) }) // Google's pinned proxy itself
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

func TestIgPxRemap(t *testing.T) {
	A, B, C, D, E := "socks5,1.1.1.1,1", "socks5,2.2.2.2,2", "socks5,3.3.3.3,3", "http,4.4.4.4,4", "socks5,5.5.5.5,5"
	for _, c := range []struct {
		name     string
		old, cur []string
		want     map[int]int
	}{
		{"same", []string{A, B, C}, []string{A, B, C}, map[int]int{1: 1, 2: 2, 3: 3}},
		{"middle gone", []string{A, B, C, D, E}, []string{A, B, D, E}, map[int]int{1: 1, 2: 2, 3: 0, 4: 3, 5: 4}},
		{"two gone", []string{A, B, C, D, E}, []string{A, D}, map[int]int{1: 1, 2: 0, 3: 0, 4: 2, 5: 0}},
		{"added", []string{A, B}, []string{A, B, C}, map[int]int{1: 1, 2: 2}},
		{"gone and added again", []string{A, B, C}, []string{A, C, B}, map[int]int{1: 1, 2: 3, 3: 2}},
		{"reordered", []string{A, B, C}, []string{B, A, C}, map[int]int{1: 2, 2: 1, 3: 3}},
		{"twins", []string{A, A, B}, []string{A, B}, map[int]int{1: 1, 2: 0, 3: 2}},
	} {
		m := igPxRemap(c.old, c.cur)
		if len(m) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, m, c.want)
			continue
		}
		for k, v := range c.want {
			if m[k] != v {
				t.Errorf("%s: %v, want %v", c.name, m, c.want)
				break
			}
		}
	}
	if r, gone := igRouteMap("proxy9", map[int]int{1: 1}); r != "proxy9" || gone {
		t.Error("a number beyond the old list changed")
	}
}

func TestIgPxListParse(t *testing.T) {
	l, ok := igPxListParse([]string{"X GOOGLE 200 de", "PX socks5,1.1.1.1,12371|http,2.2.2.2,80", "__RC=0"})
	if !ok || len(l) != 2 || l[1] != "http,2.2.2.2,80" {
		t.Fatalf("%v %v", l, ok)
	}
	if l, ok := igPxListParse([]string{"PX -"}); !ok || len(l) != 0 {
		t.Fatalf("empty: %v %v", l, ok)
	}
	if _, ok := igPxListParse([]string{"X YTM 200 GB"}); ok {
		t.Fatal("no PX line read as a list")
	}
	if !strings.Contains(igExScript([]string{"GOOGLE"}, gemRelayPort), "PX $(awk") {
		t.Fatal("the 10-minute check does not print the list")
	}
}

// A proxy removed outside the panel (by hand on the server): the next check's list renumbers the
// pins once; the same list seen again changes nothing.
func TestIgPxSyncOutside(t *testing.T) {
	a := noWarpApp(t)
	srv := a.store.Server("us")
	A, B, C, D, E := "socks5,1.1.1.1,1", "socks5,2.2.2.2,2", "socks5,3.3.3.3,3", "socks5,4.4.4.4,12370", "socks5,4.4.4.4,12371"
	a.igPxSync(srv, []string{A, B, C, D, E}) // first sight: kept
	a.igAutoPut("us", "GOOGLE", func(s *IgAutoSvc) { s.Pin, s.Want, s.NoWarp = "proxy5", "proxy5", true })
	a.igPxSync(srv, []string{A, B, D, E}) // proxy 3 removed by hand
	if g := a.igSvcRecs("us")["GOOGLE"]; g.Pin != "proxy4" || g.Want != "proxy4" || !g.NoWarp {
		t.Fatalf("after proxy 3 went: %+v", g)
	}
	a.igPxSync(srv, []string{A, B, D, E}) // seen again
	if g := a.igSvcRecs("us")["GOOGLE"]; g.Pin != "proxy4" {
		t.Fatalf("renumbered twice: %+v", g)
	}
	a.igPxSync(srv, []string{E, A, B, D}) // edited by hand: the pin follows its proxy
	if g := a.igSvcRecs("us")["GOOGLE"]; g.Pin != "proxy1" || g.Want != "proxy1" {
		t.Fatalf("after a reorder: %+v", g)
	}
	a.igPxSync(srv, []string{A, B, D}) // its proxy removed: the pin goes, the mark stays
	if g := a.igSvcRecs("us")["GOOGLE"]; g.Pin != "" || !g.NoWarp {
		t.Fatalf("after its proxy went: %+v", g)
	}
}
