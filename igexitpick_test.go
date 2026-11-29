package main

import (
	"testing"
	"time"
)

func TestIgSeenKey(t *testing.T) {
	for _, c := range [][3]string{
		{"warp6", "3", "warp6:3"}, {"warp", "1", "warp:1"}, {"warp", "", "warp"}, {"warp", "-", "warp"},
		{"warp", "0", "warp"}, {"direct", "3", "direct"}, {"proxy2", "", "proxy2"}, {"ipv6", "", "ipv6"},
	} {
		if got := igSeenKey(c[0], c[1]); got != c[2] {
			t.Errorf("igSeenKey(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// a scan reads every exit; the WARP test ports are read in Instagram's family
func TestIgSeenIGScan(t *testing.T) {
	id := "seen-scan"
	p := igProbe{Relay: true, Live: "DE", Route: "warp6", Exits: []igExitCC{
		{Route: "direct", CC: "IR"}, {Route: "proxy1", CC: "NL"}, {Route: "warp2", CC: "DE"}, {Route: "warp3", CC: ""},
	}}
	igSeenIG(id, p, "warp6", "2", time.Now())
	m := igSeenOf(id)["IG"]
	want := map[string][2]string{"warp6:2": {"ok", "DE"}, "direct": {"bad", "IR"}, "proxy1": {"ok", "NL"}, "warp6:3": {"bad", ""}}
	for k, w := range want {
		if m[k].OK != w[0] || m[k].Where != w[1] {
			t.Errorf("%s = %+v, want %v", k, m[k], w)
		}
	}
	if _, ok := m["warp:2"]; ok {
		t.Error("a warp6 scan must not be kept as the IPv4 family")
	}
}

func TestIgSeenOld(t *testing.T) {
	id := "seen-old"
	igSeenPut(id, "GOOGLE", "warp6:4", "ok", "Germany", "", time.Now().Add(-igSeenKeep-time.Minute))
	igSeenPut(id, "GOOGLE", "warp6:3", "bad", "", "no place", time.Now())
	igSeenPut(id, "GOOGLE", "warp6:5", "", "", "", time.Now()) // no verdict: not kept
	m := igSeenOf(id)["GOOGLE"]
	if len(m) != 1 || m["warp6:3"].OK != "bad" {
		t.Fatalf("got %+v", m)
	}
}

// the exit ladder's readings land in the switch's memory per WARP (هلند1: 3 and 5 Germany, 4 none)
func TestIgExMarkSeen(t *testing.T) {
	id := "seen-mark"
	igExMark(id, "GOOGLE", &igExRead{Code: "200", Dom: "de", Route: "warp6", Exit: "3", Place: "Berlin, Germany"}, "ok", "")
	igExMark(id, "GOOGLE", &igExRead{Code: "200", Dom: "com", Route: "warp6", Exit: "4", NoPlace: true}, "bad", "no place")
	igExMark(id, "YTM", &igExRead{Code: "200", Dom: "DE", Route: "ipv6"}, "ok", "")
	igExMark(id, "YTM", nil, "none", "the users' route could not be read")
	s := igSeenOf(id)
	if g := s["GOOGLE"]["warp6:3"]; g.OK != "ok" || g.Where != "Berlin, Germany" {
		t.Errorf("WARP 3 = %+v", g)
	}
	if g := s["GOOGLE"]["warp6:4"]; g.OK != "bad" || g.Why != "no place" {
		t.Errorf("WARP 4 = %+v", g)
	}
	if y := s["YTM"]["ipv6"]; y.OK != "ok" {
		t.Errorf("YTM ipv6 = %+v", y)
	}
	if len(s["YTM"]) != 1 {
		t.Errorf("a missing reading must not be kept: %+v", s["YTM"])
	}
}

func TestIgPinWarpOK(t *testing.T) {
	ok := [][3]any{{"IG", "warp", 2}, {"GOOGLE", "warp6", 3}}
	bad := [][3]any{{"YTM", "warp", 1}, {"GOOGLE", "direct", 1}, {"IG", "warp", 0}, {"IG", "proxy1", 2}, {"GOOGLE", "warp", 100}}
	for _, c := range ok {
		if !igPinWarpOK(c[0].(string), c[1].(string), c[2].(int)) {
			t.Errorf("%v should be allowed", c)
		}
	}
	for _, c := range bad {
		if igPinWarpOK(c[0].(string), c[1].(string), c[2].(int)) {
			t.Errorf("%v should be refused", c)
		}
	}
}
