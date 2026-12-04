package main

import (
	"strings"
	"testing"
)

// A marked Google loses every WARP step of its ladder, a fresh WARP IP ("warp6+") included.
func TestIgNoWarpLadder(t *testing.T) {
	l := []string{"direct", "ipv6", "warp", "warp6+", "proxy1", "relay"}
	if got := strings.Join(igNoWarpLadder(l, true), " "); got != "direct ipv6 proxy1 relay" {
		t.Errorf("marked ladder: %s", got)
	}
	if got := strings.Join(igNoWarpLadder(l, false), " "); got != strings.Join(l, " ") {
		t.Errorf("unmarked ladder changed: %s", got)
	}
	if l[2] != "warp" {
		t.Error("the ladder given was changed in place")
	}
}

func TestIgNoWarpOn(t *testing.T) {
	recs := map[string]*IgAutoSvc{"GOOGLE": {NoWarp: true}, "YTM": {}}
	if !igNoWarpOn(recs, "google") || igNoWarpOn(recs, "YTM") || igNoWarpOn(recs, "IG") {
		t.Error("igNoWarpOn")
	}
}

// The guard of the three route-setting paths: WARP refused while marked, other exits pass.
func TestIgNoWarpBad(t *testing.T) {
	st0, err := LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: st0, jobs: newJobs(), agents: newAgentHub()}
	_ = a.store.Update(func(st *State) error {
		st.Servers = append(st.Servers, &Server{ID: "srv1", IPv4: "1.1.1.1", Igproxy: true}, &Server{ID: "srv2", IPv4: "3.3.3.3", Igproxy: true})
		return nil
	})
	a.igAutoPut("srv1", "GOOGLE", func(s *IgAutoSvc) { s.NoWarp = true })
	for via, want := range map[string]bool{"warp6": true, "warp": true, "warp6+": true, "proxy9": false, "direct": false, "ipv6": false} {
		if got := a.igNoWarpBad("srv1", "GOOGLE", via); got != want {
			t.Errorf("GOOGLE %s: %v, want %v", via, got, want)
		}
	}
	if a.igNoWarpBad("srv1", "YTM", "warp6") || a.igNoWarpBad("srv2", "GOOGLE", "warp6") {
		t.Error("an unmarked service or server is refused")
	}
	if v := a.igAutoViewOf("srv1"); len(v.NoWarp) != 1 || v.NoWarp[0] != "GOOGLE" {
		t.Errorf("view: %v", v.NoWarp)
	}
}
