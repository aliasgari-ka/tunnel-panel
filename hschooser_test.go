package main

import (
	"strings"
	"testing"
)

// An opt-in path (BackPack v2) removed from the card and then put back starts: hsCandidate
// refused an opt-in method not in t.Paths before it looked at HSWant, so it stayed out for good.
func TestHSPutBackOptInPathStarts(t *testing.T) {
	a, st := hsRemoveFixture(t)
	tun := st.Tunnel("aaaaaaaaaaaa")
	// the user had added bp2_reverse by hand, then removed it from the card (state after the remove job)
	_ = st.Update(func(*State) error {
		tun.HSOff = []string{"bp2_reverse|v4"}
		return nil
	})
	j, err := a.hsRestorePath(tun, "bp2_reverse", "v4")
	if err != nil {
		t.Fatalf("put back: %v", err)
	}
	st.View(func(*State) { t.Logf("after put back: HSOff=%v HSWant=%v job=%v", tun.HSOff, tun.HSWant, j != nil) })
	if j != nil {
		hsWaitJob(t, j)
	}
	_, add := a.hsPathDiff(tun)
	inAdd := false
	for _, p := range add {
		inAdd = inAdd || p.Method == "bp2_reverse"
	}
	t.Logf("hsPathDiff adds bp2_reverse|v4: %v", inAdd)
	t.Logf("hsCandidate(bp2_reverse,v4)=%v", a.hsCandidate(tun, methodByID["bp2_reverse"], "v4"))
	inPlan := false
	for _, p := range a.hsPlan(tun, "gre", "v4") {
		inPlan = inPlan || p.Method == "bp2_reverse"
	}
	t.Logf("in next Start's plan: %v", inPlan)
	if !inAdd && !inPlan {
		t.Errorf("put back of an opt-in path is not in the path update (Repair/put back job) and the next Start leaves it out too, though HSWant=%v", tun.HSWant)
	}
}

// AddStandby of a path removed from the card is accepted (hsCandidateBase counted HSOff
// before the hsUnremove meant to lift it), and a refused one keeps it removed.
func TestHSAddStandbyOfRemovedPath(t *testing.T) {
	a, st := hsRemoveFixture(t)
	tun := st.Tunnel("aaaaaaaaaaaa")
	_ = st.Update(func(*State) error {
		tun.HSOff = []string{"wg|v4"}
		return nil
	})
	// refused (another job holds the tunnel): it stays removed
	busy, err := a.jobs.start(tun.ID, "paths")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddStandby(tun, "wg", "v4"); err == nil {
		t.Fatal("AddStandby with another job running was accepted")
	} else if strings.Contains(err.Error(), "cannot run") {
		t.Errorf("a removed path picked by hand as a standby is refused: %v", err)
	}
	if !contains(tun.HSOff, "wg|v4") {
		t.Errorf("a refused AddStandby took the path off the removed list: %v", tun.HSOff)
	}
	a.jobs.done(busy)
	// accepted: off the list
	j, err := a.AddStandby(tun, "wg", "v4")
	if err != nil {
		t.Fatalf("a removed path picked by hand as a standby is refused: %v", err)
	}
	hsWaitJob(t, j)
	if contains(tun.HSOff, "wg|v4") {
		t.Errorf("an accepted AddStandby left the path on the removed list: %v", tun.HSOff)
	}
}

// The switcher view marks the tunnel's own path as the chosen one when no path is pinned:
// the card's 📌 vanished as soon as "use" was pressed on the own path (the pin is cleared then).
func TestHSPinOwnWhenNoPin(t *testing.T) {
	a, st := hsRemoveFixture(t)
	tun := st.Tunnel("aaaaaaaaaaaa")
	_ = st.Update(func(*State) error { tun.HSPin = ""; return nil })
	if _, pin := a.hsGoodNow(tun); pin != "gre|v4" {
		t.Errorf("no pin: chosen %q, want the tunnel's own gre|v4", pin)
	}
	_ = st.Update(func(*State) error { tun.HSPin = "paqet|v4"; return nil })
	if _, pin := a.hsGoodNow(tun); pin != "paqet|v4" {
		t.Errorf("pinned: chosen %q, want paqet|v4", pin)
	}
}

// A stopped tunnel moved to another route through Edit drops the old route's HSOff and
// HSWant: a tpk|v4 wanted on an x86 route was planned by itself on an ARM route.
func TestHSRouteChangeDropsChoices(t *testing.T) {
	tn := &Tunnel{ID: "tttttttttttt", Name: "x", ServerID: "s1", ForeignID: "s2", Family: "v4", Ports: "443", Index: 3,
		Selected: "gre", HotStandby: true,
		HSOff:  []string{"paqet|v4"},
		HSWant: []string{"tpk|v4"}}
	s, save := editServer(t, tn)
	_ = s.app.store.Update(func(st *State) error {
		st.Servers = append(st.Servers, &Server{ID: "s4", Name: "arm-de", IPv4: "198.51.100.4", Role: "foreign", Arch: "aarch64"})
		return nil
	})
	code, out := save(`{"id":"tttttttttttt","name":"x","serverId":"s1","foreignId":"s4","family":"v4","ports":"443","hotStandby":true}`)
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	tun := s.app.store.Tunnel("tttttttttttt")
	t.Logf("after route change: foreign=%s HSOff=%v HSWant=%v", tun.ForeignID, tun.HSOff, tun.HSWant)
	tpk := false
	for _, p := range s.app.hsPlan(tun, "gre", "v4") {
		tpk = tpk || p.Method == "tpk"
	}
	if tpk {
		t.Errorf("next Start on the new ARM route plans tpk automatically (stale HSWant from the old route)")
	}
	if contains(tun.HSOff, "paqet|v4") {
		t.Errorf("removed-by-hand list of the old route kept on the new route (a running move clears it, editapply.go:244)")
	}
}

// "use" (Apply) on a removed path refused because another job holds the tunnel keeps it
// removed: ApplyRoute took it off HSOff first, and the next Repair added it back.
func TestHSRefusedApplyKeepsRemoved(t *testing.T) {
	a, st := hsRemoveFixture(t)
	tun := st.Tunnel("aaaaaaaaaaaa")
	_ = st.Update(func(*State) error {
		tun.HSOff = []string{"wg|v4"}
		return nil
	})
	busy, err := a.jobs.start(tun.ID, "paths") // e.g. a Repair path update or a removal running
	if err != nil {
		t.Fatal(err)
	}
	defer a.jobs.done(busy)
	_, err = a.ApplyRoute(tun, "wg", "v4")
	t.Logf("ApplyRoute err=%v HSOff=%v", err, tun.HSOff)
	if err == nil {
		t.Fatal("apply was not refused")
	}
	_, add := a.hsPathDiff(tun)
	back := false
	for _, p := range add {
		back = back || (p.Method == "wg" && p.Family == "v4")
	}
	if back {
		t.Errorf("the apply was refused (%v) yet the removed path is off HSOff and Repair's diff adds it back", err)
	}
}
