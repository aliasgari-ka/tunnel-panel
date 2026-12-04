package main

import (
	"testing"
	"time"
)

// A standby Premium path that left tcp is tried on tcp again; never one the users are on,
// one that is down, a hand-set carrier, a path already on tcp, or one tried recently.
func TestPcBackDue(t *testing.T) {
	a, tn := premTuneApp(t, &Tunnel{ID: "x", ServerID: "i", ForeignID: "k", Family: "v4", Ports: "443", Index: 3, HotStandby: true, Active: "frp",
		Paths: []HSPath{{Method: "frp", Family: "v4", Index: 3}, {Method: "premium", Family: "v4", Index: 67, Opts: map[string]string{"profile": "icmp"}}}})
	v := &hsView{Active: 0, Keys: []string{"frp|v4", "premium|v4"}, OK: []bool{true, true}}
	now := time.Now()
	due := func(v *hsView, last map[string]time.Time) bool { return len(a.pcBackDue(tn, v, last, now)) == 1 }

	if !due(v, nil) {
		t.Fatal("a standby path on icmp that answers is due for tcp")
	}
	if due(nil, nil) {
		t.Error("no switcher view yet: nothing is due")
	}
	if due(&hsView{Active: 1, Keys: v.Keys, OK: v.OK}, nil) {
		t.Error("the users are on it")
	}
	if due(&hsView{Active: 0, Keys: v.Keys, OK: []bool{true, false}}, nil) {
		t.Error("down on its own carrier: the carrier switch owns it")
	}
	if due(v, map[string]time.Time{"x|premium|v4": now.Add(-time.Hour)}) {
		t.Error("tried an hour ago")
	}
	if !due(v, map[string]time.Time{"x|premium|v4": now.Add(-pcBackEvery - time.Minute)}) {
		t.Error("tried long ago: due again")
	}
	_ = a.store.Update(func(*State) error { tn.OptsManual = map[string][]string{"premium": {"profile"}}; return nil })
	if due(v, nil) {
		t.Error("a carrier set by hand is never changed")
	}
	_ = a.store.Update(func(*State) error {
		tn.OptsManual = nil
		tn.Paths[1].Opts = map[string]string{"profile": "tcp"}
		return nil
	})
	if due(v, nil) {
		t.Error("already on tcp")
	}
	_ = a.store.Update(func(*State) error {
		tn.Paths[1].Opts = map[string]string{"profile": "icmp", "mode": "tcpmux"}
		return nil
	})
	if due(v, nil) {
		t.Error("not ipx: no carrier")
	}
}
