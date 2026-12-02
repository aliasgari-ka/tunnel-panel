package main

import "testing"

// A proxy whose country Instagram didn't give prints "-": its music word is not a country.
func TestIgParseProbeNoCountry(t *testing.T) {
	p := igParseProbe([]string{"L IR", "P 1 1.1.1.1 US ok", "P 2 2.2.2.2 - no", "P 3 3.3.3.3 no", "P 4 4.4.4.4 ok"})
	want := map[string][2]string{"proxy1": {"US", "ok"}, "proxy2": {"", "no"}, "proxy3": {"", "no"}, "proxy4": {"", "ok"}}
	for _, e := range p.Exits {
		w, ok := want[e.Route]
		if !ok {
			continue
		}
		if e.CC != w[0] || e.Music != w[1] {
			t.Errorf("%s: cc=%q music=%q, want cc=%q music=%q", e.Route, e.CC, e.Music, w[0], w[1])
		}
	}
}

// A renamed account keeps its IG subscriptions and runs; a deleted one leaves none behind.
func TestRenameOwnerMovesIg(t *testing.T) {
	st := &State{
		IgSubs: []*IgSub{{ID: "s1", Owner: "ali"}, {ID: "s2", Owner: "bob"}},
		IgRuns: map[string]*IgRun{igRunKey("ali", "deploy"): {Action: "deploy"}, igRunKey("bob", "deploy"): {Action: "deploy"}},
	}
	renameOwnerLocked(st, "ali", "ali2")
	if st.IgSubs[0].Owner != "ali2" || st.IgSubs[1].Owner != "bob" {
		t.Fatalf("owners after rename: %q %q", st.IgSubs[0].Owner, st.IgSubs[1].Owner)
	}
	if st.IgRuns[igRunKey("ali2", "deploy")] == nil || st.IgRuns[igRunKey("ali", "deploy")] != nil {
		t.Fatalf("runs after rename: %v", st.IgRuns)
	}
	dropOwnerIgLocked(st, "ali2")
	if len(st.IgSubs) != 1 || st.IgSubs[0].Owner != "bob" || len(st.IgRuns) != 1 {
		t.Fatalf("after delete: subs=%d runs=%d", len(st.IgSubs), len(st.IgRuns))
	}
}
