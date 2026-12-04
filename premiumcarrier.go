package main

import (
	"context"
	"fmt"
	"time"
)

// A Premium ipx path whose carrier the route drops is moved to another carrier by the panel.
//
// Premium's ipx mode sends its packets between the servers in a raw carrier: hand-made TCP
// from port 443 to 443 by default, or ICMP, UDP, IP-in-IP, BIP or GRE. A route can drop one of
// them and pass the others: seen live 2026-12-03 on تانل فنلاند, Iran → Finland TCP 443 -> 443
// never arrived for two hours (Finland's bhp interface received 0 packets) while ping, GRE and
// the other paths worked; the cause finder said "the route blocks this method" and the path
// stayed down until the carrier was set to ICMP by hand, and then it answered at once.
//
// When the cause finder proves that (the packets one side sent never reached the other, or the
// tunnel address doesn't answer through the tunnel while the servers ping each other), the
// path is rebuilt with the next carrier in pcOrder, only that path (the users are on another
// one: this path is down). GRE is skipped while the tunnel has a GRE path, whose kernel
// interface between the same two addresses would take the carrier's packets. A carrier set by
// hand (IPX carrier in the options form, OptsManual) is never changed. A carrier that failed
// is not tried again for pcForget; once every one failed the path stays as it is.

// pcOrder is the order the carriers are tried in. ICMP is the last resort: it was second, so
// a path whose tcp carrier the route drops went straight to ICMP though udp, ipip or bip
// would have passed too (the user's rule, 2026-12-04: ICMP only when nothing else works).
var pcOrder = []string{"tcp", "udp", "ipip", "bip", "gre", "icmp"}

const (
	pcGap    = 20 * time.Minute // at most one switch per path in this time (the rebuild + a new hunt)
	pcForget = 24 * time.Hour   // after this without a switch, the carriers that failed are tried again
)

// pcState is one path's carrier switches (under App.healthMu).
type pcState struct {
	at    time.Time // the last switch
	tried []string  // carriers the route dropped on this path
}

// pcRouteDrop: the cause finder proved the route drops the path's packets.
func pcRouteDrop(code string) bool {
	return code == "l3_drop_out" || code == "l3_drop_in" || code == "l3_inner"
}

// pcNext is the carrier to try after cur ("" = none left).
func pcNext(cur string, tried []string, hasGRE bool) string {
	start := 0
	for i, c := range pcOrder {
		if c == cur {
			start = i
		}
	}
	for k := 1; k < len(pcOrder); k++ {
		c := pcOrder[(start+k)%len(pcOrder)]
		if c == cur || inList(tried, c) || c == "gre" && hasGRE {
			continue
		}
		return c
	}
	return ""
}

// premiumCarrierFix starts the switch for path p of t when c proves the route drops its
// carrier; it returns the new carrier ("" = nothing done).
func (a *App) premiumCarrierFix(t *Tunnel, p HSPath, c *DownCause) string {
	path, cur, next, undo := a.pcPick(t, p, c)
	if next == "" {
		return ""
	}
	j, err := a.jobs.start(t.ID, "carrier:premium")
	if err != nil { // a job runs on the tunnel: the next hunt tries again
		undo()
		return ""
	}
	go a.premiumCarrierRun(j, t, path, cur, next, c)
	return next
}

// pcPick decides the switch: the path as stored, its carrier now and the next one ("" =
// nothing to do), and undo, which forgets the switch was taken (no job could start).
func (a *App) pcPick(t *Tunnel, p HSPath, c *DownCause) (path HSPath, cur, next string, undo func()) {
	undo = func() {}
	m := methodByID["premium"]
	if m == nil || p.Method != m.ID || c == nil || !pcRouteDrop(c.Code) {
		return
	}
	var opts map[string]string
	manual, hasGRE, found := false, false, false
	a.store.View(func(*State) {
		manual = t.manualOpt(m.ID, "profile")
		for _, q := range t.Paths {
			if q.Index == p.Index && q.Method == p.Method && q.Family == p.Family && q.Failed == "" {
				path, found = q, true
			}
			if q.Method == "gre" || q.Method == "golden" {
				hasGRE = true
			}
		}
		if found {
			opts = pathTunnel(t, path).Options[m.ID]
		}
	})
	if !found || manual || !benchIsL3(m, opts) {
		return path, "", "", undo
	}
	get, _ := resolveOptions(m, opts)
	cur = get("profile")
	id := t.ID + "|" + p.Method + "|" + p.Family
	a.healthMu.Lock()
	if a.dc.carrier == nil {
		a.dc.carrier = map[string]*pcState{}
	}
	st := a.dc.carrier[id]
	if st == nil {
		st = &pcState{}
		a.dc.carrier[id] = st
	}
	defer a.healthMu.Unlock()
	now := time.Now()
	if now.Sub(st.at) < pcGap {
		return path, cur, "", undo
	}
	if now.Sub(st.at) > pcForget {
		st.tried = nil
	}
	if !inList(st.tried, cur) {
		st.tried = append(st.tried, cur)
	}
	next = pcNext(cur, st.tried, hasGRE)
	if next == "" {
		return path, cur, "", undo
	}
	prevAt := st.at
	st.at = now
	undo = func() {
		a.healthMu.Lock()
		st.at = prevAt
		a.healthMu.Unlock()
	}
	return path, cur, next, undo
}

// premiumCarrierRun rebuilds path p with carrier `to` and waits for the switcher to see it.
func (a *App) premiumCarrierRun(j *Job, t *Tunnel, p HSPath, from, to string, c *DownCause) {
	defer a.jobs.done(j)
	ctx, cancel := j.context(10 * time.Minute)
	defer cancel()
	m := methodByID["premium"]
	key := p.Method + "|" + p.Family
	j.log("%s is down: %s", p.label(), c.Text)
	j.log("the route drops its %s carrier — rebuilding it with the %s carrier (automatic; an IPX carrier set by hand in the options is never changed)", from, to)
	if err := a.premiumCarrierDo(ctx, j, t, p, m, to); err != nil {
		j.log("ERROR: %v — the next check tries again", err)
		j.finish("error")
		return
	}
	a.dcForget(t, key)
	j.log("DONE — %s runs on the %s carrier", p.label(), to)
	a.pushTInfo(t, fmt.Sprintf("🔧 %s: %s — the route dropped its %s carrier; moved to %s and it answers again", t.Name, p.label(), from, to))
	j.finish("ok")
}

// premiumCarrierDo stores carrier `to` on path p and rebuilds the path; nil once the switcher
// sees it answer.
func (a *App) premiumCarrierDo(ctx context.Context, j *Job, t *Tunnel, p HSPath, m *Method, to string) error {
	srv := a.store.Server(t.ServerID)
	if srv == nil {
		return fmt.Errorf("Iran server not found")
	}
	ir, _, err := a.reach(ctx, srv, nil)
	if err != nil {
		return fmt.Errorf("the Iran server can't be reached now (%v)", err)
	}
	kh, _, err := a.foreignHost(ctx, t, nil)
	if err != nil {
		return fmt.Errorf("the foreign server can't be reached now (%v)", err)
	}
	var before, after *Tunnel
	a.store.View(func(*State) {
		before = withOpts(t, m.ID, t.Options[m.ID], append([]HSPath(nil), t.Paths...))
	})
	if err := a.store.Update(func(*State) error {
		np := append([]HSPath(nil), t.Paths...) // copy-on-write: readers hold the old slice
		for i := range np {
			if np[i].Index != p.Index {
				continue
			}
			o := make(map[string]string, len(np[i].Opts)+1)
			for k, v := range np[i].Opts {
				o[k] = v
			}
			o["profile"] = to
			np[i].Opts = o
		}
		t.Paths = np
		t.Updated = time.Now().Unix()
		return nil
	}); err != nil {
		return err
	}
	a.store.View(func(*State) {
		after = withOpts(t, m.ID, t.Options[m.ID], append([]HSPath(nil), t.Paths...))
	})
	key := p.Method + "|" + p.Family
	errs := a.optRebuild(ctx, j, srv, ir, kh, before, after, []HSPath{p}, m)
	if e := errs[key]; e != "" {
		return fmt.Errorf("it didn't deploy with the %s carrier: %s", to, e)
	}
	ok, v := a.optWait(ctx, j, ir, t, []string{key})
	if !ok[key] {
		return fmt.Errorf("it doesn't answer on the %s carrier either: %s", to, optWhy(v, key, ""))
	}
	return nil
}
