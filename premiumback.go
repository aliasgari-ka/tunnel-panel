package main

import (
	"fmt"
	"log"
	"time"
)

// A Premium ipx path that left the tcp carrier goes back to it once tcp passes again.
//
// The carrier switch (premiumcarrier.go) moves a path whose carrier the route drops to the
// next one and the benchmark may pick another carrier for a route, but nothing ever brought a
// path back: seen live 2026-12-04 on تانل انگلیس, Iran's network dropped the tcp carrier
// (443 -> 443, a port pair the core can't change) from 02:12 to about 17:30 UTC and passed it
// again afterwards, while the path would have stayed on ICMP for good. tcp is the carrier the
// user wants first (ICMP is the last resort), so every pcBackEvery each such path that waits
// as a standby is rebuilt on tcp; if tcp doesn't answer it goes back to the carrier it ran.
// Never: a carrier set by hand, a path the users are on, a path that isn't answering on its
// own carrier (the carrier switch owns that one), a non-ipx mode, a tunnel with a job.

const (
	pcBackEvery = 6 * time.Hour    // per path, at most one try in this time
	pcBackFirst = 20 * time.Minute // after the panel starts
)

// pcBackDue lists t's Premium paths to try on tcp now. v is the switcher's view of t (nil:
// not read yet, nothing is due); last holds the last try per "tunnel|method|family".
func (a *App) pcBackDue(t *Tunnel, v *hsView, last map[string]time.Time, now time.Time) []HSPath {
	m := methodByID["premium"]
	if m == nil || v == nil || v.Active < 0 || v.Active >= len(v.Keys) {
		return nil
	}
	var out []HSPath
	a.store.View(func(*State) {
		if !t.HotStandby || t.manualOpt(m.ID, "profile") {
			return
		}
		for _, p := range t.Paths {
			if p.Method != m.ID || p.Failed != "" {
				continue
			}
			key := p.Method + "|" + p.Family
			if v.Keys[v.Active] == key {
				continue // the users are on it
			}
			up := false
			for k, kk := range v.Keys {
				if kk == key && k < len(v.OK) && v.OK[k] {
					up = true
				}
			}
			if !up {
				continue
			}
			opts := pathTunnel(t, p).Options[m.ID]
			if !benchIsL3(m, opts) {
				continue
			}
			get, _ := resolveOptions(m, opts)
			if get("profile") == "tcp" {
				continue
			}
			if at, ok := last[t.ID+"|"+key]; ok && now.Sub(at) < pcBackEvery {
				continue
			}
			out = append(out, p)
		}
	})
	return out
}

// premiumBackSweep tries the due paths on tcp, one tunnel at a time.
func (a *App) premiumBackSweep() {
	time.Sleep(pcBackFirst)
	last := map[string]time.Time{}
	for {
		var ts []*Tunnel
		a.store.View(func(st *State) {
			for _, t := range st.Tunnels {
				if t.Active != "" && t.HotStandby {
					ts = append(ts, t)
				}
			}
		})
		for _, t := range ts {
			if a.jobs.running(t.ID) != "" || !a.serverReachable(t.ServerID) || (t.ForeignID != "" && !a.serverReachable(t.ForeignID)) {
				continue
			}
			for _, p := range a.pcBackDue(t, a.hsViewOf(t.ID), last, time.Now()) {
				last[t.ID+"|"+p.Method+"|"+p.Family] = time.Now()
				a.premiumBackOne(t, p)
			}
		}
		time.Sleep(30 * time.Minute)
	}
}

// premiumBackOne rebuilds path p of t on tcp; back on its carrier when tcp doesn't answer.
func (a *App) premiumBackOne(t *Tunnel, p HSPath) {
	m := methodByID["premium"]
	get, _ := resolveOptions(m, pathTunnel(t, p).Options[m.ID])
	from := get("profile")
	j, err := a.jobs.start(t.ID, "carrier:premium")
	if err != nil {
		return
	}
	defer a.jobs.done(j)
	ctx, cancel := j.context(10 * time.Minute)
	defer cancel()
	j.log("%s runs on the %s carrier — trying tcp again (the first choice; automatic, every %s while it waits as a standby path)", p.label(), from, pcBackEvery)
	if err := a.premiumCarrierDo(ctx, j, t, p, m, "tcp"); err != nil {
		j.log("tcp still doesn't pass: %v — back to %s", err, from)
		if err := a.premiumCarrierDo(ctx, j, t, p, m, from); err != nil {
			j.log("ERROR: %v — the carrier switch takes it from here", err)
			j.finish("error")
			return
		}
		a.dcForget(t, p.Method+"|"+p.Family)
		j.log("DONE — %s runs on %s again", p.label(), from)
		j.finish("ok")
		return
	}
	a.dcForget(t, p.Method+"|"+p.Family)
	log.Printf("%s: %s is back on the tcp carrier (was %s)", t.Name, p.label(), from)
	a.pushTInfo(t, fmt.Sprintf("🔧 %s: %s — tcp passes again on this route; moved back from %s", t.Name, p.label(), from))
	j.log("DONE — %s runs on tcp again", p.label())
	j.finish("ok")
}
