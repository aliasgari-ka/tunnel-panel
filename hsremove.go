package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Removing one hot-standby path from the tunnel card (⋯ → Remove), without the Edit form:
// the path goes on the tunnel's own HSOff list, so auto mode, Repair and the hourly retry
// never bring it back, and it is taken out like a path left out on the route — the switcher
// moves to the paths that stay first, then the path's units, files and firewall rules go on
// both servers. The users' path and the last working one can't be removed. "Put back" takes
// it off the list again and starts it as a new path.

// hsExcluded: the user doesn't want path mid|fam on t — left out on the route (Routes page,
// Edit's checklist) or removed from this tunnel.
func (a *App) hsExcluded(t *Tunnel, mid, fam string) bool {
	if a.routeSkipped(t.ServerID, t.ForeignID, mid, fam) {
		return true
	}
	off := false
	a.store.View(func(*State) { off = contains(t.HSOff, mid+"|"+fam) })
	return off
}

// hsUsersKeyLocked is "method|family" of the path the users are on: what the switcher last
// reported (v), else the chosen one, else the tunnel's own. Call inside the store lock.
func hsUsersKeyLocked(t *Tunnel, v *hsView) string {
	if v != nil && v.Active >= 0 && v.Active < len(v.Keys) {
		return v.Keys[v.Active]
	}
	if t.HSPin != "" {
		return t.HSPin
	}
	return t.Active + "|" + t.Family
}

// hsRemoveCheck says why path key can't be removed from t now ("" = it can), and the path.
// v is the switcher's last view (read outside the lock). Call inside the store lock.
func hsRemoveCheckLocked(t *Tunnel, v *hsView, key string) (HSPath, string) {
	if !t.HotStandby || t.Active == "" || len(t.Paths) == 0 {
		return HSPath{}, "this tunnel isn't running with hot standby"
	}
	var p HSPath
	found := false
	for _, o := range t.Paths {
		if o.Method+"|"+o.Family == key {
			p, found = o, true
		}
	}
	if !found {
		return HSPath{}, "that path isn't on this tunnel"
	}
	if p.Failed == "" {
		if hsUsersKeyLocked(t, v) == key {
			return p, "the users are on " + p.label() + " — move them to another path with \"use\" first"
		}
		if len(hsGood(t)) <= 1 {
			return p, p.label() + " is the last working path of this tunnel"
		}
		// working as the switcher sees it: with the users' path down, the one path still
		// answering is all they have to move to
		if v != nil && len(v.OK) == len(v.Keys) {
			self, others := false, 0
			for k, key2 := range v.Keys {
				if key2 == key {
					self = v.OK[k]
				} else if v.OK[k] {
					others++
				}
			}
			if self && others == 0 {
				return p, p.label() + " is the last working path of this tunnel"
			}
		}
	}
	return p, ""
}

// hsRemovePath takes path mid|fam off a running hot-standby tunnel for good (a "paths" job).
func (a *App) hsRemovePath(t *Tunnel, mid, fam string) (*Job, error) {
	key := mid + "|" + fam
	var why string
	v := a.hsViewOf(t.ID)
	a.store.View(func(*State) { _, why = hsRemoveCheckLocked(t, v, key) })
	if why != "" {
		return nil, fmt.Errorf("%s", why)
	}
	j, err := a.jobs.start(t.ID, "paths")
	if err != nil {
		return nil, err
	}
	// checked again with the job held: nothing else changes the paths now
	var p HSPath
	v = a.hsViewOf(t.ID)
	_ = a.store.Update(func(*State) error {
		if p, why = hsRemoveCheckLocked(t, v, key); why == "" && !contains(t.HSOff, key) {
			t.HSOff = append(append([]string(nil), t.HSOff...), key)
		}
		if why == "" { // removed by hand: no longer a path the user asked for
			var keep []string
			for _, k := range t.HSWant {
				if k != key {
					keep = append(keep, k)
				}
			}
			t.HSWant = keep
		}
		return nil
	})
	if why != "" {
		j.log("ERROR: %s", why)
		j.finish("error")
		a.jobs.done(j)
		return nil, fmt.Errorf("%s", why)
	}
	go func() {
		defer a.jobs.done(j)
		ctx, cancel := j.context(5 * time.Minute)
		defer cancel()
		t0 := time.Now()
		j.log("removing %s by hand — auto mode and Repair won't add it back; the other paths and their users are left alone", p.label())
		if err := a.hsRemoveRun(ctx, j, t, p); err != nil {
			j.log("ERROR: %v", err)
			j.log("failed after %.1f s", time.Since(t0).Seconds())
			j.finish("failed")
			return
		}
		// a Stop + Start plans the paths from the tunnel's own method: that is never the
		// removed one (hsUpdatePathsRun moved Active off it; Selected follows)
		_ = a.store.Update(func(*State) error {
			if contains(t.HSOff, t.Selected+"|"+t.Family) {
				t.Selected = t.Active
			}
			return nil
		})
		j.log("done in %.1f s", time.Since(t0).Seconds())
		j.finish("ok")
	}()
	return j, nil
}

// hsRemoveRun takes path p out of t's running switcher and stops it, and nothing else: the
// switcher gets the list without p (reloaded in place; users on p, which the checks before
// rule out, would be moved to another path first), then p's unit and files go on both
// servers at once. The other paths, their units and options are not touched.
func (a *App) hsRemoveRun(ctx context.Context, j *Job, t *Tunnel, p HSPath) error {
	key := p.Method + "|" + p.Family
	var before, left, good []HSPath
	a.store.View(func(*State) {
		before = hsGood(t)
		for _, o := range t.Paths {
			if o.Method+"|"+o.Family != key {
				left = append(left, o)
			}
		}
	})
	for _, o := range left {
		if o.Failed == "" {
			good = append(good, o)
		}
	}
	if len(good) == 0 {
		return fmt.Errorf("no path would be left")
	}
	if p.Failed != "" {
		// it never ran (its deploy failed and was cleaned up then): no switcher knows it
		_ = a.store.Update(func(*State) error { t.Paths = left; return nil })
		j.log("%s never came up here — nothing to stop", p.label())
		return nil
	}
	ir, kh, irErr, khErr := a.hsHosts(ctx, t)
	if irErr != nil {
		return fmt.Errorf("Iran server: %w", irErr)
	}
	if khErr != nil {
		kh = nil // its teardown is kept as a cleanup, run once the server answers
		j.log("foreign server can't be reached now (%v) — %s is stopped there once it answers", khErr, p.label())
	}
	var oldPaths []HSPath
	var oldActive, oldFamily, oldPin string
	_ = a.store.Update(func(*State) error {
		oldPaths, oldActive, oldFamily, oldPin = t.Paths, t.Active, t.Family, t.HSPin
		t.Paths = left
		if t.HSPin == key {
			t.HSPin = ""
		}
		if t.Active == p.Method && t.Family == p.Family {
			t.Active, t.Family = good[0].Method, good[0].Family
		}
		return nil
	})
	if err := a.hsSwitcherUpdate(ctx, j, ir, t, before, good); err != nil {
		// the old switcher may still run with p: the panel keeps it as it was
		_ = a.store.Update(func(*State) error {
			t.Paths, t.Active, t.Family, t.HSPin = oldPaths, oldActive, oldFamily, oldPin
			return nil
		})
		return fmt.Errorf("switcher: %w", err)
	}
	t1 := time.Now()
	a.teardownPaths(ctx, ir, kh, t, []HSPath{p}) // both servers at once
	where := "both servers"
	if kh == nil {
		where = "the Iran server"
	}
	j.log("stopped %s and removed its files on %s (%.1f s)", p.label(), where, time.Since(t1).Seconds())
	return nil
}

// hsUnremove takes mid|fam off t's removed list (no job). Reports whether it was on it.
func (a *App) hsUnremove(t *Tunnel, mid, fam string) bool {
	key, was := mid+"|"+fam, false
	_ = a.store.Update(func(*State) error {
		var keep []string
		for _, k := range t.HSOff {
			if k == key {
				was = true
			} else {
				keep = append(keep, k)
			}
		}
		if was {
			t.HSOff = keep
		}
		return nil
	})
	return was
}

// hsRestorePath puts a removed path back: off the list, and started on a running tunnel
// (nil job: nothing to start now — stopped, busy, or the route leaves it out).
func (a *App) hsRestorePath(t *Tunnel, mid, fam string) (*Job, error) {
	if !a.hsUnremove(t, mid, fam) {
		return nil, fmt.Errorf("that path isn't removed on this tunnel")
	}
	a.hsWantPath(t, mid+"|"+fam, true) // put back by hand: auto mode keeps it (hscost.go)
	if a.routeSkipped(t.ServerID, t.ForeignID, mid, fam) {
		// the route leaves it out: put back on the tunnel, but nothing starts until it is
		// switched on for the route — said, not a silent "put back"
		return nil, errHSRouteOff
	}
	var up bool
	a.store.View(func(*State) { up = t.HotStandby && t.Active != "" && len(t.Paths) > 0 })
	if !up {
		return nil, nil
	}
	j, err := a.hsUpdatePaths(t)
	if err != nil {
		// a job holds the tunnel (a Start, a retry, Repair): the path is put back already, so a
		// 409 read as "nothing happened" — it starts once that job ends, like a route switch
		go a.hsSyncPaths(t)
		return nil, errHSBusy
	}
	return j, nil
}

// errHSRouteOff: put back on the tunnel, but the route leaves the method out (Routes page).
var errHSRouteOff = fmt.Errorf("put back, but it is switched off for this route on the Routes page — it starts once it is switched on there")

// hsWantRouteOffLocked: t's paths chosen by hand (HSWant) that its route leaves out — the
// route wins, so they don't run. A removed one (HSOff) is listed under removed paths instead.
// Call inside the store lock.
func hsWantRouteOffLocked(st *State, t *Tunnel) []string {
	skip := st.RouteSkip[routeKey(t.ServerID, t.ForeignID)]
	var out []string
	for _, k := range t.HSWant {
		if contains(skip, k) && !contains(t.HSOff, k) {
			out = append(out, k)
		}
	}
	return out
}

// errHSBusy: put back, and started once the job that holds the tunnel ends.
var errHSBusy = fmt.Errorf("put back — another job runs on this tunnel now; the path starts as soon as it ends")

func hsPathArg(path string) (mid, fam string, ok bool) {
	mid, fam, _ = strings.Cut(path, "|")
	return mid, fam, methodByID[mid] != nil && (fam == "v4" || fam == "v6")
}

// tunnelHSRemove: POST {id, path: "method|family"} → {job}.
func (s *Server2) tunnelHSRemove(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Path string }
	_ = readJSON(r, &in)
	t := s.app.store.Tunnel(in.ID)
	if t == nil {
		httpErr(w, 404, "tunnel not found")
		return
	}
	mid, fam, ok := hsPathArg(in.Path)
	if !ok {
		httpErr(w, 400, "bad path")
		return
	}
	j, err := s.app.hsRemovePath(t, mid, fam)
	if err != nil {
		httpErr(w, 409, err.Error())
		return
	}
	writeJSON(w, map[string]string{"job": j.ID})
}

// tunnelHSRestore: POST {id, path} → {job} ("" when nothing had to start now).
func (s *Server2) tunnelHSRestore(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Path string }
	_ = readJSON(r, &in)
	t := s.app.store.Tunnel(in.ID)
	if t == nil {
		httpErr(w, 404, "tunnel not found")
		return
	}
	mid, fam, ok := hsPathArg(in.Path)
	if !ok {
		httpErr(w, 400, "bad path")
		return
	}
	j, err := s.app.hsRestorePath(t, mid, fam)
	if err == errHSBusy || err == errHSRouteOff {
		writeJSON(w, map[string]string{"job": "", "note": err.Error()})
		return
	}
	if err != nil {
		httpErr(w, 409, err.Error())
		return
	}
	out := map[string]string{"job": ""}
	if j != nil {
		out["job"] = j.ID
	}
	writeJSON(w, out)
}

// tunnelHSRestart: POST {id, path} → {job}: restart only that path's cores (downcause.go).
func (s *Server2) tunnelHSRestart(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Path string }
	_ = readJSON(r, &in)
	t := s.app.store.Tunnel(in.ID)
	if t == nil {
		httpErr(w, 404, "tunnel not found")
		return
	}
	mid, fam, ok := hsPathArg(in.Path)
	if !ok {
		httpErr(w, 400, "bad path")
		return
	}
	j, err := s.app.hsRestartJob(t, mid, fam)
	if err != nil {
		httpErr(w, 409, err.Error())
		return
	}
	writeJSON(w, map[string]string{"job": j.ID})
}
