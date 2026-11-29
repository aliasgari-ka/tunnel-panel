package main

// One exit switch per service on the server page (Instagram, Gemini, YouTube Music): every
// exit the service can take, each with its last reading on the users' route, a click that pins
// it through igAutoSet (so it lands in the history and the panel's loops leave it alone), and
// the test that runs right after the switch.
//
// The readings are remembered per exit, not only for the exit in use: "WARP 3 read Germany at
// 14:10" stays true after Google moved on to WARP 4, so the switch can say which exits passed.
// Memory only (a restart forgets them; the loops read the exits in use again within minutes).
//
// A WARP number can be pinned too ("Gemini via WARP 3"): the agent moves Google between its own
// WARPs by itself (a fresh IP every few minutes, another WARP when one fails); the panel puts it
// back on the pinned WARP at its next check while that WARP is up.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// igSeen is one exit's last reading of one service.
type igSeen struct {
	OK    string `json:"ok"`              // ok | bad
	Where string `json:"where,omitempty"` // the country / place the service saw
	Why   string `json:"why,omitempty"`   // bad: why
	At    int64  `json:"at"`
}

// readings older than this are dropped (the page calls them old well before)
const igSeenKeep = 48 * time.Hour

var igSeenMem = struct {
	sync.Mutex
	m map[string]map[string]map[string]igSeen // server -> service -> exit key
}{m: map[string]map[string]map[string]igSeen{}}

// igSeenKey names an exit: the route, and on a WARP route the WARP number ("warp6:3").
// "warp" alone = WARP without a known number (the pool, an older agent).
func igSeenKey(route, warp string) string {
	if igIsWarp(route) && warp != "" && warp != "-" && warp != "0" {
		return route + ":" + warp
	}
	return route
}

func igSeenPut(id, svc, key, ok, where, why string, at time.Time) {
	if id == "" || key == "" || (ok != "ok" && ok != "bad") {
		return
	}
	igSeenMem.Lock()
	defer igSeenMem.Unlock()
	m := igSeenMem.m[id]
	if m == nil {
		m = map[string]map[string]igSeen{}
		igSeenMem.m[id] = m
	}
	if m[svc] == nil {
		m[svc] = map[string]igSeen{}
	}
	m[svc][key] = igSeen{OK: ok, Where: where, Why: why, At: at.Unix()}
}

// igSeenOf: a copy of one server's readings (the old ones dropped).
func igSeenOf(id string) map[string]map[string]igSeen {
	igSeenMem.Lock()
	defer igSeenMem.Unlock()
	cut := time.Now().Add(-igSeenKeep).Unix()
	var out map[string]map[string]igSeen
	for svc, m := range igSeenMem.m[id] {
		for k, s := range m {
			if s.At < cut {
				delete(m, k)
				continue
			}
			if out == nil {
				out = map[string]map[string]igSeen{}
			}
			if out[svc] == nil {
				out[svc] = map[string]igSeen{}
			}
			out[svc][k] = s
		}
	}
	return out
}

// igSeenIG keeps Instagram's readings of a probe: the users' route (L, on route + the WARP in
// use) and, after a scan, every exit (the WARP test ports read the family Instagram is on).
func igSeenIG(id string, p igProbe, route, active string, at time.Time) {
	if p.Relay && route != "" {
		igSeenPut(id, "IG", igSeenKey(route, active), igSeenOKIG(p.Live), p.Live, igWhyBad(p.Live), at)
	}
	fam := "warp"
	if route == "warp6" {
		fam = "warp6"
	}
	for _, e := range p.Exits {
		key := e.Route
		if n := strings.TrimPrefix(e.Route, "warp"); n != e.Route && n != "" && n != "6" {
			key = fam + ":" + n
		}
		igSeenPut(id, "IG", key, igSeenOKIG(e.CC), e.CC, igWhyBad(e.CC), at)
	}
}

func igSeenOKIG(cc string) string {
	if cc == "" || igNoMusic(cc) {
		return "bad"
	}
	return "ok"
}

// ---- a pinned WARP number

// igPinWarpOK: a WARP number may be pinned for this service on this route.
func igPinWarpOK(svc, via string, n int) bool {
	return n > 0 && n < 100 && (svc == "IG" || svc == "GOOGLE") && igIsWarp(via)
}

// igPinWarpUse puts the service on WARP n now (the agent's own switch, live): "" or why not.
func (a *App) igPinWarpUse(ctx context.Context, srv *Server, svc string, n int) string {
	args := []string{"google", "use", strconv.Itoa(n)}
	if svc == "IG" {
		args = []string{"warp", "use", strconv.Itoa(n)}
	}
	rc, out := a.igRun(ctx, srv, args, "", 120, nil)
	a.igForget(srv.ID)
	if rc != 0 {
		return clipTo(agentLine(srv, out), 160)
	}
	return ""
}

// a failed put-back is tried again after this (the pinned WARP is down / in the wrong country:
// the agent's failover holds another one meanwhile, as a pin promises)
const igPinKeepWait = 30 * time.Minute

var igPinKeepMem = struct {
	sync.Mutex
	next map[string]time.Time
}{next: map[string]time.Time{}}

// igPinWarpKeep: the service is pinned to WARP n but the agent has it on cur: back on n.
// true = moved back.
func (a *App) igPinWarpKeep(ctx context.Context, srv *Server, svc string, n int, cur string) bool {
	if n <= 0 || cur == strconv.Itoa(n) {
		return false
	}
	k := srv.ID + "/" + svc
	igPinKeepMem.Lock()
	wait := time.Now().Before(igPinKeepMem.next[k])
	igPinKeepMem.Unlock()
	if wait {
		return false
	}
	if why := a.igPinWarpUse(ctx, srv, svc, n); why != "" {
		igPinKeepMem.Lock()
		igPinKeepMem.next[k] = time.Now().Add(igPinKeepWait)
		igPinKeepMem.Unlock()
		a.igAutoLog(srv, svc, "info", fmt.Sprintf("%s: pinned WARP %d not taken back (%s) - the agent keeps WARP %s for now", igSvcName(svc), n, why, orDash(cur)))
		return false
	}
	a.igAutoLog(srv, svc, "info", fmt.Sprintf("%s: back on the pinned WARP %d (the agent had moved it to WARP %s)", igSvcName(svc), n, orDash(cur)))
	return true
}

// ---- POST /api/igproxy/exit/test {ID, Svc}: the test right after a switch
//
// Gemini: the users' route through the relay 12370 and the test browser's signed-out check of
// it (no account: the test account never leaves its own IP, so signed-in use is not proven);
// YouTube Music: its region page on the same route; Instagram: its country on the users' route,
// or with Scan every exit at once (own IP, each outbound, each WARP).

type igExitTest struct {
	OK    string      `json:"ok"` // ok | bad | "" (no answer)
	Where string      `json:"where,omitempty"`
	Why   string      `json:"why,omitempty"`
	Key   string      `json:"key,omitempty"` // the exit it was read on
	View  *igAutoView `json:"view"`
}

func (s *Server2) igExitTestAPI(w http.ResponseWriter, r *http.Request) {
	user, admin := s.who(r)
	var in struct {
		ID, Svc string
		Scan    bool
	}
	if err := readJSON(r, &in); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	x, err := s.igServer(user, admin, in.ID)
	if err == nil && !igAutoSvcOK[in.Svc] {
		err = fmt.Errorf("unknown service")
	}
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	out, err := s.app.igExitTest(ctx, x, in.Svc, in.Scan)
	if err != nil {
		httpErr(w, 502, err.Error())
		return
	}
	out.View = s.app.igAutoViewOf(x.ID)
	writeJSON(w, out)
}

func (a *App) igExitTest(ctx context.Context, srv *Server, svc string, scan bool) (igExitTest, error) {
	var out igExitTest
	a.igForget(srv.ID)
	inf := a.igInfo(ctx, srv)
	if svc == "IG" {
		p, err := a.igAutoProbe(ctx, srv, scan)
		if err != nil {
			return out, err
		}
		if !p.Relay {
			return out, fmt.Errorf("the users'-route relay isn't running here: update the agent")
		}
		route := inf["ig"]
		if p.Route != "" {
			route = p.Route
		}
		act := ""
		if inf["mode"] != "BALANCE" {
			act = inf["active"]
		}
		igSeenIG(srv.ID, p, route, act, time.Now())
		if p.Live != "" {
			a.igAutoMark(srv.ID, p, 0) // the card follows the reading (a bad one is counted by the loop)
		}
		out.Key, out.Where, out.OK = igSeenKey(route, act), p.Live, igSeenOKIG(p.Live)
		if p.Live == "" {
			out.OK, out.Why = "", "no answer"
		} else if out.OK == "bad" {
			out.Why = igWhyBad(p.Live)
		}
		return out, nil
	}
	read := a.igExRun(ctx, srv, []string{svc}, gemRelayPort)
	if read == nil || read[svc] == nil {
		return out, fmt.Errorf("the users' route could not be read")
	}
	rd := read[svc]
	if svc == "GOOGLE" {
		a.igExPlace(ctx, srv, rd, true)
	}
	v, why := igExVerdict(svc, rd)
	igExMark(srv.ID, svc, rd, v, why)
	out.OK, out.Why, out.Where, out.Key = v, why, igExWhere(svc, rd), igSeenKey(rd.Route, rd.Exit)
	return out, nil
}
