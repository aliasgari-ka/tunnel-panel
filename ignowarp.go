package main

// "WARP refuses signed-in users": a person's mark on a server's Google. On 2026-12-04 signed-in
// users of xe108 and usa-kharej got "Gemini isn't supported in your country" on their WARP IPv6
// while everything the panel can see without an account passed: the page placed the IP in GB /
// US, its country code was fine and even a signed-out question was answered. Only the users saw
// it. With the mark set, nothing puts that server's Google on a WARP again: not a pin, not the
// bulk route change, not the Google ladder (a scheduled check had pinned both back to WARP IPv6
// five minutes after they were moved to relays).

import (
	"strconv"
	"strings"
)

// igNoWarpSvcs: the services the mark exists for.
var igNoWarpSvcs = map[string]bool{"GOOGLE": true}

const igNoWarpWhy = "WARP refuses this server's signed-in users (marked by hand)"

const igNoWarpRefusal = "Google on this server is marked \"WARP refuses signed-in users\": pick its own IP, IPv6, a proxy or another server's own IP (not its users' route, which can be on a WARP), or clear the mark first"

// igNoWarpRelayWhy: a marked service on a relay to another server's users' route.
const igNoWarpRelayWhy = "on a relay to another server's users' route, which can be on a WARP at any time: WARP refuses this server's signed-in users (marked by hand) - pin that server's own IP instead"

// igUsersRelay: via is proxy N, and the agent's proxy N is a relay to another server's users'
// route (its port 12370: whatever that server's routes are now - a WARP too), per inf.
func igUsersRelay(inf map[string]string, via string) bool {
	n, ok := igProxyNum(via)
	if !ok {
		return false
	}
	r, rel := igRelays(inf)[n]
	return rel && r[1] == strconv.Itoa(gemRelayPort)
}

// igNoWarpOn: the server's svc carries the mark.
func igNoWarpOn(recs map[string]*IgAutoSvc, svc string) bool {
	rec := recs[strings.ToUpper(strings.TrimSpace(svc))]
	return rec != nil && rec.NoWarp
}

// igNoWarpBad: a route change that would put a marked service on a WARP. svc "ALL" (the agent's
// "route ALL …") moves every service, the marked ones too.
func (a *App) igNoWarpBad(srvID, svc, via string) bool {
	if igUsersRelay(a.igInfoMem(srvID), via) {
		// another server's users' route: on a WARP whenever that server's route is (2026-12-04)
		return a.igNoWarpMarked(srvID, svc)
	}
	if !igIsWarp(strings.TrimSuffix(strings.TrimSpace(via), "+")) {
		return false
	}
	return a.igNoWarpMarked(srvID, svc)
}

// igNoWarpMarked: svc (or, for "ALL", any service) of the server carries the mark.
func (a *App) igNoWarpMarked(srvID, svc string) bool {
	recs := a.igSvcRecs(srvID)
	if strings.EqualFold(strings.TrimSpace(svc), "ALL") {
		for k := range igNoWarpSvcs {
			if igNoWarpOn(recs, k) {
				return true
			}
		}
		return false
	}
	return igNoWarpOn(recs, svc)
}

// igNoWarpClear: what setting the mark does to the automatic record. A WARP the ladder had picked
// (Cur) or wants back (Want) is forgotten, so neither "back on the preferred exit" nor the stray
// restore can put the service on a WARP again (2026-12-04 bug hunt: Want=direct, Cur=warp6 sent a
// marked Google back to WARP two checks later).
func igNoWarpClear(s *IgAutoSvc) {
	if igIsWarp(s.Cur) {
		s.Cur, s.Why, s.Since, s.Next, s.Tries = "", "", 0, 0, 0
	}
	if igIsWarp(s.Want) {
		s.Want = ""
	}
}

// igNoWarpLadder leaves the WARP steps out of a marked service's ladder.
func igNoWarpLadder(ladder []string, marked bool) []string {
	if !marked {
		return ladder
	}
	out := ladder[:0:0]
	for _, c := range ladder {
		if !igIsWarp(strings.TrimSuffix(c, "+")) {
			out = append(out, c)
		}
	}
	return out
}
