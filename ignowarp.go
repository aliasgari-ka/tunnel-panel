package main

// "WARP refuses signed-in users": a person's mark on a server's Google. On 2026-12-04 signed-in
// users of xe108 and usa-kharej got "Gemini isn't supported in your country" on their WARP IPv6
// while everything the panel can see without an account passed: the page placed the IP in GB /
// US, its country code was fine and even a signed-out question was answered. Only the users saw
// it. With the mark set, nothing puts that server's Google on a WARP again: not a pin, not the
// bulk route change, not the Google ladder (a scheduled check had pinned both back to WARP IPv6
// five minutes after they were moved to relays).

import "strings"

// igNoWarpSvcs: the services the mark exists for.
var igNoWarpSvcs = map[string]bool{"GOOGLE": true}

const igNoWarpWhy = "WARP refuses this server's signed-in users (marked by hand)"

const igNoWarpRefusal = "Google on this server is marked \"WARP refuses signed-in users\": pick its own IP, IPv6 or a proxy, or clear the mark first"

// igNoWarpOn: the server's svc carries the mark.
func igNoWarpOn(recs map[string]*IgAutoSvc, svc string) bool {
	rec := recs[strings.ToUpper(strings.TrimSpace(svc))]
	return rec != nil && rec.NoWarp
}

// igNoWarpBad: a route change that would put a marked service on a WARP.
func (a *App) igNoWarpBad(srvID, svc, via string) bool {
	if !igIsWarp(strings.TrimSuffix(strings.TrimSpace(via), "+")) {
		return false
	}
	return igNoWarpOn(a.igSvcRecs(srvID), svc)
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
