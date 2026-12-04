package main

// A proxy removed from a server renumbers the ones after it.
//
// The agent's "proxy del N" moves every route on proxy M > N to proxy M-1, and a route on proxy N
// to "proxy" (all proxies). The panel's own records of that server (IgAutoSvc Pin / Want / Cur)
// name a proxy by number too and never followed: xe108's Google is pinned to "proxy5"; with proxy
// 3 removed the agent puts it on proxy4 (the same proxy) while the pin still says proxy5 - another
// proxy, or none. The next check reads route != pin and puts Google "back" on proxy5: a different
// exit nobody chose (2026-12-04 bug hunt).
//
// So every "proxy del" the panel runs is followed by igPinsAfterDel, which renumbers the records
// the same way. A pin on the removed proxy itself is dropped (the person is told): the agent has
// moved the service to all proxies, and a pin to a proxy that no longer exists cannot be kept.

import (
	"fmt"
	"strconv"
	"strings"
)

// igProxyRenum: route after "proxy del n". gone = the route was proxy n itself.
func igProxyRenum(route string, n int) (string, bool) {
	p, ok := igProxyNum(route)
	if !ok || n < 1 {
		return route, false
	}
	switch {
	case p == n:
		return "", true
	case p > n:
		return "proxy" + strconv.Itoa(p-1), false
	}
	return route, false
}

// igProxyNum: N of "proxyN" (a trailing "+" is no part of it).
func igProxyNum(route string) (int, bool) {
	r := strings.TrimSuffix(strings.TrimSpace(route), "+")
	if !strings.HasPrefix(r, "proxy") {
		return 0, false
	}
	p, err := strconv.Atoi(r[len("proxy"):])
	if err != nil || p < 1 {
		return 0, false
	}
	return p, true
}

// igPinsRenum applies "proxy del n" to one record; it returns what it says to the person ("" =
// nothing to say).
func igPinsRenum(s *IgAutoSvc, n int) string {
	said := ""
	if v, gone := igProxyRenum(s.Pin, n); gone {
		said = "pinned to proxy " + strconv.Itoa(n) + ", which was removed: the pin is dropped (the agent put it on all proxies)"
		s.Pin = ""
	} else {
		s.Pin = v
	}
	if v, gone := igProxyRenum(s.Want, n); gone {
		s.Want = ""
	} else {
		s.Want = v
	}
	if v, gone := igProxyRenum(s.Cur, n); gone {
		s.Cur, s.Why, s.Since, s.Next, s.Tries = "", "", 0, 0, 0
	} else {
		s.Cur = v
	}
	return said
}

// igPinsAfterDel: proxy n was removed from srv: renumber its records (pins, preferred and
// current exits) as the agent renumbered its routes.
func (a *App) igPinsAfterDel(srv *Server, n int) {
	if srv == nil || n < 1 {
		return
	}
	var keys []string
	a.store.View(func(st *State) {
		id := srv.ID
		if d := igTwinMap(st.Servers)[id]; d != "" {
			id = d
		}
		for k := range st.IgAuto[id] {
			keys = append(keys, k)
		}
	})
	for _, k := range keys {
		said := ""
		a.igAutoPut(srv.ID, k, func(s *IgAutoSvc) { said = igPinsRenum(s, n) })
		if said != "" {
			a.igAutoLog(srv, k, "info", said)
			a.push(fmt.Sprintf("📌 %s: %s %s", igLabel(srv), k, said))
		}
	}
}
