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
// So the panel keeps each server's proxy list as last seen (State.IgPxList; the 10-minute Google
// check prints it, and every "proxy del" the panel runs reads it again) and, when it changed, moves
// every number in the records to where that same proxy (type, host, port) is now - whoever removed
// it: the panel, or a person on the server's shell. A pin on a proxy that is gone is dropped (the
// person is told): the agent has moved the service to all proxies.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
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

// igPinsRenum applies "proxy del n" to one record (when the list could not be read); it returns
// what it says to the person ("" = nothing to say).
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

// ---- the proxy list as last seen: removals made outside the panel too

// igPxListSh prints the server's proxy list: "PX type,host,port|…" ("PX -" = none). Only the
// first three fields: a proxy's user and password never leave the server.
const igPxListSh = `echo "PX $(awk 'NF>=3 {printf "%s%s,%s,%s", (c++ ? "|" : ""), $1, $2, $3}' /etc/igproxy/proxies 2>/dev/null | grep . || echo -)"
`

// igPxListParse finds the PX line ("" list, false = not there).
func igPxListParse(lines []string) ([]string, bool) {
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "PX ") {
			continue
		}
		v := strings.TrimSpace(l[3:])
		if v == "-" || v == "" {
			return []string{}, true
		}
		return strings.Split(v, "|"), true
	}
	return nil, false
}

// igPxRemap: where each proxy of the old list is in cur, by its address (type, host, port): old
// number -> new number, 0 = gone. Matching by address, not position, also gets a proxy removed
// and added again, or a list edited by hand, right: a pin follows its own proxy.
func igPxRemap(old, cur []string) map[int]int {
	used := make([]bool, len(cur))
	m := map[int]int{}
	for i, o := range old {
		m[i+1] = 0
		for j, c := range cur {
			if !used[j] && c == o {
				used[j] = true
				m[i+1] = j + 1
				break
			}
		}
	}
	return m
}

// igRouteMap: route under that mapping (gone = it named a proxy that is no longer there). A
// number beyond the old list is not known and stays.
func igRouteMap(route string, m map[int]int) (string, bool) {
	p, ok := igProxyNum(route)
	if !ok {
		return route, false
	}
	n, known := m[p]
	switch {
	case !known:
		return route, false
	case n == 0:
		return "", true
	}
	return "proxy" + strconv.Itoa(n), false
}

// igPinsMap applies the mapping to one record; it returns what it says to the person.
func igPinsMap(s *IgAutoSvc, m map[int]int) string {
	said := ""
	old := s.Pin
	if v, gone := igRouteMap(s.Pin, m); gone {
		said = "pinned to " + igRouteWord(old) + ", which was removed from the server: the pin is dropped (the agent put it on all proxies)"
		s.Pin = ""
	} else {
		s.Pin = v
	}
	if v, gone := igRouteMap(s.Want, m); gone {
		s.Want = ""
	} else {
		s.Want = v
	}
	if v, gone := igRouteMap(s.Cur, m); gone {
		s.Cur, s.Why, s.Since, s.Next, s.Tries = "", "", 0, 0, 0
	} else {
		s.Cur = v
	}
	return said
}

var igPxSyncMu sync.Mutex // one comparison at a time: a removal is renumbered exactly once

// igPxSync compares the server's proxy list with the one seen last and renumbers the records
// for every proxy removed since, by the panel or anybody else.
func (a *App) igPxSync(srv *Server, cur []string) {
	if srv == nil || cur == nil {
		return
	}
	igPxSyncMu.Lock()
	defer igPxSyncMu.Unlock()
	id := srv.ID
	var old []string
	had := false
	a.store.View(func(st *State) {
		if d := igTwinMap(st.Servers)[id]; d != "" {
			id = d
		}
		old, had = st.IgPxList[id]
	})
	if had {
		m := igPxRemap(old, cur)
		moved := false
		for o, n := range m {
			moved = moved || o != n
		}
		if moved {
			a.igPinsEach(srv, func(s *IgAutoSvc) string { return igPinsMap(s, m) })
		}
	}
	_ = a.store.Update(func(st *State) error {
		if st.IgPxList == nil {
			st.IgPxList = map[string][]string{}
		}
		st.IgPxList[id] = append([]string(nil), cur...)
		return nil
	})
}

// igPxRead reads the server's proxy list now.
func (a *App) igPxRead(ctx context.Context, srv *Server) ([]string, bool) {
	c, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	rc, lines, err := a.igShell(c, srv, igPxListSh+"echo __RC=0\n", 40*time.Second)
	if err != nil || rc != 0 {
		return nil, false
	}
	return igPxListParse(lines)
}

// igPinsAfterDel: the panel just removed proxy n from srv. The list is read again and compared
// (igPxSync), so a removal the 10-minute check sees as well is renumbered once. Without a list
// seen before, or when the server does not answer, proxy n is renumbered by its number.
func (a *App) igPinsAfterDel(ctx context.Context, srv *Server, n int) {
	if srv == nil || n < 1 {
		return
	}
	had := false
	a.store.View(func(st *State) {
		id := srv.ID
		if d := igTwinMap(st.Servers)[id]; d != "" {
			id = d
		}
		_, had = st.IgPxList[id]
	})
	if had {
		if cur, ok := a.igPxRead(ctx, srv); ok {
			a.igPxSync(srv, cur)
			return
		}
	}
	igPxSyncMu.Lock()
	a.igPinsEach(srv, func(s *IgAutoSvc) string { return igPinsRenum(s, n) })
	_ = a.store.Update(func(st *State) error { // keep the stored list in step
		id := srv.ID
		if d := igTwinMap(st.Servers)[id]; d != "" {
			id = d
		}
		if l, ok := st.IgPxList[id]; ok && n <= len(l) {
			st.IgPxList[id] = append(append([]string(nil), l[:n-1]...), l[n:]...)
		}
		return nil
	})
	igPxSyncMu.Unlock()
	if !had {
		if cur, ok := a.igPxRead(ctx, srv); ok {
			a.igPxSync(srv, cur) // the first list: kept, nothing compared
		}
	}
}

// igPinsEach runs fn over srv's records (pins, preferred and current exits) and tells the person
// what it says.
func (a *App) igPinsEach(srv *Server, fn func(s *IgAutoSvc) string) {
	if srv == nil {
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
		a.igAutoPut(srv.ID, k, func(s *IgAutoSvc) { said = fn(s) })
		if said != "" {
			a.igAutoLog(srv, k, "info", said)
			a.push(fmt.Sprintf("📌 %s: %s %s", igLabel(srv), k, said))
		}
	}
}
