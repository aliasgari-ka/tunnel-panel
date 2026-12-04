package main

// Ad blocking by default (dnsads.go does the work on a server's resolver).
//
// 2026-12-05: ad blocking was to become the default (new servers, and all from the night of
// 2026-12-07). Withdrawn the same night: on usa-kharej signed-in Gemini said "not supported in your
// country" for every account while the list refused Google's own ogads-pa.clients6.google.com and
// www.googletagmanager.com, and came back once ad blocking was off. The default is OFF: only a hand
// "on" from the Routes tab blocks ads. Server.AdBlock: "on", "off", or "" = the default (off).
//
// adsLoop makes each machine's resolver match: a default "on" is applied at night only (unbound
// restarts once: a few seconds without DNS), a hand change at once by the API. A hand "off" is
// enforced; the default never turns ad blocking off on a server where someone turned it on.

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

// adsDefaultOn: the default for a server with no hand choice (off since 2026-12-05, see above).
const adsDefaultOn = false

const (
	adsTick  = 30 * time.Minute
	adsRetry = 6 * time.Hour
)

// adsWant: should this server's resolver refuse ad domains now?
func adsWant(srv *Server, now time.Time) bool {
	switch srv.AdBlock {
	case "on":
		return true
	case "off":
		return false
	}
	return adsDefaultOn
}

// adsNewChoice is the AdBlock of a server that has just been put on the IG Routing page: the
// choice of the same machine's other entry when there is one, else the default ("" = off).
func adsNewChoice(st *State, srv *Server) string {
	if srv.AdBlock != "" {
		return srv.AdBlock
	}
	for _, x := range st.Servers {
		if x.ID != srv.ID && x.IPv4 != "" && x.IPv4 == srv.IPv4 && x.AdBlock != "" {
			return x.AdBlock
		}
	}
	return ""
}

// adsProbe prints "A <pin> <zones>": pin 1 = the panel's resolver pin, 3 = the owner put the old
// DNS back, 0 = neither; zones = ad domains refused now (0 = no ad blocking).
const adsProbe = `p=0; [ -f ` + dnsPinMark + ` ] && p=1; [ -f ` + dnsPinOff + ` ] && p=3
n=0; [ -f ` + dnsAdsMark + ` ] && n=$(grep -c local-zone ` + dnsAdsConf + ` 2>/dev/null)
echo "A $p ${n:-0}"; echo __RC=0
`

func adsParse(lines []string) (pin, n int, ok bool) {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) == 3 && f[0] == "A" {
			p, e1 := strconv.Atoi(f[1])
			c, e2 := strconv.Atoi(f[2])
			if e1 == nil && e2 == nil {
				return p, c, true
			}
		}
	}
	return 0, 0, false
}

// what the panel last saw on each machine (by IPv4); memory only
type adsSeen struct {
	N    int    // ad domains refused (-1 = not read yet)
	Why  string // why the wanted state could not be made
	At   int64
	Next int64 // no new try before this (after a failure)
}

var adsMem = struct {
	sync.Mutex
	m map[string]*adsSeen
}{m: map[string]*adsSeen{}}

func adsNote(ip string, f func(*adsSeen)) {
	adsMem.Lock()
	defer adsMem.Unlock()
	s := adsMem.m[ip]
	if s == nil {
		s = &adsSeen{N: -1}
		adsMem.m[ip] = s
	}
	f(s)
}

func adsGet(ip string) adsSeen {
	adsMem.Lock()
	defer adsMem.Unlock()
	if s := adsMem.m[ip]; s != nil {
		return *s
	}
	return adsSeen{N: -1}
}

// adsView is the Routes tab's ad-blocker line.
type adsView struct {
	Set  string `json:"set,omitempty"` // "on" / "off" by hand, "" = the default
	Want bool   `json:"want"`          // ad blocking is wanted now
	N    int    `json:"n"`             // ad domains refused now (-1 = not read yet)
	From int64  `json:"from,omitempty"`
	Why  string `json:"why,omitempty"`
}

func adsViewOf(srv *Server, now time.Time) *adsView {
	s := adsGet(srv.IPv4)
	return &adsView{Set: srv.AdBlock, Want: adsWant(srv, now), N: s.N, Why: s.Why}
}

// adsSetChoice stores a hand choice on every entry of the machine.
func (a *App) adsSetChoice(srv *Server, v string) {
	_ = a.store.Update(func(st *State) error {
		for _, x := range st.Servers {
			if x.ID == srv.ID || (srv.IPv4 != "" && x.IPv4 == srv.IPv4) {
				x.AdBlock = v
			}
		}
		return nil
	})
}

func (a *App) adsLoop() {
	time.Sleep(dnsExitFirst + 5*time.Minute)
	for ; ; time.Sleep(adsTick) {
		a.adsPass(time.Now())
	}
}

// adsPass reads each machine once and turns ad blocking on or off where it differs from the wish.
func (a *App) adsPass(now time.Time) {
	var list []*Server
	a.store.View(func(st *State) {
		for _, x := range igDrivers(st.Servers) {
			if x.Role == "foreign" && x.IPv4 != "" {
				c := *x
				list = append(list, &c)
			}
		}
	})
	for _, x := range list {
		if s := adsGet(x.IPv4); s.Next > now.Unix() {
			continue
		}
		a.adsOne(x, now)
	}
}

func (a *App) adsOne(x *Server, now time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsPinTmo+dnsAdsTmo)
	defer cancel()
	rc, lines, err := a.igShell(ctx, x, adsProbe, 60*time.Second)
	pin, n, ok := adsParse(lines)
	if err != nil || rc != 0 || !ok {
		return // unreachable now: the next pass reads it again
	}
	adsNote(x.IPv4, func(s *adsSeen) { s.N, s.At = n, now.Unix() })
	fail := func(why string) {
		adsNote(x.IPv4, func(s *adsSeen) { s.Why, s.Next = why, now.Add(adsRetry).Unix() })
	}
	switch adsAction(x, pin, n, now) {
	case "on":
		got, err := a.dnsAdsRun(ctx, x, true)
		if err != nil {
			fail(err.Error())
			return
		}
		adsNote(x.IPv4, func(s *adsSeen) { s.N, s.Why, s.Next = got, "", 0 })
	case "off":
		if _, err := a.dnsAdsRun(ctx, x, false); err != nil {
			fail(err.Error())
			return
		}
		adsNote(x.IPv4, func(s *adsSeen) { s.N, s.Why, s.Next = 0, "", 0 })
	case "owner-off":
		fail("the owner put the old DNS back, so this server's own resolver is not used")
	case "wait":
	default:
		adsNote(x.IPv4, func(s *adsSeen) { s.Why, s.Next = "", 0 })
	}
}

// adsAction: what the loop does on a server whose resolver pin state is pin (adsProbe) and that
// refuses n ad domains now: "on", "off", "wait" (the default waits for the night), "owner-off"
// (the owner put the old DNS back: the default does not undo that), or "" (nothing to do).
func adsAction(x *Server, pin, n int, now time.Time) string {
	want := adsWant(x, now)
	switch {
	case want && n == 0:
		if x.AdBlock == "" && !wpIsNight(now) {
			return "wait"
		}
		if pin == 3 && x.AdBlock != "on" {
			return "owner-off"
		}
		return "on"
	case !want && n > 0 && x.AdBlock == "off":
		return "off"
	}
	return ""
}
