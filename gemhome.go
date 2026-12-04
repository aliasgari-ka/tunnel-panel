package main

// The test account's home exit belongs to the test account alone.
//
// The Google test browser always goes out through gemHome, the panel host's own IP (its relay
// 12371, route "direct"). That holds only while no user's Google leaves from the same IP. On
// 2026-11-11 22:07 UTC the panel host's own users' Google was set to GOOGLE=direct (gemFix's
// "its own IP" candidate picks exactly that). From then on every Iranian user of the panel
// host reached Google, accounts.google.com included, from the account's IP. The user signed in
// at 22:39; by 2026-11-12 morning Google had ended the session again (SID cookies cleared,
// the rest of the profile intact, browser never restarted).
//
// So: the exit ladder (igexit.go) never offers the home server its own IP, the panel refuses that route there (one
// server or many), and gemHomeGuard puts it back within one gemAcctTick if anything else
// (a shell, an agent, the watch job) sets it anyway, and says so.
//
// GOOGLE=warp6 was not enough. The GOOGLE route covers only Gemini's list (gemini, accounts,
// www.google.com, googleapis ...); every other Google address of the users still left from the
// account's IP: mail.google.com, inbox.google.com, www.google.de, accounts.youtube.com, clients*.
// google.com, gstatic ... (about 900 connections in 76 minutes on 2026-11-12, each carrying
// strangers' Google sessions). The account was signed in at 11:39 UTC and out by 23:43 again.
// So the home server also keeps the agent's "gall" on (ALL Google on the GOOGLE route, YouTube
// video stays on its own IPv6): the guard turns it back on, the settings refuse turning it off.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// gemHomeSafeVia: where the home server's users' Google goes instead: a WARP (IPv6). Until
// 2026-12-04 it was the host's own IPv6 when it had one - but since 2026-11-25 the test account
// itself goes out from that /64 (gemhomev6.go), and the users' Google there (GOOGLE on ipv6 until
// 12-01, "Google places the users in Tehran Province, Iran") taught Google the whole /64 is Iran:
// on 12-04 every address of it read IR, the account's included, and Gemini refused the account.
// Other servers' /64s of the same provider read DE / US.
func gemHomeSafeVia(s *Server) string {
	return "warp6"
}

// gemHomeExitRoute: a route of the home server that leaves from the test account's own network:
// its IPv4 (direct) or its IPv6 /64 (ipv6, the agent's random addresses of the same /64).
func gemHomeExitRoute(via string) bool {
	via = strings.TrimSuffix(strings.TrimSpace(via), "+")
	return via == "direct" || via == "ipv6"
}

// gemHomeGoogleSvc: the services whose traffic is Google's (YouTube Music is Google too: Google
// places a network by every Google account it sees there).
func gemHomeGoogleSvc(svc string) bool {
	switch strings.ToUpper(strings.TrimSpace(svc)) {
	case "GOOGLE", "YTM", "ALL":
		return true
	}
	return false
}

// gemHomeHost is the IPv4 of the server the test account lives on (the panel host). The account
// itself goes out from that server's own IPv6 address (gemhomev6.go); the guard below still keeps
// the server's users' Google off its IPv4, which Google judges the server by as well.
func gemHomeHost() string {
	h, _, _ := net.SplitHostPort(gemHomeV4Relay)
	return h
}

// gemIsHome: does this server's own IP carry the test account?
func gemIsHome(s *Server) bool {
	return s != nil && s.IPv4 != "" && s.IPv4 == gemHomeHost()
}

// gemHomeRouteBad: a route change that would put users' Google on the test account's IP.
func gemHomeRouteBad(s *Server, svc, via string) bool {
	return gemIsHome(s) && gemHomeGoogleSvc(svc) && gemHomeExitRoute(via)
}

const gemHomeRefusal = "the panel host's own IPv4 and IPv6 are the Google test account's exit: its users' Google and YouTube Music may not leave from them (Google signs the account out, or places the whole network in Iran) — pick warp6, warp or a proxy"

// gemHomeOptBad: a setting that would put users' Google on the test account's IP.
func gemHomeOptBad(s *Server, k, v string) bool {
	return gemIsHome(s) && k == "gall" && strings.EqualFold(strings.TrimSpace(v), "off")
}

const gemHomeOptRefusal = "on the panel host \"All of Google\" stays on: otherwise its users' Gmail, Search and YouTube sign-in leave from the Google test account's own IP and Google signs the account out"

// gemHomeRisk: what the home server's info says is wrong ("" = nothing).
func gemHomeRisk(inf map[string]string) string {
	var why []string
	if gemHomeExitRoute(inf["google"]) {
		why = append(why, "the panel host's users' Google went out through the test account's own network (route GOOGLE="+inf["google"]+"): Google saw the account among many strangers' traffic")
	}
	if gemHomeExitRoute(inf["ytm"]) {
		why = append(why, "the panel host's users' YouTube Music went out through the test account's own network (route YTM="+inf["ytm"]+"): Google places that network by the Iranian accounts it sees there")
	}
	if inf["gall"] == "OFF" {
		why = append(why, "the panel host's users' other Google (Gmail, Search, google.de, YouTube sign-in: everything outside Gemini's list) went out through the test account's own IP ("+gemHomeHost()+", \"All of Google\" off): Google saw the account among strangers' Google sessions")
	}
	return strings.Join(why, "; ")
}

// gemHomeLog keeps the last risk seen, so the sign-out alert can name it.
var gemHomeLog = struct {
	sync.Mutex
	why string
	at  time.Time
}{}

func gemHomeSeen(why string, now time.Time) {
	gemHomeLog.Lock()
	gemHomeLog.why, gemHomeLog.at = why, now
	gemHomeLog.Unlock()
}

// gemHomeRecent: a risk seen within the last two days, with its time ("" = none).
func gemHomeRecent(now time.Time) string {
	gemHomeLog.Lock()
	defer gemHomeLog.Unlock()
	if gemHomeLog.why == "" || now.Sub(gemHomeLog.at) > 48*time.Hour {
		return ""
	}
	return gemHomeLog.why + " (last seen " + gemHomeLog.at.UTC().Format("01-02 15:04") + " UTC)"
}

// gemHomeGuard checks the home server's routes and moves users' Google off the account's IP.
// It returns the message for the admin ("" = all well).
func (a *App) gemHomeGuard(ctx context.Context) string {
	var home *Server
	a.store.View(func(s *State) {
		for _, x := range s.Servers {
			if x.Igproxy && gemIsHome(x) {
				home = x
			}
		}
	})
	if home == nil {
		return ""
	}
	inf := a.igInfo(ctx, home)
	why := gemHomeRisk(inf)
	if why == "" {
		return ""
	}
	gemHomeSeen(why, time.Now())
	var fix [][]string
	for _, k := range []string{"GOOGLE", "YTM"} {
		if gemHomeExitRoute(inf[strings.ToLower(k)]) {
			fix = append(fix, []string{"route", k, gemHomeSafeVia(home)})
		}
	}
	if inf["gall"] == "OFF" {
		fix = append(fix, []string{"set", "gall", "on"})
	}
	var done, failed []string
	for _, args := range fix {
		rc, out := a.igRun(ctx, home, args, "", 180, nil)
		what := args[1] + " → " + gemHomeSafeVia(home)
		if args[0] == "set" {
			what = "All of Google → on"
		}
		if rc != 0 {
			failed = append(failed, what+" ("+clipTo(agentLine(home, out), 120)+")")
		} else {
			done = append(done, what)
		}
	}
	a.igForget(home.ID)
	if len(failed) > 0 {
		return fmt.Sprintf("🔑⚠️ %s's users' Google leaves from the Google test account's own IP. Fixing it failed: %s — fix it by hand, or Google signs the test account out.", igLabel(home), strings.Join(failed, "; "))
	}
	return fmt.Sprintf("🔑 Guard: %s's users' Google was leaving from the Google test account's own IP — set %s. That IP is the test account's alone: Google signs the account out when strangers' Google traffic shares it.", igLabel(home), strings.Join(done, ", "))
}
