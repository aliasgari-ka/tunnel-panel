package main

// Where Google places the test account's own exit.
//
// Google judges the account's home exit like any other IP, and its verdict drifts: the host's
// IPv4 152.53.86.103 went "nowhere" on 2026-11-25 (the account moved to its own IPv6, gemhomev6.go),
// and by 2026-12-04 that IPv6 read Iran too - the keyless Gemini page carried vXmutd "IR" and no
// place line, the signed-in app said "Gemini isn't currently supported in your country" - while the
// account stayed signed in and the panel said nothing: the exit was looked at only after a sign-out
// (gemAcctCause). Every signed-in Gemini answer of the test browser is a refusal from then on,
// whatever the exit being studied.
//
// So the account loop reads the home exit's country once an hour, without the account (one
// keyless page through gemHome, as gemDom), and tells the admin once when Google places it where
// it serves no Gemini (and again a day later while it stays so), and once when it is fine again.
// The account is never moved: a new exit shows it to Google from another IP (gemjar.go).

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	gemHomeCCEvery = time.Hour
	gemHomeCCAgain = 24 * time.Hour // the same bad country is told again after this
)

// gemPageCCRe: the first country code of WIZ_global_data.vXmutd in the raw page
// ("vXmutd":"%.@.\"IR\",\"ZZ\",…"): the country Google places the IP in (ZZ = nowhere).
var gemPageCCRe = regexp.MustCompile(`"vXmutd":"[^"]*?\\"([A-Z]{2})\\"`)

// gemPageCC reads that country from a keyless Gemini page ("" = not on the page).
func gemPageCC(b []byte) string {
	if m := gemPageCCRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// gemHomeCCBad: a country where Google refuses Gemini to the account ("" = not read: no verdict).
func gemHomeCCBad(cc string) bool {
	if cc == "ZZ" {
		return true
	}
	_, bad := gemNoGeminiCC[cc]
	return bad
}

// gemHomeCCName: the country in words for the messages.
func gemHomeCCName(cc string) string {
	if cc == "ZZ" {
		return "no country"
	}
	if n, ok := gemNoGeminiCC[cc]; ok {
		return n
	}
	return cc
}

type gemHomeCCT struct {
	mu   sync.Mutex
	CC   string    // last country read ("" = never read)
	At   time.Time // when
	try  time.Time // last attempt (a page that did not answer is asked again an hour later too)
	told time.Time // last message about a bad country
	bad  bool      // the last message was a bad one (a good reading then says it is fixed)
}

var gemHomeCC = &gemHomeCCT{}

// due: is a new reading wanted? (true marks the attempt)
func (g *gemHomeCCT) due(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.try.IsZero() && now.Sub(g.try) < gemHomeCCEvery {
		return false
	}
	g.try = now
	return true
}

// note records one reading and says what to tell the admin ("" = nothing). cc "" (the page
// did not answer or carried no country) changes nothing.
func (g *gemHomeCCT) note(cc, exit string, now time.Time) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if cc == "" {
		return ""
	}
	g.CC, g.At = cc, now
	if gemHomeCCBad(cc) {
		if g.bad && now.Sub(g.told) < gemHomeCCAgain {
			return ""
		}
		g.bad, g.told = true, now
		return "🔑 Google places the test account's own exit in " + gemHomeCCName(cc) + " (" + exit + "): Gemini refuses the account there, so every signed-in Gemini check reads \"not supported in your country\" whatever exit is studied. The account is still signed in; the account-less exit checks are not affected. The panel does not move the account (a new IP is how Google signed it out before)."
	}
	if g.bad {
		g.bad, g.told = false, time.Time{}
		return "🔑 Google places the test account's own exit in " + cc + " again: signed-in Gemini works there."
	}
	return ""
}

// snapshot for /api/igproxy/gaccount: {cc, at, bad, why}.
func (g *gemHomeCCT) snapshot() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.CC == "" {
		return nil
	}
	m := map[string]any{"cc": g.CC, "at": g.At, "bad": gemHomeCCBad(g.CC)}
	if gemHomeCCBad(g.CC) {
		m["why"] = "Google places the account's exit in " + gemHomeCCName(g.CC) + ": Gemini refuses the account there"
	}
	return m
}

// gemHomeCCRead: the home exit's country, read keyless through gemHome.
func gemHomeCCRead(ctx context.Context) string {
	c, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	code, b, err := gemSocksGet(c, gemHome, gemURL, true)
	if err != nil || code != 200 {
		return ""
	}
	return strings.TrimSpace(gemPageCC(b))
}
