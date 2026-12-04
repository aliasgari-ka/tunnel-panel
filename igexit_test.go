package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIgExVerdict(t *testing.T) {
	cases := []struct {
		svc, code, dom, flag, want string
	}{
		{"GOOGLE", "200", "ru", "", "bad"},    // the outbound server's WARP IPv6, 2026-11-14
		{"GOOGLE", "200", "com", "", "ok"},    // its own IPv4 (Google: US)
		{"GOOGLE", "200", "com.tr", "", "ok"}, // Turkey
		{"GOOGLE", "200", "de", "", "ok"},
		{"GOOGLE", "403", "", "", "bad"}, // usa-kharej's own IP
		{"GOOGLE", "000", "", "", "bad"},
		{"GOOGLE", "200", "", "", ""}, // no country: no verdict
		{"GOOGLE", "502", "", "", ""},
		{"GOOGLE", "200", "de", "region", "bad"},
		{"YTM", "200", "DE", "", "ok"},
		{"YTM", "200", "IR", "region", "bad"},
		{"YTM", "503", "", "", ""},
	}
	for _, c := range cases {
		v, why := igExVerdict(c.svc, &igExRead{Code: c.code, Dom: c.dom, Flag: c.flag})
		if v != c.want {
			t.Errorf("%s %s %q %s: %q (%s), want %q", c.svc, c.code, c.dom, c.flag, v, why, c.want)
		}
		if v == "bad" && why == "" {
			t.Errorf("%s %s %q: bad without a reason", c.svc, c.code, c.dom)
		}
	}
	if _, why := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: "ru"}); why != "Gemini not offered in RU" {
		t.Errorf("why = %q", why)
	}
	if v, _ := igExVerdict("GOOGLE", nil); v != "" {
		t.Errorf("nil reading: %q", v)
	}
}

func TestIgExDomCC(t *testing.T) {
	for d, want := range map[string]string{"ru": "RU", "com.tr": "TR", "co.uk": "GB", "com": "", "": "", "de": "DE", "co.jp": "JP"} {
		if got := igExDomCC(d); got != want {
			t.Errorf("igExDomCC(%q) = %q, want %q", d, got, want)
		}
	}
}

func TestIgExParse(t *testing.T) {
	m, ok := igExParse([]string{"X GOOGLE 200 ru -", "X YTM 200 DE -", "junk", "X GOOGLE2 1"})
	if !ok || m["GOOGLE"].Dom != "ru" || m["YTM"].Dom != "DE" || m["GOOGLE"].Flag != "" {
		t.Fatalf("parse: %+v %v", m, ok)
	}
	m, _ = igExParse([]string{"X GOOGLE 403 - -", "X YTM 200 - region"})
	if m["GOOGLE"].Dom != "" || m["YTM"].Flag != "region" {
		t.Fatalf("parse 2: %+v", m)
	}
	if _, ok := igExParse([]string{"NORELAY"}); ok {
		t.Fatal("NORELAY must say no relay")
	}
}

func TestIgExLadder(t *testing.T) {
	srv := &Server{IPv4: "51.195.47.137", IPv6: "2001:db8::1"}
	inf := map[string]string{"warps": "6", "proxies": "2", "prelay": ""}
	got := strings.Join(igExLadder("GOOGLE", srv, inf, "warp6"), " ")
	if got != "direct ipv6 warp warp6+ proxy1 proxy2 relay" {
		t.Errorf("GOOGLE on warp6: %s", got)
	}
	got = strings.Join(igExLadder("YTM", srv, inf, "ipv6"), " ")
	if got != "direct warp warp6 proxy1 proxy2 relay" {
		t.Errorf("YTM on ipv6: %s", got)
	}
	// no WARP, no IPv6, a proxy that is a relay through the panel host
	srv2 := &Server{IPv4: "1.2.3.4"}
	inf2 := map[string]string{"warps": "0", "proxies": "2", "prelay": "2:" + gemHomeHost() + ":12371"}
	got = strings.Join(igExLadder("GOOGLE", srv2, inf2, "direct"), " ")
	if got != "proxy1 relay" {
		t.Errorf("no WARP: %s", got)
	}
	// the panel host: never its own IP
	home := &Server{IPv4: gemHomeHost(), IPv6: "2001:db8::2"}
	for _, v := range igExLadder("GOOGLE", home, inf, "ipv6") {
		if v == "direct" {
			t.Fatal("the panel host's own IP offered for Google")
		}
	}
	for _, v := range igExLadder("YTM", home, inf, "ipv6") {
		if v == "direct" {
			t.Fatal("the panel host's own IP offered for YouTube Music")
		}
	}
}

func TestIgExBackAfter(t *testing.T) {
	if igExBackAfter(0) != 30*time.Minute || igExBackAfter(1) != time.Hour || igExBackAfter(3) != 4*time.Hour || igExBackAfter(4) != 6*time.Hour || igExBackAfter(50) != 6*time.Hour {
		t.Error("back-off is 30 min doubling to 6 h")
	}
}

// The YouTube Music read runs the script's y() against a fake curl: the page behind the consent
// redirect is what counts (xe107, 2026-11-25: without the consent cookie the check saw only the
// redirect "gl=DE" and passed an exit where users got "not available in your area").
func TestIgExYtmRegionPage(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	s := igExScript([]string{"YTM"}, 12370)
	i := strings.Index(s, "y(){")
	j := strings.Index(s[i:], "$(rt YTM)\"; }")
	if i < 0 || j < 0 {
		t.Fatal("no y() in the script")
	}
	yfn := s[i : i+j+len("$(rt YTM)\"; }")]
	dir := t.TempDir()
	// fake curl: with the consent cookie it writes $PAGE and says 200, without it only the redirect
	fake := `#!/bin/bash
o=; ck=; while [ $# -gt 0 ]; do case "$1" in -o) o=$2; shift;; -b) ck=$2; shift;; esac; shift; done
if [ -n "$NFILE" ]; then echo x >> "$NFILE"; [ "$(wc -l < "$NFILE")" = 3 ] && PAGE=$PAGE.bad; fi
if [ "$ck" = "SOCS=CAI" ]; then cat "$PAGE" > "$o"; echo -n "200 "
else : > "$o"; echo -n "302 https://consent.youtube.com/m?continue=https%3A%2F%2Fmusic.youtube.com%2F&gl=DE"; fi
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(page string) string {
		pf := filepath.Join(dir, "page.html")
		if err := os.WriteFile(pf, []byte(page), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pf+".bad", []byte("YouTube Music is not available in your area"), 0o644); err != nil {
			t.Fatal(err)
		}
		sh := "UA=x; X=; f=$(mktemp); v6(){ echo -; }; rt(){ echo ipv6; }\n" + yfn + "\ny; rm -f \"$f\"\n"
		cmd := exec.Command("bash", "-c", sh)
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "PAGE="+pf)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("y(): %v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	bad := run(`<html><head><title>YouTube Music is not available in your area</title></head></html>`)
	m, ok := igExParse([]string{bad})
	if !ok {
		t.Fatalf("not parsed: %q", bad)
	}
	if r := m["YTM"]; r.Flag != "region" {
		t.Fatalf("the 'not available in your area' page must be flagged: %q", bad)
	} else if lvl, _ := igExVerdict("YTM", r); lvl != "bad" {
		t.Errorf("judged %q for the region page", lvl)
	}
	// one WARP of a round-robin route refused: the 3rd of 4 reads gets the region page
	if err := os.WriteFile(filepath.Join(dir, "n"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NFILE", filepath.Join(dir, "n"))
	mixed := run(`<script>ytcfg.set({"GL":"DE"})</script>`)
	if m, _ := igExParse([]string{mixed}); m["YTM"].Flag != "region" {
		t.Errorf("one refused read in four must fail the exit: %q", mixed)
	}
	t.Setenv("NFILE", "")
	good := run(`<script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"DE","GL":"DE"})</script>`)
	m, _ = igExParse([]string{good})
	if r := m["YTM"]; r.Flag == "region" || r.Dom != "DE" {
		t.Errorf("a served page: %q", good)
	} else if lvl, _ := igExVerdict("YTM", r); lvl != "ok" {
		t.Errorf("judged %q for a served page", lvl)
	}
}

func TestIgExIsAuto(t *testing.T) {
	if !igExIsAuto(nil) || !igExIsAuto(&IgAutoSvc{Want: "warp6"}) || igExIsAuto(&IgAutoSvc{Pin: "warp"}) || igExIsAuto(&IgAutoSvc{Off: true}) {
		t.Error("a pin or off is never moved; everything else is Auto")
	}
}

func TestIgExScript(t *testing.T) {
	s := igExScript([]string{"GOOGLE", "YTM"}, 12370)
	for _, w := range []string{"socks5h://127.0.0.1:12370", "':12370 '", "\ng\n", "\ny\n", "__RC=0", "%{http_code}"} {
		if !strings.Contains(s, w) {
			t.Errorf("script lacks %q", w)
		}
	}
	if strings.Contains(s, "%!") {
		t.Error("format error in the script")
	}
	// the users' route asks IPv6 through the WARPs; the own-IP read (12371) does not
	if !strings.Contains(s, "v6(){\n  [ \"$(awk") || !strings.Contains(s, "2606:4700:4700::1111") || !strings.Contains(s, "$(v6 GOOGLE)") {
		t.Error("users' route: no IPv6 check")
	}
	if o := igExScript([]string{"GOOGLE"}, 12371); strings.Contains(o, "2606:4700") || !strings.Contains(o, "v6(){ echo -; }") {
		t.Error("own IP: the IPv6 check is for the users' route only")
	}
	// v6 is defined before g / y run
	if strings.Index(s, "v6(){") > strings.LastIndex(s, "\ng\n") {
		t.Error("v6 defined after it is used")
	}
}

// Ger-hertzener, 2026-11-14: Google on warp6, the WARP's IPv6 dead (IPv6-only hosts: no answer),
// so Gemini left through Cloudflare's shared IPv4: page 200, google.com - "ok" on the keyless read,
// refused to the signed-in users. Now bad, and the ladder moves on.
// Google on a WARP that it places in no country (google.com) fails outside the US: that is
// Cloudflare's shared exit, where signed-in users get no Gemini (Ger-hertzener 2026-11-15).
func TestIgExVerdictWarpNoCountry(t *testing.T) {
	for _, c := range []struct {
		route, home, dom, want string
	}{
		{"warp", "DE", "com", "bad"},
		{"warp6", "TR", "com", "bad"},
		{"warp", "US", "com", "ok"},    // a US server: google.com is its own country
		{"warp", "DE", "de", "ok"},     // placed in Germany
		{"direct", "DE", "com", "ok"},  // not a WARP: unchanged
		{"warp", "", "com", "ok"},      // no country known for the server
		{"warp6", "GB", "co.uk", "ok"}, // co.uk is a country
	} {
		v, why := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: c.dom, Route: c.route, Home: c.home})
		if v != c.want {
			t.Errorf("%+v: %s %q", c, v, why)
		}
		if v == "bad" && !strings.Contains(why, "not "+c.home) {
			t.Errorf("%+v: why %q", c, why)
		}
	}
	m, _ := igExParse([]string{"X GOOGLE 200 com - - warp", "X YTM 200 DE - - -", "X GOOGLE2 200 com - ok"})
	if m["GOOGLE"].Route != "warp" || m["YTM"].Route != "" {
		t.Fatalf("route %q %q", m["GOOGLE"].Route, m["YTM"].Route)
	}
}

// An undecided reading is kept as such; the third in a row is a fail. "none" (no reading)
// touches neither count.
func TestIgExMarkUndecided(t *testing.T) {
	id := "test-undecided"
	defer func() { igExMem.Lock(); delete(igExMem.live, id); igExMem.Unlock() }()
	if n, v, _ := igExMarkV(id, "GOOGLE", nil, "", ""); n != 0 || v != "" {
		t.Fatalf("1st: %d %q", n, v)
	}
	igExMarkV(id, "GOOGLE", nil, "none", "x")
	igExMarkV(id, "GOOGLE", nil, "", "")
	n, v, why := igExMarkV(id, "GOOGLE", nil, "", "")
	if v != "bad" || n != 1 || why == "" {
		t.Fatalf("3rd: %d %q %q", n, v, why)
	}
	if _, v, _ := igExMarkV(id, "GOOGLE", nil, "ok", ""); v != "ok" {
		t.Fatal("ok")
	}
	if _, v, _ := igExMarkV(id, "GOOGLE", nil, "", ""); v != "" {
		t.Fatal("count not reset by ok")
	}
}

// The card's view: a reading that never came is "none" once the panel has run long enough.
func TestIgExViewNoRead(t *testing.T) {
	a := &App{}
	old := igExStarted
	defer func() { igExStarted = old }()
	igExStarted = time.Now()
	if v := a.igExViewOf("test-noread", nil)["GOOGLE"]; v.OK != "" {
		t.Fatalf("just started: %+v", v)
	}
	igExStarted = time.Now().Add(-igExNoRead)
	v := a.igExViewOf("test-noread", nil)["GOOGLE"]
	if v.OK != "none" || v.Bad == "" {
		t.Fatalf("after the deadline: %+v", v)
	}
	if v := a.igExViewOf("test-noread", map[string]*IgAutoSvc{"GOOGLE": {Off: true}})["GOOGLE"]; v.OK != "" {
		t.Fatalf("off: %+v", v)
	}
}

// Colab refused on Google's exit fails the exit; not read ("-", an old agent) or no
// answer ("000") says nothing.
func TestIgExVerdictColab(t *testing.T) {
	m, _ := igExParse([]string{"X GOOGLE 200 de - - proxy2 404", "X YTM 200 DE - - - -"})
	if m["GOOGLE"].Colab != "404" {
		t.Fatalf("colab %q", m["GOOGLE"].Colab)
	}
	if v, why := igExVerdict("GOOGLE", m["GOOGLE"]); v != "bad" || why != "Google Colab refuses the IP (404)" {
		t.Fatalf("404: %s %q", v, why)
	}
	for _, l := range []string{"X GOOGLE 200 de - - direct 200", "X GOOGLE 200 de - - direct -", "X GOOGLE 200 de - - direct 000", "X GOOGLE 200 de - - direct"} {
		m, _ := igExParse([]string{l})
		if v, why := igExVerdict("GOOGLE", m["GOOGLE"]); v != "ok" {
			t.Errorf("%q: %s %q", l, v, why)
		}
	}
	if v, _ := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: "de", Colab: "403"}); v != "bad" {
		t.Fatal("403 passed")
	}
	if !strings.Contains(igExScript([]string{"GOOGLE"}, gemRelayPort), "colab.research.google.com") {
		t.Fatal("script reads no Colab")
	}
}

func TestIgExVerdictV6(t *testing.T) {
	m, ok := igExParse([]string{"X GOOGLE 200 com - no", "X YTM 200 DE - ok", "X GOOGLE2 200 de -"})
	if !ok || m["GOOGLE"].V6 != "no" || m["YTM"].V6 != "ok" || m["GOOGLE2"].V6 != "" {
		t.Fatalf("parse: %+v %+v %+v", m["GOOGLE"], m["YTM"], m["GOOGLE2"])
	}
	if v, why := igExVerdict("GOOGLE", m["GOOGLE"]); v != "bad" || why != "WARP IPv6 passes no IPv6" {
		t.Errorf("dead WARP IPv6: %q %q", v, why)
	}
	if v, _ := igExVerdict("YTM", m["YTM"]); v != "ok" {
		t.Errorf("YTM with IPv6: %q", v)
	}
	if v, _ := igExVerdict("YTM", &igExRead{Code: "200", Dom: "DE", V6: "no"}); v != "bad" {
		t.Errorf("YTM on a dead WARP IPv6: %q", v)
	}
	// an older script's line (no v6 field) reads as before
	if m2, _ := igExParse([]string{"X GOOGLE 200 com -"}); m2["GOOGLE"].V6 != "" {
		t.Error("no field = not measured")
	}
	if v, _ := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: "com"}); v != "ok" {
		t.Error("not on warp6: unchanged")
	}
}

// What the browser is told decides. xe108 2026-11-17: Google on the server's own IPv6 read
// google.com, 200, Colab 200 - "fine" - while the signed-out app said "Tehran Province, Iran" and
// signed-in users had no Gemini. And a place in a served country passes even on a WARP that reads
// google.com.
func TestIgExVerdictPlace(t *testing.T) {
	r := &igExRead{Code: "200", Dom: "com", Route: "ipv6", Home: "DE", Colab: "200"}
	if v, _ := igExVerdict("GOOGLE", r); v != "ok" {
		t.Fatalf("no place known: the keyless reading stands, got %q", v)
	}
	r.Place = "Tehran Province, Iran"
	v, why := igExVerdict("GOOGLE", r)
	if v != "bad" || !strings.Contains(why, "Tehran Province, Iran") {
		t.Fatalf("placed in Iran: %s %q", v, why)
	}
	if w := igExWhere("GOOGLE", r); w != "Tehran Province, Iran" {
		t.Errorf("the card must say the place, got %q", w)
	}
	w := &igExRead{Code: "200", Dom: "com", Route: "warp6", Home: "DE", Place: "Nuremberg, Germany"}
	if v, _ := igExVerdict("GOOGLE", w); v != "ok" {
		t.Errorf("a WARP the browser places in Germany passes, got %q", v)
	}
	w.Place = ""
	if v, _ := igExVerdict("GOOGLE", w); v != "bad" {
		t.Errorf("without a place the no-country rule for WARP stands, got %q", v)
	}
	// Google's own refusals still win over a place
	if v, _ := igExVerdict("GOOGLE", &igExRead{Code: "403", Place: "France"}); v != "bad" {
		t.Error("403 with a place must fail")
	}
	if v, _ := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: "fr", Colab: "404", Place: "France"}); v != "bad" {
		t.Error("Colab refused with a place must fail")
	}
}

func TestGemPlace(t *testing.T) {
	page := func(place string) gemPage {
		t := "Gemini\nNew chat\nImages\nSign in to save activity\nSettings\n"
		if place != "" {
			t += place + "\nFrom your IP address\n"
		}
		return gemPage{URL: gemURL, Input: true, SignIn: true, Text: t + "Sign in\nGet App\nHi, I'm Gemini."}
	}
	if p := gemPlace(page("Nuremberg, Germany")); p != "Nuremberg, Germany" {
		t.Fatalf("place %q", p)
	}
	if gemPlace(page("")) != "" {
		t.Fatal("no line: no place")
	}
	if v := gemAnonVerdict(page("London, UK")); v != "ok" {
		t.Errorf("London: %q", v)
	}
	if v := gemAnonVerdict(page("Tehran Province, Iran")); v != "refused" {
		t.Errorf("an exit placed in Iran must not pass, got %q", v)
	}
	if v := gemAnonVerdict(page("")); v != "" {
		t.Errorf("no place: undecided, got %q", v)
	}
	if w := gemWhy(page("Tehran Province, Iran")); !strings.Contains(w, "Iran") || !strings.Contains(w, "no Gemini") {
		t.Errorf("why %q", w)
	}
	for _, c := range []string{"Moscow, Russia", "Hong Kong", "Minsk, Belarus"} {
		if !gemPlaceBad(c) {
			t.Errorf("%s offers no Gemini", c)
		}
	}
	for _, c := range []string{"France", "Istanbul, Türkiye", "Helsinki, Finland", "", "Miranda de Ebro, Spain", "Chinandega, Nicaragua", "Cubas de la Sagra, Spain"} {
		if gemPlaceBad(c) {
			t.Errorf("%q is served", c)
		}
	}
}

// The browser is asked once per 30 minutes while the route stays the same, at once after a move,
// and an answer that never comes changes nothing.
func TestIgExPlaceCache(t *testing.T) {
	old := igExPlaceProbe
	defer func() { igExPlaceProbe = old }()
	calls, place, fail := 0, "Tehran Province, Iran", false
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		calls++
		if fail {
			return "", gemPage{}, errors.New("test browser down")
		}
		if proxy != "socks5://9.9.9.9:12370" {
			t.Errorf("probed %s", proxy)
		}
		return "refused", gemPage{URL: gemURL, Input: true, SignIn: true, Text: "Settings\n" + place + "\nFrom your IP address\nSign in"}, nil
	}
	a := &App{}
	srv := &Server{ID: "place-test", IPv4: "9.9.9.9"}
	r := &igExRead{Code: "200", Dom: "com", Route: "ipv6"}
	a.igExPlace(context.Background(), srv, r, false)
	a.igExPlace(context.Background(), srv, r, false)
	if calls != 1 || r.Place != place {
		t.Fatalf("calls %d place %q", calls, r.Place)
	}
	r2 := &igExRead{Code: "200", Dom: "fr", Route: "proxy1"} // the route changed: asked again
	place = "France"
	a.igExPlace(context.Background(), srv, r2, false)
	if calls != 2 || r2.Place != "France" {
		t.Fatalf("after a route change: calls %d place %q", calls, r2.Place)
	}
	a.igExPlace(context.Background(), srv, r2, true) // right after a move
	if calls != 3 {
		t.Fatalf("fresh: calls %d", calls)
	}
	fail = true
	r3 := &igExRead{Code: "200", Dom: "de", Route: "direct"}
	a.igExPlace(context.Background(), srv, r3, false)
	if r3.Place != "" || r3.Flag != "" {
		t.Fatalf("no answer must change nothing: %+v", r3)
	}
	if v, _ := igExVerdict("GOOGLE", r3); v != "ok" {
		t.Errorf("the keyless reading stands, got %q", v)
	}
	// no reading of the route at all: the browser is not asked
	a.igExPlace(context.Background(), srv, &igExRead{Code: "000"}, true)
	if calls != 4 {
		t.Errorf("asked the browser for a route that gives no answer: calls %d", calls)
	}
}

// The agent moves Google between its own WARPs on the same route: a place read on one WARP is
// not reused for another (هلند1, 2026-11-25: WARP 3 "Germany", WARP 4 no place, both warp6).
func TestIgExPlacePerWarp(t *testing.T) {
	old := igExPlaceProbe
	defer func() { igExPlaceProbe = old }()
	calls, place := 0, "Nuremberg, Germany"
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		calls++
		return "ok", gemPage{URL: gemURL, Input: true, SignIn: true, Text: "Settings\n" + place + "\nFrom your IP address\nSign in"}, nil
	}
	a := &App{}
	srv := &Server{ID: "place-warp", IPv4: "9.9.9.8"}
	a.igExPlace(context.Background(), srv, &igExRead{Code: "200", Dom: "com", Route: "warp6", Exit: "3"}, false)
	place = ""
	r := &igExRead{Code: "200", Dom: "com", Route: "warp6", Exit: "4"}
	a.igExPlace(context.Background(), srv, r, false)
	if calls != 2 {
		t.Fatalf("another WARP on the same route must be asked again: calls %d", calls)
	}
	if r.Place != "" {
		t.Errorf("WARP 4 got WARP 3's place %q", r.Place)
	}
	a.igExPlace(context.Background(), srv, &igExRead{Code: "200", Dom: "com", Route: "warp6", Exit: "4"}, false)
	if calls != 2 {
		t.Errorf("the same WARP within 30 min is not asked again: calls %d", calls)
	}
}

func TestIgExParseExit(t *testing.T) {
	m, ok := igExParse([]string{"X GOOGLE 200 com - ok warp6 - 3", "X YTM 200 de - - ipv6 - -", "X GOOGLE2 200 com - - direct - 5"})
	if !ok {
		t.Fatal("not parsed")
	}
	if m["GOOGLE"].Exit != "3" {
		t.Errorf("Google's WARP: %q", m["GOOGLE"].Exit)
	}
	if m["YTM"].Exit != "" || m["GOOGLE2"].Exit != "" {
		t.Error("no WARP number off a WARP route")
	}
	if m2, _ := igExParse([]string{"X GOOGLE 200 com - ok warp6 -"}); m2["GOOGLE"].Exit != "" {
		t.Error("an older agent line without the field")
	}
}

// A ladder that found nothing is not climbed again every ten minutes: each try moves the route
// through every exit, and most moves restart the server's router.
func TestIgExFixBackoff(t *testing.T) {
	id, now := "fix-backoff", time.Now()
	if ok, _ := igExFixWait(id, "GOOGLE", now); !ok {
		t.Fatal("never tried: may try")
	}
	igExFixDone(id, "GOOGLE", false, now)
	if ok, next := igExFixWait(id, "GOOGLE", now.Add(10*time.Minute)); ok || next.Sub(now) != igExBackMin {
		t.Fatalf("after one failed try: ok %v next in %s", ok, next.Sub(now))
	}
	if ok, _ := igExFixWait(id, "GOOGLE", now.Add(igExBackMin)); !ok {
		t.Fatal("after the pause: may try")
	}
	igExFixDone(id, "GOOGLE", false, now)
	if _, next := igExFixWait(id, "GOOGLE", now); next.Sub(now) != 2*igExBackMin {
		t.Fatalf("second failed try: next in %s", next.Sub(now))
	}
	for i := 0; i < 10; i++ {
		igExFixDone(id, "GOOGLE", false, now)
	}
	if _, next := igExFixWait(id, "GOOGLE", now); next.Sub(now) != igExBackMax {
		t.Fatalf("capped at 6 h, got %s", next.Sub(now))
	}
	if ok, _ := igExFixWait(id, "YTM", now); !ok {
		t.Fatal("another service is not held")
	}
	igExFixDone(id, "GOOGLE", true, now)
	if ok, _ := igExFixWait(id, "GOOGLE", now); !ok {
		t.Fatal("an exit passed: the count starts anew")
	}
}

// "No place" is a verdict while the app is known to print places. xe108 2026-11-18: its own IPv6
// went from "Tehran Province, Iran" to no place at all; the keyless page still read google.com and
// the ladder took Google back to that exit. When no exit anywhere gets a place (the app stopped
// printing it on 2026-11-14), silence says nothing.
func TestIgExNoPlaceIsRefusedWhilePlacesAreSeen(t *testing.T) {
	old := igExPlaceProbe
	defer func() {
		igExPlaceProbe = old
		igExPlaceMem.Lock()
		igExPlaceMem.seen = time.Time{}
		igExPlaceMem.Unlock()
	}()
	app := func(place string) gemPage {
		t := "Gemini\nNew chat\nSettings\n"
		if place != "" {
			t += place + "\nFrom your IP address\n"
		}
		return gemPage{URL: gemURL, Input: true, SignIn: true, Text: t + "Sign in\nGet App"}
	}
	place := ""
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		if place == "" {
			return "refused", app(""), nil // the probe's own word after its wait
		}
		return "ok", app(place), nil
	}
	a := &App{}
	igExPlaceMem.Lock()
	igExPlaceMem.seen = time.Time{}
	igExPlaceMem.Unlock()
	silent := &Server{ID: "noplace-a", IPv4: "9.9.9.1"}
	r := &igExRead{Code: "200", Dom: "com", Route: "ipv6", Home: "DE", Colab: "200"}
	a.igExPlace(context.Background(), silent, r, true)
	if r.NoPlace {
		t.Fatal("no exit has shown a place yet: silence must say nothing")
	}
	if v, _ := igExVerdict("GOOGLE", r); v != "ok" {
		t.Fatalf("the keyless reading stands, got %q", v)
	}
	// another server's exit gets a place: the app prints places these hours
	place = "Nuremberg, Germany"
	a.igExPlace(context.Background(), &Server{ID: "noplace-b", IPv4: "9.9.9.2"}, &igExRead{Code: "200", Dom: "de", Route: "direct"}, true)
	place = ""
	r = &igExRead{Code: "200", Dom: "com", Route: "ipv6", Home: "DE", Colab: "200"}
	a.igExPlace(context.Background(), silent, r, true)
	if !r.NoPlace {
		t.Fatal("places are seen elsewhere: a silent exit is refused")
	}
	v, why := igExVerdict("GOOGLE", r)
	if v != "bad" || !strings.Contains(why, "nowhere") {
		t.Fatalf("verdict %s %q", v, why)
	}
	// the last place anywhere is too old: silence says nothing again
	igExPlaceMem.Lock()
	igExPlaceMem.seen = time.Now().Add(-igExPlaceTrust - time.Minute)
	igExPlaceMem.Unlock()
	r = &igExRead{Code: "200", Dom: "com", Route: "ipv6", Home: "DE"}
	a.igExPlace(context.Background(), silent, r, false) // from the 30-minute memory
	if r.NoPlace {
		t.Fatal("no place seen for 6 h: silence must say nothing")
	}
	// a page that is not the app (an error page, a redirect) is not "silent"
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		return "refused", gemPage{URL: "https://accounts.google.com/x", Text: "Sign in"}, nil
	}
	igExPlaceMem.Lock()
	igExPlaceMem.seen = time.Now()
	igExPlaceMem.Unlock()
	r = &igExRead{Code: "200", Dom: "com", Route: "ipv6"}
	a.igExPlace(context.Background(), silent, r, true)
	if r.NoPlace {
		t.Fatal("not the Gemini app: no verdict from it")
	}
}

// A move back needs a country: google.com without a place is not enough.
func TestIgExStray(t *testing.T) {
	rec := &IgAutoSvc{Want: "warp6", Cur: "proxy7"}
	if !igExStray(rec, "warp6") {
		t.Error("the server is on the failing preferred exit while the record says proxy 7: stray")
	}
	if igExStray(rec, "proxy7") || igExStray(rec, "direct") {
		t.Error("on the picked exit, or on a route someone else chose: not stray")
	}
	if igExStray(&IgAutoSvc{Want: "warp6"}, "warp6") || igExStray(nil, "warp6") {
		t.Error("nothing was picked: not stray")
	}
	id := "t-stray"
	now := time.Now()
	if !igExStrayMay(id, "GOOGLE", now) {
		t.Error("the first restore may run")
	}
	if igExStrayMay(id, "GOOGLE", now.Add(10*time.Minute)) {
		t.Error("a second restore 10 min later must wait: every try moves the route")
	}
	if !igExStrayMay(id, "GOOGLE", now.Add(igExBackMin+time.Minute)) {
		t.Error("after the wait it may run again")
	}
}

func TestIgExFixResetAndFixing(t *testing.T) {
	id := "t-reset"
	now := time.Now()
	igExMarkV(id, "GOOGLE", &igExRead{}, "bad", "x")
	if !igExFixing(id, "GOOGLE", now) {
		t.Error("a bad reading before any ladder: the panel is still on it")
	}
	igExFixDone(id, "GOOGLE", false, now) // the ladder found nothing
	if ok, _ := igExFixWait(id, "GOOGLE", now.Add(time.Minute)); ok {
		t.Fatal("the ladder must wait after it found nothing")
	}
	if igExFixing(id, "GOOGLE", now.Add(time.Minute)) {
		t.Error("the ladder found nothing: a person is needed, not 'fixing'")
	}
	igExFixReset(id, "GOOGLE") // someone changed the route
	if ok, _ := igExFixWait(id, "GOOGLE", now.Add(time.Minute)); !ok {
		t.Error("after a route change the old back-off must not hold the ladder")
	}
	if !igExFixing(id, "GOOGLE", now.Add(time.Minute)) {
		t.Error("after the reset the panel is on it again")
	}
	igExMarkV(id, "GOOGLE", &igExRead{}, "ok", "")
	if igExFixing(id, "GOOGLE", now) {
		t.Error("a good reading is not 'fixing'")
	}
}

func TestIgExStrong(t *testing.T) {
	if igExStrong("GOOGLE", &igExRead{Code: "200", Dom: "com"}) {
		t.Fatal("bare google.com is strong")
	}
	if !igExStrong("GOOGLE", &igExRead{Code: "200", Dom: "de"}) || !igExStrong("GOOGLE", &igExRead{Code: "200", Dom: "com", Place: "Helsinki, Finland"}) {
		t.Fatal("country or place not strong")
	}
	if !igExStrong("YTM", &igExRead{Code: "200"}) {
		t.Fatal("YTM")
	}
}

// Want failing within igExHeld of a move back is a flap; later, or while on a fallback, it is not.
func TestIgExFlap(t *testing.T) {
	now := time.Now()
	rec := &IgAutoSvc{Want: "warp6", Back: now.Add(-time.Hour).Unix()}
	if !igExFlap(rec, "warp6", now) {
		t.Fatal("1 h after a back: flap")
	}
	if igExFlap(rec, "warp6", now.Add(igExHeld)) {
		t.Fatal("held 6 h: no flap")
	}
	if igExFlap(&IgAutoSvc{Want: "warp6", Cur: "direct", Back: rec.Back}, "direct", now) {
		t.Fatal("fallback failing: no flap")
	}
	if igExFlap(nil, "warp6", now) || igExFlap(&IgAutoSvc{Want: "warp6"}, "warp6", now) {
		t.Fatal("never went back: no flap")
	}
}

// A WARP the agent keeps out of its pool carries no user: the IPv6 probe must not ask it.
func TestIgExV6SkipsOutOfPool(t *testing.T) {
	sc := igExScript([]string{"GOOGLE"}, gemRelayPort)
	if !strings.Contains(sc, `not os.path.exists("/run/igproxy/wout_"+t[4:])`) {
		t.Fatal("the IPv6 probe also asks WARPs that are out of the pool")
	}
	if strings.Contains(igExScript([]string{"GOOGLE"}, gemRelayPort+1), "wout_") {
		t.Fatal("the probe belongs to the users' relay only")
	}
}

// xe101, 2026-12-03: Google's "unusual traffic" page is a 302 to google.com/sorry - no 403, no
// country. The reading flags it (also when only one of the reads gets it: a WARP route spreads
// the users over its WARPs) and the verdict is bad, whatever the test browser's place says.
func TestIgExGoogleCaptcha(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	s := igExScript([]string{"GOOGLE"}, 12371)
	i := strings.Index(s, "g(){")
	end := "$(cb) $(ga) $(nb)\"; }"
	j := strings.Index(s[i:], end)
	if i < 0 || j < 0 {
		t.Fatal("no g() in the script")
	}
	gfn := s[i : i+j+len(end)]
	dir := t.TempDir()
	// fake curl: read number $SORRY (1-based) gets the captcha redirect, the others a Gemini page
	fake := `#!/bin/bash
o=; while [ $# -gt 0 ]; do case "$1" in -o) o=$2; shift;; esac; shift; done
echo x >> "$NFILE"; n=$(wc -l < "$NFILE")
if [ "$n" = "$SORRY" ]; then : > "$o"; echo -n "302 https://www.google.com/sorry/index?continue=https://gemini.google.com/app"
else echo '"og.qtm","de"' > "$o"; echo -n "200 "; fi
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(sorry string) string {
		nf := filepath.Join(dir, "n"+sorry)
		sh := "UA=x; X=; f=$(mktemp); v6(){ echo -; }; rt(){ echo -; }; cb(){ echo -; }; ga(){ echo -; }; nb(){ echo -; }\n" + gfn + "\ng; rm -f \"$f\"\n"
		cmd := exec.Command("bash", "-c", sh)
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "NFILE="+nf, "SORRY="+sorry)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("g(): %v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, n := range []string{"1", "3"} {
		out := run(n)
		m, ok := igExParse([]string{out})
		if !ok || m["GOOGLE"] == nil || m["GOOGLE"].Flag != "captcha" {
			t.Fatalf("captcha on read %s: %q -> %+v", n, out, m["GOOGLE"])
		}
		r := m["GOOGLE"]
		r.Place = "Germany"
		if v, why := igExVerdict("GOOGLE", r); v != "bad" || !strings.Contains(why, "captcha") {
			t.Errorf("captcha on read %s: verdict %q %q", n, v, why)
		}
	}
	out := run("9")
	m, _ := igExParse([]string{out})
	if r := m["GOOGLE"]; r == nil || r.Flag != "" || r.Dom != "de" {
		t.Fatalf("no captcha: %q -> %+v", out, r)
	}
}

// The test browser landing on Google's captcha page (google.com/sorry) is a bad exit, whatever the
// keyless page said: a plain 200 there read "ok" while the users got the captcha, and a relay
// donor with the captcha was taken.
func TestIgExPlaceCaptcha(t *testing.T) {
	old := igExPlaceProbe
	defer func() { igExPlaceProbe = old }()
	sorry := gemPage{URL: "https://www.google.com/sorry/index?continue=x", Text: "Our systems have detected unusual traffic from your computer network."}
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		return "captcha", sorry, nil
	}
	a := &App{}
	r := &igExRead{Code: "200", Dom: "de", Route: "warp6", Exit: "2", Colab: "200"}
	a.igExPlace(context.Background(), &Server{ID: "place-captcha", IPv4: "9.9.9.7"}, r, true)
	if r.Flag != "captcha" {
		t.Fatalf("captcha not carried to the reading: %+v", r)
	}
	if v, why := igExVerdict("GOOGLE", r); v != "bad" || !strings.Contains(why, "captcha") {
		t.Fatalf("verdict %s %q", v, why)
	}
	// from the 30-minute memory too
	r2 := &igExRead{Code: "200", Dom: "de", Route: "warp6", Exit: "2", Colab: "200"}
	a.igExPlace(context.Background(), &Server{ID: "place-captcha", IPv4: "9.9.9.7"}, r2, false)
	if r2.Flag != "captcha" {
		t.Fatalf("cached captcha lost: %+v", r2)
	}
	// a donor whose exit gets the captcha is no relay
	if p, bad := a.igExDonorPlace(context.Background(), "9.9.9.6", gemRelayPort); !bad || p != "captcha" {
		t.Fatalf("donor with the captcha: place %q bad %v", p, bad)
	}
	// the page's own captcha words without the probe's verdict count too
	igExPlaceProbe = func(ctx context.Context, proxy string) (string, gemPage, error) {
		return "refused", sorry, nil
	}
	if _, bad := a.igExDonorPlace(context.Background(), "9.9.9.6", gemRelayPort); !bad {
		t.Fatal("donor with the captcha page read good")
	}
}

// gcc=PROXY: the agent found no WARP in an allowed country and put Google on a proxy while the
// route still says warp6. That is not Google on WARP: no strong ok, no move back "on WARP".
func TestIgExGoogleProxyIsNotWarp(t *testing.T) {
	inf := igParseInfo(0, "ig=warp6 google=warp6 gact=- gcc=PROXY warps=4 router=active redirect=ON", "")
	r := &igExRead{Code: "204", Dom: "de", Route: "warp6", Colab: "200", Place: "Frankfurt, Germany"}
	if v, _ := igExVerdict("GOOGLE", r); v != "ok" {
		t.Fatalf("setup: %s", v)
	}
	igExGccMark("GOOGLE", r, inf)
	v, why := igExVerdict("GOOGLE", r)
	if v != "bad" || why != "the agent has Google on a proxy: no WARP in an allowed country" {
		t.Fatalf("Google on the agent's proxy read %s %q", v, why)
	}
	// a WARP in an allowed country: fine again
	r2 := &igExRead{Code: "204", Dom: "de", Route: "warp6", Colab: "200", Place: "Frankfurt, Germany"}
	igExGccMark("GOOGLE", r2, igParseInfo(0, "ig=warp6 google=warp6 gact=3 gcc=DE router=active redirect=ON", ""))
	if v, _ := igExVerdict("GOOGLE", r2); v != "ok" || r2.OffWarp {
		t.Fatalf("Google on WARP 3 in DE: %s %+v", v, r2)
	}
	// a route that is not WARP: gcc says nothing (the agent's old file)
	r3 := &igExRead{Code: "204", Dom: "de", Route: "proxy2", Colab: "200"}
	igExGccMark("GOOGLE", r3, map[string]string{"gcc": "PROXY"})
	if r3.OffWarp {
		t.Fatal("proxy2 marked off WARP")
	}
	// YouTube Music does not follow Google's gcc
	r4 := &igExRead{Code: "200", Dom: "DE", Route: "warp6"}
	igExGccMark("YTM", r4, inf)
	if v, _ := igExVerdict("YTM", r4); v != "ok" {
		t.Fatalf("YTM: %s", v)
	}
}

// An undecided reading is said in the service's own words: YouTube Music got Google's
// "answered without saying where it places this exit".
func TestIgExNoVerdictText(t *testing.T) {
	id := "noverdict-test"
	igExMarkV(id, "YTM", &igExRead{Code: "503", Dom: "DE"}, "", "")
	igExMarkV(id, "GOOGLE", &igExRead{Code: "200", Dom: "com"}, "", "")
	defer func() { igExMem.Lock(); delete(igExMem.live, id); igExMem.Unlock() }()
	v := (&App{}).igExViewOf(id, map[string]*IgAutoSvc{})
	if got := v["YTM"].Bad; got != "YouTube Music answered http 503 without a verdict" {
		t.Errorf("YTM: %q", got)
	}
	if got := v["GOOGLE"].Bad; got != "Google answered without saying where it places this exit" {
		t.Errorf("GOOGLE: %q", got)
	}
}

// The page: Gemini failing on the proxy fallback is red (the FAIL check comes first, as in
// igLine), and the new GPROXY state has a label and its Persian words.
func TestIgPageGoogleProxyState(t *testing.T) {
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(js)
	i := strings.Index(s, "function igCellHealth(")
	if i < 0 {
		t.Fatal("no igCellHealth")
	}
	body := s[i:]
	body = body[:strings.Index(body, "\n}")]
	fail, proxy := strings.Index(body, "if (ck === 'FAIL')"), strings.Index(body, "i.gcc === 'PROXY'")
	if fail < 0 || proxy < 0 || fail > proxy {
		t.Errorf("igCellHealth: the FAIL check (%d) must come before the gcc=PROXY warning (%d)", fail, proxy)
	}
	if !strings.Contains(s, "GPROXY: ['Google on a proxy (no allowed WARP)', 'bad']") {
		t.Error("IGST has no GPROXY")
	}
	fa, err := os.ReadFile("web/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fa), `"Google on a proxy (no allowed WARP)": "Google روی پروکسی (وارپ مجاز ندارد)"`) {
		t.Error("no Persian for GPROXY")
	}
}

// NotebookLM lives on notebook.google.com now and has its own country list: an exit Google
// sends to "?location=unsupported" fails, a page that opened or was not read does not.
func TestIgExVerdictNotebook(t *testing.T) {
	m, _ := igExParse([]string{"X GOOGLE 200 de - - proxy2 200 - unsup"})
	if m["GOOGLE"].Nb != "unsup" {
		t.Fatalf("nb %q", m["GOOGLE"].Nb)
	}
	if v, why := igExVerdict("GOOGLE", m["GOOGLE"]); v != "bad" || !strings.Contains(why, "NotebookLM") {
		t.Fatalf("unsup: %s %q", v, why)
	}
	for _, l := range []string{"X GOOGLE 200 de - - proxy2 200 - ok", "X GOOGLE 200 de - - proxy2 200 - -", "X GOOGLE 200 de - - proxy2 200 -", "X GOOGLE 200 de - - warp6 200 3 ok"} {
		m, _ := igExParse([]string{l})
		if v, why := igExVerdict("GOOGLE", m["GOOGLE"]); v != "ok" {
			t.Errorf("%q: %s %q", l, v, why)
		}
	}
	// a place from the test browser does not hide it: Gemini's country list is not NotebookLM's
	if v, _ := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: "fr", Place: "France", Nb: "unsup"}); v != "bad" {
		t.Error("NotebookLM refused with a place must fail")
	}
	sc := igExScript([]string{"GOOGLE"}, gemRelayPort)
	if !strings.Contains(sc, "https://notebook.google.com/") || !strings.Contains(sc, "location=unsupported") {
		t.Fatal("script reads no NotebookLM")
	}
	// the WARP number stays where it was (field 9), NotebookLM is the field after it
	m, _ = igExParse([]string{"X GOOGLE 200 de - ok warp6 200 3 unsup"})
	if m["GOOGLE"].Exit != "3" || m["GOOGLE"].Nb != "unsup" {
		t.Fatalf("fields: exit %q nb %q", m["GOOGLE"].Exit, m["GOOGLE"].Nb)
	}
}

// Hong Kong has no Gemini: the keyless verdict must say so like the browser's place does.
func TestIgExVerdictHongKong(t *testing.T) {
	if v, _ := igExVerdict("GOOGLE", &igExRead{Code: "200", Dom: "com.hk", Route: "direct", Home: "HK"}); v != "bad" {
		t.Fatalf("com.hk passed: %s", v)
	}
}

// A server with no WARP account gets some made once before its ladder runs - not where WARP is
// ruled out for the service, the pool is kept by hand, the info is unread, or it was just tried.
func TestIgExSeedMay(t *testing.T) {
	now := time.Now()
	none := map[string]string{"warps": "0"}
	if igExSeedMay("seed-a", map[string]string{"warps": "2"}, false, false, now) {
		t.Error("a server with WARPs was seeded")
	}
	if igExSeedMay("seed-a", map[string]string{}, false, false, now) {
		t.Error("an unread info counted as no WARP")
	}
	if igExSeedMay("seed-a", none, true, false, now) || igExSeedMay("seed-a", none, false, true, now) {
		t.Error("seeded where WARP is ruled out or the pool is kept by hand")
	}
	if !igExSeedMay("seed-a", none, false, false, now) {
		t.Fatal("no WARP account: not seeded")
	}
	if igExSeedMay("seed-a", none, false, false, now.Add(time.Hour)) {
		t.Error("seeded again an hour later")
	}
	if !igExSeedMay("seed-a", none, false, false, now.Add(igExSeedEvery+time.Minute)) {
		t.Error("not tried again after the pause")
	}
	if !igExSeedMay("seed-b", none, false, false, now) {
		t.Error("another server shares the pause")
	}
}

// The NotebookLM reading: two refusals = unsup, also when a read in between got no answer
// (one refusal and one timeout used to print "-" = not read = the exit passed); the own-IP
// port is read whatever the agent's list says.
func TestIgExNotebookReads(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	s := igExScript([]string{"GOOGLE"}, 12371)
	if !strings.Contains(s, "NBALL=1") || strings.Contains(igExScript([]string{"GOOGLE"}, gemRelayPort), "NBALL=1") {
		t.Fatal("NBALL: only the own-IP port reads without the agent's list")
	}
	i := strings.Index(s, "nb(){")
	j := strings.Index(s[i:], "echo unsup || echo -; }")
	if i < 0 || j < 0 {
		t.Fatal("no nb() in the script")
	}
	fn := s[i : i+j+len("echo unsup || echo -; }")]
	dir := t.TempDir()
	// fake curl: answer number k is the k-th word of $SEQ (u = unsupported, 0 = no answer, k = page)
	fake := `#!/bin/bash
echo x >> "$NFILE"; n=$(wc -l < "$NFILE"); a=$(echo $SEQ | cut -d' ' -f$n)
case "$a" in u) echo -n "200 https://notebook.google/?location=unsupported";; k) echo -n "200 https://notebook.google.com/";; *) echo -n "000 https://notebook.google.com/";; esac
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte("#!/bin/bash\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for seq, want := range map[string]string{"u u": "unsup", "u 0 u": "unsup", "0 u 0 u": "unsup", "u 0 0 0": "-", "0 0 0 0": "-", "u k": "ok", "k": "ok", "0 k": "ok"} {
		cmd := exec.Command("bash", "-c", "UA=x; X=; NBALL=1\n"+fn+"\nnb\n")
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "NFILE="+filepath.Join(dir, "n"+strings.ReplaceAll(seq, " ", "")), "SEQ="+seq)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("answers %q: got %q %v, want %q", seq, strings.TrimSpace(string(out)), err, want)
		}
	}
}

// The home server's ladder never offers its own IPv6: that /64 is the test account's (2026-12-04).
func TestIgExLadderHomeNoV6(t *testing.T) {
	home := &Server{IPv4: gemHomeHost(), IPv6: "2a0a:4cc0:c0:2253::1"}
	inf := map[string]string{"warps": "2", "proxies": "1", "prelay": ""}
	for _, svc := range []string{"GOOGLE", "YTM"} {
		for _, c := range igExLadder(svc, home, inf, "warp6") {
			if gemHomeExitRoute(c) {
				t.Errorf("%s ladder on the home server offers %s", svc, c)
			}
		}
	}
	other := &Server{IPv4: "159.195.78.190", IPv6: "2a0a:4cc0:c2::1"}
	if l := igExLadder("GOOGLE", other, inf, "warp6"); !contains(l, "ipv6") {
		t.Errorf("another server lost its IPv6 step: %v", l)
	}
}
