package main

// The Gemini check in a real browser. Google can refuse Gemini to a signed-in account ("not
// supported in your country") on an exit that every keyless HTTP check passes. The Google test
// browser (gbrowser.go) is used for it; its DevTools port reaches the panel host over the same
// SSH tunnel (gemCDPAddr).
//
// An exit is checked WITHOUT the test account: in a throw-away browser context (no cookies)
// whose proxy is that server's relay. The signed-out Gemini app tells the two apart as well: on
// an exit Google serves it prints where it places the IP ("London, UK / From your IP address"),
// on one it refuses to accounts that line never comes (compared with the signed-in answer on 7
// exits, 2026-11-10: the same every time). The account itself never leaves its home exit
// (gemHome): seen from another IP and country at every check, Google signed it out again and
// again — the last time on 2026-11-10, when hand checks with --signed did it. Nothing takes the
// account away from home any more, not even by hand (gemjar.go has no switch).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	gemCDPAddr   = "127.0.0.1:9277"
	gemRelayPort = 12370 // the agent's relay that follows the users' routes (RELAY_BASE-1)
	gemURL       = "https://gemini.google.com/app"
)

// gemPage is what the page showed.
type gemPage struct {
	URL    string `json:"u"`
	Title  string `json:"ti"`
	Input  bool   `json:"inp"`
	SignIn bool   `json:"signin"`
	Text   string `json:"t"`
	// CC: the country Google places the IP in, from the page's own data (WIZ_global_data
	// vXmutd: "TR","ZZ",…). Outside the EU the app prints no place line (2026-12-04: Turkey and
	// the US read "Auto/Chat/Task" and no "From your IP address", while their Gemini works).
	CC string `json:"cc,omitempty"`
}

const gemPageJS = `(() => { const t = (document.body && document.body.innerText) || '';
 return JSON.stringify({u: location.href, ti: document.title,
  inp: !!document.querySelector('rich-textarea, div.ql-editor[contenteditable="true"]'),
  signin: !!document.querySelector('a[href*="ServiceLogin"], a[href*="/signin"]'),
  t: t.slice(0, 1500), cc: (() => { try { const m = String((window.WIZ_global_data || {}).vXmutd || '').match(/"([A-Z]{2})"/);
   return m ? m[1] : ''; } catch (e) { return ''; } })()}); })()`

// Gemini's own words for an account it will not serve.
var gemRefusals = []string{"not supported in your country", "isn't currently supported", "isn't available in your country",
	"not available in your country", "not available in your region", "isn't available for your account"}

// gemPlain: the page's text in lower case with typographic apostrophes made plain. Gemini
// writes "isn’t currently supported" with U+2019, which "isn't" never matched (2026-11-18:
// the test account's own Gemini refused the country and the check said "noanswer").
func gemPlain(s string) string {
	return strings.NewReplacer("\u2019", "'", "\u2018", "'", "\u02bc", "'").Replace(strings.ToLower(s))
}

// gemVerdict: ok | refused | signedout | captcha | "" (not decided yet).
func gemVerdict(p gemPage) string {
	low := gemPlain(p.Text)
	for _, r := range gemRefusals {
		if strings.Contains(low, r) {
			return "refused"
		}
	}
	switch {
	case gemErrPage(p.Text):
		// "403. That’s an error. Your client does not have permission…" is Google refusing the
		// IP; "502. That’s an error … try again in 30 seconds" (5xx, 429) is a passing error of
		// Google's and says nothing about the exit: undecided, the probe waits it out
		if c := gemErrCode(p.Text); c == "" || c == "403" {
			return "refused"
		}
		return ""
	case strings.Contains(p.URL, "google.com/sorry") || strings.Contains(low, "unusual traffic"):
		return "captcha"
	case strings.HasPrefix(p.URL, "https://accounts.google.com/"):
		return "signedout"
	case p.Input && !p.SignIn:
		return "ok"
	case p.SignIn && strings.HasPrefix(p.URL, "https://gemini.google.com/"):
		return "signedout"
	}
	return ""
}

// gemErrPage: Google's own error page ("<code>. That’s an error.").
func gemErrPage(t string) bool {
	return strings.Contains(t, "That’s an error") || strings.Contains(t, "That's an error")
}

var gemErrCodeRe = regexp.MustCompile(`\b([1-5][0-9]{2})\.\s*That[’']s an error`)

// gemErrCode: the HTTP code of Google's error page ("" = not found: read as a refusal, as before).
func gemErrCode(t string) string {
	if m := gemErrCodeRe.FindStringSubmatch(t); m != nil {
		return m[1]
	}
	return ""
}

// gemPlaced: the app says where Google places this IP — it serves Gemini there.
const gemPlaced = "From your IP address"

// gemAnonWait: a signed-out app that has not said where it places the IP after this long never
// does (it showed within 14 s on every exit Google serves).
const gemAnonWait = 24 * time.Second

// gemPlace is where the app says Google places the IP ("Nuremberg, Germany"), "" when it does
// not say. Without the place line, the country code of the page's data stands for it ("TR"; a
// country without Gemini by its name, "Iran", so gemPlaceBad reads it).
func gemPlace(p gemPage) string {
	ls := strings.Split(p.Text, "\n")
	for i, l := range ls {
		if strings.Contains(l, gemPlaced) && i > 0 {
			return strings.TrimSpace(ls[i-1])
		}
	}
	if cc := strings.ToUpper(strings.TrimSpace(p.CC)); len(cc) == 2 && cc != "ZZ" && p.Input && strings.HasPrefix(p.URL, gemURL) {
		if n, bad := gemNoGeminiCC[cc]; bad {
			return n
		}
		return cc
	}
	return ""
}

// gemNoGeminiCC: gemNoGeminiPlaces by country code.
var gemNoGeminiCC = map[string]string{"IR": "Iran", "RU": "Russia", "CN": "China", "BY": "Belarus", "CU": "Cuba",
	"SY": "Syria", "KP": "North Korea", "HK": "Hong Kong"}

// gemNoGeminiPlaces: countries Google offers no Gemini in, as the app writes them. An exit placed
// there opens the signed-out app like any other, and signed-in users get "not supported in your
// country": xe108's own IPv6, xe107's proxy and فنلاند1's own IP all read "Tehran Province, Iran"
// on 2026-11-17 (Google learns the country from the Iranian users behind the IP) while the plain
// HTTP reading said google.com, 200, fine.
var gemNoGeminiPlaces = []string{"iran", "russia", "china", "belarus", "cuba", "syria", "north korea", "hong kong"}

// gemPlaceBad: Google places the exit in a country without Gemini.
func gemPlaceBad(place string) bool {
	// the country is the last part ("Tehran Province, Iran"); a whole-word match, so "Miranda de
	// Ebro, Spain" or "Chinandega, Nicaragua" are not read as Iran / China
	low := strings.ToLower(place)
	if i := strings.LastIndex(low, ","); i >= 0 {
		low = low[i+1:]
	}
	low = strings.TrimSpace(low)
	for _, c := range gemNoGeminiPlaces {
		if low == c {
			return true
		}
	}
	return false
}

// gemAnonVerdict is gemVerdict for the page without an account: ok only once Google has placed
// the IP in a country it offers Gemini in; placed elsewhere (Iran …) is refused; the app without
// that line stays undecided (gemProbe calls it refused after gemAnonWait).
func gemAnonVerdict(p gemPage) string {
	switch v := gemVerdict(p); v {
	case "refused", "captcha":
		return v
	}
	if pl := gemPlace(p); p.Input && pl != "" {
		if gemPlaceBad(pl) {
			return "refused"
		}
		return "ok"
	}
	return ""
}

// gemProbe opens Gemini through proxy ("socks5://ip:port") without the test account, in a
// browser context of its own, and returns the verdict and what the page showed. proxy "" is the
// test account itself on its home exit.
func gemProbe(ctx context.Context, proxy string) (string, gemPage, error) {
	return gemProbeAs(ctx, proxy, proxy == "")
}

// gemProbeAs: signed = with the test account, which exists only on its home exit: a signed
// probe through any other exit is refused.
func gemProbeAs(ctx context.Context, proxy string, signed bool) (string, gemPage, error) {
	var page gemPage
	if signed && proxy != "" {
		return "", page, errors.New(gemNoAway)
	}
	w, err := cdpDial(ctx, gemCDPAddr)
	if err != nil {
		return "", page, fmt.Errorf("Google test browser: %w", err)
	}
	defer w.Close()
	tp := map[string]any{"url": "about:blank", "background": true}
	verdict := gemVerdict
	if !signed {
		var bc struct {
			ID string `json:"browserContextId"`
		}
		if err := w.call(ctx, "", "Target.createBrowserContext", map[string]any{"proxyServer": proxy, "disposeOnDetach": true}, &bc); err != nil {
			return "", page, err
		}
		defer func() {
			c2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = w.call(c2, "", "Target.disposeBrowserContext", map[string]any{"browserContextId": bc.ID}, nil)
		}()
		gemProbeCtxs.Store(bc.ID, true) // the network watcher leaves it out
		defer time.AfterFunc(time.Minute, func() { gemProbeCtxs.Delete(bc.ID) })
		tp["browserContextId"] = bc.ID
		verdict = gemAnonVerdict
	}
	var t struct {
		ID string `json:"targetId"`
	}
	if err := w.call(ctx, "", "Target.createTarget", tp, &t); err != nil {
		return "", page, err
	}
	defer func() {
		c2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = w.call(c2, "", "Target.closeTarget", map[string]any{"targetId": t.ID}, nil)
	}()
	var at struct {
		Session string `json:"sessionId"`
	}
	if err := w.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": t.ID, "flatten": true}, &at); err != nil {
		return "", page, err
	}
	var nav struct {
		Err string `json:"errorText"`
	}
	if err := w.call(ctx, at.Session, "Page.navigate", map[string]any{"url": gemURL}, &nav); err != nil {
		return "", page, err
	}
	if nav.Err != "" {
		return "noanswer", page, fmt.Errorf("the page did not open: %s", nav.Err)
	}
	// the app draws itself for a few seconds; a refusal can show after the input box
	var ok time.Time
	start := time.Now()
	for i := 0; i < 20; i++ {
		select {
		case <-ctx.Done():
			return "", page, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		var ev struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		if err := w.call(ctx, at.Session, "Runtime.evaluate", map[string]any{"expression": gemPageJS, "returnByValue": true}, &ev); err != nil {
			continue
		}
		if json.Unmarshal([]byte(ev.Result.Value), &page) != nil {
			continue
		}
		switch v := verdict(page); v {
		case "ok":
			if ok.IsZero() {
				ok = time.Now()
			} else if time.Since(ok) >= 6*time.Second {
				return v, page, nil
			}
		case "":
			// the app is up without an account, and Google never said where it places the IP
			if !signed && page.Input && time.Since(start) >= gemAnonWait {
				return "refused", page, nil
			}
		default:
			return v, page, nil
		}
	}
	if !ok.IsZero() {
		return "ok", page, nil
	}
	return "noanswer", page, nil
}

// gemNoAway: the test account is never taken to another exit (see gemjar.go).
const gemNoAway = "the test account never leaves its home exit (Google signed it out after visits from other IPs); the exit is checked without it"

// gemini-check [socks5://ip:port]: one probe from the command line (prints what the page
// showed). Without an exit it is the test account on its home exit; with one it is the
// account-less check of that exit.
func gemCheckCmd(args []string) {
	proxy := ""
	for _, a := range args {
		if a == "--signed" {
			fmt.Println(gemNoAway)
			os.Exit(2)
		}
		proxy = a
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	v, p, err := gemProbe(ctx, proxy)
	b, _ := json.MarshalIndent(p, "", " ")
	fmt.Printf("verdict=%s err=%v\n%s\n", v, err, b)
	if v != "ok" {
		os.Exit(1)
	}
}

// gemWhy is the short reason a page gives: the error line, or where Google places the exit.
func gemWhy(p gemPage) string {
	if pl := gemPlace(p); pl != "" {
		if gemPlaceBad(pl) {
			return "Google places this exit in " + pl + ", where it offers no Gemini"
		}
		return pl
	}
	ls := strings.Split(p.Text, "\n")
	low := gemPlain(p.Text)
	for _, r := range gemRefusals {
		if strings.Contains(low, r) {
			return r
		}
	}
	if p.Input && p.SignIn {
		return "Google does not place this IP anywhere (it refuses Gemini to accounts there)"
	}
	for _, l := range ls {
		if l = strings.TrimSpace(l); l != "" {
			return clipTo(l, 80)
		}
	}
	return ""
}

// ---- the loop: the relay allow-lists. Google's exit is moved by igexit.go (Google's own country
// for the users' route); gemFix's move is gone: its signed-out browser check stopped passing any
// exit on 2026-11-14 (Google no longer says where it places the IP).

const gemTick = 20 * time.Minute

func (a *App) gemLoop() {
	time.Sleep(3 * time.Minute)
	relays := newRelayState()
	for ; ; time.Sleep(gemTick) {
		var list []*Server
		a.store.View(func(s *State) {
			for _, x := range s.Servers {
				if x.Igproxy && x.IPv4 != "" {
					list = append(list, x)
				}
			}
		})
		a.relaySync(list, relays)
	}
}
