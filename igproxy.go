package main

// IG routing: the igproxy agents on the foreign servers (a private Xray SNI router that sends
// Instagram, Google/Gemini, YouTube Music … out through proxies, Cloudflare WARP or IPv6).
// This used to be a panel of its own (igpanel, port 2083, with its own accounts, server list
// and SSH keys); here every action is still "igproxy <command>" on the server, run over the
// panel's own connection to that server, and the servers, accounts and jobs are the panel's.

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	igAgentFile = "/etc/igpm/igproxy.sh" // the agent script the panel installs (igpm keeps it current)
	igAgentSrc  = "/etc/igpm/src"        // the folder igpm.sh runs from: a newer igproxy.sh there wins
	igLocalBin  = "/usr/local/bin/igproxy"
	igInfoTTL   = 20 * time.Second // a server's "igproxy info" is read again after this
	igInfoWait  = 12 * time.Second // the server list waits this long for the slowest server
	igInfoOld   = 10 * time.Minute // the page shows a cached info this old at once and reads it again behind
)

var igServices = []string{"IG", "GOOGLE", "YTM", "ADULT", "SPOTIFY", "SCLOUD", "SNAP",
	"OPENAI", "CLAUDE", "COPILOT", "PERPLEX", "GROK", "AICODE", "X", "TIKTOK", "REDDIT", "LINKEDIN", "PINTEREST",
	"TELEGRAM", "WHATSAPP", "DISCORD", "NETFLIX", "DISNEY", "PRIME", "TWITCH", "APPLE", "SHAZAM", "GAMES", "DEV", "CUSTOM"}

var (
	igANSI   = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	igNum    = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)
	igVia    = regexp.MustCompile(`^(proxy|proxy[1-9][0-9]*|warp|warp6|ipv6|direct)$`)
	igWord   = regexp.MustCompile(`^[A-Za-z0-9._:/\-]{0,80}$`)
	igSite   = regexp.MustCompile(`^[A-Za-z0-9._:/*\-]{1,200}$`)
	igCC     = regexp.MustCompile(`^[A-Z]{2}( [A-Z]{2}){0,60}$`)
	igParts  = regexp.MustCompile(`^(routes|proxies|ig|tg|opts)( (routes|proxies|ig|tg|opts))*$`)
	igBackup = regexp.MustCompile(`^([A-Za-z0-9]+)-([0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6})\.igpx$`)
)

// ---- the agent script

func igIsAgent(b []byte) bool {
	return regexp.MustCompile(`(?m)^VER=`).Match(b) && regexp.MustCompile(`igproxy v[0-9]* \(agent\)`).Match(b)
}

var igAgentMu sync.Mutex

// igAgent returns the agent script to install and its id (first 8 hex of its md5, what
// "igproxy info" reports as sum=). A newer igproxy.sh next to igpm.sh replaces the copy first.
func igAgent() ([]byte, string) {
	igAgentMu.Lock()
	defer igAgentMu.Unlock()
	if src, err := os.ReadFile(igAgentSrc); err == nil && strings.TrimSpace(string(src)) != "" {
		if b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(src)), "igproxy.sh")); err == nil && igIsAgent(b) {
			b = bytes.ReplaceAll(b, []byte("\r"), nil)
			if old, _ := os.ReadFile(igAgentFile); !bytes.Equal(old, b) {
				_ = writeFileAtomic(igAgentFile, b, 0o600)
			}
		}
	}
	b, err := os.ReadFile(igAgentFile)
	if err != nil || !igIsAgent(b) {
		if lb, err := os.ReadFile(igLocalBin); err == nil && igIsAgent(lb) {
			_ = os.MkdirAll(filepath.Dir(igAgentFile), 0o700)
			_ = writeFileAtomic(igAgentFile, lb, 0o600)
			b = lb
		} else {
			return nil, ""
		}
	}
	sum := md5.Sum(b)
	return b, hex.EncodeToString(sum[:])[:8]
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- running igproxy on a server

// isPanelHost: the server is this panel's own machine.
func (a *App) isPanelHost(srv *Server) bool {
	set := a.settings()
	for _, x := range []string{srv.IPv4, srv.IPv6, srv.SSHHost} {
		if x == "" {
			continue
		}
		if x == set.LocalIPv4 || x == set.LocalIPv6 {
			return true
		}
		if ip := net.ParseIP(strings.Trim(x, "[]")); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
			return true
		}
	}
	return false
}

// igHost is how igproxy commands reach a server: the panel host itself runs them locally,
// but only for the admin's server — a user's server that points at the panel host would hand
// that user root commands on the panel machine.
func (a *App) igHost(ctx context.Context, srv *Server) (Host, error) {
	if a.hostFor != nil {
		if h := a.hostFor(srv); h != nil {
			return h, nil
		}
	}
	if a.isPanelHost(srv) {
		if srv.Owner != "" {
			return nil, errors.New("this address is the panel server itself")
		}
		return LocalHost{}, nil
	}
	h, _, err := a.reach(ctx, srv, nil)
	return h, err
}

// igScript is the shell that runs one igproxy command: input (if any) arrives on its stdin —
// never in a process argument — and the exit code comes back as the last line.
func igScript(args []string, input string, tmo int) string {
	q := make([]string, len(args))
	for i, x := range args {
		q[i] = shq(x)
	}
	feed := "</dev/null"
	if input != "" {
		feed = ""
	}
	cmd := fmt.Sprintf("timeout %d igproxy %s %s", tmo, strings.Join(q, " "), feed)
	if input != "" {
		cmd = fmt.Sprintf("printf '%%s\\n' %s | %s", shq(strings.TrimRight(input, "\n")), cmd)
	}
	return `grep -q "^VER=" /usr/local/bin/igproxy 2>/dev/null || {
  if [ -s /usr/local/bin/igproxy ] && [ -s /etc/igproxy/routes ]; then echo "` + igForeignMsg + ` -> Install / update"
  else echo "igproxy is not installed here (missing, or the old v5) -> Install / update"; fi
  echo __RC=3; exit 0; }
` + cmd + `
echo "__RC=$?"
`
}

// igForeignMsg: the server has the agent's settings, but its igproxy command is another script.
// xe108, 2026-11-16: the old v5 menu script was run by hand there and installed itself over the
// agent - three hours without health checks or guard, and nothing told anyone. Such a server is
// marked foreign=1 and gets the agent again by itself (igagentauto.go).
const igForeignMsg = "the igproxy command on this server is not the agent (an old menu script replaced it)"

// igClean turns raw output into what a person reads: no colour codes, and of a line redrawn
// with \r (progress) only its last state.
func igClean(l string) string {
	l = igANSI.ReplaceAllString(l, "")
	if strings.Contains(l, "\r") {
		parts := strings.Split(l, "\r")
		l = ""
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] != "" {
				l = parts[i]
				break
			}
		}
	}
	return l
}

// igRun runs "igproxy args…" on srv; out gets each output line. rc 255 = never reached it.
func (a *App) igRun(ctx context.Context, srv *Server, args []string, input string, tmo int, out func(string)) (int, string) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(tmo+25)*time.Second)
	defer cancel()
	h, err := a.igHost(ctx, srv)
	if err != nil {
		if out != nil {
			out("!! " + err.Error())
		}
		return 255, err.Error()
	}
	rc := 255
	var buf strings.Builder
	_, err = h.Run(ctx, igScript(args, input, tmo), func(l string) {
		l = igClean(l)
		if strings.HasPrefix(l, "__RC=") {
			rc, _ = strconv.Atoi(strings.TrimPrefix(l, "__RC="))
			return
		}
		buf.WriteString(l + "\n")
		if out != nil {
			out(l)
		}
	})
	if rc == 255 && err != nil {
		buf.WriteString(err.Error())
		if out != nil {
			out("!! " + err.Error())
		}
	}
	return rc, buf.String()
}

// ---- state of a server ("igproxy info": one line of key=value)

func igParseInfo(rc int, text, agentSum string) map[string]string {
	S := map[string]string{"rc": strconv.Itoa(rc)}
	t := strings.TrimSpace(text)
	if i := strings.LastIndex(t, "\n"); i >= 0 && rc != 255 {
		t = t[i+1:]
	}
	if rc != 255 {
		for _, kv := range strings.Fields(t) {
			if k, v, ok := strings.Cut(kv, "="); ok {
				S[k] = v
			}
		}
	}
	// an old agent is flagged on its own: as a state it hid a router that is down
	_, ig := S["ig"]
	// Google's WARP (gact) and its country (gcc) are only true while Google goes through WARP:
	// the agent keeps its last WARP's file after Google moves to a proxy or direct, and the page
	// showed "Google's WARP 7 · US" for a server whose Google went direct
	if g, ok := S["google"]; ok && !strings.HasPrefix(g, "warp") {
		S["gact"], S["gcc"] = "-", "-"
	}
	if ig && agentSum != "" && S["sum"] != agentSum {
		S["outdated"] = "1"
	}
	S["state"] = igStateOf(S, rc, text)
	if rc == 3 && strings.Contains(text, igForeignMsg) {
		S["foreign"] = "1"
	}
	return S
}

// igStateOf: one word for the server's state. Instagram placed in a no-music country (IR …) or a
// service routed to WARP on a server without one is never "OK": Ger-hertzener showed "healthy"
// and "IG works" with IG=warp6, 0 WARPs, 0 proxies and Instagram seeing IR (2026-11-13).
func igStateOf(S map[string]string, rc int, text string) string {
	_, ig := S["ig"]
	var st string
	switch {
	case ig && S["paused"] == "YES":
		st = "PAUSED"
	case ig && (S["router"] != "active" || S["redirect"] != "ON"):
		st = "DOWN"
	case ig && (S["panel"] == "BLOCK" || S["panel"] == "AWAY" || S["panel"] == "MARK" || S["panel"] == "V6" || S["panel"] == "SOME"):
		st = "PANEL"
	case ig && S["gem"] == "FAIL":
		st = "GEMFAIL"
	case ig && S["igp"] == "FAIL":
		st = "IGFAIL"
	case ig && igNoMusic(S["igcc"]):
		st = "IGIR"
	case ig && igMusicBad(S["igmus"]):
		st = "IGFAIL" // a music country, but the real music test on the users' route fails (igmusic.go)
	case ig && igNoExit(S) != "":
		st = "NOEXIT"
	case ig && S["guard"] == "DOWN":
		st = "GUARD"
	case ig && igWarpMissing(S) != "":
		st = "NOWARP"
	case ig && igIsWarp(S["google"]) && S["gcc"] == "PROXY":
		// the agent found no WARP in an allowed country and put Google on a proxy: it works,
		// but not on WARP, which is the only exit the owner wants for Google
		st = "GPROXY"
	case ig && S["outdated"] == "1":
		st = "UPDATE"
	case ig:
		st = "OK"
	case rc == 3:
		st = "NOAGENT"
	case rc == 1:
		st = "UPDATE"
	case strings.Contains(strings.ToLower(text), "sudo") && strings.Contains(strings.ToLower(text), "password"):
		st = "SUDO"
	default:
		st = "OFFLINE"
		e := strings.TrimSpace(text)
		if len(e) > 300 {
			e = e[len(e)-300:]
		}
		S["err"] = e
	}
	return st
}

type igEntry struct {
	info map[string]string
	at   time.Time
}

// igCache keeps each server's last info; one read per server at a time, however many pages ask.
type igCache struct {
	mu       sync.Mutex
	m        map[string]igEntry
	inflight map[string]chan struct{}
}

func (a *App) igInfo(ctx context.Context, srv *Server) map[string]string {
	_, sum := igAgent()
	rc, out := a.igRun(ctx, srv, []string{"info"}, "", 20, nil)
	inf := igParseInfo(rc, out, sum)
	// the panel's own reading of Instagram's country is fresher than the agent's (every 10 min)
	if cc, ok := igLiveCC(srv.ID); ok && inf["ig"] != "" && inf["igcc"] != cc {
		inf["igcc"] = cc
		inf["state"] = igStateOf(inf, rc, out)
	}
	// … and so is its real music test (every 30 min, where the server has the test account)
	if m, ok := igLiveMusic(srv.ID); ok && inf["ig"] != "" && inf["igmus"] != m {
		inf["igmus"] = m
		inf["state"] = igStateOf(inf, rc, out)
	}
	a.ig.mu.Lock()
	if a.ig.m == nil {
		a.ig.m = map[string]igEntry{}
	}
	a.ig.m[srv.ID] = igEntry{inf, time.Now()}
	a.ig.mu.Unlock()
	return inf
}

// igInfos returns the info of every server: fresh ones from the cache, the rest read at once.
// A server still not answering after igInfoWait shows its last known info (or CHECKING): one
// unreachable server held the old panel's whole page for half a minute. Its read goes on and
// fills the cache for the page's next look.
func (a *App) igInfos(list []*Server, fresh bool) map[string]map[string]string {
	res, _ := a.igInfosOld(list, fresh, 0)
	return res
}

// igInfosOld: igInfos, but a cached info younger than old is answered at once while a new read
// runs in the background (n = how many such reads were started). The IG Routing page asked
// every server's agent again each time its 20 s cache had run out, so opening the page took
// the slowest server's answer: about 3 s, up to igInfoWait (2026-12-03, the user: "Routing
// comes up very late"). The page looks again a few seconds later for the new reads.
func (a *App) igInfosOld(list []*Server, fresh bool, old time.Duration) (map[string]map[string]string, int) {
	res := map[string]map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	bg := 0
	for _, s := range list {
		a.ig.mu.Lock()
		if a.ig.m == nil {
			a.ig.m = map[string]igEntry{}
		}
		if a.ig.inflight == nil {
			a.ig.inflight = map[string]chan struct{}{}
		}
		e, ok := a.ig.m[s.ID]
		if ok && !fresh && time.Since(e.at) < igInfoTTL {
			a.ig.mu.Unlock()
			mu.Lock() // the waiters below write res too
			res[s.ID] = e.info
			mu.Unlock()
			continue
		}
		if ok && !fresh && e.info != nil && time.Since(e.at) < old {
			if _, running := a.ig.inflight[s.ID]; !running {
				ch := make(chan struct{})
				a.ig.inflight[s.ID] = ch
				go a.igInfoBg(s, ch)
			}
			bg++
			a.ig.mu.Unlock()
			mu.Lock()
			res[s.ID] = e.info
			mu.Unlock()
			continue
		}
		ch, running := a.ig.inflight[s.ID]
		if !running {
			ch = make(chan struct{})
			a.ig.inflight[s.ID] = ch
			go a.igInfoBg(s, ch)
		}
		a.ig.mu.Unlock()
		wg.Add(1)
		go func(s *Server, ch chan struct{}, old igEntry, had bool) {
			defer wg.Done()
			select {
			case <-ch:
				a.ig.mu.Lock()
				inf := a.ig.m[s.ID].info
				a.ig.mu.Unlock()
				if inf == nil { // forgotten (an action finished) between the read and here
					inf = map[string]string{"state": "CHECKING"}
					if had {
						inf = old.info
					}
				}
				mu.Lock()
				res[s.ID] = inf
				mu.Unlock()
			case <-time.After(igInfoWait):
				inf := map[string]string{"state": "CHECKING"}
				if had {
					inf = old.info
				}
				mu.Lock()
				res[s.ID] = inf
				mu.Unlock()
			}
		}(s, ch, e, ok)
	}
	wg.Wait()
	return res, bg
}

// igInfoBg: one server's read, its waiters told when it is done
func (a *App) igInfoBg(s *Server, ch chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a.igInfo(ctx, s)
	a.ig.mu.Lock()
	delete(a.ig.inflight, s.ID)
	a.ig.mu.Unlock()
	close(ch)
}

func (a *App) igForget(id string) {
	a.ig.mu.Lock()
	delete(a.ig.m, id)
	a.ig.mu.Unlock()
}

// ---- actions: a whitelist that becomes igproxy arguments

type igCmd struct {
	title string
	args  []string
	input string
	tmo   int
}

// igFilter: the traffic view's filter. The page asks for "google, instagram …" but the agent
// greps one pattern, so a list of words (commas or spaces) is sent as one GNU grep alternation
// ("google\|instagram"); each word is checked on its own. Before, any list was "bad filter".
func igFilter(v any) (string, error) {
	var ws []string
	for _, w := range strings.FieldsFunc(igStr(v), func(r rune) bool { return r == ',' || r == '،' || r == ' ' || r == '\t' }) {
		if !igWord.MatchString(w) {
			return "", fmt.Errorf("bad filter: %q", w)
		}
		ws = append(ws, w)
	}
	if len(ws) > 8 {
		return "", errors.New("bad filter: at most 8 words")
	}
	return strings.Join(ws, `\|`), nil
}

func igNeed(v any, rx *regexp.Regexp, what string) (string, error) {
	s := strings.TrimSpace(igStr(v))
	if !rx.MatchString(s) {
		return "", fmt.Errorf("bad %s: %q", what, s)
	}
	return s, nil
}

func igStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "1"
		}
		return ""
	}
	return fmt.Sprint(v)
}

func igBuild(a string, p map[string]any) (igCmd, error) {
	g := func(k string) string { return strings.TrimSpace(igStr(p[k])) }
	switch a {
	case "route":
		svc := strings.ToUpper(g("svc"))
		if svc != "ALL" && !contains(igServices, svc) {
			return igCmd{}, errors.New("bad service")
		}
		via, err := igNeed(p["via"], igVia, "route")
		if err != nil {
			return igCmd{}, err
		}
		return igCmd{"route " + svc + " -> " + via, []string{"route", svc, via}, "", 180}, nil
	case "proxy_add":
		px, err := igProxyNorm(g("type"), g("host"), g("port"), g("user"), igStr(p["pass"]))
		if err != nil {
			return igCmd{}, err
		}
		return igCmd{"add proxy", []string{"proxy", "add", "-"}, px.line(), 120}, nil
	case "custom_add":
		r := g("route")
		if r != "" && !regexp.MustCompile(`^(proxy|proxy[1-9][0-9]*|warp|direct)$`).MatchString(r) {
			return igCmd{}, errors.New("bad route")
		}
		site, err := igNeed(p["site"], igSite, "site")
		if err != nil {
			return igCmd{}, err
		}
		args := []string{"custom", "add", site}
		if r != "" {
			args = append(args, r)
		}
		return igCmd{"add site " + site, args, "", 120}, nil
	case "set":
		// the same checks as the Settings tab's save (igOptVal: the agent's own limits, Persian digits)
		k, v := g("key"), g("val")
		if strings.EqualFold(strings.TrimSpace(v), "toggle") && igOptSwitch[k] {
			return igCmd{"set " + k + " toggle", []string{"set", k, "toggle"}, "", 180}, nil
		}
		val, err := igOptVal(k, v)
		if err != nil {
			return igCmd{}, err
		}
		if k == "gcountries" {
			return igCmd{"Google countries: " + val, []string{"set", "gcountries", val}, "", 120}, nil
		}
		return igCmd{"set " + k + " " + val, []string{"set", k, val}, "", 180}, nil
	case "speedtest":
		t := g("target")
		if t == "" {
			t = "all"
		}
		if !regexp.MustCompile(`^(all|d|6|p[0-9]+|w[0-9]+)$`).MatchString(t) {
			return igCmd{}, errors.New("bad target")
		}
		return igCmd{"speed test", []string{"speedtest", t}, "", 600}, nil
	case "recent", "watch":
		w, err := igFilter(p["word"])
		if err != nil {
			return igCmd{}, err
		}
		c := igCmd{"last connections", []string{a}, "", 30}
		if a == "watch" {
			c = igCmd{"live traffic (60 s)", []string{a}, "", 60}
		}
		if w != "" {
			c.args = append(c.args, w)
		}
		return c, nil
	case "logs", "gemusers":
		def, what, title := "80", "lines", "logs"
		if a == "gemusers" {
			def, what, title = "10", "minutes", "Gemini users"
		}
		n := g("n")
		if n == "" {
			n = def
		}
		if !igNum.MatchString(n) {
			return igCmd{}, fmt.Errorf("bad %s", what)
		}
		return igCmd{title, []string{a, n}, "", 30}, nil
	case "google_use": // Google-only pin (Instagram stays where it is)
		n, err := igNeed(p["n"], igNum, "number")
		if err != nil {
			return igCmd{}, err
		}
		return igCmd{"Google -> WARP " + n, []string{"google", "use", n}, "", 120}, nil
	case "proxy_del", "warp_del", "warp_use", "custom_del":
		n, err := igNeed(p["n"], igNum, "number")
		if err != nil {
			return igCmd{}, err
		}
		x := strings.SplitN(a, "_", 2)
		return igCmd{x[0] + " " + x[1] + " " + n, []string{x[0], x[1], n}, "", 300}, nil
	case "ig_session":
		sid, err := igNeed(p["sid"], regexp.MustCompile(`^[^\s]{1,200}$`), "sessionid")
		if err != nil {
			return igCmd{}, err
		}
		return igCmd{"Instagram test account", []string{"ig", "session", "-"}, sid, 180}, nil
	case "gemkey_set":
		k, err := igNeed(p["key"], regexp.MustCompile(`^[A-Za-z0-9._-]{30,200}$`), "API key")
		if err != nil {
			return igCmd{}, err
		}
		return igCmd{"Gemini API key", []string{"gemkey", "set", "-"}, k, 120}, nil
	case "tg_setup":
		t, err := igNeed(p["token"], regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{20,}$`), "token")
		if err != nil {
			return igCmd{}, err
		}
		return igCmd{"Telegram bot setup (send /start to the bot now)", []string{"tg", "setup"}, t, 120}, nil
	}
	fixed := map[string]igCmd{
		"status": {"full test", []string{"status"}, "", 300}, "status_short": {"short test", []string{"status-short"}, "", 300},
		"proxy_list": {"proxies", []string{"proxy", "list"}, "", 120}, "warp_list": {"WARP (tested)", []string{"warp", "list"}, "", 180},
		"warp_ls": {"WARP", []string{"warp", "ls"}, "", 30}, "warp_add": {"add WARP", []string{"warp", "add"}, "", 600},
		"custom_list": {"my sites", []string{"custom", "list"}, "", 30}, "routes": {"routes", []string{"route"}, "", 30},
		"google_rotate":    {"Google -> fresh WARP IP", []string{"google", "rotate"}, "", 300},
		"google_countries": {"countries per WARP", []string{"google", "countries"}, "", 120},
		"panel_check":      {"panel check", []string{"panel", "check"}, "", 60}, "panel_fix": {"panel fix", []string{"panel", "fix"}, "", 180},
		"panel_undo": {"panel undo", []string{"panel", "undo"}, "", 180}, "diag": {"diagnose Gemini / Google", []string{"diag"}, "", 300},
		"apply": {"re-apply", []string{"apply"}, "", 180}, "pause": {"stop (everything DIRECT)", []string{"stop"}, "", 60},
		"settings": {"settings", []string{"settings"}, "", 60}, "ig_test": {"music test", []string{"ig", "test"}, "", 300},
		"ig_del": {"remove test account", []string{"ig", "del"}, "", 30}, "gemkey_test": {"Gemini API test", []string{"gemkey", "test"}, "", 300},
		"gemkey_del": {"remove Gemini key", []string{"gemkey", "del"}, "", 30}, "tg_test": {"Telegram test", []string{"tg", "test"}, "", 120},
		"tg_del": {"remove Telegram bot", []string{"tg", "del"}, "", 30}, "uninstall": {"UNINSTALL igproxy", []string{"uninstall"}, "", 120},
	}
	if c, ok := fixed[a]; ok {
		return c, nil
	}
	return igCmd{}, errors.New("unknown action")
}

// ---- jobs: each action runs in the background as one of the panel's jobs

func (a *App) igJob(owner, title string, tmo time.Duration, fn func(ctx context.Context, out func(string)) bool) (string, error) {
	j, err := a.jobs.start("", "igproxy")
	if err != nil {
		return "", err
	}
	j.Owner = owner
	j.Kind = "igproxy: " + title
	go func() {
		ctx, cancel := j.context(tmo)
		defer cancel()
		ok := fn(ctx, func(l string) { j.log("%s", l) })
		if ok {
			j.finish("ok")
		} else {
			j.finish("error")
		}
	}()
	return j.ID, nil
}

func igLabel(s *Server) string {
	if s.Owner == "" {
		return s.Name
	}
	return s.Name + " (" + s.Owner + ")"
}

// igDeploy installs / updates the agent on one server.
func (a *App) igDeploy(ctx context.Context, srv *Server, out func(string)) bool {
	data, sum := igAgent()
	if data == nil {
		out("!! no agent script on the panel host (" + igAgentFile + ") - put igproxy.sh next to igpm.sh")
		return false
	}
	out(fmt.Sprintf("-> %s: installing / updating igproxy (%s) ...", srv.Name, sum))
	h, err := a.igHost(ctx, srv)
	if err != nil {
		out("!! " + err.Error())
		return false
	}
	const tmp = "/tmp/igproxy-install.sh"
	if err := h.WriteFile(tmp, data, 0o600); err != nil {
		out("!! copy failed: " + err.Error())
		return false
	}
	was := a.igInfo(ctx, srv)["state"]
	ictx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	_, rerr := h.Run(ictx, "bash "+tmp+" install </dev/null; rc=$?; rm -f "+tmp+"; exit $rc", func(l string) { out(igClean(l)) })
	cancel()
	a.igForget(srv.ID)
	inf := a.igInfo(ctx, srv)
	if why := igDeployBad(inf, sum, was, rerr); why != "" {
		out(fmt.Sprintf("!! %s: %s (see above)", srv.Name, why))
		return false
	}
	if inf["sum"] == sum {
		out(fmt.Sprintf("OK - %s runs the new agent (%s)", srv.Name, sum))
		return true
	}
	out(fmt.Sprintf("!! %s still does not run the new agent (see above)", srv.Name))
	return false
}

// ---- backups (one folder per account; 10 per server; WARP accounts are never in them)

func igBackupDir(owner string) string {
	root := filepath.Join(dataDir, "igproxy-backup")
	if owner == "" {
		// "#" is in no username: "_admin" was, and an account renamed to it got the admin's backups
		owner = "#admin"
		if _, err := os.Stat(filepath.Join(root, owner)); err != nil {
			_ = os.Rename(filepath.Join(root, "_admin"), filepath.Join(root, owner))
		}
	}
	return filepath.Join(root, owner)
}

// igBackupRetire moves an account's backup folder out of the way (as "#gone-<name>-<time>"),
// so a later account of that name does not get them; nothing is deleted.
func igBackupRetire(owner string) {
	if owner == "" {
		return
	}
	d := igBackupDir(owner)
	if _, err := os.Stat(d); err == nil {
		_ = os.Rename(d, filepath.Join(filepath.Dir(d), fmt.Sprintf("#gone-%s-%d", owner, time.Now().UnixNano())))
	}
}

// igBackupMove: an account renamed itself, its backups follow the new name.
func igBackupMove(from, to string) {
	src := igBackupDir(from)
	if _, err := os.Stat(src); err != nil {
		return
	}
	igBackupRetire(to)
	_ = os.Rename(src, igBackupDir(to))
}

type igBackupFile struct {
	File   string `json:"file"`
	Owner  string `json:"owner"`
	Server string `json:"server"`
	T      int64  `json:"t"`
}

func igBackups(owners []string) []igBackupFile {
	var out []igBackupFile
	for _, o := range owners {
		ents, _ := os.ReadDir(igBackupDir(o))
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".igpx") {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			b := igBackupFile{File: e.Name(), Owner: o, T: fi.ModTime().Unix()}
			if m := igBackup.FindStringSubmatch(e.Name()); m != nil {
				b.Server = m[1]
			}
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T > out[j].T })
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func igSaveBackup(srv *Server, data string) (string, error) {
	dir := igBackupDir(srv.Owner)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := srv.ID + "-" + time.Now().Format("2006-01-02-150405") + ".igpx"
	if err := writeFileAtomic(filepath.Join(dir, name), []byte(data+"\n"), 0o600); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, srv.ID+"-*.igpx"))
	sort.Sort(sort.Reverse(sort.StringSlice(old))) // the stamp sorts by time
	for _, f := range old[min(len(old), 10):] {
		_ = os.Remove(f)
	}
	return name, nil
}

// ---- the old igpanel's data, read once

// where the old igpanel kept its accounts' server lists and backups (tests point them elsewhere)
var igpmDir, igpanelUsers = "/etc/igpm", "/etc/igpanel/users"

// igImport marks the servers the old igpanel (and igpm) managed and brings their backups
// over: admin's list /etc/igpm/servers, each account's /etc/igpanel/users/<name>/servers.
// A line is matched to a panel server of the same account by address; "local" is the
// panel host.
func (a *App) igImport() {
	done := false
	a.store.View(func(st *State) { done = st.IgproxyImported })
	if done {
		return
	}
	type list struct{ owner, base string }
	lists := []list{{"", igpmDir}}
	if ents, err := os.ReadDir(igpanelUsers); err == nil {
		for _, e := range ents {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				lists = append(lists, list{e.Name(), filepath.Join(igpanelUsers, e.Name())})
			}
		}
	}
	if _, err := os.Stat(filepath.Join(lists[0].base, "servers")); err != nil && len(lists) == 1 {
		_ = a.store.Update(func(st *State) error { st.IgproxyImported = true; return nil })
		return
	}
	set := a.settings()
	moves := map[string]string{} // old backup tag -> panel server id
	_ = a.store.Update(func(st *State) error {
		for _, l := range lists {
			oldOwner := l.owner
			if oldOwner == "" {
				oldOwner = "admin"
			}
			b, err := os.ReadFile(filepath.Join(l.base, "servers"))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) < 4 {
					continue
				}
				host := f[1]
				var hit *Server
				for _, x := range st.Servers {
					if x.Owner != l.owner {
						continue
					}
					if host == "local" {
						if l.owner == "" && x.IPv4 != "" && x.IPv4 == set.LocalIPv4 {
							hit = x
						}
					} else if host == x.IPv4 || host == x.IPv6 || host == x.SSHHost {
						hit = x
					}
					if hit != nil {
						break
					}
				}
				if hit == nil {
					log.Printf("igproxy import: %s (%s of %s) has no panel server - add it under Servers", f[0], host, oldOwner)
					continue
				}
				hit.Igproxy = true
				tag := sha1.Sum([]byte(host + ":" + f[2] + ":" + f[3]))
				moves[l.base+"|"+hex.EncodeToString(tag[:])[:10]] = hit.ID
				log.Printf("igproxy import: %s (%s) -> %s", f[0], oldOwner, hit.Name)
			}
		}
		st.IgproxyImported = true
		return nil
	})
	// backups: <name>-<tag>-<stamp>.igpx -> <server id>-<stamp>.igpx in the account's folder
	old := regexp.MustCompile(`-([0-9a-f]{10})-([0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6})\.igpx$`)
	for _, l := range lists {
		files, _ := filepath.Glob(filepath.Join(l.base, "backup", "*.igpx"))
		for _, f := range files {
			m := old.FindStringSubmatch(f)
			if m == nil {
				continue
			}
			id, ok := moves[l.base+"|"+m[1]]
			if !ok {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			dir := igBackupDir(l.owner)
			_ = os.MkdirAll(dir, 0o700)
			dst := filepath.Join(dir, id+"-"+m[2]+".igpx")
			if err := os.WriteFile(dst, b, 0o600); err == nil {
				if fi, err := os.Stat(f); err == nil {
					_ = os.Chtimes(dst, fi.ModTime(), fi.ModTime())
				}
			}
		}
	}
}

// igDeployBad: why an install that left the new script in place still failed ("" = it did not).
// The installer puts the script in place first, then stops the old timers and rules, applies
// and starts them again: an install that died in between (config refused, SSH cut, the
// 10-minute limit) left the new sum on a server with no routing, and the sum alone read
// "runs the new agent" - the night rollout's canary could not stop a broken script.
// was = the server's state before the install: a router that was down before is not this
// install's doing.
func igDeployBad(inf map[string]string, sum, was string, rerr error) string {
	if inf["sum"] != sum {
		return "" // the caller reports it: still not the new agent
	}
	if inf["state"] == "DOWN" && was != "DOWN" {
		return "the new agent is in place but its router is down after the install"
	}
	if rerr != nil && inf["state"] != "OK" {
		return "the install did not finish: " + clipTo(rerr.Error(), 100)
	}
	return ""
}
