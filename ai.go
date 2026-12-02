package main

// AI analysis: the panel's state (tunnels, their paths and how they measure, recent outages
// and alerts, the servers' load, the last benchmarks) goes to Claude, which writes a report
// in Persian with what to improve. The few changes it may suggest that cannot cut anyone off
// (a hot-standby switch to a running path, the switcher's auto/manual mode) come back as
// actions the admin applies with one click; everything else is advice. Server addresses
// and every secret stay out of what is sent.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/anthropics/anthropic-sdk-go/shared/constant"
)

const aiModel = "claude-opus-5-5"

// AIReport is the last analysis, kept in the state.
type AIReport struct {
	At       int64       `json:"at"`
	Summary  string      `json:"summary"`
	Findings []AIFinding `json:"findings"`
	Actions  []AIAction  `json:"actions"`
	Error    string      `json:"error,omitempty"`
	InTok    int64       `json:"inTokens,omitempty"`
	OutTok   int64       `json:"outTokens,omitempty"`
}

type AIFinding struct {
	Severity string `json:"severity"` // high | medium | low
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// AIAction is a change the panel can make without cutting users (see aiApply).
type AIAction struct {
	Kind    string `json:"kind"`   // switch_path | hs_mode
	Tunnel  string `json:"tunnel"` // tunnel id
	Path    string `json:"path"`   // switch_path: "method|family" of a running path
	Auto    bool   `json:"auto"`   // hs_mode
	Why     string `json:"why"`
	Applied int64  `json:"applied,omitempty"`
	Result  string `json:"result,omitempty"`
}

// ---- recent alerts (what the switcher and the monitors reported), for the analysis

var aiAlerts = struct {
	sync.Mutex
	l []aiAlert
}{}

type aiAlert struct {
	At  int64  `json:"at"`
	Msg string `json:"msg"`
}

func aiNoteAlert(msg string) {
	aiAlerts.Lock()
	aiAlerts.l = append(aiAlerts.l, aiAlert{time.Now().Unix(), clipTo(msg, 400)})
	if n := len(aiAlerts.l); n > 300 {
		aiAlerts.l = append([]aiAlert(nil), aiAlerts.l[n-300:]...)
	}
	aiAlerts.Unlock()
}

// ---- the snapshot

var (
	aiIPRe = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b|\b[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){3,7}\b`)
	// what may be a short IPv6 address (2a01::1, fe80::1), checked with net.ParseIP: times
	// such as 15:04 or 12:30:00 are no address and stay
	aiIP6Re = regexp.MustCompile(`\w*::[\w:]*`) // whole words: std::vector is no address
)

// aiRedact keeps addresses out of the text sent (names identify the servers well enough).
func aiRedact(s string) string {
	s = aiIPRe.ReplaceAllString(s, "<ip>")
	return aiIP6Re.ReplaceAllStringFunc(s, func(m string) string {
		c := m
		if !strings.HasSuffix(c, "::") {
			c = strings.TrimSuffix(c, ":") // "fe80::1: timeout"
		}
		if c != "::" && net.ParseIP(c) != nil {
			return "<ip>" + m[len(c):]
		}
		return m
	})
}

func (a *App) aiSnapshot() map[string]any {
	type pathV struct {
		Key     string   `json:"key"`
		OK      bool     `json:"ok"`
		RTTms   int      `json:"rttMs"`
		LossPct *float64 `json:"lossPct,omitempty"`
		Mbps    float64  `json:"mbps,omitempty"`
		Users   bool     `json:"usersOnIt,omitempty"`
		Failed  string   `json:"failedToStart,omitempty"`
	}
	type tunV struct {
		ID         string         `json:"id"`
		Name       string         `json:"name"`
		Owner      string         `json:"account,omitempty"`
		Iran       string         `json:"iranServer"`
		Foreign    string         `json:"foreignServer"`
		Method     string         `json:"method"`
		Family     string         `json:"family"`
		Running    bool           `json:"running"`
		HotStandby bool           `json:"hotStandby"`
		Auto       bool           `json:"autoMode,omitempty"`
		Health     string         `json:"monitorVerdict"`
		Failover   *FailoverState `json:"failover,omitempty"`
		Paths      []pathV        `json:"paths,omitempty"`
		DownMbps   float64        `json:"usersDownMbpsNow,omitempty"`
		UpMbps     float64        `json:"usersUpMbpsNow,omitempty"`
	}
	type srvV struct {
		Name     string  `json:"name"`
		Owner    string  `json:"account,omitempty"`
		Role     string  `json:"role"`
		Country  string  `json:"country,omitempty"`
		Reach    bool    `json:"reachable"`
		Cores    int     `json:"cores,omitempty"`
		CPU      float64 `json:"cpuPct,omitempty"`
		Steal    float64 `json:"stealPct,omitempty"`
		SoftIRQ  float64 `json:"softirqPct,omitempty"`
		IRQHint  string  `json:"irqHint,omitempty"`
		MemPct   float64 `json:"memPct,omitempty"`
		Conntrk  int64   `json:"conntrack,omitempty"`
		CTMax    int64   `json:"conntrackMax,omitempty"`
		Load1    float64 `json:"load1,omitempty"`
		Resource string  `json:"resourceError,omitempty"`
	}
	snap := a.Traffic()
	since := time.Now().Add(-7 * 24 * time.Hour).Unix()
	var tuns []tunV
	var srvs []srvV
	var outs []aiOutage
	var bench []map[string]any
	names := map[string]string{}
	a.store.View(func(st *State) {
		for _, s := range st.Servers {
			names[s.ID] = s.Name
		}
		for _, s := range st.Servers {
			// every account's: the admin looks after all of them
			v := srvV{Name: s.Name, Owner: s.Owner, Role: s.Role, Country: s.Country, Reach: a.serverReachable(s.ID)}
			if r := snap.Res[s.ID]; r != nil {
				v.Cores, v.CPU, v.Steal, v.SoftIRQ, v.IRQHint, v.Conntrk, v.CTMax, v.Load1, v.Resource = r.Cores, r1(r.CPU), r1(r.Steal), r1(r.SoftIRQ), aiRedact(r.IRQHint), r.Conntrack, r.CTMax, r1(r.Load[0]), aiRedact(r.Error)
				if r.MemTotal > 0 {
					v.MemPct = r1(float64(r.MemUsed) * 100 / float64(r.MemTotal))
				}
			}
			srvs = append(srvs, v)
		}
		for _, t := range st.Tunnels {
			v := tunV{ID: t.ID, Name: t.Name, Owner: t.Owner, Iran: names[t.ServerID], Foreign: names[t.ForeignID], Method: t.Active, Family: t.Family,
				Running: t.Active != "", HotStandby: t.HotStandby, Auto: t.HSAuto}
			if t.Failover != nil {
				fo := *t.Failover // a copy: the state stays as it is
				fo.Reason = aiRedact(fo.Reason)
				v.Failover = &fo
			}
			if v.Method == "" {
				v.Method = t.Selected
			}
			if v.Foreign == "" {
				v.Foreign = "panel host"
			}
			if h, ok := a.cachedHealth(t.ID); ok {
				v.Health = aiRedact(h)
				if h == "" {
					v.Health = "ok"
				}
			} else {
				v.Health = "not checked yet"
			}
			if hv := a.hsViewOf(t.ID); hv != nil {
				for i, k := range hv.Keys {
					p := pathV{Key: k, Users: i == hv.Active}
					if i < len(hv.OK) {
						p.OK = hv.OK[i]
					}
					if i < len(hv.RTT) {
						p.RTTms = hv.RTT[i]
					}
					if i < len(hv.Loss) && hv.Loss[i] >= 0 {
						l := r1(hv.Loss[i])
						p.LossPct = &l
					}
					if i < len(hv.Kbps) && hv.Kbps[i] > 0 {
						p.Mbps = r1(float64(hv.Kbps[i]) / 1000)
					}
					v.Paths = append(v.Paths, p)
				}
			}
			for _, p := range t.Paths {
				if p.Failed != "" {
					v.Paths = append(v.Paths, pathV{Key: p.Method + "|" + p.Family, Failed: aiRedact(clipTo(p.Failed, 160))})
				}
			}
			if ts := snap.Tunnels[t.ID]; ts != nil {
				v.DownMbps, v.UpMbps = r1(ts.Down/1e6), r1(ts.Up/1e6)
			}
			tuns = append(tuns, v)
		}
		outs = aiOutages(st.Outages, since, time.Now().Unix())
		// the newest benchmark of each route
		seen := map[string]bool{}
		for i := len(st.BenchHistory) - 1; i >= 0 && len(bench) < 12; i-- {
			b := st.BenchHistory[i]
			k := b.IranID + "|" + b.ForeignID + "|" + b.Family
			if seen[k] || b.At < since {
				continue
			}
			seen[k] = true
			var rs []map[string]any
			for _, r := range b.Results {
				if r.Skipped {
					continue
				}
				m := map[string]any{"method": r.Method, "ok": r.OK}
				if r.OK {
					m["rttMs"], m["downMbps"], m["upMbps"], m["score"] = r1(r.RTTms), r1(r.DownMbps), r1(r.UpMbps), r1(r.Score)
					if r.LossKnown {
						m["lossPct"] = r1(r.LossPct)
					}
				} else {
					m["error"] = aiRedact(clipTo(r.Error, 80))
				}
				rs = append(rs, m)
			}
			bench = append(bench, map[string]any{"at": time.Unix(b.At, 0).UTC().Format(time.RFC3339), "iran": b.IranName, "foreign": b.ForeignName, "family": b.Family, "results": rs})
		}
	})
	sort.Slice(tuns, func(i, j int) bool { return tuns[i].Name < tuns[j].Name })
	aiAlerts.Lock()
	alerts := aiAlertSummary(aiAlerts.l, time.Now().Add(-48*time.Hour).Unix())
	aiAlerts.Unlock()
	return map[string]any{
		"now": time.Now().UTC().Format(time.RFC3339),
		"switcher": map[string]any{"checkEverySec": hsEvery, "failsToDown": hsFails, "graceSec": hsGrace, "backAfterStableSec": hsFailback,
			"holdAfterManualSec": hsHold, "autoFailoverAfter": failoverAfter.String(), "failoverRetry": failoverRetry.String()},
		"tunnels": tuns, "servers": srvs, "outagesLast7Days": outs, "alertsLast48h": alerts, "benchmarks": bench,
		"igRouting": a.aiIG(),
	}
}

// r1 rounds to one decimal: long fractions cost tokens and say nothing more.
func r1(x float64) float64 { return math.Round(x*10) / 10 }

// aiOutage is every outage of one tunnel or server in the window, in one line.
type aiOutage struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Count   int    `json:"count"`
	DownMin int    `json:"totalDownMin"`
	Longest int    `json:"longestMin"`
	Ongoing bool   `json:"ongoing,omitempty"`
	Last    string `json:"lastAt"`
	Reason  string `json:"lastReason"`
	Cause   string `json:"lastCause,omitempty"`
}

func aiOutages(all []Outage, since, now int64) []aiOutage {
	by := map[string]*aiOutage{}
	var order []string
	for _, o := range all {
		if o.Start < since && o.End != 0 {
			continue
		}
		k := o.Kind + "|" + o.Target
		x := by[k]
		if x == nil {
			x = &aiOutage{Kind: o.Kind, Name: o.Name}
			by[k] = x
			order = append(order, k)
		}
		end := o.End
		if end == 0 {
			end, x.Ongoing = now, true
		}
		m := int((end - o.Start) / 60)
		x.Count++
		x.DownMin += m
		if m > x.Longest {
			x.Longest = m
		}
		x.Last = time.Unix(o.Start, 0).UTC().Format("01-02 15:04")
		x.Reason, x.Cause = aiRedact(clipTo(o.Reason, 120)), aiRedact(clipTo(o.Cause, 160))
	}
	out := make([]aiOutage, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DownMin > out[j].DownMin })
	if len(out) > 25 {
		out = out[:25]
	}
	return out
}

var aiDigits = regexp.MustCompile(`\d+`)

// aiAlertSummary: the same alert repeated (a path that keeps flapping) once, with a count.
func aiAlertSummary(l []aiAlert, since int64) []map[string]any {
	type agg struct {
		msg  string
		n    int
		last int64
	}
	by := map[string]*agg{}
	var order []string
	for _, al := range l {
		if al.At < since {
			continue
		}
		msg := aiRedact(clipTo(al.Msg, 200))
		k := aiDigits.ReplaceAllString(msg, "#")
		x := by[k]
		if x == nil {
			x = &agg{}
			by[k] = x
			order = append(order, k)
		}
		x.msg, x.n, x.last = msg, x.n+1, al.At
	}
	sort.SliceStable(order, func(i, j int) bool { return by[order[i]].last > by[order[j]].last })
	if len(order) > 40 {
		order = order[:40]
	}
	out := make([]map[string]any, 0, len(order))
	for _, k := range order {
		x := by[k]
		m := map[string]any{"msg": x.msg, "lastAt": time.Unix(x.last, 0).UTC().Format("01-02 15:04")}
		if x.n > 1 {
			m["times"] = x.n
		}
		out = append(out, m)
	}
	return out
}

// aiIGKeys: what the IG Routing agents report that says something about the users' experience
// (each service's route, the WARP pool, Google's country, the agent's own checks).
var aiIGKeys = []string{"state", "ig", "google", "ytm", "spotify", "adult", "mode", "warps", "pool", "gw", "gusers",
	"gcc", "gdom", "igcc", "gem", "igp", "panel", "guard", "wauto", "paused", "proxies", "outdated", "err"}

// aiIG: the IG Routing servers' last known state, from the panel's cache (no new SSH calls).
func (a *App) aiIG() []map[string]string {
	var list []*Server
	a.store.View(func(st *State) {
		for _, s := range st.Servers {
			if s.Igproxy {
				list = append(list, s)
			}
		}
	})
	var out []map[string]string
	for _, s := range list {
		a.ig.mu.Lock()
		e, ok := a.ig.m[s.ID]
		a.ig.mu.Unlock()
		m := map[string]string{"server": s.Name, "country": s.Country}
		if s.Owner != "" {
			m["account"] = s.Owner
		}
		if !ok {
			m["state"] = "not read yet"
		} else {
			for _, k := range aiIGKeys {
				if v := e.info[k]; v != "" && v != "-" {
					m[k] = aiRedact(clipTo(v, 160))
				}
			}
			m["age"] = shortDur(time.Since(e.at))
		}
		out = append(out, m)
	}
	return out
}

// ---- the call

const aiSystem = `You review a tunnel panel that connects servers in Iran to servers abroad (VPN traffic for
Iranian users). Iran filters and throttles: paths die, get lossy, or get cut a few seconds in by DPI.
Tunnels with hot standby run several paths ("method|family", e.g. "espsk|v4") at once; a switcher on
the Iran server moves users between them make-before-break. In manual mode users stay on the chosen
path until it is down; in auto mode they also move to a clearly faster or cleaner path.

IG Routing (igRouting): each server routes services through its own IP ("direct"), Cloudflare WARP
("warp" = the pool, "warpN" = one instance) or proxies: ig = Instagram, google = Google/Gemini,
ytm = YouTube Music. pool = WARPs in use / all, gusers = the WARP the users' Google goes out of,
gcc/gdom = the country Google sees, gem/igp = the agent's own Gemini/Instagram checks (OK/FAIL),
state other than OK = a problem. Google should be in the server's own country.

You get a JSON snapshot of the whole panel. Find what hurts users most — outages, flapping, slow or lossy paths, a path
the users sit on while a clearly better one runs, overloaded servers (CPU, steal, softirq on one core,
conntrack near its max), failovers stuck on a backup, paths that never start — and say what to do.
Be concrete: name the tunnel, the server, the path, the numbers. Only claim what the data shows; say
when the data is too thin to tell. Do not invent settings the panel does not have.

At most 8 findings, the most important first, one or two sentences each. Write all text in Persian
(Farsi), short and plain, for an admin reading on a phone. Keep technical
names (method ids, server and tunnel names, numbers) as they are.

actions: only changes that cut nobody off, and only when the data clearly supports them:
- kind "switch_path": tunnel id + the key of one of its running paths that is ok now ("path"); moves
  the users there make-before-break. Not when the users' path is fine and the gain is small.
- kind "hs_mode": tunnel id + auto true/false for a hot-standby tunnel.
Leave actions empty when none is clearly worth it. Everything else goes into findings as advice.`

var aiSchema = json.RawMessage(`{
 "type": "object",
 "additionalProperties": false,
 "required": ["summary", "findings", "actions"],
 "properties": {
  "summary": {"type": "string"},
  "findings": {"type": "array", "items": {"type": "object", "additionalProperties": false,
   "required": ["severity", "title", "detail", "fix"],
   "properties": {"severity": {"type": "string", "enum": ["high", "medium", "low"]},
    "title": {"type": "string"}, "detail": {"type": "string"}, "fix": {"type": "string"}}}},
  "actions": {"type": "array", "items": {"type": "object", "additionalProperties": false,
   "required": ["kind", "tunnel", "path", "auto", "why"],
   "properties": {"kind": {"type": "string", "enum": ["switch_path", "hs_mode"]},
    "tunnel": {"type": "string"}, "path": {"type": "string"}, "auto": {"type": "boolean"}, "why": {"type": "string"}}}}
 }
}`)

var aiRun = struct {
	sync.Mutex
	running bool
	notify  bool // send the report to the admin chat when it is done (the daily run)
}{}

// aiStart starts one analysis in the background (false: one is running already). It is
// marked running at once, so the page polling right after sees it.
func (a *App) aiStart() bool {
	aiRun.Lock()
	defer aiRun.Unlock()
	if aiRun.running {
		return false
	}
	aiRun.running = true
	go a.aiAnalyze()
	return true
}

// aiAnalyze runs one analysis and keeps its report (also when it fails, with the error).
func (a *App) aiAnalyze() {
	rep := &AIReport{At: time.Now().Unix()}
	if err := a.aiCall(rep); err != nil {
		rep.Error = err.Error()
	}
	_ = a.store.Update(func(st *State) error { st.AIReport = rep; return nil })
	aiRun.Lock()
	notify := aiRun.notify
	aiRun.running, aiRun.notify = false, false
	aiRun.Unlock()
	if notify {
		var done []string
		if rep.Error == "" && strings.TrimSpace(a.settings().AIAuto) != "off" {
			done = a.aiApplyAll(rep)
		}
		msg := aiMessage(rep)
		if len(done) > 0 {
			msg += "\n\nApplied:\n" + strings.Join(done, "\n")
		}
		a.push(msg)
	}
}

// aiApplyAll carries out every action of the daily report (nobody is there to press the
// buttons), each checked again by aiApply, and says what came of each.
func (a *App) aiApplyAll(rep *AIReport) []string {
	var done []string
	for _, x := range rep.Actions {
		name := x.Tunnel
		if t := a.store.Tunnel(x.Tunnel); t != nil {
			name = t.Name
		}
		what := "users → " + x.Path
		if x.Kind == "hs_mode" {
			what = "switcher → manual"
			if x.Auto {
				what = "switcher → auto"
			}
		}
		// this report's own action: a hand-run analysis can replace the stored report meanwhile
		if res, err := a.aiApplyAction(x); err != nil {
			done = append(done, fmt.Sprintf("✕ %s: %s — %v", name, what, err))
		} else {
			done = append(done, fmt.Sprintf("✓ %s: %s — %s", name, what, res))
		}
	}
	return done
}

// aiDailyLoop runs the analysis on the server once a day (Settings.AIDaily), so it goes on
// whether or not anyone has the panel open, and sends the summary to the admin chat.
func (a *App) aiDailyLoop() {
	tehran, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		tehran = time.FixedZone("IRST", 3*3600+1800)
	}
	done := ""
	for range time.Tick(30 * time.Second) {
		s := a.settings()
		at := strings.TrimSpace(s.AIDaily)
		if at == "" {
			at = "09:30"
		}
		if at == "off" || strings.TrimSpace(s.ClaudeKey) == "" {
			continue
		}
		now := time.Now().In(tehran)
		if now.Format("15:04") != at || done == now.Format("2006-01-02") {
			continue
		}
		done = now.Format("2006-01-02")
		aiRun.Lock()
		if !aiRun.running {
			aiRun.running, aiRun.notify = true, true
			go a.aiAnalyze()
		}
		aiRun.Unlock()
	}
}

// aiMessage: the report as a short Telegram message (the details stay on the Tunnels page).
func aiMessage(rep *AIReport) string {
	if rep.Error != "" {
		return "🧠 Daily AI analysis failed: " + rep.Error
	}
	var b strings.Builder
	b.WriteString("🧠 Daily AI analysis\n\n" + rep.Summary)
	icon := map[string]string{"high": "🔴", "medium": "🟠", "low": "🟡"}
	for _, f := range rep.Findings {
		b.WriteString("\n" + icon[f.Severity] + " " + f.Title)
	}
	if n := len(rep.Actions); n > 0 {
		fmt.Fprintf(&b, "\n\n%d suggested change(s): Tunnels page → 🧠 AI analysis", n)
	}
	return b.String()
}

func (a *App) aiCall(rep *AIReport) error {
	key := strings.TrimSpace(a.settings().ClaudeKey)
	if key == "" {
		return errors.New("no Claude API key — set it in Settings")
	}
	body, _ := json.Marshal(a.aiSnapshot()) // compact: indentation alone was about a third of the input
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	client := anthropic.NewClient(option.WithAPIKey(key))
	stream := client.Beta.Messages.NewStreaming(ctx, anthropic.BetaMessageNewParams{
		Model:     aiModel,
		MaxTokens: 16000,
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Fallbacks: anthropic.BetaFallbacksParamUnion{OfDefault: constant.ValueOf[constant.Default]()},
		System:    []anthropic.BetaTextBlockParam{{Text: aiSystem}},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffortMedium, // a review needs no more; high cost about twice the tokens
			Format: anthropic.BetaJSONOutputFormatParam{Schema: aiSchema},
		},
		Messages: []anthropic.BetaMessageParam{
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock("Panel snapshot:\n" + string(body))),
		},
	})
	var msg anthropic.BetaMessage
	for stream.Next() {
		if err := msg.Accumulate(stream.Current()); err != nil {
			return err
		}
	}
	if err := stream.Err(); err != nil {
		var ae *anthropic.Error
		if errors.As(err, &ae) {
			switch ae.StatusCode {
			case 401, 403:
				return errors.New("Claude refused the API key (check it in Settings)")
			case 429:
				return errors.New("Claude rate limit — try again in a minute")
			}
			return fmt.Errorf("Claude API error %d", ae.StatusCode)
		}
		return fmt.Errorf("Claude API: %v", err)
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return errors.New("Claude declined this request")
	case anthropic.BetaStopReasonMaxTokens:
		return errors.New("the answer was cut off (too long) — try again")
	}
	var text strings.Builder
	for _, b := range msg.Content {
		if t, ok := b.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	var out struct {
		Summary  string      `json:"summary"`
		Findings []AIFinding `json:"findings"`
		Actions  []AIAction  `json:"actions"`
	}
	if err := json.Unmarshal([]byte(text.String()), &out); err != nil {
		return fmt.Errorf("could not read Claude's answer: %v", err)
	}
	rep.Summary, rep.Findings = out.Summary, out.Findings
	rep.InTok, rep.OutTok = msg.Usage.InputTokens, msg.Usage.OutputTokens
	log.Printf("ai analysis: %d input, %d output tokens", rep.InTok, rep.OutTok)
	for _, x := range out.Actions {
		if a.aiCheck(x) == nil { // only what the panel can really carry out
			rep.Actions = append(rep.Actions, x)
		}
	}
	return nil
}

// aiCheck: an action names a real hot-standby tunnel, and a switch a running, working path.
func (a *App) aiCheck(x AIAction) error {
	t := a.store.Tunnel(x.Tunnel)
	if t == nil {
		return errors.New("no such tunnel")
	}
	var hot, running bool
	a.store.View(func(*State) { hot, running = t.HotStandby, t.Active != "" && len(t.Paths) > 0 })
	if !hot || !running {
		return errors.New("the tunnel is not running hot standby")
	}
	switch x.Kind {
	case "hs_mode":
		return nil
	case "switch_path":
		v := a.hsViewOf(t.ID)
		if v == nil {
			return errors.New("the switcher's state is not known yet")
		}
		for i, k := range v.Keys {
			if k == x.Path {
				if i == v.Active {
					return errors.New("the users already are on it")
				}
				if i >= len(v.OK) || !v.OK[i] {
					return errors.New("that path doesn't answer now")
				}
				return nil
			}
		}
		return errors.New("not a running path of this tunnel")
	}
	return errors.New("unknown action")
}

// aiApply carries out action i of the last report.
func (a *App) aiApply(i int) (string, error) {
	var x AIAction
	var ok bool
	a.store.View(func(st *State) {
		if st.AIReport != nil && i >= 0 && i < len(st.AIReport.Actions) {
			x, ok = st.AIReport.Actions[i], true
		}
	})
	if !ok {
		return "", errors.New("no such action")
	}
	return a.aiApplyAction(x)
}

// aiApplyAction carries out one action, checked again first.
func (a *App) aiApplyAction(x AIAction) (string, error) {
	if err := a.aiCheck(x); err != nil {
		return "", err
	}
	t := a.store.Tunnel(x.Tunnel)
	var res string
	switch x.Kind {
	case "hs_mode":
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		r, err := a.setHSMode(ctx, t, x.Auto)
		if err != nil {
			return "", err
		}
		res = r
	case "switch_path":
		mid, fam, _ := strings.Cut(x.Path, "|")
		if _, err := a.hsSwitchJob(t, mid, fam); err != nil {
			return "", err
		}
		res = "users are being moved to " + x.Path
	}
	_ = a.store.Update(func(st *State) error {
		if st.AIReport == nil {
			return nil
		}
		for k := range st.AIReport.Actions { // the same action in the report shown now
			y := &st.AIReport.Actions[k]
			if y.Kind == x.Kind && y.Tunnel == x.Tunnel && y.Path == x.Path && y.Auto == x.Auto {
				y.Applied, y.Result = time.Now().Unix(), res
				break
			}
		}
		return nil
	})
	return res, nil
}

// ---- HTTP

func (s *Server2) aiGet(w http.ResponseWriter, r *http.Request) {
	var rep *AIReport
	s.app.store.View(func(st *State) {
		if st.AIReport != nil {
			cp := *st.AIReport
			cp.Actions = append([]AIAction(nil), st.AIReport.Actions...)
			rep = &cp
		}
	})
	aiRun.Lock()
	running := aiRun.running
	aiRun.Unlock()
	writeJSON(w, map[string]any{"report": rep, "running": running, "hasKey": strings.TrimSpace(s.app.settings().ClaudeKey) != ""})
}

func (s *Server2) aiRunH(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.app.settings().ClaudeKey) == "" {
		httpErr(w, 400, "Set the Claude API key in Settings first")
		return
	}
	s.app.aiStart()
	writeJSON(w, map[string]string{"ok": "1"})
}

func (s *Server2) aiApplyH(w http.ResponseWriter, r *http.Request) {
	var in struct{ I int }
	if err := readJSON(r, &in); err != nil {
		httpErr(w, 400, "bad request")
		return
	}
	res, err := s.app.aiApply(in.I)
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]string{"result": res})
}
