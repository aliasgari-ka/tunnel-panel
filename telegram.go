package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Bot is a long-polling Telegram bot that drives the panel. No inbound webhook is
// needed, so it works on a server with no public HTTP. Only admin chat ids may command it.
//
// The admin's bot (owner "") shows everything, or one account's services after 👤 Accounts;
// a user's own bot (owner = the username, token from their Account page) shows only theirs.
type Bot struct {
	app    *App
	token  string
	owner  string       // "" = the admin's bot; else the account this bot belongs to
	asUser sync.Map     // admin's bot: chatID -> the account it views as
	state  atomic.Value // "@name" once Telegram accepted the token, "error: …" if it didn't
	admins map[string]bool
	client *http.Client
	stop   chan struct{}
	once   sync.Once
	sel    sync.Map // chatID -> selected tunnel id
	await  sync.Map // chatID -> optWait: the option a typed reply sets
	base   string   // API base (tests point it at a fake server)
}

func newBot(app *App, token, admins string) *Bot {
	m := map[string]bool{}
	for _, a := range strings.Split(admins, ",") {
		if a = strings.TrimSpace(a); a != "" {
			m[a] = true
		}
	}
	return &Bot{app: app, token: token, admins: m, base: "https://api.telegram.org",
		client: &http.Client{Timeout: 70 * time.Second}, stop: make(chan struct{})}
}

func (b *Bot) Stop() { b.once.Do(func() { close(b.stop) }) }

func (b *Bot) api(method string, params url.Values) (json.RawMessage, error) {
	u := b.base + "/bot" + b.token + "/" + method
	resp, err := b.client.PostForm(u, params)
	if err != nil {
		// a network error quotes the URL, which holds the token: keep it out of logs and pages
		return nil, fmt.Errorf("%s", strings.ReplaceAll(err.Error(), b.token, "<token>"))
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if !out.OK {
		// a message whose HTML Telegram can't parse is sent again as plain text rather
		// than lost (an alert must arrive even if some name or error breaks the markup)
		if strings.Contains(out.Description, "can't parse entities") && params.Get("parse_mode") == "HTML" {
			plain := url.Values{}
			for k, v := range params {
				plain[k] = v
			}
			plain.Del("parse_mode")
			plain.Set("text", htmlToText(params.Get("text")))
			if params.Get("caption") != "" {
				plain.Set("caption", htmlToText(params.Get("caption")))
			}
			log.Printf("telegram %s: %s — sent again as plain text", method, out.Description)
			return b.api(method, plain)
		}
		// "not modified" is the normal answer to an unchanged refresh; everything else is
		// worth seeing in the journal (blocked bot, bad chat id, too long, flood limit…)
		if !strings.Contains(out.Description, "message is not modified") {
			log.Printf("telegram %s: %s", method, out.Description)
		}
		return nil, fmt.Errorf("telegram: %s", out.Description)
	}
	return out.Result, nil
}

var htmlTagRE = regexp.MustCompile(`</?[a-zA-Z][^>]*>`)

// htmlToText is what a message says without its markup.
func htmlToText(s string) string {
	s = htmlTagRE.ReplaceAllString(s, "")
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&amp;", "&").Replace(s)
}

func (b *Bot) send(chat, text string) {
	// Telegram refuses a message over 4096 characters outright: a long one goes in parts
	for _, part := range splitMsg(text, tgChunk) {
		_, _ = b.api("sendMessage", url.Values{"chat_id": {chat}, "text": {part},
			"parse_mode": {"HTML"}, "disable_web_page_preview": {"true"}})
	}
}

// getMeRetry is the first wait before getMe is tried again (it doubles up to a minute).
var getMeRetry = 5 * time.Second

// badToken: Telegram's answer to a token it doesn't know — retrying it never helps.
func badToken(err error) bool {
	s := err.Error()
	return strings.HasPrefix(s, "telegram: ") && (strings.Contains(s, "Unauthorized") || strings.Contains(s, "Not Found"))
}

// tgChunk is the most a message part holds, in UTF-16 units (Telegram's limit is 4096 after
// the entities are parsed; the markup counts here too, so this stays on the safe side).
const tgChunk = 4000

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// splitMsg cuts a message into parts of at most max UTF-16 units, at line ends so no HTML
// tag or entity is broken. A single line longer than max is cut inside, but not in the
// middle of a tag or an &entity;.
func splitMsg(s string, max int) []string {
	if utf16Len(s) <= max {
		return []string{s}
	}
	var out []string
	var cur strings.Builder
	curN := 0
	flush := func() {
		if p := strings.TrimRight(cur.String(), "\n"); strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
		cur.Reset()
		curN = 0
	}
	for _, line := range strings.SplitAfter(s, "\n") {
		n := utf16Len(line)
		if curN > 0 && curN+n > max {
			flush()
		}
		for n > max {
			cut := cutPoint(line, max)
			cur.WriteString(line[:cut])
			flush()
			line = line[cut:]
			n = utf16Len(line)
		}
		cur.WriteString(line)
		curN += n
	}
	flush()
	return out
}

// cutPoint is the byte offset at which a line longer than max UTF-16 units is cut: as far as
// max allows, moved back before a tag or an entity that would be left open.
func cutPoint(line string, max int) int {
	n, i := 0, 0
	for j, r := range line {
		w := 1
		if r > 0xFFFF {
			w = 2
		}
		if n+w > max {
			break
		}
		n += w
		i = j + len(string(r))
	}
	head := line[:i]
	cut := i
	if lt := strings.LastIndexByte(head, '<'); lt >= 0 && !strings.Contains(head[lt:], ">") {
		cut = lt
	}
	if amp := strings.LastIndexByte(head[:cut], '&'); amp >= 0 && cut-amp <= 10 && !strings.Contains(head[amp:cut], ";") {
		cut = amp
	}
	if cut <= 0 {
		cut = i
	}
	if cut <= 0 { // max smaller than the first rune: take it whole rather than loop forever
		_, size := utf8.DecodeRuneInString(line)
		cut = size
	}
	return cut
}

// push broadcasts a status line to every admin (used for job notifications).
// push sends a notification (plain text: names and errors in it may hold &, < or >, which
// would make Telegram reject the whole HTML message and the alert would be lost).
func (b *Bot) push(text string) {
	for a := range b.admins {
		b.send(a, esc(text))
	}
}

func (b *Bot) Run() {
	// a network hiccup at start (DNS, Telegram unreachable for a while) must not leave the
	// bot dead until the next restart: try again, 5 s → 60 s apart; only a token Telegram
	// refuses (401 Unauthorized / 404 Not Found) ends it
	var me json.RawMessage
	for wait := getMeRetry; ; {
		var err error
		if me, err = b.api("getMe", nil); err == nil {
			break
		}
		fmt.Printf("telegram bot: %v\n", err)
		b.state.Store("error: " + err.Error())
		if badToken(err) {
			return
		}
		select {
		case <-b.stop:
			return
		case <-time.After(wait):
		}
		if wait *= 2; wait > 60*time.Second {
			wait = 60 * time.Second
		}
	}
	var who struct {
		Username string `json:"username"`
	}
	_ = json.Unmarshal(me, &who)
	fmt.Printf("telegram bot @%s started\n", who.Username)
	b.state.Store("@" + who.Username)
	// the command list Telegram shows next to the input box
	cmds, _ := json.Marshal([]map[string]string{
		{"command": "menu", "description": "main menu"},
		{"command": "status", "description": "all tunnels, health included"},
		{"command": "traffic", "description": "live traffic"},
		{"command": "servers", "description": "servers: test, kernel tuning, packages"},
		{"command": "report", "description": "the daily report, now"},
	})
	_, _ = b.api("setMyCommands", url.Values{"commands": {string(cmds)}})
	go b.reportLoop()
	offset := 0
	for {
		select {
		case <-b.stop:
			return
		default:
		}
		res, err := b.api("getUpdates", url.Values{"offset": {fmt.Sprint(offset)}, "timeout": {"50"},
			"allowed_updates": {`["message","callback_query","my_chat_member"]`}})
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		var updates []struct {
			UpdateID int `json:"update_id"`
			Message  *struct {
				Text string `json:"text"`
				Chat struct {
					ID int64 `json:"id"`
				} `json:"chat"`
			} `json:"message"`
			Callback *struct {
				ID   string `json:"id"`
				Data string `json:"data"`
				Msg  struct {
					ID   int64 `json:"message_id"`
					Chat struct {
						ID int64 `json:"id"`
					} `json:"chat"`
				} `json:"message"`
			} `json:"callback_query"`
			Member *chatMember `json:"my_chat_member"`
		}
		if err := json.Unmarshal(res, &updates); err != nil {
			continue
		}
		for _, u := range updates {
			offset = u.UpdateID + 1
			// handle each update on its own goroutine: a slow status check must not
			// hold up every other command
			switch {
			case u.Message != nil:
				go b.onText(fmt.Sprint(u.Message.Chat.ID), strings.TrimSpace(u.Message.Text))
			case u.Callback != nil:
				go b.onCallback(fmt.Sprint(u.Callback.Msg.Chat.ID), u.Callback.Msg.ID, u.Callback.ID, u.Callback.Data)
			case u.Member != nil:
				go b.onMember(u.Member)
			}
		}
	}
}

type chatMember struct {
	Chat struct {
		ID       int64  `json:"id"`
		Type     string `json:"type"`
		Title    string `json:"title"`
		Username string `json:"username"`
	} `json:"chat"`
	From struct {
		ID int64 `json:"id"`
	} `json:"from"`
	New struct {
		Status string `json:"status"`
	} `json:"new_chat_member"`
}

// onMember: an admin made the admin's bot an administrator of a channel (or group) -> it
// becomes the alert channel, unless one is set already (then the admin is told its id).
func (b *Bot) onMember(m *chatMember) {
	if b.owner != "" || !b.authed(fmt.Sprint(m.From.ID)) || m.Chat.Type == "private" {
		return
	}
	id := fmt.Sprint(m.Chat.ID)
	cur := strings.TrimSpace(b.app.settings().TelegramChannel)
	// a public channel can be saved as @name: that is the same channel as its numeric id
	same := cur == id || (m.Chat.Username != "" && strings.EqualFold(cur, "@"+m.Chat.Username))
	switch {
	case m.New.Status != "administrator":
		if same && (m.New.Status == "left" || m.New.Status == "kicked") {
			_ = b.app.store.Update(func(st *State) error { st.Settings.TelegramChannel = ""; return nil })
			b.push(fmt.Sprintf("📣 The bot left %q — tunnel and server alerts come here again.", m.Chat.Title))
		}
	case cur == "" || same:
		_ = b.app.store.Update(func(st *State) error { st.Settings.TelegramChannel = id; return nil })
		b.send(id, esc("📣 Tunnel and server alerts of the panel come to this channel from now on."))
		b.push(fmt.Sprintf("📣 Alert channel set: %q (%s). Tunnel and server up/down alerts go there now; WARP / Instagram / Gemini alerts stay here, only the important ones.", m.Chat.Title, id))
	default:
		b.push(fmt.Sprintf("📣 The bot is an admin of %q (%s), but the alert channel is %s. To use this one: Settings → Alert channel → %s", m.Chat.Title, id, cur, id))
	}
}

func (b *Bot) authed(chat string) bool {
	if len(b.admins) == 0 {
		return false // require an explicit admin id
	}
	return b.admins[chat]
}

// main-menu buttons, pinned under the input box
const (
	btnStatus  = "📋 Status"
	btnTunnels = "🛰 Tunnels"
	btnTraffic = "📈 Traffic"
	btnServers = "🖥 Servers"
)

func (b *Bot) replyKeyboard() string {
	m, _ := json.Marshal(map[string]any{"keyboard": [][]map[string]string{
		{{"text": btnStatus}, {"text": btnTunnels}},
		{{"text": btnTraffic}, {"text": btnServers}},
	}, "resize_keyboard": true, "is_persistent": true})
	return string(m)
}

// sendMsg sends a message and returns its id (for later edits).
func (b *Bot) sendMsg(chat, text, markup string) int64 {
	v := url.Values{"chat_id": {chat}, "text": {clip(text)}, "parse_mode": {"HTML"}, "disable_web_page_preview": {"true"}}
	if markup != "" {
		v.Set("reply_markup", markup)
	}
	res, err := b.api("sendMessage", v)
	if err != nil {
		return 0
	}
	var m struct {
		ID int64 `json:"message_id"`
	}
	_ = json.Unmarshal(res, &m)
	return m.ID
}

// edit replaces a message's text (and inline keyboard), falling back to a new message.
func (b *Bot) edit(chat string, msg int64, text, markup string) {
	if msg == 0 {
		b.sendMsg(chat, text, markup)
		return
	}
	v := url.Values{"chat_id": {chat}, "message_id": {fmt.Sprint(msg)}, "text": {clip(text)}, "parse_mode": {"HTML"}, "disable_web_page_preview": {"true"}}
	if markup != "" {
		v.Set("reply_markup", markup)
	}
	if _, err := b.api("editMessageText", v); err != nil && !strings.Contains(err.Error(), "not modified") {
		b.sendMsg(chat, text, markup)
	}
}

// clip keeps a message under Telegram's 4096-character limit.
func clip(s string) string {
	if len(s) <= 4000 {
		return s
	}
	cut := strings.LastIndex(s[:3900], "\n") // a newline is never inside a UTF-8 rune or a tag here
	if cut < 0 {
		cut = 3900
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
	}
	out := s[:cut]
	if strings.Count(out, "<pre>") > strings.Count(out, "</pre>") {
		out += "</pre>"
	}
	return out + "\n…"
}

// slow runs fn while showing a placeholder, then edits the placeholder with the result.
func (b *Bot) slow(chat, wait string, fn func() (string, string)) {
	id := b.sendMsg(chat, "⏳ "+esc(wait), "")
	text, markup := fn()
	b.edit(chat, id, text, markup)
}

func (b *Bot) onText(chat, text string) {
	if !b.authed(chat) {
		where := "the panel settings (Settings → Telegram bot)"
		if b.owner != "" {
			where = "the panel: Account → Your Telegram bot"
		}
		b.send(chat, "Not authorized. Add this chat id in "+where+":\n<code>"+chat+"</code>")
		return
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return
	}
	// in a group a command comes as /cmd@BotName: the command is the part before '@'
	if strings.HasPrefix(fields[0], "/") {
		if cmd, _, ok := strings.Cut(fields[0], "@"); ok {
			fields[0] = cmd
			text = strings.Join(fields, " ")
		}
	}
	if w, ok := b.await.LoadAndDelete(chat); ok && !strings.HasPrefix(text, "/") && !isMenuButton(text) {
		b.typedOption(chat, w.(optWait), strings.TrimSpace(text))
		return
	}
	sc := b.scope(chat)
	switch strings.ToLower(strings.TrimPrefix(fields[0], "/")) {
	case "start", "help", "menu":
		b.sendMsg(chat, b.helpText(), b.replyKeyboard())
		b.sendMsg(chat, b.dashboard(sc), b.tunnelList(sc))
		return
	case "as", "accounts":
		if b.owner == "" {
			text, kb := b.accountPicker(chat)
			b.sendMsg(chat, text, kb)
			return
		}
	}
	switch {
	case text == btnStatus || strings.EqualFold(text, "/status"):
		b.slow(chat, "checking every tunnel…", func() (string, string) { return b.statusText(sc), "" })
	case text == btnTunnels || strings.EqualFold(text, "/tunnels"):
		b.sendMsg(chat, b.dashboard(sc), b.tunnelList(sc))
	case text == btnTraffic || strings.EqualFold(text, "/traffic") || strings.EqualFold(text, "/speed"):
		b.slow(chat, "measuring traffic…", func() (string, string) { return b.trafficText(sc), "" })
	case text == btnServers || strings.EqualFold(text, "/servers"):
		text, kb := b.serverPicker(sc)
		b.sendMsg(chat, text, kb)
	case strings.EqualFold(text, "/report"):
		b.sendMsg(chat, b.dailyReport(sc), "")
	default:
		b.sendMsg(chat, "Use the buttons below, or /menu.", b.replyKeyboard())
	}
}

func (b *Bot) helpText() string {
	lines := []string{
		"<b>Tunnel Panel bot</b>",
		"📋 Status — every tunnel with its health",
		"🛰 Tunnels — start, stop, switch method, speed test, diagnose, trace, benchmark its route",
		"📈 Traffic — live traffic",
		"🖥 Servers — test the connection, kernel tuning, install packages",
		"☀️ /report — the daily report now",
	}
	if b.owner == "" {
		lines = append(lines, "👤 /accounts — one account's services, as that user sees them (or everyone's)")
	} else {
		lines[0] = "<b>Tunnel Panel bot</b> · 👤 " + esc(b.owner)
	}
	return strings.Join(append(lines, "", "🔔 You get a message when a tunnel goes down, when it is failed over and when it comes back."), "\n")
}

// health checks every running tunnel in parallel.
func (b *Bot) health(ts []*Tunnel) map[string][3]string {
	out := map[string][3]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, t := range ts {
		if t.Active == "" {
			continue
		}
		wg.Add(1)
		go func(t *Tunnel) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ir, kh, link := b.app.Health(ctx, t)
			mu.Lock()
			out[t.ID] = [3]string{ir, kh, link}
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	return out
}

func healthIcon(h [3]string) string {
	switch {
	case h[0] != "active" || h[1] != "active":
		return "🔴"
	case h[2] == "down":
		return "🟠"
	}
	return "🟢"
}

func (b *Bot) statusText(sc string) string {
	ts := b.tunnelsIn(sc)
	if len(ts) == 0 {
		return "No tunnels yet."
	}
	hs := b.health(ts)
	var sb strings.Builder
	for _, t := range ts {
		t := b.snap(t)
		m := methodByID[t.Active]
		if m == nil {
			fmt.Fprintf(&sb, "⏹ <b>%s</b> — stopped\n", esc(t.Name))
			continue
		}
		h := hs[t.ID]
		link := map[string]string{"up": "link up", "down": "LINK DOWN", "": "link n/a"}[h[2]]
		fmt.Fprintf(&sb, "%s <b>%s</b> — %s (%s)\n    IR %s · KH %s · %s\n", healthIcon(h), esc(t.Name), esc(m.Title), t.Family, h[0], h[1], link)
		if t.Failover != nil {
			fmt.Fprintf(&sb, "    🔁 failover from %s (%s)\n", esc(methodTitle(t.Failover.Method)), t.Failover.Family)
		}
	}
	return sb.String()
}

func (b *Bot) trafficText(sc string) string {
	b.app.Traffic()
	time.Sleep(3 * trafficTick) // two samples are needed for a rate
	snap := b.app.Traffic()
	ts := b.tunnelsIn(sc)
	var sb strings.Builder
	for _, t := range ts {
		t := b.snap(t)
		if t.Active == "" {
			continue
		}
		st := snap.Tunnels[t.ID]
		switch {
		case st == nil:
			fmt.Fprintf(&sb, "<b>%s</b> — no data yet\n", esc(t.Name))
		case st.Error != "":
			fmt.Fprintf(&sb, "<b>%s</b> — %s\n", esc(t.Name), esc(st.Error))
		default:
			fmt.Fprintf(&sb, "<b>%s</b>\n  ↓ %s  ↑ %s\n  total ↓ %s  ↑ %s\n", esc(t.Name),
				fmtRate(st.Down), fmtRate(st.Up), fmtBytes(st.TotalDown), fmtBytes(st.TotalUp))
		}
		if sp := b.app.speedResult(t.ID); sp != nil && sp.OK {
			fmt.Fprintf(&sb, "  last speed test: ↓ %.1f / ↑ %.1f Mbps, %.0f ms\n", sp.DownMbps, sp.UpMbps, sp.RTTms)
		}
	}
	if sb.Len() == 0 {
		return "No running tunnels."
	}
	return sb.String()
}

func (b *Bot) serversText() string {
	var sb strings.Builder
	b.app.store.View(func(st *State) {
		for _, s := range st.Servers {
			online := ""
			if b.app.agents != nil && b.app.agents.online(s.ID) != nil {
				online = " · agent online"
			}
			addr := orStr(s.IPv4, s.IPv6)
			fmt.Fprintf(&sb, "%s <b>%s</b> (%s) <code>%s</code>%s\n    %s\n", flagEmoji(s.Country), esc(s.Name), orStr(s.Role, "iran"), esc(addr), online, esc(orStr(s.LastPath, "not tested")))
		}
	})
	if sb.Len() == 0 {
		return "No servers yet."
	}
	return sb.String()
}

func flagEmoji(cc string) string {
	if len(cc) != 2 {
		return "🖥"
	}
	cc = strings.ToUpper(cc)
	if cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return "🌐"
	}
	return string(rune(0x1F1E6+int(cc[0])-'A')) + string(rune(0x1F1E6+int(cc[1])-'A'))
}

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// ---- inline keyboards ----

type ikey struct {
	Text string `json:"text"`
	Data string `json:"callback_data,omitempty"`
	URL  string `json:"url,omitempty"` // a link button instead of a callback
}

func (b *Bot) keyboard(rows [][]ikey) string {
	m, _ := json.Marshal(map[string]any{"inline_keyboard": rows})
	return string(m)
}

// tunnelIcon: ⏹ stopped, 🟢 healthy, 🔴 down (per the monitor), 🔁 on a backup path, ⚪ not checked yet.
func (b *Bot) tunnelIcon(t *Tunnel) string {
	if t.Active == "" {
		return "⏹"
	}
	r, ok := b.app.cachedHealth(t.ID)
	switch {
	case ok && r != "":
		return "🔴"
	case t.Failover != nil:
		return "🔁"
	case ok:
		return "🟢"
	}
	return "⚪"
}

func shortMethod(id string) string {
	return map[string]string{"golden": "Golden", "icmp": "ICMP", "premium": "Premium", "premium1": "Premium v1", "backhaul": "Backhaul", "frp": "FRP", "paqet": "Paqet",
		"bp_reverse": "BackPack", "bp_l3": "BackPack L3", "bp_multi": "BackPack multi", "bp_pckfec": "BackPack FEC", "bp_pckturbo": "BackPack turbo", "bp2_reverse": "BackPack v2", "bp2_rpck": "BackPack v2 PCK", "bp2_pck": "BackPack v2 direct PCK", "direct6": "ip6gre", "ipsec6": "IPsec", "espsk": "IPsec-SK", "wg": "WireGuard", "gre": "GRE", "spoof": "Spoof", "tpk": "TP", "tpk_rev": "TP Reverse", independentRelayID: "Independent relay"}[id]
}

func (b *Bot) tunnelList(sc string) string {
	var rows [][]ikey
	b.app.store.View(func(st *State) {
		for _, t := range st.Tunnels {
			if !tunnelInScope(sc, t) {
				continue
			}
			label := b.tunnelIcon(t) + " " + t.Name
			if t.Active != "" {
				sm := shortMethod(t.Active)
				if sm == "" {
					sm = methodTitle(t.Active) // a method without a short name still gets named
				}
				label += " · " + sm + " " + t.Family
			}
			rows = append(rows, []ikey{{Text: label, Data: "t:" + t.ID}})
		}
	})
	if len(rows) == 0 {
		rows = [][]ikey{{{Text: "no tunnels yet — create one in the panel", Data: "noop"}}}
	}
	rows = append(rows, []ikey{{Text: "📋 Status", Data: "home:st"}, {Text: "🖥 Servers", Data: "home:sv"}, {Text: "📉 Outages", Data: "home:out"}})
	if b.owner == "" { // backup and repair cover the whole panel: the admin's bot only
		rows = append(rows, []ikey{{Text: "📊 Bench history", Data: "home:bh"}, {Text: "💾 Backup", Data: "home:bk"}, {Text: "🛠 Repair", Data: "home:rp"}, {Text: "🔄", Data: "home"}})
	} else {
		rows = append(rows, []ikey{{Text: "📊 Bench history", Data: "home:bh"}, {Text: "🔄", Data: "home"}})
	}
	last := []ikey{{Text: "☀️ Report", Data: "home:rep"}}
	if b.owner == "" {
		label := "👤 Accounts"
		if sc != "" {
			label = "👤 " + sc + " ▾"
		}
		last = append(last, ikey{Text: label, Data: "acc"})
	}
	if u := panelURL(); u != "" {
		last = append(last, ikey{Text: "🌐 Open panel", URL: u})
	}
	rows = append(rows, last)
	return b.keyboard(rows)
}

// dashboard is the header shown above the tunnel list.
func (b *Bot) dashboard(sc string) string {
	var run, down, fo, all int
	b.app.store.View(func(st *State) {
		for _, t := range st.Tunnels {
			if !tunnelInScope(sc, t) {
				continue
			}
			all++
			if t.Active == "" {
				continue
			}
			run++
			if r, ok := b.app.cachedHealth(t.ID); ok && r != "" {
				down++
			}
			if t.Failover != nil {
				fo++
			}
		}
	})
	s := fmt.Sprintf("<b>🛰 Tunnels</b>  ▶ %d/%d running", run, all)
	if sc != "" && b.owner == "" {
		s = "👤 <b>" + esc(sc) + "</b> — this account's services, as the user sees them\n" + s
	}
	if down > 0 {
		s += fmt.Sprintf("  ·  🔴 %d down", down)
	}
	if fo > 0 {
		s += fmt.Sprintf("  ·  🔁 %d on backup", fo)
	}
	return s + "\n<i>tap a tunnel</i>"
}

func (b *Bot) outagesText(sc string) string {
	var os []Outage
	b.app.store.View(func(st *State) {
		for _, o := range st.Outages {
			if outageInScope(st, sc, o) {
				os = append(os, o)
			}
		}
	})
	if len(os) == 0 {
		return "📉 No outage recorded yet ✅\n<i>servers are checked every 10 s</i>"
	}
	var sb strings.Builder
	sb.WriteString("<b>📉 Outages</b> (Tehran time, newest first)\n")
	now := time.Now().Unix()
	for i, n := len(os)-1, 0; i >= 0 && n < 15; i, n = i-1, n+1 {
		o := os[i]
		icon := map[string]string{"server": "🖧", "tunnel": "🛰", "panel": "🖥", "ssh-v4": "🟠", "ssh-v6": "🟠"}[o.Kind]
		end := now
		state := "🔴 ongoing"
		if o.End != 0 {
			end = o.End
			state = "→ " + time.Unix(o.End, 0).In(tehran).Format("15:04:05")
		}
		fmt.Fprintf(&sb, "\n%s <b>%s</b> · %s\n  %s %s · <b>%s</b>\n  %s", icon, esc(o.Name), o.Kind, clock(time.Unix(o.Start, 0)), state, shortDur(time.Duration(end-o.Start)*time.Second), esc(o.Reason))
		if o.Cause != "" {
			fmt.Fprintf(&sb, "\n  <i>%s</i>", esc(o.Cause))
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func (b *Bot) benchHistoryText(sc string) string {
	var hs []BenchRecord
	b.app.store.View(func(st *State) {
		for _, h := range st.BenchHistory {
			if pairVisibleLocked(st, sc, sc == "", h.IranID, h.ForeignID) {
				hs = append(hs, h)
			}
		}
	})
	if len(hs) == 0 {
		return "No benchmarks yet — run one in the panel (Benchmark page)."
	}
	var sb strings.Builder
	sb.WriteString("<b>📊 Benchmark history</b>\n")
	for i := len(hs) - 1; i >= 0 && i >= len(hs)-10; i-- {
		h := hs[i]
		best := "no method worked"
		for _, r := range h.Results {
			if r.Recommended {
				best = fmt.Sprintf("★ %s ↓%.0f/↑%.0f Mbps %.0f ms", r.Title, r.DownMbps, r.UpMbps, r.RTTms)
			}
		}
		fmt.Fprintf(&sb, "\n<b>%s → %s</b> (%s) · %s\n  %s\n", esc(h.IranName), esc(h.ForeignName), h.Family,
			time.Unix(h.At, 0).In(tehran).Format("Jan 2 15:04"), esc(best))
	}
	return sb.String()
}

// snap is a copy of t taken under the store lock: the pages read many fields, and an apply
// or the monitor changes them meanwhile.
func (b *Bot) snap(t *Tunnel) *Tunnel {
	var c Tunnel
	b.app.store.View(func(*State) { c = t.clone() })
	return &c
}

// tunnelPage is one tunnel's card with its actions.
func (b *Bot) tunnelPage(t *Tunnel) (string, string) {
	t = b.snap(t)
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s <b>%s</b>\n%s → %s · ports <code>%s</code> · %s\n", b.tunnelIcon(t), esc(t.Name), esc(serverName(b.app, t.ServerID)), esc(foreignName(b.app, t)), esc(t.Ports), t.Family)
	if r, ok := b.app.cachedHealth(t.ID); ok && r != "" && t.Active != "" {
		fmt.Fprintf(&sb, "⚠ %s\n", esc(r))
	}
	if t.Active != "" {
		fmt.Fprintf(&sb, "▶ running <b>%s</b>\n", esc(methodTitle(t.Active)))
	} else {
		sb.WriteString("⏹ stopped\n")
	}
	if t.Failover != nil {
		fmt.Fprintf(&sb, "🔁 failover — original %s (%s) is down\n", esc(methodTitle(t.Failover.Method)), t.Failover.Family)
	}
	if t.HotStandby {
		if v := b.app.hsViewOf(t.ID); v != nil && len(v.Paths) > 0 {
			n := 0
			for _, ok := range v.OK {
				if ok {
					n++
				}
			}
			cur := "—"
			if v.Active >= 0 && v.Active < len(v.Paths) {
				cur = v.Paths[v.Active]
			}
			fmt.Fprintf(&sb, "⚡ hot standby: users on <b>%s</b> · %d/%d paths working\n", esc(cur), n, len(v.Paths))
			if v.Active >= 0 && v.Active < len(v.RTT) && v.RTT[v.Active] >= 0 {
				q := fmt.Sprintf("%d ms", v.RTT[v.Active])
				if v.Loss[v.Active] >= 0 {
					q += fmt.Sprintf(" · %.1f%% loss", v.Loss[v.Active])
				}
				if v.Kbps[v.Active] > 0 {
					q += fmt.Sprintf(" · %.1f Mbps", float64(v.Kbps[v.Active])/1000)
				}
				fmt.Fprintf(&sb, "   now: %s\n", q)
			}
		} else {
			sb.WriteString("⚡ hot standby (paths start on the next apply)\n")
		}
		if t.HSAuto {
			sb.WriteString("🤖 auto: users move to a clearly better path when theirs gets slow or lossy\n")
		} else {
			sb.WriteString("✋ manual: users stay on the chosen path unless it is down\n")
		}
	}
	if sp := b.app.speedResult(t.ID); sp != nil && sp.OK {
		fmt.Fprintf(&sb, "🚀 last speed test: ↓ %.1f / ↑ %.1f Mbps, %.0f ms\n", sp.DownMbps, sp.UpMbps, sp.RTTms)
	}
	rows := [][]ikey{}
	if t.Active != "" {
		rows = append(rows, []ikey{{Text: "⏹ Stop", Data: "sq:" + t.ID}, {Text: "↻ Re-apply", Data: "a:" + t.ID + ":" + t.Active + ":" + t.Family}})
		rows = append(rows, []ikey{{Text: "🩺 Diagnose", Data: "dg:" + t.ID}, {Text: "🚀 Speed test", Data: "sp:" + t.ID}})
		rows = append(rows, []ikey{{Text: "🔎 Trace 30 s", Data: "tr:" + t.ID}, {Text: "📊 Health", Data: "st:" + t.ID}})
	} else if t.Selected != "" {
		rows = append(rows, []ikey{{Text: "▶ Start " + methodTitle(t.Selected) + " · " + famName(t.Family), Data: "a:" + t.ID + ":" + t.Selected + ":" + t.Family}})
	}
	rows = append(rows, []ikey{{Text: "⇄ Method / IPv4·IPv6", Data: "m:" + t.ID}, {Text: "⚙ Settings", Data: "o:" + t.ID}})
	if t.HotStandby && t.Active != "" {
		if v := b.app.hsViewOf(t.ID); v != nil {
			var row []ikey
			for k, p := range v.Paths {
				if k == v.Active || k >= len(v.OK) || !v.OK[k] || k >= len(v.Keys) {
					continue
				}
				// the path itself, not its position: the list of running paths shifts as
				// paths fail or come back, and an index then pinned another path
				mid, fam, _ := strings.Cut(v.Keys[k], "|")
				row = append(row, ikey{Text: "➡ " + p, Data: "hp:" + t.ID + ":" + mid + ":" + fam})
				if len(row) == 2 {
					rows = append(rows, row)
					row = nil
				}
			}
			if len(row) > 0 {
				rows = append(rows, row)
			}
		}
	}
	if t.HotStandby {
		if t.HSAuto {
			rows = append(rows, []ikey{{Text: "🤖 Auto ✓ · switch to ✋ Manual", Data: "hm:" + t.ID + ":0"}, {Text: "⚡ Hot standby off", Data: "hh:" + t.ID + ":0"}})
		} else {
			rows = append(rows, []ikey{{Text: "✋ Manual ✓ · switch to 🤖 Auto", Data: "hm:" + t.ID + ":1"}, {Text: "⚡ Hot standby off", Data: "hh:" + t.ID + ":0"}})
		}
	} else {
		rows = append(rows, []ikey{{Text: "⚡ Hot standby on", Data: "hh:" + t.ID + ":1"}})
	}
	rows = append(rows, []ikey{{Text: "📜 Last log", Data: "lg:" + t.ID}, {Text: "📊 Benchmark route", Data: "bq:" + t.ID}})
	rows = append(rows, []ikey{{Text: "« Tunnels", Data: "home"}})
	return sb.String(), b.keyboard(rows)
}

// optWait is an option the next typed message sets.
type optWait struct {
	tid, mid, key string
	msg           int64
}

func isMenuButton(s string) bool {
	return s == btnStatus || s == btnTunnels || s == btnTraffic || s == btnServers
}

// optionsPage lists a method's settings with their current values.
func (b *Bot) optionsPage(t *Tunnel, mid string) (string, string) {
	t = b.snap(t)
	m := methodByID[mid]
	get, _ := resolveOptions(m, t.Options[m.ID])
	var rows [][]ikey
	for i, f := range m.Fields {
		v := get(f.Key)
		switch {
		case f.Type == "password" && v != "":
			v = "••••"
		case f.Type == "bool":
			v = map[bool]string{true: "✅", false: "⬜"}[v == "true"]
		case v == "":
			v = "auto"
		}
		label := f.Label
		if i := strings.Index(label, " ("); i > 0 {
			label = label[:i] // the long hints stay in the field's own page
		}
		if len([]rune(label)) > 30 {
			label = string([]rune(label)[:29]) + "…"
		}
		rows = append(rows, []ikey{{Text: label + ": " + v, Data: fmt.Sprintf("of:%s:%s:%d", t.ID, m.ID, i)}})
	}
	if t.Active == mid {
		rows = append(rows, []ikey{{Text: "↻ Apply changes (re-apply)", Data: "a:" + t.ID + ":" + mid + ":" + t.Family}})
	} else {
		rows = append(rows, []ikey{{Text: "▶ Start " + m.Title, Data: "a:" + t.ID + ":" + mid + ":" + t.Family}})
	}
	rows = append(rows, []ikey{{Text: "« Back", Data: "t:" + t.ID}})
	note := "changes are saved at once and take effect on the next apply"
	return fmt.Sprintf("⚙ <b>%s</b> — %s settings\n<i>%s</i>", esc(t.Name), esc(m.Title), note), b.keyboard(rows)
}

// saveOption validates and stores one option ("" = back to the default).
func (b *Bot) saveOption(t *Tunnel, m *Method, key, val string) error {
	if err := validateOptions(map[string]map[string]string{m.ID: {key: val}}); err != nil {
		return err
	}
	return b.app.store.Update(func(st *State) error {
		cand := *t
		cand.setOption(m.ID, key, val)
		if err := portClash(st, &cand, m.ID); err != nil {
			return err
		}
		t.setOption(m.ID, key, val)
		// set by hand: it stays (see OptsManual); "" = back to the default, automatic again
		if val == "" {
			var keep []string
			for _, k := range t.OptsManual[m.ID] {
				if k != key {
					keep = append(keep, k)
				}
			}
			t.markManual(m.ID, nil, true)
			if len(keep) > 0 {
				t.markManual(m.ID, keep, false)
			}
		} else {
			t.markManual(m.ID, []string{key}, false)
		}
		return nil
	})
}

func (b *Bot) setOptionMsg(chat string, msg int64, t *Tunnel, m *Method, f Field, val string) {
	if err := b.saveOption(t, m, f.Key, val); err != nil {
		b.sendMsg(chat, "⚠ "+esc(err.Error()), "")
		return
	}
	text, kb := b.optionsPage(t, m.ID)
	b.edit(chat, msg, text, kb)
}

func (b *Bot) typedOption(chat string, w optWait, val string) {
	t, m := b.app.store.Tunnel(w.tid), methodByID[w.mid]
	if t == nil || m == nil {
		return
	}
	if val == "-" {
		val = ""
	}
	if err := b.saveOption(t, m, w.key, val); err != nil {
		b.sendMsg(chat, "⚠ "+esc(err.Error()), "")
		return
	}
	text, kb := b.optionsPage(t, m.ID)
	b.sendMsg(chat, "✅ saved\n\n"+text, kb)
}

func famName(f string) string {
	return map[string]string{"v4": "IPv4", "v6": "IPv6"}[f]
}

// methodPicker lists the methods that work over fam, L3 tunnels and port forwarders apart,
// with a row on top to switch between the route's families.
func (b *Bot) methodPicker(t *Tunnel, fam string, fams []string) (string, string) {
	t = b.snap(t)
	best := ""
	for _, r := range b.app.benchResults(t.ServerID, t.ForeignID, fam) {
		if r.Recommended {
			best = r.Method
		}
	}
	var rows [][]ikey
	if len(fams) > 1 {
		var fr []ikey
		for _, f := range fams {
			label := famName(f)
			if f == fam {
				label = "● " + label
			} else {
				label = "○ " + label
			}
			fr = append(fr, ikey{Text: label, Data: "m:" + t.ID + ":" + f})
		}
		rows = append(rows, fr)
	}
	group := func(l3 bool) [][]ikey {
		var rows [][]ikey
		var cur []ikey
		for _, m := range methods {
			if !supportsFamily(m, fam) || m.ID == "spoof" || benchIsL3(m, t.Options[m.ID]) != l3 {
				continue
			}
			label := m.Title
			switch {
			case m.ID == t.Active && fam == t.Family:
				label = "✓ " + label
			case m.ID == best:
				label = "★ " + label
			}
			cur = append(cur, ikey{Text: label, Data: "a:" + t.ID + ":" + m.ID + ":" + fam})
			if len(cur) == 2 {
				rows = append(rows, cur)
				cur = nil
			}
		}
		if len(cur) > 0 {
			rows = append(rows, cur)
		}
		return rows
	}
	if l3 := group(true); len(l3) > 0 {
		rows = append(rows, []ikey{{Text: "── L3 tunnels ──", Data: "noop"}})
		rows = append(rows, l3...)
	}
	if fw := group(false); len(fw) > 0 {
		rows = append(rows, []ikey{{Text: "── port forwarders ──", Data: "noop"}})
		rows = append(rows, fw...)
	}
	rows = append(rows, []ikey{{Text: "« Back", Data: "t:" + t.ID}})
	var sb strings.Builder
	fmt.Fprintf(&sb, "<b>%s</b> — choose a method over <b>%s</b>", esc(t.Name), famName(fam))
	if t.Active != "" {
		fmt.Fprintf(&sb, "\nnow running: %s over %s", esc(methodTitle(t.Active)), famName(t.Family))
	}
	switch {
	case len(fams) == 0:
		sb.WriteString("\n⚠ a server has no public IP saved — open Servers in the panel and run Test connection")
	case len(fams) == 1:
		other := map[string]string{"v4": "IPv6", "v6": "IPv4"}[fams[0]]
		fmt.Fprintf(&sb, "\n%s isn't offered: one of the two servers has no public %s address (it is detected on Test connection)", other, other)
	}
	if best != "" {
		sb.WriteString("\n★ = best in this route's last benchmark")
	}
	return sb.String(), b.keyboard(rows)
}

// watchJob reports a job's outcome to the chat when it ends (the important lines only).
// redactLines is what the web API does to job logs for a non-admin: a user's own bot must
// not show the admin's servers (SSH addresses, jump hosts, proxy credentials) either.
func (b *Bot) redactLines(lines []string) []string {
	if b.owner == "" {
		return lines
	}
	rep := b.app.logRedactor(b.owner)
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = rep.Replace(l)
	}
	return out
}

func (b *Bot) watchJob(chat string, j *Job, title string) {
	msg := b.sendMsg(chat, "⏳ "+esc(title)+"…", "")
	go func() {
		deadline := time.Now().Add(30 * time.Minute)
		for time.Now().Before(deadline) {
			time.Sleep(3 * time.Second)
			s := j.snapshot()
			if s.Status == "running" {
				continue
			}
			var keep []string
			for _, l := range b.redactLines(s.Lines) {
				if strings.Contains(l, "✓") || strings.Contains(l, "✕") || strings.Contains(l, "→") || strings.Contains(l, "ERROR") ||
					strings.Contains(l, "DONE") || strings.Contains(l, "WARNING") || strings.Contains(l, "clients →") || strings.Contains(l, "Mbps") {
					keep = append(keep, esc(l))
				}
			}
			if len(keep) > 30 {
				keep = keep[len(keep)-30:]
			}
			icon := map[string]string{"ok": "✅", "error": "❌", "cancelled": "⏹"}[s.Status]
			b.edit(chat, msg, fmt.Sprintf("%s <b>%s</b>\n%s", icon, esc(title), strings.Join(keep, "\n")), "")
			return
		}
	}()
}

func (b *Bot) onCallback(chat string, msg int64, cbID, data string) {
	_, _ = b.api("answerCallbackQuery", url.Values{"callback_query_id": {cbID}})
	if !b.authed(chat) || data == "noop" {
		return
	}
	sc := b.scope(chat)
	if b.owner != "" && (data == "home:bk" || data == "home:rp" || data == "home:res" || strings.HasPrefix(data, "acc")) {
		return // the whole panel's: not from a user's bot
	}
	switch data {
	case "home":
		b.edit(chat, msg, b.dashboard(sc), b.tunnelList(sc))
		return
	case "acc":
		text, kb := b.accountPicker(chat)
		b.edit(chat, msg, text, kb)
		return
	case "home:st":
		b.slow(chat, "checking every tunnel…", func() (string, string) { return b.statusText(sc), "" })
		return
	case "home:bh":
		b.sendMsg(chat, b.benchHistoryText(sc), "")
		return
	case "home:bk":
		if data, err := b.app.backupFileJSON(); err == nil {
			if err := b.sendDocument(chat, backupName(time.Now()), data, "💾 backup — keep it private: it holds the servers' SSH passwords/keys and the tunnels' secrets"); err != nil {
				b.sendMsg(chat, "⚠ "+esc(err.Error()), "")
			}
		}
		return
	case "home:out":
		b.sendMsg(chat, b.outagesText(sc), "")
		return
	case "home:rp":
		j, err := b.app.RepairAuto("from the bot")
		if err != nil {
			b.sendMsg(chat, "⚠ "+esc(err.Error()), "")
			return
		}
		b.sendMsg(chat, "🛠 Checking every running tunnel; what the automatic mode allows is fixed, the rest is listed for you to choose in the panel. The summary comes here when it's done.", "")
		_ = j
		return
	case "home:res":
		b.slow(chat, "reading every server…", func() (string, string) {
			return b.app.resourcesText(), b.keyboard([][]ikey{{{Text: "🔄 Again", Data: "home:res"}, {Text: "« Servers", Data: "home:sv"}}})
		})
		return
	case "home:sv":
		text, kb := b.serverPicker(sc)
		b.edit(chat, msg, text, kb)
		return
	case "home:rep":
		b.sendMsg(chat, b.dailyReport(sc), "")
		return
	}
	if name, ok := strings.CutPrefix(data, "acc:"); ok {
		b.viewAs(chat, msg, name)
		return
	}
	parts := strings.SplitN(data, ":", 4)
	if len(parts) < 2 {
		return
	}
	switch parts[0] {
	case "sv", "svt", "svo", "svoa", "svp": // a server, not a tunnel
		b.serverAction(chat, msg, parts[0], parts[1])
		return
	}
	t := b.app.store.Tunnel(parts[1])
	if t != nil && b.owner != "" {
		var owner string
		b.app.store.View(func(*State) { owner = t.Owner })
		if owner != b.owner {
			t = nil // another account's tunnel: as if it didn't exist
		}
	}
	if t == nil {
		b.edit(chat, msg, "That tunnel no longer exists.\n\n"+b.dashboard(sc), b.tunnelList(sc))
		return
	}
	v := b.snap(t) // reads; actions take the live t
	job := func(j *Job, err error, title string) {
		if err != nil {
			b.sendMsg(chat, "⚠ "+esc(err.Error()), "")
			return
		}
		b.watchJob(chat, j, title)
	}
	switch parts[0] {
	case "t":
		text, kb := b.tunnelPage(t)
		b.edit(chat, msg, text, kb)
	case "m": // method picker: pick the address family on top, then a method (★ = benchmark winner)
		fams := b.app.routeFamilies(t)
		fam := v.Family
		if len(parts) > 2 && contains(fams, parts[2]) {
			fam = parts[2]
		} else if !contains(fams, fam) && len(fams) > 0 {
			fam = fams[0]
		}
		text, kb := b.methodPicker(t, fam, fams)
		b.edit(chat, msg, text, kb)
	case "a":
		if len(parts) < 3 {
			return
		}
		fam := ""
		if len(parts) > 3 {
			fam = parts[3]
		}
		if fam == "" {
			fam = v.Family
		}
		j, err := b.app.ApplyRoute(t, parts[2], fam)
		job(j, err, "Applying "+methodTitle(parts[2])+" over "+famName(fam)+" to "+v.Name)
	case "o": // the method's settings
		mid := v.Active
		if mid == "" {
			mid = v.Selected
		}
		if methodByID[mid] == nil {
			b.sendMsg(chat, "Pick a method first (⇄ Method).", "")
			return
		}
		text, kb := b.optionsPage(t, mid)
		b.edit(chat, msg, text, kb)
	case "of", "ov": // one option: choices / toggle / ask for a typed value
		f := strings.Split(data, ":")
		if len(f) < 4 {
			return
		}
		m := methodByID[f[2]]
		fi, _ := strconv.Atoi(f[3])
		if m == nil || fi < 0 || fi >= len(m.Fields) {
			return
		}
		fd := m.Fields[fi]
		get, _ := resolveOptions(m, v.Options[m.ID])
		switch {
		case parts[0] == "ov" && len(f) == 5:
			oi, _ := strconv.Atoi(f[4])
			if oi >= 0 && oi < len(fd.Options) {
				b.setOptionMsg(chat, msg, t, m, fd, fd.Options[oi])
			}
		case fd.Type == "bool":
			b.setOptionMsg(chat, msg, t, m, fd, strconv.FormatBool(get(fd.Key) != "true"))
		case fd.Type == "select":
			var rows [][]ikey
			for i, o := range fd.Options {
				label := o
				if o == get(fd.Key) {
					label = "● " + o
				}
				rows = append(rows, []ikey{{Text: label, Data: fmt.Sprintf("ov:%s:%s:%d:%d", t.ID, m.ID, fi, i)}})
			}
			rows = append(rows, []ikey{{Text: "« Settings", Data: "o:" + t.ID}})
			b.edit(chat, msg, fmt.Sprintf("<b>%s</b> · %s\n%s", esc(m.Title), esc(fd.Label), esc(fd.Help)), b.keyboard(rows))
		default:
			b.await.Store(chat, optWait{t.ID, m.ID, fd.Key, msg})
			cur := get(fd.Key)
			if fd.Type == "password" && cur != "" {
				cur = "••••"
			}
			b.sendMsg(chat, fmt.Sprintf("Send the new value for <b>%s</b> (%s)\nnow: <code>%s</code>\nsend <code>-</code> for the default (%s)", esc(fd.Label), esc(m.Title), esc(orStr(cur, "default")), esc(orStr(fd.Default, "auto"))), "")
		}
	case "sq": // confirm before stopping
		b.edit(chat, msg, "Stop <b>"+esc(v.Name)+"</b>? Users on its ports lose the connection.",
			b.keyboard([][]ikey{{{Text: "⏹ Yes, stop it", Data: "s:" + t.ID}, {Text: "Cancel", Data: "t:" + t.ID}}}))
	case "s":
		if id := b.app.jobs.running(t.ID); id != "" {
			_, _ = b.app.jobs.cancel(id)
		}
		if id := b.app.jobs.running(failoverJobKey + t.ID); id != "" {
			_, _ = b.app.jobs.cancel(id)
		}
		b.app.clearFailover(t)
		j, err := b.app.Stop(t)
		job(j, err, "Stopping "+v.Name)
	case "dg":
		j, err := b.app.Diagnose(t)
		job(j, err, "Diagnose "+v.Name)
	case "sp":
		j, err := b.app.SpeedTest(t, 5)
		job(j, err, "Speed test "+v.Name)
	case "tr":
		j, err := b.app.Trace(t, 30)
		if err == nil {
			b.sendMsg(chat, "🔎 Tracing <b>"+esc(v.Name)+"</b> for 30 s — connect your client now.", "")
		}
		job(j, err, "Trace "+v.Name)
	case "st":
		b.slow(chat, "checking "+v.Name+"…", func() (string, string) {
			h := b.health([]*Tunnel{t})[t.ID]
			return fmt.Sprintf("%s <b>%s</b>: IR %s · KH %s · link %s", healthIcon(h), esc(v.Name), h[0], h[1], orStr(h[2], "n/a")), ""
		})
	case "hm": // hot standby manual / auto, live on the switcher
		auto := len(parts) > 2 && parts[2] == "1"
		b.slow(chat, "switching "+v.Name+"…", func() (string, string) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			r, err := b.app.setHSMode(ctx, t, auto)
			if err != nil {
				return "⚠ " + esc(err.Error()), ""
			}
			return "✓ <b>" + esc(v.Name) + "</b>: " + esc(r), ""
		})
		text, kb := b.tunnelPage(t)
		b.edit(chat, msg, text, kb)
	case "hp": // move the users to running path <method>:<family>, seamlessly
		// (an older button carries an index into the running paths, which shifts: refused)
		running := false
		var mid, fam string
		if len(parts) == 4 {
			mid, fam = parts[2], parts[3]
			b.app.store.View(func(*State) { running = hsIndex(t, mid, fam) >= 0 })
		}
		if !running {
			b.sendMsg(chat, "⚠ That path isn't running any more — open the tunnel again for the current ones.", "")
			return
		}
		b.slow(chat, "switching "+v.Name+"…", func() (string, string) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			r, err := b.app.hsPinTo(ctx, t, mid+"|"+fam)
			if err != nil {
				return "⚠ " + esc(err.Error()), ""
			}
			return "✓ <b>" + esc(v.Name) + "</b>: " + esc(r), ""
		})
	case "hh": // hot standby itself (takes effect on the next apply)
		on := len(parts) > 2 && parts[2] == "1"
		_ = b.app.store.Update(func(*State) error { t.HotStandby = on; return nil })
		text, kb := b.tunnelPage(t)
		if b.snap(t).Active != "" {
			text += "\n<i>Press ↻ Re-apply to " + map[bool]string{true: "start every path", false: "go back to one path"}[on] + ".</i>"
		}
		b.edit(chat, msg, text, kb)
	case "bq": // confirm before a route benchmark (a few minutes, some test traffic)
		b.edit(chat, msg, fmt.Sprintf("📊 Measure the methods running between the servers of <b>%s</b> over %s (every method, if none runs there)?\nIt takes a few minutes and runs on a spare slot — the tunnel and its users are not touched.", esc(v.Name), famName(v.Family)),
			b.keyboard([][]ikey{{{Text: "📊 Yes, benchmark", Data: "bqy:" + t.ID}, {Text: "Cancel", Data: "t:" + t.ID}}}))
	case "bqy":
		b.startRouteBench(chat, msg, t)
	case "lg":
		j := b.app.jobs.latestFor(t.ID)
		if j == nil {
			b.sendMsg(chat, "No job has run on this tunnel yet.", "")
			return
		}
		s := j.snapshot()
		lines := b.redactLines(s.Lines)
		if len(lines) > 25 {
			lines = lines[len(lines)-25:]
		}
		for i := range lines {
			lines[i] = esc(lines[i])
		}
		b.sendMsg(chat, fmt.Sprintf("📜 <b>%s</b> — last job (%s, %s)\n<pre>%s</pre>", esc(v.Name), s.Kind, s.Status, strings.Join(lines, "\n")), "")
	}
}

func methodTitle(id string) string {
	if m := methodByID[id]; m != nil {
		return m.Title
	}
	return id
}

// sortedMethodIDs is used by tests/help to list methods deterministically.
func sortedMethodIDs() []string {
	var ids []string
	for _, m := range methods {
		ids = append(ids, m.ID)
	}
	sort.Strings(ids)
	return ids
}
