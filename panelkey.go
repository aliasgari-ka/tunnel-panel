package main

// Panel key: the panel host's own SSH key (/etc/igpm/id_ed25519.pub — the IG tools igw and
// igwatch log in with it) is kept in root's authorized_keys on every admin server: when a
// new server is saved and answers, after Prepare, and in a slow sweep (a few minutes after the
// panel starts, then every 6 h) that catches a server re-installed or added while offline.
// The line is only ever appended when missing; other keys are never touched. Servers of other
// accounts (Owner != "") never get it.

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

var panelKeyFile = "/etc/igpm/id_ed25519.pub"

const (
	panelKeyFirst = 4 * time.Minute
	panelKeyEvery = 6 * time.Hour
)

// panelKeyBusy: one key install per server at a time
var panelKeyBusy sync.Map

// panelPubKey reads the panel's public key: the whole line, and a short "type comment" label
// for logs. A missing or odd file = "" (nothing to install).
func panelPubKey() (line, label string) {
	b, err := os.ReadFile(panelKeyFile)
	if err != nil {
		return "", ""
	}
	line = strings.TrimSpace(string(b))
	f := strings.Fields(line)
	if strings.ContainsAny(line, "\n\r'") || len(f) < 2 || !(strings.HasPrefix(f[0], "ssh-") || strings.HasPrefix(f[0], "ecdsa-") || strings.HasPrefix(f[0], "sk-")) {
		return "", ""
	}
	label = f[0]
	if len(f) > 2 {
		label += " " + strings.Join(f[2:], " ")
	}
	return line, label
}

// panelKeyScript appends key to dir/authorized_keys unless its key blob is already there.
// It prints KEY-ADDED or KEY-PRESENT (KEY-NOTROOT when root is asked for and this isn't root).
func panelKeyScript(dir, key string, needRoot bool) string {
	blob := strings.Fields(key)[1]
	root := ""
	if needRoot {
		root = `[ "$(id -u)" = 0 ] || { echo KEY-NOTROOT; exit 0; }` + "\n"
	}
	return root + fmt.Sprintf(`umask 077
D=%s; F="$D/authorized_keys"
mkdir -p "$D" || exit 1
if [ -f "$F" ] && grep -qF -- %s "$F"; then echo KEY-PRESENT; exit 0; fi
if [ -s "$F" ] && [ -n "$(tail -c1 "$F")" ]; then echo >> "$F"; fi
printf '%%s\n' %s >> "$F" || exit 1
chmod 700 "$D"; chmod 600 "$F"
echo KEY-ADDED
`, shq(dir), shq(blob), shq(key))
}

// panelKeyOn installs the panel key on srv through h. added = the line was appended now.
func panelKeyOn(ctx context.Context, h Host, srv *Server) (added bool, label string, err error) {
	if srv == nil || srv.Owner != "" {
		return false, "", nil
	}
	key, label := panelPubKey()
	if key == "" {
		return false, "", nil
	}
	out, err := h.Run(ctx, panelKeyScript("/root/.ssh", key, true), nil)
	if err != nil {
		return false, label, fmt.Errorf("%v: %s", err, lastLine(out))
	}
	return strings.Contains(out, "KEY-ADDED"), label, nil
}

// ensurePanelKey reaches an admin server and makes sure the panel key is on it. j (may be
// nil) gets one line when the key was added; without a job the line goes to the panel log.
func (a *App) ensurePanelKey(ctx context.Context, srv *Server, h Host, j *Job) {
	if srv == nil || srv.Owner != "" {
		return
	}
	if key, _ := panelPubKey(); key == "" {
		return
	}
	if _, busy := panelKeyBusy.LoadOrStore(srv.ID, true); busy {
		return
	}
	defer panelKeyBusy.Delete(srv.ID)
	if h == nil {
		hh, _, err := a.reach(ctx, srv, nil)
		if err != nil {
			return
		}
		h = hh
	}
	added, label, err := panelKeyOn(ctx, h, srv)
	switch {
	case err != nil:
		log.Printf("panel key: %s: %v", srv.Name, err)
	case added && j != nil:
		j.log("panel SSH key (%s) added to root's authorized_keys", label)
	case added:
		log.Printf("panel key: %s: panel SSH key (%s) added to root's authorized_keys", srv.Name, label)
	}
}

// ensurePanelKeySoon: right after a new admin server is saved — it may answer only after a
// little while (a fresh install still booting), so a few tries.
func (a *App) ensurePanelKeySoon(srv *Server) {
	if srv == nil || srv.Owner != "" {
		return
	}
	for _, wait := range []time.Duration{15 * time.Second, 2 * time.Minute, 10 * time.Minute} {
		time.Sleep(wait)
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		h, _, err := a.reach(ctx, srv, nil)
		if err == nil {
			a.ensurePanelKey(ctx, srv, h, nil)
			cancel()
			return
		}
		cancel()
	}
}

func (a *App) panelKeyLoop() {
	time.Sleep(panelKeyFirst)
	for {
		a.panelKeySweep()
		time.Sleep(panelKeyEvery)
	}
}

// panelKeySweep: every admin server the monitor sees up, one at a time.
func (a *App) panelKeySweep() {
	if key, _ := panelPubKey(); key == "" {
		return
	}
	var list []*Server
	a.store.View(func(st *State) {
		for _, x := range st.Servers {
			if x.Owner == "" {
				list = append(list, x)
			}
		}
	})
	for _, x := range list {
		if !a.serverReachable(x.ID) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		a.ensurePanelKey(ctx, x, nil, nil)
		cancel()
	}
}
