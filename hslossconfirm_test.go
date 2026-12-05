package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// One heavy loss reading on the users' path doesn't move them to a much slower path: it is
// read a second time, and the lower reading counts. Seen live on تانل Xe107: the comparison
// read 55 % on FRP (156 Mbit/s, 0 % minutes later) and moved the users to a path at 24 Mbit/s.
// Loss that is still there at the second reading moves them as before.
func TestHSSwitcherLossIsReadTwice(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the switcher for ~50 s")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	for _, tc := range []struct {
		name   string
		second string // the second 20-ping reading of the users' path, %
		moves  bool
	}{
		{"one bad reading", "0", false},
		{"loss confirmed", "55", true},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := t.TempDir()
			w := func(name, s string) { _ = os.WriteFile(filepath.Join(d, name), []byte(s), 0o755) }
			// path p0 (the users'): routine checks and the first 20-ping reading say 55 % loss,
			// the second 20-ping reading says tc.second; 150 Mbit/s. Path p1: clean, 24 Mbit/s.
			w("probe", `#!/bin/bash
cd "$(dirname "$0")"
kind=$2; a=""; pn=""
while [ $# -gt 0 ]; do [ "$1" = -addr ] && a=$2; [ "$1" = -pn ] && pn=$2; shift; done
if [ "$kind" = speed ]; then [ "$a" = p0 ] && echo 150000 || echo 24000; exit 0; fi
if [ "$a" = p1 ]; then echo "ok 75 1 0"; exit 0; fi
if [ "$pn" = 20 ]; then
  echo x >> pn20
  if [ "$(wc -l < pn20)" -ge 2 ]; then echo "ok 91 1 `+tc.second+`"; else echo "ok 91 1 55"; fi
  exit 0
fi
echo "ok 91 1 55"
`)
			w("conf", "P="+filepath.ToSlash(filepath.Join(d, "probe"))+"\nN=2\nEVERY=1\nFAILS=2\nBACK=2\nPORTS=\"\"\nSBY=1\nSPMB=1\nSPEVERY=999999\nHOLD=0\nLOSSBAD=50\nSPMIN=1\nPLANMAX=9\nGRACE=1\nSTEADY=1\nNOBACK=21600\n")
			w("targets", "p0 h0\np1 h1\n")
			w("mode", "auto\n")
			w("base.sh", "true\n")
			for _, k := range []string{"0", "1"} {
				w("up-"+k+".sh", "true\n")
				w("flush-"+k+".sh", "true\n")
			}
			w("active", "0 1\n")
			w("switch.sh", hsSwitcher)
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bash, filepath.Join(d, "switch.sh"))
			cmd.Dir = d
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); _ = cmd.Wait() }()
			events := func() string { b, _ := os.ReadFile(filepath.Join(d, "events.log")); return string(b) }
			done := "none clearly better"
			if tc.moves {
				done = " switch 0 1 auto:"
			}
			for end := time.Now().Add(100 * time.Second); ; time.Sleep(500 * time.Millisecond) {
				if strings.Contains(events(), done) {
					break
				}
				if time.Now().After(end) {
					t.Fatalf("%q did not happen; events:\n%s", done, events())
				}
			}
			if b, _ := os.ReadFile(filepath.Join(d, "pn20")); strings.Count(string(b), "x") < 2 {
				t.Fatalf("the users' path was pinged %d time(s) for the comparison, want 2", strings.Count(string(b), "x"))
			}
			if !tc.moves && strings.Contains(events(), " switch 0 1") {
				t.Fatalf("one bad loss reading moved the users to the slower path:\n%s", events())
			}
		})
	}
}
