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

// A path that drops again soon after the users went back to it is not taken again: before,
// every outage of it set it as the path to go back to, so users bounced between it and a
// working path all day (تانل xe100-xe101: 94 returns to BackPack Multi v6 in 24 h, each
// followed by a 30 s drop under their traffic).
func TestHSSwitcherNoBackToPathThatDropsUnderLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the switcher for ~25 s")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	d := t.TempDir()
	w := func(name, s string) { _ = os.WriteFile(filepath.Join(d, name), []byte(s), 0o755) }
	w("probe", `#!/bin/bash
a=""; while [ $# -gt 0 ]; do [ "$1" = -addr ] && a=$2; shift; done
cd "$(dirname "$0")"
cat "st_$a" 2>/dev/null || echo down
`)
	w("conf", "P="+filepath.ToSlash(filepath.Join(d, "probe"))+"\nN=2\nEVERY=1\nFAILS=2\nBACK=2\nPORTS=\"\"\nSBY=1\nSPMB=1\nSPEVERY=999999\nHOLD=1000\nLOSSBAD=50\nSPMIN=1\nPLANMAX=9\nGRACE=1\nSTEADY=1\nNOBACK=21600\n")
	w("targets", "p0\np1\n")
	w("mode", "auto\n")
	w("base.sh", "true\n")
	for _, k := range []string{"0", "1"} {
		w("up-"+k+".sh", "true\n")
		w("flush-"+k+".sh", "true\n")
	}
	w("active", "0 1\n") // on path 0 for ages
	w("st_p0", "ok 50 1 0\n")
	w("st_p1", "ok 60 1 0\n")
	w("switch.sh", hsSwitcher)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, filepath.Join(d, "switch.sh"))
	cmd.Dir = d
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	events := func() string { b, _ := os.ReadFile(filepath.Join(d, "events.log")); return string(b) }
	wait := func(what string, ok func(string) bool) {
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			if ok(events()) {
				return
			}
		}
		t.Fatalf("%s did not happen; events:\n%s", what, events())
	}
	time.Sleep(2 * time.Second)
	// a blip of a path that held for long: the users go back to it (as before)
	w("st_p0", "down\n")
	wait("failover to path 1", func(e string) bool { return strings.Contains(e, " switch 0 1 path 0 down") })
	if strings.Contains(events(), "don't go back") {
		t.Fatalf("a path that held for long was marked as dropping under load:\n%s", events())
	}
	w("st_p0", "ok 50 1 0\n")
	wait("back to path 0", func(e string) bool { return strings.Contains(e, " switch 1 0 back to path 0 after its outage") })
	// it drops again right after the users arrived: they stay on path 1 for good
	w("st_p0", "down\n")
	wait("second failover", func(e string) bool { return strings.Count(e, " switch 0 1 path 0 down") == 2 })
	if !strings.Contains(events(), "they don't go back to it") {
		t.Fatalf("the quick drop is not named:\n%s", events())
	}
	w("st_p0", "ok 50 1 0\n")
	time.Sleep(8 * time.Second) // BACK=2 s (doubled per drop): long enough for a return
	if n := strings.Count(events(), "back to path 0"); n != 1 {
		t.Fatalf("went back to the path that drops under load (%d returns):\n%s", n, events())
	}
}
