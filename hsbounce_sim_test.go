package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Seen live on تانل xe100-xe101 (2026-12-01): BackPack Multi v6 answered every check while
// idle and dropped 1-10 min after the users came back to it. Auto mode took them back after
// each outage ("back to path 2 after its outage"), about 30 times in 10 hours, each one a
// ~34 s cut for everyone, while another path stayed up the whole time.
//
// The switcher with a fake probe: path 0 dies once it has carried the users for 3 s and
// answers again as soon as they are gone. One return is right (an outage that is over); the
// second drop right after it must end the returns.
func TestHSAutoNoSecondReturnToBouncingPath(t *testing.T) {
	log := runBounceSim(t, 900)
	back := strings.Count(log, "back to path 0 after its outage")
	if back != 1 {
		t.Fatalf("want exactly one return to path 0, got %d:\n%s", back, log)
	}
	if !strings.Contains(log, "dropped again") || !strings.Contains(log, "no automatic return to it") {
		t.Fatalf("the move off the bouncing path must say why they won't go back:\n%s", log)
	}
	// the users end on path 1, which never failed
	last := ""
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, " switch ") {
			last = l
		}
	}
	if !strings.Contains(last, " switch 0 1 ") {
		t.Fatalf("want the users left on path 1, last move: %s\n%s", last, log)
	}
}

// A drop long after the return is a new outage, not a bounce: they go back again (BOUNCE 0).
func TestHSAutoReturnsAgainAfterALaterOutage(t *testing.T) {
	log := runBounceSim(t, 0)
	if back := strings.Count(log, "back to path 0 after its outage"); back < 2 {
		t.Fatalf("want the users taken back after each outage, got %d:\n%s", back, log)
	}
	if strings.Contains(log, "dropped again") {
		t.Fatalf("no bounce may be noted with BOUNCE=0:\n%s", log)
	}
}

// runBounceSim runs the switcher ~25 s in auto mode with two paths; path 0 is down whenever
// it has been the users' path for more than 3 s. Returns events.log.
func runBounceSim(t *testing.T, bounce int) string {
	t.Helper()
	if testing.Short() {
		t.Skip("runs the switcher for ~25 s")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	d := t.TempDir()
	w := func(name, body string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w("probe", `#!/bin/bash
D=$(dirname "$0"); addr=$4
case "$2" in
  check)
    read -r a s < "$D/active"
    if [ "$addr" = p0 ] && [ "$a" = 0 ] && [ $(( $(date +%s) - ${s:-0} )) -gt 3 ]; then echo down; else echo "ok 50 0 0"; fi;;
  speed) echo 5000;;
esac
`)
	w("conf", "P="+filepath.ToSlash(filepath.Join(d, "probe"))+"\nN=2\nEVERY=1\nFAILS=3\nBACK=1\nPORTS=\"\"\nSBY=1\nSPMB=1\nSPEVERY=99999\nHOLD=0\nLOSSBAD=50\nSPMIN=1000\nPLANMAX=10\nGRACE=0\nSTEADY=1\nNOBACK=21600\nVERIFY=3\nBOUNCE="+strconv.Itoa(bounce)+"\n")
	w("targets", "p0 h0\np1 h1\n")
	w("mode", "auto\n")
	w("pin", "0\n")
	for _, f := range []string{"up-0.sh", "up-1.sh", "flush-0.sh", "flush-1.sh", "base.sh"} {
		w(f, "#!/bin/bash\nexit 0\n")
	}
	w("switch.sh", hsSwitcher)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "bash", filepath.ToSlash(filepath.Join(d, "switch.sh"))).Run()

	b, _ := os.ReadFile(filepath.Join(d, "events.log"))
	return string(b)
}
