package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Go cores' memory ceiling follows the server's memory: every unit reads the server's
// own file after the fixed value, and the scripts that restart cores write that file first.
func TestGoMemCeilingFollowsRAM(t *testing.T) {
	u := renderUnit(Unit{Desc: "x", ExecStart: "/bin/true"})
	i, k := strings.Index(u, "Environment=GOMEMLIMIT="+goMemLimit), strings.Index(u, "EnvironmentFile=-"+goMemFile)
	if i < 0 || k < i {
		t.Fatalf("the unit must read %s after the fixed ceiling:\n%s", goMemFile, u)
	}
	ms := memTuneScript([]memUnit{{name: "tp-a.service", restart: true}})
	if !strings.HasPrefix(ms, goMemFileScript) || !strings.Contains(ms, `grep -qxF "$want"`) || strings.Contains(ms, "%!") {
		t.Errorf("memTune must write the file and compare a core with the server's own ceiling:\n%s", ms)
	}
	if !strings.Contains(ms, "want='GOMEMLIMIT="+goMemLimit+"'") {
		t.Errorf("without the file the fixed ceiling is the one to compare with:\n%s", ms)
	}
}

// The file's value: half of the memory, within 1536..3072 MiB, rewritten only on a change.
func TestGoMemFileScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	for kb, want := range map[string]string{"1010000": "1536", "4017152": "1961", "8121344": "3072", "32000000": "3072"} {
		mi := filepath.Join(dir, "meminfo")
		if err := os.WriteFile(mi, []byte("MemTotal:       "+kb+" kB\nMemFree: 1 kB\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "gomem.env")
		sc := strings.ReplaceAll(goMemFileScript, "/proc/meminfo", filepath.ToSlash(mi))
		sc = strings.ReplaceAll(sc, goMemFile, filepath.ToSlash(out))
		sc = strings.ReplaceAll(sc, "mkdir -p /etc/tunnel-panel\n", "")
		if b, err := exec.Command(sh, "-c", sc).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		got, _ := os.ReadFile(out)
		if strings.TrimSpace(string(got)) != "GOMEMLIMIT="+want+"MiB" {
			t.Errorf("MemTotal %s kB: %q, want %s MiB", kb, got, want)
		}
	}
}
