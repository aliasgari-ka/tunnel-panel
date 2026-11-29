package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testPanelKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTestsOnly0123456789abcdefABCDEF igpm@panel"

func withPanelKey(t *testing.T, content string) {
	t.Helper()
	old := panelKeyFile
	panelKeyFile = filepath.Join(t.TempDir(), "id_ed25519.pub")
	if content != "" {
		if err := os.WriteFile(panelKeyFile, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { panelKeyFile = old })
}

// Running the script twice leaves one line; other keys and a missing final newline are kept.
func TestPanelKeyScriptIdempotent(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	dir := filepath.ToSlash(filepath.Join(t.TempDir(), "ssh"))
	_ = os.MkdirAll(dir, 0o700)
	other := "ssh-rsa AAAAB3NzaOtherKey user@laptop" // no trailing newline
	_ = os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(other), 0o600)
	ctx := context.Background()
	for i, want := range []string{"KEY-ADDED", "KEY-PRESENT", "KEY-PRESENT"} {
		out, err := LocalHost{}.Run(ctx, panelKeyScript(dir, testPanelKey, false), nil)
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("run %d: %q %v, want %s", i, out, err, want)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "authorized_keys"))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || lines[0] != other || strings.TrimSpace(lines[1]) != testPanelKey {
		t.Fatalf("authorized_keys:\n%s", b)
	}
	// the same key with another comment counts as present
	_ = os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(strings.Replace(testPanelKey, "igpm@panel", "old", 1)+"\n"), 0o600)
	out, _ := LocalHost{}.Run(ctx, panelKeyScript(dir, testPanelKey, false), nil)
	if !strings.Contains(out, "KEY-PRESENT") {
		t.Fatalf("other comment: %q", out)
	}
}

func TestPanelKeySkips(t *testing.T) {
	ctx := context.Background()
	h := &recHost{}
	// user-owned server: never touched
	withPanelKey(t, testPanelKey+"\n")
	if added, _, err := panelKeyOn(ctx, h, &Server{ID: "a", Owner: "arshad"}); added || err != nil || len(h.runs) != 0 {
		t.Fatalf("owned server: added=%v err=%v runs=%d", added, err, len(h.runs))
	}
	a := &App{}
	a.hostFor = func(*Server) Host { return h }
	a.ensurePanelKey(ctx, &Server{ID: "a", Owner: "arshad"}, nil, nil)
	if len(h.runs) != 0 {
		t.Fatalf("ensurePanelKey ran on a user's server")
	}
	// admin server: runs, as root, into /root/.ssh, with the key
	if _, _, err := panelKeyOn(ctx, h, &Server{ID: "b"}); err != nil || len(h.runs) != 1 ||
		!strings.Contains(h.runs[0], "/root/.ssh") || !strings.Contains(h.runs[0], "id -u") || !strings.Contains(h.runs[0], "igpm@panel") {
		t.Fatalf("admin server: err=%v runs=%q", err, h.runs)
	}
	// key file missing on the panel: nothing runs
	h.runs = nil
	withPanelKey(t, "")
	if added, _, err := panelKeyOn(ctx, h, &Server{ID: "b"}); added || err != nil || len(h.runs) != 0 {
		t.Fatalf("missing key: added=%v err=%v runs=%d", added, err, len(h.runs))
	}
	a.ensurePanelKey(ctx, &Server{ID: "b"}, nil, nil)
	if len(h.runs) != 0 {
		t.Fatalf("ensurePanelKey ran without a key file")
	}
	// a file that is not a public key: nothing runs
	withPanelKey(t, "-----BEGIN OPENSSH PRIVATE KEY-----\nxx\n")
	if line, _ := panelPubKey(); line != "" {
		t.Fatalf("private key read as public")
	}
}

func TestPanelPubKeyLabel(t *testing.T) {
	withPanelKey(t, testPanelKey+"\n")
	line, label := panelPubKey()
	if line != testPanelKey || label != "ssh-ed25519 igpm@panel" || strings.Contains(label, "AAAA") {
		t.Fatalf("line=%q label=%q", line, label)
	}
}
