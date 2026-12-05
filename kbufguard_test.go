package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestKBufGuardScriptsParse(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	for name, s := range map[string]string{"guard.sh": kbufGuardScript, "install.sh": scriptPrelude + kbufGuardInstall} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bash, "-n", p).CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
}

func TestKBufGuardInstallEmbedsScript(t *testing.T) {
	if strings.Contains(kbufGuardScript, "TPKB_EOF") || strings.Contains(kbufGuardScript, "`") {
		t.Fatal("guard script must not contain the heredoc delimiter or a backquote")
	}
	marker := "# tp-kbuf-guard " + kbufGuardVer
	if !strings.Contains(kbufGuardScript, "\n"+marker+"\n") || !strings.Contains(kbufGuardInstall, "grep -qx '"+marker+"'") {
		t.Fatal("version marker missing from the script or the install check")
	}
	if !strings.Contains(kbufGuardInstall, "<<'TPKB_EOF'\n"+kbufGuardScript+"TPKB_EOF\n") {
		t.Fatal("install script must carry the guard verbatim in a quoted heredoc")
	}
	// the guard never touches what other programs size for themselves (BackPack's UDP carriers)
	for _, k := range []string{"rmem_default", "wmem_default", "rmem_max", "wmem_max", "udp_mem"} {
		if strings.Contains(kbufGuardScript, "net.core."+k+"=") || strings.Contains(kbufGuardScript, "-w net.core."+k) {
			t.Errorf("guard must leave %s alone", k)
		}
	}
}

// the guard's per-socket ceiling is never below what the panel's own Optimize file sets, or
// the two would undo each other every 2 minutes
func TestKBufCapCoversOptimize(t *testing.T) {
	for _, mb := range []int{512, 999, 1000, 1023, 1024, 1899, 1900, 1967, 2047, 2048, 3499, 3500, 3815, 3923, 4095, 4096, 5933, 7945, 16000} {
		conf, _ := buildSysctl(OptimizeResult{RAMMB: mb, BBR: true})
		for _, l := range strings.Split(conf, "\n") {
			if v, ok := strings.CutPrefix(l, "net.ipv4.tcp_rmem="); ok {
				f := strings.Fields(v)
				if n, _ := strconv.Atoi(f[2]); n > kbufCap(mb) {
					t.Errorf("%d MB: Optimize sets tcp_rmem max %d above the guard's %d", mb, n, kbufCap(mb))
				}
			}
		}
	}
}

func TestParseKBufReport(t *testing.T) {
	now := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC).Unix()
	st := parseKBufReport("KB installed v1\nKB last 2026-12-06T01:50:00Z tcp_mem: 134217728 268435456 536870912 -> 122106 183159 244212\n", now)
	if st.State != "fixed" || st.Fixed != now-600 || !strings.HasPrefix(st.Note, "tcp_mem: 134217728") {
		t.Fatalf("recent fix: %+v", st)
	}
	if st := parseKBufReport("KB last 2026-11-01T00:00:00Z congestion: cubic -> bbr", now); st.State != "ok" || st.Fixed == 0 {
		t.Fatalf("old fix: %+v", st)
	}
	for out, want := range map[string]string{"KB clean": "ok", "KB off": "off", "KB no systemd": "none", "garbage": ""} {
		if st := parseKBufReport(out, now); st.State != want {
			t.Errorf("%q: state %q, want %q", out, st.State, want)
		}
	}
}

// runs the guard against fake files and a fake sysctl (Linux: the script is bash for servers)
func TestKBufGuardFixes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a Linux shell")
	}
	dir := t.TempDir()
	w := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sd := filepath.Join(dir, "sd")
	_ = os.Mkdir(sd, 0o755)
	w("sd/zzz-tunnel-panel-base.conf", "net.ipv4.tcp_congestion_control=bbr\nnet.ipv4.tcp_mem=122106 183159 244212\n")
	mi := w("meminfo", "MemTotal:        3907392 kB\n")
	av := w("avail", "reno cubic bbr\n")
	vals := filepath.Join(dir, "vals")
	_ = os.Mkdir(vals, 0o755)
	set := func(k, v string) { w("vals/"+k, v+"\n") }
	set("net.ipv4.tcp_mem", "134217728\t268435456\t536870912")
	set("net.ipv4.tcp_rmem", "4096\t1048576\t134217728")
	set("net.ipv4.tcp_wmem", "4096\t65536\t16777216")
	set("net.ipv4.tcp_congestion_control", "cubic")
	bin := filepath.Join(dir, "bin")
	_ = os.Mkdir(bin, 0o755)
	w("bin/sysctl", `#!/bin/bash
V=`+vals+`
q=0
while [ $# -gt 0 ]; do
  case "$1" in
    -q) q=1 ;;
    -n) shift; cat "$V/$1" ;;
    -w) shift; printf '%s\n' "${1#*=}" > "$V/${1%%=*}" ;;
  esac
  shift
done
`)
	cmd := exec.Command("bash", "-c", kbufGuardScript, "guard", "apply")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TP_KB_LOG="+filepath.Join(dir, "log"), "TP_KB_SD="+sd,
		"TP_KB_MEMINFO="+mi, "TP_KB_AVAIL="+av, "TP_KB_OFF="+filepath.Join(dir, "off"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	get := func(k string) string {
		b, _ := os.ReadFile(filepath.Join(vals, k))
		return strings.TrimSpace(string(b))
	}
	if g := get("net.ipv4.tcp_mem"); g != "122106 183159 244212" {
		t.Errorf("tcp_mem = %q", g)
	}
	if g := get("net.ipv4.tcp_rmem"); g != "4096 1048576 67108864" {
		t.Errorf("tcp_rmem = %q", g)
	}
	if g := get("net.ipv4.tcp_wmem"); g != "4096\t65536\t16777216" {
		t.Errorf("tcp_wmem (below the ceiling) was touched: %q", g)
	}
	if g := get("net.ipv4.tcp_congestion_control"); g != "bbr" {
		t.Errorf("cc = %q", g)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(out)), "KB fixed; tcp_mem") {
		t.Errorf("output %q", out)
	}
	// second run: nothing to do
	out, _ = cmd2(cmd).CombinedOutput()
	if strings.TrimSpace(string(out)) != "KB ok" {
		t.Errorf("second run: %q", out)
	}
}

func cmd2(c *exec.Cmd) *exec.Cmd {
	n := exec.Command(c.Path, c.Args[1:]...)
	n.Env = c.Env
	return n
}
