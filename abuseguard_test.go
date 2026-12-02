package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type recHostAG struct {
	runs []string
	out  string
}

func (r *recHostAG) Label() string { return "KH" }
func (r *recHostAG) Run(_ context.Context, s string, _ func(string)) (string, error) {
	r.runs = append(r.runs, s)
	return r.out, nil
}
func (r *recHostAG) WriteFile(string, []byte, os.FileMode) error { return nil }

func TestAbuseGuardScriptsParse(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	for name, s := range map[string]string{"guard.sh": abuseGuardScript, "install.sh": scriptPrelude + abuseGuardInstall} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bash, "-n", p).CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
}

func TestAbuseGuardInstallEmbedsScript(t *testing.T) {
	if strings.Contains(abuseGuardScript, "TPAG_EOF") {
		t.Fatal("guard script must not contain the heredoc delimiter")
	}
	marker := "# tp-abuse-guard " + abuseGuardVer
	if !strings.Contains(abuseGuardScript, "\n"+marker+"\n") || !strings.Contains(abuseGuardInstall, "grep -qx '"+marker+"'") {
		t.Fatal("version marker missing from the script or the install check")
	}
	if !strings.Contains(abuseGuardInstall, "<<'TPAG_EOF'\n"+abuseGuardScript+"TPAG_EOF\n") {
		t.Fatal("install script must carry the guard verbatim in a quoted heredoc")
	}
	for _, want := range []string{"--dport 25 ", "172.16.0.0/12", "fc00::/7", "BitTorrent protocol", "/etc/tp-abuse-guard.off"} {
		if !strings.Contains(abuseGuardScript, want) {
			t.Errorf("guard script lacks %q", want)
		}
	}
	for _, port := range []string{"465", "587"} {
		if strings.Contains(abuseGuardScript, "--dport "+port) {
			t.Errorf("port %s must stay open (users' mail apps)", port)
		}
	}
}

func TestEnsureAbuseGuardForeignOnly(t *testing.T) {
	a := &App{}
	h := &recHostAG{out: "abuse guard: up to date\n"}
	a.ensureAbuseGuard(context.Background(), &Server{ID: "ir", Name: "ir", Role: "iran"}, h, nil)
	if len(h.runs) != 0 {
		t.Fatal("an Iran server must not get the guard")
	}
	a.ensureAbuseGuard(context.Background(), &Server{ID: "kh", Name: "kh", Role: "foreign"}, h, nil)
	if len(h.runs) != 1 || h.runs[0] != abuseGuardInstall {
		t.Fatalf("a foreign server must get the install script once, got %d runs", len(h.runs))
	}
	a.ensureAbuseGuard(context.Background(), nil, h, nil) // the panel host is the foreign side
	if len(h.runs) != 2 {
		t.Fatal("the panel host must get the guard")
	}
}

// fakeIptables keeps rules in $FAKE_DIR/<name>.rules as "-N CHAIN" / "-A CHAIN args" lines;
// FAKE_FAIL makes any call whose arguments contain it fail.
const fakeIptables = `#!/bin/bash
n=$(basename "$0"); st="$FAKE_DIR/$n.rules"; touch "$st"
args=("$@"); [ "${args[0]}" = -w ] && args=("${args[@]:1}")
all="${args[*]}"
if [ -n "${FAKE_FAIL:-}" ] && [[ "$all" == *"$FAKE_FAIL"* ]]; then echo "fake failure" >&2; exit 1; fi
op=${args[0]}; ch=${args[1]:-}; rest="${args[*]:2}"
case "$op" in
  -L) exit 0 ;;
  -N) grep -qxF -- "-N $ch" "$st" && exit 1; echo "-N $ch" >> "$st" ;;
  -F) grep -v -- "^-A $ch " "$st" > "$st.t"; mv "$st.t" "$st" ;;
  -X) grep -q -- "-j $ch\$" "$st" && exit 1; grep -vxF -- "-N $ch" "$st" > "$st.t"; mv "$st.t" "$st" ;;
  -A) echo "-A $ch $rest" >> "$st" ;;
  -I) rest="${args[*]:3}"; { echo "-A $ch $rest"; cat "$st"; } > "$st.t"; mv "$st.t" "$st" ;;
  -C) grep -qxF -- "-A $ch $rest" "$st" ;;
  -D) k=$(grep -nxF -- "-A $ch $rest" "$st" | head -1 | cut -d: -f1); [ -n "$k" ] || exit 1; sed -i "${k}d" "$st" ;;
  -S) grep -- "^-A $ch " "$st"; exit 0 ;;
esac
`

type guardEnv struct {
	t   *testing.T
	dir string
}

func newGuardEnv(t *testing.T) *guardEnv {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"iptables":  fakeIptables,
		"ip6tables": fakeIptables,
		"ip":        "#!/bin/bash\nif [ \"$1\" = -4 ]; then printf '%b' \"${FAKE_R4:-}\"; else printf '%b' \"${FAKE_R6:-}\"; fi\n",
		"flock":     "#!/bin/bash\nexit 0\n",
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "guard.sh"), []byte(abuseGuardScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return &guardEnv{t, dir}
}

func (g *guardEnv) run(env map[string]string, arg string) (string, int) {
	d := filepath.ToSlash(g.dir)
	cmd := exec.Command("bash", filepath.Join(g.dir, "guard.sh"), arg)
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Join(g.dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DIR="+d, "TP_ABUSE_OFF="+d+"/off", "TP_ABUSE_LOCK="+d+"/lock")
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		g.t.Fatal(err)
	}
	return string(out), code
}

func (g *guardEnv) rules(name string) string {
	b, _ := os.ReadFile(filepath.Join(g.dir, name+".rules"))
	return string(b)
}

func countLines(s, prefix string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

const (
	r4eth0 = `default via 172.31.1.1 dev eth0 proto dhcp src 65.1.2.3 metric 100\n`
	r6eth0 = `default via fe80::1 dev eth0 proto static metric 1024 pref medium\n`
)

func TestAbuseGuardScriptApply(t *testing.T) {
	g := newGuardEnv(t)
	env := map[string]string{"FAKE_R4": r4eth0, "FAKE_R6": r6eth0}
	out, code := g.run(env, "apply")
	if code != 0 || !strings.Contains(out, "applied on eth0/eth0") {
		t.Fatalf("apply: code %d, %q", code, out)
	}
	v4, v6 := g.rules("iptables"), g.rules("ip6tables")
	for _, want := range []string{"-A TP_ABUSE -d 172.31.1.1 -j RETURN", "-A TP_ABUSE -p tcp --dport 25 -j REJECT", "-A TP_ABUSE -d 10.0.0.0/8 -j REJECT", "-A OUTPUT -o eth0 -j TP_ABUSE", "-A FORWARD -o eth0 -j TP_ABUSE", "BitTorrent protocol"} {
		if !strings.Contains(v4, want) {
			t.Errorf("v4 rules lack %q:\n%s", want, v4)
		}
	}
	if !strings.Contains(v6, "-A TP_ABUSE -d fc00::/7 -j REJECT") || !strings.Contains(v6, "-A OUTPUT -o eth0 -j TP_ABUSE") {
		t.Errorf("v6 rules:\n%s", v6)
	}
	n := countLines(v4, "-A TP_ABUSE ")
	// again: no duplicate hooks or rules
	if out, code := g.run(env, "apply"); code != 0 {
		t.Fatalf("second apply: %d %q", code, out)
	}
	v4 = g.rules("iptables")
	if countLines(v4, "-A OUTPUT -o eth0 -j TP_ABUSE") != 1 || countLines(v4, "-A TP_ABUSE ") != n {
		t.Errorf("second apply duplicated rules:\n%s", v4)
	}
	// the default interface changes: old hooks go
	env["FAKE_R4"] = `default via 172.31.1.1 dev ens3\n`
	env["FAKE_R6"] = `default via fe80::1 dev ens3\n`
	g.run(env, "apply")
	for _, name := range []string{"iptables", "ip6tables"} {
		r := g.rules(name)
		if strings.Contains(r, "-o eth0 -j TP_ABUSE") || countLines(r, "-A OUTPUT -o ens3 -j TP_ABUSE") != 1 {
			t.Errorf("%s after interface change:\n%s", name, r)
		}
	}
	// opt-out removes hooks and chain
	if err := os.WriteFile(filepath.Join(g.dir, "off"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out, code = g.run(env, "apply")
	if code != 0 || !strings.Contains(out, "off") {
		t.Fatalf("off: %d %q", code, out)
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		if r := g.rules(name); strings.Contains(r, "TP_ABUSE") {
			t.Errorf("%s still has the guard after opt-out:\n%s", name, r)
		}
	}
}

func TestAbuseGuardScriptErrors(t *testing.T) {
	g := newGuardEnv(t)
	env := map[string]string{"FAKE_R4": r4eth0, "FAKE_R6": r6eth0, "FAKE_FAIL": "-m string"}
	out, code := g.run(env, "apply")
	if code != 0 || !strings.Contains(out, "BitTorrent rules unavailable") {
		t.Errorf("missing string match must be a warning: %d %q", code, out)
	}
	if !strings.Contains(g.rules("iptables"), "--dport 25") {
		t.Error("port 25 rule missing when only BitTorrent matches fail")
	}
	g2 := newGuardEnv(t)
	env["FAKE_FAIL"] = "--dport 25"
	out, code = g2.run(env, "apply")
	if code == 0 || !strings.Contains(out, "failed: -w -A TP_ABUSE -p tcp --dport 25") {
		t.Errorf("a required rule failing must fail apply and say which: %d %q", code, out)
	}
}

func TestAbuseGuardScriptRoutes(t *testing.T) {
	// IPv6-only server
	g := newGuardEnv(t)
	out, code := g.run(map[string]string{"FAKE_R6": r6eth0}, "apply")
	if code != 0 || !strings.Contains(g.rules("ip6tables"), "-A OUTPUT -o eth0 -j TP_ABUSE") || strings.Contains(g.rules("iptables"), "-A OUTPUT") {
		t.Errorf("IPv6-only: %d %q\nv4:\n%s\nv6:\n%s", code, out, g.rules("iptables"), g.rules("ip6tables"))
	}
	// device-only default route: no bogus gateway rule
	g = newGuardEnv(t)
	g.run(map[string]string{"FAKE_R4": `default dev ppp0 scope link\n`}, "apply")
	if r := g.rules("iptables"); strings.Contains(r, "-d ppp0") || !strings.Contains(r, "-A OUTPUT -o ppp0 -j TP_ABUSE") {
		t.Errorf("ppp default route:\n%s", r)
	}
	// multipath: every gateway exempt
	g = newGuardEnv(t)
	g.run(map[string]string{"FAKE_R4": `default proto static metric 100\n\tnexthop via 10.0.0.1 dev eth0 weight 1\n\tnexthop via 10.0.0.2 dev eth0 weight 1\n`}, "apply")
	r := g.rules("iptables")
	if !strings.Contains(r, "-d 10.0.0.1 -j RETURN") || !strings.Contains(r, "-d 10.0.0.2 -j RETURN") || strings.Contains(r, "-d static") || !strings.Contains(r, "-o eth0 -j TP_ABUSE") {
		t.Errorf("multipath route:\n%s", r)
	}
	// no default route at all
	g = newGuardEnv(t)
	if out, code := g.run(nil, "apply"); code != 0 || !strings.Contains(out, "no default route") {
		t.Errorf("no route: %d %q", code, out)
	}
}

func TestLastOutLine(t *testing.T) {
	for in, want := range map[string]string{"": "", "\n \n": "", "a\nb\n": "b", "x": "x"} {
		if got := lastOutLine(in); got != want {
			t.Errorf("lastOutLine(%q) = %q, want %q", in, got, want)
		}
	}
}
