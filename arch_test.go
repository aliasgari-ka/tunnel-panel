package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// unameCases: what `uname -m` (and archProbe's byte order) says on each CPU, and the build
// the panel must push there ("" = a clear error, never an amd64 binary).
var unameCases = []struct{ machine, order, want string }{
	{"x86_64", "1", "amd64"}, {"amd64", "", "amd64"},
	{"aarch64", "1", "arm64"}, {"arm64", "", "arm64"},
	{"i686", "1", "386"}, {"i386", "1", "386"}, {"i586", "", "386"},
	{"armv7l", "1", "arm"}, {"armv8l", "1", "arm"}, {"armhf", "", "arm"},
	{"armv6l", "1", "armv5"}, {"armv5tel", "1", "armv5"}, {"armv5tejl", "", "armv5"},
	{"mips", "256", "mips"}, {"mips", "1", "mipsle"}, {"mips", "", ""}, {"mipsel", "", "mipsle"},
	{"mips64", "256", "mips64"}, {"mips64", "1", "mips64le"}, {"mips64el", "", "mips64le"},
	{"riscv64", "1", "riscv64"}, {"ppc64le", "1", "ppc64le"}, {"s390x", "256", "s390x"},
	{"loongarch64", "1", "loong64"},
	{"sparc64", "256", ""}, {"ppc", "256", ""}, {"ia64", "1", ""}, {"", "", ""},
}

func TestArchFromUname(t *testing.T) {
	for _, c := range unameCases {
		got, err := archFromUname(c.machine, c.order)
		if c.want == "" {
			if err == nil {
				t.Errorf("%q/%q: got %q, want an error", c.machine, c.order, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q/%q: got %q, %v; want %q", c.machine, c.order, got, err, c.want)
		}
		if !slices.Contains(helperArches, got) {
			t.Errorf("%q maps to %q, which build.sh doesn't build", c.machine, got)
		}
	}
	// every arch build.sh builds is reachable from some uname
	for _, a := range helperArches {
		ok := false
		for _, c := range unameCases {
			ok = ok || c.want == a
		}
		if !ok {
			t.Errorf("no uname case reaches %s", a)
		}
	}
	if _, err := archFromUname("sparc64", "256"); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("unknown CPU error unclear: %v", err)
	}
	if goArch("sparc64") != "amd64" || goArch("armv7l") != "arm" {
		t.Error("goArch must keep its old fallback for the other callers")
	}
}

func TestParseArchProbe(t *testing.T) {
	for _, c := range []struct {
		out, want string
		found, bad bool
	}{
		{"TP-ARCH x86_64 1\nabc  /x\n", "amd64", true, false},
		{"TP-ARCH aarch64\n", "arm64", true, false}, // od missing: arm64 doesn't need the order
		{"TP-ARCH mips 256\n", "mips", true, false},
		{"TP-ARCH mips\n", "", true, true},
		{"TP-ARCH sparc64 256\n", "", true, true},
		{"nothing\n", "", false, false},
	} {
		a, found, err := parseArchProbe(c.out)
		if a != c.want || found != c.found || (err != nil) != c.bad {
			t.Errorf("%q: got %q %v %v", c.out, a, found, err)
		}
	}
}

// The agent install script's shell table must agree with archFromUname.
func TestArchShellMatchesGo(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("uname", `echo "$TPM"`)
	write("od", `echo " $TPO"`)
	for _, c := range unameCases {
		if c.machine == "" {
			continue
		}
		cmd := exec.Command(bash, "-c", archShell+`
echo "A=$A"`)
		sep := string(os.PathListSeparator)
		if runtime.GOOS == "windows" {
			sep = ":" // git bash reads PATH the Unix way
		}
		cmd.Env = append(os.Environ(), "TPM="+c.machine, "TPO="+c.order, "PATH="+filepath.ToSlash(dir)+sep+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		got := ""
		if i := strings.Index(string(out), "A="); i >= 0 {
			got = strings.TrimSpace(string(out)[i+2:])
		}
		if got != c.want {
			t.Errorf("shell %q/%q: got %q (%s), Go says %q", c.machine, c.order, got, out, c.want)
		}
	}
}

func TestGunzipHelper(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("ELF-core"))
	zw.Close()
	b, err := gunzipBytes(buf.Bytes())
	if err != nil || string(b) != "ELF-core" {
		t.Fatalf("got %q %v", b, err)
	}
	if _, err := gunzipBytes([]byte("not gzip")); err == nil {
		t.Fatal("garbage must fail")
	}
}

func TestAgentInstallScriptArch(t *testing.T) {
	s := agentInstallScript("panel:8443", "tok", "pin")
	if !strings.Contains(s, archShell) || strings.Contains(s, "A=amd64; case") {
		t.Fatal("agent install script must use archShell")
	}
}

// build.sh, the release check and the qemu test matrix cover exactly helperArches.
func TestHelperArchesEverywhere(t *testing.T) {
	want := strings.Join(helperArches, " ")
	b, _ := os.ReadFile("build.sh")
	if !strings.Contains(string(b), `HELPER_ARCHES="`+want+`"`) {
		t.Errorf("build.sh HELPER_ARCHES differs from helperArches (%s)", want)
	}
	r, _ := os.ReadFile(".github/workflows/release.yml")
	if !strings.Contains(string(r), "for a in "+strings.Join(helperArches[2:], " ")+"; do") {
		t.Error("release.yml's embedded-helper check differs from helperArches")
	}
	m, _ := os.ReadFile(".github/workflows/arches.yml")
	for _, a := range helperArches {
		if !strings.Contains(string(m), "["+a+",") && !strings.Contains(string(m), " "+a+",") && !strings.Contains(string(m), "'"+a+"',") && !strings.Contains(string(m), " "+a+"]") {
			t.Errorf("arches.yml matrix lacks %s", a)
		}
	}
}
