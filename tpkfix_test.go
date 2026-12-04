package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TP's numbers have ranges: 0 processes or sessions was written into the core's config as
// is, and more ready connections than Iran accepts (max_links) passed too.
func TestTPKOptionRanges(t *testing.T) {
	bad := []map[string]map[string]string{
		{"tpk": {"procs": "0"}}, {"tpk": {"procs": "65535"}}, {"tpk": {"sessions": "0"}}, {"tpk": {"sessions": "65"}},
		{"tpk": {"pad_max": "65535"}}, {"tpk": {"rotate_min": "1441"}},
		{"tpk_rev": {"workers": "0"}}, {"tpk_rev": {"workers": "5000"}},
	}
	for _, o := range bad {
		if err := validateOptions(o); err == nil {
			t.Errorf("%v: accepted", o)
		}
	}
	good := []map[string]map[string]string{
		{"tpk": {"procs": "1", "sessions": "64", "pad_max": "0", "rotate_min": "0"}},
		{"tpk": {"procs": "", "sessions": ""}}, // blank = the default
		{"tpk_rev": {"workers": "1024", "cc": "cubic"}}, {"tpk_rev": {"cc": ""}},
	}
	for _, o := range good {
		if err := validateOptions(o); err != nil {
			t.Errorf("%v: %v", o, err)
		}
	}
	if r := optRange["workers"]; r[1] > tpkRevMaxLinks {
		t.Errorf("workers may reach %d, Iran accepts %d", r[1], tpkRevMaxLinks)
	}
}

// The tunnel port can't be one of the tunnel's own users' ports: Iran's core listens on both.
func TestTPKPortNotAUsersPort(t *testing.T) {
	srv := &Server{ID: "ir", IPv4: "81.12.35.113"}
	fsrv := &Server{ID: "kh", IPv4: "51.68.197.222", Role: "foreign"}
	for _, m := range []*Method{methodTPK, methodTPKReverse} {
		tn := &Tunnel{ID: "t1", Name: "uk", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443,8080=80", Index: 2,
			Options: map[string]map[string]string{m.ID: {"port": "443"}}}
		if _, _, err := buildPlans(m, tn, srv, fsrv, Settings{}); err == nil || !strings.Contains(err.Error(), "users' ports") {
			t.Errorf("%s: tunnel port 443 = users' port 443 was accepted (%v)", m.ID, err)
		}
		tn.Options = map[string]map[string]string{m.ID: {"port": "8443"}}
		if _, _, err := buildPlans(m, tn, srv, fsrv, Settings{}); err != nil {
			t.Errorf("%s: %v", m.ID, err)
		}
	}
	// the port-count error names no other method
	tn := &Tunnel{ID: "t2", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "2000-2500", Index: 3}
	if _, _, err := buildPlans(methodTPK, tn, srv, fsrv, Settings{}); err == nil || strings.Contains(err.Error(), "FRP") {
		t.Errorf("port count error: %v", err)
	}
}

// The emulated core's own failures are named, with re-apply (not restart) as the cure.
func TestDCEmulatedTPK(t *testing.T) {
	for line, code := range map[string]string{
		"2026/11/09 18:02:11 reverse reconnect: invalid argument":                              "sockopt",
		"no x86-64 emulator: apt install qemu-user-static":                                     "emulator",
		"qemu: uncaught target signal 11 (Segmentation fault) - core dumped":                   "emulator",
		"2026/12/04 07:09:55 reverse reconnect: dial tcp 81.12.32.26:40276: connect: connection refused": "refused",
		"2026/12/04 12:22:27 rotated session ended: io: read/write on closed pipe":             "",
	} {
		got := ""
		if p := dcMatch("tpk_rev", line); p != nil {
			got = p.Code
		}
		if got != code {
			t.Errorf("%q: code %q, want %q", line, got, code)
		}
	}
	if p := dcMatch("frp", "login to server failed: invalid argument"); p != nil && p.Code == "sockopt" {
		t.Error("the socket-option cause is TP's only")
	}
}

// Telegram's tunnel list names TP, and a method without a short name still gets its title.
func TestShortMethodTPK(t *testing.T) {
	for _, id := range []string{"tpk", "tpk_rev"} {
		if shortMethod(id) == "" {
			t.Errorf("%s has no short name", id)
		}
	}
}

// A tunnel that runs TP only as a hot-standby path still uses the helper.
func TestHelperInUseStandbyPath(t *testing.T) {
	a := &App{store: &Store{}}
	a.store.S.Tunnels = []*Tunnel{{ID: "t1", Active: "gre", HotStandby: true, Paths: []HSPath{{Method: "gre", Family: "v4", Index: 1}, {Method: "tpk_rev", Family: "v4", Index: 2}}}}
	if !a.helperInUse("tpk-agent-amd64") {
		t.Error("a standby TP path doesn't count as using tpk-agent")
	}
	a.store.S.Tunnels[0].Paths = a.store.S.Tunnels[0].Paths[:1]
	if a.helperInUse("tpk-agent-amd64") {
		t.Error("no TP path, yet in use")
	}
}

// scriptHost answers scripts by what they contain and remembers their order.
type scriptHost struct {
	answer func(script string) (string, error)
	ran    []string
	wrote  []string
}

func (h *scriptHost) Label() string { return "fake" }
func (h *scriptHost) WriteFile(p string, _ []byte, _ os.FileMode) error {
	h.wrote = append(h.wrote, p)
	return nil
}
func (h *scriptHost) Run(_ context.Context, script string, _ func(string)) (string, error) {
	h.ran = append(h.ran, script)
	return h.answer(script)
}

// On an arm64 server the pinned qemu 10 is tried first; a broken package manager no longer
// blocks it, and only a server with no emulator at all fails.
func TestTPKEmulatorInstallOrder(t *testing.T) {
	helperTestDir(t)
	bin := fakeELF(0x3e, []byte("tp-agent"))
	s := sha256.Sum256(bin)
	pinTPK(t, hex.EncodeToString(s[:]))
	_ = os.MkdirAll(helpersDir(), 0o700)
	if err := os.WriteFile(filepath.Join(helpersDir(), "tpk-agent-amd64"), bin, 0o700); err != nil {
		t.Fatal(err)
	}
	kind := func(sc string) string {
		switch {
		case strings.Contains(sc, "TP-ARCH"):
			return "arch"
		case strings.Contains(sc, qemuNew.DebSHA):
			return "qemu10"
		case strings.Contains(sc, "could not install an x86-64 emulator"):
			return "check"
		}
		return "other"
	}
	// apt is broken, qemu 10 installs: the apply goes on
	h := &scriptHost{}
	qemuThere := false
	h.answer = func(sc string) (string, error) {
		switch kind(sc) {
		case "arch":
			return "TP-ARCH aarch64\n", nil
		case "qemu10":
			qemuThere = true
			return "installed qemu 10 (x86-64 emulator) for TP's core\n", nil
		case "check":
			if qemuThere {
				return "", nil
			}
			return "could not install an x86-64 emulator (qemu 10 download and qemu-user-static both failed)\n", errors.New("exit 1")
		}
		return "", nil
	}
	if err := pushArtifacts(context.Background(), &Job{}, "KH", h, []Artifact{tpkArt}); err != nil {
		t.Fatalf("qemu 10 installed, yet: %v", err)
	}
	var order []string
	for _, sc := range h.ran {
		if k := kind(sc); k == "qemu10" || k == "check" {
			order = append(order, k)
		}
	}
	if strings.Join(order, ",") != "qemu10,check" {
		t.Errorf("order %v, want qemu 10 before the distro check", order)
	}
	if len(h.wrote) != 2 {
		t.Errorf("wrote %v, want the core and its wrapper", h.wrote)
	}
	// neither emulator: refused, nothing written
	h2 := &scriptHost{}
	h2.answer = func(sc string) (string, error) {
		switch kind(sc) {
		case "arch":
			return "TP-ARCH aarch64\n", nil
		case "qemu10":
			return "WARNING: qemu 10 couldn't be downloaded from Debian\n", nil
		case "check":
			return "could not install an x86-64 emulator (qemu 10 download and qemu-user-static both failed)\n", errors.New("exit 1")
		}
		return "", nil
	}
	if err := pushArtifacts(context.Background(), &Job{}, "KH", h2, []Artifact{tpkArt}); err == nil || len(h2.wrote) != 0 {
		t.Errorf("no emulator: err %v, wrote %v", err, h2.wrote)
	}
	if c := staticEmuCheck("/opt/tpk/qemu-x86_64"); !strings.HasPrefix(c, "[ -x '/opt/tpk/qemu-x86_64' ] && exit 0\n") {
		t.Errorf("the pinned qemu alone must be enough:\n%s", c)
	}
}

// An apply inside the first minute of a new ARM server (no arch read yet) asks the server
// itself, so the emulated side's config is built without "cc".
func TestLearnArchBeforeBuild(t *testing.T) {
	a := &App{store: &Store{path: filepath.Join(t.TempDir(), "state.json")}}
	a.store.S.Servers = []*Server{{ID: "ir", IPv4: "81.12.35.113", Arch: "x86_64"}, {ID: "kh", IPv4: "159.195.238.75", Role: "foreign"}}
	tn := &Tunnel{ID: "t1", Name: "us", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 5}
	ir := &scriptHost{answer: func(string) (string, error) { return "x86_64\n", nil }}
	kh := &scriptHost{answer: func(string) (string, error) { return "aarch64\n", nil }}
	a.learnArch(context.Background(), methodByID["gre"], tn, ir, kh)
	if len(kh.ran) != 0 {
		t.Error("a method without an arch-bound core must not ask")
	}
	a.learnArch(context.Background(), methodTPKReverse, tn, ir, kh)
	if len(ir.ran) != 0 || len(kh.ran) != 1 {
		t.Errorf("asked ir %d, kh %d times; want only the unknown one, once", len(ir.ran), len(kh.ran))
	}
	if got := a.store.Server("kh").Arch; got != "aarch64" {
		t.Fatalf("arch %q", got)
	}
	_, khP, err := buildPlans(methodTPKReverse, tn, a.store.Server("ir"), a.store.Server("kh"), Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tpkConf(t, khP)["cc"]; ok {
		t.Error("emulated side still sets cc")
	}
	a.learnArch(context.Background(), methodTPKReverse, tn, ir, kh)
	if len(kh.ran) != 1 {
		t.Error("a known arch is not asked again")
	}
}

// TP Reverse keeps 32 ready connections unless told otherwise (128 made every waiting
// path cost CPU on both servers), and a set value is kept.
func TestTPKReverseWorkersDefault(t *testing.T) {
	srv := &Server{ID: "ir", IPv4: "81.12.35.113"}
	fsrv := &Server{ID: "kh", IPv4: "57.128.183.71", Role: "foreign"}
	tn := &Tunnel{ID: "t1", Name: "uk", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 2}
	ir, kh, err := buildPlans(methodTPKReverse, tn, srv, fsrv, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if w := tpkConf(t, kh)["workers"]; w != float64(32) {
		t.Errorf("default workers %v, want 32", w)
	}
	if m := tpkConf(t, ir)["max_links"]; m != float64(tpkRevMaxLinks) {
		t.Errorf("max_links %v", m)
	}
	tn.Options = map[string]map[string]string{"tpk_rev": {"workers": "128"}}
	if _, kh, err = buildPlans(methodTPKReverse, tn, srv, fsrv, Settings{}); err != nil || tpkConf(t, kh)["workers"] != float64(128) {
		t.Errorf("a set value must be kept: %v %v", tpkConf(t, kh)["workers"], err)
	}
}

// The default congestion control of an emulated TP core outlives a boot and the base file's
// re-apply, and goes once no TP unit is left on the server.
func TestTPKDefaultCCFile(t *testing.T) {
	set := defaultCCSetup("cubic")
	if !strings.Contains(set, ">"+tpkCCFile) || !strings.Contains(set, "rm -f "+tpkCCOld) {
		t.Errorf("setup:\n%s", set)
	}
	for _, other := range []string{"zzz-tunnel-panel-base.conf", "zzz-tunnel-panel-optz.conf", "zzz-tunnel-panel-ports.conf"} {
		if filepath.Base(tpkCCFile) <= other {
			t.Errorf("%s is read before %s at boot", filepath.Base(tpkCCFile), other)
		}
	}
	if i, k := strings.Index(sysctlBBR, "zzz-tunnel-panel-base.conf >/dev/null"), strings.Index(sysctlBBR, "sysctl -q -p "+tpkCCFile); i < 0 || k < i {
		t.Error("the base file's re-apply must be followed by TP's own default")
	}
	td := teardownScript(&Tunnel{ID: "z1", Index: 2})
	if !strings.Contains(td, "rm -f "+tpkCCFile) || !strings.Contains(td, tpkBin+" ") {
		t.Errorf("teardown leaves the file:\n%s", td)
	}
	if defaultCCSetup("") != "" || defaultCCSetup("x;y") != "" {
		t.Error("no or odd cc must write nothing")
	}
}

// Only a side that runs the core under qemu gets the second look after its start.
func TestTPKEmulatedCheck(t *testing.T) {
	srv := &Server{ID: "ir", IPv4: "81.12.35.113", Arch: "x86_64"}
	arm := &Server{ID: "kh", IPv4: "159.195.238.75", Role: "foreign", Arch: "aarch64"}
	x86 := &Server{ID: "kh", IPv4: "57.128.183.71", Role: "foreign", Arch: "x86_64"}
	for _, m := range []*Method{methodTPK, methodTPKReverse} {
		tn := &Tunnel{ID: "t1", Name: "us", ServerID: "ir", ForeignID: "kh", Family: "v4", Ports: "443", Index: 5}
		ir, kh, err := buildPlans(m, tn, srv, arm, Settings{})
		if err != nil {
			t.Fatal(err)
		}
		if ir.Check != "" || !strings.Contains(kh.Check, `is-active "$UNIT"`) {
			t.Errorf("%s: ir check %q, emulated kh check %q", m.ID, ir.Check, kh.Check)
		}
		if _, kh, _ = buildPlans(m, tn, srv, x86, Settings{}); kh.Check != "" {
			t.Errorf("%s: a native side waits for nothing", m.ID)
		}
	}
}
