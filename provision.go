package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// probeArt is the tp-agent binary reused as the benchmark's path probe (see internal/probe).
// It lives apart from /usr/local/bin/tp-agent so a running agent is never overwritten.
var probeArt = Artifact{Name: "tp-probe", Asset: "tp-agent", Dest: "/usr/local/lib/tunnel-panel/tp-probe", Mode: 0o755}

// pushArtifacts uploads only the binaries whose sha256 on the host differs from the panel's
// copy, so switching methods doesn't resend megabytes that are already in place, while a
// newer binary on the panel (updated helper, new release) still replaces the old one.
func pushArtifacts(ctx context.Context, j *Job, label string, h Host, arts []Artifact) error {
	if len(arts) == 0 {
		return nil
	}
	// the CPU and what is installed now, in one round trip
	var check strings.Builder
	check.WriteString(archProbe + "\n")
	for _, art := range arts {
		fmt.Fprintf(&check, "sha256sum %s 2>/dev/null || true\n", shq(art.Dest))
	}
	out, err := h.Run(ctx, check.String(), nil)
	arch, found, archErr := parseArchProbe(out)
	have := map[string]string{} // dest -> sum on the host
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && len(f[0]) == 64 {
			have[f[1]] = f[0]
		}
	}
	if err != nil {
		return fmt.Errorf("detect arch: %w", err)
	}
	if !found {
		arch = "amd64" // no answer at all (an old fake host in tests): as before
	} else if archErr != nil {
		return archErr // a CPU the panel has no builds for: say so instead of pushing amd64
	}
	type item struct {
		art  Artifact
		data []byte
		sum  string
	}
	var items []item
	for _, art := range arts {
		data, err := ensureArtifact(ctx, j, art, arch)
		if err != nil && art.Asset == "backhaul_premium" && arch != "amd64" && premiumEmulatedInPlace(ctx, h, art) {
			// the amd64 core is already installed under emulation from an earlier apply: keep
			// it instead of retrying the (unreachable) vendor every time
			j.log("[%s] %s already installed (amd64 core under emulation, up to date)", label, art.Dest)
			continue
		}
		if err != nil && art.Asset == "tpk-agent" && arch != "amd64" {
			// TP's core exists for amd64 only: run it under qemu-x86_64 on this CPU
			if eerr := staticAmd64Emulated(ctx, j, label, h, art); eerr != nil {
				return fmt.Errorf("TP on this %s server: %v", arch, eerr)
			}
			continue
		}
		if err != nil && art.Asset == "backhaul_premium_v1" && arch != "arm64" {
			// the v1 core exists for arm64 only: run that static binary under qemu-aarch64
			if eerr := premiumV1Emulated(ctx, j, label, h, art); eerr != nil {
				return fmt.Errorf("Backhaul Premium v1 on this %s server: %v", arch, eerr)
			}
			continue
		}
		if err != nil && art.Asset == "backhaul_premium" && arch != "amd64" {
			// the vendor's arm64 download is v1.0.2, which can't talk to the v2 core: go
			// straight to the amd64 v2 core under emulation (or use the v1 method on both ends)
			j.log("[%s] no v2 Backhaul Premium core for %s — running the amd64 core under emulation", label, arch)
			if eerr := premiumEmulated(ctx, j, label, h, art); eerr != nil {
				return fmt.Errorf("%v; emulation fallback failed: %v", err, eerr)
			}
			continue
		}
		if err != nil && art.Asset != "" && vendorHelpers[art.Asset] != nil {
			// the panel has no copy and couldn't download one (ensureArtifact tried the vendor)
			j.log("[%s] %v — trying the vendor from the server itself", label, err)
			out, rerr := h.Run(ctx, vendorOnHostScript(art.Asset, arch, art.Dest), nil)
			if rerr == nil {
				j.log("[%s] %s", label, lastLine(out))
				continue // installed directly on the host
			}
			// last resort: the amd64 core under an x86-64 emulator on this host
			if art.Asset == "backhaul_premium" && arch != "amd64" {
				j.log("[%s] no %s core anywhere (%s) — running the amd64 core under emulation", label, arch, lastLine(out))
				if eerr := premiumEmulated(ctx, j, label, h, art); eerr == nil {
					continue
				} else {
					return fmt.Errorf("%v; emulation fallback failed: %v", err, eerr)
				}
			}
			return fmt.Errorf("%v; the server's own download failed too: %s", err, lastLine(out))
		}
		if err != nil {
			return err
		}
		s := sha256.Sum256(data)
		items = append(items, item{art, data, hex.EncodeToString(s[:])})
	}
	for _, it := range items {
		if have[it.art.Dest] == it.sum {
			j.log("[%s] %s already installed (up to date)", label, it.art.Dest)
			continue
		}
		verb := "install"
		if have[it.art.Dest] != "" {
			verb = "update"
		}
		j.log("[%s] %s %s (%s, %d KB)", label, verb, it.art.Dest, arch, len(it.data)/1024)
		if err := h.WriteFile(it.art.Dest, it.data, it.art.Mode); err != nil {
			return err
		}
	}
	return nil
}

// withTail attaches the last lines of a failed command's output to its error, so the
// UI shows *why* a deploy failed instead of only "Process exited with status 1".
func withTail(err error, out string) error {
	if err == nil {
		return nil
	}
	var keep []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "-- ") || strings.HasPrefix(l, "unit tp-") {
			continue
		}
		// journalctl prefix: "Oct 22 10:00:00 host proc[123]: msg" -> "msg"
		if i := strings.Index(l, "]: "); i > 0 && i < 80 {
			l = l[i+3:]
		}
		keep = append(keep, l)
	}
	if len(keep) > 3 {
		keep = keep[len(keep)-3:]
	}
	if len(keep) == 0 {
		return err
	}
	msg := strings.Join(keep, " | ")
	if strings.Contains(strings.ToLower(msg), "address already in use") {
		msg += " (a port this method needs is already taken on that server by another program or tunnel — `ss -lntup` shows which)"
	}
	return fmt.Errorf("%v — %s", err, msg)
}

// sideArtifacts lists every binary any method needs on one side (Iran or foreign),
// by building each method's plans for a throwaway tunnel.
func (a *App) sideArtifacts(iran bool) []Artifact {
	set := a.settings()
	ir := &Server{ID: "x", IPv4: "192.0.2.1", IPv6: "2001:db8::1"}
	kh := &Server{ID: "y", IPv4: "192.0.2.2", IPv6: "2001:db8::2"}
	seen := map[string]Artifact{probeArt.Dest: probeArt}
	for _, m := range methods {
		fam := m.Families[0]
		t := &Tunnel{ID: "prep", Family: fam, Ports: "443", Index: 250,
			Options: map[string]map[string]string{"spoof": {"spoof_ip": "192.0.2.9", "peer_spoof_ip": "192.0.2.10"}},
			Secrets: map[string]string{}}
		irP, khP, err := buildPlans(m, t, ir, kh, set)
		if err != nil {
			continue
		}
		p := khP
		if iran {
			p = irP
		}
		for _, art := range p.Artifacts {
			seen[art.Dest] = art
		}
	}
	var out []Artifact
	for _, art := range seen {
		out = append(out, art)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dest < out[j].Dest })
	return out
}

// prepScript installs the distro packages methods rely on, once, so a later method
// switch never waits on apt.
const prepScript = ipv6RAFix + aptFix + `pk=""
command -v swanctl >/dev/null 2>&1 || pk="$pk strongswan-swanctl charon-systemd libcharon-extra-plugins"
command -v swanctl >/dev/null 2>&1 && ! systemctl cat strongswan.service >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1 && pk="$pk charon-systemd"
` + pkgTail

// basePkgScript is prepScript without strongSwan (IPsec installs it on first use): what a
// server gets on first contact.
const basePkgScript = ipv6RAFix + aptFix + `pk=""
` + pkgTail

const pkgTail = `command -v ethtool >/dev/null 2>&1 || pk="$pk ethtool"
command -v iptables >/dev/null 2>&1 || pk="$pk iptables"
command -v openssl >/dev/null 2>&1 || pk="$pk openssl"
command -v ping >/dev/null 2>&1 || pk="$pk iputils-ping"
command -v conntrack >/dev/null 2>&1 || pk="$pk conntrack"
if [ -z "$pk" ]; then echo "packages: all present"; exit 0; fi
echo "installing:$pk"
if command -v apt-get >/dev/null 2>&1; then
  tp_apt_fix || true
  timeout 600 apt-get update -qq >/dev/null 2>&1 || true
  timeout 900 apt-get install -y -qq $pk >/dev/null 2>&1 || echo "WARNING: apt could not install some of:$pk"
elif command -v dnf >/dev/null 2>&1; then
  timeout 900 dnf install -y strongswan ethtool iptables openssl iputils conntrack-tools >/dev/null 2>&1 || echo "WARNING: dnf install failed"
fi
command -v swanctl >/dev/null 2>&1 && echo "strongSwan: ok" || echo "strongSwan: missing (IPsec will install it on first use)"
`

// Prepare pre-installs every method's binaries and packages on a server (srv == nil:
// this panel host), so switching methods later only writes configs and restarts a unit.
func (a *App) Prepare(srv *Server) (*Job, error) {
	key, name := "prep:local", "this panel host"
	if srv != nil {
		key, name = "prep:"+srv.ID, srv.Name
	}
	j, err := a.jobs.start(key, "prepare")
	if err != nil {
		return nil, err
	}
	go func() {
		defer a.jobs.done(j)
		ctx, cancel := j.context(30 * time.Minute)
		defer cancel()
		var h Host = LocalHost{}
		label, iran := "KH", false
		if srv != nil {
			hh, path, err := a.reach(ctx, srv, j)
			if err != nil {
				j.log("ERROR: cannot reach %s: %v", name, err)
				j.finish("error")
				return
			}
			j.log("%s reachable via %s", name, path)
			h, iran = hh, srv.Role != "foreign"
			if iran {
				label = "IR"
			}
		}
		j.log("preparing %s: binaries for every method + packages", name)
		failed := 0
		for _, art := range a.sideArtifacts(iran) {
			if err := pushArtifacts(ctx, j, label, h, []Artifact{art}); err != nil {
				failed++
				j.log("[%s] WARNING: %s: %v", label, art.Dest, err)
			}
		}
		out, _ := h.Run(ctx, prepScript, nil)
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if l != "" {
				j.log("[%s] %s", label, l)
			}
		}
		a.ensureAbuseGuard(ctx, srv, h, j) // foreign side only: blocks what brings providers' abuse notices
		a.ensureDNSPin(ctx, srv, h, j)     // foreign side, the admin's: a DNS-leak test shows one resolver, the server itself
		if srv != nil {
			a.ensureKBufGuard(ctx, srv, h, j) // both sides: TCP buffers kept inside a safe share of RAM
			a.ensurePanelKey(ctx, srv, h, j) // the panel's own SSH key (admin servers only)
			_ = a.store.Update(func(st *State) error {
				if x := a.store.serverLocked(st, srv.ID); x != nil {
					x.Provisioned = time.Now().Unix()
				}
				return nil
			})
		}
		if failed > 0 {
			j.log("DONE — %s prepared, %d binaries unavailable (see warnings; those methods fetch on first use)", name, failed)
		} else {
			j.log("DONE — %s prepared; switching methods will no longer re-upload binaries", name)
		}
		j.finish("ok")
	}()
	return j, nil
}

// premiumEmulated installs the amd64 Backhaul Premium core on a non-amd64 host behind a
// wrapper at art.Dest that runs it under box64 (preferred: syscalls go straight to the
// kernel, and ipx's packet socket works) or qemu-user (installed if needed), with Go's async
// preemption off (its SIGURG signals crashed the core at random under box64). The core is dynamically linked against x86-64
// glibc, so the panel's own x86-64 loader and libc go along as a small sysroot.
// qemu-user can't set packet-socket options, so Premium's ipx raw mode needs box64.
func premiumEmulated(ctx context.Context, j *Job, label string, h Host, art Artifact) error {
	core, err := ensureHelper(ctx, jobLogf(j), "backhaul_premium", "amd64")
	if err != nil {
		return fmt.Errorf("the amd64 core isn't on the panel either: %w", err)
	}
	dir := filepath.Dir(art.Dest)
	blobs := []blob{{art.Dest + ".amd64", core, 0o755}}
	if runtime.GOARCH == "amd64" {
		for _, l := range []struct{ dst, src string }{
			{"lib64/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"},
			{"lib/x86_64-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"},
		} {
			b, err := os.ReadFile(l.src)
			if err != nil {
				return fmt.Errorf("x86-64 runtime %s missing on the panel: %w", l.src, err)
			}
			blobs = append(blobs, blob{dir + "/x86root/" + l.dst, b, 0o755})
		}
	}
	wrapper := fmt.Sprintf(`#!/bin/sh
# No native core for this CPU: run the amd64 Backhaul Premium core under emulation (box64 first, no async preemption).
D=%[1]s
# Go's async preemption signals (SIGURG) crash the core at random under box64
export GODEBUG=asyncpreemptoff=1
if command -v box64 >/dev/null 2>&1; then
  BOX64_LD_LIBRARY_PATH=$D/x86root/lib/x86_64-linux-gnu BOX64_LOG=0 exec box64 $D/%[2]s.amd64 "$@"
fi
Q=$(command -v qemu-x86_64-static || command -v qemu-x86_64)
[ -n "$Q" ] || { echo "no x86-64 emulator: apt install qemu-user-static (or box64)"; exit 1; }
exec "$Q" -L $D/x86root $D/%[2]s.amd64 "$@"
`, shq(dir), filepath.Base(art.Dest))
	blobs = append(blobs, blob{art.Dest, []byte(wrapper), 0o755})
	out, err := h.Run(ctx, `if command -v box64 >/dev/null 2>&1; then echo "emulator: box64"; exit 0; fi
if ! command -v qemu-x86_64-static >/dev/null 2>&1 && ! command -v qemu-x86_64 >/dev/null 2>&1; then
  (apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq qemu-user-static >/dev/null 2>&1) || apt-get install -y -qq qemu-user >/dev/null 2>&1 || dnf install -y qemu-user-static >/dev/null 2>&1 || true
fi
if command -v qemu-x86_64-static >/dev/null 2>&1 || command -v qemu-x86_64 >/dev/null 2>&1; then echo "emulator: qemu-user"; else echo "could not install qemu-user-static"; exit 1; fi`, nil)
	if err != nil {
		return fmt.Errorf("%s", lastLine(out))
	}
	emu := strings.TrimPrefix(lastLine(out), "emulator: ")
	if err := pushBlobs(ctx, j, label, h, blobs); err != nil {
		return err
	}
	j.log("[%s] Backhaul Premium runs under %s on this %s server (expect more CPU use than native)", label, emu, "non-amd64")
	if emu == "qemu-user" {
		j.log("[%s] note: under qemu-user Premium's ipx mode can't open its packet socket; the setup installs box64 for ipx", label)
	}
	return nil
}

// premiumEmulatedInPlace reports whether the host already runs the panel's current amd64
// Premium core through the emulation wrapper.
func premiumEmulatedInPlace(ctx context.Context, h Host, art Artifact) bool {
	core, err := helperBytes("backhaul_premium", "amd64")
	if err != nil {
		return false
	}
	sum := sha256.Sum256(core)
	out, _ := h.Run(ctx, fmt.Sprintf("sha256sum %s.amd64 2>/dev/null; grep -q 'under emulation (box64 first, no async preemption)' %s 2>/dev/null && echo wrapper-ok", shq(art.Dest), shq(art.Dest)), nil)
	return strings.Contains(out, hex.EncodeToString(sum[:])) && strings.Contains(out, "wrapper-ok")
}

// premiumV1Emulated installs the arm64 Premium v1 core on a non-arm64 host behind a
// wrapper that runs it under qemu-aarch64 (the binary is static: no sysroot needed).
func premiumV1Emulated(ctx context.Context, j *Job, label string, h Host, art Artifact) error {
	core, err := helperBytes("backhaul_premium_v1", "arm64")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(core)
	out, _ := h.Run(ctx, fmt.Sprintf("sha256sum %s.arm64 2>/dev/null; grep -q qemu-aarch64 %s 2>/dev/null && echo wrapper-ok", shq(art.Dest), shq(art.Dest)), nil)
	if strings.Contains(out, hex.EncodeToString(sum[:])) && strings.Contains(out, "wrapper-ok") {
		j.log("[%s] %s already installed (arm64 v1 core under qemu-aarch64, up to date)", label, art.Dest)
		return nil
	}
	out, err = h.Run(ctx, `if ! command -v qemu-aarch64-static >/dev/null 2>&1 && ! command -v qemu-aarch64 >/dev/null 2>&1; then
  (apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq qemu-user-static >/dev/null 2>&1) || apt-get install -y -qq qemu-user >/dev/null 2>&1 || dnf install -y qemu-user-static >/dev/null 2>&1 || true
fi
command -v qemu-aarch64-static >/dev/null 2>&1 || command -v qemu-aarch64 >/dev/null 2>&1 || { echo "could not install qemu-user-static (qemu-aarch64)"; exit 1; }`, nil)
	if err != nil {
		return fmt.Errorf("%s", lastLine(out))
	}
	wrapper := fmt.Sprintf(`#!/bin/sh
# Backhaul Premium v1 exists for arm64 only: run it under qemu-aarch64 on this CPU.
Q=$(command -v qemu-aarch64-static || command -v qemu-aarch64)
[ -n "$Q" ] || { echo "no arm64 emulator: apt install qemu-user-static"; exit 1; }
exec "$Q" %[1]s.arm64 "$@"
`, shq(art.Dest))
	if err := pushBlobs(ctx, j, label, h, []blob{{art.Dest + ".arm64", core, 0o755}, {art.Dest, []byte(wrapper), 0o755}}); err != nil {
		return err
	}
	j.log("[%s] Backhaul Premium v1 runs under qemu-aarch64 on this server (expect more CPU use than native)", label)
	return nil
}

// staticAmd64Emulated installs a static amd64 helper (no libc: TP's Go core) on another
// CPU behind a wrapper that runs it under qemu-x86_64. On arm64 the wrapper prefers a
// pinned qemu 10 next to the core (qemuNewScript) over the distro's qemu-user.
func staticAmd64Emulated(ctx context.Context, j *Job, label string, h Host, art Artifact) error {
	core, err := ensureHelper(ctx, jobLogf(j), art.Asset, "amd64")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(core)
	qemu := path.Dir(art.Dest) + "/qemu-x86_64"
	out, _ := h.Run(ctx, fmt.Sprintf(`sha256sum %[1]s.amd64 2>/dev/null; grep -q %[2]s %[1]s 2>/dev/null && echo wrapper-ok
[ "$(uname -m)" != aarch64 ] || [ "$(sha256sum < %[3]s 2>/dev/null | cut -d' ' -f1)" = %[4]s ] && echo qemu-ok`, shq(art.Dest), qemuNew.Mark, shq(qemu), qemuNew.BinSHA), nil)
	if strings.Contains(out, hex.EncodeToString(sum[:])) && strings.Contains(out, "wrapper-ok") && strings.Contains(out, "qemu-ok") {
		j.log("[%s] %s already installed (amd64 core under qemu-x86_64, up to date)", label, art.Dest)
		return nil
	}
	// the pinned qemu 10 first: it needs only curl, and it is the emulator the wrapper
	// prefers. A server whose package manager is broken (or has no qemu-user package)
	// used to be refused here before qemu 10 was even tried.
	out, _ = h.Run(ctx, qemuNewScript(qemu), nil)
	if l := lastLine(out); l != "" {
		j.log("[%s] %s", label, l)
	}
	out, err = h.Run(ctx, staticEmuCheck(qemu), nil)
	if err != nil {
		return fmt.Errorf("%s", lastLine(out))
	}
	if err := pushBlobs(ctx, j, label, h, []blob{{art.Dest + ".amd64", core, 0o755}, {art.Dest, []byte(qemuWrapper(art.Dest, art.Asset)), 0o755}}); err != nil {
		return err
	}
	j.log("[%s] %s runs under qemu-x86_64 on this server (expect more CPU use than native)", label, art.Asset)
	return nil
}

// staticEmuCheck makes sure some x86-64 emulator exists on the host: the pinned one at
// qemu (qemuNewScript ran just before), else the distro's qemu-user, installed when
// missing. Only a server with neither fails.
func staticEmuCheck(qemu string) string {
	return `[ -x ` + shq(qemu) + ` ] && exit 0
if ! command -v qemu-x86_64-static >/dev/null 2>&1 && ! command -v qemu-x86_64 >/dev/null 2>&1; then
  (apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq qemu-user-static >/dev/null 2>&1) || apt-get install -y -qq qemu-user >/dev/null 2>&1 || dnf install -y qemu-user-static >/dev/null 2>&1 || true
fi
command -v qemu-x86_64-static >/dev/null 2>&1 || command -v qemu-x86_64 >/dev/null 2>&1 || { echo "could not install an x86-64 emulator (qemu 10 download and qemu-user-static both failed)"; exit 1; }`
}

// qemuNew is the x86-64 emulator the panel installs for TP's core on arm64 hosts: Debian
// 13's qemu-user 10.0.13 (static-pie), checked by the .deb's and the binary's sha256.
// Ubuntu 22.04's qemu-user-static 6.2 corrupts the Go core's memory: seen live 2026-11-13
// on nl (arm64), tpk-agent crashed every ~6-11 min (127 times in 24 h) with nil pointers
// in net.Dial, "found pointer to free object" and "send on synctest channel from outside
// bubble", once came back without reconnecting, and couldn't set TCP_CONGESTION (bbr).
// GODEBUG=asyncpreemptoff=1 didn't change that; box64 can't run a static Go binary at
// all ("morestack on g0"). Under qemu 10 the same core ran without a crash. When the
// download fails the wrapper falls back to the distro's qemu, as before.
var qemuNew = struct {
	Mark, Deb, DebSHA, BinSHA string
	URLs                      []string
}{
	Mark:   "qemu10",
	Deb:    "pool/main/q/qemu/qemu-user_10.0.13+ds-0+deb13u1_arm64.deb",
	DebSHA: "c73711af02b97cd5e2667e735d9c06890c57165517110ca4e646c95a7083158d",
	BinSHA: "9af86352fd463ad9ec25bdd6a4b891ac6b6a7f3d46a7db3da6f23e2c09094a59",
	URLs: []string{
		"https://deb.debian.org/debian/",
		"http://ftp.debian.org/debian/",
		"https://snapshot.debian.org/archive/debian/20261101T000000Z/", // after Debian drops this version
	},
}

// qemuNewScript installs qemuNew's qemu-x86_64 at dest on an arm64 host (a no-op
// elsewhere, or when it is already there). It never fails the apply: its last line says
// what happened. A host that couldn't download it isn't asked again for 6 h.
func qemuNewScript(dest string) string {
	var us []string
	for _, u := range qemuNew.URLs {
		us = append(us, shq(u+qemuNew.Deb))
	}
	return fmt.Sprintf(`Q=%[1]s; W=%[2]s; MK="$Q.unreachable"
[ "$(uname -m)" = aarch64 ] || exit 0
[ "$(sha256sum < "$Q" 2>/dev/null | cut -d' ' -f1)" = "$W" ] && { echo "qemu 10 (x86-64 emulator) already installed"; exit 0; }
if [ -f "$MK" ] && [ $(( $(date +%%s) - $(stat -c %%Y "$MK") )) -lt 21600 ]; then echo "WARNING: qemu 10 couldn't be downloaded recently — TP's core runs under the distro's qemu"; exit 0; fi
T=$(mktemp -d); trap 'rm -rf $T' EXIT; cd $T
for u in %[3]s; do curl -fsSL --max-time 180 -o q.deb "$u" && [ "$(sha256sum < q.deb | cut -d' ' -f1)" = %[4]s ] && break; rm -f q.deb; done
[ -s q.deb ] || { mkdir -p "$(dirname "$Q")"; touch "$MK"; echo "WARNING: qemu 10 couldn't be downloaded from Debian — TP's core runs under the distro's qemu (it crashes Go programs)"; exit 0; }
if command -v dpkg-deb >/dev/null 2>&1; then dpkg-deb --fsys-tarfile q.deb | tar -xf - ./usr/bin/qemu-x86_64; else ar x q.deb data.tar.xz && tar -xJf data.tar.xz ./usr/bin/qemu-x86_64; fi 2>/dev/null
[ "$(sha256sum < usr/bin/qemu-x86_64 2>/dev/null | cut -d' ' -f1)" = "$W" ] || { echo "WARNING: the qemu 10 package didn't hold the expected binary — kept the distro's qemu"; exit 0; }
mkdir -p "$(dirname "$Q")" && install -m0755 usr/bin/qemu-x86_64 "$Q.new" && mv -f "$Q.new" "$Q" && rm -f "$MK" && echo "installed qemu 10 (x86-64 emulator) for TP's core"
`, shq(dest), qemuNew.BinSHA, strings.Join(us, " "), qemuNew.DebSHA)
}

// qemuWrapper runs the static amd64 program dest.amd64 under the pinned qemu 10 next to
// it when there is one, else under the distro's qemu-x86_64.
// Without any emulator it waits 30 s before
// failing: the unit restarts 3 s after every exit, and each round ran the path's firewall
// scripts again for nothing.
func qemuWrapper(dest, asset string) string {
	return fmt.Sprintf(`#!/bin/sh
# %[2]s exists for amd64 only: run it under qemu-x86_64 on this CPU.
# %[3]s: the panel's qemu 10 first (the distro's qemu 6.x corrupts Go programs' memory).
Q=%[4]s
[ -x "$Q" ] || Q=$(command -v qemu-x86_64-static || command -v qemu-x86_64)
[ -n "$Q" ] || { echo "no x86-64 emulator: apt install qemu-user-static"; sleep 30; exit 1; }
exec "$Q" %[1]s.amd64 "$@"
`, shq(dest), asset, qemuNew.Mark, shq(path.Dir(dest)+"/qemu-x86_64"))
}

type blob struct {
	dest string
	data []byte
	mode os.FileMode
}

// pushBlobs writes files whose sha256 on the host differs (same idea as pushArtifacts).
func pushBlobs(ctx context.Context, j *Job, label string, h Host, bs []blob) error {
	var check strings.Builder
	for _, b := range bs {
		fmt.Fprintf(&check, "sha256sum %s 2>/dev/null || true\n", shq(b.dest))
	}
	out, _ := h.Run(ctx, check.String(), nil)
	have := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && len(f[0]) == 64 {
			have[f[1]] = f[0]
		}
	}
	for _, b := range bs {
		s := sha256.Sum256(b.data)
		if have[b.dest] == hex.EncodeToString(s[:]) {
			continue
		}
		j.log("[%s] install %s (%d KB)", label, b.dest, len(b.data)/1024)
		if err := h.WriteFile(b.dest, b.data, b.mode); err != nil {
			return err
		}
	}
	return nil
}
