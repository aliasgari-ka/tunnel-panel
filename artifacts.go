package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Artifact is a binary the foreign (panel) server fetches once and then uploads to a host.
// Iran servers frequently cannot reach GitHub, so nothing is downloaded on the Iran side.
type Artifact struct {
	Name  string // cache key, e.g. "backhaul-v0.7.2"
	Fetch string // bash run on the panel host with $ARCH and $OUT set; must write the binary to $OUT
	Asset string // alternatively: an embedded/uploaded helper "<name>-<arch>" (no fetch)
	Dest  string
	Mode  os.FileMode
}

var cacheDir = "/var/cache/tunnel-panel" // var: tests use a temp dir

var fetchMu sync.Mutex

// archProbe prints "TP-ARCH <uname -m> <byte order>": the byte order is 1 on a
// little-endian CPU and 256 on a big-endian one (mips and mips64 report the same uname -m
// either way). Empty when od is missing.
const archProbe = `echo "TP-ARCH $(uname -m) $(printf '\001\000' | od -An -tu2 2>/dev/null | tr -d ' ')"`

// helperArches are the CPUs the panel ships its own helpers (tp-agent, the independent relay
// core) for, in build.sh's names. arm is ARMv7 (GOARM=7), armv5 runs on ARMv5 and ARMv6
// (GOARM=5), 386 runs on any x86 (GO386=softfloat), mips* are soft-float.
var helperArches = []string{"amd64", "arm64", "386", "arm", "armv5", "mips", "mipsle", "mips64", "mips64le", "riscv64", "ppc64le", "s390x", "loong64"}

// archFromUname maps `uname -m` (and archProbe's byte order) to a helper arch, or says why it
// can't.
func archFromUname(machine, order string) (string, error) {
	machine = strings.ToLower(strings.TrimSpace(machine))
	order = strings.TrimSpace(order)
	endian := func(be, le string) (string, error) {
		switch order {
		case "1":
			return le, nil
		case "256":
			return be, nil
		}
		return "", fmt.Errorf("server CPU %q: could not tell its byte order (is od installed?)", machine)
	}
	switch {
	case machine == "x86_64" || machine == "amd64" || machine == "x64":
		return "amd64", nil
	case machine == "aarch64" || machine == "arm64" || machine == "armv8" || machine == "armv8-a":
		return "arm64", nil
	case machine == "i386" || machine == "i486" || machine == "i586" || machine == "i686" || machine == "x86" || machine == "i86pc":
		return "386", nil
	case strings.HasPrefix(machine, "armv7") || machine == "armv8l" || machine == "armhf" || machine == "arm":
		return "arm", nil
	case strings.HasPrefix(machine, "armv5") || strings.HasPrefix(machine, "armv6"):
		return "armv5", nil
	case machine == "mips" || machine == "mipsel" || machine == "mipsle":
		if machine != "mips" {
			return "mipsle", nil
		}
		return endian("mips", "mipsle")
	case machine == "mips64" || machine == "mips64el" || machine == "mips64le":
		if machine != "mips64" {
			return "mips64le", nil
		}
		return endian("mips64", "mips64le")
	case machine == "riscv64":
		return "riscv64", nil
	case machine == "ppc64le":
		return "ppc64le", nil
	case machine == "s390x":
		return "s390x", nil
	case machine == "loongarch64" || machine == "loong64":
		return "loong64", nil
	case machine == "":
		return "", fmt.Errorf("could not read the server's CPU type (uname -m)")
	}
	return "", fmt.Errorf("server CPU %q is not supported: the panel has builds for x86_64, i686, aarch64, armv5-armv7, mips/mipsel, mips64/mips64el, riscv64, ppc64le, s390x and loongarch64", machine)
}

// archShell sets $A to the helper arch the way archFromUname does, in shell (the agent
// install script runs before the panel can ask anything); an unknown CPU stops it.
const archShell = `tp_m=$(uname -m); tp_o=$(printf '\001\000' | od -An -tu2 2>/dev/null | tr -d ' ')
case "$tp_m" in
  x86_64|amd64|x64) A=amd64 ;;
  aarch64|arm64|armv8|armv8-a) A=arm64 ;;
  i386|i486|i586|i686|x86|i86pc) A=386 ;;
  armv7*|armv8l|armhf|arm) A=arm ;;
  armv5*|armv6*) A=armv5 ;;
  mipsel|mipsle) A=mipsle ;;
  mips) if [ "$tp_o" = 1 ]; then A=mipsle; elif [ "$tp_o" = 256 ]; then A=mips; else echo "could not tell this CPU's byte order (install od)"; exit 1; fi ;;
  mips64el|mips64le) A=mips64le ;;
  mips64) if [ "$tp_o" = 1 ]; then A=mips64le; elif [ "$tp_o" = 256 ]; then A=mips64; else echo "could not tell this CPU's byte order (install od)"; exit 1; fi ;;
  riscv64) A=riscv64 ;;
  ppc64le) A=ppc64le ;;
  s390x) A=s390x ;;
  loongarch64|loong64) A=loong64 ;;
  *) echo "this server's CPU ($tp_m) is not supported by tp-agent"; exit 1 ;;
esac`

// goArch maps `uname -m` output to release-asset arch names; a CPU it doesn't know is
// amd64 (the callers that need a clear error use archFromUname).
func goArch(uname string) string {
	a, err := archFromUname(uname, "1")
	if err != nil {
		return "amd64"
	}
	return a
}

// parseArchProbe reads archProbe's line out of out: found is false when there is none.
func parseArchProbe(out string) (arch string, found bool, err error) {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 1 && f[0] == "TP-ARCH" {
			machine, order := "", ""
			if len(f) >= 2 {
				machine = f[1]
			}
			if len(f) >= 3 {
				order = f[2]
			}
			a, err := archFromUname(machine, order)
			return a, true, err
		}
	}
	return "", false, nil
}

func hostArch(ctx context.Context, h Host) (string, error) {
	out, err := h.Run(ctx, archProbe, nil)
	if err != nil {
		return "", err
	}
	a, found, err := parseArchProbe(out)
	if !found {
		return "", fmt.Errorf("could not read the server's CPU type")
	}
	return a, err
}

// ensureArtifact returns the bytes for an artifact built for arch, fetching into the cache if needed.
func ensureArtifact(ctx context.Context, j *Job, a Artifact, arch string) ([]byte, error) {
	if a.Asset != "" {
		return ensureHelper(ctx, jobLogf(j), a.Asset, arch)
	}
	fetchMu.Lock()
	defer fetchMu.Unlock()
	out := filepath.Join(cacheDir, a.Name+"-"+arch)
	cached, cerr := os.ReadFile(out)
	fresh := true
	if st, err := os.Stat(out); err == nil && strings.Contains(a.Name, "latest") && time.Since(st.ModTime()) > 7*24*time.Hour {
		fresh = false // "latest" pins are re-resolved weekly so new upstream releases arrive
	}
	if cerr == nil && len(cached) > 0 && fresh {
		return cached, nil
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}
	j.log("[KH] fetching %s for %s", a.Name, arch)
	// set -e: a failed checksum or download must stop the script before anything is installed
	script := fmt.Sprintf("set -e\nARCH=%s\nOUT=%s\nTMP=$(mktemp -d)\ntrap 'rm -rf $TMP' EXIT\ncd $TMP\n%s\n", arch, shq(out+".part"), a.Fetch)
	if _, err := (LocalHost{}).Run(ctx, script, func(l string) { j.log("[KH] %s", l) }); err != nil {
		if len(cached) > 0 {
			j.log("[KH] refresh of %s failed, keeping the cached copy", a.Name)
			_ = os.Chtimes(out, time.Now(), time.Now())
			return cached, nil
		}
		return nil, fmt.Errorf("fetch %s: %w", a.Name, err)
	}
	if err := os.Rename(out+".part", out); err != nil {
		return nil, fmt.Errorf("fetch %s produced no file", a.Name)
	}
	return os.ReadFile(out)
}

// helperBytes loads a helper binary: an uploaded one in the data dir wins over the embedded one.
func helperBytes(name, arch string) ([]byte, error) {
	file := name + "-" + arch
	for _, get := range []func() ([]byte, error){
		func() ([]byte, error) { return os.ReadFile(filepath.Join(helpersDir(), file)) },
		func() ([]byte, error) { return assetBytes(file) },
		// the less common CPUs' builds are embedded gzipped (build.sh): ~60 % smaller
		func() ([]byte, error) { return gunzipAsset(file + ".gz") },
	} {
		if b, err := get(); err == nil && len(b) > 0 {
			// a v1.x Premium core (old [server]/[client] format) can't run the v2 method
			if name == "backhaul_premium" && !bytes.Contains(b, []byte("anytls")) {
				return nil, fmt.Errorf("%s is a Backhaul Premium v1.x core (it can't talk to v2)", file)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("helper %s is not available for %s", name, arch)
}

// gunzipAsset reads an embedded gzipped helper.
func gunzipAsset(name string) ([]byte, error) {
	b, err := assetBytes(name)
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("no %s", name)
	}
	return gunzipBytes(b)
}

func gunzipBytes(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, 256<<20))
}

// jobLogf logs into j (nil-safe).
func jobLogf(j *Job) func(string, ...any) {
	if j == nil {
		return func(string, ...any) {}
	}
	return func(f string, a ...any) { j.log("[helpers] "+f, a...) }
}

var dataDir = "/etc/tunnel-panel"

func helpersDir() string { return filepath.Join(dataDir, "helpers") }

func ghURL(set Settings, url string) string { return set.GitHubProxy + url }

// ---- artifacts used by the methods ----

// backhaul v0.7.2 is a fixed release, so its archives are pinned: a download prefix
// (GitHubProxy) or a tampered mirror can't hand every server a different root binary
const (
	backhaulSHA256amd64 = "57bf95c2eabeddb1152d2e94ac42f4310883ce0fb909ee2a57bd53503b2dabbc"
	backhaulSHA256arm64 = "9a424c97ff16fc3f682e8314c418790d2b5bf3136e008edbb6cd402ea00999f6"
)

func artBackhaul(set Settings) Artifact {
	return Artifact{Name: "backhaul-v0.7.2", Dest: "/opt/backhaul/backhaul", Mode: 0o755, Fetch: fmt.Sprintf(`
curl -fL --retry 3 -o bh.tgz "%s"
case "$ARCH" in amd64) want=%s ;; arm64) want=%s ;; *) echo "no pinned checksum for $ARCH"; exit 1 ;; esac
echo "$want  bh.tgz" | sha256sum -c - || { echo "backhaul archive checksum mismatch — refusing to install it"; exit 1; }
tar -xzf bh.tgz backhaul
install -m0755 backhaul "$OUT"`, ghURL(set, "https://github.com/Musixal/Backhaul/releases/download/v0.7.2/backhaul_linux_${ARCH}.tar.gz"), backhaulSHA256amd64, backhaulSHA256arm64)}
}

// frpDefault is the FRP release used when Settings leave the version blank. It is pinned
// (not "latest") so both ends of a tunnel always run the same build: frps and frpc were
// cached and refreshed separately, so an Iran frps and a foreign frpc could sit on two
// different releases for a week. Settings can still name another release; that one is
// checked against its own release's checksum list.
const frpDefault = "0.72.0"

var frpSHA256 = map[string]string{ // archive sha256 of frpDefault, from the GitHub release
	"amd64": "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
	"arm64": "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
}

func artFRP(set Settings, bin string) Artifact {
	ver := strings.TrimPrefix(strings.TrimSpace(set.FRPVersion), "v")
	if ver == "" || ver == frpDefault {
		return Artifact{Name: "frp-" + bin + "-" + frpDefault, Dest: "/opt/frp/" + bin, Mode: 0o755, Fetch: fmt.Sprintf(`
f="frp_%[1]s_linux_${ARCH}.tar.gz"
case "$ARCH" in amd64) want=%[2]s ;; arm64) want=%[3]s ;; *) echo "no pinned frp checksum for $ARCH"; exit 1 ;; esac
curl -fL --retry 3 -o frp.tgz "%[4]shttps://github.com/fatedier/frp/releases/download/v%[1]s/$f"
echo "$want  frp.tgz" | sha256sum -c - || { echo "frp archive checksum mismatch — refusing to install it"; exit 1; }
tar -xzf frp.tgz --strip-components=1
install -m0755 %[5]s "$OUT"`, frpDefault, frpSHA256["amd64"], frpSHA256["arm64"], set.GitHubProxy, bin)}
	}
	return Artifact{Name: "frp-" + bin + "-" + ver, Dest: "/opt/frp/" + bin, Mode: 0o755, Fetch: fmt.Sprintf(`
VER=%s
case "$VER" in ''|*[!0-9.]*) echo "bad frp version '$VER'; fix it in Settings"; exit 1 ;; esac
f="frp_${VER}_linux_${ARCH}.tar.gz"
curl -fL --retry 3 -o frp.tgz "%shttps://github.com/fatedier/frp/releases/download/v${VER}/$f"
# the release's own checksum list, straight from github.com (not through the download
# prefix, which could otherwise swap both files)
curl -fsSL --retry 3 -o sums "https://github.com/fatedier/frp/releases/download/v${VER}/frp_sha256_checksums.txt" || curl -fsSL --retry 3 -o sums "%shttps://github.com/fatedier/frp/releases/download/v${VER}/frp_sha256_checksums.txt"
grep " $f\$" sums | head -1 | sed "s# .*#  frp.tgz#" | sha256sum -c - || { echo "frp archive checksum mismatch — refusing to install it"; exit 1; }
tar -xzf frp.tgz --strip-components=1
install -m0755 %s "$OUT"`, shq(ver), set.GitHubProxy, set.GitHubProxy, bin)}
}

// BackPack is pinned for the same reason as FRP (the two ends of a tunnel must not drift
// onto different releases), with the archive checksums of the release itself.
const backpackVersion = "v1.8.5"

var backpackSHA256 = map[string]string{
	"amd64": "e80c4da9bdcece9e7a82305e572fdfde9a395a68a985fdd835c1af8ff248b395",
	"arm64": "9d9eaa951f8bd3f7b786be94916517c4ec900af0eeaac893b89d03d9867643f4",
}

func artBackpack(set Settings) Artifact {
	return Artifact{Name: "backpack-" + backpackVersion, Dest: "/usr/local/bin/backpack", Mode: 0o755, Fetch: fmt.Sprintf(`
case "$ARCH" in amd64) want=%s ;; arm64) want=%s ;; *) echo "no pinned BackPack checksum for $ARCH"; exit 1 ;; esac
curl -fL --retry 3 -o bp.tgz "%shttps://github.com/AminMGMT/BackPack/releases/download/%s/backpack_linux_${ARCH}.tar.gz"
echo "$want  bp.tgz" | sha256sum -c - || { echo "BackPack archive checksum mismatch — refusing to install it"; exit 1; }
tar -xzf bp.tgz backpack
install -m0755 backpack "$OUT"`, backpackSHA256["amd64"], backpackSHA256["arm64"], set.GitHubProxy, backpackVersion)}
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
