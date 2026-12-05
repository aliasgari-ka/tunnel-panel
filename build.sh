#!/usr/bin/env bash
# Build the tunnel-panel binary with its embedded helpers.
# Produces dist/tunnel-panel-<arch> for the arch(es) you pass (default: host arch).
set -euo pipefail
cd "$(dirname "$0")"

ARCHES="${*:-$(go env GOARCH)}"
VERSION="${TP_VERSION:-$(git rev-parse --short HEAD 2>/dev/null || echo dev)-$(date -u +%Y%m%d)}"
mkdir -p assets dist

# The panel's own helpers (tp-agent, the independent relay core) for every CPU artifacts.go's
# helperArches names: amd64 and arm64 embedded as they are, the rest gzipped (artifacts.go
# gunzips them when a server needs one). All static (CGO off), no CPU-specific features:
# arm = ARMv7, armv5 = ARMv5/ARMv6, 386 without SSE2, mips* soft-float.
HELPER_ARCHES="amd64 arm64 386 arm armv5 mips mipsle mips64 mips64le riscv64 ppc64le s390x loong64"
goenv() { # helper arch -> GOARCH and its variant
  case "$1" in
    arm) echo "GOARCH=arm GOARM=7" ;;
    armv5) echo "GOARCH=arm GOARM=5" ;;
    386) echo "GOARCH=386 GO386=softfloat" ;;
    mips|mipsle) echo "GOARCH=$1 GOMIPS=softfloat" ;;
    mips64|mips64le) echo "GOARCH=$1 GOMIPS64=softfloat" ;;
    *) echo "GOARCH=$1" ;;
  esac
}
rm -f assets/tp-agent-* assets/backhaul-independent-*
for a in $HELPER_ARCHES; do
  echo "==> building tp-agent and the independent relay core for $a ($(goenv "$a"))"
  env CGO_ENABLED=0 GOOS=linux $(goenv "$a") go build -trimpath -buildvcs=false -ldflags "-s -w" -o "assets/tp-agent-$a" ./cmd/tp-agent
  (cd backhaul-independent && env CGO_ENABLED=0 GOOS=linux $(goenv "$a") go build -mod=vendor -trimpath -buildvcs=false -ldflags "-s -w" -o "../assets/backhaul-independent-$a" .)
  case "$a" in amd64|arm64) ;; *) gzip -9 -n -f "assets/tp-agent-$a" "assets/backhaul-independent-$a" ;; esac
done

echo "==> compiling golden-gre-relay (amd64, arm64)"
if command -v gcc >/dev/null 2>&1; then
  gcc -O2 -w -pthread -static -o assets/golden-gre-relay-amd64 \
    third_party/golden-gre/golden-gre-relay.c third_party/golden-gre/monocypher.c || \
  gcc -O2 -w -pthread -o assets/golden-gre-relay-amd64 \
    third_party/golden-gre/golden-gre-relay.c third_party/golden-gre/monocypher.c
else
  echo "   gcc not found — the Golden-GRE method will be unavailable until you add assets/golden-gre-relay-amd64"
  : > assets/golden-gre-relay-amd64   # keep go:embed happy
fi

# arm64: cross-compile (apt install gcc-aarch64-linux-gnu), or natively on an arm64 host
CC_ARM=""
if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then CC_ARM=aarch64-linux-gnu-gcc
elif [ "$(uname -m)" = aarch64 ] && command -v gcc >/dev/null 2>&1; then CC_ARM=gcc
elif command -v zig >/dev/null 2>&1; then CC_ARM="zig cc -target aarch64-linux-musl"; fi
if [ -n "$CC_ARM" ]; then
  echo "   arm64 compiler: $CC_ARM"
  $CC_ARM -O2 -w -pthread -static -o assets/golden-gre-relay-arm64 \
    third_party/golden-gre/golden-gre-relay.c third_party/golden-gre/monocypher.c
  file assets/golden-gre-relay-arm64 2>/dev/null | grep -q aarch64 || { echo "arm64 relay build is not an aarch64 binary"; exit 1; }
else
  echo "   no arm64 C compiler — Golden-GRE will be unavailable on arm64 servers (apt install gcc-aarch64-linux-gnu)"
  : > assets/golden-gre-relay-arm64
fi

echo "==> unpacking Backhaul Premium v1.0.2 (arm64, the vendor's archive)"
tar -xzOf third_party/backhaul-premium-v1/backhaul_premium_linux_arm64.tar.gz backhaul_premium > assets/backhaul_premium_v1-arm64
echo "a23ccdc3cf1d605951be70bab95be4782b6125444389e5e37b8f3f7d5496027f  assets/backhaul_premium_v1-arm64" | sha256sum -c -

for arch in $ARCHES; do
  echo "==> building tunnel-panel for $arch"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "dist/tunnel-panel-$arch" .
done
echo "==> done:"
ls -la dist/
