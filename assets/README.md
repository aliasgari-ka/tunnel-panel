# Embedded assets

This directory is populated by `build.sh` and is **not** fully committed to git:

| File | Produced by | In git? |
|---|---|---|
| `tp-agent-amd64`, `tp-agent-arm64`, `tp-agent-<arch>.gz` | `build.sh` compiles `./cmd/tp-agent` | no |
| `backhaul-independent-amd64`, `-arm64`, `-<arch>.gz` | `build.sh` compiles `./backhaul-independent` | no |
| `golden-gre-relay-amd64` | `build.sh` compiles `third_party/golden-gre/*.c` with gcc | no |
| `backhaul_premium-amd64` | **you** upload it in the panel (Settings → Helper binaries) | no |

`build.sh` creates the two generated binaries before `go build`, so the single
panel binary ends up with them embedded. The Backhaul Premium core is closed
source and is never bundled or downloaded — upload it once from the web panel and
the panel stores it in its data dir and pushes it to hosts over the agent/SSH.

The panel's own helpers (tp-agent and the independent relay core) are built for every CPU in
`helperArches` (artifacts.go): amd64 and arm64 as they are, and gzipped for 386 (any x86),
arm (ARMv7), armv5 (ARMv5/ARMv6), mips, mipsle, mips64, mips64le (soft-float), riscv64,
ppc64le, s390x and loong64. The panel picks the build from the server's `uname -m` and byte
order, and stops with a clear error on a CPU it has no build for. `.github/workflows/arches.yml`
runs their tests under qemu-user on each of these CPUs.
