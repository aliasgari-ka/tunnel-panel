# Verification and interoperability

## Completed checks

The primary environment was Windows AMD64 with Go 1.25.5. The SDK ZIP matched the [official release checksum](https://go.dev/dl/#go1.25.5). Dependency checksums passed `go mod verify`. The source tree includes the resolved dependencies and their license texts.

| Check | Result |
| --- | --- |
| `go test ./...` | Passed |
| `go test -count=20 -timeout=90s ./...` | Passed |
| `go vet ./...` | Passed |
| Native `go build` with the main package | Passed on Windows AMD64 |
| Linux builds with CGO disabled | Passed for AMD64 and ARM64 |
| Compiled CLI on Windows | Both TOML configurations passed `-check`. Two processes using `tcpmux` exchanged an exact request and reply through a local TCP target. |

The eight tested carrier combinations each ran concurrent TCP and UDP flows over loopback. The TCP target waited for the source to half-close before replying. Each UDP source exchanged three datagrams including an empty datagram and one larger than the stream chunk size. Each combination rejected an unconfigured route without replacing the active peer. Every TLS combination rejected a hostname mismatch. Separate tests cover correct and incorrect shared secrets, heartbeat ping/pong and cancellation, and strict TOML parsing.

| Carrier | Encryption on carrier | TCP and UDP relay |
| --- | --- | --- |
| `tcp` | Plaintext opt-in | Passed |
| `tcp` | TLS | Passed |
| `tcpmux` | Plaintext opt-in | Passed |
| `tcpmux` | TLS | Passed |
| `ws` | Plaintext opt-in | Passed |
| `wsmux` | Plaintext opt-in | Passed |
| `wss` | TLS | Passed |
| `wssmux` | TLS | Passed |

## Compatibility boundary

Runtime checks used the independent client and server. Linux checks were cross-compiles only. The Premium binary and the public Backhaul distribution were not started for interoperability tests. The commercial handshake and licensing flow were not verified, and this implementation uses its own handshake, route framing, WebSocket path and configuration schema. Deploy the matching independent client and server together.

UDP is carried as framed datagrams over a reliable stream. This design has head-of-line blocking under loss and does not offer a native UDP carrier. The server supports one authenticated client and up to 16384 concurrent forwarded flows across routes (it was 128). A TCP flow that passes nothing either way for `idle_timeout` seconds (default 600) is closed. It drops new traffic when capacity is reached and may drop queued datagrams under load.

## Changes after the first version (2026-12-05)

- Flow cap 128 -> 16384, idle timeout for TCP flows.
- Unauthenticated carriers: at most 1024 in all and 64 per source address, 5 s for TLS + handshake; authenticated carriers no longer count. The client keeps at most 48 per-flow carriers in their handshake at once, so a burst of new flows queues instead of being refused.
- Mux modes: the server sends the user's first bytes right after the route header (the client's verdict is read in front of the reply): one round trip less per connection.
- smux window: 2 MB per stream (the 64 KB default capped one connection at ~4.5 Mbit/s over 105 ms), 256 MB per session (the session buffer is shared: 4 slow readers at 8 MB stalled every user in a 32 MB session; TestSlowReadersDontStallOthers).
- The panel's default transport is wssmux.

## WAN test (England route, Iran -> OVH UK, ~105 ms RTT, 2026-12-05 02:08-02:24 UTC)

Load tool: N connections opened at once, each an echo round trip every second for 25 s, 8 of them downloading at the same time.

| transport | connections | opened | round trips ok / failed | 8 downloads together | 1 download | open time p50 |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| wssmux | 600 | 600 | 13024 / 0 | 448 Mbit/s | 88 Mbit/s | 0.56 s |
| wssmux | 1200 | 1200 | 25032 / 0 | 401 Mbit/s | 90 Mbit/s | 0.95 s |
| tcpmux | 600 | 600 | 12773 / 0 | 443 Mbit/s | 85 Mbit/s | 0.63 s |
| wss (carrier per flow) | 600 | 600 | 10820 / 0 | 453 Mbit/s | 395 Mbit/s | 4.7 s |
| tcp (carrier per flow) | 600 | 600 | 11471 / 0 | 415 Mbit/s | 416 Mbit/s | 3.5 s |

(wss/tcp ran with the earlier 8 MB window build; their per-flow carriers don't use smux.) BackPack reverse on the same route at the same minutes: ~440 Mbit/s for 8 parallel downloads. A single new connection opens in ~0.1 s on the mux modes. The relay used ~0.5-0.7 of a core on Iran and ~0.3-0.4 on the foreign side at ~450 Mbit/s.


## Memory and the adaptive pool (2026-12-06)

xe107-de5's Iran side grew by ~210 KB per user flow (~8,000 flows). Causes and changes:

- Relay buffers: two 32 KiB buffers per flow for its whole life. Now lent from a pool only while a chunk moves; an idle flow waits on its socket (`waitReadable`, Linux) or on a 2-byte frame header holding none.
- Goroutines: four per flow end (two copies, an idle ticker, the caller). Now two (the idle check is a timer).
- smux: every stream advertised the full 8 MB window from its first read, so a user reading slower than the route got up to 8 MB parked in memory. The vendored smux (`stream.go`, marked "tunnel-panel patch") now autotunes the window like TCP: 256 KB, doubled at each update while less than half the window waits unread. Frames are at most 32 KiB (`sendChunk`): a 32 KiB + 2 frame took a 64 KiB buffer.
- A pooled flow no longer closes when an unrelated carrier resets.
- Pool: `pool` is now the floor; the client keeps about 4 s worth of the flows that take pooled connections (rate rises at once, falls with a 60 s time constant), up to 1024; the server keeps up to 1280. Pooled and per-flow dials share 96 handshakes at once; the server's pre-auth limit per address is 128.

Tests (Linux test binary on the hub): `TestMemoryPerFlow` (2,000 idle flows, both ends in one process, heap + stacks): released build 180-192 KB per flow, this build 22-45 KB. `TestSlowReaderKeepsSmallWindow`, `TestFastReaderGetsFullWindow`, `TestPoolSizeFollowsRate`, `TestPoolGrowsWithNewFlows` (490 flows in 3 s, all on pooled connections, stock grew to ~670), `TestPoolServerStockBound`.

England test pair (Iran tun-xe106-xe105 server, XE105-XE106 client, tcpmux, 4 carriers, 8 MB, pool 32, beside the users' live path), 3,000 echo flows opened at 250/s for 60 s:

| build | Iran RSS at 3,000 | foreign RSS | failed | echo p50 / p95 / max |
|---|---|---|---|---|
| released | 303-333 MB, still climbing | 314 MB | 0 | 460 / 1991 / 6890 ms |
| this | 84 MB (103 MB with ~2,800 pooled connections) | 158 MB | 0 | 386 / 1248 / 3512 ms |

The echo times are high for both because the 2-core foreign box was saturated (users' Xray + the live path + the load, 1 % idle). With the pool, ~2,800 of 3,000 flows had a connection of their own (released: ~600). One flow, no load: this build 309-314 down / 308-321 up, released 312-322 / 271-313, BackPack 304-309 / 300-327 Mbit/s. One flow on a carrier only (pool 0, window autotuned): 244-303 down / 280-301 up.
