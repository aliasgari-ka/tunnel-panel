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

