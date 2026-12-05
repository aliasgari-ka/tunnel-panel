# Provenance and evidence

## Verified public reference

The public fork [Eslender73/backhaul-premium](https://github.com/Eslender73/backhaul-premium/tree/e1849e9fdff72df830ee913d2189d1d89cad977b) was checked out from GitHub. The pinned Git tree has three files: a shell installer and two platform archives. The archive blob IDs were recomputed and matched the commit tree. The checkout provides integrity against that Git tree. The publisher's identity and the binaries' build chain were not independently authenticated.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| Repository AMD64 archive | 5,304,627 | `a3835233c2334483fa2f8c749fcbcad7a6026742458224be0d3208e9e26b1403` |
| Repository ARM64 archive | 4,830,114 | `27f5479e12433b1e0d4bc193ba2460f07f9f486cf5a0d50bb542bfafb3eb91fa` |
| AMD64 executable extracted from archive | 13,664,440 | `ed70c42e09e19f4411ecd2f12bb832c7c0c13ca2095840ac6a57933b70033fec` |
| ARM64 executable extracted from archive | 12,910,776 | `a23ccdc3cf1d605951be70bab95be4782b6125444389e5e37b8f3f7d5496027f` |

The executables were statically inspected with `go version -m`. Both report Go 1.24.0, Linux, version `0.6.5-SNAPSHOT-012adfc` and embedded build commit `012adfc03588685d9263b4987bee8faf4b83f0a7`. Both name gorilla/websocket v1.5.3, xtaci/smux v1.5.27 and BurntSushi/toml v1.4.0. The archived README describes TCP, UDP, WS, WSS, multiplexing and token configuration. The archive also contains a WTFPL v2 text. The Git tree does not identify which upstream rights holders applied that text to each component. No binary, installer, public Backhaul source, or archived documentation is redistributed here. [Musixal/Backhaul](https://github.com/Musixal/Backhaul) documents similar feature names and carries AGPL-3.0. Its Go implementation was not imported.

## Historical recovery material

The referenced conversation reported a stripped Linux AMD64 Go executable of 13,143,728 bytes named `backhaul_premium(1)`, a recovery archive and a later recovered Go project. Its returns contained old attachment links, but the conversation metadata and the workspace exposed no uploaded files. The earlier project, assembly and pseudocode could not be inspected or rerun. The reported upload size differs from both extracted binaries. This prevents a same-file claim if the historical size is accurate. The original upload's SHA-256 remains unknown.

The chat's pseudocode summary describes a length-prefixed token handshake and reports that related code handles destination selection and PROXY protocol v2. Those are historical claims about the inaccessible upload, without verification against either public executable. No historical pseudocode is included in the executable source tree.

## Independently authored behavior

The Go source here uses a versioned handshake with fresh client and server nonces and HMAC-SHA-256 proofs bound to the transport, role and ticket. The peers use authenticated control messages, a locally configured route allowlist, single-use data tickets for non-multiplexed carriers, SMUX v2 streams in multiplexed modes and length-delimited payloads. These wire formats and the TOML schema are independent design decisions. Authentication is required in all modes. TLS verifies server identity where used.

The commercial license workflow, original wire contract, original TOML schema, AnyTLS, TUN, iptables integration and PROXY protocol handling were outside this implementation. There is no commercial-license validator, emulator, bypass, or binary patch. No original source recovery or proprietary-peer interchangeability is claimed.

Vendored dependencies are [BurntSushi/toml v1.4.0](https://github.com/BurntSushi/toml/tree/v1.4.0) (MIT), [gorilla/websocket v1.5.3](https://github.com/gorilla/websocket/tree/v1.5.3) (BSD-2-Clause), and [xtaci/smux v1.5.35](https://github.com/xtaci/smux/tree/v1.5.35) (MIT). Each distribution's license is included under `vendor/`.

The vendored smux `stream.go` carries one local change, marked "tunnel-panel patch": the receive window is autotuned (starts at 256 KB, doubles while the reader keeps up, up to MaxStreamBuffer) instead of advertising MaxStreamBuffer from the first read. Re-vendoring smux drops it; `TestSlowReaderKeepsSmallWindow` then fails.
