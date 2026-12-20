# Changelog

All notable changes to **xwall** are documented in this file.

## [2.1.1] — 2026-12-20

### Security
- **HTTP/2 & Decoy Hardening:** Confined `decoy_root` static file serving with `os.OpenRoot` (blocking symlink/junction escapes); strengthened `decoy_url` reverse-proxy egress filtering with explicit `ResponseHeaderTimeout`, response body size limits, and full IPv6/IPv4-mapped SSRF CIDR blocks; enforced `allowPreGate` rate limiting on `packet-up` chunk `POST` requests carrying unknown 40-byte `_sid` tokens.
- **`chromeH2Conn` RFC 9113 Hardening:** Capped `1xx` informational responses (`<= 5`), blocked 0-byte `CONTINUATION` frame floods (`h2MaxContinuations = 64`), enforced a `2 s` write deadline on control replies in `readLoop`, and enforced `forbidBody` on `HEAD`/`204`/`304` responses.
- **`XMINE` Pre-Auth & Protocol Hardening:** Added pre-auth/DoS concurrency semaphores (`globalPreAuthSem = 512`, `maxPreAuthPerIP = 16`, `rsaDecryptSem`, `fallbackSem = 128`), switched `recordGateReplay` to a monotonic clock, enforced full `png.Decode` validation on `favicon_path`, tightened `PROXY v1` header parsing, and made DNS `_minecraft._tcp` SRV target validation fail-closed with CGNAT filtering.
- **Crypto, Config & Control API Hardening:** Enforced strict `SeqNum < 2^23` bounds for `AES-128-GCM`, zeroized keys via `ClearKeys()` on rotated/killed links and `UserCredential.clearSecrets()`, enforced strict JSON decoding (`DisallowUnknownFields` + trailing-token rejection) across server/client/`XMINE` configs, rejected case-insensitive duplicate JSON keys in `POST /api/v1/users`, rejected Unicode Bidi/zero-width format characters (`unicode.Cf`) in URIs and `XMINE` strings, strengthened `validateKeyEntropy`/`validateAPIToken` with SHA-256-only initial snapshots, enforced unconditional `Is4In6()` checks before `Unmap()` on all paths, and omitted secret `Path`/`Prefix` values from startup logs.

### Performance
- Eliminated heap allocations in `VerifyXMineGate` (`0 B/op · 0 allocs/op`, `~2.38–2.41 µs/op` across 1 and 5,000 users).
- Added `64 KiB` buffered reading in `XMINE` (`149.4 MiB/s` median, peak `160.9 MiB/s` on single-link loopback).
- Added `4 × 16,375 B` burst batching in `chromeH2Conn` (preserving exact `16,401 B` TLS 1.3 records with zero split-tail records), pooled stream receive chunks (`chromeRecvChunkPool`), and reference-counted `packetUpBufPool` buffers for `packet-up` chunks (lifting warm `packet-up` bursts up to `91.8–103.0 MiB/s`).

### Fixed
- Fixed a race condition in `packetUpBufPool` where an early HTTP/2 `204`/`200` response could recycle a pooled `256 KiB` chunk buffer while `chromeH2Conn.writeRequestBody` was still transmitting `DATA` frames, and prevented single-stream write cancellation from poisoning sibling streams on the same `chromeH2Conn`.
- Fixed `XMINE` `fallback_addr` relay to propagate true TCP half-close (`CloseWrite`), emit immediate `multiplayer.disconnect.incompatible` right after `Handshake`, proxy `Transfer (nextState = 3)` to `fallback_addr` when configured, and return `carrier.ErrPermanent` immediately when dialing an offline-mode Minecraft server.
- Fixed `XDrop` `GDriveBackend` to wrap permanent errors in `ErrPermanentStorage`/`carrier.ErrPermanent`, fixed `isTransientNetErr` and `isPermanentStorageErr` to fail fast in a single dial on `tls_cert_sha256` pin mismatch, and wired `sleep_after` idle-to-`Sleep` transitions with immediate wake-on-send in `xdrop.Link`.
- Fixed `chromeH2Conn.SetDoNotReuse()` to wake blocked `WaitStreamSlot` waiters promptly, fixed `uploadPacer` wakeup on `SetReadDeadline`, fixed FIFO tombstone refresh order on duplicate closes, and fixed UDP `ReadFrom` deadline/cancellation handling in `pkg/xwallclient` and `internal/mux`.

### Changed
- Upgraded `BufferedDownlink` adaptive `FlushPad` escalation from `4 KiB` to `16 KiB` when trailing interactive replies remain unacknowledged, and added dynamic `perUserRingLimit()` ring-memory fairness scaling in `internal/mux`.

### Documentation
- Synchronized `README.md`, `README.ru.md`, `docs/PROTOCOL.md`, `docs/PROTOCOL.ru.md`, `docs/BENCHMARKS.md`, `docs/BENCHMARKS.ru.md`, `SECURITY.md`, and regenerated all three benchmark SVG charts in `docs/assets/` for `v2.1.1`.

## [2.1.0] — 2026-12-18

### Added
- **`XMINE` Minecraft Java Edition Online Mode TCP Masquerade (`internal/carrier/xmine`, `CarrierMode = 0x05`):**
  - Direct TCP transport (`TCP :25565`) requiring no domain, Nginx, or TLS certificate, supporting Minecraft Java `1.20.5–26.3` (`protocol_version >= 766`, default `777` / `26.3`, verified against vanilla `1.21.11` / `774`).
  - Built-in vanilla-ordered Server List Ping (SLP) decoy (`enforces_secure_chat` `*bool` defaulting to `true`, `fake_online_players`, `max_players`, custom `favicon_path`, Legacy Ping `0xFE` / `0xFE 0x01` / `MC|PingHost`, `Transfer` disconnect) plus live `fallback_addr` proxy with separate `10 s` status and `60 s` bidirectional `Play` idle timeouts.
  - `O(1)` masked-UID covert RSA-1024-indistinguishable HMAC pre-auth gate (`internal/crypto/xmine_gate.go`), server-first encrypted `AES-128-CTR` prologue (`102..294 B`) with `< 200 ms` fail-fast `ErrAuthRejected`, chunked `320..640 B` PQ `ClientInit`, optional `PROXY v1/v2` support, and DNS `_minecraft._tcp.<host>` SRV resolution.
  - Optional `max_upload_mbps` stealth upload pacer (`internal/mux/pacer.go` + `internal/carrier/xmine/pacer.go`): shared client `SendBatch` token bucket and server-side per-session Lane-2 bulk TCP token bucket (`128 KiB` burst, `16 KiB` `tryInteractive` allowance for `<= 4 KiB` non-bulk streams, debt carryover across read deadlines) completely bypassed by Lane-0 control/close and Lane-1 UDP.
  - `xwall://...?mode=xmine` URI support (`mc_ver`, `mc_host`, `mc_user`, `ul_mbps`, `pool`, `idle`, `cipher`) and example configs ([examples/server-xmine.example.json](examples/server-xmine.example.json), [examples/client-xmine.example.json](examples/client-xmine.example.json)).
- **Chrome 155 HTTP/2 Wire-Parity Framer (`internal/carrier/h2/chrome_h2.go`):**
  - Custom `chromeH2Conn` multiplexer built directly on `golang.org/x/net/http2.Framer` + `hpack` over `uTLS HelloChrome_155` (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`), matching Chrome 155's 4 initial `SETTINGS` (`1:65536; 2:0; 4:6291456; 6:262144`), `15 MiB` initial connection `WINDOW_UPDATE` (`15,663,105`), half-window `WINDOW_UPDATE` cadence (`~0.4 WU/MiB`), and exact `16,375 B` HTTP/2 `DATA` → `16,401 B` TLS 1.3 records with zero split-tail records.
- **New CLI & Library Utilities:**
  - `xwall check -c <config.json> [-type auto|server|client]` offline configuration validator.
  - `xwall ctl -c <server.json> <status|users|useradd <name> [-psk <base64url>]|userdel <name>|kick <name>>` loopback Control API CLI client (reads `api_listen` and `api_token` from `server.json`).
  - `xwall adduser [-transport=all|h2|xmine] [name]` transport-aware user/URI template generator.
  - `xwallclient.ValidateURI` public URI validation helper for embedding applications.
  - `debug.ReadBuildInfo()` version fallback when `main.version` is not injected via `-ldflags`.

### Security
- Hardened `chromeH2Conn` against RFC 9113 protocol and memory attacks: `SetMaxReadFrameSize(16384)`, strict ingress flow-control accounting with a coalescing 16-KiB stream receive buffer, and explicit rejection of `PUSH_PROMISE`, idle-stream frames, malformed response headers, `101 Switching Protocols`, non-3-digit `:status`, and `Content-Length` mismatches.
- Disabled automatic HTTP redirects (`CheckRedirect` returning `http.ErrUseLastResponse`) in `xwall ctl` to prevent Bearer token leakage.
- Enforced uniform full 128-byte `(0, N)` rejection sampling on `Field1` and `Field2`, unconditional 2× RSA-1024 decryption with `120..260 ms` Mojang sessionserver delay on non-matching `XMINE` clients, and byte-exact vanilla `Login Disconnect` error strings (`DecoderException`, `found N bytes extra`, `IllegalStateException: Protocol error`).
- Enforced bracketed `[ipv6]` authority validation in `config.ParseURI` and rejected private/loopback `_minecraft._tcp` SRV targets unless `allow_private_targets` is enabled.
- Added automated `govulncheck ./...` CVE scanning to CI (plus weekly schedule) and Dependabot configuration for Go modules and GitHub Actions.

### Changed
- `POST /api/v1/users` and `DELETE /api/v1/users/{name}` now explicitly include `"persistent": false` in their JSON responses to clarify runtime-only mutation semantics.
- Optimized `packet-up` client handling on `chromeH2Conn` with `204 No Content` fast-complete and `WaitStreamSlot` concurrency gating.
- Expanded regression, RFC 9113, JA4/wire-parity, CLI matrix, parser fuzz, and end-to-end test suites across all transports.

### Fixed
- Fixed `XMINE` `MC|PingHost` timeout parity, `fallback_addr` AFK `Play` idle timeout separation (`10 s` status vs. `60 s` play), and server-side `max_upload_mbps` debt carryover across stream read deadlines.
- Fixed race-condition edge cases in Control API concurrent mutations, `chromeH2Conn` stream/window teardown, and `XDrop` backend unit boundaries.

### Documentation
- Updated `README.md`, `README.ru.md`, `docs/PROTOCOL.md`, `docs/PROTOCOL.ru.md`, `docs/BENCHMARKS.md`, `docs/BENCHMARKS.ru.md`, `SECURITY.md`, and all three benchmark SVG charts in `docs/assets/` for `v2.1.0` (`XMINE`, `chromeH2Conn`, `xwall check`, `xwall ctl`, and fresh Go `1.27.5` measurements).

## [2.0.1] — 2026-12-16

### Security
- Eliminated `404` body-length and timing oracles on HTTP/2 active-probe paths (including incomplete `POST` requests), ensuring uniform decoy/`404` responses before handshake ingestion.
- Enforced strict `#fragment` (node name) validation in `config.ParseURI`: decoded fragments containing any Unicode control character (`\x00`, `\r`, `\n`, `\x1b`, C0/C1, DEL) or exceeding `128` runes are explicitly rejected with `ErrInvalidURI`.
- Unified IPv4-mapped IPv6 (`::ffff:0:0:0/96`) rejection unconditionally across all local ingress interfaces (`SOCKS5 TCP` returning `REP=0x08`, `SOCKS5 UDP`, and `HTTP CONNECT` returning `400 Bad Request`) regardless of `allow_private_targets`.

### Fixed
- Propagated `EnvelopeFlagSessionClose` from server-initiated `KickUser` / `DELETE /api/v1/users/{name}` to immediately close the client `mux.Session` and tear down local proxied TCP sockets.
- Added adaptive ACK-gated `FlushPad` (`SealEnvelopeFlushPad`, `BufferedDownlink: true`) on `packet-up` downlinks to push trailing interactive replies past buffering CDN/proxy buffers without altering the v2 wire format, and fixed clean `packet-up` `GET` teardown to prevent spurious `upstream prematurely closed` Nginx errors.
- Added fail-fast permanent error classification (`carrier.ErrPermanent`, `carrier.ErrAuthRejected`, `xwallclient.IsPermanentError`) in `Session.Start()` for non-retryable failures such as `tls_cert_sha256` pin mismatch and `404` gate rejection.
- Guaranteed priority delivery of `EnvelopeFlagSessionClose` in `XDrop` (`s3` and `gdrive`) under sustained bulk traffic, and added targeted wake bursts with adaptive `knock` retry for reliable concurrent multi-device startups in `discovery_mode: "get"`.

### Changed
- Aligned `xdrop` default `idle_pool_timeout` with `xdrop.sleep_after_sec` so idle clients enter zero-request Sleep standby automatically.
- Updated `examples/nginx-stream.example.conf` with `proxy_protocol`, `real_ip_header`, `msie_padding off`, `proxy_intercept_errors on`, `grpc_intercept_errors on`, and unified `@decoy_404`.

### Documentation
- Documented unconditional IPv4-mapped IPv6 rejection across all ingress/outbound paths, the `MaxUDPFlowsPerSession = 128` per-session UDP flow cap, 3-Lane QoS operating envelope under full TCP link saturation, and ~2–3% typical retransmission overhead during proactive link rotation in `PROTOCOL.md`, `PROTOCOL.ru.md`, `README.md`, `README.ru.md`, `BENCHMARKS.md`, and `BENCHMARKS.ru.md`.
- Clarified across all documentation and benchmarks that the `0 LIST` data plane applies strictly to the XDrop `s3` backend, while `gdrive` uses Google Drive API v3 `files.list` lookups and is positioned as a higher-latency emergency whitelist fallback.

## [2.0.0] — Initial Release

### Cryptography & Security
- Hybrid post-quantum key exchange: `X25519 (static + ephemeral) + ML-KEM-1024 + 256-bit PSK` via `HKDF-SHA384` with full `SHA-384` transcript binding (`ClientInit` / `ServerResp` / `ClientConfirm`, 2-byte `PadLen`).
- Pre-auth `Cookie: _sid` gate (`72 B` single-use token + `_p` padding cookie + `40 B` `packet-up` chunk token) with per-IP token-bucket rate limiting and uniform `404` / decoy responses (`decoy_root` / `decoy_url` / Nginx).
- 2-phase anti-replay cache (`Pending` -> `Committed`, `10 s` TCP / `35 s` `AsyncStorage` pending TTL, `240 s` monotonic committed TTL with NTP rollback protection, isolated per-user quotas).
- Zero-allocation binary `Envelope` AEAD framing (`0 B/op, 0 allocs/op`) supporting `AES-256-GCM` (default), `ChaCha20-Poly1305`, and `AES-128-GCM` (`2^23` record limit: client proactive rotation at `3/4 × 2^23`, soft-drain at `2^23 - 32`, server `CloseNotify` at `7/8 × 2^23`).
- Pre-KEM session quota enforcement (`SetUserQuotaChecker`) and strict server-side `(peer.Mode, peer.Role)` validation after handshake.
- Strict SSRF egress policy (`allow_private_targets: false`) blocking private/loopback/link-local/metadata/CGNAT/extended IPv6 ranges including `::ffff:0:0:0/96` on both TCP and UDP outbound paths.
- Key entropy validation (`validateKeyEntropy`) at config load and Control API ingestion.

### Carriers & Transports
- Pluggable `carrier.Link` architecture (`internal/carrier`) with explicit `Capabilities`.
- **HTTP/2 over uTLS TLS 1.3 (`internal/carrier/h2`):**
  - `stream`: full-duplex `application/grpc` POST behind Nginx `grpc_pass`, Cloudflare CDN (`gRPC: ON`), or standalone TLS 1.3.
  - `split`: unbuffered reverse-proxy `GET` downlink + streaming `POST` uplink with optional asymmetric `downlink_addr` / `downlink_sni` / `downlink_tls_cert_sha256`.
  - `packet-up`: buffering-CDN/WAF-compatible `GET` downlink + finite chunked `POST`s (`204 No Content`, `8..16 MiB` server reorder buffer, `packetUpPostTimeout = 6 s` with `forceCloseConn`, retries on `5xx` + `429` (`Retry-After <= 1 s`) + `408`, `GOAWAY` rollover).
  - Pooled framing buffers eliminating per-message heap allocations on HTTP/2 send/receive hot paths.
- **XDrop Asynchronous Cloud Storage (`internal/carrier/xdrop`):**
  - Pure-Go AWS SigV4 `s3` backend and Google Drive API v3 `gdrive` backend over uTLS with optional domain fronting and independent `tls_cert_sha256` / `token_tls_cert_sha256` pinning.
  - 3-phase adaptive polling (`Active` / `Wake` / `Sleep`) with `eco`/`balanced`/`fast` presets, night-mode scaling (`night_hours`, `night_utc_offset`, `night_scale`), cryptographic jitter (`poll_jitter_pct`), and optional outbound `max_rate_mbps` cap with automatic `segment_bytes` clamping.
  - Zero-LIST data plane, automatic `discovery_mode: "auto"` (`GET` for `<= 10` users, `LIST` for `> 10`), least-privilege client IAM support (`403 AccessDenied` on missing `s2c` keys), pre-download `ErrObjectTooLarge` anti-abuse enforcement with immediate deletion of invalid/oversized objects, `S3Backend.Put` retries (3 attempts), `CheckRedirect` (`http.ErrUseLastResponse`), and batched `DeleteObjects` with `Content-MD5` plus bounded `flushDeletes` retry queue (`maxDeletePending = 4096`, `maxDeleteRetries = 6`).
- In-memory async storage emulator (`internal/carrier/memblob`) for deterministic testing.

### Multiplexer, Operations & Client Library
- Strict 3-lane priority QoS (`Lane 0` control with `128` reserved slots and `controlRingBytes`, `Lane 1` realtime TCP + quota-bounded UDP with `killLink` salvage, `Lane 2` bulk TCP).
- Zero-drop stream migration across `16 KiB -> 4 MiB` pooled rings under global `max_memory_mb` fairness, `AsyncStorage` ACK coalescing (`256 KiB` / `250 ms`), watchdog (`H2 PING` -> E2E `FramePing`, `suspectFrozen`), `closedSessions` tombstones, and `closedUDPFlows` tombstones (`30 s` TTL, cap `4096`).
- FullCone UDP-over-TCP relay and local `SOCKS5` (TCP + UDP ASSOCIATE) + `HTTP CONNECT` inbound.
- Embeddable public Go client API (`pkg/xwallclient`) with singleflight session initialization and custom `BaseDialer` support.
- Loopback Control API (`/api/v1/*`), `/stats` metrics (including `total_retx_bytes`), and Unix `SIGHUP` hot-reload of users and TLS certificates.
