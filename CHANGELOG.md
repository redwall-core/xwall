# Changelog

All notable changes to **xwall** are documented in this file.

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
