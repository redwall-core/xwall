# xwall v2.1.1 — Normative Protocol Specification

[English](PROTOCOL.md) | [Русский](PROTOCOL.ru.md)

This document is the normative wire and behavioral specification for **xwall v2.1.1**.

---

## 1. Layered Architecture

`xwall` separates transport framing, end-to-end post-quantum cryptography, and stream multiplexing into three decoupled layers:

1. **Carrier (`internal/carrier`):** Provides abstract message-batch links (`carrier.Link`) advertising `Capabilities`: `Direction`, `MaxBatchBytes`, `CoalesceWindow`, `NativeKeepalive`, `AsyncStorage`, and `BufferedDownlink`.
2. **E2E Cryptography (`internal/crypto`):** Runs inside the carrier stream: pre-auth `Cookie: _sid` gate, mutually authenticated 3-message post-quantum handshake, 2-phase anti-replay cache, and zero-alloc `Envelope` AEAD framing.
3. **Multiplexer (`internal/mux` + `internal/wire`):** Binds one or more carrier links under a 64-bit `SessionID`, schedules 9 inner frame types (`0x01..0x09`) across 3 QoS lanes, migrates logical streams with zero data loss, and relays FullCone UDP-over-TCP.

---

## 2. Cryptographic Handshake & Pre-Auth Gate

### 2.1 Pre-Auth Gate (`Cookie: _sid` & `_p` Padding)

Before reading `r.Body` or committing `HTTP 200 OK`, the HTTP/2 server validates per-IP token-bucket rate limits (`allowPreGate`, `maxPreGateBuckets = 16,384` buckets with IPv6 `/64` aggregation and LRU eviction) and authenticates `Cookie: _sid`:

- **Standard Gate Token (`72 B`, 96 raw base64url chars):**
  `Ver(1 B) || TS(8 B BE) || PairID(11 B) || EphPub(32 B) || MaskedUID(4 B) || HMAC-SHA384[:16]`
  - `Ver` (`GateRole`): `0x02` (`GateRoleDefault`: `stream`, `split`, and `xdrop` knock), `0x12` (`GateRolePacketUpGET`: `packet-up` downlink `GET` handshake), `0x13` (`GateRolePacketUpPOST`: `packet-up` uplink `POST` `seq=0` handshake; also derives per-link `UplinkID` and `macKey` via `HKDF-SHA384(gateKey, PairID)` with info `"xwall-v2-packetup-id"` / `"xwall-v2-packetup-mac"`).
  - Bound to `r.URL.Path` under `MaxClockSkew = 90 s`.
  - Single-use per token (`gateUsed`, or 1 GET + 1 POST in `split`/`packet-up`), bounded to `2,048` active entries per user and `maxPreGateBuckets = 16,384` globally.
  - Paired with a random padding cookie `_p` (`16..96` chars) to break fixed `Cookie` header length signatures.
- **`packet-up` Chunk Token (`40 B`, 54 raw base64url chars):**
  `UplinkID(16 B) || Seq(8 B BE) || HMAC-SHA384(macKey, UplinkID || Seq)[:16]`
  Authenticates each subsequent finite uplink POST chunk (`seq >= 1`) without repeating the full `72 B` gate token. Requests carrying unknown 40-byte `_sid` tokens in `handlePacketUpChunkPOST` are rate-limited via `allowPreGate`.
- Any failure returns a uniform `404` / static decoy response (`decoy_root` confined via `os.OpenRoot` against symlink/junction escapes; `decoy_url` enforcing `ResponseHeaderTimeout`, response body size caps, and full IPv6/IPv4-mapped SSRF prefixes; or Nginx) before touching handshake state.

### 2.2 Key Material & Entropy Validation

- Server static key: 32-byte `X25519` (`S_priv`, `S_pub`).
- Pre-shared key: 256-bit (`32 B`) `PSK` per user (up to `10,000` users).
- Strengthened `validateKeyEntropy` and `validateAPIToken` reject all-zero, low-entropy, or degenerate keys/tokens at load and Control API ingestion time; `UserCredential.clearSecrets()` zeroizes removed or replaced credentials in memory.
- O(1) user lookup tag: `UserID = SHA384("xwall-uid" || PSK)[:4]`, XOR-masked into `ClientNonce[28:32]` using `uid_mask = HKDF-SHA384(ikm = X25519(C_eph_priv, S_pub), salt = nil, info = "xwall-v2-uid-mask")[:4]`. Unknown `UserID`s execute a constant-work dummy AEAD check before rejecting.

### 2.3 3-Message Post-Quantum Handshake (`Ver = 0x02`)

Primitives: `X25519` (static + ephemeral) + `ML-KEM-1024` (`1,568 B` EK/CT) + `256-bit PSK` + `SHA-384` / `HKDF-SHA384`.

1. **`ClientInit` (`1,683..2,707 B`):**
   ```text
   Ver(1) || CipherSuite(2) || CarrierMode(1) || SocketRole(1) ||
   SessionID(8) || LinkID(4) || ClientNonce(32) || C_eph_pub(32) ||
   MLKEM_EK(1568) || PadLen(2 BE, P in 0..1024) || RandomPad(P) || AuthBox(32)
   ```
   - `CipherSuite`: `0x1301` (`AES-128-GCM`), `0x1302` (`AES-256-GCM`, default), `0x1303` (`ChaCha20-Poly1305`).
   - `CarrierMode`: `0x01` (`h2-stream`), `0x02` (`h2-split` / `packet-up`), `0x03` (`memblob`), `0x04` (`blob-async` / XDrop), `0x05` (`xmine` / Minecraft Java Edition TCP masquerade).
   - `SocketRole`: `0x00` (`Bidirectional`), `0x01` (`UplinkOnly`), `0x02` (`DownlinkOnly`).
2. **`ServerResp` (`1,669..2,693 B`):**
   ```text
   Ver(1) || CipherSuite(2) || ServerNonce(32) || S_eph_pub(32) ||
   MLKEM_CT(1568) || PadLen(2 BE, P2 in 0..1024) || RandomPad(P2) || SrvBox(32)
   ```
   - `ikm = X25519(C_eph_priv, S_pub) || X25519(C_eph_priv, S_eph_pub) || ss_mlkem` (`96 B`).
   - `trFull = SHA384(ClientInit || ServerResp[0 : 1637+P2])` (`48 B`).
   - `salt = PSK(32 B) || trFull(48 B)` (`80 B`).
   - `HKDF-SHA384(ikm, salt)` derives `c2s_key`, `s2c_key`, `cli_fin_key`, `srv_fin_key` (`32 B` each).
3. **`ClientConfirm` (`34..546 B`):**
   ```text
   PadLen(2 BE, P3 in 0..512) || RandomPad(P3) || ConfirmBox(32)
   ```
   - Bound to `trConfirm = SHA384(ClientInit || ServerResp)` with AEAD AAD `SHA384(trConfirm || PadLen(2 BE) || RandomPad(P3))`.

### 2.4 2-Phase Anti-Replay Cache (`ReplayCache`)

- **Pending phase:** `BeginPending` inserts the client ephemeral key + timestamp with a monotonic generation counter. TTL is **`10 s`** for TCP/HTTP2 carriers and **`35 s`** (`AsyncStoragePendingReplayTTL = 30s + 5s margin`) for `AsyncStorage` carriers. Bounded to `4,096` global / `128` per user. Aborted handshakes call generation-guarded `AbortPending`.
- **Committed phase:** Transitions ONLY via fail-closed `Commit` after `ClientConfirm` authenticates. `ReplayTTL = 2 * MaxClockSkew + 60 s = 240 s` tracked on a monotonic clock with NTP rollback floor protection. Bounded to `65,536` global / `2,048` per user (isolated per-user quotas).

---

## 3. Data-Phase `Envelope` & Inner Frames

### 3.1 `Envelope` Wire Format (`EnvelopeOverhead = 26 B`)

```text
+----------+----------+-------------+------------------------------------------+
| Type(1B) | Flags(1B)| BodyLen(4B) | AEAD_Seal(FramesLen(4B) || Frames || Pad)|
+----------+----------+-------------+------------------------------------------+
  <------- 6-byte AAD ------->        <-------- BodyLen (incl. 16B Tag) ------>
```

- `Type`: `0x01` (`EnvelopeTypeData`) or `0x02` (`EnvelopeTypeCloseNotify`).
- `Flags`: `0x00` for data/link-drain; `0x01` (`EnvelopeFlagSessionClose`) on `EnvelopeTypeCloseNotify` signals full client session teardown.
- Implicit 12-byte AEAD nonce: `0x00000000 || uint64_be(SeqNum)` starting at `1`.
- Per-key record limits: `AES-128-GCM` enforces a strict `SeqNum < 2^23` records/link ceiling (client drainer triggers proactive rotation at `3/4 × 2^23`, soft-drain at `2^23 - 32`, and server `CloseNotify` at `7/8 × 2^23`); `AES-256-GCM` and `ChaCha20-Poly1305` allow `2^32` records/link. Rotated and killed links call `ClearKeys()` to zeroize AEAD sealer/opener state immediately.
- Steady-state padding: `[0, 255] B` via value-embedded `ChaCha8` CSPRNG (`0 B/op`); early-stream shaping (`first 8 KiB`): `[100, 1200] B` (disabled when `AsyncStorage == true`).
- `DefaultMaxBatchBytes = 16,384 B` (`DefaultMaxFramesPerEnvelope = 16,358 B`). `SealEnvelope` and `OpenEnvelope` execute with **`0 B/op, 0 allocs/op`**.

### 3.2 Inner Frames (`FrameHeaderLen = 7 B`)

`Type(1 B) || StreamID(4 B BE) || PayloadLen(2 B BE) || Payload`

| Code | Name | StreamID | Payload Layout |
|---|---|---|---|
| `0x01` | `OPEN_STREAM` | `> 0` | `AddrType(1) \|\| Addr \|\| Port(2 BE) \|\| InitialData` |
| `0x02` | `STREAM_DATA` | `> 0` | `Offset(8 BE) \|\| Data` (`1..65,527 B`; default `<= 16,330 B`) |
| `0x03` | `STREAM_ACK` | `> 0` | `AckOffset(8 BE)` |
| `0x04` | `RESUME_STREAM` | `> 0` | `ResumeOffset(8 BE)` |
| `0x05` | `CLOSE_STREAM` | `> 0` | `Reason(1)` |
| `0x06` | `PING` | `0` | `TimestampNs(8 BE)` |
| `0x07` | `PONG` | `0` | `TimestampNs(8 BE)` |
| `0x08` | `UDP_DATA` | `FlowID > 0` | `AddrType(1) \|\| Addr \|\| Port(2 BE) \|\| Datagram` (`<= 8,192 B`) |
| `0x09` | `UDP_CLOSE` | `FlowID > 0` | `Reason(1)` |

---

## 4. Transport Modes

### 4.0 HTTP/2 Client Wire Parity (`chromeH2Conn`) & RFC 9113 Hardening
All HTTP/2 client modes (`stream`, `split`, `packet-up`) run over a custom `chromeH2Conn` multiplexer built directly on `golang.org/x/net/http2.Framer` + `hpack` over `uTLS` (`HelloChrome_155`, JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`, `OmitEmptyPsk: true`):
- **Chrome 155 Preface & Flow-Control Cadence:** Emits exactly 4 initial `SETTINGS` (`1:65536; 2:0; 4:6291456; 6:262144` — omitting explicit `MAX_FRAME_SIZE`, relying on the RFC default `16,384 B`) followed by an initial connection `WINDOW_UPDATE = 15,663,105` (`15 MiB` total connection receive window) and half-window `WINDOW_UPDATE` replenishment (`3 MiB` stream / `7.5 MiB` connection, `~0.4 WU/MiB`).
- **Zero Split-Tail TLS 1.3 Framing & Pooling:** Caps HTTP/2 carrier batches to `16,370 B` (`stream`, 5 B gRPC prefix) or `16,371 B` (`split`/`packet-up`, 4 B length prefix) and burst-batches up to `4 × 16,375 B` HTTP/2 `DATA` payloads in a `64 KiB` write buffer (`16,384 B` per frame with 9 B header), producing exact `16,401 B` TLS 1.3 ciphertext records with zero split-tail records. Stream receive chunks are pooled via `chromeRecvChunkPool` and `packet-up` uplink chunks use reference-counted `packetUpBufPool` buffers.
- **Strict RFC 9113 Ingress Hardening:** Enforces `SetMaxReadFrameSize(16384)`, strict ingress flow-control accounting with a coalescing 16-KiB stream receive buffer (preventing small-frame memory amplification DoS), caps `1xx` informational responses (`<= 5`), blocks 0-byte `CONTINUATION` frame floods (`h2MaxContinuations = 64`), enforces a `2 s` write deadline on control replies in `readLoop`, enforces `forbidBody` on `HEAD`/`204`/`304`, and rejects `PUSH_PROMISE`, frames on idle streams, malformed response headers, `101 Switching Protocols`, non-3-digit `:status`, and mismatched `Content-Length`.

### 4.1 `stream` (HTTP/2 Full-Duplex gRPC Framing)
Single full-duplex HTTP/2 `POST <path>` with `Content-Type: application/grpc`, `TE: trailers`, and 5-byte gRPC prefix (`0x00 || uint32_be(len)`). Supports Nginx `grpc_pass` over `unix:/dev/shm/xwall.sock` (`h2c`) or standalone TLS 1.3.

### 4.2 `split` (HTTP/2 Streaming GET + POST)
Order-independent `GET <path>` (downlink) + streaming `POST <split_path>` (uplink) correlated by 11-byte `PairID`, framed with `uint32_be(len) || payload`. Supports asymmetric `downlink_addr` / `downlink_sni` / `downlink_tls_cert_sha256`.

### 4.3 `packet-up` (Buffering-CDN / WAF Finite-POST Mode)
- Downlink: long-lived `GET <path>` stream with `BufferedDownlink: true` and adaptive ACK-gated `FlushPad` (`SealEnvelopeFlushPad`, starting at `4 KiB` and escalating to `16 KiB` after `600 ms` if still unacknowledged) to push trailing interactive replies past `4 KiB` and `16 KiB` buffering CDN/proxy response buffers without altering the v2 wire format, plus clean shutdown avoiding spurious `upstream prematurely closed` reverse-proxy logs.
- Uplink: finite chunked `POST <split_path>` requests (`max_each_post_bytes` default `256 KiB`, `packet_up_concurrency` default `2`), each receiving **`204 No Content`** after server ingestion. `chromeH2Conn` fast-completes `204` responses without waiting for body reads and enforces `WaitStreamSlot` against peer `MAX_CONCURRENT_STREAMS`.
- Server reorder buffer: bounded `8..16 MiB` sequence reorder queue per uplink.
- Client resilience: per-chunk `packetUpPostTimeout = 6 s` with `forceCloseConn` on timeout, automatic retry on transient `5xx`, `429` (honoring `Retry-After <= 1 s`), and `408` (up to 3 attempts), and clean `GOAWAY` connection rollover without dropping the logical link.
- Active-probe hardening: uniform decoy/`404` responses without body-length or timing oracles (including on incomplete `POST` bodies).

### 4.4 `XDrop` (Asynchronous Cloud Object-Storage Carrier: `s3` / `gdrive`)
- **Backends:** Pure-Go AWS SigV4 `s3` and Google Drive API v3 `gdrive` (OAuth2 refresh flow) over uTLS with optional domain fronting (`fronting_addr`/`fronting_port`) and separate certificate pins (`tls_cert_sha256` + `token_tls_cert_sha256`).
- **3-Phase Adaptive State Machine:**
  - `Active`: polls every `active_poll` (`200 ms` balanced) with parallel in-order prefetch (`concurrency: 1..4`).
  - `Wake`: exponential backoff up to `wake_max_poll` (`2.5 s` balanced) when idle.
  - `Sleep`: after `sleep_after` (`45 s` balanced), both server and idle `xdrop.Link` instances transition into `Sleep` (`sleep_poll` = `10 s` balanced, waking immediately on outbound send), optionally multiplied by `night_scale` (`1..6`) during `night_hours` (`night_utc_offset`). All intervals apply cryptographic symmetric jitter (`poll_jitter_pct`, default `25%`).
- **Zero-LIST Data Plane (S3) & Backend Profiles:**
  - **S3 (`backend: "s3"`):** Active links use deterministic sequential object keys (`<prefix>/u/<userTag>/<linkID>/{c2s,s2c}/%012d`) — **`0 LIST` calls on the data plane**. Idle knock discovery (`discovery_mode: "auto"`) uses direct `GET <prefix>/k/<userTag>` (`0 LIST`) for `<= 10` users (with targeted wake bursts and adaptive `knock` retry for concurrent multi-device startups) and switches automatically to a single `ListObjectsV2` per cycle for `> 10` users. Client IAM keys omit `s3:ListBucket` and `s3:DeleteObject`; S3 `403 AccessDenied` on `GET` of non-existent `s2c` keys is treated as not-found while `403` on `PUT`/auth errors remains fatal.
  - **Google Drive (`backend: "gdrive"`):** Positioned as a **low-bandwidth / emergency whitelist fallback** with higher latency. Because Google Drive API v3 addresses files by opaque file ID rather than deterministic path keys, `GDriveBackend.Get` resolves each uncached segment via Drive `files.list` lookups before downloading (`alt=media`), resulting in higher API call overhead and latency compared to S3. Permanent Drive API/auth failures are wrapped in `ErrPermanentStorage` / `carrier.ErrPermanent`.
  - **Fail-Fast Pinning & Permanent Errors:** `isTransientNetErr` and `isPermanentStorageErr` fail fast on the first dial attempt when `tls_cert_sha256` pin mismatch or `carrier.ErrPermanent` occurs, without retry loops.
  - **Lifecycle Delivery Under Load:** `EnvelopeFlagSessionClose` is delivered with priority even under sustained bulk load so kicked or closed sessions terminate cleanly on both peers.
- **Anti-Abuse Bucket Protection, 2-Echelon Cleanup & Rate Control:**
  - **Pre-Download Size Enforcement (`ErrObjectTooLarge`):** `S3Backend.Get` rejects objects whose `Content-Length > SegmentBytes` before reading any body bytes (and caps reads with `io.LimitReader(maxBytes+1)`); `GDriveBackend.Get` validates Drive file metadata `size > SegmentBytes` before issuing `alt=media` downloads (plus `Content-Length` and `io.LimitReader` caps).
  - **Immediate Abuse Deletion:** On `ErrObjectTooLarge`, invalid/consumed `knock` objects, or unknown-user garbage keys under `k/` (in `LIST` mode), the server immediately deletes the object (`deleteKnockImmediate` / `onDelete`) and closes oversized `c2s` links. On server `s2c` `PUT` errors, the potentially written in-flight `s2c` key is queued for deletion via `onDelete`.
  - **Echelon 1:** Server-side batched `DeleteObjects` with mandatory `Content-MD5` header cleans consumed `c2s` and lagged `s2c` segments, backed by a bounded `flushDeletes` retry queue (`maxDeletePending = 4096`, `maxDeleteRetries = 6`).
  - **Echelon 2:** Operator-configured 1-day S3 Bucket Lifecycle Rule.
  - **Transport Hardening & Rate Control:** Both `S3Backend` and `GDriveBackend` disable automatic HTTP redirects (`CheckRedirect` returns `http.ErrUseLastResponse`); `S3Backend.Put` retries transient failures up to 3 attempts; optional token-bucket `max_rate_mbps` (`0..1000`) caps outbound `PUT` bandwidth and auto-clamps `segment_bytes` to match the configured rate.

### 4.5 `XMINE` (Minecraft Java Edition Online Mode TCP Masquerade, `CarrierMode = 0x05`)
- **Wire Primitives (Minecraft Java `1.20.5–26.3`, `protocol_version >= 766`, default `777` / `26.3`, verified against vanilla `1.21.11` / `774`):**
  - `VarInt`: signed 32-bit LEB128 without ZigZag, strictly `1..5` bytes for payload fields; packet framing lengths strictly follow Netty's `VarInt21FrameDecoder` (`1..3` bytes, 21 bits max, rejecting 4–5 byte overlong frame lengths).
  - `String`: `VarInt(byteLen) || UTF-8 bytes` with strict pre-auth read cap (`maxPreAuthPacket = 4,096 B`).
  - Pre-encryption packet frame: `VarInt21(packetLen) || VarInt(packetID) || Payload`.
  - **Legacy Ping (`0xFE`):** Distinguishes bare `0xFE` (short 1.4/1.5 format), `0xFE 0x01` (full 1.6 format), and `0xFE 0x01 0xFA` (`MC|PingHost` plugin message with vanilla read-timeout parity, silently ignoring malformed payloads), or forwards to `fallback_addr`.
- **State 1 — `Handshake (0x00)` → `Status (nextState = 1)` & `Transfer (nextState = 3)`:**
  - Client sends `Handshake (0x00)`: `VarInt(protocolVersion) || String(serverAddress) || Uint16BE(serverPort) || VarInt(nextState)`.
  - If `nextState == 3` (Transfer, `1.20.5+`), the server proxies the connection to `fallback_addr` when configured, or replies with plaintext `Login Disconnect (0x00)` (`{"translate":"multiplayer.disconnect.transfers_disabled"}`) and closes cleanly.
  - If `fallback_addr` is configured, the server dials `fallback_addr` (`5 s` timeout, bounded by `fallbackSem = 128`), replays the raw `Handshake` bytes, and runs a bidirectional relay with true TCP half-close (`CloseWrite`) propagation and separate idle timeouts: **`10 s`** for status/initial response and **`60 s`** bidirectional `Play` idle timeout for AFK Minecraft players.
  - Without `fallback_addr`, the built-in SLP decoy accepts either `Status Request (0x00)` (followed by optional `Ping Request (0x01)`) or a direct `Ping Request (0x01)` without `Status Request`. `Status Response (0x00)` emits exact vanilla key order (`description`, `players`, `version`, `enforcesSecureChat` via `*bool` `enforces_secure_chat` defaulting to `true`, optional `favicon` validated via full `png.Decode`), plain-string `description` for plain MOTD, omitted `sample` when empty, explicit `max_players: 0` support, and honest `online: 0` by default (or smooth online count with valid UUIDv4 `sample` entries when `fake_online_players: true`).
- **State 2 — `Login (nextState = 2)` & `O(1)` Covert Pre-Auth Gate:**
  - Client sends vanilla `Handshake (nextState = 2)` + `Login Start (0x00)` (`Name`: `1..16` printable ASCII `[0x21..0x7E]`, `UUID`: deterministic RFC 4122 UUIDv4 via `HKDF-SHA256(PSK, username, "xmine-uuid-v4")`, strictly 16 bytes for `proto >= 764` with no trailing bytes). Malformed `Login Start` or unexpected login packets emit byte-exact vanilla `Login Disconnect (0x00)` messages (`DecoderException`, `found N bytes extra`, `IllegalStateException: Protocol error`). On protocol version mismatch (when no `fallback_addr` is set), the server immediately responds right after `Handshake` with plaintext `Login Disconnect (0x00)` (`{"translate":"multiplayer.disconnect.incompatible","with":["<version_name>"]}`). If a client dials an offline-mode Minecraft server (receiving `Login Success` instead of `Encryption Request`), the client immediately fails fast with `carrier.ErrPermanent`.
  - Server sends `Encryption Request (0x01)` with empty `ServerID`, its in-memory 1024-bit RSA SPKI public key (`pubKeyDER`, `162 B`), a fresh 4-byte `verify_token`, and `Bool(true)` (`should_authenticate`, when `protocolVersion >= 766`).
  - Client extracts modulus `N` (`128 B`) from `pubKeyDER`, derives `gateKey = HKDF-SHA256(PSK, nil, "xmine-gate-key-v1", 32)` and `userID = SHA384("xwall-uid" || PSK)[:8]`. Via full 128-byte rejection sampling (`0 < Field1 < N` and `0 < Field2 < N`, preserving uniform `Field2[0] == N[0]` tail density), it computes `mask = HKDF-SHA256(serverPubKey, pubKeyDER || verify_token || Field1, "xmine-uid-mask-v1", 8)`, `maskedUID = userID XOR mask`, `tag = HMAC-SHA256(gateKey, "xmine-gate-v1" || pubKeyDER || verify_token || Field1 || maskedUID)`, and `Field2 = tag(32 B) || maskedUID(8 B) || rand_pad(88 B)`, sending `Encryption Response (0x01)`.
  - Server enforces pre-auth/DoS concurrency limits (`globalPreAuthSem = 512`, `maxPreAuthPerIP = 16`, `rsaDecryptSem`, `fallbackSem = 128`), per-IP pre-gate rate limiting (default `100/s`, burst `200`), and a monotonic-clock replay cache (`recordGateReplay`) on `Field1[:16]`, then runs zero-alloc `VerifyXMineGate` (`0 B/op`, `~2.4 µs/op` at 1–5,000 users): unmasking `candidateUID = Field2[32:40] XOR mask`, performing a single `O(1)` map lookup under a short `RLock` (never holding locks during crypto), and computing exactly 1 HMAC (or 1 dummy HMAC on miss).
  - **Non-matching client (real Minecraft client / active probe):** Server unconditionally performs both RSA-1024 PKCS#1 v1.5 decryptions (`Field1` and `Field2`, eliminating 1-vs-2 RSA timing oracles). On valid `shared_secret` (`16 B`) and `verify_token`, it enables standard Mojang **`AES-128-CFB8`** (`key = IV = shared_secret`) and either bridges to `fallback_addr` (`60 s` bidirectional `Play` idle timeout) or waits a realistic `120..260 ms` Mojang sessionserver delay before sending encrypted `Login Disconnect (0x00)` (`kick_message`, default `{"translate":"multiplayer.disconnect.unverified_username"}`).
- **Server-First Post-Gate Prologue, `AES-128-CTR` & Framing:**
  - Authenticated `xwall` connections immediately switch both directions to `AES-128-CTR` keyed by `HKDF-SHA256(PSK, salt = verify_token || Field1 || Field2[:32], info = "xmine-ctr-v1", len=64)` → `c2s_key(16) || c2s_iv(16) || s2c_key(16) || s2c_iv(16)`.
  - **Server-First Prologue & Fail-Fast Auth:** Immediately after switching to `AES-128-CTR`, the server sends a compact encrypted `s2c` prologue (`"XMP\x01" || uint16BE(padLen) || randPad(96..288 B)`, total `102..294 B`). The client waits for this prologue (`5 s` timeout); a clean EOF or invalid header (e.g. vanilla `AES-CFB8` kick) immediately returns `carrier.ErrPermanent` + `carrier.ErrAuthRejected` for `< 200 ms` fail-fast on wrong PSK or deleted users.
  - **Chunked PQ `ClientInit`:** After receiving the server prologue, the client transmits its first framed batch (PQ `ClientInit`) in `320..640 B` TCP writes spaced by `2..8 ms`, avoiding a monolithic multi-KiB client-first burst. Subsequent messages use `uint32BE(len) || payload` (`len <= 256 KiB`) with pooled zero-copy writes (`pool_size` defaults to `1`).
  - **Upload Cap Scope (`max_upload_mbps`):** Optional `max_upload_mbps` (`0` = unlimited, or `0.5..1000`, `128 KiB` burst) enforces a shared transport-wide client `SendBatch` cap (bypassing control/close and waking immediately on `BeginClose`) and a **server-side per-session aggregate Lane-2 bulk TCP cap** inside `internal/mux` (after decryption/demux, so Lane-0 control/close and Lane-1 UDP completely bypass it). Non-bulk TCP streams (`<= 4 KiB` cumulative read) with small reads (`< 512 B`) can bypass bulk debt via `tryInteractive` (`16 KiB` interactive burst, refilled at `uploadInteractiveMaxRateBPS = 8 KiB/s`, still debited from the main session bucket), streams exceeding `4 KiB` escalate to bulk pacing, `SetReadDeadline` wakes any waiting `uploadPacer`, and unserved pacer debt carries over cleanly across stream read deadlines.
  - Optional `proxy_protocol: true` (paired with `trust_proxy_headers: true` or trusted local peers) strictly validates `PROXY v1` and `PROXY v2` headers for per-IP rate limiting behind `nginx stream{}`. Client endpoints without an explicit port resolve DNS `_minecraft._tcp.<host>` SRV records fail-closed (rejecting loopback, private, and CGNAT SRV targets unless `allow_private_targets` is enabled) before falling back to port `25565`.

---

## 5. Multiplexer, 3-Lane QoS, Resilience & Security

### 5.1 Strict 3-Lane Priority Scheduler (`schedQueue`)
Per-link cap: `maxQueuedFrames = 2,048` (`maxQueuedLane0Frames = 1,024`, `maxQueuedLane1Frames = 1,024`; passive non-fatal pushes apply `nonFatalQueueHeadroom = 64`):
- **Lane 0 (Control):** `STREAM_ACK`, `OPEN_STREAM`, `RESUME_STREAM`, `CLOSE_STREAM`, `PING`, `PONG`, `UDP_CLOSE`, and `< 512 B` forced-realtime retransmissions. Reserves **`128`** top slots (`lane0ReservedSlots = 128`) and is accounted separately in `controlRingBytes` with dedicated budget `max(4 MiB, maxMemoryBytes / 4)` (per-user limit `max(1 MiB, maxMemoryBytes / 8)`) so bulk saturation never starves control signaling.
- **Lane 1 (Realtime):** Small TCP `STREAM_DATA` (`< 512 B`, `lane1TCP` capped at `768` = `limitL1 - maxQueuedUDPFrames`) and quota-bounded `UDP_DATA` (`lane1UDP` capped at `maxQueuedUDPFrames = 256`, UDP capped at `max(maxBatchBytes/2, 1500)` per batch, `maxUDPFramesPerFairBatch = 8` alongside small TCP). Queued UDP frames are salvaged to a surviving link on `killLink`.
- **Lane 2 (Bulk):** Bulk TCP `STREAM_DATA` (`>= 512 B`, capped at `1,536` slots via `lane01ReservedSlots = 512`).

### 5.2 `AsyncStorage` Adaptation
When `caps.AsyncStorage == true`:
- Early stream shaping is disabled.
- `STREAM_ACK` coalescing batches ACKs every **`256 KiB`** or **`250 ms`** (eliminating excessive small `PUT` objects).
- Stall timeout floor rises to `defaultAsyncMinStallTimeout = 15 s` and handshake deadline to `AsyncStorageHandshakeTTL = 30 s`.

### 5.3 Liveness, Migration, Session Lifecycle & SSRF
- **Watchdog:** Distinguishes legitimate TCP/H2 backpressure (slow links or receiver read pauses) from dead or silently frozen connections by actively probing via HTTP/2 `PING` (`carrier.Pinger`, `1.2–2 s` timeout — `adaptiveBlackholeProbeTimeout` floored at `1 200 ms` and capped at `2 s` in `probeTxLink`, or lower down to `200 ms` when `FrozenSocketSilence` is explicitly configured) alongside E2E `FramePing`. On a `Pinger`-capable link, an HTTP/2 `PING` ACK extends the active TX stall window (`firstUnackedWriteNs` and `writeInFlightSinceNs`), whereas a failed or timed-out `PING` immediately evicts the link (`killLink`) and migrates streams seamlessly via `RESUME_STREAM` (`< 5 s` recovery on 16 KiB silent freezes). The deferral cap (`maxTxH2PingDeferrals = 12` consecutive deferrals without E2E RX progress) applies strictly on the `unackedWrite` check when no `SendBatch` is blocked (`isWriteInFlight == false && writeInFlightSinceNs == 0`) so a dead backend behind a healthy edge still escalates; on the active `writeInFlightSinceNs` path (`asymmetricSendStallTimeout = 5 s`, `isWriteInFlight == true`) or while `writeInFlightSinceNs != 0`, `PING` ACKs keep extending the stall window while total write duration remains bounded by `linkWriteTimeout` (`30 s`). Fresh `STREAM_ACK`/`FramePong` frames always clear `firstUnackedWriteNs`. Protection against false eviction during prolonged application read pauses is guaranteed on carriers implementing `carrier.Pinger` (all production HTTP/2 modes); on abstract or test carriers without `carrier.Pinger`, a complete socket read stall `> 2.5 s` is indistinguishable from a frozen TCP connection and normally triggers seamless stream migration without data loss. In asymmetric `packet-up` (`upSameAsDn == false`), `Pinger.Ping` probes both `upConn` and `dnConn` in parallel (and `packetUpPostTimeout = 6 s` with `forceCloseConn` independently detects dead uplinks in `< 10 s`). Silent links after peer migration are marked `suspectFrozen` and probed promptly.
- **Drainer:** Proactively rotates links with jitter on age/volume (with ~2–3% typical retransmission overhead on in-flight chunks during drain) and at **`3/4 × 2^23`** records on client for `AES-128-GCM` (soft-drain at `2^23 - 32`, server `CloseNotify` at `7/8 × 2^23`); scales idle pools down to 0-link standby after `idle_pool_timeout`.
- **Fail-Fast Permanent Errors & SessionClose Propagation:** `Session.Start()` fails fast on non-retryable carrier errors (`carrier.ErrPermanent` such as `tls_cert_sha256` pin mismatch and `carrier.ErrAuthRejected` such as HTTP `404` gate rejection). Server-initiated `KickUser` / `DELETE /api/v1/users/{name}` propagates `EnvelopeFlagSessionClose` to immediately close the client `mux.Session` and tear down local proxied TCP sockets.
- **Closed-Session & UDP-Flow Tombstones (`closedSessions` / `closedUDPFlows`), Dynamic Fairness & Flow Cap:** `closedSessions` prevents zombie re-attachment of in-flight links after `Session.Close`, `reaper` eviction, or Control API `KickUser` with FIFO tombstone refresh on duplicate entries; `closedUDPFlows` (`30 s` TTL, capped at `4096`) prevents late UDP datagrams from resurrecting closed flows. Server ring memory fairness dynamically adapts per-user caps via `perUserRingLimit()`, and simultaneous FullCone UDP flows are hard-capped at **`MaxUDPFlowsPerSession = 128`** per session to bound socket and memory consumption.
- **Pre-KEM Session Quota Gate (`SetUserQuotaChecker`):** Enforces per-user active session limits before ML-KEM-1024 decapsulation so over-quota floods cannot exhaust CPU.
- **Singleflight Session Init:** Serializes cold session startup in `xwallclient` with transport-specific dial timeouts: `15 s` for `h2` / `xmine` and `45 s` for `xdrop`.
- **IPv4-Mapped IPv6 Policy (Unconditional) & SSRF Policy (`allow_private_targets: false`):** IPv4-mapped IPv6 addresses (`::ffff:0:0:0/96`, checked via `Is4In6()` unconditionally before `Unmap()`) are **unconditionally rejected** across all local ingress interfaces (`SOCKS5 TCP`, `SOCKS5 UDP`, and `HTTP CONNECT`), wire address codecs, and server outbound resolvers — regardless of `allow_private_targets`. When `allow_private_targets: false`, outbound dialing additionally blocks loopback, RFC1918, link-local/metadata (`168.63.129.16/32`), CGNAT, benchmark, `0.0.0.0/8`, `240.0.0.0/4`, `decoy_url` hosts, and extended non-global IPv6 prefixes across both TCP and UDP outbound paths (and custom dialers via `wrapSafeCustomDial`).

### 5.4 Lock Hierarchy
Strict lock order (never inverted):
`ServerRegistry.mu -> Session.mu -> Stream.mu -> schedQueue.mu`
Leaf locks (never acquire another lock while held): `Session.retxMu`, `linkConn.rttMu`, `UDPFlow.rxMu`.

### 5.5 Share URI, Config Strictness, CLI & Control API
- **Canonical `xwall://` URI (`config.ParseURI` / `xwallclient.ValidateURI`):** Supports both HTTP/2 modes (`stream`, `split`, `packet-up`) and `XMINE` (`xwall://<psk>@<host>:<port>?mode=xmine&pbk=<b64url>[&mc_ver=777&mc_host=<host>&mc_user=<name>&ul_mbps=<n>&pool=1&idle=120s&cipher=aes-256-gcm]#<name>`). Literal IPv6 hosts MUST be bracketed (`[ipv6]:port`); bare IPv6 authorities, Unicode Bidi/zero-width format characters (`unicode.Cf`), and control characters in `#fragment` (`> 128` runes or C0/C1/DEL) are rejected with `ErrInvalidURI`.
- **Strict JSON Config & Log Hygiene:** `LoadServerConfig` and `LoadClientConfig` (including `xmine` blocks) enforce `DisallowUnknownFields`, reject trailing JSON tokens and Unicode `Cf` characters, validate key/API-token entropy, and omit secret `Path`/`Prefix` values from startup logs.
- **CLI Utilities:** `xwall check -c <config.json> [-type auto|server|client]` validates server/client configs offline without opening sockets; `xwall ctl -c <server.json> <status|users|useradd <name> [-psk <base64url>]|userdel <name>|kick <name>>` reads `api_listen`/`api_token` from `server.json` and manages the loopback Control API with HTTP redirects explicitly disabled (`CheckRedirect` returns `http.ErrUseLastResponse`) so Bearer tokens cannot leak across redirects.
- **Runtime-Only Control API Mutations:** `POST /api/v1/users` (which rejects case-insensitive duplicate JSON keys) and `DELETE /api/v1/users/{name}` apply immediately in memory and explicitly return `"persistent": false` to remind operators to update `server.json` (or reload via `SIGHUP`) for persistence across restarts.
