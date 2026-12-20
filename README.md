# xwall v2.1.1

[English](README.md) | [Русский](README.ru.md)

**xwall** is a high-performance, TCP-only VPN transport and stream-multiplexing engine engineered for high-censorship networks (TSPU / DPI) with strict focus on **ultra-low latency** for messengers, web browsing, and interactive applications, **zero-drop stream migration**, and **post-quantum end-to-end encryption**.

![xwall v2.1.1 Transport Modes Throughput](docs/assets/bench-transports.svg)

---

## Architecture Overview

`xwall v2.1.1` uses a clean 3-layer modular stack:

```text
+-----------------------------------------------------------------------------+
|  Local Inbound (Client: SOCKS5 TCP+UDP + HTTP CONNECT) / Outbound (Server)  |
+-----------------------------------------------------------------------------+
|  Layer 3: Resilient Multiplexer (internal/mux)                              |
|    - 3-Lane Priority QoS: Lane 0 Control | Lane 1 Realtime | Lane 2 Bulk   |
|    - Zero-Drop Stream Migration (16 KiB -> 4 MiB rings, max_memory_mb)     |
|    - FullCone UDP-over-TCP + Proactive Jittered Link Rotation               |
+-----------------------------------------------------------------------------+
|  Layer 2: E2E Post-Quantum Handshake & Envelope (internal/crypto)           |
|    - X25519 (static + ephemeral) + ML-KEM-1024 + 256-bit PSK (HKDF-SHA384) |
|    - Zero-Alloc AEAD Envelopes (AES-256-GCM default, ChaCha20, AES-128-GCM)|
|    - Pre-Auth Gates (Cookie: _sid for H2 / O(1) RSA-1024 HMAC for XMINE)   |
+-----------------------------------------------------------------------------+
|  Layer 1: Pluggable Carrier (internal/carrier)                              |
|    - HTTP/2 over uTLS TLS 1.3 (Chrome 155 chromeH2Conn: stream/split/pkt)  |
|    - XMINE Minecraft Java Edition Online Mode TCP Masquerade (:25565)      |
|    - XDrop Async Object Storage (S3 SigV4 / Google Drive API v3)            |
+-----------------------------------------------------------------------------+
```

### Transport Mode Selection Matrix

| Mode | Carrier | Best For | CDN / Buffering WAF | Whitelist / Cloud-Only Networks | Client TCP Budget (Default) |
|---|---|---|---|---|---|
| **`stream`** (default) | HTTP/2 full-duplex `POST` (`application/grpc`, Chrome 155 `chromeH2Conn`) | Direct VPS behind Nginx (`grpc_pass`) or standalone TLS | **Yes on Cloudflare** with `gRPC: ON` (requires unbuffered full-duplex H2) | No | `pool_size=2 × h2_streams=1` = **2 TCP** (peak 3 during rotation) |
| **`split`** | HTTP/2 `GET` downlink + streaming `POST` uplink (`chromeH2Conn`) | Unbuffered reverse proxies, asymmetric downlink/uplink (`dl`) | **No on Cloudflare** (blocked by POST buffering; requires `proxy_request_buffering off`) | No | **2–4 TCP** (separate `dl` supported) |
| **`packet-up`** | HTTP/2 `GET` downlink + finite chunked `POST`s (`chromeH2Conn`) | **Cloudflare CDN**, buffering WAFs, strict HTTP proxies | **Yes** (works behind any buffering CDN/WAF, no `gRPC` toggle needed) | No | **2 TCP** (finite `256 KiB` POSTs, `204 No Content`) |
| **`xmine`** | Direct TCP `:25565` Minecraft Java Online Mode masquerade (`AES-128-CTR`) | Direct VPS without domain, Nginx, or TLS; built-in SLP decoy or `fallback_addr` to real Minecraft; optional `max_upload_mbps` | No (direct TCP `:25565`) | No (not for strict cloud-only whitelists) | `pool_size=1` = **1 TCP** |
| **`xdrop` (`s3`)** | S3-compatible object storage (SigV4 over uTLS, `0 LIST` data plane) | Networks allowing only domestic/cloud S3 endpoints | N/A (object storage API) | **Yes** (Yandex Cloud, VK Cloud, AWS, R2, etc.) | `pool_size=1` (standard HTTPS to S3) |
| **`xdrop` (`gdrive`)** | Google Drive API v3 (OAuth2 over uTLS, `files.list` lookups) | Low-bandwidth / emergency whitelist fallback when Google APIs are allowed | N/A (Google Drive API) | **Yes** (higher latency than S3) | `pool_size=1` (standard HTTPS to Drive) |

---

## Quick Start

### 1. Build (Requires Go 1.27.5+)

```bash
git clone https://github.com/redwall-core/xwall.git
cd xwall
make build
# Binary: bin/xwall (or bin/xwall.exe on Windows)
```

### 2. Generate Keys, Tokens & Validate Configs

```bash
./bin/xwall keygen                         # Generates server X25519 private_key, server_pub_key, and 256-bit PSK
./bin/xwall gentoken                       # Generates a 43-char base64url api_token for the Control API
./bin/xwall adduser alice                  # Generates a new user JSON entry and H2 + XMINE URI templates (-transport=all|h2|xmine)
./bin/xwall adduser -transport=xmine bob   # Generates an XMINE user JSON entry and mode=xmine URI template
./bin/xwall check -c server.json           # Validates any server or client JSON config offline (-type auto|server|client)
```

### 3. Deploy Server Behind Nginx (`h2c` over Unix Socket)

1. Copy [examples/server.example.json](examples/server.example.json) to `/etc/xwall/server.json` and fill in `private_key`, `users`, `path`, and `api_token`.
2. Configure Nginx using [examples/nginx-stream.example.conf](examples/nginx-stream.example.conf) (`proxy_protocol` SNI router + TLS 1.3 `X25519MLKEM768` + `grpc_pass` for `stream` and `proxy_pass` for `split`/`packet-up`) and host a real static website in `/var/www/decoy`.
3. Validate with `./bin/xwall check -c /etc/xwall/server.json` and install the hardened systemd unit [examples/xwall.service](examples/xwall.service):

```bash
sudo systemctl enable --now xwall
```

### 4. Deploy `XMINE` (Direct TCP `:25565`, No Domain/Nginx/TLS Required)

1. Copy [examples/server-xmine.example.json](examples/server-xmine.example.json) to `/etc/xwall/server.json`, fill in `private_key` and `users` (generated via `xwall keygen` / `xwall adduser -transport=xmine`), and optionally set `xmine.fallback_addr` to a real local Minecraft server or tune `xmine.max_upload_mbps`.
2. Validate and run:

```bash
./bin/xwall check -c /etc/xwall/server.json
./bin/xwall server -c /etc/xwall/server.json
```

3. On the client, use [examples/client-xmine.example.json](examples/client-xmine.example.json) or launch directly from an `xwall://...?mode=xmine` URI, and manage the server via `xwall ctl`:

```bash
./bin/xwall ctl -c /etc/xwall/server.json status
```

### 5. Deploy Behind Cloudflare CDN (`packet-up`)

On the server, keep `transport: "h2c"` behind Nginx (no changes needed; `packet-up` works even when Cloudflare buffers POST request bodies). On the client:

```json
{
  "socks5_listen": "127.0.0.1:10808",
  "server_addr": "edge.example.com:443",
  "server_pub_key": "<server_pub_key>",
  "psk": "<user_psk>",
  "sni": "edge.example.com",
  "path": "/cdn/replace-with-random-path",
  "split_path": "/cdn/replace-with-random-post",
  "h2_mode": "packet-up",
  "max_each_post_bytes": 262144,
  "packet_up_concurrency": 2,
  "h2_streams": 1,
  "pool_size": 2
}
```

### 6. Deploy `XDrop` Over S3 (Separate IAM Keys + Lifecycle Rule)

1. Create a private S3 bucket and configure a **Bucket Lifecycle Rule** expiring objects under your `prefix` (e.g. `sync/`) after **1 day** as a safety net.
2. Create **two separate IAM credentials**:
   - **Server key:** `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject`, `s3:ListBucket` on `sync/*`.
   - **Client key (least-privilege):** use [examples/xdrop-s3-iam-policy.example.json](examples/xdrop-s3-iam-policy.example.json) — grants only `PutObject` on `k/<tag>*` + `u/<tag>/*/c2s/*` and `GetObject` on `u/<tag>/*/s2c/*` (**no `s3:ListBucket`**, **no `s3:DeleteObject`**).
3. Start the server with [examples/xdrop-server.example.json](examples/xdrop-server.example.json) and the client with [examples/xdrop-client.example.json](examples/xdrop-client.example.json).

### 7. Run Client (JSON Config or `xwall://` URI)

```bash
./bin/xwall client -c client.json
# Or directly from a share URI (H2 or XMINE):
./bin/xwall client -u "xwall://<psk>@edge.example.com:443?pbk=<pub>&path=/api/secret&mode=packet-up#Edge-01"
./bin/xwall client -u "xwall://<psk>@play.example.com:25565?mode=xmine&pbk=<pub>&mc_host=play.example.com#SMP-01"
```

For desktop GUI proxy clients with TUN support, see the companion fork **xwall-meta**.

---

## Configuration Reference

### `server.json`

| Field | Type | Default | Description |
|---|---|---|---|
| `listen` | `string` | required (`h2c`/`tls`/`xmine`) | `"unix:/dev/shm/xwall.sock"` or `"host:port"` (e.g. `"0.0.0.0:25565"` for `xmine`). Unused when `transport: "xdrop"`. |
| `transport` | `string` | `"h2c"` | `"h2c"` (behind reverse proxy), `"tls"` (standalone TLS 1.3 + H2), `"xmine"` (Minecraft Java TCP), or `"xdrop"`. |
| `path` | `string` | required (`h2c`/`tls`) | Secret HTTP/2 path (`2..128` chars, leading `/`, no `//` or `..`). |
| `split_path` | `string` | `""` | Optional separate POST uplink path for `split` and `packet-up` modes. |
| `tls_cert`, `tls_key` | `string` | `""` | PEM certificate & key paths (required when `transport: "tls"`). |
| `decoy_root`, `decoy_url` | `string` | `""` | Static decoy directory (confined via `os.OpenRoot` against symlink/junction escapes) or upstream HTTP decoy URL with SSRF/timeout/body-size limits (mutually exclusive). |
| `private_key` | `string` | required | 32-byte server X25519 static private key (raw base64url). |
| `psk` | `string` | `""` | Single-user 32-byte PSK (mapped to `"default"`). Mutually exclusive with `users`; both may be omitted if `api_listen` is set. |
| `users` | `[]object` | `[]` | Named multi-user credentials `[{"name": "...", "psk": "..."}]` (up to `10,000` users). Mutually exclusive with `psk`; both may be omitted if `api_listen` is set. |
| `stats_listen` | `string` | `""` | Loopback-only HTTP address (e.g. `"127.0.0.1:9090"`) serving `GET /stats`. |
| `api_listen`, `api_token` | `string` | `""` | Loopback-only Control API address (`/api/v1/*`) and Bearer token (`32..256` ASCII chars). |
| `allow_private_targets` | `bool` | `false` | Permit dialing loopback/RFC1918/link-local targets. Keep `false` in production (SSRF protection). |
| `split_h1_early_response` | `bool` | `false` | Send immediate HTTP 200 on HTTP/1.1 split POST. Keep `false` behind Nginx `proxy_pass`. |
| `trust_proxy_headers` | `bool` | `false` | Trust `X-Real-IP` on TCP listeners (`unix:` listeners always trust `X-Real-IP`) and `PROXY v1/v2` peers in `xmine`. |
| `session_idle_timeout_sec` | `int` | `300` | Idle session reap timeout in seconds (`<= 2592000`). |
| `max_memory_mb` | `*int` | `256` | Global server stream ring memory budget in MiB (`0` disables limit; `<= 1048576`). |
| `xdrop` | `object` | `null` | Required when `transport: "xdrop"` (see XDrop table below). |
| `xmine` | `object` | `null` | Optional tuning block when `transport: "xmine"` (see XMINE table below). |

### `client.json`

| Field | Type | Default | Description |
|---|---|---|---|
| `socks5_listen` | `string` | `"127.0.0.1:10808"` | Local SOCKS5 (TCP + UDP ASSOCIATE) and HTTP CONNECT listener. |
| `allow_insecure_bind` | `bool` | `false` | Allow non-loopback `socks5_listen` without authentication. |
| `transport` | `string` | `"h2"` | `"h2"`, `"xmine"`, or `"xdrop"`. |
| `server_addr` | `string` | required (`h2`/`xmine`) | Primary `host:port` endpoint (or `host` in `xmine` for DNS `_minecraft._tcp` SRV lookup → `:25565`). |
| `downlink_addr` | `string` | `""` | Optional separate downlink `host:port` (`split` / `packet-up`). |
| `downlink_sni` | `string` | `""` | Optional SNI override for `downlink_addr`. |
| `server_pub_key`, `psk` | `string` | required | Server X25519 public key and 32-byte PSK (raw base64url). |
| `sni` | `string` | from `server_addr` | TLS ClientHello SNI (required when `server_addr` is an IP literal in `h2`). |
| `path`, `split_path` | `string` | required (`h2`) / `""` | Secret HTTP/2 path and optional separate POST uplink path. |
| `h2_mode` | `string` | `"stream"` | `"stream"`, `"split"`, or `"packet-up"`. |
| `max_each_post_bytes` | `int` | `262144` | Max payload per finite POST in `packet-up` mode (`65536..4194304`). |
| `packet_up_concurrency` | `int` | `2` | Concurrent in-flight POSTs per link in `packet-up` mode (`1..4`). |
| `fingerprint` | `string` | `"chrome"` | uTLS profile: `"chrome"` (`HelloChrome_155`), `"firefox"`, `"safari"`, or `"randomized"`. |
| `h2_streams` | `int` | `1` | Concurrent HTTP/2 streams per TLS connection (`1..4`). |
| `cipher` | `string` | `"aes-256-gcm"` | E2E AEAD cipher: `"aes-256-gcm"`, `"chacha20-poly1305"`, or `"aes-128-gcm"`. |
| `pool_size` | `int` | `2` (`1` for `xmine`/`xdrop`) | Logical carrier links per direction (`1..16`). |
| `bind_addr` | `string` | `""` | Optional local outbound IP bind address. |
| `tls_cert_sha256` | `string` | `""` | Optional 64-hex SHA-256 leaf or SPKI pin for `server_addr` (`h2`). |
| `downlink_tls_cert_sha256` | `string` | `""` | Optional 64-hex SHA-256 pin for `downlink_addr` (inherits `tls_cert_sha256`). |
| `idle_pool_timeout` | `string` | `"120s"` (`h2`/`xmine`) / `xdrop.sleep_after_sec` | Idle pool scale-down threshold (`"0s"` disables). |
| `xdrop` | `object` | `null` | Required when `transport: "xdrop"`. |
| `xmine` | `object` | `null` | Optional tuning block when `transport: "xmine"`. |

### `xmine` Block (`server.json` & `client.json`)

| Field | Scope | Type | Default | Description |
|---|---|---|---|---|
| `protocol_version` | Server & Client | `int` | `777` (`26.3`) | Minecraft Java protocol version (`>= 766`; verified against vanilla `1.21.11` / `774`). |
| `version_name` | Server | `string` | `"26.3"` | Version string advertised in Server List Ping responses. |
| `motd` | Server | `string` | `"A Minecraft Server"` | Server List Ping description (plain string or JSON chat component). |
| `max_players` | Server | `*int` | `20` | Advertised max player slots (explicit `0` is preserved). |
| `fake_online_players` | Server | `bool` | `false` | Advertise smooth synthetic online count with valid UUIDv4 `sample` entries instead of honest `0`. |
| `enforces_secure_chat` | Server | `*bool` | `true` | Advertised `enforcesSecureChat` SLP field matching vanilla Online Mode servers. |
| `favicon_path` | Server | `string` | `""` | Optional path to a `64×64` PNG server icon (`<= 128 KiB`). |
| `kick_message` | Server | `string` | unverified username | JSON chat component sent in encrypted `AES-128-CFB8` `Login Disconnect` to non-`xwall` clients. |
| `fallback_addr` | Server | `string` | `""` | Optional real Minecraft server `host:port` to proxy non-`xwall` SLP/Login/Play traffic (`10 s` status / `60 s` Play idle timeout). |
| `proxy_protocol` | Server | `bool` | `false` | Parse `PROXY v1/v2` headers for per-IP rate limiting behind `nginx stream{}` (requires trusted peers / `trust_proxy_headers: true`). |
| `server_address` | Client | `string` | from `server_addr` | Hostname sent inside the Minecraft `Handshake` packet. |
| `username` | Client | `string` | deterministic | Optional Minecraft player name (`3..16` `[A-Za-z0-9_]`); omitted generates a plausible deterministic nickname. |
| `max_upload_mbps` | Server & Client | `float64` | `0` | Optional stealth upload cap (`0` = unlimited, or `0.5..1000`). Shapes client `SendBatch` and server per-session Lane-2 bulk TCP while Lane-0 control and Lane-1 UDP/interactive TCP bypass it. |

### `xdrop` Block (`server.json` & `client.json`)

| Field | Type | Default | Description |
|---|---|---|---|
| `backend` | `string` | `"s3"` | `"s3"` (AWS SigV4) or `"gdrive"` (Google Drive API v3). |
| `endpoint`, `region`, `bucket` | `string` | required (`s3`) | S3 HTTPS endpoint URL, signing region, and bucket name. |
| `access_key`, `secret_key`, `session_token` | `string` | required (`s3`) | S3 credentials (and optional temporary STS token). |
| `path_style` | `bool` | `false` | Use `https://endpoint/bucket/key` instead of virtual-hosted style. |
| `folder_id`, `client_id`, `client_secret`, `refresh_token` | `string` | required (`gdrive`) | Google Drive target folder ID and OAuth2 credentials. |
| `token_url`, `api_base_url` | `string` | Google defaults | Optional HTTPS endpoint overrides for `gdrive`. |
| `prefix` | `string` | `"xdrop"` | Object key namespace prefix: `[A-Za-z0-9._/-]` only (no `..`, `//`, spaces, or control characters). |
| `fronting_addr`, `fronting_port` | `string` / `int` | `""` / `0` | Optional TCP dial override for domain fronting (`0..65535`). |
| `fingerprint` | `string` | `"chrome"` | uTLS fingerprint (`chrome`, `firefox`, `safari`, `randomized`). |
| `tls_cert_sha256` | `string` | `""` | Optional 64-hex leaf/SPKI SHA-256 pin for S3 or Drive API endpoint. |
| `token_tls_cert_sha256` | `string` | `""` | Optional 64-hex leaf/SPKI SHA-256 pin for Drive OAuth2 `token_url` (`gdrive` only). |
| `bind_addr` | `string` | `""` | Optional local outbound IP bind address. |
| `preset` | `string` | `"balanced"` | Timing preset: `"eco"` (`1 MiB` / `15s` sleep), `"balanced"` (`512 KiB` / `10s`), `"fast"` (`256 KiB` / `5s`). |
| `segment_bytes` | `int` | preset | Max object size (`65536..4194304`). |
| `send_interval_ms`, `active_poll_ms`, `wake_max_poll_ms`, `sleep_poll_ms`, `sleep_after_sec` | `int` | preset | Fine-grained 3-phase polling overrides. |
| `concurrency` | `int` | preset (`1..4`) | Parallel in-order prefetch workers. |
| `missing_segment_timeout_ms`, `session_ttl_sec` | `int` | `30000` / `120` | Gap timeout and server-side idle link TTL. |
| `discovery_mode` | `string` | `"auto"` | `"auto"` (`GET` for `<= 10` users, `LIST` for `> 10`), `"get"`, or `"list"`. |
| `poll_jitter_pct` | `*int` | `25` | Cryptographic symmetric poll jitter (`0..50`%). |
| `night_hours`, `night_utc_offset`, `night_scale` | `string` / `int` | `""` / `0` / `1` | Sleep-phase night window (`"HH:MM-HH:MM"`), UTC offset (`-12..+14`), multiplier (`1..6`). |
| `max_rate_mbps` | `int` | `0` | Optional outbound `PUT` throughput cap in Mbps (`0..1000`, `0` = unlimited). |

### Canonical `xwall://` Share URI

HTTP/2 (`stream`, `split`, `packet-up`):

```text
xwall://<base64url_psk>@<host>:<port>?pbk=<base64url_pub>&path=<secret_path>[&split_path=<path>][&sni=<domain>][&mode=stream|split|packet-up][&fp=chrome|firefox|safari|randomized][&pool=2][&idle=120s][&h2_streams=1][&dl=<host:port>][&dl_sni=<domain>][&pcs=<64hex>][&dl_pcs=<64hex>][&cipher=aes-256-gcm]#<NodeName>
```

`XMINE` (`mode=xmine`):

```text
xwall://<base64url_psk>@<host>:<port>?mode=xmine&pbk=<base64url_pub>[&mc_ver=777][&mc_host=<domain>][&mc_user=<name>][&ul_mbps=<n>][&pool=1][&idle=120s][&cipher=aes-256-gcm]#<NodeName>
```

Literal IPv6 hosts must be bracketed (`[2001:db8::1]:443`). Applications embedding `pkg/xwallclient` can validate URIs upfront with `xwallclient.ValidateURI(uri)`.

### CLI Utilities & Control API (Loopback-Only)

- **`xwall check -c <config.json> [-type auto|server|client]`**: offline syntax, key-entropy, and strict JSON schema validation (`DisallowUnknownFields`, conflicting transport-field checks, and Unicode Bidi/`Cf` rejection).
- **`xwall ctl -c <server.json> <status|users|useradd <name> [-psk <base64url>]|userdel <name>|kick <name>>`**: loopback Control API CLI client (reads `api_listen` and `api_token` directly from `server.json`, with automatic HTTP redirects disabled via `http.ErrUseLastResponse`).
- **`GET /stats`** (on `stats_listen`): JSON snapshot of active sessions, active streams, active UDP flows, ring memory usage, per-user byte counters, and `total_retx_bytes`.
- **Authenticated Control API** (on `api_listen`, requires `Authorization: Bearer <api_token>` and loopback `Host`):
  - `GET /api/v1/health` — liveness check.
  - `GET /api/v1/stats` — full metrics snapshot.
  - `POST /api/v1/stats/reset` — reset byte counters globally or for `{"user": "alice"}`.
  - `GET /api/v1/users` — returns `{"users": [...]}` array of `UserStatsSnapshot` objects (`name`, `bytes_in`, `bytes_out`, `active_sessions`, etc.; never leaks PSKs).
  - `POST /api/v1/users` — hot-add user `{"name": "bob", "psk": "..."}` (returns `"persistent": false` — runtime-only until written to `server.json`).
  - `DELETE /api/v1/users/{name}` — hot-remove user and kick active sessions (returns `"persistent": false`).
  - `POST /api/v1/users/{name}/kick` — immediately terminate all active sessions for `{name}`.
- **Hot-Reload (`SIGHUP` on Unix):** reloads `users[]` and TLS certificates without dropping unaffected active sessions.

---

## Threat Model & Design Trade-offs

- **TCP-Only Carrier, QoS Envelope & UDP Limits:** Application UDP rides inside TCP (FullCone UDP-over-TCP, hard-capped at `MaxUDPFlowsPerSession = 128` simultaneous UDP flows per session). This eliminates UDP blocking/throttling by TSPU/DPI, at the cost of inheriting TCP congestion control and head-of-line blocking under severe packet loss or 100% physical link saturation; proactive carrier link rotation under continuous bulk load carries ~2–3% typical retransmission overhead.
- **Unconditional IPv4-Mapped IPv6 Rejection:** IPv4-mapped IPv6 targets (`::ffff:0:0:0/96`) are rejected unconditionally across all ingress interfaces (`SOCKS5 TCP` `REP=0x08`, `SOCKS5 UDP`, and `HTTP CONNECT` `400 Bad Request`) and wire/outbound paths regardless of `allow_private_targets`.
- **Warm Pool vs. TLS 1.3 0-RTT:** Rather than relying on replayable TLS 1.3 0-RTT early data, `xwall` maintains a small warm pool (`pool_size=2` for H2, `pool_size=1` for XMINE) with uTLS TLS PSK resumption so new logical streams open in 1 RTT (`50.6 ms` at 50 ms RTT vs. `112.1 ms` cold). Non-retryable failures (`tls_cert_sha256` pin mismatch, `404` gate rejection, `XMINE` prologue auth rejection) fail fast in `Session.Start()`.
- **HTTP/2 Chrome 155 Wire Parity (`chromeH2Conn`) & CDN Intermediaries:** Client-to-server HTTP/2 traffic uses `chromeH2Conn` over `uTLS HelloChrome_155` (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`), matching Chrome 155's 4-setting preface, `15 MiB` initial connection window, half-window `WINDOW_UPDATE` cadence, and burst-batched `16,401 B` TLS 1.3 records with zero split-tail records (lifting warm `packet-up` bursts up to `91.8–103.0 MiB/s`). A TLS-terminating CDN or reverse proxy (such as Cloudflare in `packet-up` mode) still observes cleartext HTTP/2 paths, request timing, and `Cookie: _sid` metadata, while all application payloads and destination addresses remain E2E encrypted inside `Envelope` records.
- **`XMINE` Masquerade Scope & Honest Boundaries:** `XMINE` disguises direct TCP `:25565` traffic as a vanilla Minecraft Java Edition Online Mode server (including Legacy Ping, vanilla-ordered SLP, `0 B/op` `O(1)` RSA-1024-indistinguishable gate, and constant 2× RSA + Mojang `AES-128-CFB8` fallback), reaching `149.4 MiB/s` median (peak `160.9 MiB/s`) on a single loopback TCP link. Pairing `fallback_addr` with a real Minecraft server provides full active-probe indistinguishability, and `max_upload_mbps` shapes sustained bulk uploads (Lane-2 only) to avoid anomalous sustained upstream bursts on game ports. Like any direct-VPS TCP protocol, `XMINE` does not bypass strict cloud-only/domain-whitelist networks (use `XDrop` for those).
- **Active Probing & Decoy Discipline:** On HTTP/2 modes, any request with a missing/invalid `_sid` cookie, wrong path, expired timestamp, incomplete `POST`, or replay receives a uniform `404` / decoy response without body-length or timing oracles before `HTTP 200 OK` is ever emitted. Always host a realistic static site in `decoy_root` (confined via `os.OpenRoot`, or Nginx with `proxy_intercept_errors on`, `grpc_intercept_errors on`, `msie_padding off`, and `@decoy_404`).
- **Cryptographic Caveats:** Data confidentiality and PQ key agreement follow CNSA 2.0 levels (`ML-KEM-1024`, 256-bit `PSK`, `HKDF-SHA384`, `AES-256-GCM`) hybridized with `X25519`. Static server authentication uses `X25519 + PSK` (not PQ signatures). Compromising the server's static private key `S_priv` allows passive correlation of the 4-byte masked `UserID` tag (H2) or 8-byte masked `UID` (XMINE) across handshakes.
- **XDrop Operational Security:** Always provision separate least-privilege IAM keys for clients (no `ListBucket`, no `DeleteObject`) and configure a 1-day S3 Lifecycle Rule on the bucket prefix.

---

## Documentation

- [Protocol Specification (EN)](docs/PROTOCOL.md) | [Спецификация протокола (RU)](docs/PROTOCOL.ru.md)
- [Benchmarks & Charts (EN)](docs/BENCHMARKS.md) | [Бенчмарки и графики (RU)](docs/BENCHMARKS.ru.md)
- [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## License

See [LICENSE](LICENSE).
