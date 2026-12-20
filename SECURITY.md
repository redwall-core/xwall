# Security Policy

## Supported Versions

| Version | Supported | Go Toolchain |
|---|---|---|
| `v2.1.x` | Yes | Go `1.27.5+` |
| `v2.0.x` | No — upgrade to `v2.1.x` | Go `1.27.5+` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, cryptographic flaws, active-probe oracle leaks, or SSRF bypasses.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on this repository. Include:

- A clear description of the issue and affected component (`internal/crypto`, `internal/carrier/h2`, `internal/carrier/xdrop`, `internal/carrier/xmine`, `internal/mux`, `internal/proxy`, `cmd/xwall`).
- Minimal reproduction steps or proof-of-concept test.
- Suggested impact assessment.

## Security Design Scope

- **Cryptographic primitives:** Go stdlib `crypto/*` and `golang.org/x/crypto` only (`X25519`, `ML-KEM-1024`, `HKDF-SHA384`, `HKDF-SHA256`, `SHA-384`, `AES-256-GCM`, `AES-128-GCM`, `ChaCha20-Poly1305`, plus `AES-128-CTR` data-plane framing and decoy-only Mojang `AES-128-CFB8` in `XMINE`).
- **Pre-auth boundaries:**
  - HTTP/2 modes: unauthorized probes (including unknown 40-byte `packet-up` chunk `_sid` tokens) are rate-limited (`allowPreGate`) and receive uniform `404` / decoy responses without allocating session state or emitting `HTTP 200 OK`. Static `decoy_root` serving is confined via `os.OpenRoot` (blocking symlink/junction escapes), and `decoy_url` enforces `ResponseHeaderTimeout`, response body size caps, and extended IPv6/IPv4-mapped SSRF prefixes.
  - `XMINE`: `0 B/op` `O(1)` masked-UID HMAC gate with per-IP rate limiting, monotonic replay cache, and bounded concurrency semaphores (`globalPreAuthSem = 512`, `maxPreAuthPerIP = 16`, `rsaDecryptSem`, `fallbackSem = 128`) prevents CPU/FD amplification across thousands of users; non-matching clients unconditionally take a constant 2× RSA-1024 decoy/fallback path with realistic Mojang sessionserver latency (`120..260 ms`).
- **RFC 9113 HTTP/2 ingress hardening:** `chromeH2Conn` enforces `SetMaxReadFrameSize(16384)`, strict ingress flow-control accounting with a coalescing 16-KiB stream receive buffer against small-frame memory amplification DoS, caps 0-byte `CONTINUATION` floods (`h2MaxContinuations = 64`) and `1xx` informational responses (`<= 5`), applies a `2 s` write deadline on control replies in `readLoop`, enforces `forbidBody` on `HEAD`/`204`/`304`, and rejects `PUSH_PROMISE`, idle-stream frames, `101 Switching Protocols`, malformed headers, and mismatched `Content-Length`.
- **Configuration & input boundaries:** Strict JSON decoding (`DisallowUnknownFields` + trailing-token rejection) applies across server, client, and `XMINE` configs, case-insensitive duplicate JSON keys are rejected in Control API mutations, Unicode Bidi/zero-width format characters (`unicode.Cf`) are rejected in URIs and `XMINE` fields, and `validateKeyEntropy`/`validateAPIToken` reject weak keys/tokens at load and API ingestion time.
- **Egress & redirect boundaries:** `allow_private_targets` defaults to `false` and blocks loopback, RFC1918, link-local/metadata, CGNAT, and `::ffff:0:0:0/96` targets across both TCP and UDP (with `Is4In6()` rejected unconditionally before `Unmap()` on all ingress and outbound paths). Automatic HTTP redirects are disabled (`http.ErrUseLastResponse`) in both `xwall ctl` and `XDrop` (`s3` / `gdrive`).
- **Control plane boundary:** `stats_listen` and `api_listen` are restricted to loopback interfaces, require high-entropy Bearer authentication (`>= 32` ASCII chars) on `/api/v1/*`, never expose user PSKs, and omit secret `Path`/`Prefix` values from startup logs.
- **Automated vulnerability scanning:** CI runs `govulncheck ./...` (`0` vulnerabilities on `v2.1.1`) on every push, pull request, and weekly schedule to catch Go stdlib and module CVEs early, alongside Dependabot monitoring for Go modules and GitHub Actions.
