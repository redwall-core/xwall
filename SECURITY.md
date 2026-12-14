# Security Policy

## Supported Versions

| Version | Supported | Go Toolchain |
|---|---|---|
| `v2.0.x` | Yes | Go `1.27.5+` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, cryptographic flaws, active-probe oracle leaks, or SSRF bypasses.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on this repository. Include:

- A clear description of the issue and affected component (`internal/crypto`, `internal/carrier/h2`, `internal/carrier/xdrop`, `internal/mux`, `internal/proxy`, `cmd/xwall`).
- Minimal reproduction steps or proof-of-concept test.
- Suggested impact assessment.

## Security Design Scope

- **Cryptographic primitives:** Go stdlib `crypto/*` and `golang.org/x/crypto` only (`X25519`, `ML-KEM-1024`, `HKDF-SHA384`, `SHA-384`, `AES-256-GCM`, `AES-128-GCM`, `ChaCha20-Poly1305`).
- **Pre-auth boundary:** Unauthorized probes must receive uniform `404` / decoy responses without allocating session state or emitting `HTTP 200 OK`.
- **Egress boundary:** `allow_private_targets` defaults to `false` and blocks loopback, RFC1918, link-local/metadata, CGNAT, and `::ffff:0:0:0/96` targets across both TCP and UDP.
- **Control plane boundary:** `stats_listen` and `api_listen` are restricted to loopback interfaces, require Bearer authentication (`>= 32` ASCII chars) on `/api/v1/*`, and never expose user PSKs.
