// Package crypto implements the xwall v2.0.0 end-to-end post-quantum
// cryptographic layer over transport-agnostic carrier Links:
//
//   - Hybrid post-quantum key exchange: X25519 (static + ephemeral) + ML-KEM-1024
//     combined with a 256-bit pre-shared key via HKDF-SHA384 (CNSA 2.0).
//   - Full transcript binding: SHA-384 over every raw byte of ClientInit and
//     ServerResp (including protocol version, cipher suite, carrier mode, link
//     role, session ID, link ID, nonces, and keys) is bound into both AEAD AAD
//     and the HKDF salt.
//   - O(1) multi-user lookup via masked UserID with constant-work dummy AEAD
//     evaluation for unknown identifiers.
//   - Pending -> Committed anti-replay cache with 2*MaxClockSkew + 60s TTL,
//     per-user quotas in both single-user and multi-user modes, isolated
//     eviction, and NTP rollback protection.
//   - Zero-allocation binary Envelope sealing/opening (0 B/op, 0 allocs/op)
//     supporting AES-128-GCM (0x1301), AES-256-GCM (0x1302), and
//     ChaCha20-Poly1305 (0x1303) with per-key record limits (2^23 for AES-128-GCM)
//     and per-stream length shaping.
//
// Concurrency guarantees: ReplayCache and ServerContext are safe for concurrent
// use. Sealer and Opener are NOT safe for concurrent use; each direction of a
// carrier Link is owned by a single writer or reader goroutine.
package crypto
