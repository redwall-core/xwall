// Package carrier defines the transport-agnostic link, transport, and listener
// abstractions used by xwall v2.0.0.
//
// Multiplexing (internal/mux) and end-to-end cryptography (internal/crypto)
// operate exclusively on carrier.Link message batches and never depend on
// net.Conn, TCP sockets, or raw TLS records. This decouples the core protocol
// from specific carriers such as HTTP/2 (internal/carrier/h2) and asynchronous
// object-storage carriers (e.g. internal/carrier/memblob, S3, or Google Drive).
//
// Buffer ownership:
//   - SendBatch borrows payload for the duration of the call only.
//   - RecvBatch writes into caller-owned dst and returns the number of bytes
//     written, enabling zero-allocation pooled receive loops.
package carrier
