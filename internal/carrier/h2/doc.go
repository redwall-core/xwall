// Package h2 implements the HTTP/2 + uTLS carrier transport and server for
// xwall v2.0.0, satisfying internal/carrier.Transport and carrier.Link.
//
// Responsibility: establish real TLS 1.3 (via uTLS browser fingerprints with PSK
// session resumption) and HTTP/2 streams over TCP, wrap opaque binary batches in
// length-prefixed HTTP/2 messages (gRPC-style stream mode, split GET+POST mode,
// or CDN/WAF-compatible finite-POST packet-up mode), and serve uniform 404 decoy
// responses to unauthenticated or malformed probes before committing HTTP 200 OK.
//
// Concurrency guarantees: SendBatch and RecvBatch on each Link are safe for
// concurrent calls from one writer goroutine and one reader goroutine. Server
// HTTP handlers synchronize with SendBatch/RecvBatch and remain blocked until
// all link I/O finishes so http.ResponseWriter and Request.Body never outlive
// ServeHTTP.
//
// Buffer ownership: callers retain ownership of slices passed to SendBatch and
// RecvBatch; internal framing headers are stack-allocated with zero heap
// retention across calls.
package h2
