// Package mux implements the xwall v2.0.0 stream multiplexing layer over
// transport-agnostic carrier.Link channels: the SessionID manager owning the
// link pool, logical streams with uint64 tx/rx byte offsets and dynamically
// grown 16 KB to 4 MB retransmission ring buffers, the strict 3-lane priority
// QoS scheduler, FullCone UDP flows, and the proactive jittered link drainer.
//
// # Architecture
//
// A Session binds one or more carrier.Link instances under a 64-bit SessionID.
// Each link runs a reader loop (envelope decryption and frame dispatch) and a
// writer loop (strict 3-lane batch encoding, per-stream shaping, envelope
// sealing, and carrier.SendBatch). Mux has zero dependency on TCP sockets or TLS
// records; carrier capabilities (Direction, MaxBatchBytes, CoalesceWindow,
// NativeKeepalive, AsyncStorage) adapt scheduling and liveness automatically.
//
// # 3-Lane Priority QoS
//
//   - Lane 0 (Control): STREAM_ACK, OPEN_STREAM, RESUME_STREAM, CLOSE_STREAM,
//     PING, PONG, UDP_CLOSE. Always preempts Lanes 1 and 2 with zero delay.
//   - Lane 1 (Realtime): Small TCP STREAM_DATA (< 512 B) and quota-bounded
//     UDP_DATA. Preempts Lane 2 without ever starving Lane 0 control frames.
//   - Lane 2 (Bulk): Bulk TCP STREAM_DATA (>= 512 B).
//
// # Concurrency & Buffer Ownership
//
// Lock hierarchy: ServerRegistry.mu -> Session.mu -> Stream.mu -> schedQueue.mu.
// The live link table is published via an immutable atomic snapshot for
// lock-free enqueue lookups. Outbound payloads are copied into stream rings;
// inbound envelopes are decrypted in-place inside pooled per-link buffers.
package mux
