// Package wire implements the xwall v2.0.0 inner 7-byte binary frame codec
// (OPEN_STREAM, STREAM_DATA, STREAM_ACK, RESUME_STREAM, CLOSE_STREAM, PING,
// PONG, UDP_DATA, UDP_CLOSE) carried inside encrypted crypto.Envelope batches
// over any carrier.Link.
//
// Hot-path performance contract: encoding and decoding are allocation-free
// in steady state. All multi-byte integers are read and written with manual
// binary.BigEndian slice indexing — never encoding/binary.Read/Write or
// bytes.Buffer, whose reflection and interface overhead are unacceptable in
// per-packet loops.
//
// Concurrency guarantees: Frame and the codec functions are pure data with
// no shared state and may be used from any goroutine.
//
// Buffer ownership model: DecodeFrame returns a Frame whose Payload is a
// subslice of the caller's input — borrowed, never copied. EncodeFrame borrows
// its frame payload for the duration of the call only.
package wire
