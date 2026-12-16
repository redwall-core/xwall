package carrier

import (
	"context"
	"errors"
	"time"
)

// Direction declares the frame-transmission direction of a carrier Link.
type Direction uint8

const (
	// DirectionBidirectional carries batches in both directions.
	DirectionBidirectional Direction = 0x00
	// DirectionUplinkOnly carries client-to-server batches only.
	DirectionUplinkOnly Direction = 0x01
	// DirectionDownlinkOnly carries server-to-client batches only.
	DirectionDownlinkOnly Direction = 0x02
)

// Valid reports whether d is one of the three defined carrier directions.
func (d Direction) Valid() bool {
	return d <= DirectionDownlinkOnly
}

// String returns a human-readable name for the direction.
func (d Direction) String() string {
	switch d {
	case DirectionBidirectional:
		return "bidirectional"
	case DirectionUplinkOnly:
		return "uplink-only"
	case DirectionDownlinkOnly:
		return "downlink-only"
	default:
		return "unknown"
	}
}

// Capabilities describes the operational characteristics of a Link so mux can
// adapt batch sizing, coalescing, keepalive, and watchdog behavior without
// knowing anything about the underlying network or storage protocol.
type Capabilities struct {
	// Direction specifies whether the link is bidirectional, uplink-only, or
	// downlink-only.
	Direction Direction
	// MaxBatchBytes bounds the largest single SendBatch/RecvBatch message
	// payload in bytes (e.g. 16384 for HTTP/2, 262144..1048576 for blob storage).
	MaxBatchBytes int
	// CoalesceWindow is the bulk coalescing delay before flushing small bulk
	// batches (e.g. 0..1ms for HTTP/2, 30..60ms for blob carriers).
	CoalesceWindow time.Duration
	// NativeKeepalive indicates that the underlying transport provides its own
	// liveness/idle handling (e.g. HTTP/2 + TLS), so mux MUST NOT emit idle
	// application PING/PONG probes.
	NativeKeepalive bool
	// AsyncStorage indicates an asynchronous object-storage carrier (e.g. S3,
	// Google Drive, memblob), disabling aggressive 2.5s TCP watchdogs and
	// switching stall/retransmit intervals to storage-friendly cadences.
	AsyncStorage bool
	// BufferedDownlink indicates a carrier whose server-to-client stream may
	// traverse a buffering CDN/reverse-proxy edge (e.g. HTTP/2 packet-up GET),
	// where small downlink frames can be held by an intermediate proxy buffer
	// for several seconds while hop-by-hop transport liveness remains healthy.
	BufferedDownlink bool
}

// Link is one message-oriented carrier channel connecting client and server.
// Implementations MUST be safe for concurrent SendBatch, RecvBatch, and Close
// calls (at most one concurrent reader and one concurrent writer, plus Close
// from any goroutine).
type Link interface {
	// ID returns the carrier-assigned non-zero 32-bit link identifier.
	ID() uint32
	// Capabilities returns the link's immutable capability descriptor.
	Capabilities() Capabilities
	// SendBatch transmits one complete message payload. payload is borrowed for
	// the duration of the call only.
	SendBatch(ctx context.Context, payload []byte) error
	// RecvBatch reads the next complete message into dst and returns the number
	// of bytes written. Returns ErrShortBuffer if dst is smaller than the
	// incoming message.
	RecvBatch(ctx context.Context, dst []byte) (int, error)
	// Close terminates the link and unblocks any pending SendBatch/RecvBatch.
	Close() error
}

// Pinger is an optional interface implemented by Links that can perform a
// transport-native liveness check (such as HTTP/2 PING) on demand when an
// active stream suspects a silent blackhole.
type Pinger interface {
	Ping(ctx context.Context) error
}

// BrokenMarker is an optional interface implemented by Links backed by a shared
// transport connection (such as pooled HTTP/2 TCP). Calling MarkBroken evicts
// and closes the underlying transport connection immediately so sibling links
// or in-flight handshakes on the same dead connection do not hang.
type BrokenMarker interface {
	MarkBroken()
}

// RTTProvider is an optional interface implemented by Links that measured an
// initial handshake/connect RTT during DialLink.
type RTTProvider interface {
	InitialRTT() time.Duration
}

// ClosingNotifier is an optional interface implemented by buffered/asynchronous
// Links (such as XDrop) that enforce in-memory segment backpressure during
// steady state. Calling BeginClose wakes any blocked SendBatch so the active
// writer can enqueue its in-flight batch and trailing close_notify immediately
// before Link.Close flushes all pending segments.
type ClosingNotifier interface {
	BeginClose()
}

// ClosingAborter is an optional interface implemented by buffered/asynchronous
// Links (such as XDrop) to discard unsent outbound buffers and cancel in-flight
// transfers immediately when the remote peer has already terminated the session
// (e.g. after receiving EnvelopeFlagSessionClose).
type ClosingAborter interface {
	AbortClose()
}

// Transport is the client-side factory for carrier Links.
type Transport interface {
	// DialLink establishes a new carrier Link with the requested direction.
	DialLink(ctx context.Context, role Direction) (Link, error)
	// Close shuts down the transport and any shared underlying connection pools.
	Close() error
}

// Listener is the server-side acceptor for incoming carrier Links.
type Listener interface {
	// AcceptLink waits for and returns the next incoming carrier Link.
	AcceptLink(ctx context.Context) (Link, error)
	// Close stops accepting new Links and closes listener resources.
	Close() error
}

// Sentinel errors returned by carrier implementations.
var (
	// ErrLinkClosed is returned when reading from or writing to a closed Link.
	ErrLinkClosed = errors.New("xwall carrier: link closed")
	// ErrShortBuffer is returned by RecvBatch when dst cannot hold the message.
	ErrShortBuffer = errors.New("xwall carrier: receive buffer too small")
	// ErrBatchTooLarge is returned by SendBatch when payload exceeds MaxBatchBytes.
	ErrBatchTooLarge = errors.New("xwall carrier: batch exceeds MaxBatchBytes")
	// ErrTransportClosed is returned by DialLink on a closed Transport.
	ErrTransportClosed = errors.New("xwall carrier: transport closed")
	// ErrListenerClosed is returned by AcceptLink on a closed Listener.
	ErrListenerClosed = errors.New("xwall carrier: listener closed")
	// ErrPermanent marks non-retryable dial/configuration errors (such as TLS
	// certificate pin mismatch, unsupported protocol, or revoked storage access).
	ErrPermanent = errors.New("xwall carrier: permanent transport error")
	// ErrAuthRejected marks explicit peer authentication or session-tombstone
	// rejections (such as HTTP 404/401/403 pre-auth gate rejection).
	ErrAuthRejected = errors.New("xwall carrier: authentication rejected")
)
