package xwallclient

import (
	"net"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/mux"
)

type endpointAddr struct {
	network string
	address string
}

func (a endpointAddr) Network() string { return a.network }
func (a endpointAddr) String() string  { return a.address }

// TCPConn adapts a logical mux stream to net.Conn. Close performs a graceful
// write-side half-close and wakes blocked readers, CloseWrite performs a TCP
// half-close while keeping the read direction open, and CloseReset aborts the
// stream immediately.
type TCPConn struct {
	stream *mux.Stream
	local  net.Addr
	remote net.Addr

	closeOnce sync.Once
	resetOnce sync.Once
}

func newTCPConn(stream *mux.Stream, target mux.Target) *TCPConn {
	return &TCPConn{
		stream: stream,
		local:  endpointAddr{network: "tcp", address: "xwall-client"},
		remote: endpointAddr{network: "tcp", address: target.String()},
	}
}

// Read reads contiguous stream bytes into p. p remains owned by the caller.
func (c *TCPConn) Read(p []byte) (int, error) { return c.stream.Read(p) }

// Write copies p into the stream retransmission ring. p is borrowed only for
// the duration of the call.
func (c *TCPConn) Write(p []byte) (int, error) { return c.stream.Write(p) }

// Close gracefully closes the local stream (flushing queued writes before
// sending CloseEOF) and marks the read side closed so subsequent Reads return
// net.ErrClosed. It is idempotent. Use CloseWrite when the read direction must
// remain open for the peer's response, or CloseReset to abort immediately.
func (c *TCPConn) Close() error {
	c.closeOnce.Do(func() {
		c.stream.CloseLocal()
	})
	return nil
}

// CloseReset immediately aborts the logical stream with CloseReset,
// discarding any unacknowledged outbound data and releasing stream buffers.
// It is idempotent and works even after Close.
func (c *TCPConn) CloseReset() error {
	c.resetOnce.Do(func() {
		c.stream.CloseWithReason(mux.CloseReset)
	})
	return nil
}

// CloseWrite half-closes the write side while preserving the read side,
// mirroring TCP CloseWrite semantics.
func (c *TCPConn) CloseWrite() error { return c.stream.CloseWrite() }

// LocalAddr returns a synthetic local endpoint for the logical stream.
func (c *TCPConn) LocalAddr() net.Addr { return c.local }

// RemoteAddr returns the logical target endpoint passed to DialTCP.
func (c *TCPConn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline sets both read and write deadlines.
func (c *TCPConn) SetDeadline(t time.Time) error { return c.stream.SetDeadline(t) }

// SetReadDeadline sets the read deadline.
func (c *TCPConn) SetReadDeadline(t time.Time) error { return c.stream.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline.
func (c *TCPConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

var _ net.Conn = (*TCPConn)(nil)
