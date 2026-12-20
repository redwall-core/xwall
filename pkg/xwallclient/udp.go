package xwallclient

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/mux"
)

// UDPAddr represents a UDP endpoint whose host may be an IPv4 address, an
// IPv6 address, or a domain name. It allows xwall's remote-DNS capability to
// be used through the ordinary net.Addr abstraction.
type UDPAddr struct {
	// Host is an IP literal or domain name without brackets.
	Host string
	// Port is the UDP port number.
	Port uint16
}

// Network returns "udp".
func (a *UDPAddr) Network() string { return "udp" }

// String returns host:port, bracketed for IPv6 literals by net.JoinHostPort.
func (a *UDPAddr) String() string { return joinHostPort(a.Host, a.Port) }

// UDPConn adapts one xwall FullCone UDP flow to net.PacketConn. It is safe
// for concurrent use, although concurrent ReadFrom calls share the same FIFO
// packet stream as with ordinary packet sockets.
type UDPConn struct {
	flow  *mux.UDPFlow
	local net.Addr

	mu            sync.Mutex
	closed        bool
	readDeadline  time.Time
	readCtx       context.Context
	readCancel    context.CancelFunc
	readTimer     *time.Timer
	writeDeadline time.Time

	closeOnce sync.Once
}

func newUDPConn(flow *mux.UDPFlow) *UDPConn {
	readCtx, readCancel := context.WithCancel(context.Background())
	return &UDPConn{
		flow:       flow,
		local:      endpointAddr{network: "udp", address: "xwall-client"},
		readCtx:    readCtx,
		readCancel: readCancel,
	}
}

// ReadFrom reads one datagram into p and returns its source endpoint. Domain
// source endpoints are returned as *UDPAddr; IP endpoints are returned as
// *net.UDPAddr. p remains owned by the caller.
func (c *UDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		deadline := c.readDeadline
		readCtx := c.readCtx
		c.mu.Unlock()
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0, nil, os.ErrDeadlineExceeded
		}

		pkt, ok := c.flow.Recv(readCtx)
		if ok {
			payload := pkt.Payload()
			target, terr := pkt.DecodeTarget()
			n := copy(p, payload)
			pkt.Release()
			if terr != nil {
				return 0, nil, terr
			}
			return n, udpAddrFromTarget(target), nil
		}

		now := time.Now()
		c.mu.Lock()
		closed := c.closed
		currentCtx := c.readCtx
		c.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		if currentCtx != readCtx {
			// The deadline was changed while this read was blocked; restart with
			// the newest generation instead of spuriously timing out.
			continue
		}
		if !deadline.IsZero() && (!now.Before(deadline) || (readCtx.Err() != nil && !c.flow.IsClosed())) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		if c.flow.IsClosed() {
			return 0, nil, io.EOF
		}
		return 0, nil, io.EOF
	}
}

// WriteTo queues one datagram for addr. addr may be *net.UDPAddr for IPv4 or
// IPv6 literals, *UDPAddr for domains or literals, or another net.Addr whose
// String form is host:port. p is borrowed only for the duration of the call.
func (c *UDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	deadline := c.writeDeadline
	c.mu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	target, err := targetFromUDPAddr(addr)
	if err != nil {
		return 0, err
	}
	if err := c.flow.SendTo(target, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close terminates the UDP flow and wakes blocked readers. It is idempotent.
func (c *UDPConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.readTimer != nil {
			c.readTimer.Stop()
		}
		readCancel := c.readCancel
		c.mu.Unlock()
		readCancel()
		_ = c.flow.Close()
	})
	return nil
}

// LocalAddr returns a synthetic local endpoint for the UDP association.
func (c *UDPConn) LocalAddr() net.Addr { return c.local }

// SetDeadline sets both read and write deadlines.
func (c *UDPConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

// SetReadDeadline sets the deadline for future and currently blocked ReadFrom
// calls. A zero value disables the read deadline.
func (c *UDPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	c.readDeadline = t
	c.readCancel()
	readCtx, readCancel := context.WithCancel(context.Background())
	c.readCtx = readCtx
	c.readCancel = readCancel
	if !t.IsZero() {
		if d := time.Until(t); d <= 0 {
			readCancel()
		} else {
			c.readTimer = time.AfterFunc(d, readCancel)
		}
	}
	c.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for WriteTo calls. Because xwall UDP
// writes are non-blocking queue operations, only an already-expired deadline
// can produce a timeout error.
func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func targetFromUDPAddr(addr net.Addr) (mux.Target, error) {
	if addr == nil {
		return mux.Target{}, errors.New("xwallclient: nil UDP target address")
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a.IP == nil {
			return mux.Target{}, errors.New("xwallclient: UDP target IP is nil")
		}
		if a.Port <= 0 || a.Port > 65535 {
			return mux.Target{}, errors.New("xwallclient: UDP target port out of range")
		}
		return makeTarget(a.IP.String(), uint16(a.Port)) // #nosec G115 -- range checked above
	case *UDPAddr:
		return makeTarget(a.Host, a.Port)
	default:
		host, portStr, err := net.SplitHostPort(addr.String())
		if err != nil {
			return mux.Target{}, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return mux.Target{}, errors.New("xwallclient: UDP target port out of range")
		}
		return makeTarget(host, uint16(port)) // #nosec G115 -- range checked above
	}
}

func udpAddrFromTarget(target mux.Target) net.Addr {
	if target.AddrType == 0x01 || target.AddrType == 0x04 {
		if ip := net.ParseIP(target.Host); ip != nil {
			return &net.UDPAddr{IP: ip, Port: int(target.Port)}
		}
	}
	return &UDPAddr{Host: strings.Trim(target.Host, "[]"), Port: target.Port}
}

var _ net.PacketConn = (*UDPConn)(nil)
