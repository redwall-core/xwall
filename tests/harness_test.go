package tests

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

type tcpFrameLink struct {
	id   uint32
	caps carrier.Capabilities
	conn net.Conn
	wmu  sync.Mutex
	rmu  sync.Mutex
}

func newTCPFrameLink(conn net.Conn, id uint32, dir carrier.Direction) *tcpFrameLink {
	return &tcpFrameLink{
		id: id,
		caps: carrier.Capabilities{
			Direction:       dir,
			MaxBatchBytes:   crypto.DefaultMaxBatchBytes,
			NativeKeepalive: false,
		},
		conn: conn,
	}
}

func (l *tcpFrameLink) ID() uint32                         { return l.id }
func (l *tcpFrameLink) Capabilities() carrier.Capabilities { return l.caps }
func (l *tcpFrameLink) Close() error                       { return l.conn.Close() }
func (l *tcpFrameLink) UnderlyingConn() net.Conn           { return l.conn }

func (l *tcpFrameLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()

	l.wmu.Lock()
	defer l.wmu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		_ = l.conn.SetWriteDeadline(dl)
		defer func() { _ = l.conn.SetWriteDeadline(time.Time{}) }()
	}
	var stackBuf [crypto.DefaultMaxBatchBytes + 4]byte
	if len(payload)+4 <= len(stackBuf) {
		binary.BigEndian.PutUint32(stackBuf[0:4], uint32(len(payload)))
		copy(stackBuf[4:], payload)
		return writeFullConn(l.conn, stackBuf[:4+len(payload)])
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := writeFullConn(l.conn, hdr[:]); err != nil {
		return err
	}
	return writeFullConn(l.conn, payload)
}

func (l *tcpFrameLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()

	l.rmu.Lock()
	defer l.rmu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		_ = l.conn.SetReadDeadline(dl)
		defer func() { _ = l.conn.SetReadDeadline(time.Time{}) }()
	}
	var hdr [4]byte
	if _, err := io.ReadFull(l.conn, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n > len(dst) {
		return 0, io.ErrShortBuffer
	}
	if n == 0 {
		return 0, nil
	}
	if _, err := io.ReadFull(l.conn, dst[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func writeFullConn(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

type muxServer struct {
	addr     net.Addr
	pub      []byte
	psk      []byte
	listener net.Listener
	registry *mux.ServerRegistry
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func startMuxServer(t *testing.T, accept func(*mux.Stream)) *muxServer {
	t.Helper()
	return startMuxServerConfig(t, mux.ServerConfig{Accept: accept})
}

func startMuxServerConfig(t *testing.T, cfg mux.ServerConfig) *muxServer {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &muxServer{
		addr:     ln.Addr(),
		pub:      pub,
		psk:      psk[:],
		listener: ln,
		registry: mux.NewServerRegistry(ctx, cfg),
		ctx:      ctx,
		cancel:   cancel,
	}
	var nextID atomic.Uint32
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				lnk := newTCPFrameLink(c, nextID.Add(1), carrier.DirectionBidirectional)
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(srv.ctx, lnk, srvCtx)
				if herr != nil || peer == nil {
					_ = lnk.Close()
					return
				}
				if aerr := srv.registry.AttachLink(lnk, sealer, opener, peer); aerr != nil {
					_ = lnk.Close()
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		srv.cancel()
		_ = srv.listener.Close()
		_ = srv.registry.Close()
		srv.wg.Wait()
	})
	return srv
}

func echoStream(s *mux.Stream) {
	defer func() { _ = s.Close() }()
	buf := make([]byte, 32*1024)
	for {
		n, err := s.Read(buf)
		if n > 0 {
			w := 0
			for w < n {
				m, werr := s.Write(buf[w:n])
				if werr != nil {
					return
				}
				w += m
			}
		}
		if err != nil {
			return
		}
	}
}

var echoTarget = mux.Target{AddrType: 0x03, Host: "echo.test", Port: 8080}

type connTracker struct {
	mu    sync.Mutex
	conns map[carrier.Link]net.Conn
	roles []carrier.Direction
	kills int
}

func newConnTracker() *connTracker {
	return &connTracker{conns: make(map[carrier.Link]net.Conn)}
}

func (ct *connTracker) add(lnk carrier.Link, raw net.Conn, role carrier.Direction) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.conns[lnk] = raw
	ct.roles = append(ct.roles, role)
}

func (ct *connTracker) killRandom() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	for lnk := range ct.conns {
		delete(ct.conns, lnk)
		ct.kills++
		_ = lnk.Close()
		return true
	}
	return false
}

func (ct *connTracker) resetOne() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	for lnk, conn := range ct.conns {
		delete(ct.conns, lnk)
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			continue
		}
		if err := tcp.SetLinger(0); err != nil {
			continue
		}
		if err := tcp.Close(); err != nil {
			continue
		}
		ct.kills++
		return true
	}
	return false
}

func (ct *connTracker) killCount() int {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.kills
}

func (ct *connTracker) dialCount() int {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return len(ct.roles)
}

func (ct *connTracker) roleCounts() (up, down, bidir int) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	for _, r := range ct.roles {
		switch r {
		case carrier.DirectionUplinkOnly:
			up++
		case carrier.DirectionDownlinkOnly:
			down++
		case carrier.DirectionBidirectional:
			bidir++
		}
	}
	return up, down, bidir
}

type throttleLink struct {
	carrier.Link
	rate int64
}

func (t *throttleLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := t.Link.SendBatch(ctx, payload); err != nil {
		return err
	}
	if len(payload) > 0 && t.rate > 0 {
		time.Sleep(time.Duration(int64(len(payload)) * int64(time.Second) / t.rate))
	}
	return nil
}

type splitBlackholeLink struct {
	carrier.Link
	role carrier.Direction
	done chan struct{}
	once sync.Once
}

func (l *splitBlackholeLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if l.role == carrier.DirectionDownlinkOnly {
		select {
		case <-l.done:
		case <-ctx.Done():
		}
		return 0, io.EOF
	}
	return l.Link.RecvBatch(ctx, dst)
}

func (l *splitBlackholeLink) SendBatch(ctx context.Context, payload []byte) error {
	if l.role == carrier.DirectionUplinkOnly {
		return nil
	}
	return l.Link.SendBatch(ctx, payload)
}

func (l *splitBlackholeLink) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Link.Close()
}

var nextTestLinkID atomic.Uint32

func makeDialer(serverAddr string, serverPub, psk []byte, sid [crypto.SessionIDLen]byte, tracker *connTracker, throttleRate int64) mux.LinkDialer {
	return func(ctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", serverAddr)
		if err != nil {
			return nil, nil, nil, 0, err
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(false)
		}
		id := nextTestLinkID.Add(1)
		if id == 0 {
			id = nextTestLinkID.Add(1)
		}
		var lnk carrier.Link = newTCPFrameLink(conn, id, role)
		sealer, opener, rtt, err := crypto.ClientHandshakeLink(ctx, lnk, serverPub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
		if err != nil {
			_ = lnk.Close()
			return nil, nil, nil, 0, err
		}
		if throttleRate > 0 {
			lnk = &throttleLink{Link: lnk, rate: throttleRate}
		}
		if tracker != nil {
			tracker.add(lnk, conn, role)
		}
		return lnk, sealer, opener, rtt, nil
	}
}
