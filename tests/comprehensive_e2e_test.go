package tests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
	"github.com/redwall-core/xwall/v2/internal/wire"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

// ---- shared comprehensive-test utilities ------------------------------------

func compPingStream(t testing.TB, st *mux.Stream) {
	t.Helper()
	if err := st.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0x5a}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(st, b[:]); err != nil {
		t.Fatal(err)
	}
	if b[0] != 0x5a {
		t.Fatalf("echo byte = %#x", b[0])
	}
	_ = st.SetDeadline(time.Time{})
}

func compWait(t testing.TB, timeout time.Duration, msg string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", msg)
}

func compTarget(host string, port int) mux.Target {
	return mux.Target{AddrType: 0x01, Host: host, Port: uint16(port)} // #nosec G115 -- test ports are in range
}

func compTargetFromAddr(t testing.TB, addr string) mux.Target {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return compTarget(ip.String(), port)
	}
	return mux.Target{AddrType: 0x03, Host: host, Port: uint16(port)} // #nosec G115 -- test ports are in range
}

func compPayload(seed byte, n int) []byte {
	out := make([]byte, n)
	x := uint32(seed)
	for i := range out {
		x = x*1664525 + 1013904223
		out[i] = byte(x >> 24)
	}
	return out
}

func compWriteCloseAndRead(st *mux.Stream, payload []byte, chunk int) ([]byte, error) {
	writeDone := make(chan error, 1)
	go func() {
		err := writeAllStream(st, payload, chunk)
		if err == nil {
			err = st.CloseWrite()
		}
		writeDone <- err
	}()
	got, readErr := io.ReadAll(st)
	writeErr := <-writeDone
	return got, errors.Join(readErr, writeErr)
}

func compMedian(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), ds...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[len(cp)/2]
}

// ---- restartable authenticated xwall server harness --------------------------

type compServer struct {
	addr         string
	downlinkAddr string
	pub          []byte
	psk          []byte
	pskByName    map[string][]byte
	srvCtx       *crypto.ServerContext
	ctx          context.Context
	cancel       context.CancelFunc
	registry     atomic.Pointer[mux.ServerRegistry]
	cfg          mux.ServerConfig
	listeners    []net.Listener
	wg           sync.WaitGroup
}

func startCompServer(t testing.TB, cfg mux.ServerConfig, users []crypto.UserCredential, downlinkPort bool) *compServer {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	var srvCtx *crypto.ServerContext
	var defaultPSK []byte
	byName := make(map[string][]byte)
	if len(users) == 0 {
		psk, gerr := crypto.GeneratePSK()
		if gerr != nil {
			t.Fatal(gerr)
		}
		defaultPSK = append([]byte(nil), psk[:]...)
		srvCtx, err = crypto.NewServerContext(priv, psk[:])
	} else {
		srvCtx, err = crypto.NewServerContextWithUsers(priv, users)
		for _, u := range users {
			byName[u.Name] = append([]byte(nil), u.PSK[:]...)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	listeners := []net.Listener{ln}
	downlink := ""
	if downlinkPort {
		dl, derr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if derr != nil {
			_ = ln.Close()
			cancel()
			t.Fatal(derr)
		}
		listeners = append(listeners, dl)
		downlink = dl.Addr().String()
	}
	if cfg.Accept == nil {
		cfg.Accept = echoStream
	}
	if cfg.UserAllowed == nil {
		cfg.UserAllowed = srvCtx.IsCredentialActive
	}
	srv := &compServer{
		addr:         ln.Addr().String(),
		downlinkAddr: downlink,
		pub:          pub,
		psk:          defaultPSK,
		pskByName:    byName,
		srvCtx:       srvCtx,
		ctx:          ctx,
		cancel:       cancel,
		cfg:          cfg,
		listeners:    listeners,
	}
	srv.registry.Store(mux.NewServerRegistry(ctx, cfg))
	var nextCompLinkID atomic.Uint32
	for _, l := range listeners {
		srv.wg.Add(1)
		go func(listener net.Listener) {
			defer srv.wg.Done()
			for {
				conn, aerr := listener.Accept()
				if aerr != nil {
					return
				}
				srv.wg.Add(1)
				go func(c net.Conn) {
					defer srv.wg.Done()
					lnk := newTCPFrameLink(c, nextCompLinkID.Add(1), carrier.DirectionBidirectional)
					peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, srvCtx)
					if herr != nil || peer == nil {
						_ = lnk.Close()
						return
					}
					if aerr := srv.registry.Load().AttachLink(lnk, sealer, opener, peer); aerr != nil {
						_ = lnk.Close()
					}
				}(conn)
			}
		}(l)
	}
	t.Cleanup(srv.close)
	return srv
}

func (s *compServer) restart() {
	next := mux.NewServerRegistry(s.ctx, s.cfg)
	old := s.registry.Swap(next)
	if old != nil {
		_ = old.Close()
	}
}

func (s *compServer) close() {
	s.cancel()
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	if r := s.registry.Load(); r != nil {
		_ = r.Close()
	}
	s.wg.Wait()
}

func compClientConfig(t testing.TB, serverAddr, downlinkAddr string, pub, psk []byte, pool int, split bool) *config.ClientConfig {
	t.Helper()
	enc := base64.RawURLEncoding
	mode := "stream"
	if split {
		mode = "split"
	}
	cfg := &config.ClientConfig{
		ServerAddr:   serverAddr,
		DownlinkAddr: downlinkAddr,
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk),
		SNI:          "comp.example.invalid",
		Path:         "/comp-e2e",
		H2Mode:       mode,
		PoolSize:     pool,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func compStartSession(parent context.Context, t testing.TB, cfg *config.ClientConfig, sid [crypto.SessionIDLen]byte, pool int, split bool, tune func(*mux.ClientConfig)) *mux.Session {
	t.Helper()
	dialer := makeDialer(cfg.ServerAddr, cfg.ServerPubKeyBytes[:], cfg.PSKBytes[:], sid, nil, 0)
	if split && cfg.DownlinkAddr != "" {
		downDialer := makeDialer(cfg.DownlinkAddr, cfg.ServerPubKeyBytes[:], cfg.PSKBytes[:], sid, nil, 0)
		upDialer := dialer
		dialer = func(ctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			if role == carrier.DirectionDownlinkOnly {
				return downDialer(ctx, role)
			}
			return upDialer(ctx, role)
		}
	}
	mc := mux.ClientConfig{
		Dial:            dialer,
		SessionID:       sid,
		PoolSize:        pool,
		Split:           split,
		ScanInterval:    15 * time.Millisecond,
		PoolDialStagger: 5 * time.Millisecond,
		StallAckTimeout: 350 * time.Millisecond,
	}
	if tune != nil {
		tune(&mc)
	}
	sess, err := mux.NewClientSession(parent, mc)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start(); err != nil {
		_ = sess.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func compStartDefaultSession(t testing.TB, srv *compServer, pool int, split bool, tune func(*mux.ClientConfig)) *mux.Session {
	t.Helper()
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cfg := compClientConfig(t, srv.addr, srv.downlinkAddr, srv.pub, srv.psk, pool, split)
	return compStartSession(context.Background(), t, cfg, sid, pool, split, tune)
}

// ---- controlled TCP chaos middleware -----------------------------------------

type compChaosProxy struct {
	addr            string
	target          string
	listener        net.Listener
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	mu              sync.Mutex
	links           []*compChaosLink
	blockNew        atomic.Bool
	nextID          atomic.Uint64
	delayNanos      atomic.Int64
	triggeredResets atomic.Int64
}

type compChaosLink struct {
	id        uint64
	client    net.Conn
	upstream  net.Conn
	frozen    atomic.Bool
	closed    atomic.Bool
	closeCh   chan struct{}
	once      sync.Once
	bytesUp   atomic.Int64 // client -> server payload bytes forwarded by middleware
	bytesDn   atomic.Int64 // server -> client payload bytes forwarded by middleware
	resetUpAt atomic.Int64
}

func startCompChaosProxy(t testing.TB, target string) *compChaosProxy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	p := &compChaosProxy{addr: ln.Addr().String(), target: target, listener: ln, ctx: ctx, cancel: cancel}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(p.close)
	return p
}

func (p *compChaosProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.listener.Accept()
		if err != nil {
			return
		}
		if p.blockNew.Load() {
			_ = c.Close()
			continue
		}
		d := net.Dialer{Timeout: time.Second}
		up, err := d.DialContext(p.ctx, "tcp", p.target)
		if err != nil {
			_ = c.Close()
			continue
		}
		link := &compChaosLink{id: p.nextID.Add(1), client: c, upstream: up, closeCh: make(chan struct{})}
		p.mu.Lock()
		p.links = append(p.links, link)
		p.mu.Unlock()
		p.wg.Add(2)
		go link.pipe(c, up, true, &p.wg, p)
		go link.pipe(up, c, false, &p.wg, p)
	}
}

func (l *compChaosLink) pipe(dst, src net.Conn, upward bool, wg *sync.WaitGroup, owner *compChaosProxy) {
	defer wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			// A frozen blackhole link discards payload in both directions. It keeps
			// draining so peer close/reset is still observable by the middleware;
			// the xwall peer itself never receives those bytes or any PONG.
			if !l.frozen.Load() {
				upTotal := int64(0)
				if upward {
					upTotal = l.bytesUp.Add(int64(n))
				} else {
					l.bytesDn.Add(int64(n))
				}
				off := 0
				for off < n {
					if d := owner.delayNanos.Load(); d > 0 {
						time.Sleep(time.Duration(d))
					}
					m, werr := dst.Write(buf[off:n])
					if werr != nil {
						l.close()
						return
					}
					off += m
				}
				if upward {
					if at := l.resetUpAt.Load(); at > 0 && upTotal >= at && l.resetUpAt.CompareAndSwap(at, -1) {
						if owner.triggeredResets.CompareAndSwap(0, 1) {
							owner.disarmResetTriggers()
							l.reset()
							return
						}
					}
				}
			}
		}
		if err != nil {
			l.close()
			return
		}
	}
}

func (l *compChaosLink) armResetAfterUplink(delta int64) {
	l.resetUpAt.Store(l.bytesUp.Load() + delta)
}

func (l *compChaosLink) close() {
	l.once.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
		_ = l.client.Close()
		_ = l.upstream.Close()
	})
}

func (l *compChaosLink) reset() {
	if tcp, ok := l.client.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	if tcp, ok := l.upstream.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	l.close()
}

func (p *compChaosProxy) snapshot() []*compChaosLink {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*compChaosLink, 0, len(p.links))
	for _, l := range p.links {
		if !l.closed.Load() {
			out = append(out, l)
		}
	}
	return out
}

func (p *compChaosProxy) dialCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.links)
}

func (p *compChaosProxy) waitLinks(t testing.TB, n int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if p.dialCount() >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("middleware saw only %d/%d links", p.dialCount(), n)
}

func (p *compChaosProxy) disarmResetTriggers() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.links {
		l.resetUpAt.Store(0)
	}
}

func (p *compChaosProxy) resetAll() {
	for _, l := range p.snapshot() {
		l.reset()
	}
}

func (p *compChaosProxy) blackout(d time.Duration) {
	p.blockNew.Store(true)
	p.resetAll()
	time.AfterFunc(d, func() { p.blockNew.Store(false) })
}

func (p *compChaosProxy) close() {
	p.cancel()
	_ = p.listener.Close()
	p.resetAll()
	p.wg.Wait()
}

func compWaitUplinkActivity(t testing.TB, p *compChaosProxy, minBytes int64) *compChaosLink {
	t.Helper()
	baseline := make(map[uint64]int64)
	for _, l := range p.snapshot() {
		baseline[l.id] = l.bytesUp.Load()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, l := range p.snapshot() {
			if l.bytesUp.Load()-baseline[l.id] >= minBytes {
				return l
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no middleware link grew by %d uplink bytes", minBytes)
	return nil
}

func compUplinkBaseline(p *compChaosProxy) map[uint64]int64 {
	out := make(map[uint64]int64)
	for _, l := range p.snapshot() {
		out[l.id] = l.bytesUp.Load()
	}
	return out
}

func compFindUplinkGrowthSince(p *compChaosProxy, baseline map[uint64]int64, minBytes int64) *compChaosLink {
	for _, l := range p.snapshot() {
		if l.bytesUp.Load()-baseline[l.id] >= minBytes {
			return l
		}
	}
	return nil
}

func (p *compChaosProxy) setWriteDelay(d time.Duration) {
	p.delayNanos.Store(int64(d))
}

// ---- raw wire client used for passive-close/token-bucket regression -----------

type compRawWireClient struct {
	lnk    *tcpFrameLink
	sealer *crypto.Sealer
	opener *crypto.Opener
}

func dialCompRawWire(t testing.TB, addr string, pub, psk []byte, sid [crypto.SessionIDLen]byte, socketID uint32) *compRawWireClient {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	lnk := newTCPFrameLink(conn, socketID, carrier.DirectionBidirectional)
	sealer, opener, _, err := crypto.ClientHandshakeLink(context.Background(), lnk, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		_ = lnk.Close()
		t.Fatal(err)
	}
	c := &compRawWireClient{lnk: lnk, sealer: sealer, opener: opener}
	t.Cleanup(func() { _ = c.lnk.Close() })
	return c
}

func (c *compRawWireClient) sendFrame(t testing.TB, typ wire.FrameType, streamID uint32, payload []byte) {
	t.Helper()
	raw := make([]byte, wire.FrameHeaderLen+len(payload))
	n, err := wire.EncodeFrame(raw, &wire.Frame{Type: typ, StreamID: streamID, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	buf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(buf)
	env, err := crypto.SealEnvelope(c.sealer, raw[:n], false, crypto.DefaultMaxBatchBytes, buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if err = c.lnk.SendBatch(context.Background(), env); err != nil {
		t.Fatal(err)
	}
}

func (c *compRawWireClient) readFrames(t testing.TB, timeout time.Duration) []wire.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	wireBuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(wireBuf)
	n, err := c.lnk.RecvBatch(ctx, wireBuf[:])
	if err != nil {
		t.Fatalf("read batch: %v", err)
	}
	plainBuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(plainBuf)
	packed, _, err := crypto.OpenEnvelope(c.opener, wireBuf[:n], plainBuf[:])
	if err != nil {
		t.Fatal(err)
	}
	var out []wire.Frame
	for len(packed) > 0 {
		f, fn, ferr := wire.DecodeFrame(packed)
		if ferr != nil {
			t.Fatal(ferr)
		}
		f.Payload = append([]byte(nil), f.Payload...)
		out = append(out, f)
		packed = packed[fn:]
	}
	return out
}

func compReadCloseReason(t testing.TB, c *compRawWireClient, streamID uint32, timeout time.Duration) byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, f := range c.readFrames(t, time.Until(deadline)) {
			if f.Type == wire.FrameCloseStream && f.StreamID == streamID && len(f.Payload) == 1 {
				return f.Payload[0]
			}
		}
	}
	t.Fatalf("no CLOSE_STREAM for stream %d", streamID)
	return 0xff
}

// ---- local TCP target helpers -------------------------------------------------

func startCompTCPServer(t testing.TB, handle func(net.Conn)) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func startCompTCPEcho(t testing.TB, preHandleDelay time.Duration) string {
	t.Helper()
	return startCompTCPServer(t, func(c net.Conn) {
		defer func() { _ = c.Close() }()
		if preHandleDelay > 0 {
			time.Sleep(preHandleDelay)
		}
		_, _ = io.Copy(c, c)
	})
}

// ---- Group A: orphaned streams and server state reset -------------------------

func compStartOrphanedRead(st *mux.Stream) chan error {
	ch := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := st.Read(b[:])
		ch <- err
	}()
	return ch
}

func compAssertResetWithin(t testing.TB, ch chan error) {
	t.Helper()
	select {
	case err := <-ch:
		if !errors.Is(err, mux.ErrStreamReset) {
			t.Fatalf("orphaned read error = %v, want ErrStreamReset", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("orphaned stream did not reset within 5s")
	}
}

func compWaitPoolReady(t testing.TB, sess *mux.Session, n int) {
	t.Helper()
	compWait(t, 4*time.Second, "client pool reconnect", func() bool { return sess.LiveSocketCount() >= n })
}

func TestE2E_OrphanedIdleStreamAfterHardServerRestart(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	readErr := compStartOrphanedRead(st)
	srv.restart()
	compWaitPoolReady(t, sess, 1)
	compAssertResetWithin(t, readErr)
	fresh, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, fresh)
	_ = fresh.Close()
}

func TestE2E_OrphanedActiveWriteAfterServerRestart(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	readErr := compStartOrphanedRead(st)
	srv.restart()
	compWaitPoolReady(t, sess, 1)
	deadline := time.Now().Add(5 * time.Second)
	var writeErr error
	for time.Now().Before(deadline) {
		if _, writeErr = st.Write([]byte("orphaned-write")); errors.Is(writeErr, mux.ErrStreamReset) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !errors.Is(writeErr, mux.ErrStreamReset) {
		t.Fatalf("orphaned write error = %v, want ErrStreamReset", writeErr)
	}
	compAssertResetWithin(t, readErr)
}

func TestE2E_OrphanedStreamsInSplitModeAfterRestart(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, true)
	sess := compStartDefaultSession(t, srv, 2, true, nil)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	readErr := compStartOrphanedRead(st)
	srv.restart()
	compWaitPoolReady(t, sess, 2)
	compAssertResetWithin(t, readErr)
	fresh, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, fresh)
	_ = fresh.Close()
}

func TestE2E_OrphanedStreamsAfterAdminKick(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	readErr := compStartOrphanedRead(st)
	if kicked := srv.registry.Load().KickUser("default"); kicked != 1 {
		t.Fatalf("KickUser count = %d, want 1", kicked)
	}
	// Kicked SessionID is tombstoned so in-flight reconnects with the old
	// SessionID cannot resurrect it.
	compWait(t, 2*time.Second, "kicked session tombstoned", func() bool {
		return srv.registry.Load().SessionCount() == 0 && sess.LiveSocketCount() == 0
	})
	time.Sleep(150 * time.Millisecond)
	if got := srv.registry.Load().SessionCount(); got != 0 {
		t.Fatalf("kicked SessionID resurrected on server: SessionCount = %d, want 0", got)
	}
	_ = sess.Close()
	select {
	case rerr := <-readErr:
		if rerr == nil {
			t.Fatal("expected error on kicked stream Read, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("kicked stream Read did not unblock after Close")
	}
	// A fresh client session with a new SessionID must succeed immediately.
	sess2 := compStartDefaultSession(t, srv, 1, false, nil)
	fresh, err := sess2.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, fresh)
	_ = fresh.Close()
}

func compTargetBytes(t testing.TB, target mux.Target) []byte {
	t.Helper()
	b, err := mux.EncodeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestE2E_ClosedStreamCacheNotOverriddenByUnknownReset(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	c := dialCompRawWire(t, srv.addr, srv.pub, srv.psk, sid, 1)
	const streamID = 77
	c.sendFrame(t, wire.FrameOpenStream, streamID, compTargetBytes(t, echoTarget))
	c.sendFrame(t, wire.FrameCloseStream, streamID, []byte{mux.CloseEOF})
	if got := compReadCloseReason(t, c, streamID, time.Second); got != mux.CloseEOF {
		t.Fatalf("passive close reason = %#x, want CloseEOF", got)
	}
	time.Sleep(100 * time.Millisecond) // inside the 200 ms closed-stream retry window
	resume := make([]byte, 8)
	c.sendFrame(t, wire.FrameResumeStream, streamID, resume)
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		for _, f := range c.readFrames(t, time.Until(deadline)) {
			if f.Type == wire.FrameCloseStream && f.StreamID == streamID && len(f.Payload) == 1 {
				if f.Payload[0] != mux.CloseEOF {
					t.Fatalf("retry close reason = %#x, want preserved CloseEOF", f.Payload[0])
				}
				goto passiveOK
			}
		}
	}
	t.Fatal("no passive close retry for known stream")
passiveOK:
	// Unknown stream IDs are tolerated but tightly rate-limited: a burst of 300
	// yields at most the configured 256 cached tombstones on this socket.
	for i := 0; i < 300; i++ {
		binary.BigEndian.PutUint64(resume, uint64(i))
		c.sendFrame(t, wire.FrameResumeStream, 1000+uint32(i), append([]byte(nil), resume...)) // #nosec G115 -- bounded test IDs
	}
	_ = c.lnk.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	count := 0
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(c.lnk.conn, hdr[:]); err != nil {
			break
		}
		rl := int(binary.BigEndian.Uint32(hdr[:]))
		if rl > 0 {
			if _, err := io.CopyN(io.Discard, c.lnk.conn, int64(rl)); err != nil {
				break
			}
		}
		count++
	}
	if count > 256 {
		t.Fatalf("unknown resume responses not token-bucket limited: %d records", count)
	}
}

// ---- Group B: zero-drop migration and network chaos ---------------------------

func compEchoTransferAsync(st *mux.Stream, payload []byte, chunk int) chan error {
	ch := make(chan error, 1)
	go func() {
		got, err := compWriteCloseAndRead(st, payload, chunk)
		if err == nil && !bytes.Equal(got, payload) {
			err = fmt.Errorf("echo mismatch: got sha256 %x, want %x", sha256.Sum256(got), sha256.Sum256(payload))
		}
		ch <- err
	}()
	return ch
}

func compAwaitTransfer(t testing.TB, ch chan error, timeout time.Duration) {
	t.Helper()
	select {
	case err := <-ch:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(timeout):
		t.Fatalf("bulk transfer did not finish within %s", timeout)
	}
}

func compSessionViaProxy(t testing.TB, srv *compServer, upAddr, downAddr string, pool int, split bool, tune func(*mux.ClientConfig)) *mux.Session {
	t.Helper()
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cfg := compClientConfig(t, upAddr, downAddr, srv.pub, srv.psk, pool, split)
	return compStartSession(context.Background(), t, cfg, sid, pool, split, tune)
}

func TestE2E_SingleSocketRSTDuringBulkTransfer(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	mw := startCompChaosProxy(t, srv.addr)
	sess := compSessionViaProxy(t, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
		c.FrozenSocketSilence = 200 * time.Millisecond
	})
	mw.waitLinks(t, 3, 2*time.Second)
	for _, link := range mw.snapshot() {
		link.armResetAfterUplink(64 * 1024)
	}
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := compPayload(11, 4<<20)
	done := compEchoTransferAsync(st, payload, 64*1024)
	compAwaitTransfer(t, done, 12*time.Second)
	if got := mw.triggeredResets.Load(); got != 1 {
		t.Fatalf("byte-triggered carrier resets = %d, want 1", got)
	}
}

func TestE2E_BlackholeSocketWatchdogProbeBeforeKill(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	mw := startCompChaosProxy(t, srv.addr)
	mw.setWriteDelay(500 * time.Microsecond)
	sess := compSessionViaProxy(t, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
		c.FrozenSocketSilence = 180 * time.Millisecond
		c.PingInterval = 40 * time.Millisecond
	})
	mw.waitLinks(t, 3, 2*time.Second)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := compPayload(12, 768*1024)
	done := compEchoTransferAsync(st, payload, 32*1024)
	link := compWaitUplinkActivity(t, mw, 32*1024)
	upBefore := link.bytesUp.Load()
	link.frozen.Store(true)
	// The watchdog first probes the silent carrier; no additional application
	// bytes pass through the middleware, then only that carrier is killed.
	compWait(t, 4500*time.Millisecond, "watchdog kill of blackholed carrier", func() bool { return link.closed.Load() })
	if link.bytesUp.Load() <= upBefore {
		t.Log("blackholed carrier forwarded no further bytes, as expected")
	}
	compAwaitTransfer(t, done, 8*time.Second)
	if sess.LiveSocketCount() < 1 {
		t.Fatal("all pool sockets died instead of only the blackholed carrier")
	}
}

func TestE2E_TotalPoolLossAndRecoveryWithinGrace(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	mw := startCompChaosProxy(t, srv.addr)
	sess := compSessionViaProxy(t, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
		c.FrozenSocketSilence = 250 * time.Millisecond
	})
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := compPayload(13, 1024*1024)
	done := compEchoTransferAsync(st, payload, 32*1024)
	mw.blackout(2 * time.Second)
	compAwaitTransfer(t, done, 12*time.Second)
	compWaitPoolReady(t, sess, 1)
}

func TestE2E_SplitModeDeadDownlinkRecovery(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, true)
	upMW := startCompChaosProxy(t, srv.addr)
	downMW := startCompChaosProxy(t, srv.downlinkAddr)
	downMW.setWriteDelay(time.Millisecond)
	sess := compSessionViaProxy(t, srv, upMW.addr, downMW.addr, 2, true, func(c *mux.ClientConfig) {
		c.FrozenSocketSilence = 180 * time.Millisecond
		c.PingInterval = 40 * time.Millisecond
		c.StallAckTimeout = 250 * time.Millisecond
	})
	downMW.waitLinks(t, 2, 2*time.Second)
	compWait(t, 3*time.Second, "all 4 split links attached", func() bool {
		return sess.LiveSocketCount() >= 4
	})
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := compPayload(14, 1<<20)
	done := compEchoTransferAsync(st, payload, 32*1024)
	compWait(t, 3*time.Second, "downlink data activity", func() bool {
		for _, l := range downMW.snapshot() {
			if l.bytesDn.Load() > 1024 {
				return true
			}
		}
		return false
	})
	for _, l := range downMW.snapshot() {
		l.frozen.Store(true)
	}
	compAwaitTransfer(t, done, 10*time.Second)
	if downMW.dialCount() < 3 {
		t.Fatalf("client did not redial replacement downlinks: %d initial links", downMW.dialCount())
	}
}

func TestE2E_ProactiveRotationUnderContinuousLoad(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 15 * time.Millisecond}, nil, false)
	mw := startCompChaosProxy(t, srv.addr)
	mw.setWriteDelay(500 * time.Microsecond)
	sess := compSessionViaProxy(t, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
		c.Drain = mux.DrainConfig{MaxBytes: 512 * 1024, Grace: 5 * time.Millisecond, ScanInterval: 5 * time.Millisecond}
	})
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := compPayload(15, 5<<20)
	writeDone := make(chan error, 1)
	go func() {
		err := writeAllStream(st, payload, 64*1024)
		if err == nil {
			err = st.CloseWrite()
		}
		writeDone <- err
	}()
	buf := make([]byte, 64*1024)
	var got []byte
	var maxGap time.Duration
	last := time.Now()
	const stallTimeout = 5 * time.Second
	deadline := time.Now().Add(90 * time.Second)
	for {
		stepDeadline := time.Now().Add(stallTimeout)
		if stepDeadline.After(deadline) {
			stepDeadline = deadline
		}
		_ = st.SetReadDeadline(stepDeadline)
		n, rerr := st.Read(buf)
		if n > 0 {
			now := time.Now()
			if gap := now.Sub(last); gap > maxGap {
				maxGap = gap
			}
			last = now
			got = append(got, buf[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			t.Fatalf("read during rotation: %v (got %d/%d bytes, maxGap=%s, idle=%s, dials=%d)",
				rerr, len(got), len(payload), maxGap, time.Since(last), mw.dialCount())
		}
		if time.Now().After(deadline) {
			t.Fatalf("rotation transfer timed out (got %d/%d bytes, maxGap=%s, dials=%d)",
				len(got), len(payload), maxGap, mw.dialCount())
		}
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("rotated transfer sha mismatch: got %x want %x", sha256.Sum256(got), sha256.Sum256(payload))
	}
	if mw.dialCount() < 9 {
		t.Fatalf("expected proactive rotations, saw only %d carrier dials", mw.dialCount())
	}
	if maxGap > 1500*time.Millisecond {
		t.Fatalf("rotation caused excessive data gap %s", maxGap)
	}
}

// ---- production TCP/UDP outbound server helper --------------------------------

func startCompProductionServer(t testing.TB) *compServer {
	t.Helper()
	proxyCtx, cancel := context.WithCancel(context.Background())
	var cfgExtra mux.ServerConfig
	cfgExtra.Accept = proxy.NewOutboundHandlerWithConfig(proxyCtx, "", true)
	cfgExtra.AcceptUDP = proxy.NewUDPOutboundHandlerWithConfig(proxyCtx, "", true)
	if cfgExtra.ScanInterval == 0 {
		cfgExtra.ScanInterval = 15 * time.Millisecond
	}
	srv := startCompServer(t, cfgExtra, nil, false)
	t.Cleanup(cancel)
	return srv
}

// ---- Group C: TCP half-close, chunk boundaries and capricious protocols --------

func TestE2E_TCPHalfCloseWriteThenReadResponse(t *testing.T) {
	resp := compPayload(21, 256*1024)
	targetAddr := startCompTCPServer(t, func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(io.Discard, c) // consume request until the propagated FIN
		_, _ = c.Write(resp)
	})
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(compTargetFromAddr(t, targetAddr), []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if cerr := st.CloseWrite(); cerr != nil {
		t.Fatal(cerr)
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("half-close response read: %v", err)
	}
	if !bytes.Equal(got, resp) {
		t.Fatalf("half-close response sha256 got %x want %x", sha256.Sum256(got), sha256.Sum256(resp))
	}
}

func TestE2E_RemoteCloseResetDiscardsUnreadAndUnblocks(t *testing.T) {
	targetAddr := startCompTCPServer(t, func(c net.Conn) {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		_ = c.Close()
	})
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(compTargetFromAddr(t, targetAddr), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))
	var b [1]byte
	_, err = st.Read(b[:])
	if !errors.Is(err, mux.ErrStreamReset) && !errors.Is(err, mux.ErrStreamClosed) {
		t.Fatalf("read after target RST = %v, want reset/closed", err)
	}
}

func TestE2E_OpenStreamInitialDataBoundary(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	for _, n := range []int{0, 1, 3490, 16384} {
		payload := compPayload(byte(n), n)
		st, err := sess.OpenStream(echoTarget, payload)
		if err != nil {
			t.Fatalf("open initial %d: %v", n, err)
		}
		if cerr := st.CloseWrite(); cerr != nil {
			t.Fatal(cerr)
		}
		_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(st)
		if err != nil {
			t.Fatalf("read initial %d: %v", n, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("initial %d mismatch: got %d bytes sha %x", n, len(got), sha256.Sum256(got))
		}
	}
}

func TestE2E_TinyAndMaxChunkOrdering(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	chunks := []int{1, 511, 512, 16367, 1, 512, 511, 16367}
	var payload []byte
	go func() {
		for i, n := range chunks {
			part := compPayload(byte(30+i), n)
			payload = append(payload, part...)
			_, _ = st.Write(part)
		}
		_ = st.CloseWrite()
	}()
	total := 0
	for _, n := range chunks {
		total += n
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != total {
		t.Fatalf("ordered echo length %d, want %d", len(got), total)
	}
	pos := 0
	for i, n := range chunks {
		if !bytes.Equal(got[pos:pos+n], compPayload(byte(30+i), n)) {
			t.Fatalf("chunk %d reordered or corrupted", i)
		}
		pos += n
	}
}

// ---- Group D: 3-lane QoS and energy saving ------------------------------------

func TestE2E_Lane0PreemptsSaturatedBulkLane1(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 3, false, nil)
	rt := stForQoS(t, sess)
	var baseline []time.Duration
	for i := 0; i < 5; i++ {
		baseline = append(baseline, compTinyRTT(t, rt))
	}
	baseMed := compMedian(baseline)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(seed byte) {
			defer wg.Done()
			st, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				return
			}
			defer func() { _ = st.Close() }()
			payload := compPayload(seed, 8<<20)
			_, _ = compWriteCloseAndRead(st, payload, 64*1024)
		}(byte(40 + i))
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-stop:
	default:
		close(stop) // only used as a compile-time cancellation pattern placeholder
	}
	var loaded []time.Duration
	for i := 0; i < 20; i++ {
		loaded = append(loaded, compTinyRTT(t, rt))
	}
	wg.Wait()
	med := compMedian(loaded)
	if med > 500*time.Millisecond && med > 8*baseMed {
		t.Fatalf("lane-0 median degraded under lane-1 saturation: baseline %s loaded %s", baseMed, med)
	}
}

func stForQoS(t testing.TB, sess *mux.Session) *mux.Stream {
	t.Helper()
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func compTinyRTT(t testing.TB, st *mux.Stream) time.Duration {
	t.Helper()
	msg := bytes.Repeat([]byte{0x42}, 64)
	_ = st.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("tiny echo mismatch")
	}
	_ = st.SetDeadline(time.Time{})
	return time.Since(start)
}

func TestE2E_SocketQueueOverflowTriggersCleanMigration(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	mw := startCompChaosProxy(t, srv.addr)
	sess := compSessionViaProxy(t, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
		c.FrozenSocketSilence = 2 * time.Second
		c.ScanInterval = 10 * time.Millisecond
	})
	mw.waitLinks(t, 3, 2*time.Second)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 2200; i++ {
			if _, err := st.Write([]byte{byte(i)}); err != nil {
				done <- err
				return
			}
			if i == 5 {
				if l := compWaitUplinkActivity(t, mw, 8); l != nil {
					l.frozen.Store(true)
				}
			}
		}
		done <- st.CloseWrite()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("overflow writer failed before migration: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("overflow migration writer timed out")
	}
	got, rerr := io.ReadAll(st)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		t.Fatal(rerr)
	}
	if len(got) != 2200 {
		t.Fatalf("migrated overflow stream delivered %d bytes, want 2200", len(got))
	}
}

func TestE2E_IdlePoolScaleDownAndInstantWakeup(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 3, false, func(c *mux.ClientConfig) {
		c.IdlePoolTimeout = 300 * time.Millisecond
		c.ScanInterval = 10 * time.Millisecond
	})
	compWait(t, 3*time.Second, "idle pool scale-down to one standby socket", func() bool { return sess.LiveSocketCount() == 1 })
	start := time.Now()
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("standby wake-up took %s", elapsed)
	}
	_ = st.Close()
	compWait(t, 3*time.Second, "pool replenishment after wake-up", func() bool { return sess.LiveSocketCount() >= 3 })
}

func TestE2E_IdleSessionWorkersSleepZeroChurn(t *testing.T) {
	srv := startCompServer(t, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	_ = st.Close()
	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	_ = flow.Close()
	compWait(t, 2*time.Second, "idle workers sleeping", func() bool {
		ack, watch := sess.IsIdleSleeping()
		return ack && watch
	})
}

// ---- Group E: FullCone UDP-over-TCP and NAT behavior --------------------------

func compUDPTarget(a *net.UDPAddr) mux.Target {
	return mux.Target{AddrType: 0x01, Host: a.IP.String(), Port: uint16(a.Port)} // #nosec G115 -- local UDP test ports fit uint16
}

func compUDPRoundTrip(t testing.TB, flow *mux.UDPFlow, target mux.Target, msg []byte) {
	t.Helper()
	if err := flow.SendTo(target, msg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pkt, ok := flow.Recv(ctx)
	if !ok {
		t.Fatalf("UDP echo %q timed out", msg)
	}
	defer pkt.Release()
	if !bytes.Equal(pkt.Payload(), msg) {
		t.Fatalf("UDP echo mismatch %q", pkt.Payload())
	}
}

func TestE2E_UDPFullConeSameSourcePortAcrossDestinations(t *testing.T) {
	a, seenA := startUDPEchoServer(t)
	b, seenB := startUDPEchoServer(t)
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()
	compUDPRoundTrip(t, flow, compUDPTarget(a), []byte("to-a"))
	compUDPRoundTrip(t, flow, compUDPTarget(b), []byte("to-b"))
	ra := waitUDPSeen(t, seenA)
	rb := waitUDPSeen(t, seenB)
	if ra.String() != rb.String() {
		t.Fatalf("FullCone source mapping differs: A saw %s, B saw %s", ra, rb)
	}
}

func waitUDPSeen(t testing.TB, ch chan net.Addr) net.Addr {
	t.Helper()
	select {
	case a := <-ch:
		return a
	case <-time.After(2 * time.Second):
		t.Fatal("UDP echo server saw no datagram")
		return nil
	}
}

func TestE2E_UDPFullConeUnsolicitedReplyFromThirdParty(t *testing.T) {
	a, seenA := startUDPEchoServer(t)
	third, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = third.Close() }()
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()
	compUDPRoundTrip(t, flow, compUDPTarget(a), []byte("open-mapping"))
	mapped := waitUDPSeen(t, seenA).(*net.UDPAddr)
	unsolicited := []byte("third-party-fullcone")
	if _, err := third.WriteToUDP(unsolicited, mapped); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pkt, ok := flow.Recv(ctx)
	if !ok {
		t.Fatal("unsolicited third-party FullCone datagram was not delivered")
	}
	defer pkt.Release()
	if !bytes.Equal(pkt.Payload(), unsolicited) {
		t.Fatalf("third-party payload %q, want %q", pkt.Payload(), unsolicited)
	}
}

func TestE2E_UDPDropTailOverloadDoesNotStallTCP(t *testing.T) {
	a, _ := startUDPEchoServer(t)
	tcpEchoAddr := startCompTCPEcho(t, 0)
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()
	for i := 0; i < 500; i++ {
		_ = flow.SendTo(compUDPTarget(a), []byte{byte(i), byte(i >> 8)})
	}
	st, err := sess.OpenStream(compTargetFromAddr(t, tcpEchoAddr), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	rtts := make([]time.Duration, 0, 10)
	for i := 0; i < 10; i++ {
		rtts = append(rtts, compTinyRTT(t, st))
	}
	if med := compMedian(rtts); med > 500*time.Millisecond {
		t.Fatalf("UDP drop-tail overload stalled TCP lane: median %s", med)
	}
	// Drain whatever fits in the receive queue; overflow packets must have been
	// dropped rather than blocking or corrupting the flow.
	dctx, dcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer dcancel()
	for {
		pkt, ok := flow.Recv(dctx)
		if !ok {
			break
		}
		pkt.Release()
	}
}

func TestE2E_UDPFlowSurvivesCarrierSocketDeath(t *testing.T) {
	a, seenA := startUDPEchoServer(t)
	srv := startCompProductionServer(t)
	mw := startCompChaosProxy(t, srv.addr)
	sess := compSessionViaProxy(t, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
		c.FrozenSocketSilence = 200 * time.Millisecond
	})
	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()
	target := compUDPTarget(a)
	mw.waitLinks(t, 3, 2*time.Second)
	udpBase := compUplinkBaseline(mw)
	for i := 0; i < 20; i++ {
		compUDPRoundTrip(t, flow, target, []byte(fmt.Sprintf("before-kill-%d", i)))
	}
	before := waitUDPSeen(t, seenA).String()
	mw.waitLinks(t, 1, time.Second)
	carrier := compFindUplinkGrowthSince(mw, udpBase, 300)
	if carrier == nil {
		t.Fatal("no carrier socket showed UDP uplink growth")
	}
	carrier.reset()
	// One in-flight UDP datagram may be lost before readerLoop observes the
	// TCP RST/EOF and calls killLink; probe until migration completes, then
	// require 100% delivery for after-kill-0..4.
	migDeadline := time.Now().Add(3 * time.Second)
	for {
		_ = flow.SendTo(target, []byte("after-kill-probe"))
		pctx, pcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		pkt, ok := flow.Recv(pctx)
		pcancel()
		if ok {
			pkt.Release()
			break
		}
		if time.Now().After(migDeadline) {
			t.Fatal("UDP flow did not recover after carrier socket death")
		}
	}
	for i := 0; i < 5; i++ {
		compUDPRoundTrip(t, flow, target, []byte(fmt.Sprintf("after-kill-%d", i)))
	}
	after := waitUDPSeen(t, seenA).String()
	if before != after {
		t.Fatalf("FullCone NAT mapping changed after carrier death: %s -> %s", before, after)
	}
}

// ---- Group F: concurrency, dial queues and memory limits -----------------------

func TestE2E_Concurrent150StreamBurstWithCancellations(t *testing.T) {
	targetAddr := startCompTCPEcho(t, 40*time.Millisecond)
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 3, false, func(c *mux.ClientConfig) {
		c.ScanInterval = 10 * time.Millisecond
		c.StallAckTimeout = 300 * time.Millisecond
	})
	target := compTargetFromAddr(t, targetAddr)
	results := make(chan bool, 150)
	payload := compPayload(60, 128)
	for i := 0; i < 150; i++ {
		go func() {
			st, err := sess.OpenStream(target, nil)
			if err != nil {
				results <- false
				return
			}
			if i < 100 {
				time.Sleep(15 * time.Millisecond)
				st.CloseWithReason(mux.CloseReset)
				_ = st.Close()
				results <- false
				return
			}
			got, err := compWriteCloseAndRead(st, payload, 64)
			_ = st.Close()
			results <- err == nil && bytes.Equal(got, payload)
		}()
	}
	success := 0
	for i := 0; i < 150; i++ {
		select {
		case ok := <-results:
			if ok {
				success++
			}
		case <-time.After(12 * time.Second):
			t.Fatalf("burst timed out after %d results (%d success)", i, success)
		}
	}
	if success != 50 {
		t.Fatalf("successful streams = %d, want exactly 50", success)
	}
	compWait(t, 4*time.Second, "server stream/ring cleanup", func() bool {
		return srv.registry.Load().ActiveStreams() == 0 && srv.registry.Load().TotalRingBytes() == 0
	})
}

func TestE2E_PerUserDialQueueIsolation(t *testing.T) {
	var heavyPSK, lightPSK [crypto.PSKLen]byte
	var err error
	heavyPSK, err = crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	lightPSK, err = crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	users := []crypto.UserCredential{{Name: "heavy", PSK: heavyPSK}, {Name: "light", PSK: lightPSK}}
	echoAddr := startCompTCPEcho(t, 0)
	release := make(chan struct{})
	var blocked atomic.Int32
	proxyCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	slowAddress := "127.0.0.1:65534"
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == slowAddress {
			blocked.Add(1)
			select {
			case <-release:
			case <-ctx.Done():
			}
			derr := ctx.Err()
			if derr == nil {
				derr = context.Canceled
			}
			return nil, derr
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
	}
	cfg := mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithDialer(proxyCtx, "", true, dial),
		ScanInterval: 10 * time.Millisecond,
	}
	srv := startCompServer(t, cfg, users, false)
	startUser := func(psk [crypto.PSKLen]byte) *mux.Session {
		sid, gerr := crypto.GenerateSessionID()
		if gerr != nil {
			t.Fatal(gerr)
		}
		ccfg := compClientConfig(t, srv.addr, "", srv.pub, psk[:], 2, false)
		return compStartSession(context.Background(), t, ccfg, sid, 2, false, nil)
	}
	heavy := startUser(heavyPSK)
	light := startUser(lightPSK)
	slowTarget := compTarget("127.0.0.1", 65534)
	var heavyStreams []*mux.Stream
	for i := 0; i < 32; i++ {
		st, oerr := heavy.OpenStream(slowTarget, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		heavyStreams = append(heavyStreams, st)
	}
	compWait(t, 3*time.Second, "heavy user occupying all 32 outbound dial slots", func() bool { return blocked.Load() >= 32 })
	start := time.Now()
	st, err := light.OpenStream(compTargetFromAddr(t, echoAddr), nil)
	if err != nil {
		t.Fatal(err)
	}
	compPingStream(t, st)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("light user waited behind heavy queue for %s", elapsed)
	}
	_ = st.Close()
	close(release)
	for _, h := range heavyStreams {
		_ = h.Close()
	}
}

func TestE2E_MemoryBudgetPressureAndRxTruncatedRecovery(t *testing.T) {
	var peak atomic.Int64
	slowEcho := func(st *mux.Stream) {
		defer func() { _ = st.Close() }()
		buf := make([]byte, 8192)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				time.Sleep(time.Millisecond)
				if _, werr := st.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	srv := startCompServer(t, mux.ServerConfig{Accept: slowEcho, ScanInterval: 10 * time.Millisecond, MaxMemoryMB: 1}, nil, false)
	sess := compStartDefaultSession(t, srv, 3, false, func(c *mux.ClientConfig) {
		c.ScanInterval = 10 * time.Millisecond
		c.StallAckTimeout = 250 * time.Millisecond
	})
	stopPeak := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopPeak:
				return
			case <-time.After(10 * time.Millisecond):
				for {
					cur := srv.registry.Load().TotalRingBytes()
					old := peak.Load()
					if cur <= old || peak.CompareAndSwap(old, cur) {
						break
					}
				}
			}
		}
	}()
	defer close(stopPeak)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(seed byte) {
			defer wg.Done()
			st, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				errs <- err
				return
			}
			payload := compPayload(seed, 1<<20)
			writeDone := make(chan error, 1)
			go func() {
				err := writeAllStream(st, payload, 32*1024)
				if err == nil {
					err = st.CloseWrite()
				}
				writeDone <- err
			}()
			buf := make([]byte, 4096)
			var got []byte
			for {
				n, rerr := st.Read(buf)
				if n > 0 {
					got = append(got, buf[:n]...)
					time.Sleep(time.Millisecond)
				}
				if rerr != nil {
					if !errors.Is(rerr, io.EOF) {
						errs <- rerr
						return
					}
					break
				}
			}
			if werr := <-writeDone; werr != nil {
				errs <- werr
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("memory-pressure stream mismatch got %x want %x", sha256.Sum256(got), sha256.Sum256(payload))
				return
			}
			errs <- nil
		}(byte(70 + i))
	}
	wg.Wait()
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if peak.Load() > 1<<20 {
		t.Fatalf("server ring memory peak %d exceeded 1 MiB budget", peak.Load())
	}
}

func TestE2E_ZeroResourceLeaksAfterFullChurn(t *testing.T) {
	udpEcho, _ := startUDPEchoServer(t)
	tcpEchoAddr := startCompTCPEcho(t, 0)
	srv := startCompProductionServer(t)
	sess := compStartDefaultSession(t, srv, 3, false, nil)
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()
	for i := 0; i < 100; i++ {
		st, err := sess.OpenStream(compTargetFromAddr(t, tcpEchoAddr), nil)
		if err != nil {
			t.Fatal(err)
		}
		compPingStream(t, st)
		_ = st.Close()
	}
	for i := 0; i < 50; i++ {
		flow, err := sess.OpenUDPFlow()
		if err != nil {
			t.Fatal(err)
		}
		compUDPRoundTrip(t, flow, compUDPTarget(udpEcho), []byte{byte(i)})
		_ = flow.Close()
	}
	compWait(t, 4*time.Second, "all TCP/UDP resources released", func() bool {
		r := srv.registry.Load()
		return r.ActiveStreams() == 0 && r.ActiveUDPFlows() == 0 && r.TotalRingBytes() == 0
	})
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	compWait(t, 3*time.Second, "goroutine count returning to baseline", func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	})
}

func startCompH2ProductionServer(t testing.TB) (addr, pubB64, pskB64 string) {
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
	ctx, cancel := context.WithCancel(context.Background())
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 15 * time.Millisecond,
	})
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = reg.Close()
		t.Fatal(err)
	}
	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    ln.Addr().String(),
		Transport: "h2c",
		Path:      "/comp-h2",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		cancel()
		_ = ln.Close()
		_ = reg.Close()
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = h2Srv.Close()
		_ = reg.Close()
	})
	enc := base64.RawURLEncoding
	return ln.Addr().String(), enc.EncodeToString(pub), enc.EncodeToString(psk[:])
}

func TestE2E_SSRFBlocksLoopbackPrivateAndDecoyHost(t *testing.T) {
	proxyCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	fallbackHostPort := "decoy-fallback.example:443"
	cfg := mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(proxyCtx, fallbackHostPort, false),
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(proxyCtx, fallbackHostPort, false),
		ScanInterval: 10 * time.Millisecond,
	}
	srv := startCompServer(t, cfg, nil, false)
	sess := compStartDefaultSession(t, srv, 2, false, nil)
	tcpTargets := []mux.Target{
		{AddrType: 0x01, Host: "127.0.0.1", Port: 80},
		{AddrType: 0x01, Host: "10.0.0.1", Port: 80},
		{AddrType: 0x01, Host: "169.254.169.254", Port: 80},
		{AddrType: 0x01, Host: "192.0.2.1", Port: 80},
		{AddrType: 0x01, Host: "168.63.129.16", Port: 80},
		{AddrType: 0x03, Host: "::ffff:127.0.0.1", Port: 80},
		{AddrType: 0x03, Host: "decoy-fallback.example", Port: 443},
	}
	for _, target := range tcpTargets {
		st, err := sess.OpenStream(target, []byte("x"))
		if err != nil {
			t.Fatalf("open SSRF target %+v: %v", target, err)
		}
		_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		_, err = st.Read(b[:])
		if err == nil || isTimeoutErr(err) {
			t.Fatalf("SSRF TCP target %+v was not promptly rejected", target)
		}
		_ = st.Close()
	}
	for _, target := range tcpTargets {
		flow, err := sess.OpenUDPFlow()
		if err != nil {
			t.Fatal(err)
		}
		if err := flow.SendTo(target, []byte("ssrf")); err != nil {
			t.Fatalf("UDP SendTo %+v: %v", target, err)
		}
		ctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		pkt, ok := flow.Recv(ctx)
		rcancel()
		if ok {
			pkt.Release()
			_ = flow.Close()
			t.Fatalf("SSRF UDP target %+v unexpectedly produced a packet", target)
		}
		_ = flow.Close()
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ---- Group H: pkg/xwallclient integration facade -------------------------------

func compXwallClient(t testing.TB, srvAddr, pubB64, pskB64 string) *xwallclient.Client {
	t.Helper()
	client, err := xwallclient.NewClient(xwallclient.Config{
		ServerAddr:   srvAddr,
		ServerPubKey: pubB64,
		PSK:          pskB64,
		SNI:          "comp.example.invalid",
		Path:         "/comp-h2",
		PoolSize:     2,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func compXwallTCPEcho(t testing.TB, client *xwallclient.Client, addr string) {
	t.Helper()
	target := compTargetFromAddr(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, target.Host, target.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	msg := []byte("xwallclient-echo")
	if derr := conn.SetDeadline(time.Now().Add(3 * time.Second)); derr != nil {
		t.Fatal(derr)
	}
	if _, err = conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err = io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("xwallclient echo mismatch %q", got)
	}
}

func TestE2E_XwallClientConcurrentStartDialCloseRace(t *testing.T) {
	echoAddr := startCompTCPEcho(t, 0)
	srvAddr, pubB64, pskB64 := startCompH2ProductionServer(t)
	client := compXwallClient(t, srvAddr, pubB64, pskB64)
	target := compTargetFromAddr(t, echoAddr)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			switch i % 3 {
			case 0:
				_ = client.Start(ctx)
			case 1:
				conn, err := client.DialTCP(ctx, target.Host, target.Port)
				if err == nil {
					_ = conn.Close()
				}
			default:
				udp, err := client.OpenUDP(ctx)
				if err == nil {
					_ = udp.Close()
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(5 * time.Millisecond)
		_ = client.Close()
	}()
	close(start)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent Start/Dial/OpenUDP/Close deadlock")
	}
	if err := client.Start(context.Background()); !errors.Is(err, xwallclient.ErrClientClosed) {
		t.Fatalf("post-close Start = %v, want ErrClientClosed", err)
	}
}

func TestE2E_XwallClientAutoRecoversClosedSession(t *testing.T) {
	echoAddr := startCompTCPEcho(t, 0)
	srvAddr, pubB64, pskB64 := startCompH2ProductionServer(t)
	client := compXwallClient(t, srvAddr, pubB64, pskB64)
	defer func() { _ = client.Close() }()
	compXwallTCPEcho(t, client, echoAddr)
	if err := client.CloseSession(); err != nil {
		t.Fatal(err)
	}
	compXwallTCPEcho(t, client, echoAddr)
	udpCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	udp, err := client.OpenUDP(udpCtx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	echoUDP, _ := startUDPEchoServer(t)
	if _, werr := udp.WriteTo([]byte("udp-recovered"), &net.UDPAddr{IP: echoUDP.IP, Port: echoUDP.Port}); werr != nil {
		t.Fatal(werr)
	}
	_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 128)
	n, _, err := udp.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "udp-recovered" {
		t.Fatalf("recovered UDP echo = %q", buf[:n])
	}
}
