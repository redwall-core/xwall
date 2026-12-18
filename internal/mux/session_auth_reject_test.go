package mux

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestDialErrorClassification(t *testing.T) {
	if isPermanentDialErr(nil) {
		t.Fatal("nil should not be permanent")
	}
	if isPermanentDialErr(errors.New("transient timeout")) {
		t.Fatal("generic error should not be permanent")
	}
	permanentCases := []error{
		carrier.ErrPermanent,
		fmt.Errorf("wrapped: %w", carrier.ErrPermanent),
		x509.UnknownAuthorityError{},
		x509.CertificateInvalidError{},
		x509.HostnameError{},
		x509.SystemRootsError{},
	}
	for i, err := range permanentCases {
		if !isPermanentDialErr(err) {
			t.Fatalf("case %d (%T): expected permanent dial error", i, err)
		}
	}

	if isAuthRejectedDialErr(nil) {
		t.Fatal("nil should not be auth rejected")
	}
	if isAuthRejectedDialErr(carrier.ErrPermanent) {
		t.Fatal("ErrPermanent alone should not be auth rejected")
	}
	if !isAuthRejectedDialErr(carrier.ErrAuthRejected) {
		t.Fatal("ErrAuthRejected should be classified as auth rejected")
	}
	if !isAuthRejectedDialErr(fmt.Errorf("gate: %w", carrier.ErrAuthRejected)) {
		t.Fatal("wrapped ErrAuthRejected should be classified as auth rejected")
	}
}

func TestRecordNonceExhausted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := NewServerRegistry(ctx, ServerConfig{IdleTimeout: 30 * time.Second})
	defer func() { _ = reg.Close() }()

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x42
	sess := newSession(ctx, sid, false)
	defer func() { _ = sess.Close() }()
	sess.registry = reg

	sess.recordNonceExhausted()
	sess.recordNonceExhausted()

	if got := sess.NonceExhaustedCount(); got != 2 {
		t.Fatalf("session NonceExhaustedCount = %d, want 2", got)
	}
	if got := reg.nonceExhaustedCount.Load(); got != 2 {
		t.Fatalf("registry nonceExhaustedCount = %d, want 2", got)
	}
}

func TestPoolConsecutiveAuthRejections(t *testing.T) {
	var dials atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	sess, err := NewClientSession(ctx, ClientConfig{
		Dial: func(_ context.Context, _ carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			dials.Add(1)
			return nil, nil, nil, 0, fmt.Errorf("xmine gate: %w", carrier.ErrAuthRejected)
		},
		PoolSize:     2,
		StartTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	err = sess.Start()
	if !errors.Is(err, carrier.ErrAuthRejected) {
		t.Fatalf("Start() error = %v, want carrier.ErrAuthRejected", err)
	}
	if d := dials.Load(); d == 0 {
		t.Fatal("expected at least one Dial attempt")
	}
}

func TestKillSilentDownlinks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := newSession(ctx, [crypto.SessionIDLen]byte{7}, true)
	sess.split = true
	defer func() { _ = sess.Close() }()

	upLink1, upPeer1 := newPipeLinkPair(1, carrier.DirectionUplinkOnly)
	upLink2, upPeer2 := newPipeLinkPair(2, carrier.DirectionUplinkOnly)
	dnLink1, dnPeer1 := newPipeLinkPair(3, carrier.DirectionDownlinkOnly)
	dnLink2, dnPeer2 := newPipeLinkPair(4, carrier.DirectionDownlinkOnly)
	defer func() {
		_ = upLink1.Close()
		_ = upPeer1.Close()
		_ = upLink2.Close()
		_ = upPeer2.Close()
		_ = dnLink1.Close()
		_ = dnPeer1.Close()
		_ = dnLink2.Close()
		_ = dnPeer2.Close()
	}()

	scUp1 := &linkConn{id: 1, role: crypto.RoleUplinkOnly, link: upLink1, queue: newSchedQueueWithLink(upLink1, sess, maxDefaultBatchPayload, bulkCoalesceMax), writerDone: make(chan struct{})}
	scUp2 := &linkConn{id: 2, role: crypto.RoleUplinkOnly, link: upLink2, queue: newSchedQueueWithLink(upLink2, sess, maxDefaultBatchPayload, bulkCoalesceMax), writerDone: make(chan struct{})}
	scDn1 := &linkConn{id: 3, role: crypto.RoleDownlinkOnly, link: dnLink1, queue: newSchedQueueWithLink(dnLink1, sess, maxDefaultBatchPayload, bulkCoalesceMax), writerDone: make(chan struct{})}
	scDn2 := &linkConn{id: 4, role: crypto.RoleDownlinkOnly, link: dnLink2, queue: newSchedQueueWithLink(dnLink2, sess, maxDefaultBatchPayload, bulkCoalesceMax), writerDone: make(chan struct{})}

	now := monoNowNs()
	scDn1.bytesIn.Store(0)
	scDn1.lastRecvNs.Store(now - int64(10*time.Second))
	scDn2.bytesIn.Store(100)
	scDn2.lastRecvNs.Store(now - int64(10*time.Second))

	snap := map[uint32]*linkConn{1: scUp1, 2: scUp2, 3: scDn1, 4: scDn2}
	sess.snap.Store(&snap)

	// Guard: recent pong prevents killing downlinks.
	sess.lastPongRecvNs.Store(now)
	sess.killSilentDownlinks(scUp1, now-int64(time.Second))
	if scDn1.dead.Load() || scDn2.dead.Load() {
		t.Fatal("downlinks should not be killed when pong is recent")
	}

	// With two uplinks, first silent strike only increments splitUplinkSilentKills.
	sess.lastPongRecvNs.Store(0)
	sess.killSilentDownlinks(scUp1, now)
	if scDn1.dead.Load() || scDn2.dead.Load() {
		t.Fatal("first strike with another uplink should not kill downlinks yet")
	}
	// Second strike kills silent downlinks.
	sess.killSilentDownlinks(scUp1, now)
	if !scDn1.dead.Load() || !scDn2.dead.Load() {
		t.Fatal("second strike should kill silent downlinks")
	}
}

func TestScaleDownIdleLinks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := newSession(ctx, [crypto.SessionIDLen]byte{8}, true)
	sess.idlePoolTimeout = 20 * time.Millisecond
	defer func() { _ = sess.Close() }()

	l1, p1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() {
		_ = l1.Close()
		_ = p1.Close()
	}()
	sc := &linkConn{
		id:         1,
		role:       crypto.RoleBidirectional,
		link:       l1,
		queue:      newSchedQueueWithLink(l1, sess, maxDefaultBatchPayload, bulkCoalesceMax),
		writerDone: make(chan struct{}),
	}
	close(sc.writerDone)
	snap := map[uint32]*linkConn{1: sc}
	sess.snap.Store(&snap)

	now := monoNowNs()
	sess.idleTimeoutJitteredNs.Store(int64(10 * time.Millisecond))
	sess.lastStreamActivityNs.Store(now - int64(50*time.Millisecond))

	sess.scaleDownIdleLinks(now)
	if !sc.draining.Load() {
		t.Fatal("expected idle link to enter draining state")
	}
}

func TestEffectiveStallTimeoutLocked(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := newSession(ctx, [crypto.SessionIDLen]byte{9}, true)
	defer func() { _ = sess.Close() }()

	st := newStream(sess, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()

	// Explicit override takes precedence.
	sess.stallAckTimeout = 1234 * time.Millisecond
	if got := st.effectiveStallTimeoutLocked(nil); got != 1234*time.Millisecond {
		t.Fatalf("override stall timeout = %v, want 1234ms", got)
	}

	// Adaptive paths: normal, async, buffered.
	sess.stallAckTimeout = 0
	normLink := &linkConn{caps: carrier.Capabilities{}}
	asyncLink := &linkConn{caps: carrier.Capabilities{AsyncStorage: true}}
	bufLink := &linkConn{caps: carrier.Capabilities{BufferedDownlink: true}}

	if got := st.effectiveStallTimeoutLocked(normLink); got < defaultMinStallAckTimeout {
		t.Fatalf("normal stall timeout = %v, want >= %v", got, defaultMinStallAckTimeout)
	}
	if got := st.effectiveStallTimeoutLocked(asyncLink); got < defaultAsyncMinStallTimeout {
		t.Fatalf("async stall timeout = %v, want >= %v", got, defaultAsyncMinStallTimeout)
	}
	if got := st.effectiveStallTimeoutLocked(bufLink); got < defaultBufferedMinStallTimeout {
		t.Fatalf("buffered stall timeout = %v, want >= %v", got, defaultBufferedMinStallTimeout)
	}
}

func TestUDPFlowSendRawAndAddrPort(t *testing.T) {
	srvFlowCh := make(chan *UDPFlow, 1)
	cli, cleanup := setupPacedMuxPair(t, 0, nil, func(f *UDPFlow) {
		srvFlowCh <- f
	})
	defer cleanup()

	flow, err := cli.OpenUDPFlow()
	if err != nil {
		t.Fatalf("OpenUDPFlow: %v", err)
	}

	// SendRaw with valid IPv4 prefix.
	rawPrefix, err := EncodeTarget(Target{AddrType: 0x01, Host: "8.8.8.8", Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.SendRaw(rawPrefix, []byte("dns-q1")); err != nil {
		t.Fatalf("SendRaw: %v", err)
	}
	// SendRaw with invalid prefix is silently dropped (nil error).
	if err := flow.SendRaw([]byte{0x99}, []byte("bad")); err != nil {
		t.Fatalf("SendRaw invalid prefix returned err: %v", err)
	}

	// SendFromAddrPort IPv4, IPv6, and invalid addr.
	if err := flow.SendFromAddrPort(netip.MustParseAddr("1.1.1.1"), 53, []byte("v4")); err != nil {
		t.Fatalf("SendFromAddrPort v4: %v", err)
	}
	if err := flow.SendFromAddrPort(netip.MustParseAddr("2606:4700:4700::1111"), 53, []byte("v6")); err != nil {
		t.Fatalf("SendFromAddrPort v6: %v", err)
	}
	if err := flow.SendFromAddrPort(netip.Addr{}, 53, []byte("invalid")); err != nil {
		t.Fatalf("SendFromAddrPort invalid addr returned err: %v", err)
	}

	// Verify server receives the 3 valid datagrams.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var srvFlow *UDPFlow
	select {
	case srvFlow = <-srvFlowCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for server UDPFlow")
	}
	defer func() { _ = srvFlow.Close() }()

	wantPayloads := []string{"dns-q1", "v4", "v6"}
	for _, want := range wantPayloads {
		pkt, ok := srvFlow.Recv(ctx)
		if !ok {
			t.Fatalf("expected UDP packet %q", want)
		}
		got := string(pkt.Payload())
		pkt.Release()
		if got != want {
			t.Fatalf("got payload %q, want %q", got, want)
		}
	}

	// Closed flow returns ErrUDPFlowClosed.
	_ = flow.Close()
	if err := flow.SendRaw(rawPrefix, []byte("x")); !errors.Is(err, ErrUDPFlowClosed) {
		t.Fatalf("SendRaw on closed flow = %v, want ErrUDPFlowClosed", err)
	}
	if err := flow.SendFromAddrPort(netip.MustParseAddr("1.1.1.1"), 53, []byte("x")); !errors.Is(err, ErrUDPFlowClosed) {
		t.Fatalf("SendFromAddrPort on closed flow = %v, want ErrUDPFlowClosed", err)
	}
}

func TestEncodeTargetInto(t *testing.T) {
	var buf [300]byte

	// IPv4
	if n, ok := encodeTargetInto(buf[:], Target{AddrType: 0x01, Host: "192.0.2.1", Port: 443}); !ok || n != 7 {
		t.Fatalf("IPv4 encodeTargetInto = (%d, %v), want (7, true)", n, ok)
	}
	if _, ok := encodeTargetInto(buf[:3], Target{AddrType: 0x01, Host: "192.0.2.1", Port: 443}); ok {
		t.Fatal("IPv4 short buffer should fail")
	}
	if _, ok := encodeTargetInto(buf[:], Target{AddrType: 0x01, Host: "not-an-ip", Port: 443}); ok {
		t.Fatal("IPv4 invalid host should fail")
	}

	// Domain
	if n, ok := encodeTargetInto(buf[:], Target{AddrType: 0x03, Host: "example.com", Port: 80}); !ok || n != 2+len("example.com")+2 {
		t.Fatalf("domain encodeTargetInto = (%d, %v)", n, ok)
	}
	if _, ok := encodeTargetInto(buf[:], Target{AddrType: 0x03, Host: "", Port: 80}); ok {
		t.Fatal("empty domain should fail")
	}
	if _, ok := encodeTargetInto(buf[:5], Target{AddrType: 0x03, Host: "example.com", Port: 80}); ok {
		t.Fatal("domain short buffer should fail")
	}

	// IPv6
	v6 := net.ParseIP("2001:db8::1").String()
	if n, ok := encodeTargetInto(buf[:], Target{AddrType: 0x04, Host: v6, Port: 8443}); !ok || n != 19 {
		t.Fatalf("IPv6 encodeTargetInto = (%d, %v), want (19, true)", n, ok)
	}
	if _, ok := encodeTargetInto(buf[:], Target{AddrType: 0x04, Host: "1.2.3.4", Port: 8443}); ok {
		t.Fatal("IPv4 address with AddrType 0x04 should fail")
	}
	if _, ok := encodeTargetInto(buf[:10], Target{AddrType: 0x04, Host: v6, Port: 8443}); ok {
		t.Fatal("IPv6 short buffer should fail")
	}

	// Invalid AddrType
	if _, ok := encodeTargetInto(buf[:], Target{AddrType: 0xFF, Host: "1.2.3.4", Port: 80}); ok {
		t.Fatal("unknown AddrType should fail")
	}
}
