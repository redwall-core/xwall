package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/config"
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

func (l *tcpFrameLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		_ = l.conn.SetWriteDeadline(dl)
		defer func() { _ = l.conn.SetWriteDeadline(time.Time{}) }()
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := writeFull(l.conn, hdr[:]); err != nil {
		return err
	}
	return writeFull(l.conn, payload)
}

func (l *tcpFrameLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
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
	if _, err := io.ReadFull(l.conn, dst[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func startTestMuxServer(
	ctx context.Context,
	t *testing.T,
	users []string,
	accept func(s *mux.Stream),
) (serverAddr string, pubB64 string, psks map[string]string, cleanup func()) {
	t.Helper()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	psks = make(map[string]string, len(users))
	cfgUsers := make([]config.UserConfig, 0, len(users))
	for _, name := range users {
		raw := make([]byte, crypto.PSKLen)
		if _, rerr := rand.Read(raw); rerr != nil {
			t.Fatal(rerr)
		}
		b64 := enc.EncodeToString(raw)
		psks[name] = b64
		cfgUsers = append(cfgUsers, config.UserConfig{Name: name, PSK: b64})
	}

	srvCfg := &config.ServerConfig{
		Listen:              "127.0.0.1:443",
		Transport:           "h2c",
		Path:                "/test-tun",
		PrivateKey:          enc.EncodeToString(priv.Bytes()),
		Users:               cfgUsers,
		AllowPrivateTargets: true,
	}
	if verr := srvCfg.Validate(); verr != nil {
		t.Fatal(verr)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(srvCfg.PrivateKeyBytes[:], srvCfg.UserCredentials)
	if err != nil {
		t.Fatal(err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:       accept,
		AcceptUDP:    NewUDPOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 20 * time.Millisecond,
	})
	registry.RegisterUsers(srvCfg.UserNames())

	var nextID atomic.Uint32
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				lnk := newTCPFrameLink(conn, nextID.Add(1), carrier.DirectionBidirectional)
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, srvCtx)
				if herr != nil || peer == nil {
					_ = lnk.Close()
					return
				}
				if aerr := registry.AttachLink(lnk, sealer, opener, peer); aerr != nil {
					_ = lnk.Close()
				}
			}(c)
		}
	}()

	return ln.Addr().String(), enc.EncodeToString(priv.PublicKey().Bytes()), psks, func() {
		_ = ln.Close()
		_ = registry.Close()
	}
}

type tcpTestTransport struct {
	addr   string
	nextID atomic.Uint32
}

func (tr *tcpTestTransport) DialLink(ctx context.Context, role carrier.Direction) (carrier.Link, error) {
	var d net.Dialer
	d.SetMultipathTCP(false)
	conn, err := d.DialContext(ctx, "tcp", tr.addr)
	if err != nil {
		return nil, err
	}
	return newTCPFrameLink(conn, tr.nextID.Add(1), role), nil
}

func (tr *tcpTestTransport) Close() error { return nil }

func dialTestMuxUser(ctx context.Context, t *testing.T, serverAddr, pubB64, pskB64 string) *mux.Session {
	t.Helper()
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliCfg := &config.ClientConfig{
		ServerAddr:   serverAddr,
		ServerPubKey: pubB64,
		PSK:          pskB64,
		SNI:          "test.example.invalid",
		Path:         "/test-tun",
		PoolSize:     2,
	}
	if verr := cliCfg.Validate(); verr != nil {
		t.Fatal(verr)
	}
	tr := &tcpTestTransport{addr: serverAddr}
	dialer := NewLinkDialer(tr, cliCfg.ServerPubKeyBytes[:], cliCfg.PSKBytes[:], sid, crypto.CarrierH2Stream, cliCfg.CipherSuite)
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:      dialer,
		SessionID: sid,
		PoolSize:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	return sess
}

func startLocalPayloadServer(t *testing.T, payload []byte, responseDelay time.Duration) (mux.Target, func()) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if responseDelay > 0 {
					time.Sleep(responseDelay)
				}
				_, _ = conn.Write(payload)
			}(c)
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return mux.Target{AddrType: 0x01, Host: host, Port: uint16(port)}, func() { _ = ln.Close() }
}

func TestOutboundBurstWaitsInsteadOfDropping(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	payload := []byte("xwall-burst-ok")
	target, stopTarget := startLocalPayloadServer(t, payload, 15*time.Millisecond)
	defer stopTarget()

	userDials := newUserSlotLimiter(maxOutboundDialsPerUser)
	delayedDial := func(dctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-time.After(20 * time.Millisecond):
		case <-dctx.Done():
			return nil, dctx.Err()
		}
		var d net.Dialer
		return d.DialContext(dctx, network, address)
	}

	srvAddr, pubB64, psks, stopSrv := startTestMuxServer(
		ctx, t, []string{"alice"},
		newOutboundHandler(ctx, "", true, userDials, delayedDial),
	)
	defer stopSrv()

	sess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["alice"])
	defer func() { _ = sess.Close() }()

	warm, err := sess.OpenStream(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotWarm, err := io.ReadAll(warm)
	_ = warm.Close()
	if err != nil || string(gotWarm) != string(payload) {
		t.Fatalf("warmup failed: got=%q err=%v", gotWarm, err)
	}

	baseGoroutines := runtime.NumGoroutine()

	const fullStreams = 120
	const cancelStreams = 60

	var wg sync.WaitGroup
	var okCount atomic.Int64
	var errMu sync.Mutex
	var firstErr error

	for i := 0; i < fullStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, oerr := sess.OpenStream(target, nil)
			if oerr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("OpenStream: %w", oerr)
				}
				errMu.Unlock()
				return
			}
			data, rerr := io.ReadAll(st)
			_ = st.Close()
			if rerr != nil || string(data) != string(payload) {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("ReadAll: got=%q err=%w", data, rerr)
				}
				errMu.Unlock()
				return
			}
			okCount.Add(1)
		}()
	}

	for i := 0; i < cancelStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, oerr := sess.OpenStream(target, nil)
			if oerr != nil {
				return
			}
			time.Sleep(time.Duration(5+(idx%25)) * time.Millisecond)
			st.CloseWithReason(mux.CloseReset)
		}(i)
	}

	wg.Wait()

	if firstErr != nil {
		t.Fatalf("unexpected error in burst: %v", firstErr)
	}
	if got := okCount.Load(); got != fullStreams {
		t.Fatalf("completed streams = %d, want %d", got, fullStreams)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		userDials.mu.Lock()
		nEntries := len(userDials.entries)
		userDials.mu.Unlock()
		if nEntries == 0 && runtime.NumGoroutine() <= baseGoroutines+8 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	userDials.mu.Lock()
	nEntries := len(userDials.entries)
	userDials.mu.Unlock()
	if nEntries != 0 {
		t.Fatalf("userSlotLimiter leaked %d entries after burst", nEntries)
	}
	if g := runtime.NumGoroutine(); g > baseGoroutines+12 {
		t.Fatalf("goroutine leak suspected: base=%d after=%d", baseGoroutines, g)
	}
}

func TestOutboundPerUserLimitDoesNotStarveVictim(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	victimPayload := []byte("victim-fast-ok")
	victimTarget, stopVictim := startLocalPayloadServer(t, victimPayload, 0)
	defer stopVictim()

	attackerTarget := mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 65432}

	releaseAttacker := make(chan struct{})
	var attackerInFlight atomic.Int32
	allAttackerSlotsFull := make(chan struct{})
	var onceFull sync.Once

	userDials := newUserSlotLimiter(maxOutboundDialsPerUser)
	customDial := func(dctx context.Context, network, address string) (net.Conn, error) {
		if address == attackerTarget.String() {
			if n := attackerInFlight.Add(1); n >= maxOutboundDialsPerUser {
				onceFull.Do(func() { close(allAttackerSlotsFull) })
			}
			select {
			case <-releaseAttacker:
				return nil, context.Canceled
			case <-dctx.Done():
				return nil, dctx.Err()
			}
		}
		var d net.Dialer
		return d.DialContext(dctx, network, address)
	}

	srvAddr, pubB64, psks, stopSrv := startTestMuxServer(
		ctx, t, []string{"attacker", "victim"},
		newOutboundHandler(ctx, "", true, userDials, customDial),
	)
	defer stopSrv()

	attackerSess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["attacker"])
	defer func() { _ = attackerSess.Close() }()

	victimSess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["victim"])
	defer func() { _ = victimSess.Close() }()

	var attackerWG sync.WaitGroup
	for i := 0; i < maxOutboundDialsPerUser+8; i++ {
		attackerWG.Add(1)
		go func() {
			defer attackerWG.Done()
			st, oerr := attackerSess.OpenStream(attackerTarget, nil)
			if oerr != nil {
				return
			}
			_, _ = io.Copy(io.Discard, st)
			_ = st.Close()
		}()
	}

	select {
	case <-allAttackerSlotsFull:
	case <-time.After(5 * time.Second):
		close(releaseAttacker)
		t.Fatalf("attacker did not saturate %d dial slots in time (got %d)", maxOutboundDialsPerUser, attackerInFlight.Load())
	}

	vStart := time.Now()
	vst, err := victimSess.OpenStream(victimTarget, nil)
	if err != nil {
		close(releaseAttacker)
		t.Fatalf("victim OpenStream failed: %v", err)
	}
	vData, err := io.ReadAll(vst)
	_ = vst.Close()
	if err != nil || string(vData) != string(victimPayload) {
		close(releaseAttacker)
		t.Fatalf("victim ReadAll failed: got=%q err=%v", vData, err)
	}
	if elapsed := time.Since(vStart); elapsed > 2*time.Second {
		close(releaseAttacker)
		t.Fatalf("victim was starved by attacker: took %v", elapsed)
	}

	close(releaseAttacker)
	attackerWG.Wait()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		userDials.mu.Lock()
		nEntries := len(userDials.entries)
		userDials.mu.Unlock()
		if nEntries == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	userDials.mu.Lock()
	nEntries := len(userDials.entries)
	userDials.mu.Unlock()
	if nEntries != 0 {
		t.Fatalf("userSlotLimiter leaked %d entries", nEntries)
	}
}

func startLocalUDPEchoServer(t *testing.T) (*net.UDPAddr, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, raddr, rerr := conn.ReadFromUDPAddrPort(buf)
			if rerr != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:n], raddr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr), func() {
		_ = conn.Close()
		<-done
	}
}

func TestSOCKS5UDPAssociationPinsSourcePort(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	echoAddr, stopEcho := startLocalUDPEchoServer(t)
	defer stopEcho()

	srvAddr, pubB64, psks, stopSrv := startTestMuxServer(ctx, t, []string{"udp"}, func(s *mux.Stream) {
		_ = s.Close()
	})
	defer stopSrv()
	sess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["udp"])
	defer func() { _ = sess.Close() }()

	proxyCtx, cancelProxy := context.WithCancel(ctx)
	var lc net.ListenConfig
	ln, err := lc.Listen(proxyCtx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- Serve(proxyCtx, ln, sess) }()
	defer func() {
		cancelProxy()
		_ = ln.Close()
		if serr := <-serveDone; serr != nil {
			t.Errorf("proxy Serve: %v", serr)
		}
	}()

	ctrl, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()
	if err = ctrl.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = ctrl.Write([]byte{socks5Version, 0x01, socks5AuthNone}); err != nil {
		t.Fatal(err)
	}
	var methodRep [2]byte
	if _, err = io.ReadFull(ctrl, methodRep[:]); err != nil {
		t.Fatal(err)
	}
	if methodRep != [2]byte{socks5Version, socks5AuthNone} {
		t.Fatalf("unexpected SOCKS5 method reply: %x", methodRep)
	}

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientUDP.Close() }()
	clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port) // #nosec G115 -- UDP ports are in [1, 65535]

	req := []byte{socks5Version, socks5CmdUDPAssociate, 0x00, addrIPv4, 127, 0, 0, 1, byte(clientPort >> 8), byte(clientPort)}
	if _, err = ctrl.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err = io.ReadFull(ctrl, rep); err != nil {
		t.Fatal(err)
	}
	if rep[0] != socks5Version || rep[1] != socks5RepSuccess || rep[3] != addrIPv4 {
		t.Fatalf("unexpected UDP ASSOCIATE reply: %x", rep)
	}
	relayPort := binary.BigEndian.Uint16(rep[8:10])
	relayAP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), relayPort)
	if err = ctrl.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	echoIP4 := echoAddr.IP.To4()
	if echoIP4 == nil {
		t.Fatalf("echo server is not IPv4: %v", echoAddr)
	}
	echoPort := uint16(echoAddr.Port) // #nosec G115 -- UDP ports are in [1, 65535]
	writeDatagram := func(conn *net.UDPConn, payload []byte) error {
		pkt := make([]byte, 0, 10+len(payload))
		pkt = append(pkt, 0x00, 0x00, 0x00, addrIPv4)
		pkt = append(pkt, echoIP4...)
		pkt = append(pkt, byte(echoPort>>8), byte(echoPort))
		pkt = append(pkt, payload...)
		_, werr := conn.WriteToUDPAddrPort(pkt, relayAP)
		return werr
	}
	expectNoResponse := func(conn *net.UDPConn, what string) {
		t.Helper()
		if err = conn.SetReadDeadline(time.Now().Add(350 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, _, rerr := conn.ReadFromUDPAddrPort(buf)
		if rerr == nil {
			t.Fatalf("%s unexpectedly received relayed response: %x", what, buf[:n])
		}
		var netErr net.Error
		if !errors.As(rerr, &netErr) || !netErr.Timeout() {
			t.Fatalf("%s read error = %v, want timeout", what, rerr)
		}
	}
	expectResponse := func(conn *net.UDPConn, payload []byte) {
		t.Helper()
		if err = conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, _, rerr := conn.ReadFromUDPAddrPort(buf)
		if rerr != nil {
			t.Fatalf("pinned client read error: %v", rerr)
		}
		if n < len(payload) || !bytes.Equal(buf[n-len(payload):n], payload) {
			t.Fatalf("pinned client response %x does not end with payload %q", buf[:n], payload)
		}
	}

	impostorUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = impostorUDP.Close() }()

	// The UDP ASSOCIATE request already pinned clientUDP's full AddrPort. A
	// same-IP datagram from a different source port must not become the first
	// valid datagram merely because it arrives before the pinned client's.
	if err = writeDatagram(impostorUDP, []byte("impostor-before-pin")); err != nil {
		t.Fatal(err)
	}
	expectNoResponse(impostorUDP, "pre-pin impostor")

	pinnedPayload := []byte("pinned-client-ok")
	if err = writeDatagram(clientUDP, pinnedPayload); err != nil {
		t.Fatal(err)
	}
	expectResponse(clientUDP, pinnedPayload)

	// After the first valid datagram the same full source AddrPort remains
	// pinned; same-IP traffic from any other port is still discarded.
	if err = writeDatagram(impostorUDP, []byte("impostor-after-pin")); err != nil {
		t.Fatal(err)
	}
	expectNoResponse(impostorUDP, "post-pin impostor")
}

func TestBridgeStreamCtxCancelUnblocksSilentTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srvAddr, pubB64, psks, stopSrv := startTestMuxServer(
		ctx, t, []string{"alice"},
		func(st *mux.Stream) {
			// Keep the server stream open and silent until closed.
			<-st.Context().Done()
		},
	)
	defer stopSrv()

	sess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["alice"])
	defer func() { _ = sess.Close() }()

	stream, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()

	bridgeCtx, cancelBridge := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridgeStream(bridgeCtx, c1, c1, stream)
	}()

	time.Sleep(30 * time.Millisecond)
	cancelBridge()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("bridgeStream remained blocked after ctx cancellation while session stayed open")
	}
}

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func TestWrapSafeCustomDialClosesConnOnError(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	tracked := &closeTrackingConn{Conn: c1}

	dialErr := errors.New("dial failed with leaked conn")
	wrapped := wrapSafeCustomDial(func(context.Context, string, string) (net.Conn, error) {
		return tracked, dialErr
	}, blockedTargets{})

	conn, err := wrapped(context.Background(), "tcp", "93.184.216.34:80")
	if !errors.Is(err, dialErr) {
		t.Fatalf("wrapped err = %v, want %v", err, dialErr)
	}
	if conn != nil {
		t.Fatalf("wrapped conn = %v, want nil", conn)
	}
	if !tracked.closed.Load() {
		t.Fatal("customDial returned non-nil conn with error, but Close() was not called")
	}
}

func TestSOCKS5RejectsNonZeroRSV(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		handleSOCKS5(ctx, bufio.NewReader(serverConn), serverConn, nil)
	}()

	if _, err := clientConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(clientConn, methodResp[:]); err != nil {
		t.Fatal(err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("methodResp = %v, want [5 0]", methodResp)
	}

	// Send CONNECT with non-zero RSV (0x01) instead of 0x00.
	req := []byte{0x05, 0x01, 0x01, 0x01, 93, 184, 216, 34, 0x00, 0x50}
	if _, err := clientConn.Write(req); err != nil {
		t.Fatal(err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleSOCKS5 did not reject non-zero RSV promptly")
	}
}

func TestParseSOCKS5UDPHeaderRejectsZeroPort(t *testing.T) {
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{
			name: "ipv4_zero_port",
			pkt:  []byte{0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x00, 'h', 'i'},
			want: false,
		},
		{
			name: "domain_zero_port",
			pkt:  []byte{0x00, 0x00, 0x00, 0x03, 4, 'a', '.', 'c', 'o', 0x00, 0x00, 'h', 'i'},
			want: false,
		},
		{
			name: "ipv6_zero_port",
			pkt:  append([]byte{0x00, 0x00, 0x00, 0x04}, append(make([]byte, 16), 0x00, 0x00, 'o', 'k')...),
			want: false,
		},
		{
			name: "ipv4_valid_port",
			pkt:  []byte{0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x35, 'h', 'i'},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := ParseSOCKS5UDPHeader(tc.pkt)
			if ok != tc.want {
				t.Fatalf("ParseSOCKS5UDPHeader(%s) ok = %v, want %v", tc.name, ok, tc.want)
			}
		})
	}
}
