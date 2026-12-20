package xmine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func newTestXMineServerCtx(t *testing.T) (*crypto.ServerContext, []byte, []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var psk [32]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatalf("rand.Read: %v", rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatalf("NewServerContext: %v", err)
	}
	return srvCtx, priv.PublicKey().Bytes(), psk[:]
}

func hardeningListenTCP(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return ln
}

func hardeningDialTCP(t *testing.T, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	return c
}

func startTestXMineServer(t *testing.T, cfg ServerConfig) string {
	t.Helper()
	if cfg.SrvCtx == nil {
		cfg.SrvCtx, _, _ = newTestXMineServerCtx(t)
	}
	if cfg.OnLink == nil {
		cfg.OnLink = func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error {
			return nil
		}
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln := hardeningListenTCP(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	return ln.Addr().String()
}

func buildHandshakePacket(protoVer int32, serverAddr string, nextState int32) []byte {
	var p []byte
	p = appendVarInt(p, protoVer)
	p = appendMCString(p, serverAddr)
	p = binary.BigEndian.AppendUint16(p, defaultMinecraftPort)
	p = appendVarInt(p, nextState)
	return encodeMCPacket(mcPktHandshake, p)
}

func TestXMinePreAuthAndFallbackLimitsNoLeak(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// Start a mock fallback backend that holds connections until closed.
	fbLn := hardeningListenTCP(t)
	defer func() { _ = fbLn.Close() }()
	var fbConnsMu sync.Mutex
	var fbConns []net.Conn
	go func() {
		for {
			c, aerr := fbLn.Accept()
			if aerr != nil {
				return
			}
			fbConnsMu.Lock()
			fbConns = append(fbConns, c)
			fbConnsMu.Unlock()
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	defer func() {
		fbConnsMu.Lock()
		for _, c := range fbConns {
			_ = c.Close()
		}
		fbConnsMu.Unlock()
	}()

	srvCtx, _, _ := newTestXMineServerCtx(t)
	srv, err := NewServer(ServerConfig{
		SrvCtx:       srvCtx,
		FallbackAddr: fbLn.Addr().String(),
		OnLink: func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Verify default semaphore capacities before overriding for the test.
	if cap(srv.globalPreAuthSem) != defaultMaxConcurrentPreAuth {
		t.Fatalf("globalPreAuthSem cap = %d, want %d", cap(srv.globalPreAuthSem), defaultMaxConcurrentPreAuth)
	}
	wantRSA := runtime.GOMAXPROCS(0) * 4
	if wantRSA < 4 {
		wantRSA = 4
	}
	if cap(srv.rsaDecryptSem) != wantRSA {
		t.Fatalf("rsaDecryptSem cap = %d, want %d", cap(srv.rsaDecryptSem), wantRSA)
	}

	// Override limits BEFORE starting Serve so there is no data race with the accept loop.
	srv.globalPreAuthSem = make(chan struct{}, 3)
	srv.maxPreAuthPerIP = 2
	srv.fallbackSem = make(chan struct{}, 2)
	srv.preAuthTimeout.Store(int64(2 * time.Second))

	ln := hardeningListenTCP(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	addr := ln.Addr().String()

	// 1. Per-IP pre-auth limit (2): 3rd silent connection from same IP must be dropped.
	c1 := hardeningDialTCP(t, addr)
	c2 := hardeningDialTCP(t, addr)
	// Wait until both connections acquire their per-IP slots.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv.preAuthIPMu.Lock()
		n := srv.preAuthIPCounts["127.0.0.1"]
		srv.preAuthIPMu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	c3 := hardeningDialTCP(t, addr)
	_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var one [1]byte
	if _, rerr := c3.Read(one[:]); rerr == nil {
		t.Fatal("expected 3rd connection from same IP to be closed immediately")
	}
	_ = c3.Close()
	_ = c1.Close()
	_ = c2.Close()

	// Wait for slots to be released.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv.preAuthIPMu.Lock()
		n := len(srv.preAuthIPCounts)
		srv.preAuthIPMu.Unlock()
		if n == 0 && len(srv.globalPreAuthSem) == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.globalPreAuthSem) != 0 {
		t.Fatalf("globalPreAuthSem leaked: len=%d", len(srv.globalPreAuthSem))
	}

	// 2. Fallback semaphore limit (2): 3rd concurrent fallback Transfer session must be dropped.
	fbC1 := hardeningDialTCP(t, addr)
	fbC2 := hardeningDialTCP(t, addr)
	hsTransfer := buildHandshakePacket(defaultProtocolVersion, "play.example.com", mcStateTransfer)
	_, _ = fbC1.Write(hsTransfer)
	_, _ = fbC2.Write(hsTransfer)

	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && len(srv.fallbackSem) < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.fallbackSem) != 2 {
		t.Fatalf("expected 2 active fallback slots, got %d", len(srv.fallbackSem))
	}

	fbC3 := hardeningDialTCP(t, addr)
	_, _ = fbC3.Write(hsTransfer)
	_ = fbC3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, rerr := fbC3.Read(one[:]); rerr == nil {
		t.Fatal("expected 3rd fallback session to be rejected when fallbackSem is full")
	}
	_ = fbC3.Close()
	_ = fbC1.Close()
	_ = fbC2.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(srv.fallbackSem) != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if len(srv.fallbackSem) != 0 {
		t.Fatalf("fallbackSem leaked: len=%d", len(srv.fallbackSem))
	}
	if cur := runtime.NumGoroutine(); cur > baseGoroutines+20 {
		t.Fatalf("goroutine leak detected: base=%d cur=%d", baseGoroutines, cur)
	}
}

func TestXMineGateReplayMonotonicClock(t *testing.T) {
	srvCtx, _, _ := newTestXMineServerCtx(t)
	srv, err := NewServer(ServerConfig{
		SrvCtx: srvCtx,
		OnLink: func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	var key [16]byte
	copy(key[:], "replay-mono-test")
	if !srv.recordGateReplay(key) {
		t.Fatal("first recordGateReplay should return true")
	}
	if srv.recordGateReplay(key) {
		t.Fatal("duplicate recordGateReplay should return false")
	}

	// Verify stored expiresNs is monotonic (relative to procStart, far smaller than Unix epoch ns).
	srv.replayMu.Lock()
	ent := srv.replayEntries[key]
	expNs := ent.expiresNs
	srv.replayMu.Unlock()
	if expNs > int64(24*time.Hour) {
		t.Fatalf("expected monotonic expiresNs relative to procStart, got wall-clock-like value %d", expNs)
	}

	// Simulate monotonic clock advancing past gateReplayTTL.
	srv.procStart = srv.procStart.Add(-(gateReplayTTL + time.Second))
	if !srv.recordGateReplay(key) {
		t.Fatal("expected expired replay entry to be accepted after TTL")
	}
}

func TestXMineFallbackBridgeHalfClose(t *testing.T) {
	backendLn := hardeningListenTCP(t)
	defer func() { _ = backendLn.Close() }()

	// Backend reads until client CloseWrite (EOF), waits 80ms, then writes response.
	go func() {
		bc, aerr := backendLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = bc.Close() }()
		req, _ := io.ReadAll(bc)
		time.Sleep(80 * time.Millisecond)
		_, _ = bc.Write(append([]byte("RESP:"), req...))
	}()

	proxyLn := hardeningListenTCP(t)
	defer func() { _ = proxyLn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		cliConn, aerr := proxyLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = cliConn.Close() }()
		d := net.Dialer{Timeout: time.Second}
		beConn, derr := d.DialContext(ctx, "tcp", backendLn.Addr().String())
		if derr != nil {
			return
		}
		defer func() { _ = beConn.Close() }()
		bridgeConns(ctx, cliConn, cliConn, cliConn, beConn, 2*time.Second, 2*time.Second)
	}()

	rawCli := hardeningDialTCP(t, proxyLn.Addr().String())
	tcpCli := rawCli.(*net.TCPConn)
	defer func() { _ = tcpCli.Close() }()

	if _, werr := tcpCli.Write([]byte("HELLO")); werr != nil {
		t.Fatalf("write HELLO: %v", werr)
	}
	if cerr := tcpCli.CloseWrite(); cerr != nil {
		t.Fatalf("CloseWrite: %v", cerr)
	}
	resp, err := io.ReadAll(tcpCli)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(resp) != "RESP:HELLO" {
		t.Fatalf("half-close broke reverse stream: got %q, want %q", string(resp), "RESP:HELLO")
	}
	<-bridgeDone
}

func TestXMineIncompatibleProtoImmediateAndTransferFallback(t *testing.T) {
	t.Run("IncompatibleProtoImmediateWithoutLoginStart", func(t *testing.T) {
		addr := startTestXMineServer(t, ServerConfig{
			ProtocolVersion: 766,
			VersionName:     "1.20.6",
		})
		conn := hardeningDialTCP(t, addr)
		defer func() { _ = conn.Close() }()

		// Send ONLY Handshake(protoVer=765, nextState=2 Login) without Login Start.
		hs := buildHandshakePacket(765, "play.example.com", mcStateLogin)
		start := time.Now()
		if _, werr := conn.Write(hs); werr != nil {
			t.Fatalf("write handshake: %v", werr)
		}

		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		br := bufio.NewReader(conn)
		pktID, payload, _, err := readMCPacket(br)
		if err != nil {
			t.Fatalf("expected immediate Login Disconnect, got err=%v after %v", err, time.Since(start))
		}
		if pktID != mcPktLoginDisconnect {
			t.Fatalf("expected pktID 0x00 Login Disconnect, got 0x%02x", pktID)
		}
		if !strings.Contains(string(payload), "multiplayer.disconnect.incompatible") {
			t.Fatalf("unexpected disconnect payload: %q", string(payload))
		}
	})

	t.Run("TransferProxiedToFallbackAddr", func(t *testing.T) {
		fbLn := hardeningListenTCP(t)
		defer func() { _ = fbLn.Close() }()

		go func() {
			bc, aerr := fbLn.Accept()
			if aerr != nil {
				return
			}
			defer func() { _ = bc.Close() }()
			br := bufio.NewReader(bc)
			pktID, _, _, rerr := readMCPacket(br)
			if rerr != nil || pktID != mcPktHandshake {
				return
			}
			_, _ = bc.Write([]byte("TRANSFER_BACKEND_OK"))
		}()

		addr := startTestXMineServer(t, ServerConfig{
			FallbackAddr: fbLn.Addr().String(),
		})
		conn := hardeningDialTCP(t, addr)
		defer func() { _ = conn.Close() }()

		hs := buildHandshakePacket(defaultProtocolVersion, "play.example.com", mcStateTransfer)
		if _, werr := conn.Write(hs); werr != nil {
			t.Fatalf("write transfer handshake: %v", werr)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read transfer response: %v", err)
		}
		if string(got) != "TRANSFER_BACKEND_OK" {
			t.Fatalf("expected transfer to proxy to fallback_addr, got %q", string(got))
		}
	})
}

func TestXMineClientOfflineModePermanentError(t *testing.T) {
	_, pub, psk := newTestXMineServerCtx(t)

	for _, tc := range []struct {
		name  string
		pktID int32
	}{
		{"LoginSuccess_0x02", 0x02},
		{"SetCompression_0x03", 0x03},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln := hardeningListenTCP(t)
			defer func() { _ = ln.Close() }()

			go func() {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				_, _, _, _ = readMCPacket(br) // Handshake
				_, _, _, _ = readMCPacket(br) // Login Start
				_ = writeMCPacket(c, tc.pktID, []byte{0x00})
			}()

			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:   ln.Addr().String(),
				ServerPubKey: pub,
				PSK:          psk,
			})
			if err != nil {
				t.Fatalf("NewClientTransport: %v", err)
			}
			defer func() { _ = tr.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err = tr.DialLink(ctx, carrier.DirectionBidirectional)
			if err == nil {
				t.Fatal("expected error against offline-mode server")
			}
			if !errors.Is(err, carrier.ErrPermanent) {
				t.Fatalf("expected carrier.ErrPermanent for %s, got %v", tc.name, err)
			}
			if !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("expected ErrMalformedPacket for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestXMineFaviconCorruptIDATCRCRejected(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 4), G: uint8(y * 4), B: 128, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	validPNG := pngBuf.Bytes()

	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.png")
	if err := os.WriteFile(validPath, validPNG, 0600); err != nil {
		t.Fatalf("write valid png: %v", err)
	}

	srvCtx, _, _ := newTestXMineServerCtx(t)
	if _, err := NewServer(ServerConfig{
		SrvCtx:      srvCtx,
		FaviconPath: validPath,
		OnLink:      func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error { return nil },
	}); err != nil {
		t.Fatalf("valid 64x64 PNG should be accepted: %v", err)
	}

	// Corrupt the IDAT chunk CRC (last 4 bytes of the IDAT chunk).
	corruptPNG := append([]byte(nil), validPNG...)
	idatIdx := bytes.Index(corruptPNG, []byte("IDAT"))
	if idatIdx < 4 {
		t.Fatal("IDAT chunk not found in encoded PNG")
	}
	idatLen := int(binary.BigEndian.Uint32(corruptPNG[idatIdx-4 : idatIdx]))
	crcPos := idatIdx + 4 + idatLen
	corruptPNG[crcPos] ^= 0xFF

	corruptPath := filepath.Join(dir, "corrupt_idat.png")
	if err := os.WriteFile(corruptPath, corruptPNG, 0600); err != nil {
		t.Fatalf("write corrupt png: %v", err)
	}

	if _, err := NewServer(ServerConfig{
		SrvCtx:      srvCtx,
		FaviconPath: corruptPath,
		OnLink:      func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error { return nil },
	}); err == nil {
		t.Fatal("expected NewServer to reject 64x64 PNG with corrupted IDAT CRC")
	}
}

func TestXMineProxyV1StrictValidation(t *testing.T) {
	invalid := []string{
		"PROXY TCP4 2001:db8::1 198.51.100.1 1234 25565\r\n",      // IPv6 in TCP4
		"PROXY TCP6 198.51.100.7 2001:db8::2 1234 25565\r\n",      // IPv4 in TCP6
		"PROXY TCP4 198.51.100.7 2001:db8::2 1234 25565\r\n",      // dst IPv6 in TCP4
		"PROXY TCP4 198.51.100.7 NOT_AN_IP 1234 25565\r\n",        // invalid dst IP
		"PROXY TCP4 198.51.100.7 198.51.100.8 BADPORT 25565\r\n",  // bad src port
		"PROXY TCP4 198.51.100.7 198.51.100.8 1234 70000\r\n",     // port > 65535
		"PROXY TCP4 198.51.100.7 198.51.100.8 1234 99\x00\r\n",    // NUL byte
		"PROXY UNKNOWN \x00\r\n",                                  // NUL in UNKNOWN
		"PROXY TCP4 ::ffff:198.51.100.7 198.51.100.8 1234 80\r\n", // 4in6
	}
	for _, hdr := range invalid {
		br := bufio.NewReader(strings.NewReader(hdr))
		if ip, err := readProxyProtocolIP(br, "127.0.0.1"); err == nil {
			t.Errorf("readProxyProtocolIP(%q) succeeded with %q, want error", hdr, ip)
		}
	}

	valid := []struct {
		hdr  string
		want string
	}{
		{"PROXY TCP4 198.51.100.7 198.51.100.8 12345 25565\r\n", "198.51.100.7"},
		{"PROXY TCP6 2001:db8::1 2001:db8::2 12345 25565\r\n", "2001:db8::1"},
		{"PROXY UNKNOWN\r\n", "127.0.0.1"},
	}
	for _, tc := range valid {
		br := bufio.NewReader(strings.NewReader(tc.hdr))
		got, err := readProxyProtocolIP(br, "127.0.0.1")
		if err != nil || got != tc.want {
			t.Errorf("readProxyProtocolIP(%q) = (%q, %v), want (%q, nil)", tc.hdr, got, err, tc.want)
		}
	}
}

func TestXMineSRVTargetFailClosedAndCGNAT(t *testing.T) {
	ctx := context.Background()

	// CGNAT (100.64.0.0/10) and IPv4-mapped IPv6 must be blocked.
	for _, target := range []string{"100.64.0.1", "100.127.255.254", "::ffff:8.8.8.8"} {
		err := validateSRVTarget(ctx, target, 25565, false)
		if !errors.Is(err, carrier.ErrPermanent) {
			t.Errorf("validateSRVTarget(%q) = %v, want carrier.ErrPermanent", target, err)
		}
	}

	// Zero port must be rejected.
	if err := validateSRVTarget(ctx, "93.184.216.34", 0, false); !errors.Is(err, carrier.ErrPermanent) {
		t.Errorf("validateSRVTarget(port=0) = %v, want carrier.ErrPermanent", err)
	}

	// DNS lookup failure must fail closed (not return nil).
	err := validateSRVTarget(ctx, "nonexistent.invalid.xwall.test", 25565, false)
	if !errors.Is(err, carrier.ErrPermanent) {
		t.Errorf("validateSRVTarget(unresolvable) = %v, want carrier.ErrPermanent (fail-closed)", err)
	}

	// Public literal IP returns exact validated IP string.
	got, err := resolveAndValidateSRVTarget(ctx, "93.184.216.34", 25565, false)
	if err != nil || got != "93.184.216.34" {
		t.Errorf("resolveAndValidateSRVTarget(public) = (%q, %v), want (93.184.216.34, nil)", got, err)
	}
}

func TestXMineBungeeCordServerAddressWithFallback(t *testing.T) {
	// 320-byte BungeeCord-style serverAddress with JSON properties.
	bungeeAddr := "play.example.com\x00198.51.100.9\x000123456789abcdef0123456789abcdef\x00" +
		`[{"name":"textures","value":"` + strings.Repeat("A", 220) + `"}]`
	if len(bungeeAddr) <= 255 || len(bungeeAddr) > 1024 {
		t.Fatalf("unexpected test bungeeAddr len: %d", len(bungeeAddr))
	}

	t.Run("AcceptedWithFallbackAddr", func(t *testing.T) {
		fbLn := hardeningListenTCP(t)
		defer func() { _ = fbLn.Close() }()

		go func() {
			bc, aerr := fbLn.Accept()
			if aerr != nil {
				return
			}
			defer func() { _ = bc.Close() }()
			br := bufio.NewReader(bc)
			pktID, _, _, rerr := readMCPacket(br)
			if rerr != nil || pktID != mcPktHandshake {
				return
			}
			_, _ = bc.Write([]byte("BUNGEE_OK"))
		}()

		addr := startTestXMineServer(t, ServerConfig{
			FallbackAddr: fbLn.Addr().String(),
		})
		conn := hardeningDialTCP(t, addr)
		defer func() { _ = conn.Close() }()

		hs := buildHandshakePacket(defaultProtocolVersion, bungeeAddr, mcStateStatus)
		if _, werr := conn.Write(hs); werr != nil {
			t.Fatalf("write bungee handshake: %v", werr)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if string(got) != "BUNGEE_OK" {
			t.Fatalf("expected BUNGEE_OK from fallback, got %q", string(got))
		}
	})

	t.Run("RejectedWithoutFallbackAddr", func(t *testing.T) {
		addr := startTestXMineServer(t, ServerConfig{})
		conn := hardeningDialTCP(t, addr)
		defer func() { _ = conn.Close() }()

		hs := buildHandshakePacket(defaultProtocolVersion, bungeeAddr, mcStateStatus)
		_, _ = conn.Write(hs)
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var buf [16]byte
		if n, rerr := conn.Read(buf[:]); rerr == nil && n > 0 {
			t.Fatalf("expected >255 B serverAddress to be rejected without fallback_addr, got %d bytes", n)
		}
	})
}
