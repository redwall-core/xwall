package tests

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

func TestXDropBulkBackpressureSessionCloseZeroObjects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mock := newE2EMockS3(t, "backpressure-bucket")
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	var lc net.ListenConfig
	sinkLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sinkLn.Close() }()
	go func() {
		for {
			c, aerr := sinkLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	sinkHost, sinkPortStr, _ := net.SplitHostPort(sinkLn.Addr().String())
	sinkPortU64, _ := strconv.ParseUint(sinkPortStr, 10, 16)
	sinkPort := uint16(sinkPortU64)

	xdropCfg := xdrop.Config{
		Preset:        xdrop.PresetFast,
		Prefix:        "bp",
		SegmentBytes:  64 << 10,
		SendInterval:  250 * time.Millisecond,
		ActivePoll:    15 * time.Millisecond,
		WakeMaxPoll:   50 * time.Millisecond,
		SleepPoll:     40 * time.Millisecond,
		SleepAfter:    30 * time.Second,
		SessionTTL:    90 * time.Second, // Prove SessionClose (not SessionTTL) closes the session.
		Concurrency:   1,
		MaxRateMbps:   2,
		NoPollJitter:  true,
		DiscoveryMode: xdrop.DiscoveryAuto,
	}
	ln, reg := startXDropE2EServer(ctx, t, mock, priv, psk, xdropCfg)
	defer func() {
		cancel()
		_ = reg.Close()
		_ = ln.Close()
	}()

	cliBackend, err := xdrop.NewS3Backend(xdrop.S3Config{
		Endpoint:         mock.srv.URL,
		Region:           "ru-central1",
		Bucket:           mock.bucket,
		AccessKey:        "YOUR_CLIENT_ACCESS_KEY",
		SecretKey:        "YOUR_SECRET_KEY",
		PathStyle:        true,
		RootCAs:          mock.rootCAs(),
		Allow403NotFound: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliBackend.Close() }()

	cliTr, err := xdrop.NewClientTransport(xdrop.ClientConfig{
		Config:       xdropCfg,
		Backend:      cliBackend,
		ServerPubKey: pub,
		PSK:          psk[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliTr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            proxy.NewLinkDialer(cliTr, pub, psk[:], sid, crypto.CarrierBlobAsync, crypto.CipherAES256GCM),
		SessionID:       sid,
		PoolSize:        1,
		StartTimeout:    15 * time.Second,
		IdlePoolTimeout: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: sinkHost, Port: sinkPort}, nil)
	if err != nil {
		t.Fatal(err)
	}

	bulk := make([]byte, 512<<10)
	_, _ = rand.Read(bulk)
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		for i := 0; i < 6; i++ {
			if _, werr := st.Write(bulk); werr != nil {
				return
			}
		}
	}()
	time.Sleep(180 * time.Millisecond)

	closeStart := time.Now()
	if cerr := sess.Close(); cerr != nil {
		t.Fatalf("sess.Close under bulk backpressure: %v", cerr)
	}
	<-pumpDone

	deadline := closeStart.Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if reg.Stats().ActiveSessions == 0 && mock.objectCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	elapsed := time.Since(closeStart)
	if got := reg.Stats().ActiveSessions; got != 0 {
		t.Fatalf("ActiveSessions after saturated XDrop Close = %d (elapsed=%v), want 0 without waiting 90s SessionTTL", got, elapsed)
	}
	if rem := mock.objectCount(); rem != 0 {
		t.Fatalf("remaining objects in storage after saturated XDrop Close = %d (elapsed=%v), want 0", rem, elapsed)
	}
}

func TestUserKickAndDeleteTerminatesIdleSOCKS5Fast(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var lc net.ListenConfig
	echoLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().String()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPortU64, _ := strconv.ParseUint(echoPortStr, 10, 16)
	echoPort := uint16(echoPortU64)

	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	alicePSK, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	bobPSK, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{
		{Name: "alice", PSK: alicePSK},
		{Name: "bob", PSK: bobPSK},
	})
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:      proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		UserAllowed: srvCtx.IsCredentialActive,
	})
	defer func() { _ = reg.Close() }()
	reg.RegisterUsers([]string{"alice", "bob"})
	srvCtx.SetUserQuotaChecker(reg.CheckSessionQuota)

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/kick-test",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, srvLn) }()
	defer func() { _ = h2Srv.Close() }()

	aliceTr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:   srvLn.Addr().String(),
		ServerPubKey: pub,
		PSK:          alicePSK[:],
		SNI:          "kick.example.invalid",
		Path:         "/kick-test",
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aliceTr.Close() }()

	var aliceMu sync.Mutex
	var aliceSess *mux.Session
	getAliceSess := func(rctx context.Context, prev *mux.Session) (*mux.Session, error) {
		if rerr := rctx.Err(); rerr != nil {
			return nil, rerr
		}
		aliceMu.Lock()
		defer aliceMu.Unlock()
		if prev != nil && aliceSess == prev {
			_ = aliceSess.Close()
			aliceSess = nil
		}
		if aliceSess != nil {
			return aliceSess, nil
		}
		sid, gerr := crypto.GenerateSessionID()
		if gerr != nil {
			return nil, gerr
		}
		s, nerr := mux.NewClientSession(ctx, mux.ClientConfig{
			Dial:      proxy.NewLinkDialer(aliceTr, pub, alicePSK[:], sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM),
			SessionID: sid,
			PoolSize:  1,
		})
		if nerr != nil {
			return nil, nerr
		}
		if serr := s.Start(); serr != nil {
			_ = s.Close()
			return nil, serr
		}
		aliceSess = s
		return aliceSess, nil
	}
	defer func() {
		aliceMu.Lock()
		s := aliceSess
		aliceSess = nil
		aliceMu.Unlock()
		if s != nil {
			_ = s.Close()
		}
	}()

	socksLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socksLn.Close() }()
	go func() { _ = proxy.ServeProvider(ctx, socksLn, getAliceSess) }()

	aliceLib, err := xwallclient.NewClient(xwallclient.Config{
		ServerAddr:   srvLn.Addr().String(),
		ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
		PSK:          base64.RawURLEncoding.EncodeToString(alicePSK[:]),
		SNI:          "kick.example.invalid",
		Path:         "/kick-test",
		PoolSize:     1,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aliceLib.Close() }()

	socksConn, err := socks5Dial(ctx, socksLn.Addr().String(), echoAddr, 0x01)
	if err != nil {
		t.Fatalf("alice socks5Dial: %v", err)
	}
	defer func() { _ = socksConn.Close() }()

	libConn, err := aliceLib.DialTCP(ctx, echoHost, echoPort)
	if err != nil {
		t.Fatalf("alice DialTCP: %v", err)
	}
	defer func() { _ = libConn.Close() }()

	for _, c := range []net.Conn{socksConn, libConn} {
		if _, werr := c.Write([]byte("ping")); werr != nil {
			t.Fatal(werr)
		}
		var pong [4]byte
		if _, rerr := io.ReadFull(c, pong[:]); rerr != nil {
			t.Fatal(rerr)
		}
	}

	socksReadDone := make(chan error, 1)
	libReadDone := make(chan error, 1)
	go func() {
		var b [1]byte
		_, rerr := socksConn.Read(b[:])
		socksReadDone <- rerr
	}()
	go func() {
		var b [1]byte
		_, rerr := libConn.Read(b[:])
		libReadDone <- rerr
	}()

	kickStart := time.Now()
	if kicked := reg.KickUser("alice"); kicked != 2 {
		t.Fatalf("KickUser(alice) = %d, want 2", kicked)
	}

	for name, ch := range map[string]chan error{"socks5": socksReadDone, "xwallclient": libReadDone} {
		select {
		case rerr := <-ch:
			if rerr == nil {
				t.Fatalf("%s idle read returned nil error after KickUser", name)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s idle socket hung > 2s after KickUser (elapsed=%v)", name, time.Since(kickStart))
		}
	}

	socksConn2, err := socks5Dial(ctx, socksLn.Addr().String(), echoAddr, 0x01)
	if err != nil {
		t.Fatalf("alice post-kick socks5Dial failed: %v", err)
	}
	defer func() { _ = socksConn2.Close() }()
	if _, err = socksConn2.Write([]byte("ok2")); err != nil {
		t.Fatal(err)
	}
	var ok2 [3]byte
	if _, err = io.ReadFull(socksConn2, ok2[:]); err != nil || string(ok2[:]) != "ok2" {
		t.Fatalf("alice post-kick SOCKS5 echo = (%q, %v)", ok2[:], err)
	}

	libConn2, err := aliceLib.DialTCP(ctx, echoHost, echoPort)
	if err != nil {
		t.Fatalf("alice post-kick xwallclient.DialTCP failed: %v", err)
	}
	defer func() { _ = libConn2.Close() }()
	if _, err = libConn2.Write([]byte("ok3")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(libConn2, ok2[:]); err != nil || string(ok2[:]) != "ok3" {
		t.Fatalf("alice post-kick xwallclient echo = (%q, %v)", ok2[:], err)
	}

	var bobConnsMu sync.Mutex
	var bobConns []net.Conn
	bobProxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bobProxyLn.Close() }()
	go func() {
		for {
			c, aerr := bobProxyLn.Accept()
			if aerr != nil {
				return
			}
			go func(cli net.Conn) {
				var d net.Dialer
				up, derr := d.DialContext(ctx, "tcp", srvLn.Addr().String())
				if derr != nil {
					_ = cli.Close()
					return
				}
				bobConnsMu.Lock()
				bobConns = append(bobConns, cli, up)
				bobConnsMu.Unlock()
				go func() {
					_, _ = io.Copy(up, cli)
					_ = up.Close()
				}()
				_, _ = io.Copy(cli, up)
				_ = cli.Close()
			}(c)
		}
	}()

	bobLib, err := xwallclient.NewClient(xwallclient.Config{
		ServerAddr:   bobProxyLn.Addr().String(),
		ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
		PSK:          base64.RawURLEncoding.EncodeToString(bobPSK[:]),
		SNI:          "kick.example.invalid",
		Path:         "/kick-test",
		PoolSize:     1,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bobLib.Close() }()

	bobConn, err := bobLib.DialTCP(ctx, echoHost, echoPort)
	if err != nil {
		t.Fatalf("bob DialTCP: %v", err)
	}
	defer func() { _ = bobConn.Close() }()
	if _, err = bobConn.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	var hi [2]byte
	if _, err = io.ReadFull(bobConn, hi[:]); err != nil {
		t.Fatal(err)
	}

	bobReadDone := make(chan error, 1)
	go func() {
		var b [1]byte
		_, rerr := bobConn.Read(b[:])
		bobReadDone <- rerr
	}()

	delStart := time.Now()
	_ = srvCtx.DeleteUser("bob")
	bobConnsMu.Lock()
	for _, c := range bobConns {
		_ = c.Close()
	}
	bobConnsMu.Unlock()
	_ = reg.RemoveUser("bob")

	select {
	case rerr := <-bobReadDone:
		if rerr == nil {
			t.Fatal("bob idle read returned nil error after DELETE")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("bob idle socket hung > 2s after DELETE + 404 poolReplenisher rejections (elapsed=%v)", time.Since(delStart))
	}

	failStart := time.Now()
	_, derr := bobLib.DialTCP(ctx, echoHost, echoPort)
	failElapsed := time.Since(failStart)
	if derr == nil {
		t.Fatal("expected DialTCP for deleted user bob to fail")
	}
	if !errors.Is(derr, carrier.ErrAuthRejected) {
		t.Fatalf("deleted user DialTCP error = %v, want errors.Is(..., carrier.ErrAuthRejected)", derr)
	}
	if failElapsed > 2*time.Second {
		t.Fatalf("deleted user DialTCP took %v, want <= 2s fail-fast", failElapsed)
	}
}

func TestXDropIdleScaleDownAndWakeAfterZeroGrace(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	ccfg := config.ClientConfig{
		Socks5Listen: "127.0.0.1:1080",
		Transport:    "xdrop",
		ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
		PSK:          base64.RawURLEncoding.EncodeToString(psk[:]),
		XDrop: &config.XDropConfig{
			Backend:   "s3",
			Endpoint:  "https://storage.example.invalid",
			Region:    "ru-central1",
			Bucket:    "b",
			AccessKey: "ak",
			SecretKey: "sk",
			Preset:    "balanced",
		},
	}
	if verr := ccfg.Validate(); verr != nil {
		t.Fatalf("Validate balanced xdrop config: %v", verr)
	}
	if ccfg.IdlePoolTimeoutDuration != 45*time.Second {
		t.Fatalf("balanced XDrop IdlePoolTimeoutDuration = %v, want 45s (SleepAfter)", ccfg.IdlePoolTimeoutDuration)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	mock := newE2EMockS3(t, "idle-wake-bucket")
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	var lc net.ListenConfig
	echoLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPortU64, _ := strconv.ParseUint(echoPortStr, 10, 16)
	echoPort := uint16(echoPortU64)

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:      proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		IdleTimeout: 30 * time.Second,
		ZeroGrace:   150 * time.Millisecond,
	})
	defer func() { _ = reg.Close() }()
	srvCtx.SetUserQuotaChecker(reg.CheckSessionQuota)

	xCfg := xdrop.Config{
		Preset:        xdrop.PresetFast,
		Prefix:        "wake",
		SegmentBytes:  256 << 10,
		SendInterval:  15 * time.Millisecond,
		ActivePoll:    15 * time.Millisecond,
		WakeMaxPoll:   40 * time.Millisecond,
		SleepPoll:     30 * time.Millisecond,
		SleepAfter:    30 * time.Second,
		Concurrency:   1,
		NoPollJitter:  true,
		DiscoveryMode: xdrop.DiscoveryAuto,
	}
	srvBackend, err := xdrop.NewS3Backend(xdrop.S3Config{
		Endpoint:         mock.srv.URL,
		Region:           "ru-central1",
		Bucket:           mock.bucket,
		AccessKey:        "YOUR_SERVER_ACCESS_KEY",
		SecretKey:        "YOUR_SECRET_KEY",
		PathStyle:        true,
		RootCAs:          mock.rootCAs(),
		Allow403NotFound: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvBackend.Close() }()

	xLn, err := xdrop.NewServerListener(xdrop.ServerConfig{
		Config:    xCfg,
		Backend:   srvBackend,
		ServerCtx: srvCtx,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = xLn.Close() }()
	go func() {
		for {
			l, aerr := xLn.AcceptLink(ctx)
			if aerr != nil {
				return
			}
			go func(lnk carrier.Link) {
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, srvCtx)
				if herr != nil {
					_ = lnk.Close()
					return
				}
				if aerr2 := reg.AttachLink(lnk, sealer, opener, peer); aerr2 != nil {
					sealer.ClearKeys()
					opener.ClearKeys()
					_ = lnk.Close()
				}
			}(l)
		}
	}()

	cliBackend, err := xdrop.NewS3Backend(xdrop.S3Config{
		Endpoint:         mock.srv.URL,
		Region:           "ru-central1",
		Bucket:           mock.bucket,
		AccessKey:        "YOUR_CLIENT_ACCESS_KEY",
		SecretKey:        "YOUR_SECRET_KEY",
		PathStyle:        true,
		RootCAs:          mock.rootCAs(),
		Allow403NotFound: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliBackend.Close() }()

	cliTr, err := xdrop.NewClientTransport(xdrop.ClientConfig{
		Config:       xCfg,
		Backend:      cliBackend,
		ServerPubKey: pub,
		PSK:          psk[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliTr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            proxy.NewLinkDialer(cliTr, pub, psk[:], sid, crypto.CarrierBlobAsync, crypto.CipherAES256GCM),
		SessionID:       sid,
		PoolSize:        1,
		StartTimeout:    10 * time.Second,
		IdlePoolTimeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	doEcho := func(payload string) error {
		st, oerr := sess.OpenStream(mux.Target{AddrType: 0x01, Host: echoHost, Port: echoPort}, nil)
		if oerr != nil {
			return oerr
		}
		defer func() { _ = st.Close() }()
		if _, werr := st.Write([]byte(payload)); werr != nil {
			return werr
		}
		buf := make([]byte, len(payload))
		if _, rerr := io.ReadFull(st, buf); rerr != nil {
			return rerr
		}
		if string(buf) != payload {
			return fmt.Errorf("got %q want %q", buf, payload)
		}
		return nil
	}

	if err := doEcho("before-idle"); err != nil {
		t.Fatalf("initial echo: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if sess.LiveSocketCount() == 0 && reg.Stats().ActiveSessions == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sess.LiveSocketCount() != 0 || reg.Stats().ActiveSessions != 0 {
		t.Fatalf("expected 0 live links and 0 server sessions after idle+zeroGrace, got clientLinks=%d serverSessions=%d",
			sess.LiveSocketCount(), reg.Stats().ActiveSessions)
	}

	beforeReqs := mock.cliTotal.Load()
	time.Sleep(300 * time.Millisecond)
	if delta := mock.cliTotal.Load() - beforeReqs; delta != 0 {
		t.Fatalf("expected 0 client S3 requests during idle standby, got %d", delta)
	}

	if err := doEcho("after-zerograce-reap"); err != nil {
		t.Fatalf("wake-up echo after server ZeroGrace reap failed (hit false tombstone): %v", err)
	}
}
