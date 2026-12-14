package xwallclient

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestClientCloseSessionCanRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	var psk [crypto.PSKLen]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { _ = st.Close() }()
				_, _ = io.Copy(st, st)
			}()
		},
		IdleTimeout: 30 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/restart-check",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	enc := base64.RawURLEncoding
	cli, err := NewClient(Config{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "restart.example.invalid",
		Path:         "/restart-check",
		PoolSize:     1,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	c1, err := cli.DialTCP(ctx, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("first DialTCP: %v", err)
	}
	if _, werr := c1.Write([]byte("before-close-session")); werr != nil {
		t.Fatal(werr)
	}
	_ = c1.Close()

	if cerr := cli.CloseSession(); cerr != nil {
		t.Fatalf("CloseSession: %v", cerr)
	}

	// Subsequent DialTCP MUST transparently establish a fresh session & transport.
	c2, err := cli.DialTCP(ctx, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("second DialTCP after CloseSession: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if _, werr := c2.Write([]byte("after-close-session")); werr != nil {
		t.Fatal(werr)
	}
	buf := make([]byte, len("after-close-session"))
	if _, rerr := io.ReadFull(c2, buf); rerr != nil {
		t.Fatalf("ReadFull after CloseSession: %v", rerr)
	}
	if string(buf) != "after-close-session" {
		t.Fatalf("echo = %q, want after-close-session", buf)
	}
}

func TestClientCloseDeliversSessionCloseImmediately(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	var psk [crypto.PSKLen]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { _ = st.Close() }()
				_, _ = io.Copy(st, st)
			}()
		},
		IdleTimeout: 30 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/close-immediate",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	enc := base64.RawURLEncoding
	cli, err := NewClient(Config{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "close.example.invalid",
		Path:         "/close-immediate",
		PoolSize:     1,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.Start(ctx); err != nil {
		t.Fatalf("cli.Start: %v", err)
	}
	startDeadline := time.Now().Add(time.Second)
	for reg.SessionCount() != 1 && time.Now().Before(startDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := reg.SessionCount(); got != 1 {
		t.Fatalf("SessionCount after Start = %d, want 1", got)
	}

	if err := cli.Close(); err != nil {
		t.Fatalf("cli.Close: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if reg.SessionCount() == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("server SessionCount did not drop to 0 within 1s after client.Close() (got %d)", reg.SessionCount())
}

func TestClientSessionInitSurvivesShortCallerTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	var psk [crypto.PSKLen]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { _ = st.Close() }()
				_, _ = io.Copy(st, st)
			}()
		},
		IdleTimeout: 30 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/slow-init",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	var dialCount atomic.Int32
	enc := base64.RawURLEncoding
	cli, err := NewClient(Config{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "slow-init.example.invalid",
		Path:         "/slow-init",
		PoolSize:     1,
		PlainHTTP2:   true,
		BaseDialer: func(dctx context.Context, network, addr string) (net.Conn, error) {
			dialCount.Add(1)
			timer := time.NewTimer(600 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-dctx.Done():
				return nil, dctx.Err()
			}
			var d net.Dialer
			return d.DialContext(dctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	// 1st call times out at ~200ms, but MUST NOT abort the background handshake.
	start1 := time.Now()
	c1Ctx, c1Cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	_, err = cli.DialTCP(c1Ctx, "93.184.216.34", 80)
	c1Cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first DialTCP err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start1); elapsed > 450*time.Millisecond {
		t.Fatalf("first DialTCP took %v, expected ~200ms", elapsed)
	}

	// Wait 500ms so the background 600ms dial + handshake completes.
	time.Sleep(500 * time.Millisecond)

	// 2nd call with a short 200ms timeout MUST immediately get the ready session
	// without triggering a second dial.
	c2Ctx, c2Cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	c2, err := cli.DialTCP(c2Ctx, "93.184.216.34", 80)
	c2Cancel()
	if err != nil {
		t.Fatalf("second DialTCP failed: %v", err)
	}
	if _, werr := c2.Write([]byte("survived")); werr != nil {
		t.Fatal(werr)
	}
	buf := make([]byte, len("survived"))
	if _, rerr := io.ReadFull(c2, buf); rerr != nil {
		t.Fatalf("ReadFull: %v", rerr)
	}
	_ = c2.Close()
	if string(buf) != "survived" {
		t.Fatalf("echo = %q, want survived", buf)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialCount = %d, want 1", got)
	}

	// Verify Client.Close() during a long background init returns promptly
	// without leaking goroutines.
	baseGoroutines := runtime.NumGoroutine()
	dialStarted := make(chan struct{}, 1)
	cli2, err := NewClient(Config{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "close-during-init.example.invalid",
		Path:         "/slow-init",
		PoolSize:     1,
		PlainHTTP2:   true,
		BaseDialer: func(dctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case dialStarted <- struct{}{}:
			default:
			}
			<-dctx.Done()
			return nil, dctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	shortCtx, shortCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	_, err = cli2.DialTCP(shortCtx, "93.184.216.34", 80)
	shortCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cli2 DialTCP err = %v, want context.DeadlineExceeded", err)
	}
	<-dialStarted

	closeStart := time.Now()
	if cerr := cli2.Close(); cerr != nil {
		t.Fatalf("cli2.Close: %v", cerr)
	}
	if elapsed := time.Since(closeStart); elapsed > time.Second {
		t.Fatalf("cli2.Close took %v, expected immediate cancellation", elapsed)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after cli2.Close: got %d, baseline %d", runtime.NumGoroutine(), baseGoroutines)
}
