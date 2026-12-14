package xwallclient

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestClientCloseWaitsForDetachedCloseSession(t *testing.T) {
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

	srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/v2/wait",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(lnk, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	go func() { _ = srv.ServeListener(ctx, ln) }()

	for iter := 0; iter < 3; iter++ {
		c, err := NewClient(Config{
			ServerAddr:   ln.Addr().String(),
			ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
			PSK:          base64.RawURLEncoding.EncodeToString(psk[:]),
			SNI:          "localhost",
			Path:         "/v2/wait",
			H2Mode:       "stream",
			PlainHTTP2:   true,
			PoolSize:     1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(ctx); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = c.CloseSession()
		}()
		go func() {
			defer wg.Done()
			_ = c.Close()
		}()
		wg.Wait()
	}
}

func newRegressionClientServer(ctx context.Context, t *testing.T, accept func(*mux.Stream)) *Client {
	t.Helper()
	c, _ := newRegressionClientServerWithReg(ctx, t, accept)
	return c
}

func newRegressionClientServerWithReg(ctx context.Context, t *testing.T, accept func(*mux.Stream)) (*Client, *mux.ServerRegistry) {
	t.Helper()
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
		Accept:      accept,
		IdleTimeout: 30 * time.Second,
	})
	t.Cleanup(func() { _ = reg.Close() })

	srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/v2/reg",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(lnk, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServeListener(ctx, ln) }()

	c, err := NewClient(Config{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
		PSK:          base64.RawURLEncoding.EncodeToString(psk[:]),
		SNI:          "localhost",
		Path:         "/v2/reg",
		H2Mode:       "stream",
		PlainHTTP2:   true,
		PoolSize:     1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, reg
}

func TestUDPConnReadFromExpiredDeadlineImmediate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	c := newRegressionClientServer(ctx, t, nil)
	uc, err := c.OpenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uc.Close() }()

	if derr := uc.SetReadDeadline(time.Now().Add(-time.Second)); derr != nil {
		t.Fatal(derr)
	}
	start := time.Now()
	var buf [64]byte
	_, _, err = uc.ReadFrom(buf[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom err = %v, want os.ErrDeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("ReadFrom took %v on expired deadline, want immediate return", elapsed)
	}
}

func TestUDPConnReadFromExtendDeadlineNoFalseTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	c := newRegressionClientServer(ctx, t, nil)
	uc, err := c.OpenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uc.Close() }()

	if err := uc.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, _, rerr := uc.ReadFrom(buf[:])
		errCh <- rerr
	}()

	time.Sleep(20 * time.Millisecond)
	if err := uc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}

	select {
	case rerr := <-errCh:
		t.Fatalf("ReadFrom returned prematurely after deadline extension: %v", rerr)
	case <-time.After(150 * time.Millisecond):
	}

	_ = uc.Close()
	select {
	case rerr := <-errCh:
		if !errors.Is(rerr, net.ErrClosed) {
			t.Fatalf("ReadFrom after Close err = %v, want net.ErrClosed", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom did not unblock on Close")
	}
}

func TestTCPConnWriteAndCloseDeliversFullTail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const payloadSize = 256 * 1024
	gotCh := make(chan []byte, 1)
	readErrCh := make(chan error, 1)

	c := newRegressionClientServer(ctx, t, func(st *mux.Stream) {
		go func() {
			defer func() { _ = st.Close() }()
			data, rerr := io.ReadAll(st)
			readErrCh <- rerr
			gotCh <- data
		}()
	})

	conn, err := c.DialTCP(ctx, "example.com", 80)
	if err != nil {
		t.Fatal(err)
	}

	want := make([]byte, payloadSize)
	for i := range want {
		want[i] = byte(i*31 + 7)
	}
	n, err := conn.Write(want)
	if err != nil || n != len(want) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(want))
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}

	select {
	case rerr := <-readErrCh:
		if rerr != nil {
			t.Fatalf("server ReadAll err = %v", rerr)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server ReadAll")
	}
	got := <-gotCh
	if !bytes.Equal(got, want) {
		t.Fatalf("server received %d bytes, want %d bytes with exact content", len(got), len(want))
	}
}

func TestTCPConnCloseNoZombieWhenPeerNeverSendsEOF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const tailSize = 64 * 1024
	gotCh := make(chan []byte, 1)
	readErrCh := make(chan error, 1)
	writeErrCh := make(chan error, 1)

	c, reg := newRegressionClientServerWithReg(ctx, t, func(st *mux.Stream) {
		go func() {
			defer st.CloseWithReason(mux.CloseReset)
			data, rerr := io.ReadAll(st)
			readErrCh <- rerr
			gotCh <- data

			// Never send CloseEOF; keep pushing data until peer resets.
			chunk := bytes.Repeat([]byte("Z"), 4096)
			for {
				if _, werr := st.Write(chunk); werr != nil {
					writeErrCh <- werr
					return
				}
				select {
				case <-ctx.Done():
					writeErrCh <- ctx.Err()
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}()
	})

	conn, err := c.DialTCP(ctx, "example.com", 80)
	if err != nil {
		t.Fatal(err)
	}

	want := bytes.Repeat([]byte("A"), tailSize)
	if n, werr := conn.Write(want); werr != nil || n != len(want) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, werr, len(want))
	}
	if cerr := conn.Close(); cerr != nil {
		t.Fatalf("Close = %v", cerr)
	}

	select {
	case rerr := <-readErrCh:
		if rerr != nil {
			t.Fatalf("server ReadAll err = %v", rerr)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server ReadAll")
	}
	if got := <-gotCh; !bytes.Equal(got, want) {
		t.Fatalf("server got %d bytes, want %d", len(got), len(want))
	}

	select {
	case werr := <-writeErrCh:
		if werr == nil || errors.Is(werr, context.DeadlineExceeded) {
			t.Fatalf("expected server Write error after peer Close, got %v", werr)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server Write to stop after Close")
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if reg.ActiveStreams() == 0 && reg.TotalRingBytes() == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("zombie stream leaked: ActiveStreams=%d TotalRingBytes=%d", reg.ActiveStreams(), reg.TotalRingBytes())
}

func TestTCPConnReadAfterCloseReturnsNetErrClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Case 1: Peer never sends EOF.
	holdCh := make(chan struct{})
	defer close(holdCh)
	c := newRegressionClientServer(ctx, t, func(st *mux.Stream) {
		go func() {
			<-holdCh
			_ = st.Close()
		}()
	})

	conn1, err := c.DialTCP(ctx, "example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := conn1.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	var buf [16]byte
	if _, rerr := conn1.Read(buf[:]); !errors.Is(rerr, net.ErrClosed) {
		t.Fatalf("Read after Close (no peerEOF) = %v, want net.ErrClosed", rerr)
	}
	if _, rerr := conn1.Read(nil); !errors.Is(rerr, net.ErrClosed) {
		t.Fatalf("Read(nil) after Close (no peerEOF) = %v, want net.ErrClosed", rerr)
	}

	// Case 2: Peer already sent EOF.
	c2 := newRegressionClientServer(ctx, t, func(st *mux.Stream) {
		go func() {
			_, _ = st.Write([]byte("hello"))
			_ = st.Close()
		}()
	})
	conn2, err := c2.DialTCP(ctx, "example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn2)
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadAll = (%q, %v), want (%q, nil)", got, err, "hello")
	}
	if cerr := conn2.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if _, rerr := conn2.Read(buf[:]); !errors.Is(rerr, net.ErrClosed) {
		t.Fatalf("Read after Close (after peerEOF) = %v, want net.ErrClosed", rerr)
	}
}

func TestTCPConnCloseResetWorksAfterClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srvReadErrCh := make(chan error, 1)
	c := newRegressionClientServer(ctx, t, func(st *mux.Stream) {
		go func() {
			defer st.CloseWithReason(mux.CloseReset)
			_, rerr := io.ReadAll(st)
			srvReadErrCh <- rerr
		}()
	})

	conn, err := c.DialTCP(ctx, "example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	if _, werr := conn.Write([]byte("hello")); werr != nil {
		t.Fatal(werr)
	}
	if cerr := conn.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if rerr := conn.(*TCPConn).CloseReset(); rerr != nil {
		t.Fatal(rerr)
	}

	select {
	case rerr := <-srvReadErrCh:
		if !errors.Is(rerr, mux.ErrStreamReset) {
			t.Fatalf("server ReadAll err = %v, want ErrStreamReset", rerr)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server ReadAll")
	}
}
