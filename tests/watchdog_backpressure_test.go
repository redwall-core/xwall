package tests

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

func copyRateLimited(ctx context.Context, dst io.Writer, src io.Reader, bytesPerSec int64) {
	const chunkSize = 4096
	buf := make([]byte, chunkSize)
	start := time.Now()
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			wantElapsed := time.Duration(total * int64(time.Second) / bytesPerSec)
			if delay := wantElapsed - time.Since(start); delay > 0 {
				t := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func TestMuxWatchdogDoesNotKillSlowLiveLink1_6Mbps(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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

	const payloadSize = 1 << 20 // 1 MiB
	payload := make([]byte, payloadSize)
	if _, err = rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)

	srvHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 1)
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		MaxMemoryMB:  16,
		ScanInterval: 25 * time.Millisecond,
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			h := sha256.New()
			buf := make([]byte, 32<<10)
			got := 0
			for got < payloadSize {
				n, rerr := st.Read(buf)
				if n > 0 {
					_, _ = h.Write(buf[:n])
					got += n
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) && got == payloadSize {
						break
					}
					srvErrCh <- fmt.Errorf("server read at %d: %w", got, rerr)
					return
				}
			}
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			srvHashCh <- sum
		},
	})
	defer func() { _ = reg.Close() }()

	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backendLn.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    backendLn.Addr().String(),
		Transport: "h2c",
		Path:      "/slow-1_6mbps",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = h2Srv.Close() }()

	// Real loopback TCP rate limiter: 1.6 Mbps = 200_000 B/s per direction.
	const rateBytesPerSec = 200_000
	var acceptedTCP atomic.Int32
	proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyLn.Close() }()
	go func() {
		for {
			cliConn, aerr := proxyLn.Accept()
			if aerr != nil {
				return
			}
			srvConn, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", backendLn.Addr().String())
			if derr != nil {
				_ = cliConn.Close()
				continue
			}
			acceptedTCP.Add(1)
			go func() {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					copyRateLimited(ctx, srvConn, cliConn, rateBytesPerSec)
					_ = srvConn.Close()
				}()
				go func() {
					defer wg.Done()
					copyRateLimited(ctx, cliConn, srvConn, rateBytesPerSec)
					_ = cliConn.Close()
				}()
				wg.Wait()
			}()
		}
	}()

	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:   proxyLn.Addr().String(),
		ServerPubKey: pub,
		PSK:          psk[:],
		SNI:          "slow.example.invalid",
		Path:         "/slow-1_6mbps",
		H2Streams:    1,
		PlainHTTP2:   true,
		DialBase: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	var dialCount atomic.Int32
	baseDial := proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM)
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			dialCount.Add(1)
			return baseDial(dctx, role)
		},
		SessionID:       sid,
		PoolSize:        1,
		ScanInterval:    25 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = sess.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	start := time.Now()
	if _, err = st.Write(payload); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	if err = st.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite failed: %v", err)
	}

	select {
	case err = <-srvErrCh:
		t.Fatal(err)
	case gotHash := <-srvHashCh:
		if gotHash != wantHash {
			t.Fatalf("sha256 mismatch: got %x want %x", gotHash, wantHash)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server hash")
	}

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("false killLink/reconnect detected: dialCount = %d (acceptedTCP=%d), want 1", got, acceptedTCP.Load())
	}
	if got := acceptedTCP.Load(); got != 1 {
		t.Fatalf("false TCP reconnect detected: acceptedTCP = %d, want 1", got)
	}
	if got := sess.TotalRetxBytes(); got != 0 {
		t.Fatalf("client TotalRetxBytes = %d, want 0", got)
	}
	if got := reg.TotalRetxBytes(); got != 0 {
		t.Fatalf("server TotalRetxBytes = %d, want 0", got)
	}
	t.Logf("1.6 Mbps 1 MiB PASS: elapsed=%v dialCount=%d acceptedTCP=%d retx=%d", time.Since(start), dialCount.Load(), acceptedTCP.Load(), sess.TotalRetxBytes())
}

func TestMuxWatchdogDoesNotKillLiveLinkUnder6sReadPause(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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

	const payloadSize = 6 << 20 // 6 MiB — fills client rxFIFO & server txRing during 6s client read pause
	payload := make([]byte, payloadSize)
	if _, err = rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)

	srvErrCh := make(chan error, 1)
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		MaxMemoryMB:  16,
		ScanInterval: 25 * time.Millisecond,
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			if _, werr := st.Write(payload); werr != nil {
				srvErrCh <- fmt.Errorf("server write: %w", werr)
				return
			}
			if cerr := st.CloseWrite(); cerr != nil {
				srvErrCh <- fmt.Errorf("server CloseWrite: %w", cerr)
				return
			}
		},
	})
	defer func() { _ = reg.Close() }()

	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backendLn.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    backendLn.Addr().String(),
		Transport: "h2c",
		Path:      "/pause-6s",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = h2Srv.Close() }()

	var acceptedTCP atomic.Int32
	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:   backendLn.Addr().String(),
		ServerPubKey: pub,
		PSK:          psk[:],
		SNI:          "pause.example.invalid",
		Path:         "/pause-6s",
		H2Streams:    1,
		PlainHTTP2:   true,
		DialBase: func(dctx context.Context, network, addr string) (net.Conn, error) {
			acceptedTCP.Add(1)
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	var dialCount atomic.Int32
	baseDial := proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM)
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			dialCount.Add(1)
			return baseDial(dctx, role)
		},
		SessionID:       sid,
		PoolSize:        1,
		ScanInterval:    25 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = sess.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	start := time.Now()
	h := sha256.New()
	buf := make([]byte, 32<<10)
	got := 0
	paused := false
	for got < payloadSize {
		n, rerr := st.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			got += n
			if !paused && got >= 64<<10 {
				paused = true
				pauseTimer := time.NewTimer(6 * time.Second)
				select {
				case <-ctx.Done():
					pauseTimer.Stop()
					t.Fatal("context cancelled during read pause")
				case <-pauseTimer.C:
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && got == payloadSize {
				break
			}
			t.Fatalf("client read at %d: %v", got, rerr)
		}
	}
	select {
	case err = <-srvErrCh:
		t.Fatal(err)
	default:
	}

	var gotHash [32]byte
	copy(gotHash[:], h.Sum(nil))
	if gotHash != wantHash {
		t.Fatalf("sha256 mismatch: got %x want %x", gotHash, wantHash)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("false killLink/reconnect detected: dialCount = %d (acceptedTCP=%d), want 1", got, acceptedTCP.Load())
	}
	if got := acceptedTCP.Load(); got != 1 {
		t.Fatalf("false TCP reconnect detected: acceptedTCP = %d, want 1", got)
	}
	if got := sess.TotalRetxBytes(); got != 0 {
		t.Fatalf("client TotalRetxBytes = %d, want 0", got)
	}
	if got := reg.TotalRetxBytes(); got != 0 {
		t.Fatalf("server TotalRetxBytes = %d, want 0", got)
	}
	t.Logf("6s read pause 6 MiB PASS: elapsed=%v dialCount=%d acceptedTCP=%d retx=%d", time.Since(start), dialCount.Load(), acceptedTCP.Load(), reg.TotalRetxBytes())
}
