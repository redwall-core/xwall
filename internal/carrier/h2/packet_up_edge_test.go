package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// P0: HIGH-2 — 204 No Content without END_STREAM (headers-only) completes
// immediately without blocking on body EOF.
func TestPacketUpPost204HeadersOnlyCompletes(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		// Drain request body DATA until END_STREAM.
		if !mh.StreamEnded() {
			for {
				f, rerr := peer.framer.ReadFrame()
				if rerr != nil {
					return
				}
				if df, ok := f.(*http2.DataFrame); ok && df.StreamID == mh.StreamID && df.StreamEnded() {
					break
				}
			}
		}
		// Reply 204 No Content WITHOUT END_STREAM (simulating buffering proxy).
		_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "204"})
		// Wait for client's RST_STREAM(CANCEL) from immediate resp.Body.Close().
		_, _ = peer.waitRSTStream(mh.StreamID)
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   "127.0.0.1:1",
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk[:],
		SNI:          "example.com",
		Path:         "/cdn/sync",
		SplitPath:    "/cdn/sync/up",
		PacketUpMode: true,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	pconn := &pooledH2Conn{addr: "127.0.0.1:1", profile: "chrome", cc: cc, raw: cRaw, active: 1}
	lnk, err := newClientPacketUpLink(tr, pconn, pconn, true, 1, 1, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("newClientPacketUpLink: %v", err)
	}
	defer func() { _ = lnk.Close() }()

	start := time.Now()
	err = lnk.sendFinitePOST(1, "tok", packFrame([]byte("hello-204")), 2*time.Second, false)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("sendFinitePOST(204 headers-only) = %v, want nil", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("sendFinitePOST took %v, expected immediate return on 204 without END_STREAM", elapsed)
	}
	select {
	case <-serverDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe prompt stream close")
	}
}

// P0: HIGH-3 — Server enforces MAX_CONCURRENT_STREAMS=2 while packet-up client
// runs concurrency=4; all 64 batches are delivered with 0 link closures.
func TestPacketUpServerMaxConcurrentStreamsRollover(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	const totalBatches = 70
	gotBatches := make(chan string, totalBatches)
	serverErrCh := make(chan error, 1)

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/cdn/sync",
		SplitPath:      "/cdn/sync/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 3 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			sealer.ClearKeys()
			opener.ClearKeys()
			go func() {
				defer func() { _ = link.Close() }()
				buf := make([]byte, 32<<10)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				for i := 0; i < totalBatches; i++ {
					n, rerr := link.RecvBatch(ctx, buf)
					if rerr != nil {
						serverErrCh <- fmt.Errorf("RecvBatch[%d]: %w", i, rerr)
						return
					}
					gotBatches <- string(buf[:min(n, 16)])
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Serve via stdlib http.Server h2c with HTTP2.MaxConcurrentStreams = 2.
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var (
		completedPosts       atomic.Int64
		connConcMu           sync.Mutex
		activePerConn        = make(map[string]int64)
		maxConcurrentPerConn atomic.Int64
	)

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	httpSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Protocols:         &protos,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 2,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			connConcMu.Lock()
			cur := activePerConn[r.RemoteAddr] + 1
			activePerConn[r.RemoteAddr] = cur
			connConcMu.Unlock()
			for {
				prev := maxConcurrentPerConn.Load()
				if cur <= prev || maxConcurrentPerConn.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer func() {
				connConcMu.Lock()
				activePerConn[r.RemoteAddr]--
				connConcMu.Unlock()
			}()

			// Small delay on POSTs so concurrency=4 genuinely collides with MAX_CONCURRENT_STREAMS=2.
			if r.Method == http.MethodPost {
				time.Sleep(10 * time.Millisecond)
			}
			srv.ServeHTTP(w, r)
			if r.Method == http.MethodPost {
				completedPosts.Add(1)
			}
		}),
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = httpSrv.Serve(ln)
	}()
	defer func() {
		_ = httpSrv.Close()
		<-srvDone
	}()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          ln.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "example.com",
		Path:                "/cdn/sync",
		SplitPath:           "/cdn/sync/up",
		PacketUpMode:        true,
		PacketUpConcurrency: 4,
		MaxEachPostBytes:    MinMaxEachPostBytes,
		PlainHTTP2:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	defer func() { _ = lnk.Close() }()

	// Perform xwall handshake so OnLink fires.
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("ClientHandshakeLink: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	// Send 70 x 12 KiB batches (~840 KiB total > 13x MinMaxEachPostBytes=64 KiB,
	// each batch < h2 MaxBatchBytes=16 KiB) to force >= 10 parallel POSTs under
	// MAX_CONCURRENT_STREAMS=2 & concurrency=4.
	pad := bytes.Repeat([]byte("z"), 12<<10)
	for i := 0; i < totalBatches; i++ {
		msg := fmt.Sprintf("batch-%03d-", i) + string(pad)
		if err := lnk.SendBatch(ctx, []byte(msg)); err != nil {
			t.Fatalf("SendBatch[%d] failed under MAX_CONCURRENT_STREAMS=2: %v", i, err)
		}
	}

	for i := 0; i < totalBatches; i++ {
		select {
		case got := <-gotBatches:
			wantPrefix := fmt.Sprintf("batch-%03d-", i)
			if len(got) < len(wantPrefix) || got[:len(wantPrefix)] != wantPrefix {
				t.Fatalf("batch[%d] prefix = %q, want %q", i, got[:min(len(got), 16)], wantPrefix)
			}
		case serr := <-serverErrCh:
			t.Fatalf("server error: %v", serr)
		case <-time.After(15 * time.Second):
			t.Fatalf("timed out waiting for batch %d/%d", i, totalBatches)
		}
	}
	if posts := completedPosts.Load(); posts < 10 {
		t.Fatalf("completedPosts = %d, want >= 10 parallel POSTs to exercise MAX_CONCURRENT_STREAMS rollover", posts)
	}
	if maxC := maxConcurrentPerConn.Load(); maxC > 2 {
		t.Fatalf("maxConcurrentPerConn = %d, want <= 2 (server MAX_CONCURRENT_STREAMS=2)", maxC)
	}

	plnk := lnk.(*clientPacketUpLink)
	if plnk.closed.Load() || plnk.brokenUp.Load() {
		t.Fatalf("packet-up link unexpectedly closed/broken: closed=%v brokenUp=%v", plnk.closed.Load(), plnk.brokenUp.Load())
	}
}

// P2: Exercise readBoundedBody edge cases and packet-up init timeout handling.
func TestPacketUpServerInitTimeoutAndBoundedBodyMatrix(t *testing.T) {
	t.Run("ReadBoundedBodyMatrix", func(t *testing.T) {
		// Exact known Content-Length.
		b, err := readBoundedBody(bytes.NewReader([]byte("abcdef")), 6, 16)
		if err != nil || string(b) != "abcdef" {
			t.Fatalf("exact len: got (%q, %v)", string(b), err)
		}
		// Extra trailing byte beyond declared Content-Length.
		b, err = readBoundedBody(bytes.NewReader([]byte("abcdefX")), 6, 16)
		if err != nil || len(b) != 7 {
			t.Fatalf("extra byte: got (len=%d, %v), want len=7", len(b), err)
		}
		// Short body (EOF before Content-Length).
		_, err = readBoundedBody(bytes.NewReader([]byte("abc")), 6, 16)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("short body: err = %v, want ErrUnexpectedEOF", err)
		}
		// Unknown Content-Length (-1), within maxBytes.
		b, err = readBoundedBody(bytes.NewReader([]byte("unknown-len")), -1, 32)
		if err != nil || string(b) != "unknown-len" {
			t.Fatalf("unknown len: got (%q, %v)", string(b), err)
		}
		// Unknown Content-Length (-1), exceeding maxBytes -> returns maxBytes+1.
		b, err = readBoundedBody(bytes.NewReader(bytes.Repeat([]byte("A"), 40)), -1, 16)
		if err != nil || len(b) != 17 {
			t.Fatalf("unknown len over cap: got (len=%d, %v), want len=17", len(b), err)
		}
	})

	t.Run("InitPOSTReadTimeoutServesDecoy", func(t *testing.T) {
		priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		var psk [crypto.PSKLen]byte
		_, _ = rand.Read(psk[:])
		srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(ServerConfig{
			Listen:         "127.0.0.1:0",
			Transport:      "h2c",
			Path:           "/cdn/sync",
			SplitPath:      "/cdn/sync/up",
			SrvCtx:         srvCtx,
			InitTimeout:    80 * time.Millisecond,
			ConfirmTimeout: 80 * time.Millisecond,
			OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				sealer.ClearKeys()
				opener.ClearKeys()
				_ = link.Close()
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Use httptest.ResponseRecorder (SetReadDeadline returns ErrNotSupported)
		// to cover the deadline-error fallback branch, plus zero ContentLength rejection.
		var pairID [crypto.GatePairIDLen]byte
		_, _ = rand.Read(pairID[:])
		tok, _, macKey, err := crypto.BuildHeaderGateWithRole(priv.PublicKey().Bytes(), psk[:], "/cdn/sync/up", pairID, crypto.GateRolePacketUpPOST, time.Now())
		clear(macKey[:])
		if err != nil {
			t.Fatal(err)
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.com/cdn/sync/up", bytes.NewReader([]byte("partial")))
		req.Header.Set("Cookie", buildGateCookieHeader(tok))
		srv.ServeHTTP(rec, req)
		if rec.Code == http.StatusNoContent {
			t.Fatalf("expected decoy status on unsupported SetReadDeadline, got 204")
		}

		// Zero-length POST body should also serve decoy.
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.com/cdn/sync/up", http.NoBody)
		req2.ContentLength = 0
		req2.Header.Set("Cookie", buildGateCookieHeader(tok))
		srv.ServeHTTP(rec2, req2)
		if rec2.Code == http.StatusNoContent {
			t.Fatalf("expected decoy status on empty POST body, got 204")
		}
	})
}

type epochTestResponseWriter struct {
	header        http.Header
	writeBlocked  chan struct{}
	writeUnblock  chan struct{}
	deadlineCalls atomic.Int32
	unblockOnce   sync.Once
}

func (w *epochTestResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *epochTestResponseWriter) WriteHeader(int) {}
func (w *epochTestResponseWriter) Flush()          {}
func (w *epochTestResponseWriter) Write(p []byte) (int, error) {
	select {
	case w.writeBlocked <- struct{}{}:
	default:
	}
	<-w.writeUnblock
	return 0, errors.New("write deadline expired")
}
func (w *epochTestResponseWriter) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		w.deadlineCalls.Add(1)
		w.unblockOnce.Do(func() { close(w.writeUnblock) })
	}
	return nil
}

// P2: Verify packetUpServerLink.expireWriterIfEpoch unblocks a stalled SendBatch
// on context cancel and ignores stale epochs.
func TestPacketUpServerWriterEpochExpiry(t *testing.T) {
	var uid [crypto.PacketUpUplinkIDLen]byte
	var macKey [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(uid[:])
	_, _ = rand.Read(macKey[:])

	lnk := newPacketUpServerLink(nil, 1, crypto.DefaultMaxBatchBytes, uid, macKey, 1)
	defer func() { _ = lnk.Close() }()

	rw := &epochTestResponseWriter{
		writeBlocked: make(chan struct{}, 1),
		writeUnblock: make(chan struct{}),
	}
	lnk.attachDownlink(rw, rw)

	// Stale epoch call must be a no-op.
	lnk.expireWriterIfEpoch(999)
	if rw.deadlineCalls.Load() != 0 {
		t.Fatalf("stale epoch triggered SetWriteDeadline")
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- lnk.SendBatch(ctx, []byte("payload"))
	}()

	select {
	case <-rw.writeBlocked:
	case <-time.After(2 * time.Second):
		t.Fatal("SendBatch did not reach Write")
	}

	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected write deadline error after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SendBatch did not unblock after context cancel")
	}
	if rw.deadlineCalls.Load() == 0 {
		t.Fatal("expected SetWriteDeadline to be called by expireWriterIfEpoch")
	}
	lnk.waitWriterIdle()
	lnk.markHandlerExited()
}
