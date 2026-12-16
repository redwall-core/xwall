package h2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

func newMinimalTestH2Server(t *testing.T) *Server {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/test",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return link.Close()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestH2PreGateMapSweepsStaleAtCapacity(t *testing.T) {
	srv := newMinimalTestH2Server(t)

	srv.preGateMu.Lock()
	staleNs := srv.monoNowNs() - int64(61*time.Second)
	for i := 0; i < maxPreGateBuckets; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/256, i%256)
		srv.preGateMap[ip] = &preGateBucket{
			tokens:   1,
			lastNs:   staleNs,
			lastSeen: staleNs,
		}
	}
	srv.preGateMu.Unlock()

	if !srv.allowPreGate(&http.Request{RemoteAddr: "203.0.113.1:44321"}) {
		t.Fatal("allowPreGate rejected fresh IP when all 16384 buckets were stale")
	}

	srv.preGateMu.Lock()
	gotLen := len(srv.preGateMap)
	srv.preGateMu.Unlock()
	if gotLen != 1 {
		t.Fatalf("preGateMap len after stale sweep = %d, want 1", gotLen)
	}
}

func TestH2GateUsedPerUserQuotaIsolation(t *testing.T) {
	srv := newMinimalTestH2Server(t)

	for i := 0; i < maxGatePerUser; i++ {
		var pairID [crypto.GatePairIDLen]byte
		binary.BigEndian.PutUint32(pairID[:4], uint32(i+1))
		if !srv.claimGateToken(splitWaitKey{pairID: pairID, user: "noisy"}, gateUseStream) {
			t.Fatalf("claimGateToken failed prematurely for noisy user at %d", i)
		}
	}

	var extraPair [crypto.GatePairIDLen]byte
	binary.BigEndian.PutUint32(extraPair[:4], uint32(maxGatePerUser+1))
	if srv.claimGateToken(splitWaitKey{pairID: extraPair, user: "noisy"}, gateUseStream) {
		t.Fatal("expected noisy user to be capped at maxGatePerUser")
	}

	var alicePair [crypto.GatePairIDLen]byte
	binary.BigEndian.PutUint32(alicePair[:4], 999999)
	if !srv.claimGateToken(splitWaitKey{pairID: alicePair, user: "alice"}, gateUseStream) {
		t.Fatal("expected other user alice to remain unaffected by noisy user's quota")
	}
}

type deadlineTestWriter struct {
	mu       sync.Mutex
	header   http.Header
	buf      bytes.Buffer
	deadline time.Time
	flushes  int
}

func newDeadlineTestWriter() *deadlineTestWriter {
	return &deadlineTestWriter{header: make(http.Header)}
}

func (w *deadlineTestWriter) Header() http.Header { return w.header }
func (w *deadlineTestWriter) WriteHeader(int)     {}
func (w *deadlineTestWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
func (w *deadlineTestWriter) Flush() {
	w.mu.Lock()
	w.flushes++
	w.mu.Unlock()
}
func (w *deadlineTestWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadline = t
	w.mu.Unlock()
	return nil
}

func TestH2ServerSendBatchCloseDeadlineRace(t *testing.T) {
	for iter := 0; iter < 25; iter++ {
		pr, pw := io.Pipe()
		dw := newDeadlineTestWriter()
		lnk := newServerStreamLink(uint32(iter+1), 16384, pr, dw, dw)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = lnk.SendBatch(ctx, []byte("hello-batch"))
		}()
		go func() {
			defer wg.Done()
			_ = lnk.Close()
		}()
		wg.Wait()
		cancel()
		lnk.markHandlerExited()
		_ = pw.Close()
	}
}

func TestH2ServerRecvBatchCancelUnblocks(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	dw := newDeadlineTestWriter()
	lnk := newServerStreamLink(1, 16384, pr, dw, dw)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		var dst [256]byte
		_, err := lnk.RecvBatch(ctx, dst[:])
		errCh <- err
	}()

	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected RecvBatch to fail after ctx cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("RecvBatch did not unblock after ctx cancel")
	}
}

func TestH2ClientRecvBatchPostReturnCancelDoesNotCloseLink(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	tr := &ClientTransport{}
	lnk := newClientStreamLink(tr, &pooledH2Conn{}, 1, carrier.DirectionBidirectional)
	lnk.bodyMu.Lock()
	lnk.respBody = pr
	lnk.bodyMu.Unlock()

	msg := []byte("frame-ok")
	go func() {
		var hdr [5]byte
		hdr[0] = 0x00
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(msg)))
		_, _ = pw.Write(hdr[:])
		_, _ = pw.Write(msg)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	var dst [64]byte
	n, err := lnk.RecvBatch(ctx, dst[:])
	if err != nil {
		t.Fatalf("RecvBatch: %v", err)
	}
	if !bytes.Equal(dst[:n], msg) {
		t.Fatalf("RecvBatch payload = %q, want %q", dst[:n], msg)
	}

	cancel()
	time.Sleep(10 * time.Millisecond)

	if lnk.closed.Load() {
		t.Fatal("canceling ctx after RecvBatch returned must not close healthy link")
	}
	_ = lnk.Close()
}

func TestH2PipeCloseWriteDrainsBufferedMessage(t *testing.T) {
	p := newH2Pipe()
	payload := []byte("close-notify-payload")
	if err := p.WriteMessage(context.Background(), false, payload); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}

	var readBuf bytes.Buffer
	var readErr atomic.Value
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(5 * time.Millisecond)
		var tmp [64]byte
		for {
			n, err := p.Read(tmp[:])
			if n > 0 {
				readBuf.Write(tmp[:n])
			}
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				readErr.Store(err)
				return
			}
		}
	}()

	if err := p.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	<-done
	if v := readErr.Load(); v != nil {
		t.Fatalf("Read error: %v", v)
	}
	var want [4]byte
	binary.BigEndian.PutUint32(want[:], uint32(len(payload)))
	expected := append(want[:], payload...)
	if !bytes.Equal(readBuf.Bytes(), expected) {
		t.Fatalf("drained bytes = %x, want %x", readBuf.Bytes(), expected)
	}
}

func TestH2SplitUploadThroughHTTP1ReverseProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}

	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer st.CloseWithReason(mux.CloseEOF)
				h := sha256.New()
				n, _ := io.Copy(h, st)
				var resp [40]byte
				binary.BigEndian.PutUint64(resp[:8], uint64(n)) // #nosec G115 -- non-negative byte count
				copy(resp[8:], h.Sum(nil))
				_, _ = st.Write(resp[:])
			}()
		},
		ScanInterval:        20 * time.Millisecond,
		PingInterval:        25 * time.Second,
		FrozenSocketSilence: 30 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/v2/split-proxy-reg",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(lnk, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h2Ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, h2Ln) }()
	defer func() { _ = srv.Close() }()

	targetURL, err := url.Parse("http://" + h2Ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
		},
		FlushInterval: -1,
		Transport: &http.Transport{
			// Force HTTP/1.1 upstream just like Nginx proxy_http_version 1.1.
			TLSNextProto: make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		},
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	proxyLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := &http.Server{
		Handler:           rp,
		Protocols:         &protos,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer func() { _ = proxySrv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   proxyLn.Addr().String(),
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          "localhost",
		Path:         "/v2/split-proxy-reg",
		SplitMode:    true,
		PlainHTTP2:   true,
		H2Streams:    2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pub, psk, sid, crypto.CarrierH2Split, crypto.CipherChaCha20Poly1305)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			return lnk, sealer, opener, rtt, nil
		},
		SessionID:       sid,
		PoolSize:        2,
		ScanInterval:    20 * time.Millisecond,
		IdlePoolTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	const uploadSize = 4 << 20
	payload := make([]byte, uploadSize)
	if _, rerr := rand.Read(payload); rerr != nil {
		t.Fatal(rerr)
	}
	wantSum := sha256.Sum256(payload)

	for run := 0; run < 2; run++ {
		var wg sync.WaitGroup
		errCh := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, oerr := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 443}, nil)
				if oerr != nil {
					errCh <- oerr
					return
				}
				defer func() { _ = st.Close() }()
				for off := 0; off < len(payload); {
					end := off + 32768
					if end > len(payload) {
						end = len(payload)
					}
					n, werr := st.Write(payload[off:end])
					if werr != nil {
						errCh <- werr
						return
					}
					off += n
				}
				_ = st.CloseWrite()
				var resp [40]byte
				if _, rerr := io.ReadFull(st, resp[:]); rerr != nil {
					errCh <- rerr
					return
				}
				gotN := binary.BigEndian.Uint64(resp[:8])
				if gotN != uploadSize || !bytes.Equal(resp[8:], wantSum[:]) {
					errCh <- fmt.Errorf("upload mismatch: got %d bytes", gotN)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for uerr := range errCh {
			t.Fatalf("run %d failed: %v", run, uerr)
		}
	}
}

func TestH2UnauthorizedGRPCPostWithBodyReturns404NoReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	secretPath := "/v2/post-no-eof"
	addr, sni, _, _, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    rootCAs,
				ServerName: sni,
				NextProtos: []string{"h2"},
			},
		},
	}
	defer client.CloseIdleConnections()

	body := bytes.Repeat([]byte("A"), 2048)
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+secretPath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/grpc")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST #%d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("POST #%d status = %d, want 404", i, resp.StatusCode)
		}
	}
}

func TestH2ServeDecoyHTTP1SlowlorisNoHang(t *testing.T) {
	srv := newMinimalTestH2Server(t)
	doneCh := make(chan struct{})
	hs := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(doneCh)
			srv.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 2 * time.Second,
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close(); _ = hs.Close() }()
	go func() { _ = hs.Serve(ln) }()

	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Send unauthorized HTTP/1.1 POST with Content-Length: 1000 and 0 body bytes.
	reqStr := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\nContent-Length: 1000\r\n\r\n", srv.cfg.Path)
	if _, werr := io.WriteString(conn, reqStr); werr != nil {
		t.Fatal(werr)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	select {
	case <-doneCh:
	case <-time.After(150 * time.Millisecond):
		t.Fatal("ServeHTTP hung on HTTP/1.1 incomplete-body Slowloris request")
	}
}

func TestH2ClientTransportCloseConcurrentDialRace(t *testing.T) {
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
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/race",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			go func() {
				var buf [128]byte
				_, _ = lnk.RecvBatch(context.Background(), buf[:])
				_ = lnk.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		SNI:          "localhost",
		Path:         "/race",
		PlainHTTP2:   true,
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk[:],
		H2Streams:    4,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dctx, dcancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer dcancel()
			lnk, derr := tr.DialLink(dctx, carrier.DirectionBidirectional)
			if derr != nil {
				return
			}
			_ = lnk.SendBatch(dctx, []byte("probe"))
			_ = lnk.Close()
		}()
	}
	time.Sleep(10 * time.Millisecond)
	_ = tr.Close()
	wg.Wait()
}

func TestH2ShouldMarkConnBrokenFullStreamsPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := &http2.Server{MaxConcurrentStreams: 1} //nolint:staticcheck // testing *http2.ClientConn directly
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	hold := make(chan struct{})
	defer close(hold)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		srv.ServeConn(conn, &http2.ServeConnOpts{ //nolint:staticcheck // testing *http2.ClientConn directly
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-hold
			}),
		})
	}()

	raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()

	h2t := &http2.Transport{AllowHTTP: true} //nolint:staticcheck // testing *http2.ClientConn directly
	cc, err := h2t.NewClientConn(raw)        //nolint:staticcheck // testing *http2.ClientConn directly
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	// Saturate MaxConcurrentStreams=1 so CanTakeNewRequest() becomes false on a healthy conn.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	p := &pooledH2Conn{cc: cc, raw: raw}
	if cc.CanTakeNewRequest() {
		t.Fatal("expected CanTakeNewRequest() to be false at MaxConcurrentStreams=1")
	}
	if shouldMarkConnBroken(errLinkRejected{status: http.StatusNotFound}, p) {
		t.Fatal("shouldMarkConnBroken returned true for errLinkRejected on open full-streams conn")
	}
	if shouldMarkConnBroken(context.DeadlineExceeded, p) {
		t.Fatal("shouldMarkConnBroken returned true for DeadlineExceeded on open full-streams conn")
	}
	if shouldMarkConnBroken(io.ErrUnexpectedEOF, p) {
		t.Fatal("shouldMarkConnBroken returned true for stream-local UnexpectedEOF on open conn")
	}
	shortErr := fmt.Errorf("%w: need 3, have 2", carrier.ErrShortBuffer)
	if shouldMarkConnBroken(shortErr, p) {
		t.Fatal("shouldMarkConnBroken returned true for carrier.ErrShortBuffer on open conn")
	}
}

func TestH2SplitPOSTImmediate200AndHeartbeat(t *testing.T) {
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

	linkCh := make(chan carrier.Link, 1)
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/split",
		SplitPath: "/split-up",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			linkCh <- lnk
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	// Test both HTTP/2 (immediate 200 OK + full-duplex upload) and HTTP/1.1
	// (no premature 200 OK before link close, preserving Nginx proxy_pass
	// half-duplex request-body streaming).
	for _, useH2 := range []bool{true, false} {
		subName := "http1_half_duplex"
		if useH2 {
			subName = "http2_immediate_200"
		}
		t.Run(subName, func(t *testing.T) {
			baseURL := "http://" + ln.Addr().String()

			var pairID [crypto.GatePairIDLen]byte
			_, _ = rand.Read(pairID[:])
			getTok, err := crypto.BuildHeaderGateWithPairID(priv.PublicKey().Bytes(), psk[:], "/split", pairID, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			postTok, err := crypto.BuildHeaderGateWithPairID(priv.PublicKey().Bytes(), psk[:], "/split-up", pairID, time.Now())
			if err != nil {
				t.Fatal(err)
			}

			var cli *http.Client
			if useH2 {
				cli = &http.Client{
					Transport: &http2.Transport{ //nolint:staticcheck // x/net/http2 needed for h2c DialTLSContext
						AllowHTTP: true, //nolint:staticcheck
						DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) { //nolint:staticcheck // x/net/http2 needed for h2c test client
							return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, network, addr)
						},
					},
				}
			} else {
				cli = &http.Client{}
			}
			defer cli.CloseIdleConnections()

			getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/split", nil)
			getReq.Header.Set("Cookie", gateCookieName+"="+getTok)
			getRespCh := make(chan *http.Response, 1)
			go func() {
				resp, gerr := cli.Do(getReq) //nolint:bodyclose // closed in test body
				if gerr == nil {
					getRespCh <- resp
				} else if resp != nil {
					_ = resp.Body.Close()
				}
			}()

			pr, pw := io.Pipe()
			defer func() { _ = pw.Close(); _ = pr.Close() }()
			postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/split-up", pr)
			postReq.Header.Set("Cookie", gateCookieName+"="+postTok)
			postRespCh := make(chan *http.Response, 1)
			go func() {
				resp, perr := cli.Do(postReq) //nolint:bodyclose // closed in test body
				if perr == nil {
					postRespCh <- resp
				} else if resp != nil {
					_ = resp.Body.Close()
				}
			}()

			// Perform crypto handshake over GET+POST split channels.
			cliInit, cliState, err := crypto.BuildClientInit(priv.PublicKey().Bytes(), psk[:], [crypto.SessionIDLen]byte{1, 2, 3}, crypto.RoleBidirectional, 1, crypto.CarrierH2Split, crypto.CipherChaCha20Poly1305)
			if err != nil {
				t.Fatal(err)
			}
			if werr := writeMessage(pw, nil, false, cliInit); werr != nil {
				t.Fatal(werr)
			}
			var getResp *http.Response
			select {
			case getResp = <-getRespCh:
			case <-time.After(3 * time.Second):
				t.Fatal("GET response timeout")
			}
			defer func() { _ = getResp.Body.Close() }()

			var srvRespBuf [crypto.ServerRespMaxLen + 32]byte
			rn, err := readMessage(getResp.Body, false, srvRespBuf[:])
			if err != nil {
				t.Fatalf("read ServerResp: %v", err)
			}
			if aerr := cliState.AcceptServerResp(srvRespBuf[:rn]); aerr != nil {
				t.Fatalf("AcceptServerResp: %v", aerr)
			}
			cliConfirm, err := cliState.BuildClientConfirm()
			if err != nil {
				t.Fatalf("BuildClientConfirm: %v", err)
			}
			if werr := writeMessage(pw, nil, false, cliConfirm); werr != nil {
				t.Fatal(werr)
			}

			var srvLink carrier.Link
			select {
			case srvLink = <-linkCh:
			case <-time.After(3 * time.Second):
				t.Fatal("server OnLink timeout")
			}

			if useH2 {
				// On HTTP/2, verify POST 200 OK arrives immediately while link is open.
				var postResp *http.Response
				select {
				case postResp = <-postRespCh:
				case <-time.After(2 * time.Second):
					t.Fatal("expected immediate 200 OK from handleSplitPOST over HTTP/2")
				}
				defer func() { _ = postResp.Body.Close() }()
				if postResp.StatusCode != http.StatusOK {
					t.Fatalf("POST status = %d, want 200", postResp.StatusCode)
				}
			} else {
				// On HTTP/1.1, verify handleSplitPOST does NOT send premature 200 OK
				// while the upload body is still streaming.
				select {
				case postResp := <-postRespCh:
					_ = postResp.Body.Close()
					t.Fatalf("unexpected premature HTTP/1.1 %d response while upload body is open", postResp.StatusCode)
				case <-time.After(150 * time.Millisecond):
				}
			}

			// Verify upload pipe delivers data cleanly.
			msg := []byte("post-upload-payload")
			if werr := writeMessage(pw, nil, false, msg); werr != nil {
				t.Fatalf("write upload payload: %v", werr)
			}
			var got [128]byte
			gn, err := srvLink.RecvBatch(ctx, got[:])
			if err != nil || !bytes.Equal(got[:gn], msg) {
				t.Fatalf("RecvBatch: gn=%d err=%v", gn, err)
			}
			_ = pw.Close()
			if !useH2 {
				// Drain client chunked EOF on server before closing link so
				// HTTP/1.1 server flushes the final 200 OK cleanly.
				_, _ = srvLink.RecvBatch(ctx, got[:])
			}
			_ = srvLink.Close()

			if !useH2 {
				select {
				case postResp := <-postRespCh:
					defer func() { _ = postResp.Body.Close() }()
					if postResp.StatusCode != http.StatusOK {
						t.Fatalf("HTTP/1.1 POST final status = %d, want 200", postResp.StatusCode)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("expected final 200 OK after HTTP/1.1 split link close")
				}
			}
		})
	}
}

func TestH2HTTP1HandshakeInitTimeoutUnblocksRead(t *testing.T) {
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

	srv, err := NewServer(ServerConfig{
		Listen:      "127.0.0.1:0",
		Transport:   "h2c",
		Path:        "/split",
		SplitPath:   "/split-up",
		InitTimeout: 100 * time.Millisecond,
		SrvCtx:      srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	pairID := [crypto.GatePairIDLen]byte{1, 2, 3, 4}
	postTok, err := crypto.BuildHeaderGateWithPairID(priv.PublicKey().Bytes(), psk[:], "/split-up", pairID, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close(); _ = pr.Close() }()

	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+"/split-up", pr)
	postReq.Header.Set("Cookie", gateCookieName+"="+postTok)

	// Send incomplete framing bytes so readMessage blocks waiting for the rest.
	go func() {
		_, _ = pw.Write([]byte{0x00, 0x00})
	}()

	start := time.Now()
	cli := &http.Client{}
	defer cli.CloseIdleConnections()
	resp, err := cli.Do(postReq)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("HTTP/1.1 POST failed: %v (elapsed=%v)", err, elapsed)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("InitTimeout took %v, expected < 300ms (HTTP/1.1 Read did not unblock)", elapsed)
	}
}

func TestH2ServeDecoyAllowDrainFalseHTTP1NoHang(t *testing.T) {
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

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/split",
		SplitPath: "/split-up",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srv.serveDecoyNoBodyDrain(w, r, false)
		}),
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	// Send an HTTP/1.1 POST with Content-Length: 262144 (256 KiB) and only 10 bytes
	// of body, keeping the TCP socket open. Without SetReadDeadline + Connection: close,
	// r.Body.Close() would hang waiting for the remaining 256 KiB.
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	reqRaw := "POST /split-up HTTP/1.1\r\nHost: localhost\r\nContent-Length: 262144\r\n\r\n0123456789"
	if _, werr := io.WriteString(conn, reqRaw); werr != nil {
		t.Fatal(werr)
	}

	start := time.Now()
	buf := make([]byte, 4096)
	n, rerr := conn.Read(buf)
	elapsed := time.Since(start)
	if rerr != nil && n == 0 {
		t.Fatalf("read response: %v (elapsed=%v)", rerr, elapsed)
	}
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("serveDecoyNoBodyDrain(allowDrain=false) took %v, expected < 300ms", elapsed)
	}
	respText := string(buf[:n])
	if !bytes.Contains(buf[:n], []byte("404 Not Found")) {
		t.Fatalf("expected 404 Not Found, got:\n%s", respText)
	}
	if !bytes.Contains(buf[:n], []byte("Connection: close")) {
		t.Fatalf("expected Connection: close header preserved, got:\n%s", respText)
	}
}

func TestH2ServerCloseWithLiveParentCtxReturnsPromptly(t *testing.T) {
	srv := newMinimalTestH2Server(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.ServeListener(ctx, ln)
	}()

	waitDeadline := time.Now().Add(time.Second)
	for srv.Addr() == "" && time.Now().Before(waitDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.Addr() == "" {
		t.Fatal("server did not attach listener")
	}

	start := time.Now()
	if cerr := srv.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	select {
	case serr := <-serveDone:
		if serr != nil {
			t.Fatalf("ServeListener: %v", serr)
		}
		if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
			t.Fatalf("ServeListener returned after %v, want < 500ms", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ServeListener hung after Server.Close with live parent context")
	}
}

func TestH2ServeDecoyRandomPathHTTP1SlowlorisNoHang(t *testing.T) {
	srv := newMinimalTestH2Server(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() { _ = hs.Serve(ln) }()
	defer func() { _ = hs.Close(); _ = ln.Close() }()

	cases := []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/random"},
		{method: http.MethodGet, path: srv.cfg.Path},
	}
	for _, tc := range cases {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			conn, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", ln.Addr().String())
			if derr != nil {
				t.Fatal(derr)
			}
			defer func() { _ = conn.Close() }()

			reqRaw := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n", tc.method, tc.path)
			if _, werr := io.WriteString(conn, reqRaw); werr != nil {
				t.Fatal(werr)
			}
			start := time.Now()
			_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
			resp, rerr := http.ReadResponse(bufio.NewReader(conn), nil)
			if rerr != nil {
				t.Fatalf("ReadResponse for unfinished HTTP/1.1 body: %v", rerr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", resp.StatusCode)
			}
			if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
				t.Fatalf("decoy response took %v, want < 500ms", elapsed)
			}
		})
	}
}

func newRegressionCryptoH2Server(t *testing.T, path, splitPath string) (*Server, []byte, []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}
	if splitPath == "" {
		splitPath = path + "-up"
	}
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           path,
		SplitPath:      splitPath,
		SrvCtx:         srvCtx,
		InitTimeout:    150 * time.Millisecond,
		ConfirmTimeout: 100 * time.Millisecond,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, priv.PublicKey().Bytes(), psk
}

func TestH2StreamConfirmTimeoutHTTP1(t *testing.T) {
	path := "/stream-confirm-h1"
	srv, pub, psk := newRegressionCryptoH2Server(t, path, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	tok, _, err := crypto.BuildHeaderGate(pub, psk, path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	initPkt, cliState, err := crypto.BuildClientInit(pub, psk, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close(); _ = pr.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Cookie", gateCookieName+"="+tok)

	type respResult struct {
		resp *http.Response
		err  error
	}
	respCh := make(chan respResult, 1)
	cli := &http.Client{}
	defer cli.CloseIdleConnections()
	go func() {
		resp, rerr := cli.Do(req) //nolint:bodyclose // closed in test body
		respCh <- respResult{resp: resp, err: rerr}
	}()
	if werr := writeMessage(pw, nil, true, initPkt); werr != nil {
		t.Fatal(werr)
	}

	var resp *http.Response
	select {
	case rr := <-respCh:
		if rr.err != nil {
			t.Fatalf("HTTP/1.1 stream RoundTrip: %v", rr.err)
		}
		resp = rr.resp
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("HTTP/1.1 stream response did not arrive before confirm; full-duplex deadlock suspected")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	var srvRespBuf [crypto.ServerRespMaxLen + 32]byte
	rn, err := readMessage(resp.Body, true, srvRespBuf[:])
	if err != nil {
		t.Fatalf("read ServerResp: %v", err)
	}
	if aerr := cliState.AcceptServerResp(srvRespBuf[:rn]); aerr != nil {
		t.Fatalf("AcceptServerResp: %v", aerr)
	}

	finishStart := time.Now()
	copyDone := make(chan error, 1)
	go func() {
		_, cerr := io.Copy(io.Discard, resp.Body)
		copyDone <- cerr
	}()
	select {
	case cerr := <-copyDone:
		if cerr != nil {
			t.Fatalf("HTTP/1.1 stream response copy: %v", cerr)
		}
	case <-time.After(1200 * time.Millisecond):
		t.Fatal("HTTP/1.1 stream response did not terminate after confirm timeout")
	}
	if elapsed := time.Since(finishStart); elapsed >= time.Second {
		t.Fatalf("confirm timeout completion took %v, want < 1s", elapsed)
	}
}

type noUnwrapResponseWriter struct {
	inner *httptest.ResponseRecorder
}

func newNoUnwrapResponseWriter() *noUnwrapResponseWriter {
	return &noUnwrapResponseWriter{inner: httptest.NewRecorder()}
}

func (w *noUnwrapResponseWriter) Header() http.Header { return w.inner.Header() }
func (w *noUnwrapResponseWriter) WriteHeader(code int) {
	w.inner.WriteHeader(code)
}
func (w *noUnwrapResponseWriter) Write(p []byte) (int, error) { return w.inner.Write(p) }
func (w *noUnwrapResponseWriter) Flush()                      { w.inner.Flush() }

func waitHandlerReturns(t *testing.T, done <-chan struct{}, pr *io.PipeReader, pw *io.PipeWriter, label string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		_ = pw.Close()
		_ = pr.Close()
		t.Fatalf("%s handler hung with ResponseWriter lacking read-deadline support", label)
	}
}

func newH2TestRequest(target string, body io.ReadCloser) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, target, body)
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	req.Proto = "HTTP/2.0"
	return req
}

func TestH2SetReadDeadlineUnsupportedFailClosed(t *testing.T) {
	t.Run("stream init", func(t *testing.T) {
		path := "/sd-stream-init"
		srv, pub, psk := newRegressionCryptoH2Server(t, path, "")
		tok, _, err := crypto.BuildHeaderGate(pub, psk, path, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close(); _ = pr.Close() }()
		req := newH2TestRequest("http://example.invalid"+path, pr)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Cookie", gateCookieName+"="+tok)
		rw := newNoUnwrapResponseWriter()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleStream(rw, req)
		}()
		waitHandlerReturns(t, done, pr, pw, "stream init")
	})

	t.Run("stream confirm", func(t *testing.T) {
		path := "/sd-stream-confirm"
		srv, pub, psk := newRegressionCryptoH2Server(t, path, "")
		srv.cfg.InitTimeout = 0
		tok, _, err := crypto.BuildHeaderGate(pub, psk, path, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		sid, err := crypto.GenerateSessionID()
		if err != nil {
			t.Fatal(err)
		}
		initPkt, _, err := crypto.BuildClientInit(pub, psk, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close(); _ = pr.Close() }()
		req := newH2TestRequest("http://example.invalid"+path, pr)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Cookie", gateCookieName+"="+tok)
		rw := newNoUnwrapResponseWriter()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleStream(rw, req)
		}()
		writeErrCh := make(chan error, 1)
		go func() { writeErrCh <- writeMessage(pw, nil, true, initPkt) }()
		select {
		case werr := <-writeErrCh:
			if werr != nil {
				t.Fatal(werr)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("stream init write blocked")
		}
		waitHandlerReturns(t, done, pr, pw, "stream confirm")
	})

	t.Run("split post init", func(t *testing.T) {
		path := "/sd-split-init"
		splitPath := path + "-up"
		srv, pub, psk := newRegressionCryptoH2Server(t, path, splitPath)
		pairID := [crypto.GatePairIDLen]byte{7, 7, 7, 7}
		postTok, err := crypto.BuildHeaderGateWithPairID(pub, psk, splitPath, pairID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close(); _ = pr.Close() }()
		req := newH2TestRequest("http://example.invalid"+splitPath, pr)
		req.Header.Set("Cookie", gateCookieName+"="+postTok)
		rw := newNoUnwrapResponseWriter()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleSplitPOST(rw, req)
		}()
		waitHandlerReturns(t, done, pr, pw, "split post init")
	})

	t.Run("split post confirm", func(t *testing.T) {
		path := "/sd-split-confirm"
		splitPath := path + "-up"
		srv, pub, psk := newRegressionCryptoH2Server(t, path, splitPath)
		srv.cfg.InitTimeout = 0
		pairID := [crypto.GatePairIDLen]byte{8, 8, 8, 8}
		postTok, err := crypto.BuildHeaderGateWithPairID(pub, psk, splitPath, pairID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		gotPair, gateUser, err := srv.cfg.SrvCtx.VerifyHeaderGate(postTok, splitPath, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if gotPair != pairID {
			t.Fatal("pair ID mismatch")
		}
		key := splitWaitKey{pairID: pairID, user: gateUser}
		getW := newDeadlineTestWriter()
		ent := srv.joinSplitGET(context.Background(), key, getW, getW, false)
		if ent == nil {
			t.Fatal("joinSplitGET failed")
		}

		sid, err := crypto.GenerateSessionID()
		if err != nil {
			t.Fatal(err)
		}
		initPkt, _, err := crypto.BuildClientInit(pub, psk, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Split, crypto.CipherChaCha20Poly1305)
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close(); _ = pr.Close() }()
		req := newH2TestRequest("http://example.invalid"+splitPath, pr)
		req.Header.Set("Cookie", gateCookieName+"="+postTok)
		rw := newNoUnwrapResponseWriter()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleSplitPOST(rw, req)
		}()
		writeErrCh := make(chan error, 1)
		go func() { writeErrCh <- writeMessage(pw, nil, false, initPkt) }()
		select {
		case werr := <-writeErrCh:
			if werr != nil {
				t.Fatal(werr)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("split init write blocked")
		}
		select {
		case <-ent.respCh:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("split POST did not produce ServerResp")
		}
		close(ent.respFlushed)
		waitHandlerReturns(t, done, pr, pw, "split post confirm")
	})
}

func TestH2SplitExpiryUsesMonotonicClock(t *testing.T) {
	srv := newMinimalTestH2Server(t)
	ent := srv.newPendingSplitEntryLocked(splitWaitKey{}, false)
	now := srv.monoNowNs()
	initialDelta := ent.expiresAt.Load() - now
	if initialDelta <= 0 || initialDelta > int64(10*time.Second) {
		t.Fatalf("initial split expiry delta = %d ns, want monotonic delta within (0, 10s]", initialDelta)
	}

	ent.expiresAt.Store(srv.monoNowNs())
	before := srv.monoNowNs()
	ent.extendExpiry(100 * time.Millisecond)
	extendedDelta := ent.expiresAt.Load() - before
	if extendedDelta < int64(50*time.Millisecond) || extendedDelta > int64(time.Second) {
		t.Fatalf("extended split expiry delta = %d ns, want roughly 100ms on monotonic clock", extendedDelta)
	}
}

type blockedWriteDeadlineWriter struct {
	header       http.Header
	writeStarted chan struct{}
	unblockWrite chan struct{}
	startOnce    sync.Once
	unblockOnce  sync.Once
	writeDDLSet  atomic.Int32
}

func newBlockedWriteDeadlineWriter() *blockedWriteDeadlineWriter {
	return &blockedWriteDeadlineWriter{
		header:       make(http.Header),
		writeStarted: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}
}

func (w *blockedWriteDeadlineWriter) Header() http.Header { return w.header }
func (w *blockedWriteDeadlineWriter) WriteHeader(int)     {}
func (w *blockedWriteDeadlineWriter) Flush()              {}
func (w *blockedWriteDeadlineWriter) Write(p []byte) (int, error) {
	w.startOnce.Do(func() { close(w.writeStarted) })
	<-w.unblockWrite
	return 0, errors.New("write deadline exceeded")
}
func (w *blockedWriteDeadlineWriter) SetReadDeadline(time.Time) error { return nil }
func (w *blockedWriteDeadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.writeDDLSet.Add(1)
	if !deadline.IsZero() && time.Until(deadline) < 50*time.Millisecond {
		w.unblockOnce.Do(func() { close(w.unblockWrite) })
	}
	return nil
}
func (w *blockedWriteDeadlineWriter) abortWrite() {
	w.unblockOnce.Do(func() { close(w.unblockWrite) })
}

func TestH2SplitPOSTHeartbeatCloseUnblocksPOSTWriter(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close(); _ = pr.Close() }()
	postW := newBlockedWriteDeadlineWriter()
	getW := newDeadlineTestWriter()
	lnk := newServerSplitLink(1, carrier.DirectionBidirectional, 16384, pr, postW, getW, getW)

	writeDone := make(chan error, 1)
	go func() {
		_, werr := postW.Write([]byte{0x00})
		writeDone <- werr
	}()
	select {
	case <-postW.writeStarted:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("blocked heartbeat write did not start")
	}

	if cerr := lnk.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	select {
	case werr := <-writeDone:
		if werr == nil {
			t.Fatal("blocked heartbeat write unexpectedly succeeded")
		}
	case <-time.After(300 * time.Millisecond):
		postW.abortWrite()
		t.Fatal("lnk.Close did not unblock heartbeat write on POST ResponseWriter")
	}
	if postW.writeDDLSet.Load() == 0 {
		t.Fatal("lnk.Close never set a write deadline on POST ResponseWriter")
	}
}

type freezeTCPProxy struct {
	ln     net.Listener
	target string
	frozen atomic.Bool
	done   chan struct{}

	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
	conns     []net.Conn
}

func startFreezeTCPProxy(t *testing.T, target string) *freezeTCPProxy {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &freezeTCPProxy{
		ln:     ln,
		target: target,
		done:   make(chan struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *freezeTCPProxy) trackConn(c net.Conn) {
	p.mu.Lock()
	p.conns = append(p.conns, c)
	p.mu.Unlock()
}

func (p *freezeTCPProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		upstream, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", p.target)
		if derr != nil {
			_ = client.Close()
			continue
		}
		p.trackConn(client)
		p.trackConn(upstream)
		p.wg.Add(2)
		go p.copyWithFreeze(client, upstream)
		go p.copyWithFreeze(upstream, client)
	}
}

func (p *freezeTCPProxy) copyWithFreeze(dst, src net.Conn) {
	defer p.wg.Done()
	buf := make([]byte, 32<<10)
	for {
		if p.frozen.Load() {
			select {
			case <-p.done:
				return
			case <-time.After(5 * time.Millisecond):
				continue
			}
		}
		n, rerr := src.Read(buf)
		if n > 0 && !p.frozen.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (p *freezeTCPProxy) Close() {
	p.closeOnce.Do(func() {
		close(p.done)
		_ = p.ln.Close()
		p.mu.Lock()
		for _, c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
}

func TestH2FailedPingEvictsBlackholedConnFromPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	srv := newMinimalTestH2Server(t)
	srvLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, srvLn) }()
	defer func() { _ = srv.Close() }()

	proxy := startFreezeTCPProxy(t, srvLn.Addr().String())
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   proxy.ln.Addr().String(),
		ServerPubKey: make([]byte, crypto.KeyLen),
		PSK:          make([]byte, crypto.PSKLen),
		SNI:          "localhost",
		Path:         srv.cfg.Path,
		PlainHTTP2:   true,
		H2Streams:    2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	stream1, ok := lnk1.(*clientStreamLink)
	if !ok {
		t.Fatalf("link type = %T, want *clientStreamLink", lnk1)
	}
	pingCtx, pingCancel := context.WithTimeout(ctx, time.Second)
	if perr := stream1.Ping(pingCtx); perr != nil {
		pingCancel()
		t.Fatalf("initial Ping through proxy: %v", perr)
	}
	pingCancel()

	proxy.frozen.Store(true)
	blackholeCtx, blackholeCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	pingErr := stream1.Ping(blackholeCtx)
	blackholeCancel()
	if pingErr == nil {
		t.Fatal("Ping unexpectedly succeeded through blackholed proxy")
	}
	if !stream1.broken.Load() {
		t.Fatal("failed Ping did not mark client stream link broken")
	}
	if cerr := stream1.Close(); cerr != nil {
		t.Fatal(cerr)
	}

	lnk2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink after failed Ping: %v", err)
	}
	defer func() { _ = lnk2.Close() }()
	stream2, ok := lnk2.(*clientStreamLink)
	if !ok {
		t.Fatalf("link2 type = %T, want *clientStreamLink", lnk2)
	}
	if stream2.conn == stream1.conn {
		t.Fatal("blackholed HTTP/2 connection was returned to the reusable pool")
	}
}

func TestH2ClientRejectsTLS12Downgrade(t *testing.T) {
	sni := "legacy.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	serverDone := make(chan struct{})
	defer func() { <-serverDone }()
	go func() {
		defer close(serverDone)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		tlsConn := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2"},
		})
		handshakeCtx, cancelHandshake := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelHandshake()
		if herr := tlsConn.HandshakeContext(handshakeCtx); herr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, tlsConn)
	}()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: make([]byte, crypto.KeyLen),
		PSK:          make([]byte, crypto.PSKLen),
		SNI:          sni,
		Path:         "/tls-version-check",
		RootCAs:      rootCAs,
		DialTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err == nil {
		_ = lnk.Close()
		t.Fatal("DialLink succeeded against a TLS 1.2-only server")
	}
	if !strings.Contains(err.Error(), "want TLS 1.3") {
		t.Fatalf("DialLink error = %v, want explicit TLS 1.3 rejection", err)
	}
}

func TestH2UnexpectedEOFDoesNotPoisonSharedConn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var requestIdx atomic.Int32
	firstStarted := make(chan struct{})
	h2srv := &http2.Server{} //nolint:staticcheck // test controls stream truncation precisely
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := requestIdx.Add(1)
		flusher, _ := w.(http.Flusher)
		var upload [128]byte
		if _, rerr := readMessage(r.Body, true, upload[:]); rerr != nil {
			return
		}
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		if idx == 1 {
			close(firstStarted)
			_, _ = w.Write([]byte{0x00, 0x00})
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		_ = writeMessage(w, flusher, true, []byte("neighbor-ok"))
	})
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go h2srv.ServeConn(conn, &http2.ServeConnOpts{Handler: handler}) //nolint:staticcheck // test controls stream truncation precisely
		}
	}()

	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	validPSK := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(validPSK); rerr != nil {
		t.Fatal(rerr)
	}
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: clientPriv.PublicKey().Bytes(),
		PSK:          validPSK,
		SNI:          "localhost",
		Path:         "/frames",
		PlainHTTP2:   true,
		H2Streams:    4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	stream1 := lnk1.(*clientStreamLink)
	if serr := stream1.SendBatch(ctx, []byte("first")); serr != nil {
		t.Fatal(serr)
	}
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first truncated response did not start")
	}

	lnk2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	stream2 := lnk2.(*clientStreamLink)
	if stream2.conn != stream1.conn {
		t.Fatal("test setup expected both streams to share one HTTP/2 connection")
	}
	if serr := stream2.SendBatch(ctx, []byte("second")); serr != nil {
		t.Fatal(serr)
	}

	var dst1 [64]byte
	_, err1 := stream1.RecvBatch(ctx, dst1[:])
	if !errors.Is(err1, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated stream error = %v, want io.ErrUnexpectedEOF", err1)
	}
	if stream1.broken.Load() {
		t.Fatal("stream-local io.ErrUnexpectedEOF marked healthy shared connection broken")
	}
	_ = stream1.Close()

	var dst2 [64]byte
	n2, err2 := stream2.RecvBatch(ctx, dst2[:])
	if err2 != nil {
		t.Fatalf("neighbor stream failed after truncated sibling: %v", err2)
	}
	if string(dst2[:n2]) != "neighbor-ok" {
		t.Fatalf("neighbor payload = %q, want neighbor-ok", dst2[:n2])
	}

	lnk3, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink after truncated stream close: %v", err)
	}
	defer func() { _ = lnk3.Close() }()
	stream3 := lnk3.(*clientStreamLink)
	if stream3.conn != stream2.conn {
		t.Fatal("healthy shared HTTP/2 connection was evicted after stream-local EOF")
	}
	_ = stream2.Close()
}

func TestH2RecvBatchTerminalRoundTripErrorSticky(t *testing.T) {
	termErr := error(errLinkRejected{status: http.StatusNotFound})

	t.Run("stream", func(t *testing.T) {
		tr := &ClientTransport{}
		lnk := newClientStreamLink(tr, &pooledH2Conn{}, 1, carrier.DirectionBidirectional)
		lnk.respCh <- respOrErr{err: termErr}
		var dst [32]byte
		if _, err := lnk.RecvBatch(context.Background(), dst[:]); !errors.Is(err, termErr) {
			t.Fatalf("first RecvBatch error = %v, want terminal RoundTrip error", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if _, err := lnk.RecvBatch(ctx, dst[:]); !errors.Is(err, termErr) {
			t.Fatalf("second RecvBatch error = %v, want sticky terminal RoundTrip error", err)
		}
	})

	t.Run("split", func(t *testing.T) {
		tr := &ClientTransport{}
		lnk, err := newClientSplitLink(tr, &pooledH2Conn{}, &pooledH2Conn{}, false, 1, 1, carrier.DirectionBidirectional)
		if err != nil {
			t.Fatal(err)
		}
		lnk.startGet.Do(func() {})
		lnk.getRespCh <- respOrErr{err: termErr}
		var dst [32]byte
		if _, err := lnk.RecvBatch(context.Background(), dst[:]); !errors.Is(err, termErr) {
			t.Fatalf("first RecvBatch error = %v, want terminal RoundTrip error", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if _, err := lnk.RecvBatch(ctx, dst[:]); !errors.Is(err, termErr) {
			t.Fatalf("second RecvBatch error = %v, want sticky terminal RoundTrip error", err)
		}
	})
}

func TestH2ReadMessageShortBufferUsesCarrierSentinel(t *testing.T) {
	var wire bytes.Buffer
	payload := []byte("abc")
	if err := writeMessage(&wire, nil, false, payload); err != nil {
		t.Fatal(err)
	}
	var dst [2]byte
	_, err := readMessage(&wire, false, dst[:])
	if !errors.Is(err, carrier.ErrShortBuffer) {
		t.Fatalf("readMessage short-buffer error = %v, want carrier.ErrShortBuffer", err)
	}
	if !strings.Contains(err.Error(), "need 3, have 2") {
		t.Fatalf("readMessage short-buffer error detail = %q, want need/have sizes", err)
	}
}

func TestH2ClientRejectsOversizedMaxBatchBytes(t *testing.T) {
	base := ClientConfig{
		ServerAddr:   "127.0.0.1:443",
		ServerPubKey: make([]byte, crypto.KeyLen),
		PSK:          make([]byte, crypto.PSKLen),
		SNI:          "localhost",
		Path:         "/batch-limit",
		PlainHTTP2:   true,
	}
	bad := base
	bad.MaxBatchBytes = maxCarrierMessageBytes + 1
	if _, err := NewClientTransport(bad); err == nil || !strings.Contains(err.Error(), "MaxBatchBytes") {
		t.Fatalf("NewClientTransport oversized MaxBatchBytes error = %v, want validation error", err)
	}
	good := base
	good.MaxBatchBytes = maxCarrierMessageBytes
	if _, err := NewClientTransport(good); err != nil {
		t.Fatalf("NewClientTransport boundary MaxBatchBytes: %v", err)
	}
}

func TestH2ServerRejectsOversizedMaxBatchBytes(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}
	base := ServerConfig{
		Listen:        "127.0.0.1:0",
		Transport:     "h2c",
		Path:          "/batch-limit",
		SrvCtx:        srvCtx,
		OnLink:        func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error { return nil },
		MaxBatchBytes: maxCarrierMessageBytes + 1,
	}
	if _, err := NewServer(base); err == nil || !strings.Contains(err.Error(), "MaxBatchBytes") {
		t.Fatalf("NewServer oversized MaxBatchBytes error = %v, want validation error", err)
	}
	base.MaxBatchBytes = maxCarrierMessageBytes
	if _, err := NewServer(base); err != nil {
		t.Fatalf("NewServer boundary MaxBatchBytes: %v", err)
	}
}

func TestH2ReadMessageShortBufferPreservesFraming(t *testing.T) {
	var wire bytes.Buffer
	if err := writeMessage(&wire, nil, false, []byte("hello-world")); err != nil {
		t.Fatal(err)
	}
	if err := writeMessage(&wire, nil, false, []byte("next-ok")); err != nil {
		t.Fatal(err)
	}

	var small [4]byte
	if _, err := readMessage(&wire, false, small[:]); !errors.Is(err, carrier.ErrShortBuffer) {
		t.Fatalf("first readMessage err = %v, want carrier.ErrShortBuffer", err)
	}

	var big [64]byte
	n, err := readMessage(&wire, false, big[:])
	if err != nil {
		t.Fatalf("second readMessage err = %v, want nil", err)
	}
	if string(big[:n]) != "next-ok" {
		t.Fatalf("second readMessage = %q, want %q", big[:n], "next-ok")
	}
}

func TestH2SplitBidirectionalSeparateDownlinkPingDetectsBlackhole(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	var srvLinkWg sync.WaitGroup
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/split-ping",
		SplitPath: "/split-ping-up",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			srvLinkWg.Add(1)
			go func() {
				defer srvLinkWg.Done()
				var buf [64]byte
				_, _ = lnk.RecvBatch(context.Background(), buf[:])
				_ = lnk.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListener(ctx, ln) }()
	defer func() {
		_ = srv.Close()
		if serr := <-srvDone; serr != nil {
			t.Errorf("ServeListener: %v", serr)
		}
		srvLinkWg.Wait()
	}()

	// Use a second listener forwarding to the same server so ServerAddr != DownlinkAddr.
	dnLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnLn.Close() }()
	go func() {
		for {
			c, aerr := dnLn.Accept()
			if aerr != nil {
				return
			}
			go func(src net.Conn) {
				dst, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
				if derr != nil {
					_ = src.Close()
					return
				}
				go func() { _, _ = io.Copy(dst, src); _ = dst.Close() }()
				_, _ = io.Copy(src, dst)
				_ = src.Close()
			}(c)
		}
	}()

	var dropDn atomic.Bool
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		DownlinkAddr: dnLn.Addr().String(),
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk,
		SNI:          "localhost",
		Path:         "/split-ping",
		SplitPath:    "/split-ping-up",
		SplitMode:    true,
		PlainHTTP2:   true,
		DialBase: func(dctx context.Context, network, addr string) (net.Conn, error) {
			c, derr := (&net.Dialer{}).DialContext(dctx, network, addr)
			if derr != nil {
				return nil, derr
			}
			if addr == dnLn.Addr().String() {
				return &sharedBlackholeConn{Conn: c, drop: &dropDn}, nil
			}
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnk.Close() }()

	sLnk := lnk.(*clientSplitLink)
	if sLnk.sameConn {
		t.Fatal("expected separate upConn/dnConn")
	}
	if serr := lnk.SendBatch(ctx, []byte("hello")); serr != nil {
		t.Fatal(serr)
	}

	// Blackhole downlink after connection establishment.
	dropDn.Store(true)
	defer dropDn.Store(false)

	pingCtx, pingCancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer pingCancel()
	if perr := sLnk.Ping(pingCtx); perr == nil {
		t.Fatal("Ping returned nil despite blackholed separate dnConn")
	}
	if !sLnk.brokenDn.Load() {
		t.Fatal("expected brokenDn to be true after dnConn Ping failure")
	}
	if sLnk.dnConn.cc.CanTakeNewRequest() {
		t.Fatal("expected dnConn.cc.SetDoNotReuse() to be called after dnConn Ping failure")
	}
}

type sharedBlackholeConn struct {
	net.Conn
	drop *atomic.Bool
}

func (c *sharedBlackholeConn) Read(p []byte) (int, error) {
	if c.drop.Load() {
		for c.drop.Load() {
			time.Sleep(10 * time.Millisecond)
		}
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Read(p)
}

func (c *sharedBlackholeConn) Write(p []byte) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestH2ServerCloseCleansUpHTTP1SlowlorisGoroutines(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	var linkWg sync.WaitGroup
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			linkWg.Add(1)
			go func() {
				defer linkWg.Done()
				var buf [1024]byte
				_, _ = lnk.RecvBatch(context.Background(), buf[:])
				_ = lnk.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	// Stabilize baseline goroutine count.
	runtime.Gosched()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListener(ctx, ln) }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk,
		SNI:          "localhost",
		Path:         "/secret",
		H2Streams:    4,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var links []carrier.Link
	for i := 0; i < 10; i++ {
		lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if derr != nil {
			t.Fatal(derr)
		}
		if serr := lnk.SendBatch(ctx, []byte("ping")); serr != nil {
			t.Fatal(serr)
		}
		links = append(links, lnk)
	}

	// Open 20 parallel HTTP/1.1 Slowloris connections (never closed by client until test end).
	var slowConns []net.Conn
	defer func() {
		for _, c := range slowConns {
			_ = c.Close()
		}
	}()
	reqs := []string{
		"POST /random HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA",
		"GET /test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA",
		"POST /secret HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA",
	}
	for i := 0; i < 20; i++ {
		c, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		slowConns = append(slowConns, c)
		if _, werr := io.WriteString(c, reqs[i%len(reqs)]); werr != nil {
			t.Fatal(werr)
		}
	}
	time.Sleep(50 * time.Millisecond)

	if cerr := srv.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	select {
	case serr := <-srvDone:
		if serr != nil {
			t.Fatalf("ServeListener returned error: %v", serr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeListener did not return after srv.Close()")
	}

	for _, lnk := range links {
		_ = lnk.Close()
	}
	_ = tr.Close()
	linkWg.Wait()

	time.Sleep(300 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if diff := afterGoroutines - baseGoroutines; diff > 2 {
		var pbuf bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&pbuf, 2)
		t.Fatalf("goroutine leak after Server.Close() + 300ms: base=%d after=%d diff=%d (want <= 2)\n%s", baseGoroutines, afterGoroutines, diff, pbuf.String())
	}
}

type bufferedBlockingFlushWriter struct {
	mu             sync.Mutex
	header         http.Header
	buf            bytes.Buffer
	flushBlock     atomic.Bool
	headersFlushed chan struct{}
	flushStarted   chan struct{}
	headersOnce    sync.Once
	flushStartOnce sync.Once
	deadlineCh     chan struct{}
	deadlineGen    uint64
	lastDeadline   time.Time
}

func newBufferedBlockingFlushWriter() *bufferedBlockingFlushWriter {
	return &bufferedBlockingFlushWriter{
		header:         make(http.Header),
		headersFlushed: make(chan struct{}),
		flushStarted:   make(chan struct{}),
	}
}

func (w *bufferedBlockingFlushWriter) Header() http.Header { return w.header }
func (w *bufferedBlockingFlushWriter) WriteHeader(int)     {}
func (w *bufferedBlockingFlushWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
func (w *bufferedBlockingFlushWriter) SetReadDeadline(time.Time) error { return nil }
func (w *bufferedBlockingFlushWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.lastDeadline = t
	w.deadlineGen++
	gen := w.deadlineGen
	if t.IsZero() {
		w.deadlineCh = nil
		w.mu.Unlock()
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		if w.deadlineCh != nil {
			close(w.deadlineCh)
			w.deadlineCh = nil
		}
		w.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	w.deadlineCh = ch
	w.mu.Unlock()
	time.AfterFunc(d, func() {
		w.mu.Lock()
		if w.deadlineGen == gen && w.deadlineCh == ch {
			close(ch)
			w.deadlineCh = nil
		}
		w.mu.Unlock()
	})
	return nil
}
func (w *bufferedBlockingFlushWriter) Flush() { _ = w.FlushError() }
func (w *bufferedBlockingFlushWriter) FlushError() error {
	w.headersOnce.Do(func() { close(w.headersFlushed) })
	if !w.flushBlock.Load() {
		return nil
	}
	w.flushStartOnce.Do(func() { close(w.flushStarted) })
	w.mu.Lock()
	ch := w.deadlineCh
	w.mu.Unlock()
	if ch == nil {
		return nil
	}
	<-ch
	return os.ErrDeadlineExceeded
}
func (w *bufferedBlockingFlushWriter) lastWriteDeadline() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastDeadline
}

func runSplitPOSTIntoHeartbeat(t *testing.T, hbInterval, hbTimeout time.Duration, onLink func(carrier.Link) error) (*bufferedBlockingFlushWriter, carrier.Link, chan struct{}, func()) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}
	linkCh := make(chan carrier.Link, 1)
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/hb",
		SplitPath:      "/hb-up",
		SrvCtx:         srvCtx,
		InitTimeout:    time.Second,
		ConfirmTimeout: time.Second,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			if onLink != nil {
				return onLink(lnk)
			}
			linkCh <- lnk
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.splitHeartbeatInterval = hbInterval
	srv.splitHeartbeatWriteTimeout = hbTimeout

	pub := priv.PublicKey().Bytes()
	pairID := [crypto.GatePairIDLen]byte{9, 8, 7, 6}
	postTok, err := crypto.BuildHeaderGateWithPairID(pub, psk, "/hb-up", pairID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, gateUser, err := srv.cfg.SrvCtx.VerifyHeaderGate(postTok, "/hb-up", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := splitWaitKey{pairID: pairID, user: gateUser}
	getW := newDeadlineTestWriter()
	ent := srv.joinSplitGET(context.Background(), key, getW, getW, false)
	if ent == nil {
		t.Fatal("joinSplitGET failed")
	}

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	initPkt, cliHS, err := crypto.BuildClientInit(pub, psk, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Split, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	req := newH2TestRequest("http://example.invalid/hb-up", pr)
	req.Header.Set("Cookie", gateCookieName+"="+postTok)
	postW := newBufferedBlockingFlushWriter()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleSplitPOST(postW, req)
	}()

	if werr := writeMessage(pw, nil, false, initPkt); werr != nil {
		t.Fatal(werr)
	}
	var respPkt []byte
	select {
	case respPkt = <-ent.respCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("split POST did not produce ServerResp")
	}
	close(ent.respFlushed)
	if aerr := cliHS.AcceptServerResp(respPkt); aerr != nil {
		t.Fatal(aerr)
	}
	confirmPkt, err := cliHS.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	if werr := writeMessage(pw, nil, false, confirmPkt); werr != nil {
		t.Fatal(werr)
	}

	var lnk carrier.Link
	if onLink == nil {
		select {
		case lnk = <-linkCh:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("OnLink was not called")
		}
	}
	cleanup := func() {
		_ = pw.Close()
		_ = pr.Close()
	}
	return postW, lnk, done, cleanup
}

func TestH2SplitPOSTHeartbeatFlushDeadlineAndCloseRace(t *testing.T) {
	t.Run("flush timeout", func(t *testing.T) {
		postW, lnk, done, cleanup := runSplitPOSTIntoHeartbeat(t, 15*time.Millisecond, 40*time.Millisecond, nil)
		defer cleanup()

		select {
		case <-postW.headersFlushed:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("headers not flushed")
		}
		postW.flushBlock.Store(true)

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			_ = lnk.Close()
			t.Fatal("handleSplitPOST did not exit after heartbeat Flush timeout")
		}
	})

	t.Run("close unblocks flush without clearing deadline", func(t *testing.T) {
		postW, lnk, done, cleanup := runSplitPOSTIntoHeartbeat(t, 15*time.Millisecond, 5*time.Second, nil)
		defer cleanup()

		select {
		case <-postW.headersFlushed:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("headers not flushed")
		}
		postW.flushBlock.Store(true)

		select {
		case <-postW.flushStarted:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("heartbeat flush did not start")
		}

		if cerr := lnk.Close(); cerr != nil {
			t.Fatalf("lnk.Close: %v", cerr)
		}
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("lnk.Close did not unblock heartbeat Flush")
		}
		if postW.lastWriteDeadline().IsZero() {
			t.Fatal("handleSplitPOST cleared write deadline after lnk.Close()")
		}
	})
}

func TestH2ServerRecvBatchContextCancelAfterReturn(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close(); _ = pr.Close() }()
	w := newDeadlineTestWriter()
	lnk := newServerStreamLink(1, 16384, pr, w, w)
	defer func() { _ = lnk.Close() }()

	go func() {
		_ = writeMessage(pw, nil, true, []byte("ok"))
	}()

	ctx, cancel := context.WithCancel(context.Background())
	var dst [64]byte
	n, err := lnk.RecvBatch(ctx, dst[:])
	if err != nil {
		t.Fatalf("RecvBatch: %v", err)
	}
	if string(dst[:n]) != "ok" {
		t.Fatalf("RecvBatch = %q, want ok", dst[:n])
	}
	cancel()
	time.Sleep(10 * time.Millisecond)
	if lnk.closed.Load() {
		t.Fatal("cancelling ctx after RecvBatch returned closed the link")
	}
}

func TestH2SplitPOSTOnLinkErrorAllowsDecoyWrite(t *testing.T) {
	postW, _, done, cleanup := runSplitPOSTIntoHeartbeat(t, time.Second, time.Second, func(carrier.Link) error {
		return errors.New("reject link")
	})
	defer cleanup()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("handleSplitPOST did not return on OnLink error")
	}
	if !postW.lastWriteDeadline().IsZero() {
		t.Fatal("OnLink rejection left non-zero write deadline before decoy write")
	}
}

func TestH2ServeDecoyHTTP1ForceCloseValidRFC7230NoTruncatedChunk(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return lnk.Close()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	go func() { _ = srv.ServeListener(ctx, ln) }()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// Send HTTP/1.1 POST with Content-Length: 5000 and only 1 byte of body
	// so serveDecoyNoBodyDrain hits the drain deadline and sets forceClose=true.
	req := "POST /random HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nX"
	if _, werr := io.WriteString(conn, req); werr != nil {
		t.Fatal(werr)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rawResp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read raw response: %v", err)
	}

	headEnd := bytes.Index(rawResp, []byte("\r\n\r\n"))
	if headEnd < 0 {
		t.Fatalf("missing HTTP header terminator in response:\n%s", string(rawResp))
	}
	headers := string(rawResp[:headEnd])
	body := string(rawResp[headEnd+4:])

	if !strings.Contains(strings.ToLower(headers), "content-length:") {
		t.Fatalf("expected Content-Length header in HTTP/1.1 404 response, got:\n%s", headers)
	}
	if strings.Contains(strings.ToLower(headers), "transfer-encoding: chunked") {
		t.Fatalf("unexpected Transfer-Encoding: chunked in HTTP/1.1 404 response, got:\n%s", headers)
	}
	if body != default404NginxHTML {
		t.Fatalf("body mismatch:\ngot:  %q\nwant: %q", body, default404NginxHTML)
	}
}

type delayedPingConn struct {
	net.Conn
	delay   time.Duration
	enabled *atomic.Bool
}

func (c *delayedPingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.enabled.Load() && err == nil {
		time.Sleep(c.delay)
	}
	return n, err
}

func TestH2SplitBidirectionalPingConcurrentFullBudget(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/split-ping-conc",
		SplitPath: "/split-ping-conc-up",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			go func() {
				var buf [256]byte
				_, _ = lnk.RecvBatch(ctx, buf[:])
				_ = lnk.Close()
			}()
			return nil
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

	// Distinct DownlinkAddr proxy so upConn and dnConn are separate connections.
	dnLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnLn.Close() }()
	go func() {
		for {
			c, aerr := dnLn.Accept()
			if aerr != nil {
				return
			}
			go func(src net.Conn) {
				dst, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
				if derr != nil {
					_ = src.Close()
					return
				}
				go func() { _, _ = io.Copy(dst, src); _ = dst.Close() }()
				_, _ = io.Copy(src, dst)
				_ = src.Close()
			}(c)
		}
	}()

	var delayEnabled atomic.Bool
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		DownlinkAddr: dnLn.Addr().String(),
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk,
		SNI:          "localhost",
		Path:         "/split-ping-conc",
		SplitPath:    "/split-ping-conc-up",
		SplitMode:    true,
		PlainHTTP2:   true,
		DialBase: func(dctx context.Context, network, addr string) (net.Conn, error) {
			c, derr := (&net.Dialer{}).DialContext(dctx, network, addr)
			if derr != nil {
				return nil, derr
			}
			if addr == ln.Addr().String() {
				return &delayedPingConn{Conn: c, delay: 140 * time.Millisecond, enabled: &delayEnabled}, nil
			}
			if addr == dnLn.Addr().String() {
				return &delayedPingConn{Conn: c, delay: 90 * time.Millisecond, enabled: &delayEnabled}, nil
			}
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnk.Close() }()

	sLnk := lnk.(*clientSplitLink)
	if sLnk.sameConn {
		t.Fatal("expected separate upConn/dnConn")
	}
	if serr := lnk.SendBatch(ctx, []byte("hello")); serr != nil {
		t.Fatal(serr)
	}
	// Synchronize completion of initial HTTP/2 control/request frames on both
	// connections before enabling artificial Read delays.
	if perr := sLnk.Ping(ctx); perr != nil {
		t.Fatalf("warmup Ping failed: %v", perr)
	}

	delayEnabled.Store(true)
	defer delayEnabled.Store(false)

	// 350ms deadline: upConn takes ~140ms, dnConn takes ~90ms; parallel
	// execution completes well within 350ms even under -race scheduling jitter.
	pingCtx, pingCancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer pingCancel()
	if perr := sLnk.Ping(pingCtx); perr != nil {
		t.Fatalf("concurrent Ping failed: %v", perr)
	}
	if sLnk.brokenDn.Load() {
		t.Fatal("expected brokenDn to remain false")
	}
}

func TestH2DecoyURLChunkedIncompleteBodyNo502AndNoGoroutineLeak(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			_, _ = io.WriteString(w, "chunk-one-")
			fl.Flush()
			time.Sleep(10 * time.Millisecond)
			_, _ = io.WriteString(w, "chunk-two")
			fl.Flush()
			return
		}
		_, _ = io.WriteString(w, "chunk-one-chunk-two")
	}))
	defer upstream.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	var linkWg sync.WaitGroup
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		DecoyURL:  upstream.URL,
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			linkWg.Add(1)
			go func() {
				defer linkWg.Done()
				var buf [1024]byte
				_, _ = lnk.RecvBatch(context.Background(), buf[:])
				_ = lnk.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	runtime.Gosched()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListener(ctx, ln) }()

	// 1. Raw HTTP/1.1 client sends incomplete POST /random with Content-Length: 5000 and 1 byte.
	// Must receive valid RFC 7230 response from upstream (NOT 502 Bad Gateway).
	rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.WriteString(rawConn, "POST /random HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA")
	if err != nil {
		_ = rawConn.Close()
		t.Fatal(err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(rawConn), nil)
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("http.ReadResponse: %v", err)
	}
	body, berr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = rawConn.Close()
	if berr != nil {
		t.Fatalf("io.ReadAll(resp.Body): %v", berr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (not 502); body=%q", resp.StatusCode, string(body))
	}
	if string(body) != "chunk-one-chunk-two" {
		t.Fatalf("body = %q, want %q", string(body), "chunk-one-chunk-two")
	}

	// 2. Open 10 H2 links + 20 HTTP/1.1 Slowloris connections and verify clean Server.Close() with <= 2 goroutine growth.
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk,
		SNI:          "localhost",
		Path:         "/secret",
		H2Streams:    4,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var links []carrier.Link
	for i := 0; i < 10; i++ {
		lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if derr != nil {
			t.Fatal(derr)
		}
		if serr := lnk.SendBatch(ctx, []byte("ping")); serr != nil {
			t.Fatal(serr)
		}
		links = append(links, lnk)
	}
	var slowConns []net.Conn
	defer func() {
		for _, c := range slowConns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 20; i++ {
		c, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		slowConns = append(slowConns, c)
		if _, werr := io.WriteString(c, "POST /random HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA"); werr != nil {
			t.Fatal(werr)
		}
	}
	time.Sleep(50 * time.Millisecond)

	if cerr := srv.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	select {
	case serr := <-srvDone:
		if serr != nil {
			t.Fatalf("ServeListener error: %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListener did not exit")
	}
	for _, lnk := range links {
		_ = lnk.Close()
	}
	_ = tr.Close()
	linkWg.Wait()

	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	nowGoroutines := runtime.NumGoroutine()
	if growth := nowGoroutines - baseGoroutines; growth > 2 {
		t.Fatalf("goroutine growth = %d (base=%d now=%d), want <= 2", growth, baseGoroutines, nowGoroutines)
	}
}

func TestH2DecoyURLChunkedOverflowBoundaryRFC7230(t *testing.T) {
	sizes := []int{
		(64 << 10) - 1,
		64 << 10,
		(64 << 10) + 1,
		100 << 10,
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sz := 0
		if q := r.URL.Query().Get("size"); q != "" {
			_, _ = fmt.Sscanf(q, "%d", &sz)
		}
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		payload := bytes.Repeat([]byte("A"), sz)
		// Write in 2 chunks with Flush so upstream uses Transfer-Encoding: chunked without Content-Length.
		half := len(payload) / 2
		if half > 0 {
			_, _ = w.Write(payload[:half])
			if fl != nil {
				fl.Flush()
			}
		}
		_, _ = w.Write(payload[half:])
		if fl != nil {
			fl.Flush()
		}
	}))
	defer upstream.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		DecoyURL:  upstream.URL,
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			_ = lnk.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	runtime.Gosched()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListener(ctx, ln) }()

	for _, sz := range sizes {
		rawConn, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		reqStr := fmt.Sprintf("POST /random?size=%d HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA", sz)
		if _, werr := io.WriteString(rawConn, reqStr); werr != nil {
			_ = rawConn.Close()
			t.Fatal(werr)
		}
		_ = rawConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, rerr := http.ReadResponse(bufio.NewReader(rawConn), nil)
		if rerr != nil {
			_ = rawConn.Close()
			t.Fatalf("size=%d http.ReadResponse: %v", sz, rerr)
		}
		body, berr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = rawConn.Close()
		if berr != nil {
			t.Fatalf("size=%d io.ReadAll(resp.Body): %v", sz, berr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("size=%d status=%d, want 200", sz, resp.StatusCode)
		}
		if len(body) != sz {
			t.Fatalf("size=%d len(body)=%d, want %d", sz, len(body), sz)
		}
		if !bytes.Equal(body, bytes.Repeat([]byte("A"), sz)) {
			t.Fatalf("size=%d body mismatch", sz)
		}
	}

	var slowConns []net.Conn
	defer func() {
		for _, c := range slowConns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 20; i++ {
		c, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		slowConns = append(slowConns, c)
		if _, werr := io.WriteString(c, "POST /random HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA"); werr != nil {
			t.Fatal(werr)
		}
	}
	time.Sleep(50 * time.Millisecond)

	if cerr := srv.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	select {
	case serr := <-srvDone:
		if serr != nil {
			t.Fatalf("ServeListener error: %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListener did not exit")
	}

	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	nowGoroutines := runtime.NumGoroutine()
	if growth := nowGoroutines - baseGoroutines; growth > 2 {
		t.Fatalf("goroutine growth = %d (base=%d now=%d), want <= 2", growth, baseGoroutines, nowGoroutines)
	}
}

func TestH2DecoyURLTrailerSmallAndLargeRFC7230(t *testing.T) {
	sizes := []int{
		1 << 10,   // small: 1 KiB (<= 64 KiB)
		100 << 10, // large: 100 KiB (> 64 KiB)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sz := 0
		if q := r.URL.Query().Get("size"); q != "" {
			_, _ = fmt.Sscanf(q, "%d", &sz)
		}
		w.Header().Add("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusOK)
		payload := bytes.Repeat([]byte("T"), sz)
		half := len(payload) / 2
		fl, _ := w.(http.Flusher)
		if half > 0 {
			_, _ = w.Write(payload[:half])
			if fl != nil {
				fl.Flush()
			}
		}
		_, _ = w.Write(payload[half:])
		w.Header().Set("X-Checksum", "sha256-deadbeef")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer upstream.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		DecoyURL:  upstream.URL,
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			_ = lnk.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListener(ctx, ln) }()
	defer func() {
		_ = srv.Close()
		if serr := <-srvDone; serr != nil {
			t.Errorf("ServeListener: %v", serr)
		}
	}()

	for _, sz := range sizes {
		rawConn, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		reqStr := fmt.Sprintf("POST /random?size=%d HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA", sz)
		if _, werr := io.WriteString(rawConn, reqStr); werr != nil {
			_ = rawConn.Close()
			t.Fatal(werr)
		}
		_ = rawConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		rawWire, rerr := io.ReadAll(rawConn)
		_ = rawConn.Close()
		if rerr != nil {
			t.Fatalf("size=%d io.ReadAll(rawConn): %v", sz, rerr)
		}

		// Split raw HTTP/1.1 response into header section and body/trailer section.
		hdrEnd := bytes.Index(rawWire, []byte("\r\n\r\n"))
		if hdrEnd < 0 {
			t.Fatalf("size=%d missing header terminator in raw response", sz)
		}
		rawHdr := string(rawWire[:hdrEnd+2])
		rawBody := rawWire[hdrEnd+4:]

		lowerHdr := strings.ToLower(rawHdr)
		if strings.Contains(lowerHdr, "content-length:") && strings.Contains(lowerHdr, "trailer:") {
			t.Fatalf("size=%d RFC 7230 violation: both Content-Length and Trailer present in headers:\n%s", sz, rawHdr)
		}
		if strings.Contains(lowerHdr, "x-checksum:") {
			t.Fatalf("size=%d X-Checksum leaked into regular headers:\n%s", sz, rawHdr)
		}

		zeroChunkIdx := bytes.Index(rawBody, []byte("\r\n0\r\n"))
		if zeroChunkIdx < 0 && bytes.HasPrefix(rawBody, []byte("0\r\n")) {
			zeroChunkIdx = 0
		}
		if zeroChunkIdx < 0 {
			t.Fatalf("size=%d missing chunked terminator 0\\r\\n in body", sz)
		}
		afterZero := string(rawBody[zeroChunkIdx:])
		if !strings.Contains(strings.ToLower(afterZero), "x-checksum: sha256-deadbeef\r\n") {
			t.Fatalf("size=%d missing X-Checksum trailer after 0\\r\\n; tail=%q", sz, afterZero)
		}

		resp, perr := http.ReadResponse(bufio.NewReader(bytes.NewReader(rawWire)), nil)
		if perr != nil {
			t.Fatalf("size=%d http.ReadResponse: %v", sz, perr)
		}
		body, berr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if berr != nil {
			t.Fatalf("size=%d io.ReadAll(resp.Body): %v", sz, berr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("size=%d status=%d, want 200", sz, resp.StatusCode)
		}
		if len(body) != sz || !bytes.Equal(body, bytes.Repeat([]byte("T"), sz)) {
			t.Fatalf("size=%d body mismatch: got %d bytes", sz, len(body))
		}
		if got := resp.Trailer.Get("X-Checksum"); got != "sha256-deadbeef" {
			t.Fatalf("size=%d resp.Trailer.Get(X-Checksum)=%q, want sha256-deadbeef", sz, got)
		}
	}
}

func TestH2DecoyURLTrailerSlowlorisCleanup(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write(bytes.Repeat([]byte("L"), 100<<10))
		w.Header().Set("X-Checksum", "sha256-slowloris")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer upstream.Close()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		DecoyURL:  upstream.URL,
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			_ = lnk.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	runtime.Gosched()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListener(ctx, ln) }()

	var slowConns []net.Conn
	defer func() {
		for _, c := range slowConns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 20; i++ {
		c, derr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		slowConns = append(slowConns, c)
		if _, werr := io.WriteString(c, "POST /random HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\nA"); werr != nil {
			t.Fatal(werr)
		}
	}
	time.Sleep(50 * time.Millisecond)

	if cerr := srv.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	select {
	case serr := <-srvDone:
		if serr != nil {
			t.Fatalf("ServeListener error: %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListener did not exit")
	}

	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	nowGoroutines := runtime.NumGoroutine()
	if growth := nowGoroutines - baseGoroutines; growth > 2 {
		t.Fatalf("goroutine growth = %d (base=%d now=%d), want <= 2", growth, baseGoroutines, nowGoroutines)
	}
}

func TestH2UserAgentMatchesEffectiveFingerprint(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}

	cases := []struct {
		fp string
	}{
		{fp: "chrome"},
		{fp: "firefox"},
		{fp: "safari"},
		{fp: "randomized"},
	}

	for _, tc := range cases {
		t.Run(tc.fp, func(t *testing.T) {
			var gotUA string
			var mu sync.Mutex
			done := make(chan struct{}, 1)

			srv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					gotUA = r.Header.Get("User-Agent")
					mu.Unlock()
					select {
					case done <- struct{}{}:
					default:
					}
					w.WriteHeader(http.StatusNotFound)
				}),
				Protocols: func() *http.Protocols {
					p := new(http.Protocols)
					p.SetUnencryptedHTTP2(true)
					return p
				}(),
				ReadHeaderTimeout: 5 * time.Second,
			}
			ln, lerr := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatal(lerr)
			}
			defer func() { _ = srv.Close() }()
			go func() { _ = srv.Serve(ln) }()

			tr, terr := NewClientTransport(ClientConfig{
				ServerAddr:   ln.Addr().String(),
				ServerPubKey: priv.PublicKey().Bytes(),
				PSK:          psk,
				SNI:          "localhost",
				Path:         "/secret",
				SplitMode:    true,
				Fingerprint:  tc.fp,
				PlainHTTP2:   true,
			})
			if terr != nil {
				t.Fatal(terr)
			}
			defer func() { _ = tr.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
			if derr != nil {
				t.Fatal(derr)
			}
			_ = lnk.SendBatch(ctx, []byte("probe"))
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("timed out waiting for server request")
			}
			_ = lnk.Close()

			mu.Lock()
			ua := gotUA
			mu.Unlock()

			switch tr.effectiveProfile {
			case "chrome":
				if !strings.Contains(ua, "Chrome/155.0.0.0") {
					t.Fatalf("profile=chrome got UA=%q, want Chrome/155.0.0.0", ua)
				}
			case "firefox":
				if !strings.Contains(ua, "Firefox/148.0") || !strings.Contains(ua, "rv:148.0") {
					t.Fatalf("profile=firefox got UA=%q, want Firefox/148.0", ua)
				}
			case "safari":
				if !strings.Contains(ua, "Version/26.3") || !strings.Contains(ua, "Safari/605.1.15") {
					t.Fatalf("profile=safari got UA=%q, want Version/26.3 Safari/605.1.15", ua)
				}
			default:
				t.Fatalf("unexpected effectiveProfile=%q", tr.effectiveProfile)
			}
		})
	}
}

func TestH2ChromeFingerprintIs155(t *testing.T) {
	id, profile := resolveFingerprint("chrome")
	if profile != "chrome" {
		t.Fatalf("profile = %q, want chrome", profile)
	}
	if id.Version != "155" {
		t.Fatalf("chrome HelloID version = %q, want 155", id.Version)
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		t.Fatalf("UTLSIdToSpec(HelloChrome_Auto): %v", err)
	}
	if len(spec.Extensions) < 10 {
		t.Fatalf("unexpectedly few extensions in Chrome 155 spec: %d", len(spec.Extensions))
	}
}

func parseClientHelloExtensionIDs(t *testing.T, record []byte) []uint16 {
	t.Helper()
	if len(record) < 9 || record[0] != 0x16 || record[5] != 0x01 {
		t.Fatalf("not a TLS ClientHello record (len=%d)", len(record))
	}
	// Record header (5) + Handshake header (4) = 9
	pos := 9
	// ClientVersion (2) + Random (32)
	if pos+34 > len(record) {
		t.Fatalf("truncated ClientHello header")
	}
	pos += 34
	// SessionID
	if pos+1 > len(record) {
		t.Fatalf("truncated session_id length")
	}
	sidLen := int(record[pos])
	pos += 1 + sidLen
	// CipherSuites
	if pos+2 > len(record) {
		t.Fatalf("truncated cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2 + csLen
	// CompressionMethods
	if pos+1 > len(record) {
		t.Fatalf("truncated compression_methods length")
	}
	compLen := int(record[pos])
	pos += 1 + compLen
	// Extensions
	if pos+2 > len(record) {
		t.Fatalf("truncated extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(record) {
		t.Fatalf("extensions length %d exceeds record len %d", extTotal, len(record)-pos)
	}
	var ids []uint16
	for pos+4 <= end {
		extID := binary.BigEndian.Uint16(record[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(record[pos+2 : pos+4]))
		pos += 4 + extLen
		ids = append(ids, extID)
	}
	if pos != end {
		t.Fatalf("malformed extensions framing: pos=%d end=%d", pos, end)
	}
	return ids
}

type firstWriteCaptureConn struct {
	net.Conn
	once     sync.Once
	onRecord func([]byte)
}

func (c *firstWriteCaptureConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		if c.onRecord != nil && len(p) > 0 {
			cp := make([]byte, len(p))
			copy(cp, p)
			c.onRecord(cp)
		}
	})
	return c.Conn.Write(p)
}

func TestH2FirefoxColdClientHelloUntouchedAndValidOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	secretPath := "/ff-cold-ch"
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	// Reference pure HelloFirefox_148 extension list.
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	refConn := utls.UClient(p1, &utls.Config{
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         utls.VersionTLS13,
		InsecureSkipVerify: true, // #nosec G402 -- local reference ClientHello generation only
		OmitEmptyPsk:       true,
	}, utls.HelloFirefox_148)
	if err := refConn.BuildHandshakeState(); err != nil {
		t.Fatalf("reference BuildHandshakeState: %v", err)
	}
	refRecord := make([]byte, 5+len(refConn.HandshakeState.Hello.Raw))
	refRecord[0] = 0x16
	refRecord[1] = 0x03
	refRecord[2] = 0x01
	binary.BigEndian.PutUint16(refRecord[3:5], uint16(len(refConn.HandshakeState.Hello.Raw))) // #nosec G115 -- ClientHello fits uint16
	copy(refRecord[5:], refConn.HandshakeState.Hello.Raw)
	refExts := parseClientHelloExtensionIDs(t, refRecord)

	var captureMu sync.Mutex
	var capturedRecords [][]byte
	var resumedStates []bool

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          sni,
		Path:         secretPath,
		Fingerprint:  "firefox",
		RootCAs:      rootCAs,
		DialBase: func(dctx context.Context, network, target string) (net.Conn, error) {
			raw, derr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, target)
			if derr != nil {
				return nil, derr
			}
			return &firstWriteCaptureConn{
				Conn: raw,
				onRecord: func(rec []byte) {
					captureMu.Lock()
					capturedRecords = append(capturedRecords, rec)
					captureMu.Unlock()
				},
			}, nil
		},
		onHandshake: func(didResume bool) {
			captureMu.Lock()
			resumedStates = append(resumedStates, didResume)
			captureMu.Unlock()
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

	// 1. Cold handshake
	lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	s1, o1, _, err := crypto.ClientHandshakeLink(ctx, lnk1, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	s1.ClearKeys()
	o1.ClearKeys()
	_ = lnk1.Close()

	time.Sleep(idleH2ConnGracePeriod + 150*time.Millisecond)

	// 2. Resumed handshake (must receive ticket naturally from cold handshake)
	lnk2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	s2, o2, _, err := crypto.ClientHandshakeLink(ctx, lnk2, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	s2.ClearKeys()
	o2.ClearKeys()
	_ = lnk2.Close()

	captureMu.Lock()
	defer captureMu.Unlock()
	if len(capturedRecords) != 2 || len(resumedStates) != 2 {
		t.Fatalf("capturedRecords=%d resumedStates=%d, want 2 each", len(capturedRecords), len(resumedStates))
	}
	if resumedStates[0] {
		t.Fatal("first handshake unexpectedly resumed")
	}
	if !resumedStates[1] {
		t.Fatal("second handshake did not resume with TLS 1.3 PSK")
	}

	coldExts := parseClientHelloExtensionIDs(t, capturedRecords[0])
	// Cold Firefox ClientHello must have 0x002d inserted strictly before 0x001c
	// (record_size_limit) and 0xfe0d (ECH), never at the end, and must NOT send
	// 0x0029 (pre_shared_key) without a cached ticket.
	coldPSKModes, coldRecLimit, coldECH, coldPSK := -1, -1, -1, -1
	for i, id := range coldExts {
		switch id {
		case 0x002d:
			coldPSKModes = i
		case 0x001c:
			coldRecLimit = i
		case 0xfe0d:
			coldECH = i
		case 0x0029:
			coldPSK = i
		}
	}
	if coldPSKModes < 0 {
		t.Fatalf("cold Firefox ClientHello missing 0x002d (psk_key_exchange_modes): %x", coldExts)
	}
	if coldPSKModes == len(coldExts)-1 {
		t.Fatalf("cold Firefox ClientHello placed 0x002d at the end: %x", coldExts)
	}
	if coldRecLimit < 0 || coldPSKModes >= coldRecLimit {
		t.Fatalf("cold Firefox ClientHello 0x002d index %d must be strictly before 0x001c index %d: %x", coldPSKModes, coldRecLimit, coldExts)
	}
	if coldECH >= 0 && coldPSKModes >= coldECH {
		t.Fatalf("cold Firefox ClientHello 0x002d index %d must be strictly before 0xfe0d index %d: %x", coldPSKModes, coldECH, coldExts)
	}
	if coldPSK >= 0 {
		t.Fatalf("cold Firefox ClientHello unexpectedly included 0x0029 (pre_shared_key): %x", coldExts)
	}
	// Verify remaining extension order matches HelloFirefox_148 exactly once 0x002d is removed.
	coldWithoutPSKModes := make([]uint16, 0, len(coldExts)-1)
	coldWithoutPSKModes = append(coldWithoutPSKModes, coldExts[:coldPSKModes]...)
	coldWithoutPSKModes = append(coldWithoutPSKModes, coldExts[coldPSKModes+1:]...)
	if len(coldWithoutPSKModes) != len(refExts) {
		t.Fatalf("cold Firefox ClientHello (without 0x002d) mismatch: got %x (len=%d), want %x (len=%d)", coldWithoutPSKModes, len(coldWithoutPSKModes), refExts, len(refExts))
	}
	for i := range refExts {
		if coldWithoutPSKModes[i] != refExts[i] {
			t.Fatalf("cold Firefox ClientHello (without 0x002d) ext[%d]=0x%04x, want 0x%04x (full got=%x want=%x)", i, coldWithoutPSKModes[i], refExts[i], coldWithoutPSKModes, refExts)
		}
	}

	resumedExts := parseClientHelloExtensionIDs(t, capturedRecords[1])
	idxPSKModes, idxRecLimit, idxECH, idxPSK := -1, -1, -1, -1
	for i, id := range resumedExts {
		switch id {
		case 0x002d:
			idxPSKModes = i
		case 0x001c:
			idxRecLimit = i
		case 0xfe0d:
			idxECH = i
		case 0x0029:
			idxPSK = i
		}
	}
	if idxPSKModes < 0 {
		t.Fatalf("resumed Firefox ClientHello missing 0x002d (psk_key_exchange_modes): %x", resumedExts)
	}
	if idxRecLimit >= 0 && idxPSKModes >= idxRecLimit {
		t.Fatalf("resumed Firefox ClientHello has 0x002d at index %d >= 0x001c at index %d: %x", idxPSKModes, idxRecLimit, resumedExts)
	}
	if idxECH >= 0 && idxPSKModes >= idxECH {
		t.Fatalf("resumed Firefox ClientHello has 0x002d at index %d >= 0xfe0d at index %d: %x", idxPSKModes, idxECH, resumedExts)
	}
	if idxPSK != len(resumedExts)-1 {
		t.Fatalf("resumed Firefox ClientHello 0x0029 index %d, want last (%d): %x", idxPSK, len(resumedExts)-1, resumedExts)
	}
}

func TestH2SplitH1EarlyResponseOptIn(t *testing.T) {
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

	linkCh := make(chan carrier.Link, 1)
	srv, err := NewServer(ServerConfig{
		Listen:               "127.0.0.1:0",
		Transport:            "h2c",
		Path:                 "/split",
		SplitPath:            "/split-up",
		SplitH1EarlyResponse: true,
		SrvCtx:               srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			linkCh <- lnk
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	baseURL := "http://" + ln.Addr().String()
	var pairID [crypto.GatePairIDLen]byte
	_, _ = rand.Read(pairID[:])
	getTok, err := crypto.BuildHeaderGateWithPairID(priv.PublicKey().Bytes(), psk[:], "/split", pairID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	postTok, err := crypto.BuildHeaderGateWithPairID(priv.PublicKey().Bytes(), psk[:], "/split-up", pairID, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	cli := &http.Client{}
	defer cli.CloseIdleConnections()

	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/split", nil)
	getReq.Header.Set("Cookie", gateCookieName+"="+getTok)
	getRespCh := make(chan *http.Response, 1)
	go func() {
		resp, gerr := cli.Do(getReq) //nolint:bodyclose // closed below
		if gerr == nil {
			getRespCh <- resp
		} else if resp != nil {
			_ = resp.Body.Close()
		}
	}()

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close(); _ = pr.Close() }()
	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/split-up", pr)
	postReq.Header.Set("Cookie", gateCookieName+"="+postTok)
	postRespCh := make(chan *http.Response, 1)
	go func() {
		resp, perr := cli.Do(postReq) //nolint:bodyclose // closed below
		if perr == nil {
			postRespCh <- resp
		} else if resp != nil {
			_ = resp.Body.Close()
		}
	}()

	cliInit, cliState, err := crypto.BuildClientInit(priv.PublicKey().Bytes(), psk[:], [crypto.SessionIDLen]byte{4, 5, 6}, crypto.RoleBidirectional, 1, crypto.CarrierH2Split, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	if werr := writeMessage(pw, nil, false, cliInit); werr != nil {
		t.Fatal(werr)
	}
	var getResp *http.Response
	select {
	case getResp = <-getRespCh:
	case <-time.After(3 * time.Second):
		t.Fatal("GET response timeout")
	}
	defer func() { _ = getResp.Body.Close() }()

	var srvRespBuf [crypto.ServerRespMaxLen + 32]byte
	rn, err := readMessage(getResp.Body, false, srvRespBuf[:])
	if err != nil {
		t.Fatalf("read ServerResp: %v", err)
	}
	if aerr := cliState.AcceptServerResp(srvRespBuf[:rn]); aerr != nil {
		t.Fatalf("AcceptServerResp: %v", aerr)
	}
	cliConfirm, err := cliState.BuildClientConfirm()
	if err != nil {
		t.Fatalf("BuildClientConfirm: %v", err)
	}
	if werr := writeMessage(pw, nil, false, cliConfirm); werr != nil {
		t.Fatal(werr)
	}

	var srvLink carrier.Link
	select {
	case srvLink = <-linkCh:
	case <-time.After(3 * time.Second):
		t.Fatal("server OnLink timeout")
	}

	// With SplitH1EarlyResponse: true, HTTP/1.1 POST must receive immediate 200 OK
	// while the upload body is still open.
	var postResp *http.Response
	select {
	case postResp = <-postRespCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate 200 OK on HTTP/1.1 when SplitH1EarlyResponse=true")
	}
	defer func() { _ = postResp.Body.Close() }()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", postResp.StatusCode)
	}

	// Verify upload still works in full-duplex after early 200 OK.
	msg := []byte("h1-full-duplex-payload")
	if werr := writeMessage(pw, nil, false, msg); werr != nil {
		t.Fatalf("write upload payload: %v", werr)
	}
	var got [128]byte
	gn, err := srvLink.RecvBatch(ctx, got[:])
	if err != nil || !bytes.Equal(got[:gn], msg) {
		t.Fatalf("RecvBatch: gn=%d err=%v", gn, err)
	}
	_ = pw.Close()
	_ = srvLink.Close()
}

func TestH2PreGateRejectionMatchesRandomPathKeepAlive(t *testing.T) {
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

	srv, err := NewServer(ServerConfig{
		Listen:       "127.0.0.1:0",
		Transport:    "h2c",
		Path:         "/secret-stream",
		SplitPath:    "/secret-split",
		PreGateBurst: 1,
		PreGateRate:  0.0001,
		SrvCtx:       srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return lnk.Close()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	baseURL := "http://" + ln.Addr().String()
	cli := &http.Client{}
	defer cli.CloseIdleConnections()

	doPost := func(path, contentType string) (int, bool, []byte) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader([]byte("short-probe-body")))
		if rerr != nil {
			t.Fatal(rerr)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, derr := cli.Do(req)
		if derr != nil {
			t.Fatalf("POST %s: %v", path, derr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Close, body
	}

	baseCode, baseClose, baseBody := doPost("/random-unmatched", "application/grpc")
	if baseCode != http.StatusNotFound || baseClose {
		t.Fatalf("baseline /random: code=%d close=%v, want 404 keep-alive", baseCode, baseClose)
	}

	// Exhaust PreGateBurst=1 on secret stream path, then verify 2nd & 3rd
	// throttled requests (both stream and split POST) match /random identically.
	_, _, _ = doPost("/secret-stream", "application/grpc")

	for _, tc := range []struct {
		name string
		path string
		ct   string
	}{
		{"stream_throttled", "/secret-stream", "application/grpc"},
		{"split_post_throttled", "/secret-split", "application/octet-stream"},
	} {
		code, closed, body := doPost(tc.path, tc.ct)
		if code != baseCode || closed != baseClose || !bytes.Equal(body, baseBody) {
			t.Fatalf("%s oracle mismatch: code=%d (want %d) close=%v (want %v) bodyLen=%d (want %d)",
				tc.name, code, baseCode, closed, baseClose, len(body), len(baseBody))
		}
	}
}

func TestH2PreGateIPv6Slash64AndLRUEviction(t *testing.T) {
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
	srv, err := NewServer(ServerConfig{
		Listen:       "127.0.0.1:0",
		Transport:    "h2c",
		Path:         "/test",
		PreGateBurst: 2,
		PreGateRate:  0.0001,
		SrvCtx:       srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			return link.Close()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. IPv6 /64 aggregation: distinct /128 addresses in the same /64 share one bucket.
	if !srv.allowPreGate(&http.Request{RemoteAddr: "[2001:db8:abcd:1234::1]:10001"}) {
		t.Fatal("first IPv6 request in /64 rejected")
	}
	if !srv.allowPreGate(&http.Request{RemoteAddr: "[2001:db8:abcd:1234::2]:10002"}) {
		t.Fatal("second IPv6 request in /64 rejected")
	}
	if srv.allowPreGate(&http.Request{RemoteAddr: "[2001:db8:abcd:1234::3]:10003"}) {
		t.Fatal("third IPv6 request in same /64 should be throttled by /64 aggregation")
	}
	if !srv.allowPreGate(&http.Request{RemoteAddr: "[2001:db8:abcd:9999::1]:10004"}) {
		t.Fatal("different IPv6 /64 prefix should not be throttled")
	}

	// 2. LRU eviction at capacity: flooding with maxPreGateBuckets fresh IPs must
	// not globally lock out a new legitimate IP.
	for i := 0; i < maxPreGateBuckets+5; i++ {
		addr := fmt.Sprintf("198.51.%d.%d:44321", (i/256)%256, i%256)
		if !srv.allowPreGate(&http.Request{RemoteAddr: addr}) {
			t.Fatalf("fresh IP %s rejected at i=%d (global lockout instead of LRU eviction)", addr, i)
		}
	}
	srv.preGateMu.Lock()
	gotLen := len(srv.preGateMap)
	srv.preGateMu.Unlock()
	if gotLen > maxPreGateBuckets {
		t.Fatalf("preGateMap len = %d, exceeds maxPreGateBuckets %d", gotLen, maxPreGateBuckets)
	}
}

func TestH2ExtractClientIPTrustsXRealIPOnlyUnixOrOptIn(t *testing.T) {
	newSrv := func(listen string, trust bool) *Server {
		priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		var psk [crypto.PSKLen]byte
		_, _ = rand.Read(psk[:])
		srvCtx, _ := crypto.NewServerContext(priv.Bytes(), psk[:])
		s, err := NewServer(ServerConfig{
			Listen:            listen,
			Transport:         "h2c",
			Path:              "/test",
			TrustProxyHeaders: trust,
			SrvCtx:            srvCtx,
			OnLink: func(link carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
				return link.Close()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	reqTCP := &http.Request{
		RemoteAddr: "127.0.0.1:54321",
		Header:     http.Header{"X-Real-Ip": []string{"198.51.100.42"}},
	}
	srvTCPDefault := newSrv("127.0.0.1:0", false)
	if got := srvTCPDefault.extractClientIP(reqTCP); got != "127.0.0.1" {
		t.Fatalf("TCP default extractClientIP = %q, want 127.0.0.1 (must not trust X-Real-IP)", got)
	}

	srvTCPTrusted := newSrv("127.0.0.1:0", true)
	if got := srvTCPTrusted.extractClientIP(reqTCP); got != "198.51.100.42" {
		t.Fatalf("TCP TrustProxyHeaders=true extractClientIP = %q, want 198.51.100.42", got)
	}

	reqUnix := &http.Request{
		RemoteAddr: "@",
		Header:     http.Header{"X-Real-Ip": []string{"198.51.100.77"}},
	}
	srvUnix := newSrv("unix:/tmp/xwall-unit.sock", false)
	if got := srvUnix.extractClientIP(reqUnix); got != "198.51.100.77" {
		t.Fatalf("unix listener extractClientIP = %q, want 198.51.100.77", got)
	}
}

func TestH2SplitSameConnSlotAccountingAndUpConnHeartbeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Part 1: split + sameConn consumes 2 HTTP/2 stream slots (GET + POST).
	// With H2Streams=2, 2 split links MUST open 2 distinct TCP connections.
	t.Run("sameConn_slot_accounting", func(t *testing.T) {
		secretPath := "/split-slots"
		addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
		defer func() {
			_ = srv.Close()
			_ = registry.Close()
		}()

		var dialCount atomic.Int32
		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   addr,
			ServerPubKey: pub,
			PSK:          psk,
			SNI:          sni,
			Path:         secretPath,
			SplitMode:    true,
			H2Streams:    2,
			RootCAs:      rootCAs,
			DialBase: func(dctx context.Context, network, targetAddr string) (net.Conn, error) {
				dialCount.Add(1)
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, targetAddr)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lnk1.Close() }()

		lnk2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lnk2.Close() }()

		if got := dialCount.Load(); got != 2 {
			t.Fatalf("split sameConn H2Streams=2 dialCount = %d, want 2 (each split link uses 2 H2 streams)", got)
		}
	})

	// Part 2: dual-host split (!sameConn) updates upConn.lastRecvNs on POST heartbeat bytes.
	t.Run("dual_host_upConn_heartbeat_updates_lastRecvNs", func(t *testing.T) {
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
		linkCh := make(chan carrier.Link, 1)
		srv, err := NewServer(ServerConfig{
			Listen:    "127.0.0.1:0",
			Transport: "h2c",
			Path:      "/split-hb",
			SplitPath: "/split-hb-up",
			SrvCtx:    srvCtx,
			OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
				linkCh <- lnk
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv.splitHeartbeatInterval = 40 * time.Millisecond
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.ServeListener(ctx, ln) }()
		defer func() { _ = srv.Close() }()

		// Use different host string ("localhost:port" vs "127.0.0.1:port") so sameConn == false.
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   "127.0.0.1:" + port,
			DownlinkAddr: "localhost:" + port,
			ServerPubKey: priv.PublicKey().Bytes(),
			PSK:          psk[:],
			SNI:          "localhost",
			Path:         "/split-hb",
			SplitPath:    "/split-hb-up",
			SplitMode:    true,
			PlainHTTP2:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lnk.Close() }()

		sid, err := crypto.GenerateSessionID()
		if err != nil {
			t.Fatal(err)
		}
		sealer, opener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
		if err != nil {
			t.Fatal(err)
		}
		defer sealer.ClearKeys()
		defer opener.ClearKeys()

		select {
		case srvLnk := <-linkCh:
			defer func() { _ = srvLnk.Close() }()
		case <-time.After(3 * time.Second):
			t.Fatal("server OnLink timeout")
		}

		sl := lnk.(*clientSplitLink)
		if sl.sameConn {
			t.Fatal("expected sameConn == false for dual-host split")
		}
		deadline := time.Now().Add(2 * time.Second)
		for sl.upConn.lastRecvNs.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if sl.upConn.lastRecvNs.Load() == 0 {
			t.Fatal("expected upConn.lastRecvNs to be updated when POST heartbeat bytes arrive")
		}
	})
}

func TestH2CookiePaddingVariableLengthAndGateAccepts(t *testing.T) {
	lengths := make(map[int]struct{})
	for i := 0; i < 32; i++ {
		hdr := buildGateCookieHeader(strings.Repeat("a", 96))
		req := &http.Request{Header: http.Header{"Cookie": []string{hdr}}}
		got := extractCookieToken(req)
		if got != strings.Repeat("a", 96) {
			t.Fatalf("extractCookieToken = %q, want 96 'a's", got)
		}
		padCookie, err := req.Cookie(gatePadCookieName)
		if err != nil {
			t.Fatalf("missing padding cookie %q in %q: %v", gatePadCookieName, hdr, err)
		}
		if len(padCookie.Value) < gatePadMinChars || len(padCookie.Value) > gatePadMaxChars {
			t.Fatalf("padding cookie len = %d, want [%d, %d]", len(padCookie.Value), gatePadMinChars, gatePadMaxChars)
		}
		lengths[len(hdr)] = struct{}{}
	}
	if len(lengths) < 5 {
		t.Fatalf("expected variable Cookie header lengths across 32 samples, got only %d distinct lengths", len(lengths))
	}
}

func TestH2TLSCertSHA256Pinning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sni := "pin.example.invalid"
	certPath, keyPath, _ := generateTestCertFiles(t, sni)
	certPair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(certPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leafSum := sha256.Sum256(leaf.Raw)
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	wrongSum := leafSum
	wrongSum[0] ^= 0xff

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
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) { _ = st.Close() },
	})
	defer func() { _ = registry.Close() }()

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		Path:      "/pin-test",
		TLSCert:   certPath,
		TLSKey:    keyPath,
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, peer *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
			return registry.AttachLink(lnk, s, o, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	dialWithPin := func(pinHex string) error {
		// Deliberately omit RootCAs and keep InsecureSkipVerify=false to verify
		// tls_cert_sha256 safely authenticates self-signed certs by itself.
		tr, terr := NewClientTransport(ClientConfig{
			ServerAddr:    ln.Addr().String(),
			ServerPubKey:  priv.PublicKey().Bytes(),
			PSK:           psk[:],
			SNI:           sni,
			Path:          "/pin-test",
			TLSCertSHA256: pinHex,
		})
		if terr != nil {
			return terr
		}
		defer func() { _ = tr.Close() }()
		lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if derr != nil {
			return derr
		}
		_ = lnk.Close()
		return nil
	}

	if err := dialWithPin(hex.EncodeToString(leafSum[:])); err != nil {
		t.Fatalf("leaf SHA-256 pin failed: %v", err)
	}
	if err := dialWithPin(strings.ToUpper(hex.EncodeToString(spkiSum[:]))); err != nil {
		t.Fatalf("SPKI SHA-256 pin failed: %v", err)
	}
	if err := dialWithPin(hex.EncodeToString(wrongSum[:])); err == nil {
		t.Fatal("expected mismatched tls_cert_sha256 pin to be rejected")
	}
}

func TestH2DualHostSplitSeparateSNIAndCertPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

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

	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/dual-down",
		SplitPath: "/dual-up",
		SrvCtx:    srvCtx,
		OnLink: func(lnk carrier.Link, _ *crypto.PeerInfo, _ *crypto.Sealer, _ *crypto.Opener) error {
			<-ctx.Done()
			_ = lnk.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	loadCertAndPin := func(sni string) (tls.Certificate, string) {
		certPath, keyPath, _ := generateTestCertFiles(t, sni)
		cert, lerr := tls.LoadX509KeyPair(certPath, keyPath)
		if lerr != nil {
			t.Fatal(lerr)
		}
		sum := sha256.Sum256(cert.Certificate[0])
		return cert, hex.EncodeToString(sum[:])
	}

	upCert, upPin := loadCertAndPin("up.example.com")
	dlCert, dlPin := loadCertAndPin("dl.example.com")

	var obsMu sync.Mutex
	var upSNI, upHost, dlSNI, dlHost string

	startTLSFrontend := func(cert tls.Certificate, onReq func(sni, host string)) (string, func()) {
		var protos http.Protocols
		protos.SetHTTP2(true)
		httpSrv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sni := ""
				if r.TLS != nil {
					sni = r.TLS.ServerName
				}
				onReq(sni, r.Host)
				srv.ServeHTTP(w, r)
			}),
			ReadHeaderTimeout: 5 * time.Second,
			Protocols:         &protos,
			TLSConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				NextProtos:   []string{"h2"},
				Certificates: []tls.Certificate{cert},
			},
		}
		ln, lerr := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		go func() { _ = httpSrv.ServeTLS(ln, "", "") }()
		return ln.Addr().String(), func() { _ = httpSrv.Close() }
	}

	upAddr, closeUp := startTLSFrontend(upCert, func(sni, host string) {
		obsMu.Lock()
		upSNI, upHost = sni, host
		obsMu.Unlock()
	})
	defer closeUp()

	dlAddr, closeDL := startTLSFrontend(dlCert, func(sni, host string) {
		obsMu.Lock()
		dlSNI, dlHost = sni, host
		obsMu.Unlock()
	})
	defer closeDL()

	// 1. Valid separate SNI and cert pins for uplink and downlink succeed.
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:            upAddr,
		DownlinkAddr:          dlAddr,
		ServerPubKey:          priv.PublicKey().Bytes(),
		PSK:                   psk[:],
		SNI:                   "up.example.com",
		DownlinkSNI:           "dl.example.com",
		Path:                  "/dual-down",
		SplitPath:             "/dual-up",
		SplitMode:             true,
		TLSCertSHA256:         upPin,
		DownlinkTLSCertSHA256: dlPin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("dual-host split DialLink: %v", err)
	}
	s, o, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		_ = lnk.Close()
		t.Fatalf("dual-host split ClientHandshakeLink: %v", err)
	}
	s.ClearKeys()
	o.ClearKeys()
	_ = lnk.Close()

	obsMu.Lock()
	gotUpSNI, gotUpHost, gotDLSNI, gotDLHost := upSNI, upHost, dlSNI, dlHost
	obsMu.Unlock()
	if gotUpSNI != "up.example.com" || gotUpHost != "up.example.com" {
		t.Fatalf("uplink observed sni=%q host=%q, want up.example.com", gotUpSNI, gotUpHost)
	}
	if gotDLSNI != "dl.example.com" || gotDLHost != "dl.example.com" {
		t.Fatalf("downlink observed sni=%q host=%q, want dl.example.com", gotDLSNI, gotDLHost)
	}

	// 2. Wrong downlink cert pin is rejected even when uplink cert pin is valid.
	badTr, err := NewClientTransport(ClientConfig{
		ServerAddr:            upAddr,
		DownlinkAddr:          dlAddr,
		ServerPubKey:          priv.PublicKey().Bytes(),
		PSK:                   psk[:],
		SNI:                   "up.example.com",
		DownlinkSNI:           "dl.example.com",
		Path:                  "/dual-down",
		SplitPath:             "/dual-up",
		SplitMode:             true,
		TLSCertSHA256:         upPin,
		DownlinkTLSCertSHA256: upPin, // wrong pin for downlink cert
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badTr.Close() }()
	if _, err := badTr.DialLink(ctx, carrier.DirectionBidirectional); err == nil {
		t.Fatal("expected dual-host split DialLink with wrong downlink cert pin to fail")
	}
}

type wrappedNetConn struct {
	net.Conn
}

func (w *wrappedNetConn) NetConn() net.Conn { return w.Conn }

func TestH2M1M3M4M5M6Fixes(t *testing.T) {
	t.Run("M1_StandaloneTLSNoNginxServerHeader", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		addr, sni, _, _, rootCAs, reg, srv := startH2TestServer(ctx, t, "/m1-secret")
		defer func() {
			_ = srv.Close()
			_ = reg.Close()
		}()
		cli := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
					RootCAs:    rootCAs,
					ServerName: sni,
				},
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/does-not-exist", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", resp.StatusCode)
		}
		if got := resp.Header.Get("Server"); got != "" {
			t.Fatalf("standalone TLS 404 Server header = %q, want empty", got)
		}
	})

	t.Run("M6_DecoyRootMethodNotAllowed", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("hello"), 0600); err != nil {
			t.Fatal(err)
		}
		h, closeFn, err := buildDecoyHandler(dir, "", false, false)
		if err != nil {
			t.Fatal(err)
		}
		if closeFn != nil {
			defer closeFn()
		}
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(context.Background(), method, "/index.html", nil)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s /index.html status = %d, want 405", method, rec.Code)
			}
		}
		// Missing file on POST still returns 404.
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/missing.txt", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST /missing.txt status = %d, want 404", rec.Code)
		}
	})

	t.Run("M3_StreamUsesGRPCUAAndSplitUsesFetchHeaders", func(t *testing.T) {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		psk := make([]byte, crypto.PSKLen)
		_, _ = rand.Read(psk)

		captureHeaders := func(split bool) http.Header {
			var got http.Header
			var mu sync.Mutex
			done := make(chan struct{}, 1)
			var protos http.Protocols
			protos.SetUnencryptedHTTP2(true)
			httpSrv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					if got == nil {
						got = r.Header.Clone()
					}
					mu.Unlock()
					select {
					case done <- struct{}{}:
					default:
					}
					w.WriteHeader(http.StatusNotFound)
				}),
				Protocols:         &protos,
				ReadHeaderTimeout: 5 * time.Second,
			}
			ln, lerr := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatal(lerr)
			}
			defer func() { _ = httpSrv.Close() }()
			go func() { _ = httpSrv.Serve(ln) }()

			tr, terr := NewClientTransport(ClientConfig{
				ServerAddr:   ln.Addr().String(),
				ServerPubKey: priv.PublicKey().Bytes(),
				PSK:          psk,
				SNI:          "localhost",
				Path:         "/hdr-check",
				SplitMode:    split,
				Fingerprint:  "chrome",
				PlainHTTP2:   true,
			})
			if terr != nil {
				t.Fatal(terr)
			}
			defer func() { _ = tr.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
			if derr != nil {
				t.Fatal(derr)
			}
			_ = lnk.SendBatch(ctx, []byte("probe"))
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("timed out waiting for request")
			}
			_ = lnk.Close()
			mu.Lock()
			defer mu.Unlock()
			return got
		}

		streamHdr := captureHeaders(false)
		if ua := streamHdr.Get("User-Agent"); !strings.HasPrefix(ua, "grpc-") {
			t.Fatalf("stream mode User-Agent = %q, want grpc-* prefix", ua)
		}

		splitHdr := captureHeaders(true)
		if ua := splitHdr.Get("User-Agent"); !strings.Contains(ua, "Chrome/155.0.0.0") {
			t.Fatalf("split mode User-Agent = %q, want Chrome/155.0.0.0", ua)
		}
		if got := splitHdr.Get("Accept-Language"); got != "en-US,en;q=0.9" {
			t.Fatalf("split mode Accept-Language = %q, want en-US,en;q=0.9", got)
		}
		if got := splitHdr.Get("Sec-Fetch-Mode"); got != "cors" {
			t.Fatalf("split mode Sec-Fetch-Mode = %q, want cors", got)
		}
		if got := splitHdr.Get("Sec-Fetch-Site"); got != "same-origin" {
			t.Fatalf("split mode Sec-Fetch-Site = %q, want same-origin", got)
		}
		if got := splitHdr.Get("Sec-Fetch-Dest"); got != "empty" {
			t.Fatalf("split mode Sec-Fetch-Dest = %q, want empty", got)
		}
	})

	t.Run("M4_ServeDecoyClearsTransferEncoding", func(t *testing.T) {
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
		srv, err := NewServer(ServerConfig{
			Listen: "127.0.0.1:0",
			Path:   "/m4-secret",
			SrvCtx: srvCtx,
			OnLink: func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		var seenTE []string
		var seenTEHdr string
		srv.decoy = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenTE = append([]string(nil), r.TransferEncoding...)
			seenTEHdr = r.Header.Get("Transfer-Encoding")
			w.WriteHeader(http.StatusNotFound)
		})
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/m4-other", strings.NewReader("abc"))
		req.TransferEncoding = []string{"chunked"}
		req.Header.Set("Transfer-Encoding", "chunked")
		rec := httptest.NewRecorder()
		srv.serveDecoyNoBodyDrain(rec, req, true)
		if len(seenTE) != 0 || seenTEHdr != "" {
			t.Fatalf("decoy request still has TransferEncoding=%v header=%q", seenTE, seenTEHdr)
		}
	})

	t.Run("M5_UnwrapWrappedNetConnAppliesSockopt", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, aerr := ln.Accept()
			if aerr == nil {
				_ = c.Close()
			}
		}()
		raw, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = raw.Close()
			<-done
		}()
		wrapped := &wrappedNetConn{Conn: &wrappedNetConn{Conn: raw}}
		if err := applyCarrierSocketOptions(wrapped); err != nil {
			t.Fatalf("applyCarrierSocketOptions(wrapped) failed: %v", err)
		}
		tcp, _ := unwrapCarrierConn(wrapped)
		if tcp == nil {
			t.Fatal("unwrapCarrierConn did not unwrap *net.TCPConn through nested NetConn()")
		}
	})
}

func TestH2IncompletePOSTNoTimingOracle(t *testing.T) {
	srv := newMinimalTestH2Server(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	// Large incomplete POST (Content-Length: 100000, partial body) on the secret
	// path must abort immediately without waiting on a 15ms body-drain timer.
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	reqRaw := "POST /secret HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100000\r\n\r\npartial-body"
	start := time.Now()
	if _, werr := io.WriteString(conn, reqRaw); werr != nil {
		t.Fatal(werr)
	}
	rawResp, rerr := io.ReadAll(conn)
	elapsed := time.Since(start)
	if rerr != nil {
		t.Fatalf("read response: %v", rerr)
	}
	if !bytes.Contains(rawResp, []byte("404 Not Found")) {
		t.Fatalf("expected 404 Not Found, got:\n%s", string(rawResp))
	}
	if elapsed >= 10*time.Millisecond {
		t.Fatalf("incomplete POST took %v, expected < 10ms (no drain timing oracle)", elapsed)
	}
}
