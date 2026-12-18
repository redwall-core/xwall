package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestH2PacketUpHTTP11ReverseProxyNoDataAfterEndStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Capture stdlib log output where x/net/http2 logs "protocol error: received DATA after END_STREAM".
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	origOut := log.Writer()
	log.SetOutput(&syncWriter{mu: &logMu, w: &logBuf})
	defer log.SetOutput(origOut)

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

	const totalBytes = 2 << 20
	src := make([]byte, totalBytes)
	_, _ = rand.Read(src)
	wantHash := sha256.Sum256(src)
	gotHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 1)

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/proxy/down",
		SplitPath:      "/proxy/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			if link.Capabilities().NativeKeepalive {
				srvErrCh <- errors.New("expected packet-up server link NativeKeepalive == false")
				return nil
			}
			go func() {
				defer sealer.ClearKeys()
				defer opener.ClearKeys()
				defer func() { _ = link.Close() }()
				h := sha256.New()
				raw := make([]byte, maxCarrierMessageBytes)
				plain := make([]byte, maxCarrierMessageBytes)
				got := 0
				for got < totalBytes {
					n, rerr := link.RecvBatch(ctx, raw)
					if rerr != nil {
						srvErrCh <- rerr
						return
					}
					frames, _, oerr := crypto.OpenEnvelope(opener, raw[:n], plain)
					if oerr != nil {
						srvErrCh <- oerr
						return
					}
					_, _ = h.Write(frames)
					got += len(frames)
				}
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				gotHashCh <- sum
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = srv.Close() }()

	// Front-end h2c reverse proxy forwarding over HTTP/1.1 with FlushInterval=-1
	// (imitating nginx proxy_http_version 1.1 + proxy_buffering off).
	u, err := url.Parse("http://" + backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	h1Transport := &http.Transport{
		ForceAttemptHTTP2: false,
		MaxIdleConns:      16,
	}
	defer h1Transport.CloseIdleConnections()

	var postCount atomic.Int64
	var non204 atomic.Int64
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
		},
		Transport:     h1Transport,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			if resp.Request.Method == http.MethodPost {
				postCount.Add(1)
				if resp.StatusCode != http.StatusNoContent {
					non204.Add(1)
				}
			}
			return nil
		},
	}

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	proxySrv := &http.Server{
		Handler:           rp,
		ReadHeaderTimeout: 5 * time.Second,
		Protocols:         &protos,
	}
	proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer func() { _ = proxySrv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          proxyLn.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "proxy.example.com",
		Path:                "/proxy/down",
		SplitPath:           "/proxy/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    64 << 10,
		PacketUpConcurrency: 4,
		PlainHTTP2:          true,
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
	if lnk.Capabilities().NativeKeepalive {
		t.Fatal("expected packet-up client link NativeKeepalive == false")
	}

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	envBuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(envBuf)
	for off := 0; off < len(src); off += 16000 {
		end := min(off+16000, len(src))
		sealed, serr := crypto.SealEnvelope(cliSealer, src[off:end], false, lnk.Capabilities().MaxBatchBytes, envBuf[:])
		if serr != nil {
			t.Fatal(serr)
		}
		if serr := lnk.SendBatch(ctx, sealed); serr != nil {
			t.Fatalf("SendBatch at %d: %v", off, serr)
		}
	}

	select {
	case err := <-srvErrCh:
		t.Fatalf("server error: %v", err)
	case got := <-gotHashCh:
		if got != wantHash {
			t.Fatal("SHA-256 mismatch")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server hash")
	}

	if postCount.Load() < 20 {
		t.Fatalf("expected >= 20 POSTs, got %d", postCount.Load())
	}
	if non204.Load() != 0 {
		t.Fatalf("expected all packet-up POST responses to be 204 No Content, got %d non-204", non204.Load())
	}

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if strings.Contains(logged, "DATA after END_STREAM") || strings.Contains(logged, "protocol error") {
		t.Fatalf("unexpected HTTP/2 protocol error in logs:\n%s", logged)
	}
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func TestH2Default404BehindProxyVsStandaloneTLS(t *testing.T) {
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

	// 1. h2c (behind reverse proxy, TLSCert == "") -> exact 146 B nginx server_tokens off 404.
	h2cSrv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/secret",
		SplitPath: "/secret",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
			s.ClearKeys()
			o.ClearKeys()
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	lnH2C, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2cSrv.ServeListener(ctx, lnH2C) }()
	defer func() { _ = h2cSrv.Close() }()

	hc := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+lnH2C.Addr().String()+"/secret", strings.NewReader("probe"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "_sid=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyH2C, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("h2c status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/html" {
		t.Fatalf("h2c Content-Type = %q, want %q", ct, "text/html")
	}
	if srvHdr := resp.Header.Get("Server"); srvHdr != "" {
		t.Fatalf("h2c Server header = %q, want empty", srvHdr)
	}
	if len(bodyH2C) != 146 || string(bodyH2C) != default404NginxHTML {
		t.Fatalf("h2c 404 body len=%d got=%q want=%q", len(bodyH2C), string(bodyH2C), default404NginxHTML)
	}

	// 2. Standalone TLS (TLSCert != "") -> neutral 112 B 404 without "nginx".
	sni := "standalone.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	tlsSrv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		TLSCert:   certPath,
		TLSKey:    keyPath,
		Path:      "/secret",
		SplitPath: "/secret",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
			s.ClearKeys()
			o.ClearKeys()
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	lnTLS, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tlsSrv.ServeListener(ctx, lnTLS) }()
	defer func() { _ = tlsSrv.Close() }()

	tlsHC := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName: sni,
				RootCAs:    rootCAs,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
	defer tlsHC.CloseIdleConnections()

	reqTLS, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+lnTLS.Addr().String()+"/secret", strings.NewReader("probe"))
	if err != nil {
		t.Fatal(err)
	}
	reqTLS.Host = sni
	reqTLS.Header.Set("Cookie", "_sid=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	respTLS, err := tlsHC.Do(reqTLS)
	if err != nil {
		t.Fatal(err)
	}
	bodyTLS, _ := io.ReadAll(respTLS.Body)
	_ = respTLS.Body.Close()

	if respTLS.StatusCode != http.StatusNotFound {
		t.Fatalf("tls status = %d, want 404", respTLS.StatusCode)
	}
	if ct := respTLS.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("tls Content-Type = %q, want %q", ct, "text/html; charset=utf-8")
	}
	if strings.Contains(strings.ToLower(string(bodyTLS)), "nginx") {
		t.Fatalf("standalone TLS 404 unexpectedly mentions nginx: %q", string(bodyTLS))
	}
	if len(bodyTLS) != 112 || string(bodyTLS) != default404HTML {
		t.Fatalf("tls 404 body len=%d got=%q want=%q", len(bodyTLS), string(bodyTLS), default404HTML)
	}
}

type blackholeConn struct {
	net.Conn
	blackholed *atomic.Bool
	blockCh    chan struct{}
	closeOnce  sync.Once
}

func (b *blackholeConn) Read(p []byte) (int, error) {
	if b.blackholed.Load() {
		<-b.blockCh
		return 0, net.ErrClosed
	}
	return b.Conn.Read(p)
}

func (b *blackholeConn) Write(p []byte) (int, error) {
	if b.blackholed.Load() {
		<-b.blockCh
		return 0, net.ErrClosed
	}
	return b.Conn.Write(p)
}

func (b *blackholeConn) Close() error {
	b.closeOnce.Do(func() { close(b.blockCh) })
	return b.Conn.Close()
}

func TestH2PacketUpCloseOnBlackholedTCPDoesNotDeadlock(t *testing.T) {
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
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/bh/down",
		SplitPath:      "/bh/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				defer sealer.ClearKeys()
				defer opener.ClearKeys()
				defer func() { _ = link.Close() }()
				buf := make([]byte, maxCarrierMessageBytes)
				for {
					if _, rerr := link.RecvBatch(ctx, buf); rerr != nil {
						return
					}
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	var blackholed atomic.Bool
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          ln.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "bh.example.com",
		Path:                "/bh/down",
		SplitPath:           "/bh/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    64 << 10,
		PacketUpConcurrency: 4,
		PlainHTTP2:          true,
		DialBase: func(dctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			c, derr := d.DialContext(dctx, network, addr)
			if derr != nil {
				return nil, derr
			}
			return &blackholeConn{
				Conn:       c,
				blackholed: &blackholed,
				blockCh:    make(chan struct{}),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	// Freeze TCP completely WITHOUT calling MarkBroken().
	blackholed.Store(true)

	// Queue several batches so all POST workers enter RoundTrip and block on frozen TCP.
	payload := bytes.Repeat([]byte("A"), 16000)
	for i := 0; i < 8; i++ {
		_ = lnk.SendBatch(ctx, payload)
	}
	time.Sleep(40 * time.Millisecond)

	// Close() MUST NOT deadlock and MUST complete in < 1s (500ms drain + 300ms worker force-close).
	t0 := time.Now()
	closeDone := make(chan struct{})
	go func() {
		_ = lnk.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
		elapsed := time.Since(t0)
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("Close() on blackholed TCP took %v, want < 1.2s", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close() deadlocked on blackholed TCP")
	}

	// Verify goroutines settle back to baseline.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after blackholed Close: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestH2PacketUpRetries502PreservesSeqAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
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

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { _ = st.Close() }()
				_, _ = io.Copy(st, st)
			}()
		},
		AcceptUDP: func(flow *mux.UDPFlow) {
			go func() {
				defer func() { _ = flow.Close() }()
				for {
					pkt, ok := flow.Recv(ctx)
					if !ok {
						return
					}
					tgt, terr := pkt.DecodeTarget()
					data := append([]byte(nil), pkt.Payload()...)
					pkt.Release()
					if terr != nil {
						continue
					}
					if serr := flow.SendTo(tgt, data); serr != nil {
						return
					}
				}
			}()
		},
	})
	defer func() { _ = reg.Close() }()

	var linkAccepts atomic.Int64
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/r502/down",
		SplitPath:      "/r502/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			linkAccepts.Add(1)
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = srv.Close() }()

	// Reverse proxy that injects HTTP 502 on every 10th chunk POST (never on seq=0).
	u, _ := url.Parse("http://" + backendLn.Addr().String())
	h1Tr := &http.Transport{ForceAttemptHTTP2: false, MaxIdleConns: 16}
	defer h1Tr.CloseIdleConnections()
	rp := &httputil.ReverseProxy{
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(u) },
		Transport:     h1Tr,
		FlushInterval: -1,
	}

	var chunkPosts atomic.Int64
	var injected502 atomic.Int64
	var seenMu sync.Mutex
	seenTok := make(map[string]bool)
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if c, cerr := r.Cookie(gateCookieName); cerr == nil && len(c.Value) == crypto.PacketUpTokenEncodedLen {
				seenMu.Lock()
				alreadySeen := seenTok[c.Value]
				seenTok[c.Value] = true
				seenMu.Unlock()
				if !alreadySeen {
					n := chunkPosts.Add(1)
					if n%10 == 0 {
						_, _ = io.Copy(io.Discard, r.Body)
						injected502.Add(1)
						w.Header().Set("Content-Length", "0")
						w.WriteHeader(http.StatusBadGateway)
						return
					}
				}
			}
		}
		rp.ServeHTTP(w, r)
	})
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	proxySrv := &http.Server{Handler: proxyHandler, ReadHeaderTimeout: 5 * time.Second, Protocols: &protos}
	proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer func() { _ = proxySrv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          proxyLn.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "r502.example.com",
		Path:                "/r502/down",
		SplitPath:           "/r502/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    64 << 10,
		PacketUpConcurrency: 2,
		PlainHTTP2:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := priv.PublicKey().Bytes()
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pubBytes, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			return lnk, sealer, opener, rtt, nil
		},
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	// 1. Echo 2 MiB TCP stream (generates > 30 chunk POSTs -> triggers multiple 502 retries).
	const tcpBytes = 2 << 20
	tcpData := make([]byte, tcpBytes)
	_, _ = rand.Read(tcpData)
	wantHash := sha256.Sum256(tcpData)

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := st.Write(tcpData)
		_ = st.CloseWrite()
		writeErrCh <- werr
	}()
	echoed, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil {
		t.Fatalf("TCP ReadAll: %v", err)
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("TCP Write: %v", werr)
	}
	if sha256.Sum256(echoed) != wantHash {
		t.Fatal("TCP SHA-256 mismatch after 502 retries")
	}

	// 2. Echo 30/30 UDP datagrams over the SAME link.
	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()
	tgt := mux.Target{AddrType: 0x01, Host: "8.8.8.8", Port: 53}
	for i := 0; i < 30; i++ {
		msg := fmt.Sprintf("udp-pkt-%02d", i)
		if err := flow.SendTo(tgt, []byte(msg)); err != nil {
			t.Fatalf("UDP SendTo %d: %v", i, err)
		}
		rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
		pkt, ok := flow.Recv(rctx)
		rcancel()
		if !ok {
			t.Fatalf("UDP Recv %d failed", i)
		}
		got := string(pkt.Payload())
		pkt.Release()
		if got != msg {
			t.Fatalf("UDP[%d] = %q, want %q", i, got, msg)
		}
	}

	if injected502.Load() == 0 {
		t.Fatalf("expected injected502 > 0, got 0 (chunkPosts=%d)", chunkPosts.Load())
	}
	if linkAccepts.Load() != 1 {
		t.Fatalf("expected link to survive 502 retries without redial, got linkAccepts=%d", linkAccepts.Load())
	}
}

func TestH2PacketUpUpConnGOAWAYRolloverKeepsLinkAlive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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

	const totalBytes = 1 << 20
	src := make([]byte, totalBytes)
	_, _ = rand.Read(src)
	wantHash := sha256.Sum256(src)
	gotHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 1)
	var linkAccepts atomic.Int64

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/goaway/down",
		SplitPath:      "/goaway/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			linkAccepts.Add(1)
			go func() {
				defer sealer.ClearKeys()
				defer opener.ClearKeys()
				defer func() { _ = link.Close() }()
				h := sha256.New()
				raw := make([]byte, maxCarrierMessageBytes)
				plain := make([]byte, maxCarrierMessageBytes)
				got := 0
				for got < totalBytes {
					n, rerr := link.RecvBatch(ctx, raw)
					if rerr != nil {
						srvErrCh <- rerr
						return
					}
					frames, _, oerr := crypto.OpenEnvelope(opener, raw[:n], plain)
					if oerr != nil {
						srvErrCh <- oerr
						return
					}
					_, _ = h.Write(frames)
					got += len(frames)
				}
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				gotHashCh <- sum
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = srv.Close() }()

	// Front-end h2c proxy that triggers graceful Shutdown (sends HTTP/2 GOAWAY)
	// on the first frontend server after 5 chunk POSTs while a second listener
	// or same listener serves new connections. Simplest deterministic way:
	// use http.Server.SetKeepAlivesEnabled or Graceful Shutdown on a per-conn
	// proxy, OR trigger GOAWAY via ConnContext + Shutdown on first server while
	// DialBase routes subsequent dials to a second healthy h2c proxy!
	u, _ := url.Parse("http://" + backendLn.Addr().String())
	h1Tr := &http.Transport{ForceAttemptHTTP2: false, MaxIdleConns: 16}
	defer h1Tr.CloseIdleConnections()
	rp := &httputil.ReverseProxy{
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(u) },
		Transport:     h1Tr,
		FlushInterval: -1,
	}

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)

	// Proxy 2: healthy rollover target.
	proxy2Ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy2Srv := &http.Server{Handler: rp, ReadHeaderTimeout: 5 * time.Second, Protocols: &protos}
	go func() { _ = proxy2Srv.Serve(proxy2Ln) }()
	defer func() { _ = proxy2Srv.Close() }()

	// Proxy 1: sends GOAWAY after 5 POSTs!
	proxy1Ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var proxy1Posts atomic.Int64
	var goAwayOnce sync.Once
	var proxy1Srv *http.Server
	proxy1Srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Protocols:         &protos,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				if proxy1Posts.Add(1) == 5 {
					goAwayOnce.Do(func() {
						go func() {
							sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
							defer scancel()
							_ = proxy1Srv.Shutdown(sctx)
						}()
					})
				}
			}
			rp.ServeHTTP(w, r)
		}),
	}
	go func() { _ = proxy1Srv.Serve(proxy1Ln) }()
	defer func() { _ = proxy1Srv.Close() }()

	var dialCount atomic.Int64
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          proxy1Ln.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "goaway.example.com",
		Path:                "/goaway/down",
		SplitPath:           "/goaway/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    64 << 10,
		PacketUpConcurrency: 2,
		PlainHTTP2:          true,
		DialBase: func(dctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			if dialCount.Add(1) == 1 {
				return d.DialContext(dctx, network, proxy1Ln.Addr().String())
			}
			return d.DialContext(dctx, network, proxy2Ln.Addr().String())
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

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	envBuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(envBuf)
	for off := 0; off < len(src); off += 16000 {
		end := min(off+16000, len(src))
		sealed, serr := crypto.SealEnvelope(cliSealer, src[off:end], false, lnk.Capabilities().MaxBatchBytes, envBuf[:])
		if serr != nil {
			t.Fatal(serr)
		}
		if serr := lnk.SendBatch(ctx, sealed); serr != nil {
			t.Fatalf("SendBatch at %d failed despite GOAWAY rollover: %v", off, serr)
		}
	}

	select {
	case err := <-srvErrCh:
		t.Fatalf("server error: %v", err)
	case got := <-gotHashCh:
		if got != wantHash {
			t.Fatal("SHA-256 mismatch after GOAWAY rollover")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server hash after GOAWAY rollover")
	}

	if dialCount.Load() < 2 {
		t.Fatalf("expected >= 2 dials (initial + GOAWAY rollover), got %d", dialCount.Load())
	}
	if linkAccepts.Load() != 1 {
		t.Fatalf("expected single packet-up link to survive GOAWAY rollover, got linkAccepts=%d", linkAccepts.Load())
	}
}

func TestH2DualHostSameIPDifferentSNIUsesTwoConns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
		Path:      "/dual/down",
		SplitPath: "/dual/up",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
			s.ClearKeys()
			o.ClearKeys()
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	// Same IP/port for uplink and downlink, but different SNI -> MUST NOT share a single conn.
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		DownlinkAddr: ln.Addr().String(),
		SNI:          "up.anycast.example",
		DownlinkSNI:  "down.anycast.example",
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk[:],
		Path:         "/dual/down",
		SplitPath:    "/dual/up",
		PacketUpMode: true,
		H2Streams:    4,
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

	pl, ok := lnk.(*clientPacketUpLink)
	if !ok {
		t.Fatalf("expected *clientPacketUpLink, got %T", lnk)
	}
	if pl.upSameAsDn || pl.upConn == pl.dnConn {
		t.Fatal("same IP with different SNI erroneously shared a single H2 connection")
	}
	tr.mu.Lock()
	poolKeys := len(tr.pool)
	tr.mu.Unlock()
	if poolKeys != 2 {
		t.Fatalf("pool key count = %d, want 2 (addr|upSNI and addr|downSNI)", poolKeys)
	}
}

func TestPacketUpServerRecvBatchShortBufferDoesNotConsumeFrame(t *testing.T) {
	var uid [crypto.PacketUpUplinkIDLen]byte
	var macKey [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(uid[:])
	_, _ = rand.Read(macKey[:])

	lnk := newPacketUpServerLink(nil, 1, crypto.DefaultMaxBatchBytes, uid, macKey, 0)
	defer func() { _ = lnk.Close() }()

	want := []byte("preserve-me-on-short-buffer")
	if res := lnk.deliverChunk(0, packFrame(want)); res != chunkDelivered {
		t.Fatalf("deliverChunk = %v, want chunkDelivered", res)
	}

	ctx := context.Background()
	small := make([]byte, 4)
	if _, err := lnk.RecvBatch(ctx, small); !errors.Is(err, carrier.ErrShortBuffer) {
		t.Fatalf("RecvBatch(small) err = %v, want ErrShortBuffer", err)
	}

	// Retry with a sufficiently large buffer MUST receive the exact intact frame.
	big := make([]byte, 128)
	n, err := lnk.RecvBatch(ctx, big)
	if err != nil {
		t.Fatalf("RecvBatch(big) err = %v", err)
	}
	if string(big[:n]) != string(want) {
		t.Fatalf("RecvBatch(big) = %q, want %q", string(big[:n]), string(want))
	}
}

func TestH2PacketUpConcurrency2CoalescesUnder60msRTT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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

	const totalBytes = 4 << 20
	src := make([]byte, totalBytes)
	_, _ = rand.Read(src)
	wantHash := sha256.Sum256(src)
	gotHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 1)

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/rtt/down",
		SplitPath:      "/rtt/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				defer sealer.ClearKeys()
				defer opener.ClearKeys()
				defer func() { _ = link.Close() }()
				h := sha256.New()
				raw := make([]byte, maxCarrierMessageBytes)
				plain := make([]byte, maxCarrierMessageBytes)
				got := 0
				for got < totalBytes {
					n, rerr := link.RecvBatch(ctx, raw)
					if rerr != nil {
						srvErrCh <- rerr
						return
					}
					frames, _, oerr := crypto.OpenEnvelope(opener, raw[:n], plain)
					if oerr != nil {
						srvErrCh <- oerr
						return
					}
					_, _ = h.Write(frames)
					got += len(frames)
				}
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				gotHashCh <- sum
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = srv.Close() }()

	u, err := url.Parse("http://" + backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	h1Transport := &http.Transport{
		ForceAttemptHTTP2: false,
		MaxIdleConns:      16,
	}
	defer h1Transport.CloseIdleConnections()

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
		},
		Transport:     h1Transport,
		FlushInterval: -1,
	}

	var sizesMu sync.Mutex
	var postSizes []int64
	rttHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			sizesMu.Lock()
			postSizes = append(postSizes, r.ContentLength)
			sizesMu.Unlock()
			select {
			case <-time.After(60 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		rp.ServeHTTP(w, r)
	})

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	proxySrv := &http.Server{
		Handler:           rttHandler,
		ReadHeaderTimeout: 5 * time.Second,
		Protocols:         &protos,
	}
	proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer func() { _ = proxySrv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          proxyLn.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "rtt.example.com",
		Path:                "/rtt/down",
		SplitPath:           "/rtt/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    DefaultMaxEachPostBytes,
		PacketUpConcurrency: DefaultPacketUpConcurrency,
		PlainHTTP2:          true,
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
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	// Reset recorded sizes after handshake so we measure only bulk UL POSTs.
	sizesMu.Lock()
	postSizes = postSizes[:0]
	sizesMu.Unlock()

	start := time.Now()
	dst := make([]byte, maxCarrierMessageBytes)
	const framePayload = 16000
	for off := 0; off < totalBytes; {
		end := off + framePayload
		if end > totalBytes {
			end = totalBytes
		}
		env, serr := crypto.SealEnvelope(cliSealer, src[off:end], false, lnk.Capabilities().MaxBatchBytes, dst)
		if serr != nil {
			t.Fatalf("SealEnvelope: %v", serr)
		}
		if werr := lnk.SendBatch(ctx, env); werr != nil {
			t.Fatalf("SendBatch: %v", werr)
		}
		off = end
	}

	select {
	case sum := <-gotHashCh:
		if sum != wantHash {
			t.Fatal("SHA-256 mismatch on 4 MiB packet-up UL")
		}
	case rerr := <-srvErrCh:
		t.Fatalf("server error: %v", rerr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for 4 MiB UL")
	}
	elapsed := time.Since(start)
	mbps := (float64(totalBytes) * 8) / (elapsed.Seconds() * 1e6)

	sizesMu.Lock()
	sizes := append([]int64(nil), postSizes...)
	sizesMu.Unlock()
	if len(sizes) == 0 {
		t.Fatal("expected recorded POST sizes")
	}
	var sumBytes int64
	var smallCount int
	for _, sz := range sizes {
		sumBytes += sz
		if sz <= 32<<10 {
			smallCount++
		}
	}
	avgBytes := sumBytes / int64(len(sizes))
	t.Logf("4 MiB UL @ 60ms RTT (c=2): %.2f Mbps in %v | posts=%d avgChunk=%dB small(<=32K)=%d", mbps, elapsed.Round(time.Millisecond), len(sizes), avgBytes, smallCount)

	// Under bulk load with 256 KiB maxEachPost, average POST chunk must be close
	// to MaxEachPostBytes (no 16 KiB oscillation) and throughput must stay high.
	if avgBytes < 180<<10 {
		t.Fatalf("average POST chunk = %d B, want >= 180 KiB (sizes=%v)", avgBytes, sizes)
	}
	if smallCount > 3 {
		t.Fatalf("too many small (<=32 KiB) POST chunks = %d (sizes=%v)", smallCount, sizes)
	}
	if mbps < 20.0 {
		t.Fatalf("bulk UL throughput = %.2f Mbps, want >= 20 Mbps under 60ms RTT", mbps)
	}
}

func TestH2PacketUpCloseForceClosesFrozenDnConnAfterRollover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/close/down",
		SplitPath:      "/close/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			sealer.ClearKeys()
			opener.ClearKeys()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk[:],
		SNI:          "close.example.com",
		Path:         "/close/down",
		SplitPath:    "/close/up",
		PacketUpMode: true,
		H2Streams:    1,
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
	pl, ok := lnk.(*clientPacketUpLink)
	if !ok {
		t.Fatalf("expected *clientPacketUpLink, got %T", lnk)
	}

	// Force rollover so upConn != dnConn.
	origDn := pl.dnConn
	newUp, err := pl.rolloverUpConn(ctx, pl.getUpConn())
	if err != nil {
		t.Fatalf("rolloverUpConn: %v", err)
	}
	if newUp == origDn {
		t.Fatal("expected rolloverUpConn to establish a distinct upConn != dnConn")
	}

	// Simulate a frozen worker blocked on dnConn that only unblocks when dnConn.raw closes.
	pl.bufMu.Lock()
	pl.initSent = true
	pl.bufMu.Unlock()
	pl.workerWG.Add(1)
	go func() {
		defer pl.workerWG.Done()
		var b [1]byte
		for {
			if _, err := origDn.raw.Read(b[:]); err != nil {
				break
			}
		}
	}()
	go func() {
		pl.workerWG.Wait()
		close(pl.workersDone)
	}()

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- pl.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung on frozen dnConn after rollover")
	}

	if !pl.brokenDn.Load() {
		t.Fatal("expected brokenDn to be marked true after stopTimer force-close")
	}
	tr.mu.Lock()
	dnClosed := origDn.closed
	tr.mu.Unlock()
	if !dnClosed {
		t.Fatal("expected dnConn to be force-closed after rollover timeout in Close")
	}
}

func TestH2PacketUpMarkBrokenVsCanTakeNewRequestNoRace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/race/down",
		SplitPath:      "/race/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				defer sealer.ClearKeys()
				defer opener.ClearKeys()
				defer func() { _ = link.Close() }()
				buf := make([]byte, maxCarrierMessageBytes)
				for {
					if _, rerr := link.RecvBatch(ctx, buf); rerr != nil {
						return
					}
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          ln.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "race.example.com",
		Path:                "/race/down",
		SplitPath:           "/race/up",
		PacketUpMode:        true,
		PacketUpConcurrency: 4,
		H2Streams:           4,
		PlainHTTP2:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	for iter := 0; iter < 12; iter++ {
		lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if derr != nil {
			t.Fatalf("iter %d DialLink: %v", iter, derr)
		}
		pl := lnk.(*clientPacketUpLink)
		uc := pl.getUpConn()

		start := make(chan struct{})
		var wg sync.WaitGroup
		// Concurrent readers exercising sendFinitePOST / isUpConnRolloverErr -> CanTakeNewRequest.
		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				for j := 0; j < 200; j++ {
					_ = isUpConnRolloverErr(io.EOF, uc)
					if j%50 == 0 {
						_ = pl.sendFinitePOST(uint64(id*1000+j+1), "dummy", []byte("x"), 50*time.Millisecond, false)
					}
				}
			}(r)
		}
		// Concurrent writer calling MarkBroken -> forceCloseConn -> SetDoNotReuse.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			pl.MarkBroken()
		}()

		close(start)
		wg.Wait()
		_ = pl.Close()
	}
}

func TestH2PacketUpSeparateDownlinkAsymmetricUplinkBlackhole(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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

	const payloadSize = 4 << 20
	ulPayload := make([]byte, payloadSize)
	dlPayload := make([]byte, payloadSize)
	_, _ = rand.Read(ulPayload)
	_, _ = rand.Read(dlPayload)
	wantULHash := sha256.Sum256(ulPayload)
	wantDLHash := sha256.Sum256(dlPayload)

	srvULHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 4)

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for off := 0; off < len(dlPayload); off += 32 << 10 {
					end := min(off+(32<<10), len(dlPayload))
					if _, werr := st.Write(dlPayload[off:end]); werr != nil {
						srvErrCh <- fmt.Errorf("server write: %w", werr)
						return
					}
				}
				_ = st.CloseWrite()
			}()

			h := sha256.New()
			buf := make([]byte, 32<<10)
			got := 0
			for got < len(ulPayload) {
				n, rerr := st.Read(buf)
				if n > 0 {
					_, _ = h.Write(buf[:n])
					got += n
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) && got == len(ulPayload) {
						break
					}
					srvErrCh <- fmt.Errorf("server read at %d: %w", got, rerr)
					wg.Wait()
					return
				}
			}
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			srvULHashCh <- sum
			wg.Wait()
		},
	})
	defer func() { _ = reg.Close() }()

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/asym/down",
		SplitPath:      "/asym/up",
		SrvCtx:         srvCtx,
		InitTimeout:    3 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, backendLn) }()
	defer func() { _ = srv.Close() }()

	// Downlink TCP proxy (always healthy).
	dnLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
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
			go func(clientConn net.Conn) {
				defer func() { _ = clientConn.Close() }()
				be, derr := (&net.Dialer{}).DialContext(ctx, "tcp", backendLn.Addr().String())
				if derr != nil {
					return
				}
				defer func() { _ = be.Close() }()
				go func() { _, _ = io.Copy(be, clientConn) }()
				_, _ = io.Copy(clientConn, be)
			}(c)
		}
	}()

	// Uplink TCP proxy: silently freezes C2S on the very first uplink TCP connection
	// after 256 KiB, while leaving the TCP socket open and allowing subsequent dials.
	var upConnIdx atomic.Int32
	var frozenAt atomic.Int64
	frozenCh := make(chan struct{})
	var freezeOnce sync.Once

	upLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upLn.Close() }()
	go func() {
		for {
			c, aerr := upLn.Accept()
			if aerr != nil {
				return
			}
			idx := upConnIdx.Add(1)
			go func(clientConn net.Conn, connNum int32) {
				defer func() { _ = clientConn.Close() }()
				be, derr := (&net.Dialer{}).DialContext(ctx, "tcp", backendLn.Addr().String())
				if derr != nil {
					return
				}
				defer func() { _ = be.Close() }()
				go func() { _, _ = io.Copy(clientConn, be) }()
				if connNum != 1 {
					_, _ = io.Copy(be, clientConn)
					return
				}
				buf := make([]byte, 16<<10)
				var total int64
				for {
					n, rerr := clientConn.Read(buf)
					if n > 0 {
						total += int64(n)
						if total >= 256<<10 {
							freezeOnce.Do(func() {
								frozenAt.Store(time.Now().UnixNano())
								close(frozenCh)
							})
							// Silent C2S blackhole: stop reading/forwarding until ctx done.
							<-ctx.Done()
							return
						}
						if _, werr := be.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}(c, idx)
		}
	}()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          upLn.Addr().String(),
		DownlinkAddr:        dnLn.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "up.example.com",
		DownlinkSNI:         "dn.example.com",
		Path:                "/asym/down",
		SplitPath:           "/asym/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    64 << 10,
		PacketUpConcurrency: 2,
		PlainHTTP2:          true,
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
		SessionID: sid,
		PoolSize:  1,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			return lnk, sealer, opener, rtt, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatalf("sess.Start: %v", serr)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer func() { _ = st.Close() }()

	ulDone := make(chan error, 1)
	go func() {
		for off := 0; off < len(ulPayload); off += 32 << 10 {
			end := min(off+(32<<10), len(ulPayload))
			if _, werr := st.Write(ulPayload[off:end]); werr != nil {
				ulDone <- fmt.Errorf("client write at %d: %w", off, werr)
				return
			}
		}
		_ = st.CloseWrite()
		ulDone <- nil
	}()

	dlHash := sha256.New()
	dlBuf := make([]byte, 32<<10)
	gotDL := 0
	for gotDL < len(dlPayload) {
		n, rerr := st.Read(dlBuf)
		if n > 0 {
			_, _ = dlHash.Write(dlBuf[:n])
			gotDL += n
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && gotDL == len(dlPayload) {
				break
			}
			t.Fatalf("client read at %d: %v", gotDL, rerr)
		}
	}
	var gotDLSum [32]byte
	copy(gotDLSum[:], dlHash.Sum(nil))
	if gotDLSum != wantDLHash {
		t.Fatal("DL SHA-256 mismatch")
	}

	if werr := <-ulDone; werr != nil {
		t.Fatal(werr)
	}

	select {
	case <-frozenCh:
	default:
		t.Fatal("uplink blackhole was never triggered")
	}

	select {
	case serr := <-srvErrCh:
		t.Fatal(serr)
	case gotULSum := <-srvULHashCh:
		if gotULSum != wantULHash {
			t.Fatal("UL SHA-256 mismatch")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server UL hash after asymmetric uplink blackhole")
	}

	recoveryDur := time.Since(time.Unix(0, frozenAt.Load()))
	if recoveryDur >= 10*time.Second {
		t.Fatalf("asymmetric uplink blackhole recovery took %v, want < 10s", recoveryDur)
	}
}

func TestH2PacketUpRetries429And408(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		retryAfter string
	}{
		{name: "429_RetryAfter", status: http.StatusTooManyRequests, retryAfter: "1"},
		{name: "408_RequestTimeout", status: http.StatusRequestTimeout, retryAfter: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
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

			gotDataCh := make(chan []byte, 1)
			srvErrCh := make(chan error, 1)
			srv, err := NewServer(ServerConfig{
				Listen:         "127.0.0.1:0",
				Transport:      "h2c",
				Path:           "/retry/down",
				SplitPath:      "/retry/up",
				SrvCtx:         srvCtx,
				InitTimeout:    3 * time.Second,
				ConfirmTimeout: 5 * time.Second,
				OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
					go func() {
						defer sealer.ClearKeys()
						defer opener.ClearKeys()
						defer func() { _ = link.Close() }()
						raw := make([]byte, maxCarrierMessageBytes)
						plain := make([]byte, maxCarrierMessageBytes)
						n, rerr := link.RecvBatch(ctx, raw)
						if rerr != nil {
							srvErrCh <- rerr
							return
						}
						frames, _, oerr := crypto.OpenEnvelope(opener, raw[:n], plain)
						if oerr != nil {
							srvErrCh <- oerr
							return
						}
						gotDataCh <- append([]byte(nil), frames...)
					}()
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			var lc net.ListenConfig
			backendLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.ServeListener(ctx, backendLn) }()
			defer func() { _ = srv.Close() }()

			// Reverse proxy that injects one transient 429/408 on the first data POST (after init POST).
			u, err := url.Parse("http://" + backendLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			h1Tr := &http.Transport{ForceAttemptHTTP2: false, MaxIdleConns: 8}
			defer h1Tr.CloseIdleConnections()
			rp := &httputil.ReverseProxy{
				Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(u) },
				Transport:     h1Tr,
				FlushInterval: -1,
			}

			var postIdx atomic.Int32
			var injected atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					// POST #1 is handshake ClientInit (allowRetry=false), POST #2 is ClientConfirm (allowRetry=true).
					// Inject transient 429/408 on POST #2 so retry logic is exercised cleanly.
					n := postIdx.Add(1)
					if n == 2 && injected.CompareAndSwap(0, 1) {
						_, _ = io.Copy(io.Discard, r.Body)
						if tc.retryAfter != "" {
							w.Header().Set("Retry-After", tc.retryAfter)
						}
						w.WriteHeader(tc.status)
						return
					}
				}
				rp.ServeHTTP(w, r)
			})

			var protos http.Protocols
			protos.SetHTTP1(true)
			protos.SetUnencryptedHTTP2(true)
			proxySrv := &http.Server{
				Handler:           handler,
				ReadHeaderTimeout: 5 * time.Second,
				Protocols:         &protos,
			}
			proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = proxySrv.Serve(proxyLn) }()
			defer func() { _ = proxySrv.Close() }()

			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:          proxyLn.Addr().String(),
				ServerPubKey:        priv.PublicKey().Bytes(),
				PSK:                 psk[:],
				SNI:                 "retry.example.com",
				Path:                "/retry/down",
				SplitPath:           "/retry/up",
				PacketUpMode:        true,
				PacketUpConcurrency: 2,
				PlainHTTP2:          true,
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
			cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
			if err != nil {
				t.Fatalf("handshake failed after transient %d: %v", tc.status, err)
			}
			defer cliSealer.ClearKeys()
			defer cliOpener.ClearKeys()

			want := []byte("hello-after-retry")
			envBuf := crypto.AcquireEnvelopeBuf()
			defer crypto.ReleaseEnvelopeBuf(envBuf)
			sealed, err := crypto.SealEnvelope(cliSealer, want, false, crypto.DefaultMaxBatchBytes, envBuf[:])
			if err != nil {
				t.Fatal(err)
			}
			if err := lnk.SendBatch(ctx, sealed); err != nil {
				t.Fatalf("SendBatch: %v", err)
			}

			select {
			case err := <-srvErrCh:
				t.Fatalf("server error: %v", err)
			case got := <-gotDataCh:
				if !bytes.Equal(got, want) {
					t.Fatalf("payload mismatch: got %q, want %q", got, want)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for data after retry")
			}

			if injected.Load() != 1 {
				t.Fatalf("expected 1 injected %d response, got %d", tc.status, injected.Load())
			}
		})
	}
}
