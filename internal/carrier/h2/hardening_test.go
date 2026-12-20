package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestDecoyRootSymlinkEscapeBlocked(t *testing.T) {
	base := t.TempDir()
	outsideDir := filepath.Join(base, "outside")
	if err := os.Mkdir(outsideDir, 0700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	secretPath := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("TOP_SECRET_DATA"), 0600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	decoyDir := filepath.Join(base, "decoy")
	if err := os.Mkdir(decoyDir, 0700); err != nil {
		t.Fatalf("mkdir decoy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(decoyDir, "hello.txt"), []byte("hello decoy"), 0600); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}

	linkPath := filepath.Join(decoyDir, "escape")
	if err := createEscapeLink(linkPath, outsideDir); err != nil {
		t.Fatalf("createEscapeLink: %v", err)
	}

	handler, cleanup, err := buildDecoyHandler(decoyDir, "", false, false)
	if err != nil {
		t.Fatalf("buildDecoyHandler: %v", err)
	}
	if cleanup == nil {
		t.Fatal("expected non-nil cleanup function for decoy_root")
	}
	defer cleanup()

	// Normal file inside decoy_root must be served.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/hello.txt", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello decoy") {
		t.Fatalf("expected 200 for /hello.txt, got %d body=%q", rec.Code, rec.Body.String())
	}

	// Symlink / NTFS junction escaping decoy_root must be rejected with 404 or 403 and never leak content.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/escape/secret.txt", nil))
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Fatalf("expected 404 or 403 for escaped symlink/junction, got %d body=%q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "TOP_SECRET_DATA") {
		t.Fatal("escaped symlink/junction leaked secret content")
	}

	// POST against escaped symlink/junction must also return 404 (not 405).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/escape/secret.txt", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for POST /escape/secret.txt, got %d", rec.Code)
	}
}

func TestDecoyURLSSRFPrefixesAnd4In6(t *testing.T) {
	blocked := []struct {
		ip                   string
		allowLiteralLoopback bool
	}{
		{"2001:0000:4136:e378:8000:63bf:3fff:fdd2", false}, // Teredo 2001::/32
		{"2002:7f00:0001::1", false},                       // 6to4 2002::/16
		{"2001:2::1", false},                               // BMWG 2001:2::/48
		{"3fff::1", false},                                 // Documentation 3fff::/20
		{"5f00::1", false},                                 // SRv6 5f00::/16
		{"::ffff:8.8.8.8", false},                          // IPv4-mapped IPv6
		{"::ffff:127.0.0.1", true},                         // IPv4-mapped loopback must still be blocked
		{"127.0.0.1", false},
		{"::1", false},
	}
	for _, tc := range blocked {
		addr := netip.MustParseAddr(tc.ip)
		if !isBlockedDecoyIP(addr, tc.allowLiteralLoopback) {
			t.Errorf("isBlockedDecoyIP(%s, allowLoopback=%v) = false, want true", tc.ip, tc.allowLiteralLoopback)
		}
	}

	allowed := []struct {
		ip                   string
		allowLiteralLoopback bool
	}{
		{"93.184.216.34", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
		{"127.0.0.1", true},
		{"::1", true},
	}
	for _, tc := range allowed {
		addr := netip.MustParseAddr(tc.ip)
		if isBlockedDecoyIP(addr, tc.allowLiteralLoopback) {
			t.Errorf("isBlockedDecoyIP(%s, allowLoopback=%v) = true, want false", tc.ip, tc.allowLiteralLoopback)
		}
	}
}

func TestDecoyURLTimeoutsAndBodyLimit(t *testing.T) {
	origHdrTO := decoyResponseHeaderTimeout
	origReqTO := decoyRequestTimeout
	origMaxBody := decoyMaxResponseBytes
	decoyResponseHeaderTimeout = 120 * time.Millisecond
	decoyRequestTimeout = 400 * time.Millisecond
	decoyMaxResponseBytes = 1024
	defer func() {
		decoyResponseHeaderTimeout = origHdrTO
		decoyRequestTimeout = origReqTO
		decoyMaxResponseBytes = origMaxBody
	}()

	stallRelease := make(chan struct{})
	defer close(stallRelease)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stall":
			select {
			case <-stallRelease:
			case <-r.Context().Done():
			}
		case "/big-cl":
			data := bytes.Repeat([]byte("A"), 4096)
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case "/big-chunked":
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("B"), 512)
			for i := 0; i < 10; i++ {
				_, _ = w.Write(chunk)
				if fl != nil {
					fl.Flush()
				}
			}
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer upstream.Close()

	handler, cleanup, err := buildDecoyHandler("", upstream.URL, false, true)
	if err != nil {
		t.Fatalf("buildDecoyHandler: %v", err)
	}
	defer cleanup()

	// 1. Stalled upstream must fail fast via ResponseHeaderTimeout.
	start := time.Now()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/stall", nil))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled upstream took too long: %v", elapsed)
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 fallback on stalled upstream, got %d", rec.Code)
	}

	// 2. Oversized Content-Length must be rejected with 404 fallback.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/big-cl", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 fallback on oversized Content-Length, got %d", rec.Code)
	}

	// 3. Oversized chunked response must be capped at decoyMaxResponseBytes.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/big-chunked", nil))
	if int64(rec.Body.Len()) > decoyMaxResponseBytes {
		t.Fatalf("chunked decoy body exceeded limit: got %d > %d", rec.Body.Len(), decoyMaxResponseBytes)
	}
}

func TestPacketUpChunkPOSTPreGateRateLimit(t *testing.T) {
	var decoyHits atomic.Int64
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		decoyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "decoy")
	}))
	defer decoySrv.Close()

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

	srv, err := NewServer(ServerConfig{
		Path:                "/api/v1/stream",
		SplitPath:           "/api/v1/split",
		Transport:           "h2c",
		SrvCtx:              srvCtx,
		DecoyURL:            decoySrv.URL,
		AllowPrivateTargets: true,
		PreGateRate:         1,
		PreGateBurst:        2,
		OnLink: func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Craft a 40-byte raw token (54-char base64url = PacketUpTokenEncodedLen) with an unknown uplinkID.
	rawTok := make([]byte, 40)
	if _, err := rand.Read(rawTok); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	fakeTok := base64.RawURLEncoding.EncodeToString(rawTok)
	if len(fakeTok) != crypto.PacketUpTokenEncodedLen {
		t.Fatalf("expected token len %d, got %d", crypto.PacketUpTokenEncodedLen, len(fakeTok))
	}

	const totalReqs = 15
	for i := 0; i < totalReqs; i++ {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/split", strings.NewReader("probe"))
		req.RemoteAddr = "198.51.100.77:12345"
		req.Header.Set("Cookie", buildGateCookieHeader(fakeTok))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
	}

	// Only the PreGateBurst (2) probes should reach DecoyURL; the rest must be
	// served locally via writeDefault404 without amplifying to DecoyURL.
	if hits := decoyHits.Load(); hits > 3 {
		t.Fatalf("expected <= 3 decoy hits under PreGateBurst=2, got %d", hits)
	}
}

// blockingWriteConn wraps a net.Conn and blocks Write after the client preface
// until the write deadline expires or the connection is closed.
type blockingWriteConn struct {
	net.Conn
	blockWrites atomic.Bool
	mu          sync.Mutex
	writeDL     time.Time
	closedCh    chan struct{}
	closeOnce   sync.Once
}

func (b *blockingWriteConn) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	b.writeDL = t
	b.mu.Unlock()
	return b.Conn.SetWriteDeadline(t)
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	if !b.blockWrites.Load() {
		return b.Conn.Write(p)
	}
	b.mu.Lock()
	dl := b.writeDL
	b.mu.Unlock()
	if dl.IsZero() {
		<-b.closedCh
		return 0, net.ErrClosed
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return 0, os.ErrDeadlineExceeded
	case <-b.closedCh:
		return 0, net.ErrClosed
	}
}

func (b *blockingWriteConn) Close() error {
	b.closeOnce.Do(func() { close(b.closedCh) })
	return b.Conn.Close()
}

func TestChromeH2ReadLoopControlWriteDeadline(t *testing.T) {
	origTO := h2ControlWriteTimeout
	h2ControlWriteTimeout = 100 * time.Millisecond
	defer func() { h2ControlWriteTimeout = origTO }()

	cliRaw, srvRaw := net.Pipe()
	defer func() { _ = srvRaw.Close() }()

	wrappedCli := &blockingWriteConn{
		Conn:     cliRaw,
		closedCh: make(chan struct{}),
	}

	// Drain client preface + initial SETTINGS + WINDOW_UPDATE in background.
	prefaceDone := make(chan struct{})
	go func() {
		defer close(prefaceDone)
		buf := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(srvRaw, buf); err != nil {
			return
		}
		fr := http2.NewFramer(srvRaw, srvRaw)
		_, _ = fr.ReadFrame() // SETTINGS
		_, _ = fr.ReadFrame() // WINDOW_UPDATE
	}()

	cc, err := newChromeH2Conn(wrappedCli)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()
	<-prefaceDone

	// Now simulate a stalled TCP send buffer on client side and send a server PING.
	wrappedCli.blockWrites.Store(true)
	srvFramer := http2.NewFramer(srvRaw, srvRaw)
	if err := srvFramer.WritePing(false, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}); err != nil {
		t.Fatalf("WritePing: %v", err)
	}

	select {
	case <-cc.doneCh:
		// readLoop timed out writing PING ACK and exited cleanly.
	case <-time.After(2 * time.Second):
		t.Fatal("readLoop hung without write deadline on PING ACK")
	}
}

func startMockH2Peer(t *testing.T, handler func(fr *http2.Framer, srvConn net.Conn)) *chromeH2Conn {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		srvRaw, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = srvRaw.Close() }()
		preface := make([]byte, len(http2.ClientPreface))
		if _, rerr := io.ReadFull(srvRaw, preface); rerr != nil {
			return
		}
		fr := http2.NewFramer(srvRaw, srvRaw)
		// Read initial SETTINGS and WINDOW_UPDATE.
		_, _ = fr.ReadFrame()
		_, _ = fr.ReadFrame()
		handler(fr, srvRaw)
	}()

	d := net.Dialer{Timeout: 2 * time.Second}
	cliRaw, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial mock peer: %v", err)
	}
	t.Cleanup(func() { _ = cliRaw.Close() })

	cc, err := newChromeH2Conn(cliRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func encodeHPACKHeaders(fields ...hpack.HeaderField) []byte {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range fields {
		_ = enc.WriteField(f)
	}
	return buf.Bytes()
}

func TestChromeH2InfoResponseLimit(t *testing.T) {
	cc := startMockH2Peer(t, func(fr *http2.Framer, _ net.Conn) {
		_ = fr.WriteSettings()
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			hf, ok := f.(*http2.HeadersFrame)
			if !ok {
				continue
			}
			infoBlock := encodeHPACKHeaders(hpack.HeaderField{Name: ":status", Value: "103"})
			for i := 0; i < h2MaxInfoResponses+1; i++ {
				_ = fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      hf.StreamID,
					BlockFragment: infoBlock,
					EndHeaders:    true,
					EndStream:     false,
				})
			}
			for {
				if _, rerr := fr.ReadFrame(); rerr != nil {
					return
				}
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/info", nil)
	resp, err := cc.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected protocol error after > 5 1xx responses")
	}
	var se http2.StreamError
	if !errors.As(err, &se) || se.Code != http2.ErrCodeProtocol {
		t.Fatalf("expected StreamError(PROTOCOL_ERROR), got %v", err)
	}
}

func TestChromeH2ZeroByteContinuationFlood(t *testing.T) {
	cc := startMockH2Peer(t, func(fr *http2.Framer, _ net.Conn) {
		_ = fr.WriteSettings()
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			hf, ok := f.(*http2.HeadersFrame)
			if !ok {
				continue
			}
			part := encodeHPACKHeaders(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      hf.StreamID,
				BlockFragment: part,
				EndHeaders:    false,
				EndStream:     false,
			})
			for i := 0; i < h2MaxContinuations+50; i++ {
				if err := fr.WriteContinuation(hf.StreamID, false, nil); err != nil {
					return
				}
			}
			return
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/cont", nil)
	start := time.Now()
	resp, err := cc.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected error on 0-byte CONTINUATION flood")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("CONTINUATION flood was not rejected promptly: %v", time.Since(start))
	}
	select {
	case <-cc.doneCh:
	case <-time.After(time.Second):
		t.Fatal("connection readLoop did not terminate after CONTINUATION flood")
	}
}

func TestChromeH2SetDoNotReuseWakesWaitStreamSlot(t *testing.T) {
	settingsApplied := make(chan struct{})
	cc := startMockH2Peer(t, func(fr *http2.Framer, _ net.Conn) {
		_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if sf, ok := f.(*http2.SettingsFrame); ok && sf.IsAck() {
				close(settingsApplied)
			}
		}
	})

	select {
	case <-settingsApplied:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SETTINGS ACK")
	}

	// Occupy the single stream slot with an in-flight request.
	reqCtx, reqCancel := context.WithCancel(context.Background())
	defer reqCancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://example.com/hold", nil)
	go func() {
		resp, _ := cc.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !cc.CanTakeNewRequest() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cc.CanTakeNewRequest() {
		t.Fatal("expected stream slot to be occupied")
	}

	go func() {
		time.Sleep(30 * time.Millisecond)
		cc.SetDoNotReuse()
	}()

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer waitCancel()
	start := time.Now()
	err := cc.WaitStreamSlot(waitCtx)
	elapsed := time.Since(start)
	if !errors.Is(err, errH2ConnNotUsable) {
		t.Fatalf("expected errH2ConnNotUsable, got %v (elapsed=%v)", err, elapsed)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("SetDoNotReuse did not wake WaitStreamSlot promptly: %v", elapsed)
	}
}

func TestChromeH2ForbidBodyOn204And304AndHead(t *testing.T) {
	cases := []struct {
		name   string
		method string
		status string
	}{
		{"204_no_content", http.MethodGet, "204"},
		{"304_not_modified", http.MethodGet, "304"},
		{"head_200", http.MethodHead, "200"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cc := startMockH2Peer(t, func(fr *http2.Framer, _ net.Conn) {
				_ = fr.WriteSettings()
				for {
					f, err := fr.ReadFrame()
					if err != nil {
						return
					}
					hf, ok := f.(*http2.HeadersFrame)
					if !ok {
						continue
					}
					hdrBlock := encodeHPACKHeaders(hpack.HeaderField{Name: ":status", Value: tc.status})
					_ = fr.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      hf.StreamID,
						BlockFragment: hdrBlock,
						EndHeaders:    true,
						EndStream:     false,
					})
					_ = fr.WriteData(hf.StreamID, true, []byte("illegal-body"))
					for {
						if _, rerr := fr.ReadFrame(); rerr != nil {
							return
						}
					}
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, tc.method, "https://example.com/forbid", nil)
			resp, err := cc.RoundTrip(req)
			if err != nil {
				var se http2.StreamError
				if errors.As(err, &se) && se.Code == http2.ErrCodeProtocol {
					return
				}
				t.Fatalf("unexpected RoundTrip error: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			_, rerr := io.ReadAll(resp.Body)
			var se http2.StreamError
			if !errors.As(rerr, &se) || se.Code != http2.ErrCodeProtocol {
				t.Fatalf("expected StreamError(PROTOCOL_ERROR) reading forbidden body, got %v", rerr)
			}
		})
	}
}

func TestPacketUpEarly204PoolNoRace(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var postCount atomic.Int64
	var srvWG sync.WaitGroup
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer func() {
		srvCancel()
		_ = ln.Close()
		srvWG.Wait()
	}()

	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer func() { _ = c.Close() }()
				go func() {
					<-srvCtx.Done()
					_ = c.Close()
				}()

				preface := make([]byte, len(http2.ClientPreface))
				if _, rerr := io.ReadFull(c, preface); rerr != nil {
					return
				}
				fr := http2.NewFramer(c, c)
				fr.ReadMetaHeaders = hpack.NewDecoder(65536, nil)
				fr.MaxHeaderListSize = 1 << 20

				_ = fr.WriteSettings(
					http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 128},
					http2.Setting{ID: http2.SettingInitialWindowSize, Val: DefaultMaxEachPostBytes},
				)
				_ = fr.WriteWindowUpdate(0, 16<<20)

				hdr200 := encodeHPACKHeaders(hpack.HeaderField{Name: ":status", Value: "200"})
				hdr204 := encodeHPACKHeaders(hpack.HeaderField{Name: ":status", Value: "204"})

				for {
					f, rerr := fr.ReadFrame()
					if rerr != nil {
						return
					}
					switch fm := f.(type) {
					case *http2.SettingsFrame:
						if !fm.IsAck() {
							_ = fr.WriteSettingsAck()
						}
					case *http2.PingFrame:
						if !fm.IsAck() {
							_ = fr.WritePing(true, fm.Data)
						}
					case *http2.MetaHeadersFrame:
						method := ""
						for _, hf := range fm.Fields {
							if hf.Name == ":method" {
								method = hf.Value
							}
						}
						switch method {
						case http.MethodGet:
							_ = fr.WriteHeaders(http2.HeadersFrameParam{
								StreamID:      fm.StreamID,
								BlockFragment: hdr200,
								EndHeaders:    true,
								EndStream:     false,
							})
						case http.MethodPost:
							// Reply 204 No Content immediately upon HEADERS, before
							// reading any DATA frames of the 256 KiB request body.
							postCount.Add(1)
							_ = fr.WriteHeaders(http2.HeadersFrameParam{
								StreamID:      fm.StreamID,
								BlockFragment: hdr204,
								EndHeaders:    true,
								EndStream:     true,
							})
						}
					case *http2.DataFrame:
						if n := len(fm.Data()); n > 0 {
							_ = fr.WriteWindowUpdate(0, uint32(n)) // #nosec G115 -- n <= 16 KiB
						}
					}
				}
			}(raw)
		}
	}()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var psk [32]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatalf("rand.Read: %v", rerr)
	}

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          ln.Addr().String(),
		SNI:                 "example.com",
		Path:                "/v2/stream",
		SplitPath:           "/v2/split",
		PacketUpMode:        true,
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		PlainHTTP2:          true,
		MaxEachPostBytes:    DefaultMaxEachPostBytes,
		PacketUpConcurrency: MaxPacketUpConcurrency,
		MaxBatchBytes:       maxCarrierMessageBytes,
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	defer func() { _ = lnk.Close() }()

	// Initial batch triggers seq=0 POST and starts postWorkers.
	if err := lnk.SendBatch(ctx, []byte("init-batch")); err != nil {
		t.Fatalf("SendBatch(init): %v", err)
	}

	// Send 64 full 256 KiB chunks (4 x (64 KiB - 4 B) length-prefixed frames = 256 KiB each)
	// with concurrency=4 while the server replies 204 immediately on HEADERS.
	const (
		totalChunks    = 64
		batchesPerPost = 4
		batchSize      = (DefaultMaxEachPostBytes / batchesPerPost) - 4
	)
	payload := make([]byte, batchSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	for i := 0; i < totalChunks*batchesPerPost; i++ {
		payload[0] = byte(i)
		if err := lnk.SendBatch(ctx, payload); err != nil {
			t.Fatalf("SendBatch(%d): %v", i, err)
		}
	}

	// Wait for at least 64 POSTs (init + 63/64 data chunks) to be acknowledged.
	deadline := time.Now().Add(15 * time.Second)
	for postCount.Load() < totalChunks+1 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for early-204 POSTs: got %d, want >= %d", postCount.Load(), totalChunks+1)
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := lnk.Close(); err != nil {
		t.Fatalf("lnk.Close: %v", err)
	}
}
