package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestDecoyURLSSRFProtection(t *testing.T) {
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("decoy-ok"))
	}))
	defer backend.Close()

	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	t.Run("DomainResolvingToLoopbackBlocked", func(t *testing.T) {
		hits.Store(0)
		h, closeFn, err := buildDecoyHandler("", "http://localhost:"+port, false, false)
		if err != nil {
			t.Fatalf("buildDecoyHandler: %v", err)
		}
		if closeFn != nil {
			defer closeFn()
		}
		rp, ok := h.(*httputil.ReverseProxy)
		if !ok {
			t.Fatalf("expected *httputil.ReverseProxy, got %T", h)
		}
		if tr, ok := rp.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatalf("expected Transport.Proxy == nil")
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for localhost domain decoy when allowPrivateTargets=false, got %d", rec.Code)
		}
		if got := hits.Load(); got != 0 {
			t.Fatalf("backend received %d hits, want 0", got)
		}
	})

	t.Run("CloudMetadataIPBlocked", func(t *testing.T) {
		for _, target := range []string{"http://169.254.169.254:80", "http://168.63.129.16:80"} {
			h, closeFn, err := buildDecoyHandler("", target, false, false)
			if err != nil {
				t.Fatalf("buildDecoyHandler(%s): %v", target, err)
			}
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/latest/meta-data/", nil)
			h.ServeHTTP(rec, req)
			if closeFn != nil {
				closeFn()
			}
			if rec.Code != http.StatusNotFound {
				t.Fatalf("expected 404 for metadata target %s, got %d", target, rec.Code)
			}
		}
	})

	t.Run("LiteralLoopbackAllowed", func(t *testing.T) {
		hits.Store(0)
		h, closeFn, err := buildDecoyHandler("", backend.URL, false, false)
		if err != nil {
			t.Fatalf("buildDecoyHandler: %v", err)
		}
		if closeFn != nil {
			defer closeFn()
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for literal loopback decoy URL, got %d", rec.Code)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("backend received %d hits, want 1", got)
		}
	})

	t.Run("AllowPrivateTargetsPermitsLocalhost", func(t *testing.T) {
		hits.Store(0)
		h, closeFn, err := buildDecoyHandler("", "http://localhost:"+port, false, true)
		if err != nil {
			t.Fatalf("buildDecoyHandler: %v", err)
		}
		if closeFn != nil {
			defer closeFn()
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 when allowPrivateTargets=true, got %d", rec.Code)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("backend received %d hits, want 1", got)
		}
	})
}

func TestServerRejectsInvalidPeerModeAndRole(t *testing.T) {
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

	const sni = "example.com"
	certPath, keyPath, pool := generateTestCertFiles(t, sni)

	var attached atomic.Int64
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		Path:      "/rpc.v2/Stream",
		SplitPath: "/api/v2/sync",
		TLSCert:   certPath,
		TLSKey:    keyPath,
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			attached.Add(1)
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	srvCtxRun, cancelSrv := context.WithCancel(context.Background())
	srvErrCh := make(chan error, 1)
	go func() { srvErrCh <- srv.Start(srvCtxRun) }()
	defer func() {
		cancelSrv()
		_ = srv.Close()
		if serr := <-srvErrCh; serr != nil {
			t.Logf("srv.Start exited with: %v", serr)
		}
	}()

	// Wait until listener is bound.
	var addr string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a := srv.Addr(); a != "" {
			addr = a
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server did not start listening")
	}

	type testCase struct {
		name         string
		splitMode    bool
		packetUpMode bool
		dir          carrier.Direction
		mode         crypto.CarrierMode
	}
	cases := []testCase{
		{
			name: "Stream_WrongRole",
			dir:  carrier.DirectionDownlinkOnly,
			mode: crypto.CarrierH2Stream,
		},
		{
			name: "Stream_WrongMode",
			dir:  carrier.DirectionBidirectional,
			mode: crypto.CarrierH2Split,
		},
		{
			name:      "Split_WrongMode_Stream",
			splitMode: true,
			dir:       carrier.DirectionBidirectional,
			mode:      crypto.CarrierH2Stream,
		},
		{
			name:      "Split_WrongMode_BlobAsync",
			splitMode: true,
			dir:       carrier.DirectionBidirectional,
			mode:      crypto.CarrierBlobAsync,
		},
		{
			name:         "PacketUp_WrongRole",
			packetUpMode: true,
			dir:          carrier.DirectionDownlinkOnly,
			mode:         crypto.CarrierH2Split,
		},
		{
			name:         "PacketUp_WrongMode",
			packetUpMode: true,
			dir:          carrier.DirectionBidirectional,
			mode:         crypto.CarrierBlobAsync,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attached.Store(0)
			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:   addr,
				ServerPubKey: priv.PublicKey().Bytes(),
				PSK:          psk[:],
				SNI:          sni,
				Path:         "/rpc.v2/Stream",
				SplitPath:    "/api/v2/sync",
				SplitMode:    tc.splitMode,
				PacketUpMode: tc.packetUpMode,
				RootCAs:      pool,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			lnk, err := tr.DialLink(ctx, tc.dir)
			if err != nil {
				t.Fatalf("DialLink: %v", err)
			}
			defer func() { _ = lnk.Close() }()

			var sid [crypto.SessionIDLen]byte
			_, _ = rand.Read(sid[:])
			_, _, _, _ = crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, tc.mode, crypto.CipherAES256GCM)

			// Wait briefly for server handler to finish processing ClientConfirm.
			buf := make([]byte, 64)
			readCtx, readCancel := context.WithTimeout(ctx, 300*time.Millisecond)
			_, _ = lnk.RecvBatch(readCtx, buf)
			readCancel()

			if got := attached.Load(); got != 0 {
				t.Fatalf("%s: OnLink was called %d times, want 0", tc.name, got)
			}
		})
	}
}

func TestUnixUnknownRealIPWarningOnce(t *testing.T) {
	var buf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prevOut)

	s := &Server{
		cfg: ServerConfig{
			Listen: "unix:/tmp/test.sock",
		},
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/rpc.v2/Stream", nil)
	req.RemoteAddr = "@"

	if got := s.extractClientIP(req); got != unixUnknownIPBucket {
		t.Fatalf("first extractClientIP = %q, want %q", got, unixUnknownIPBucket)
	}
	if got := s.extractClientIP(req); got != unixUnknownIPBucket {
		t.Fatalf("second extractClientIP = %q, want %q", got, unixUnknownIPBucket)
	}

	if cnt := strings.Count(buf.String(), unixUnknownIPBucket); cnt != 1 {
		t.Fatalf("expected unix-unknown warning once, got %d in log %q", cnt, buf.String())
	}
}
