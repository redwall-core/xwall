package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestStatsHostAndOriginValidation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{})
	defer func() { _ = reg.Close() }()

	srv := newStatsHTTPServer(reg)

	allowedHosts := []string{
		"127.0.0.1",
		"127.0.0.1:9090",
		"127.0.0.2:9090",
		"::1",
		"[::1]",
		"[::1]:9090",
		"localhost",
		"localhost:9090",
		"LOCALHOST:9090",
	}
	for _, h := range allowedHosts {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:9090/stats", nil)
		req.Host = h
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("allowed Host %q got status %d, want 200", h, rec.Code)
		}
		if h == "127.0.0.1:9090" {
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("/stats invalid JSON: %v", err)
			}
			if _, ok := body["total_retx_bytes"]; !ok {
				t.Fatalf("/stats JSON missing total_retx_bytes field: %s", rec.Body.String())
			}
		}
	}

	forbiddenHosts := []string{
		"",
		"evil.example",
		"evil.example:9090",
		"127.0.0.1.evil.example:9090",
		"192.168.1.1:9090",
		"127.0.0.1:",
	}
	for _, h := range forbiddenHosts {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:9090/stats", nil)
		req.Host = h
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("forbidden Host %q got status %d, want 403", h, rec.Code)
		}
	}

	// Browser Origin header on /stats MUST be rejected (anti-CSRF / DNS rebinding).
	originReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:9090/stats", nil)
	originReq.Host = "127.0.0.1:9090"
	originReq.Header.Set("Origin", "https://evil.example")
	originRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(originRec, originReq)
	if originRec.Code != http.StatusForbidden {
		t.Fatalf("Origin header on /stats got status %d, want 403", originRec.Code)
	}
}

func TestRunServerStartFailureReturnsImmediately(t *testing.T) {
	var lc net.ListenConfig
	occupied, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()

	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.ServerConfig{
		Listen:     occupied.Addr().String(),
		Transport:  "h2c",
		Path:       "/start-failure",
		PrivateKey: base64.RawURLEncoding.EncodeToString(priv),
		PSK:        base64.RawURLEncoding.EncodeToString(psk[:]),
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "server.json")
	if err = os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	runErr := runServer(ctx, []string{"-c", cfgPath})
	elapsed := time.Since(start)
	if runErr == nil {
		t.Fatal("runServer succeeded on an already occupied port")
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("runServer took %v to return after listener startup failure; shutdown timeout was not bypassed", elapsed)
	}
}

func TestBuildServerH2ConfigForwardsFlags(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	rawJSON, err := json.Marshal(map[string]any{
		"listen":                  "127.0.0.1:8443",
		"transport":               "h2c",
		"path":                    "/cfg-forward",
		"private_key":             base64.RawURLEncoding.EncodeToString(priv),
		"psk":                     base64.RawURLEncoding.EncodeToString(psk[:]),
		"split_h1_early_response": true,
		"trust_proxy_headers":     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "server.json")
	if err = os.WriteFile(cfgPath, rawJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(cfg.PrivateKeyBytes[:], cfg.UserCredentials)
	if err != nil {
		t.Fatalf("NewServerContextWithUsers: %v", err)
	}

	onLink := func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error {
		return nil
	}
	h2Cfg := buildServerH2Config(cfg, srvCtx, onLink)
	if !h2Cfg.SplitH1EarlyResponse {
		t.Fatal("buildServerH2Config did not forward SplitH1EarlyResponse")
	}
	if !h2Cfg.TrustProxyHeaders {
		t.Fatal("buildServerH2Config did not forward TrustProxyHeaders")
	}
	if h2Cfg.Listen != cfg.Listen || h2Cfg.Transport != cfg.Transport || h2Cfg.Path != cfg.Path {
		t.Fatalf("buildServerH2Config lost basic fields: got %+v", h2Cfg)
	}

	srv, err := h2.NewServer(h2Cfg)
	if err != nil {
		t.Fatalf("h2.NewServer(buildServerH2Config): %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
}

func TestBuildClientH2ConfigForwardsTLSCertSHA256(t *testing.T) {
	_, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	const wantPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rawJSON, err := json.Marshal(map[string]any{
		"socks5_listen":   "127.0.0.1:10808",
		"server_addr":     "example.com:443",
		"server_pub_key":  base64.RawURLEncoding.EncodeToString(pub),
		"psk":             base64.RawURLEncoding.EncodeToString(psk[:]),
		"path":            "/cfg-forward",
		"tls_cert_sha256": wantPin,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "client.json")
	if err = os.WriteFile(cfgPath, rawJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadClientConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}
	h2Cfg := buildClientH2Config(cfg)
	if h2Cfg.TLSCertSHA256 != wantPin {
		t.Fatalf("buildClientH2Config TLSCertSHA256 = %q, want %q", h2Cfg.TLSCertSHA256, wantPin)
	}
	if h2Cfg.ServerAddr != cfg.ServerAddr || h2Cfg.Path != cfg.Path || h2Cfg.SNI != cfg.SNI {
		t.Fatalf("buildClientH2Config lost basic fields: got %+v", h2Cfg)
	}

	tr, err := h2.NewClientTransport(h2Cfg)
	if err != nil {
		t.Fatalf("h2.NewClientTransport(buildClientH2Config): %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("tr.Close: %v", err)
	}
}
