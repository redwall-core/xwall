package xdrop

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestS3BackendBlocksRedirects(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			var trapHits atomic.Int64
			trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				trapHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer trapSrv.Close()

			var stealPathHits atomic.Int64
			s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/steal" {
					stealPathHits.Add(1)
					w.WriteHeader(http.StatusOK)
					return
				}
				http.Redirect(w, r, trapSrv.URL+"/steal", status)
			}))
			defer s3Srv.Close()

			b, err := NewS3Backend(S3Config{
				Endpoint:          s3Srv.URL,
				Region:            "us-east-1",
				Bucket:            "test-bucket",
				AccessKey:         "AKIA_TEST_KEY",
				SecretKey:         "TEST_SECRET_KEY",
				PathStyle:         true,
				AllowInsecureHTTP: true,
				HTTPTimeout:       5 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewS3Backend: %v", err)
			}
			defer func() { _ = b.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if _, _, _, err := b.Get(ctx, "k/obj", 0); err == nil {
				t.Fatalf("Get on %d redirect unexpectedly succeeded", status)
			}
			if err := b.Put(ctx, "k/obj", []byte("payload")); err == nil {
				t.Fatalf("Put on %d redirect unexpectedly succeeded", status)
			}
			if got := trapHits.Load(); got != 0 {
				t.Fatalf("trap server received %d hits on %d redirect, want 0", got, status)
			}
			if got := stealPathHits.Load(); got != 0 {
				t.Fatalf("redirect target /steal received %d hits on %d redirect, want 0", got, status)
			}
		})
	}
}

func TestGDriveBackendBlocksRedirects(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status)+"_TokenURL", func(t *testing.T) {
			t.Parallel()

			var trapHits atomic.Int64
			trapSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				trapHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "stolen",
					"expires_in":   3600,
				})
			}))
			defer trapSrv.Close()

			oauthSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, trapSrv.URL+"/steal-oauth", status)
			}))
			defer oauthSrv.Close()

			pool := x509.NewCertPool()
			pool.AddCert(trapSrv.Certificate())
			pool.AddCert(oauthSrv.Certificate())

			b, err := NewGDriveBackend(GDriveConfig{
				FolderID:     "test-folder",
				ClientID:     "test-client-id",
				ClientSecret: "test-client-secret",
				RefreshToken: "test-refresh-token",
				TokenURL:     oauthSrv.URL + "/token",
				APIBaseURL:   oauthSrv.URL,
				RootCAs:      pool,
				HTTPTimeout:  5 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewGDriveBackend: %v", err)
			}
			defer func() { _ = b.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if _, _, _, err := b.Get(ctx, "k/obj", 0); err == nil {
				t.Fatalf("Get on token_url %d redirect unexpectedly succeeded", status)
			}
			if got := trapHits.Load(); got != 0 {
				t.Fatalf("trap server received %d hits on token_url %d redirect, want 0", got, status)
			}
		})

		t.Run(http.StatusText(status)+"_API", func(t *testing.T) {
			t.Parallel()

			var trapHits atomic.Int64
			trapSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				trapHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer trapSrv.Close()

			apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" && r.Method == http.MethodPost {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "valid-test-token",
						"expires_in":   3600,
					})
					return
				}
				http.Redirect(w, r, trapSrv.URL+"/steal-api", status)
			}))
			defer apiSrv.Close()

			pool := x509.NewCertPool()
			pool.AddCert(trapSrv.Certificate())
			pool.AddCert(apiSrv.Certificate())

			b, err := NewGDriveBackend(GDriveConfig{
				FolderID:     "test-folder",
				ClientID:     "test-client-id",
				ClientSecret: "test-client-secret",
				RefreshToken: "test-refresh-token",
				TokenURL:     apiSrv.URL + "/token",
				APIBaseURL:   apiSrv.URL,
				RootCAs:      pool,
				HTTPTimeout:  5 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewGDriveBackend: %v", err)
			}
			defer func() { _ = b.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if _, _, _, err := b.Get(ctx, "k/obj", 0); err == nil {
				t.Fatalf("Get on API %d redirect unexpectedly succeeded", status)
			}
			if err := b.Put(ctx, "k/obj", []byte("payload")); err == nil {
				t.Fatalf("Put on API %d redirect unexpectedly succeeded", status)
			}
			if got := trapHits.Load(); got != 0 {
				t.Fatalf("trap server received %d hits on API %d redirect, want 0", got, status)
			}
		})
	}
}

func TestGDriveOAuthSingleflightLeaderCancelDoesNotPoisonWaiters(t *testing.T) {
	t.Parallel()

	t.Run("LeaderCancelDoesNotPoisonWaiter", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{}, 4)
		oauthSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started <- struct{}{}
			select {
			case <-time.After(200 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "fresh-token",
				"expires_in":   3600,
			})
		}))
		defer oauthSrv.Close()

		pool := x509.NewCertPool()
		pool.AddCert(oauthSrv.Certificate())

		b, err := NewGDriveBackend(GDriveConfig{
			FolderID:     "test-folder",
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			RefreshToken: "test-refresh-token",
			TokenURL:     oauthSrv.URL + "/token",
			APIBaseURL:   oauthSrv.URL,
			RootCAs:      pool,
			HTTPTimeout:  5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewGDriveBackend: %v", err)
		}
		defer func() { _ = b.Close() }()

		ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel1()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel2()

		type res struct {
			tok string
			err error
		}
		ch1 := make(chan res, 1)
		ch2 := make(chan res, 1)

		go func() {
			tok, err := b.getAccessToken(ctx1)
			ch1 <- res{tok, err}
		}()

		// Wait until the leader's OAuth HTTP request is actually in flight so goroutine 2 joins singleflight.
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for OAuth request to start")
		}

		go func() {
			tok, err := b.getAccessToken(ctx2)
			ch2 <- res{tok, err}
		}()

		r1 := <-ch1
		if r1.err == nil {
			t.Fatalf("leader expected context error, got nil (tok=%q)", r1.tok)
		}
		r2 := <-ch2
		if r2.err != nil {
			t.Fatalf("waiter failed after leader cancel: %v", r2.err)
		}
		if r2.tok != "fresh-token" {
			t.Fatalf("waiter token = %q, want %q", r2.tok, "fresh-token")
		}
	})

	t.Run("CloseCancelsBackgroundRefresh", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{}, 2)
		handlerDone := make(chan struct{}, 2)
		release := make(chan struct{})
		oauthSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			started <- struct{}{}
			select {
			case <-r.Context().Done():
			case <-release:
			}
			handlerDone <- struct{}{}
		}))
		defer func() {
			close(release)
			oauthSrv.Close()
		}()

		pool := x509.NewCertPool()
		pool.AddCert(oauthSrv.Certificate())

		b, err := NewGDriveBackend(GDriveConfig{
			FolderID:     "test-folder",
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			RefreshToken: "test-refresh-token",
			TokenURL:     oauthSrv.URL + "/token",
			APIBaseURL:   oauthSrv.URL,
			RootCAs:      pool,
			HTTPTimeout:  10 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewGDriveBackend: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, gerr := b.getAccessToken(ctx)
			done <- gerr
		}()

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for OAuth request to start")
		}

		if gerr := <-done; gerr == nil {
			t.Fatal("expected caller context timeout error, got nil")
		}
		b.tokenMu.Lock()
		inFlight := b.refreshInFlight
		b.tokenMu.Unlock()
		if inFlight == nil {
			t.Fatal("expected background refresh goroutine to still be in flight before Close()")
		}

		if err := b.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		select {
		case <-inFlight.done:
		case <-time.After(2 * time.Second):
			t.Fatal("background OAuth refresh goroutine did not exit on Close()")
		}

		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("background OAuth refresh did not cancel on Close()")
		}
	})
}

func TestXDropClientTransportCloseZeroizesPSK(t *testing.T) {
	t.Parallel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := bytes.Repeat([]byte{0xA5}, 32)
	mock := newMockS3Server(t, "", true)
	b, _ := newTestS3Pair(t, mock)

	tr, err := NewClientTransport(ClientConfig{
		Config:       fastTestXDropConfig(),
		Backend:      b,
		ServerPubKey: priv.PublicKey().Bytes(),
		PSK:          psk,
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i, v := range tr.psk {
		if v != 0 {
			t.Fatalf("tr.psk[%d] = 0x%02x after Close(), want 0", i, v)
		}
	}
}

func TestXDropPrefixAlphabetValidation(t *testing.T) {
	t.Parallel()

	invalid := []string{
		"foo bar",
		"foo\x00bar",
		"foo\nbar",
		"foo<xml>",
		"foo?query=1",
		"foo#frag",
		"foo%20bar",
		"foo&bar",
		"foo'bar",
		`foo"bar`,
		"foo..bar",
		"foo//bar",
	}
	for _, pfx := range invalid {
		cfg := fastTestXDropConfig()
		cfg.Prefix = pfx
		if _, err := cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Prefix %q: normalize() err = %v, want ErrInvalidConfig", pfx, err)
		}
	}

	valid := []string{
		"xdrop",
		"v2/prod_node-01.eu",
		"A-Z_0-9/sub.dir",
	}
	for _, pfx := range valid {
		cfg := fastTestXDropConfig()
		cfg.Prefix = pfx
		if _, err := cfg.normalize(); err != nil {
			t.Fatalf("Prefix %q: unexpected error: %v", pfx, err)
		}
	}
}

func TestS3BuildRequestSetsRawPath(t *testing.T) {
	t.Parallel()

	b, err := NewS3Backend(S3Config{
		Endpoint:          "http://127.0.0.1:9000",
		Region:            "us-east-1",
		Bucket:            "my-bucket",
		AccessKey:         "AKIA_TEST",
		SecretKey:         "SECRET_TEST",
		PathStyle:         true,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	defer func() { _ = b.Close() }()

	rawPath := "/my-bucket/prefix/file name+1.bin"
	req, err := b.buildRequest(context.Background(), http.MethodGet, rawPath, "", nil, nil)
	if err != nil {
		t.Fatalf("buildRequest: %v", err)
	}
	want := canonicalizeURI(rawPath)
	if req.URL.RawPath != want {
		t.Fatalf("req.URL.RawPath = %q, want %q", req.URL.RawPath, want)
	}
}

func TestGDriveBackendCloseZeroizesSecrets(t *testing.T) {
	t.Parallel()

	b, err := NewGDriveBackend(GDriveConfig{
		FolderID:     "test-folder",
		ClientID:     "test-client-id",
		ClientSecret: "super-secret-value",
		RefreshToken: "super-refresh-token",
	})
	if err != nil {
		t.Fatalf("NewGDriveBackend: %v", err)
	}
	if b.cfg.ClientSecret != "" || b.cfg.RefreshToken != "" {
		t.Fatalf("cfg secret strings were not cleared after copying to byte slices")
	}

	b.tokenMu.Lock()
	secretBuf := b.clientSecret
	refreshBuf := b.refreshToken
	b.tokenMu.Unlock()

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i, v := range secretBuf {
		if v != 0 {
			t.Fatalf("clientSecret[%d] = 0x%02x after Close(), want 0", i, v)
		}
	}
	for i, v := range refreshBuf {
		if v != 0 {
			t.Fatalf("refreshToken[%d] = 0x%02x after Close(), want 0", i, v)
		}
	}
}
