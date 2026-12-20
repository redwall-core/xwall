package xdrop

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

func TestXDropGDrivePermanentErrorsWrapCarrierErrPermanent(t *testing.T) {
	cases := []struct {
		name          string
		tokenStatus   int
		tokenBody     string
		apiStatus     int
		apiBody       string
		wantPermanent bool
		op            string // "put" or "list"
	}{
		{
			name:          "Put_403_InsufficientPermissions",
			tokenStatus:   http.StatusOK,
			tokenBody:     `{"access_token":"tok1","expires_in":3600}`,
			apiStatus:     http.StatusForbidden,
			apiBody:       `{"error":{"code":403,"errors":[{"reason":"insufficientPermissions"}]}}`,
			wantPermanent: true,
			op:            "put",
		},
		{
			name:          "Put_401_Unauthorized",
			tokenStatus:   http.StatusOK,
			tokenBody:     `{"access_token":"tok1","expires_in":3600}`,
			apiStatus:     http.StatusUnauthorized,
			apiBody:       `{"error":{"code":401,"message":"Invalid Credentials"}}`,
			wantPermanent: true,
			op:            "put",
		},
		{
			name:          "OAuth_400_InvalidGrant",
			tokenStatus:   http.StatusBadRequest,
			tokenBody:     `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`,
			apiStatus:     http.StatusOK,
			apiBody:       `{}`,
			wantPermanent: true,
			op:            "put",
		},
		{
			name:          "Put_404_RootFolderNotFound",
			tokenStatus:   http.StatusOK,
			tokenBody:     `{"access_token":"tok1","expires_in":3600}`,
			apiStatus:     http.StatusNotFound,
			apiBody:       `{"error":{"code":404,"errors":[{"reason":"notFound"}]}}`,
			wantPermanent: true,
			op:            "put",
		},
		{
			name:          "List_404_RootFolderNotFound",
			tokenStatus:   http.StatusOK,
			tokenBody:     `{"access_token":"tok1","expires_in":3600}`,
			apiStatus:     http.StatusNotFound,
			apiBody:       `{"error":{"code":404,"errors":[{"reason":"notFound"}]}}`,
			wantPermanent: true,
			op:            "list",
		},
		{
			name:          "Put_403_RateLimitExceeded_NotPermanent",
			tokenStatus:   http.StatusOK,
			tokenBody:     `{"access_token":"tok1","expires_in":3600}`,
			apiStatus:     http.StatusForbidden,
			apiBody:       `{"error":{"code":403,"errors":[{"reason":"rateLimitExceeded"}]}}`,
			wantPermanent: false,
			op:            "put",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					w.WriteHeader(tc.tokenStatus)
					_, _ = io.WriteString(w, tc.tokenBody)
					return
				}
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(tc.apiStatus)
				_, _ = io.WriteString(w, tc.apiBody)
			}))
			defer srv.Close()

			be, err := NewGDriveBackend(GDriveConfig{
				ClientID:          "cid",
				ClientSecret:      "csec",
				RefreshToken:      "rtok",
				FolderID:          "folder123",
				TokenURL:          srv.URL + "/token",
				APIBaseURL:        srv.URL,
				AllowInsecureHTTP: true,
				HTTPTimeout:       2 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewGDriveBackend: %v", err)
			}
			defer func() { _ = be.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var opErr error
			if tc.op == "list" {
				_, opErr = be.List(ctx, "xwall/k/", 10)
			} else {
				opErr = be.Put(ctx, "xwall/s/u/l/c2s/000000000000", []byte("data"))
			}
			if opErr == nil {
				t.Fatal("expected error, got nil")
			}
			gotPerm := errors.Is(opErr, carrier.ErrPermanent)
			if gotPerm != tc.wantPermanent {
				t.Fatalf("errors.Is(err, carrier.ErrPermanent) = %v, want %v (err=%v)", gotPerm, tc.wantPermanent, opErr)
			}
			if tc.wantPermanent && !errors.Is(opErr, ErrPermanentStorage) {
				t.Fatalf("expected ErrPermanentStorage wrapping, got %v", opErr)
			}
		})
	}
}

func TestXDropIsTransientNetErrSingleAttemptOnCertPinMismatch(t *testing.T) {
	// Unit checks on isTransientNetErr.
	if isTransientNetErr(&url.Error{Op: "Post", URL: "https://example.com", Err: carrier.ErrPermanent}) {
		t.Fatal("isTransientNetErr must return false for wrapped carrier.ErrPermanent")
	}
	if isTransientNetErr(&url.Error{Op: "Get", URL: "https://example.com", Err: x509.UnknownAuthorityError{}}) {
		t.Fatal("isTransientNetErr must return false for x509.UnknownAuthorityError")
	}
	if isTransientNetErr(&url.Error{Op: "Get", URL: "https://example.com", Err: x509.HostnameError{}}) {
		t.Fatal("isTransientNetErr must return false for x509.HostnameError")
	}

	// Counting TLS server to verify 1 attempt (not 3-4) on bad tls_cert_sha256.
	var tlsAccepts atomic.Int64
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	countingDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		tlsAccepts.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	badPin := strings.Repeat("00", 32)

	t.Run("GDrive_SingleAttemptOnPinMismatch", func(t *testing.T) {
		tlsAccepts.Store(0)
		be, err := NewGDriveBackend(GDriveConfig{
			ClientID:           "cid",
			ClientSecret:       "csec",
			RefreshToken:       "rtok",
			FolderID:           "folder123",
			TokenURL:           tlsSrv.URL + "/token",
			APIBaseURL:         tlsSrv.URL,
			TLSCertSHA256:      badPin,
			TokenTLSCertSHA256: badPin,
			DialBase:           countingDial,
			HTTPTimeout:        2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewGDriveBackend: %v", err)
		}
		defer func() { _ = be.Close() }()

		err = be.Put(context.Background(), "xwall/k/u", []byte("x"))
		if !errors.Is(err, carrier.ErrPermanent) {
			t.Fatalf("expected carrier.ErrPermanent, got %v", err)
		}
		if got := tlsAccepts.Load(); got != 1 {
			t.Fatalf("expected exactly 1 TLS dial attempt on pin mismatch, got %d", got)
		}
	})

	t.Run("S3_SingleAttemptOnPinMismatch", func(t *testing.T) {
		tlsAccepts.Store(0)
		be, err := NewS3Backend(S3Config{
			Endpoint:      tlsSrv.URL,
			Region:        "us-east-1",
			Bucket:        "testbucket",
			AccessKey:     "ak",
			SecretKey:     "sk",
			PathStyle:     true,
			TLSCertSHA256: badPin,
			DialBase:      countingDial,
			HTTPTimeout:   2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewS3Backend: %v", err)
		}
		defer func() { _ = be.Close() }()

		err = be.Put(context.Background(), "xwall/k/u", []byte("x"))
		if !errors.Is(err, carrier.ErrPermanent) {
			t.Fatalf("expected carrier.ErrPermanent, got %v", err)
		}
		if got := tlsAccepts.Load(); got != 1 {
			t.Fatalf("expected exactly 1 TLS dial attempt on S3 pin mismatch, got %d", got)
		}
	})

	t.Run("LinkSendBatch_SingleDialOnPinMismatch", func(t *testing.T) {
		tlsAccepts.Store(0)
		be, err := NewS3Backend(S3Config{
			Endpoint:      tlsSrv.URL,
			Region:        "us-east-1",
			Bucket:        "testbucket",
			AccessKey:     "ak",
			SecretKey:     "sk",
			PathStyle:     true,
			TLSCertSHA256: badPin,
			DialBase:      countingDial,
			HTTPTimeout:   2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewS3Backend: %v", err)
		}
		defer func() { _ = be.Close() }()

		nc, err := Config{
			Prefix:       "xwall",
			SegmentBytes: 64 << 10,
			SendInterval: 10 * time.Millisecond,
			ActivePoll:   50 * time.Millisecond,
			WakeMaxPoll:  100 * time.Millisecond,
			SleepAfter:   5 * time.Second,
			SleepPoll:    5 * time.Second,
			SessionTTL:   10 * time.Second,
			NoPollJitter: true,
			Concurrency:  1,
		}.normalize()
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}

		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		var psk [32]byte
		if _, err := rand.Read(psk[:]); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		var putCalls atomic.Int64
		wrappedBe := &countingPutBackend{StorageBackend: be, puts: &putCalls}

		lnk := newLink(linkParams{
			id:        1,
			role:      carrier.DirectionBidirectional,
			isClient:  true,
			backend:   wrappedBe,
			cfg:       nc,
			userTag:   "user1",
			linkIDHex: "0011223344556677",
			knockKey:  "xwall/k/user1",
			serverPub: priv.PublicKey().Bytes(),
			psk:       psk[:],
		})
		defer func() { _ = lnk.Close() }()

		if err := lnk.SendBatch(context.Background(), []byte("pin-mismatch-payload")); err != nil {
			t.Fatalf("SendBatch: %v", err)
		}
		select {
		case <-lnk.ctx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("Link did not fail fast on tls_cert_sha256 pin mismatch")
		}
		lnk.sendMu.Lock()
		sendErr := lnk.sendErr
		lnk.sendMu.Unlock()
		if !errors.Is(sendErr, carrier.ErrPermanent) {
			t.Fatalf("expected carrier.ErrPermanent in Link.sendErr, got %v", sendErr)
		}
		if got := putCalls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 Put attempt from Link.SendBatch on pin mismatch, got %d", got)
		}
		if got := tlsAccepts.Load(); got < 1 || got > 2 {
			t.Fatalf("expected 1..2 TLS dial attempts (1 Put + at most 1 concurrent Get) on pin mismatch, got %d", got)
		}
	})
}

type countingPutBackend struct {
	StorageBackend
	puts *atomic.Int64
}

func (c *countingPutBackend) Put(ctx context.Context, key string, body []byte) error {
	c.puts.Add(1)
	return c.StorageBackend.Put(ctx, key, body)
}

type countingMemBackend struct {
	mu    sync.Mutex
	objs  map[string][]byte
	gets  atomic.Int64
	puts  atomic.Int64
	getCh chan struct{}
}

func newCountingMemBackend() *countingMemBackend {
	return &countingMemBackend{
		objs:  make(map[string][]byte),
		getCh: make(chan struct{}, 64),
	}
}

func (m *countingMemBackend) Put(_ context.Context, key string, body []byte) error {
	m.puts.Add(1)
	m.mu.Lock()
	cp := make([]byte, len(body))
	copy(cp, body)
	m.objs[key] = cp
	m.mu.Unlock()
	return nil
}

func (m *countingMemBackend) Get(_ context.Context, key string, _ int64) ([]byte, int64, bool, error) {
	m.gets.Add(1)
	select {
	case m.getCh <- struct{}{}:
	default:
	}
	m.mu.Lock()
	b, ok := m.objs[key]
	m.mu.Unlock()
	if !ok {
		return nil, 0, false, nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, int64(len(cp)), true, nil
}

func (m *countingMemBackend) List(_ context.Context, _ string, _ int) ([]ObjectMeta, error) {
	return nil, nil
}

func (m *countingMemBackend) DeleteBatch(_ context.Context, keys []string) error {
	m.mu.Lock()
	for _, k := range keys {
		delete(m.objs, k)
	}
	m.mu.Unlock()
	return nil
}

func (m *countingMemBackend) Close() error { return nil }

func TestXDropSleepAfterTransitionsLinkToSleepAndWakesOnSend(t *testing.T) {
	be := newCountingMemBackend()
	nc, err := Config{
		Prefix:       "xwall",
		SegmentBytes: 64 << 10,
		SendInterval: 10 * time.Millisecond,
		ActivePoll:   15 * time.Millisecond,
		WakeMaxPoll:  30 * time.Millisecond,
		SleepAfter:   100 * time.Millisecond,
		SleepPoll:    800 * time.Millisecond,
		SessionTTL:   10 * time.Second,
		NoPollJitter: true,
		Concurrency:  1,
	}.normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}

	lnk := newLink(linkParams{
		id:        1,
		role:      carrier.DirectionBidirectional,
		isClient:  false,
		backend:   be,
		cfg:       nc,
		userTag:   "user1",
		linkIDHex: "0011223344556677",
	})
	defer func() { _ = lnk.Close() }()

	// Wait past SleepAfter (100ms) so the link enters Sleep phase (800ms poll).
	time.Sleep(160 * time.Millisecond)
	getsBeforeSleepWindow := be.gets.Load()
	if getsBeforeSleepWindow < 2 {
		t.Fatalf("expected active/wake polling before SleepAfter, got %d gets", getsBeforeSleepWindow)
	}

	// During a 300ms idle window while in Sleep (800ms interval), at most 1 GET should occur
	// (without SleepAfter wired up, WakeMaxPoll=30ms would issue ~10 GETs).
	time.Sleep(300 * time.Millisecond)
	getsDuringSleep := be.gets.Load() - getsBeforeSleepWindow
	if getsDuringSleep > 1 {
		t.Fatalf("expected <= 1 GET during 300ms sleep window (SleepPoll=800ms), got %d", getsDuringSleep)
	}

	// Sending a batch while in Sleep must wake recvLoop immediately (< 200ms) instead of waiting 800ms.
	for len(be.getCh) > 0 {
		<-be.getCh
	}
	start := time.Now()
	if err := lnk.SendBatch(context.Background(), []byte("wake-up")); err != nil {
		t.Fatalf("SendBatch: %v", err)
	}
	select {
	case <-be.getCh:
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Fatalf("recvLoop did not wake promptly after SendBatch: %v", elapsed)
		}
	case <-time.After(350 * time.Millisecond):
		t.Fatal("recvLoop stayed asleep after SendBatch")
	}
}
