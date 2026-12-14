package xdrop

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSigV4OfficialVector(t *testing.T) {
	t.Parallel()
	// Official AWS S3 SigV4 GET Object test vector:
	// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "examplebucket.s3.amazonaws.com"
	req.Header.Set("Range", "bytes=0-9")

	ts := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signSigV4(
		req,
		nil,
		"AKIAIOSFODNN7EXAMPLE",
		[]byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
		nil,
		"us-east-1",
		"s3",
		ts,
	)

	got := req.Header.Get("Authorization")
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got != want {
		t.Fatalf("SigV4 official vector mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestS3BackendPutGetListDeleteAndSessionToken(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		pathStyle    bool
		sessionToken string
		useCertPin   bool
	}{
		{name: "path_style_with_token", pathStyle: true, sessionToken: "test-session-token-123"},
		{name: "virtual_hosted_fronting_pin", pathStyle: false, useCertPin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mock := newMockS3Server(t, tc.sessionToken, tc.pathStyle)
			u, err := url.Parse(mock.srv.URL)
			if err != nil {
				t.Fatalf("parse mock url: %v", err)
			}
			port, _ := strconv.Atoi(u.Port())

			cfg := S3Config{
				Endpoint:     mock.srv.URL,
				Region:       "ru-central1",
				Bucket:       "example-bucket",
				AccessKey:    "YOUR_ACCESS_KEY",
				SecretKey:    "YOUR_SECRET_KEY",
				SessionToken: tc.sessionToken,
				PathStyle:    tc.pathStyle,
				Fingerprint:  "chrome",
				RootCAs:      mock.rootCAs(),
			}
			if !tc.pathStyle {
				// Virtual-hosted mode connects to mock IP via FrontingAddr/FrontingPort
				// while SNI and HTTP Host carry example-bucket.example.com.
				cfg.Endpoint = "https://example.com"
				cfg.FrontingAddr = u.Hostname()
				cfg.FrontingPort = port
			}
			if tc.useCertPin {
				cfg.RootCAs = nil
				cfg.TLSCertSHA256 = mock.certSHA256Hex()
			}

			backend, err := NewS3Backend(cfg)
			if err != nil {
				t.Fatalf("NewS3Backend: %v", err)
			}
			defer func() { _ = backend.Close() }()

			ctx := context.Background()

			// 404 on missing object
			data, size, found, err := backend.Get(ctx, "sync/missing", 1024)
			if err != nil || found || size != 0 || data != nil {
				t.Fatalf("Get missing = (%v, %d, %v, %v), want (nil, 0, false, nil)", data, size, found, err)
			}

			// Put + Get
			payload1 := []byte("hello xdrop payload 1")
			payload2 := []byte("hello xdrop payload 2")
			if perr := backend.Put(ctx, "sync/a/0001", payload1); perr != nil {
				t.Fatalf("Put 1: %v", perr)
			}
			if perr := backend.Put(ctx, "sync/a/0002", payload2); perr != nil {
				t.Fatalf("Put 2: %v", perr)
			}

			got, size, found, err := backend.Get(ctx, "sync/a/0001", 1024)
			if err != nil || !found || size != int64(len(payload1)) || !bytes.Equal(got, payload1) {
				t.Fatalf("Get 1 = (%q, %d, %v, %v)", got, size, found, err)
			}

			// List
			items, err := backend.List(ctx, "sync/a/", 10)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(items) != 2 || items[0].Key != "sync/a/0001" || items[1].Key != "sync/a/0002" {
				t.Fatalf("List unexpected items: %+v", items)
			}

			// DeleteBatch (validates Content-MD5 in mock)
			if err := backend.DeleteBatch(ctx, []string{"sync/a/0001", "sync/a/0002"}); err != nil {
				t.Fatalf("DeleteBatch: %v", err)
			}
			if mock.objectCount() != 0 {
				t.Fatalf("expected 0 objects after DeleteBatch, got %d", mock.objectCount())
			}
			if mock.sigErrors.Load() != 0 {
				t.Fatalf("expected 0 SigV4 errors, got %d", mock.sigErrors.Load())
			}
			if mock.md5Errors.Load() != 0 {
				t.Fatalf("expected 0 Content-MD5 errors, got %d", mock.md5Errors.Load())
			}
		})
	}
}

func TestS3BackendGetOversizedRefusedWithoutDownloading(t *testing.T) {
	t.Parallel()
	mock := newMockS3Server(t, "", true)
	backend, err := NewS3Backend(S3Config{
		Endpoint:    mock.srv.URL,
		Region:      "ru-central1",
		Bucket:      "example-bucket",
		AccessKey:   "YOUR_ACCESS_KEY",
		SecretKey:   "YOUR_SECRET_KEY",
		PathStyle:   true,
		Fingerprint: "firefox",
		RootCAs:     mock.rootCAs(),
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	defer func() { _ = backend.Close() }()

	// Exact maxBytes+1 boundary test
	const maxBytes = 4096
	mock.putDirect("sync/boundary", make([]byte, maxBytes+1))
	data, size, found, err := backend.Get(context.Background(), "sync/boundary", maxBytes)
	if !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("Get maxBytes+1 err = %v, want ErrObjectTooLarge", err)
	}
	if !found || size != maxBytes+1 || data != nil {
		t.Fatalf("Get maxBytes+1 = (data=%v, size=%d, found=%v), want (nil, %d, true)", data != nil, size, found, maxBytes+1)
	}

	// Large 4 MiB object should be rejected immediately via Content-Length without streaming all 4 MiB.
	const hugeSize = 4 << 20
	mock.bytesServed.Store(0)
	mock.putDirect("sync/huge", make([]byte, hugeSize))
	data, size, found, err = backend.Get(context.Background(), "sync/huge", maxBytes)
	if !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("Get huge err = %v, want ErrObjectTooLarge", err)
	}
	if !found || size != hugeSize || data != nil {
		t.Fatalf("Get huge = (data=%v, size=%d, found=%v), want (nil, %d, true)", data != nil, size, found, hugeSize)
	}
	if served := mock.bytesServed.Load(); served >= hugeSize/2 {
		t.Fatalf("expected Get to abort before downloading huge body, server wrote %d/%d bytes", served, hugeSize)
	}
}

func TestApplyPollJitterDistribution(t *testing.T) {
	t.Parallel()
	const (
		base     = 1000 * time.Millisecond
		pct      = 25
		minFloor = 100 * time.Millisecond
		samples  = 1000
	)
	low := 750 * time.Millisecond
	high := 1250 * time.Millisecond

	var sum time.Duration
	minSeen := time.Hour
	maxSeen := time.Duration(0)
	for i := 0; i < samples; i++ {
		d := applyPollJitter(base, pct, minFloor)
		if d < low || d > high {
			t.Fatalf("sample %d out of range [%s, %s]: %s", i, low, high, d)
		}
		if d < minSeen {
			minSeen = d
		}
		if d > maxSeen {
			maxSeen = d
		}
		sum += d
	}
	mean := sum / samples
	if mean < 950*time.Millisecond || mean > 1050*time.Millisecond {
		t.Fatalf("mean %s outside expected [950ms, 1050ms]", mean)
	}
	if maxSeen-minSeen < 350*time.Millisecond {
		t.Fatalf("jitter spread too narrow: min=%s max=%s", minSeen, maxSeen)
	}

	// Floor enforcement
	floored := applyPollJitter(50*time.Millisecond, 50, 80*time.Millisecond)
	if floored < 80*time.Millisecond {
		t.Fatalf("expected >= floor 80ms, got %s", floored)
	}
	// Zero pct returns exact base
	exact := applyPollJitter(base, 0, minFloor)
	if exact != base {
		t.Fatalf("pct=0 returned %s, want %s", exact, base)
	}
}

func TestIsNightTimeMidnightWrap(t *testing.T) {
	t.Parallel()
	startMin, endMin, enabled, err := parseNightHours("23:00-07:00")
	if err != nil || !enabled {
		t.Fatalf("parseNightHours(23:00-07:00): enabled=%v err=%v", enabled, err)
	}

	// UTC+3: 23:00 local == 20:00 UTC, 07:00 local == 04:00 UTC
	cases := []struct {
		utc    time.Time
		offset int
		want   bool
	}{
		{time.Date(2026, 6, 1, 19, 59, 0, 0, time.UTC), 3, false}, // 22:59 UTC+3
		{time.Date(2026, 6, 1, 20, 0, 0, 0, time.UTC), 3, true},   // 23:00 UTC+3
		{time.Date(2026, 6, 1, 23, 30, 0, 0, time.UTC), 3, true},  // 02:30 UTC+3
		{time.Date(2026, 6, 2, 3, 59, 0, 0, time.UTC), 3, true},   // 06:59 UTC+3
		{time.Date(2026, 6, 2, 4, 0, 0, 0, time.UTC), 3, false},   // 07:00 UTC+3
		{time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC), 3, false},  // 15:00 UTC+3

		// UTC-5: 23:00 local == 04:00 UTC, 07:00 local == 12:00 UTC
		{time.Date(2026, 6, 1, 3, 59, 0, 0, time.UTC), -5, false}, // 22:59 UTC-5
		{time.Date(2026, 6, 1, 4, 0, 0, 0, time.UTC), -5, true},   // 23:00 UTC-5
		{time.Date(2026, 6, 1, 8, 15, 0, 0, time.UTC), -5, true},  // 03:15 UTC-5
		{time.Date(2026, 6, 1, 11, 59, 0, 0, time.UTC), -5, true}, // 06:59 UTC-5
		{time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), -5, false}, // 07:00 UTC-5
	}
	for _, tc := range cases {
		got := isNightTime(tc.utc, startMin, endMin, tc.offset)
		if got != tc.want {
			t.Errorf("isNightTime(%s, offset=%d) = %v, want %v", tc.utc.Format(time.RFC3339), tc.offset, got, tc.want)
		}
	}

	// Non-wrapping daytime range 01:00-05:00
	s2, e2, en2, err := parseNightHours("01:00-05:00")
	if err != nil || !en2 {
		t.Fatalf("parseNightHours(01:00-05:00): %v", err)
	}
	if !isNightTime(time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC), s2, e2, 0) {
		t.Fatal("expected 03:00 UTC in 01:00-05:00")
	}
	if isNightTime(time.Date(2026, 6, 1, 5, 0, 0, 0, time.UTC), s2, e2, 0) {
		t.Fatal("expected 05:00 UTC outside [01:00, 05:00)")
	}

	// Invalid night hours
	for _, bad := range []string{"25:00-07:00", "23:00", "23:00-23:00", "ab:cd-07:00"} {
		if _, _, _, err := parseNightHours(bad); err == nil {
			t.Errorf("parseNightHours(%q) succeeded, want error", bad)
		}
	}

	// DeriveUserTag determinism and format
	tag1 := DeriveUserTag([]byte("0123456789abcdef0123456789abcdef"))
	tag2 := DeriveUserTag([]byte("0123456789abcdef0123456789abcdef"))
	tag3 := DeriveUserTag([]byte("fedcba9876543210fedcba9876543210"))
	if len(tag1) != 16 || tag1 != tag2 || tag1 == tag3 || tag1 != strings.ToLower(tag1) {
		t.Fatalf("DeriveUserTag unexpected: tag1=%q tag2=%q tag3=%q", tag1, tag2, tag3)
	}
}

func TestS3Backend403AccessDeniedAsNotFoundVsBadCredentials(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		remoteAddrs = make(map[string]int)
		objects     = make(map[string][]byte)
		mode        = "access_denied" // "access_denied", "sig_mismatch", "put_denied"
	)

	longPad := strings.Repeat("x", 1024)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs[r.RemoteAddr]++
		curMode := mode
		mu.Unlock()

		key := strings.TrimPrefix(r.URL.Path, "/example-bucket/")
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if ok {
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			if curMode == "sig_mismatch" {
				_, _ = w.Write([]byte("<Error><Code>SignatureDoesNotMatch</Code><Message>" + longPad + "</Message></Error>"))
			} else {
				_, _ = w.Write([]byte("<Error><Code>AccessDenied</Code><Message>" + longPad + "</Message></Error>"))
			}
		case http.MethodPut:
			if curMode == "put_denied" {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("<Error><Code>AccessDenied</Code><Message>" + longPad + "</Message></Error>"))
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	_ = pool
	rootPool := newMockCertPool(srv)

	backend, err := NewS3Backend(S3Config{
		Endpoint:         srv.URL,
		Region:           "ru-central1",
		Bucket:           "example-bucket",
		AccessKey:        "YOUR_ACCESS_KEY",
		SecretKey:        "YOUR_SECRET_KEY",
		PathStyle:        true,
		Fingerprint:      "chrome",
		RootCAs:          rootPool,
		Allow403NotFound: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	defer func() { _ = backend.Close() }()

	ctx := context.Background()

	// 1. Multiple GETs on missing keys returning 403 AccessDenied (>512 B body)
	// MUST return (nil, 0, false, nil) and reuse the keep-alive TCP socket.
	for i := 0; i < 4; i++ {
		data, sz, found, gerr := backend.Get(ctx, "sync/u/user/link/s2c/000000000000", 4096)
		if gerr != nil || found || sz != 0 || data != nil {
			t.Fatalf("iter %d: Get 403 AccessDenied = (%v, %d, %v, %v), want (nil, 0, false, nil)", i, data, sz, found, gerr)
		}
	}
	mu.Lock()
	connCount := len(remoteAddrs)
	mu.Unlock()
	if connCount != 1 {
		t.Fatalf("expected HTTP keep-alive reuse (1 TCP connection), got %d distinct RemoteAddrs", connCount)
	}

	// 2. ErrMissingSegment must trigger when seq 0 returns 403 AccessDenied and seq 1 exists.
	mu.Lock()
	objects["sync/u/user/link/s2c/000000000001"] = []byte{0, 0, 0, 4, 't', 'e', 's', 't'}
	mu.Unlock()
	cfg, err := (Config{
		Prefix:                "sync",
		SegmentBytes:          64 << 10,
		ActivePoll:            10 * time.Millisecond,
		WakeMaxPoll:           20 * time.Millisecond,
		SleepPoll:             20 * time.Millisecond,
		Concurrency:           2,
		MissingSegmentTimeout: 60 * time.Millisecond,
		NoPollJitter:          true,
	}).normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	lnk := newLink(linkParams{
		id:        1,
		isClient:  true,
		backend:   backend,
		cfg:       cfg,
		userTag:   "user",
		linkIDHex: "link",
	})
	// Prime seq 1 prefetch by manually putting seq 0 then letting seq 1 fail? Even simpler:
	// seq 0 is missing (403 AccessDenied), seq 1 is present, so let's put seq 0 first to trigger prefetch of seq 1 and 2,
	// with seq 1 missing and seq 2 present.
	mu.Lock()
	objects["sync/u/user/link/s2c/000000000000"] = []byte{0, 0, 0, 4, 's', 'e', 'q', '0'}
	delete(objects, "sync/u/user/link/s2c/000000000001")
	objects["sync/u/user/link/s2c/000000000002"] = []byte{0, 0, 0, 4, 's', 'e', 'q', '2'}
	mu.Unlock()

	rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
	defer rcancel()
	buf := make([]byte, 1024)
	n, rerr := lnk.RecvBatch(rctx, buf)
	if rerr != nil || string(buf[:n]) != "seq0" {
		t.Fatalf("RecvBatch seq0 = (%q, %v), want seq0", buf[:n], rerr)
	}
	_, rerr = lnk.RecvBatch(rctx, buf)
	if !errors.Is(rerr, ErrMissingSegment) {
		t.Fatalf("RecvBatch with missing seq1 (403 AccessDenied) = %v, want ErrMissingSegment", rerr)
	}
	_ = lnk.Close()

	// 3. 403 SignatureDoesNotMatch MUST return an error even with Allow403NotFound=true.
	mu.Lock()
	mode = "sig_mismatch"
	mu.Unlock()
	if _, _, _, gerr := backend.Get(ctx, "sync/missing", 4096); gerr == nil {
		t.Fatalf("expected error on 403 SignatureDoesNotMatch, got nil")
	}

	// 4. 403 AccessDenied on Put MUST always return an error.
	mu.Lock()
	mode = "put_denied"
	mu.Unlock()
	if perr := backend.Put(ctx, "sync/k/test", []byte("hi")); perr == nil {
		t.Fatalf("expected error on 403 AccessDenied Put, got nil")
	}
}

func newMockCertPool(srv *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func TestS3DeleteObjectsParsesPartial200Errors(t *testing.T) {
	t.Parallel()

	var (
		mu             sync.Mutex
		individualDels []string
		failSingleDel  bool
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Error><Key>sync/gone</Key><Code>NoSuchKey</Code><Message>not found</Message></Error>
  <Error><Key>sync/stuck</Key><Code>InternalError</Code><Message>please retry</Message></Error>
</DeleteResult>`))
			return
		}
		if r.Method == http.MethodDelete {
			key := strings.TrimPrefix(r.URL.Path, "/example-bucket/")
			mu.Lock()
			individualDels = append(individualDels, key)
			shouldFail := failSingleDel
			mu.Unlock()
			if shouldFail {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()

	backend, err := NewS3Backend(S3Config{
		Endpoint:    srv.URL,
		Region:      "ru-central1",
		Bucket:      "example-bucket",
		AccessKey:   "YOUR_ACCESS_KEY",
		SecretKey:   "YOUR_SECRET_KEY",
		PathStyle:   true,
		Fingerprint: "chrome",
		RootCAs:     newMockCertPool(srv),
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	defer func() { _ = backend.Close() }()

	// Case 1: partial 200 error triggers individual DELETE fallback ONLY for non-NoSuchKey failed keys.
	if err := backend.DeleteBatch(context.Background(), []string{"sync/ok", "sync/gone", "sync/stuck"}); err != nil {
		t.Fatalf("DeleteBatch with recoverable partial error: %v", err)
	}
	mu.Lock()
	gotDels := append([]string(nil), individualDels...)
	failSingleDel = true
	mu.Unlock()
	if len(gotDels) != 1 || gotDels[0] != "sync/stuck" {
		t.Fatalf("individual fallback deletes = %v, want [sync/stuck]", gotDels)
	}

	// Case 2: if fallback DELETE also fails, DeleteBatch MUST return an error.
	if err := backend.DeleteBatch(context.Background(), []string{"sync/stuck"}); err == nil {
		t.Fatalf("expected DeleteBatch to return error when fallback DELETE fails")
	}
}

func TestS3BackendCloseClearsSecrets(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "test-session-tok", true)
	backend, err := NewS3Backend(S3Config{
		Endpoint:     mock.srv.URL,
		Region:       mock.region,
		Bucket:       mock.bucket,
		AccessKey:    mock.accessKey,
		SecretKey:    mock.secretKey,
		SessionToken: "test-session-tok",
		PathStyle:    true,
		RootCAs:      mock.rootCAs(),
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	if err := backend.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	backend.credMu.RLock()
	ak, sk, st := backend.accessKey, backend.secretKey, backend.sessionToken
	backend.credMu.RUnlock()
	if ak != "" || len(sk) != 0 || len(st) != 0 ||
		backend.cfg.AccessKey != "" || backend.cfg.SecretKey != "" || backend.cfg.SessionToken != "" {
		t.Fatalf("Close did not clear S3Backend secrets: access=%q secretLen=%d tokenLen=%d",
			ak, len(sk), len(st))
	}
}
