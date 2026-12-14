package xdrop

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

type countingBackend struct {
	inner       StorageBackend
	putCount    atomic.Int64
	getCount    atomic.Int64
	listCount   atomic.Int64
	deleteCount atomic.Int64
}

func (c *countingBackend) Put(ctx context.Context, key string, body []byte) error {
	c.putCount.Add(1)
	return c.inner.Put(ctx, key, body)
}

func (c *countingBackend) Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	c.getCount.Add(1)
	return c.inner.Get(ctx, key, maxBytes)
}

func (c *countingBackend) List(ctx context.Context, prefix string, maxKeys int) ([]ObjectMeta, error) {
	c.listCount.Add(1)
	return c.inner.List(ctx, prefix, maxKeys)
}

func (c *countingBackend) DeleteBatch(ctx context.Context, keys []string) error {
	c.deleteCount.Add(1)
	return c.inner.DeleteBatch(ctx, keys)
}

func (c *countingBackend) Close() error {
	return c.inner.Close()
}

func makeTestServerCtx(t *testing.T, numUsers int) (*crypto.ServerContext, []byte, [][crypto.PSKLen]byte) {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	creds := make([]crypto.UserCredential, numUsers)
	psks := make([][crypto.PSKLen]byte, numUsers)
	for i := 0; i < numUsers; i++ {
		psk, gerr := crypto.GeneratePSK()
		if gerr != nil {
			t.Fatalf("GeneratePSK: %v", gerr)
		}
		psks[i] = psk
		creds[i] = crypto.UserCredential{
			Name: fmt.Sprintf("user-%d", i+1),
			PSK:  psk,
		}
	}
	sctx, err := crypto.NewServerContextWithUsers(priv, creds)
	if err != nil {
		t.Fatalf("NewServerContextWithUsers: %v", err)
	}
	return sctx, pub, psks
}

func newTestS3Pair(t *testing.T, mock *mockS3Server) (*countingBackend, *countingBackend) {
	t.Helper()
	mk := func() *countingBackend {
		b, err := NewS3Backend(S3Config{
			Endpoint:    mock.srv.URL,
			Region:      mock.region,
			Bucket:      mock.bucket,
			AccessKey:   mock.accessKey,
			SecretKey:   mock.secretKey,
			PathStyle:   mock.pathStyle,
			Fingerprint: "chrome",
			RootCAs:     mock.rootCAs(),
		})
		if err != nil {
			t.Fatalf("NewS3Backend: %v", err)
		}
		return &countingBackend{inner: b}
	}
	return mk(), mk()
}

func fastTestXDropConfig() Config {
	return Config{
		Preset:        PresetFast,
		Prefix:        "sync",
		SegmentBytes:  256 << 10,
		SendInterval:  10 * time.Millisecond,
		ActivePoll:    10 * time.Millisecond,
		WakeMaxPoll:   40 * time.Millisecond,
		SleepPoll:     30 * time.Millisecond,
		SleepAfter:    5 * time.Second,
		Concurrency:   2,
		NoPollJitter:  true,
		DiscoveryMode: DiscoveryAuto,
	}
}

func TestXDropZeroListAndFullDuplexTransfer(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	cliBackend, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 5) // 5 users <= 10 -> auto GET mode

	cfg := fastTestXDropConfig()
	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	cli, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}

	// Send initial handshake-like batch to trigger knock.
	initMsg := []byte("client-init-hello")
	if serr := cLink.SendBatch(ctx, initMsg); serr != nil {
		t.Fatalf("SendBatch init: %v", serr)
	}

	sLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}

	buf := make([]byte, 256<<10)
	n, err := sLink.RecvBatch(ctx, buf)
	if err != nil || !bytes.Equal(buf[:n], initMsg) {
		t.Fatalf("server RecvBatch init = (%q, %v), want %q", buf[:n], err, initMsg)
	}

	// Full-duplex: 4 MiB DL (server -> client) + 2 MiB UL (client -> server).
	const dlBytes = 4 << 20
	const ulBytes = 2 << 20
	const chunkSize = 16 << 10

	dlData := make([]byte, dlBytes)
	ulData := make([]byte, ulBytes)
	if _, rerr := rand.Read(dlData); rerr != nil {
		t.Fatalf("rand dl: %v", rerr)
	}
	if _, rerr := rand.Read(ulData); rerr != nil {
		t.Fatalf("rand ul: %v", rerr)
	}
	wantDLHash := sha256.Sum256(dlData)
	wantULHash := sha256.Sum256(ulData)

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// Server sends 4 MiB DL
	wg.Add(1)
	go func() {
		defer wg.Done()
		for off := 0; off < len(dlData); off += chunkSize {
			end := off + chunkSize
			if end > len(dlData) {
				end = len(dlData)
			}
			if werr := sLink.SendBatch(ctx, dlData[off:end]); werr != nil {
				errCh <- fmt.Errorf("server send dl at %d: %w", off, werr)
				return
			}
		}
	}()

	// Client receives 4 MiB DL
	wg.Add(1)
	go func() {
		defer wg.Done()
		h := sha256.New()
		rbuf := make([]byte, 256<<10)
		got := 0
		for got < dlBytes {
			rn, rerr := cLink.RecvBatch(ctx, rbuf)
			if rerr != nil {
				errCh <- fmt.Errorf("client recv dl at %d: %w", got, rerr)
				return
			}
			h.Write(rbuf[:rn])
			got += rn
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		if sum != wantDLHash {
			errCh <- errors.New("DL SHA-256 mismatch")
		}
	}()

	// Client sends 2 MiB UL
	wg.Add(1)
	go func() {
		defer wg.Done()
		for off := 0; off < len(ulData); off += chunkSize {
			end := off + chunkSize
			if end > len(ulData) {
				end = len(ulData)
			}
			if werr := cLink.SendBatch(ctx, ulData[off:end]); werr != nil {
				errCh <- fmt.Errorf("client send ul at %d: %w", off, werr)
				return
			}
		}
	}()

	// Server receives 2 MiB UL
	wg.Add(1)
	go func() {
		defer wg.Done()
		h := sha256.New()
		rbuf := make([]byte, 256<<10)
		got := 0
		for got < ulBytes {
			rn, rerr := sLink.RecvBatch(ctx, rbuf)
			if rerr != nil {
				errCh <- fmt.Errorf("server recv ul at %d: %w", got, rerr)
				return
			}
			h.Write(rbuf[:rn])
			got += rn
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		if sum != wantULHash {
			errCh <- errors.New("UL SHA-256 mismatch")
		}
	}()

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	_ = cLink.Close()
	_ = sLink.Close()
	_ = cli.Close()
	_ = srv.Close()

	if gotList := mock.listCount.Load(); gotList != 0 {
		t.Fatalf("LIST_COUNT = %d, want 0 in <=10 users auto mode", gotList)
	}
	if gotCliDel := cliBackend.deleteCount.Load(); gotCliDel != 0 {
		t.Fatalf("client DELETE_COUNT = %d, want 0", gotCliDel)
	}
	if gotObjs := mock.objectCount(); gotObjs != 0 {
		t.Fatalf("remaining objects in bucket after Close = %d, want 0", gotObjs)
	}
	if mock.sigErrors.Load() != 0 || mock.md5Errors.Load() != 0 {
		t.Fatalf("SigV4/MD5 errors: sig=%d md5=%d", mock.sigErrors.Load(), mock.md5Errors.Load())
	}
}

func TestXDropAutoListModeOver10Users(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	cliBackend, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 12) // 12 users > 10 -> auto LIST mode

	cfg := fastTestXDropConfig()
	cfg.WakeMaxPoll = 500 * time.Millisecond
	cfg.SleepPoll = 50 * time.Millisecond

	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	cliCfg := cfg
	cliCfg.DiscoveryMode = DiscoveryList
	cli, err := NewClientTransport(ClientConfig{
		Config:       cliCfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[11][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	if serr := cLink.SendBatch(ctx, []byte("hello-list-mode")); serr != nil {
		t.Fatalf("SendBatch: %v", serr)
	}

	sLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}
	if mock.listCount.Load() == 0 {
		t.Fatalf("expected >= 1 LIST call for 12 users in auto mode, got 0")
	}

	buf := make([]byte, 64<<10)
	n, err := sLink.RecvBatch(ctx, buf)
	if err != nil || string(buf[:n]) != "hello-list-mode" {
		t.Fatalf("server RecvBatch = (%q, %v)", buf[:n], err)
	}

	// Verify Data Plane itself never triggers LIST: send 10 data batches rapidly.
	listsBefore := mock.listCount.Load()
	for i := 0; i < 10; i++ {
		msg := fmt.Sprintf("dp-msg-%d", i)
		if serr := cLink.SendBatch(ctx, []byte(msg)); serr != nil {
			t.Fatalf("SendBatch %d: %v", i, serr)
		}
	}
	for i := 0; i < 10; i++ {
		rn, rerr := sLink.RecvBatch(ctx, buf)
		if rerr != nil || string(buf[:rn]) != fmt.Sprintf("dp-msg-%d", i) {
			t.Fatalf("RecvBatch %d = (%q, %v)", i, buf[:rn], rerr)
		}
	}
	// Discovery runs at WakeMaxPoll (500ms); 10 rapid batches finish in <100ms with 0 extra LISTs.
	if delta := mock.listCount.Load() - listsBefore; delta > 1 {
		t.Fatalf("unexpected LIST growth during data plane transfer: +%d", delta)
	}

	_ = cLink.Close()
	_ = sLink.Close()
	_ = cli.Close()
	_ = srv.Close()
	if mock.objectCount() != 0 {
		t.Fatalf("remaining objects = %d, want 0", mock.objectCount())
	}
}

func TestXDropAbuseOversizedAndGarbageCleanup(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	cliBackend, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 1)
	userTag := DeriveUserTag(psks[0][:])

	cfg := fastTestXDropConfig()
	cfg.SegmentBytes = 64 << 10 // 64 KiB

	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// 1a. Oversized knock object (SegmentBytes + 100)
	knockKey := knockKeyGet(cfg.Prefix, userTag)
	mock.putDirect(knockKey, make([]byte, cfg.SegmentBytes+100))

	deadline := time.Now().Add(5 * time.Second)
	for mock.objectCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if mock.objectCount() != 0 {
		t.Fatalf("oversized knock object was not deleted by server; remaining=%d", mock.objectCount())
	}

	// 1b. Huge 4 MiB knock object must be aborted on Content-Length without downloading full body.
	const hugeKnockBytes = 4 << 20
	mock.bytesServed.Store(0)
	mock.putDirect(knockKey, make([]byte, hugeKnockBytes))
	deadline = time.Now().Add(5 * time.Second)
	for mock.objectCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if mock.objectCount() != 0 {
		t.Fatalf("huge knock object was not deleted by server; remaining=%d", mock.objectCount())
	}
	if served := mock.bytesServed.Load(); served >= hugeKnockBytes/2 {
		t.Fatalf("server downloaded huge oversized knock body (%d/%d bytes)", served, hugeKnockBytes)
	}

	// 2. Garbage knock object without valid _sid gate
	mock.putDirect(knockKey, []byte("not-a-valid-sid-gate-payload-at-all"))
	deadline = time.Now().Add(5 * time.Second)
	for mock.objectCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if mock.objectCount() != 0 {
		t.Fatalf("garbage knock object was not deleted by server; remaining=%d", mock.objectCount())
	}

	// 3. Valid link followed by oversized c2s/000000000001 abuse object
	cli, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	if serr := cLink.SendBatch(ctx, []byte("valid-knock")); serr != nil {
		t.Fatalf("SendBatch knock: %v", serr)
	}
	sLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}
	buf := make([]byte, 64<<10)
	if _, rerr := sLink.RecvBatch(ctx, buf); rerr != nil {
		t.Fatalf("RecvBatch knock: %v", rerr)
	}

	// Send valid c2s/000000000000, then inject oversized c2s/000000000001 directly.
	if serr := cLink.SendBatch(ctx, []byte("valid-seq-0")); serr != nil {
		t.Fatalf("SendBatch seq0: %v", serr)
	}
	if _, rerr := sLink.RecvBatch(ctx, buf); rerr != nil {
		t.Fatalf("RecvBatch seq0: %v", rerr)
	}

	sLinkConcrete := sLink.(*Link)
	abuseKey := segmentKey(cfg.Prefix, userTag, sLinkConcrete.linkIDHex, "c2s", 1)
	mock.bytesServed.Store(0)
	mock.putDirect(abuseKey, make([]byte, cfg.SegmentBytes+100))

	_, rerr := sLink.RecvBatch(ctx, buf)
	if !errors.Is(rerr, ErrObjectTooLarge) {
		t.Fatalf("server RecvBatch on oversized c2s = %v, want ErrObjectTooLarge", rerr)
	}
	_ = sLink.Close()
	_ = cLink.Close()
	_ = cli.Close()
	_ = srv.Close()

	if mock.objectCount() != 0 {
		t.Fatalf("expected 0 objects remaining after abuse cleanup, got %d", mock.objectCount())
	}
}

func TestXDropSoakAndStalledS3Close(t *testing.T) {
	// Not parallel so goroutine count check is clean and deterministic.
	mock := newMockS3Server(t, "", true)
	cliBackend, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := fastTestXDropConfig()
	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	cli, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 20 rapid dial + exchange + close cycles.
	buf := make([]byte, 64<<10)
	for i := 0; i < 20; i++ {
		cLink, derr := cli.DialLink(ctx, carrier.DirectionBidirectional)
		if derr != nil {
			t.Fatalf("cycle %d DialLink: %v", i, derr)
		}
		msg := fmt.Sprintf("soak-%d", i)
		if serr := cLink.SendBatch(ctx, []byte(msg)); serr != nil {
			t.Fatalf("cycle %d SendBatch: %v", i, serr)
		}
		sLink, aerr := srv.AcceptLink(ctx)
		if aerr != nil {
			t.Fatalf("cycle %d AcceptLink: %v", i, aerr)
		}
		n, rerr := sLink.RecvBatch(ctx, buf)
		if rerr != nil || string(buf[:n]) != msg {
			t.Fatalf("cycle %d RecvBatch = (%q, %v)", i, buf[:n], rerr)
		}
		if serr := sLink.SendBatch(ctx, []byte("ok")); serr != nil {
			t.Fatalf("cycle %d server SendBatch: %v", i, serr)
		}
		n, rerr = cLink.RecvBatch(ctx, buf)
		if rerr != nil || string(buf[:n]) != "ok" {
			t.Fatalf("cycle %d client RecvBatch = (%q, %v)", i, buf[:n], rerr)
		}
		_ = cLink.Close()
		_ = sLink.Close()
	}

	// Abrupt Close() while S3 backend is completely stalled.
	stallCh := make(chan struct{})
	mock.setBlock(stallCh)

	cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("stalled DialLink: %v", err)
	}
	_ = cLink.SendBatch(ctx, []byte("stalled-upload"))
	time.Sleep(30 * time.Millisecond)

	closeStart := time.Now()
	_ = cLink.Close()
	if elapsed := time.Since(closeStart); elapsed > closeFlushTimeout+2*time.Second {
		t.Fatalf("Close() on stalled S3 took %s (deadlock or unbounded wait)", elapsed)
	}

	close(stallCh)
	mock.setBlock(nil)

	_ = cli.Close()
	_ = srv.Close()

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if growth := afterGoroutines - baseGoroutines; growth > 2 {
		t.Fatalf("goroutine leak after soak + stalled close: before=%d after=%d growth=%d", baseGoroutines, afterGoroutines, growth)
	}
}

type faultInjectBackend struct {
	inner      StorageBackend
	failErr    atomic.Pointer[error]
	getCount   atomic.Int64
	listCount  atomic.Int64
	putCount   atomic.Int64
	deleteKeys sync.Mutex
	deleted    []string
}

func (f *faultInjectBackend) setErr(err error) {
	if err == nil {
		f.failErr.Store(nil)
		return
	}
	f.failErr.Store(&err)
}

func (f *faultInjectBackend) Put(ctx context.Context, key string, body []byte) error {
	f.putCount.Add(1)
	if ep := f.failErr.Load(); ep != nil {
		return *ep
	}
	return f.inner.Put(ctx, key, body)
}

func (f *faultInjectBackend) Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	f.getCount.Add(1)
	if ep := f.failErr.Load(); ep != nil {
		return nil, 0, false, *ep
	}
	return f.inner.Get(ctx, key, maxBytes)
}

func (f *faultInjectBackend) List(ctx context.Context, prefix string, maxKeys int) ([]ObjectMeta, error) {
	f.listCount.Add(1)
	if ep := f.failErr.Load(); ep != nil {
		return nil, *ep
	}
	return f.inner.List(ctx, prefix, maxKeys)
}

func (f *faultInjectBackend) DeleteBatch(ctx context.Context, keys []string) error {
	f.deleteKeys.Lock()
	f.deleted = append(f.deleted, keys...)
	f.deleteKeys.Unlock()
	if ep := f.failErr.Load(); ep != nil {
		return *ep
	}
	return f.inner.DeleteBatch(ctx, keys)
}

func (f *faultInjectBackend) Close() error {
	return f.inner.Close()
}

func TestXDropPersistentStorageErrorClosesLinkAndEntersBackoff(t *testing.T) {
	t.Parallel()

	t.Run("transient_500_closes_by_session_ttl_and_discovery_backoffs", func(t *testing.T) {
		t.Parallel()
		mock := newMockS3Server(t, "", true)
		cliRaw, srvRaw := newTestS3Pair(t, mock)
		srvFault := &faultInjectBackend{inner: srvRaw}
		sctx, srvPub, psks := makeTestServerCtx(t, 1)

		cfg := fastTestXDropConfig()
		cfg.SessionTTL = 120 * time.Millisecond
		cfg.SleepPoll = 25 * time.Millisecond
		cfg.WakeMaxPoll = 30 * time.Millisecond
		cfg.ActivePoll = 10 * time.Millisecond

		srv, err := NewServerListener(ServerConfig{
			Config:    cfg,
			Backend:   srvFault,
			ServerCtx: sctx,
		})
		if err != nil {
			t.Fatalf("NewServerListener: %v", err)
		}
		defer func() { _ = srv.Close() }()

		cli, err := NewClientTransport(ClientConfig{
			Config:       cfg,
			Backend:      cliRaw,
			ServerPubKey: srvPub,
			PSK:          psks[0][:],
		})
		if err != nil {
			t.Fatalf("NewClientTransport: %v", err)
		}
		defer func() { _ = cli.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			t.Fatalf("DialLink: %v", err)
		}
		defer func() { _ = cLink.Close() }()
		if serr := cLink.SendBatch(ctx, []byte("hello-before-500")); serr != nil {
			t.Fatalf("SendBatch: %v", serr)
		}
		sLink, err := srv.AcceptLink(ctx)
		if err != nil {
			t.Fatalf("AcceptLink: %v", err)
		}
		defer func() { _ = sLink.Close() }()
		buf := make([]byte, 4096)
		if _, rerr := sLink.RecvBatch(ctx, buf); rerr != nil {
			t.Fatalf("RecvBatch: %v", rerr)
		}
		if srv.activeLinkCount() != 1 {
			t.Fatalf("expected 1 active link, got %d", srv.activeLinkCount())
		}

		// Inject persistent HTTP 500 errors on server storage backend.
		srvFault.setErr(errors.New("s3 get sync/x: status 500: InternalError"))

		// Server link MUST close by SessionTTL and drop activeLinkCount to 0.
		deadline := time.Now().Add(2 * time.Second)
		for srv.activeLinkCount() > 0 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
		if got := srv.activeLinkCount(); got != 0 {
			t.Fatalf("activeLinkCount = %d after SessionTTL under persistent 500, want 0", got)
		}

		// Measure discoveryLoop request rate over 500ms: with exponential backoff it
		// must make only a few requests, not dozens (500ms / 25ms = 20 without backoff).
		getsBefore := srvFault.getCount.Load()
		time.Sleep(500 * time.Millisecond)
		delta := srvFault.getCount.Load() - getsBefore
		if delta > 8 {
			t.Fatalf("discoveryLoop made %d GETs in 500ms during persistent errors; expected exponential backoff (<= 8)", delta)
		}
	})

	t.Run("permanent_NoSuchBucket_closes_client_and_server_immediately", func(t *testing.T) {
		t.Parallel()
		mock := newMockS3Server(t, "", true)
		cliRaw, srvRaw := newTestS3Pair(t, mock)
		cliFault := &faultInjectBackend{inner: cliRaw}
		srvFault := &faultInjectBackend{inner: srvRaw}
		sctx, srvPub, psks := makeTestServerCtx(t, 1)

		cfg := fastTestXDropConfig()
		cfg.SessionTTL = 30 * time.Second // long TTL to prove permanent error threshold triggers close
		cfg.ActivePoll = 10 * time.Millisecond
		cfg.WakeMaxPoll = 20 * time.Millisecond
		cfg.SleepPoll = 20 * time.Millisecond

		srv, err := NewServerListener(ServerConfig{
			Config:    cfg,
			Backend:   srvFault,
			ServerCtx: sctx,
		})
		if err != nil {
			t.Fatalf("NewServerListener: %v", err)
		}
		defer func() { _ = srv.Close() }()

		cli, err := NewClientTransport(ClientConfig{
			Config:       cfg,
			Backend:      cliFault,
			ServerPubKey: srvPub,
			PSK:          psks[0][:],
		})
		if err != nil {
			t.Fatalf("NewClientTransport: %v", err)
		}
		defer func() { _ = cli.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			t.Fatalf("DialLink: %v", err)
		}
		defer func() { _ = cLink.Close() }()
		if serr := cLink.SendBatch(ctx, []byte("hello-before-nosuchbucket")); serr != nil {
			t.Fatalf("SendBatch: %v", serr)
		}
		sLink, err := srv.AcceptLink(ctx)
		if err != nil {
			t.Fatalf("AcceptLink: %v", err)
		}
		defer func() { _ = sLink.Close() }()
		buf := make([]byte, 4096)
		if _, rerr := sLink.RecvBatch(ctx, buf); rerr != nil {
			t.Fatalf("RecvBatch: %v", rerr)
		}

		permErr := errors.New("s3 get sync/x: status 404: <Error><Code>NoSuchBucket</Code></Error>")
		srvFault.setErr(permErr)
		cliFault.setErr(permErr)

		// Both server and client links must close well before 30s SessionTTL.
		deadline := time.Now().Add(2 * time.Second)
		for srv.activeLinkCount() > 0 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
		if got := srv.activeLinkCount(); got != 0 {
			t.Fatalf("server activeLinkCount = %d after permanent NoSuchBucket, want 0", got)
		}

		rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
		defer rcancel()
		if _, rerr := cLink.RecvBatch(rctx, buf); rerr == nil {
			t.Fatalf("expected client RecvBatch to fail after permanent NoSuchBucket")
		}
	})
}

func TestXDropImmediateKnockDelete(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	cliBackend, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 1)
	userTag := DeriveUserTag(psks[0][:])

	cfg := fastTestXDropConfig()
	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	cli, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	defer func() { _ = cLink.Close() }()
	if serr := cLink.SendBatch(ctx, []byte("knock-immediate")); serr != nil {
		t.Fatalf("SendBatch: %v", serr)
	}
	sLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}
	defer func() { _ = sLink.Close() }()

	// Immediately upon AcceptLink (without waiting for cleanupLoop's 2s ticker),
	// the knock object must already be deleted from S3.
	kKey := knockKeyGet(cfg.Prefix, userTag)
	mock.mu.Lock()
	_, stillExists := mock.objects[kKey]
	mock.mu.Unlock()
	if stillExists {
		t.Fatalf("knock key %q still exists in S3 right after AcceptLink; expected immediate synchronous delete", kKey)
	}
}

func TestXDropServerDeletesPrefetchedObjectsOnEarlyClose(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	_, srvBackend := newTestS3Pair(t, mock)

	var (
		delMu   sync.Mutex
		deleted = make(map[string]bool)
	)
	cfg, err := (Config{
		Prefix:                "sync",
		SegmentBytes:          64 << 10,
		ActivePoll:            10 * time.Millisecond,
		WakeMaxPoll:           20 * time.Millisecond,
		SleepPoll:             20 * time.Millisecond,
		Concurrency:           3,
		MissingSegmentTimeout: 5 * time.Second,
		NoPollJitter:          true,
	}).normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}

	userTag := "0123456789abcdef"
	linkIDHex := "fedcba9876543210fedcba9876543210"
	// Seq 0 is valid; seq 1 is missing (gap); seq 2 is already uploaded and will be prefetched!
	seq0Key := segmentKey(cfg.Prefix, userTag, linkIDHex, "c2s", 0)
	seq2Key := segmentKey(cfg.Prefix, userTag, linkIDHex, "c2s", 2)
	mock.putDirect(seq0Key, []byte{0, 0, 0, 4, 's', 'e', 'q', '0'})
	mock.putDirect(seq2Key, []byte{0, 0, 0, 4, 's', 'e', 'q', '2'})

	lnk := newLink(linkParams{
		id:        1,
		role:      carrier.DirectionBidirectional,
		isClient:  false,
		backend:   srvBackend,
		cfg:       cfg,
		userTag:   userTag,
		linkIDHex: linkIDHex,
		onDelete: func(key string) {
			delMu.Lock()
			deleted[key] = true
			delMu.Unlock()
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	buf := make([]byte, 1024)
	n, rerr := lnk.RecvBatch(ctx, buf)
	if rerr != nil || string(buf[:n]) != "seq0" {
		t.Fatalf("RecvBatch seq0 = (%q, %v)", buf[:n], rerr)
	}

	// Give prefetch goroutines a moment to fetch seq 2 into prefetched map.
	time.Sleep(120 * time.Millisecond)

	// Close link early while seq 2 is sitting in prefetched.
	_ = lnk.Close()

	delMu.Lock()
	gotSeq0 := deleted[seq0Key]
	gotSeq2 := deleted[seq2Key]
	delMu.Unlock()
	if !gotSeq0 {
		t.Fatalf("expected seq0 %q to be deleted", seq0Key)
	}
	if !gotSeq2 {
		t.Fatalf("expected prefetched seq2 %q to be deleted on early server link Close", seq2Key)
	}
}

type blockingPutBackend struct {
	putStarted chan string
	listCount  atomic.Int64
}

func (b *blockingPutBackend) Put(ctx context.Context, key string, _ []byte) error {
	select {
	case b.putStarted <- key:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

func (b *blockingPutBackend) Get(ctx context.Context, _ string, _ int64) ([]byte, int64, bool, error) {
	<-ctx.Done()
	return nil, 0, false, ctx.Err()
}

func (b *blockingPutBackend) List(_ context.Context, _ string, _ int) ([]ObjectMeta, error) {
	b.listCount.Add(1)
	return nil, nil
}

func (b *blockingPutBackend) DeleteBatch(_ context.Context, _ []string) error {
	return nil
}

func (b *blockingPutBackend) Close() error {
	return nil
}

func TestXDropServerDeletesInFlightS2COnPutTimeout(t *testing.T) {
	t.Parallel()

	cfg, err := (Config{
		Prefix:                "sync",
		SegmentBytes:          64 << 10,
		ActivePoll:            10 * time.Millisecond,
		WakeMaxPoll:           20 * time.Millisecond,
		SleepPoll:             20 * time.Millisecond,
		Concurrency:           1,
		MissingSegmentTimeout: 5 * time.Second,
		NoPollJitter:          true,
	}).normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}

	userTag := "0123456789abcdef"
	linkIDHex := "abcdef0123456789abcdef0123456789"
	wantKey := segmentKey(cfg.Prefix, userTag, linkIDHex, "s2c", 0)

	backend := &blockingPutBackend{putStarted: make(chan string, 1)}
	var (
		delMu   sync.Mutex
		deleted = make(map[string]bool)
	)
	lnk := newLink(linkParams{
		id:        1,
		role:      carrier.DirectionBidirectional,
		isClient:  false,
		backend:   backend,
		cfg:       cfg,
		userTag:   userTag,
		linkIDHex: linkIDHex,
		onDelete: func(key string) {
			delMu.Lock()
			deleted[key] = true
			delMu.Unlock()
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if serr := lnk.SendBatch(ctx, []byte("in-flight-s2c")); serr != nil {
		t.Fatalf("SendBatch: %v", serr)
	}

	select {
	case gotKey := <-backend.putStarted:
		if gotKey != wantKey {
			t.Fatalf("Put started for %q, want %q", gotKey, wantKey)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for in-flight Put to start")
	}

	// Cancel link context to simulate PUT timeout/cancel during close.
	lnk.cancel()
	_ = lnk.Close()

	delMu.Lock()
	gotDeleted := deleted[wantKey]
	delMu.Unlock()
	if !gotDeleted {
		t.Fatalf("expected in-flight s2c key %q to be scheduled for deletion on PUT error/timeout", wantKey)
	}
	if backend.listCount.Load() != 0 {
		t.Fatalf("unexpected LIST calls: %d, want 0", backend.listCount.Load())
	}
}

type cutoffBackend struct {
	inner  StorageBackend
	cutoff atomic.Bool
}

func (b *cutoffBackend) Put(ctx context.Context, key string, body []byte) error {
	if b.cutoff.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	return b.inner.Put(ctx, key, body)
}

func (b *cutoffBackend) Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	if b.cutoff.Load() {
		<-ctx.Done()
		return nil, 0, false, ctx.Err()
	}
	return b.inner.Get(ctx, key, maxBytes)
}

func (b *cutoffBackend) List(ctx context.Context, prefix string, maxKeys int) ([]ObjectMeta, error) {
	if b.cutoff.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return b.inner.List(ctx, prefix, maxKeys)
}

func (b *cutoffBackend) DeleteBatch(ctx context.Context, keys []string) error {
	if b.cutoff.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	return b.inner.DeleteBatch(ctx, keys)
}

func (b *cutoffBackend) Close() error {
	return b.inner.Close()
}

func TestXDropServerSessionExpiresOnAbruptClientDeathWithOpenStream(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	rawCliBackend, rawSrvBackend := newTestS3Pair(t, mock)
	cliBackend := &cutoffBackend{inner: rawCliBackend}
	srvBackend := &countingBackend{inner: rawSrvBackend}
	sctx, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := fastTestXDropConfig()
	cfg.SessionTTL = 500 * time.Millisecond
	cfg.ActivePoll = 20 * time.Millisecond
	cfg.WakeMaxPoll = 50 * time.Millisecond
	cfg.SleepPoll = 50 * time.Millisecond
	cfg.SendInterval = 15 * time.Millisecond

	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	streamStarted := make(chan struct{}, 1)
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		IdleTimeout:  800 * time.Millisecond,
		ZeroGrace:    100 * time.Millisecond,
		PingInterval: 100 * time.Millisecond,
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			buf := make([]byte, 1024)
			n, rerr := st.Read(buf)
			if rerr != nil {
				return
			}
			_, _ = st.Write(buf[:n])
			select {
			case streamStarted <- struct{}{}:
			default:
			}
			// Keep writing periodically to simulate active server download / pings
			// while the client abruptly dies without CloseSession.
			ticker := time.NewTicker(80 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, werr := st.Write([]byte("server-stream-chunk")); werr != nil {
						return
					}
				}
			}
		},
	})
	defer func() { _ = reg.Close() }()

	go func() {
		for {
			lnk, aerr := srv.AcceptLink(ctx)
			if aerr != nil {
				return
			}
			go func(l carrier.Link) {
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, l, sctx)
				if herr != nil {
					_ = l.Close()
					return
				}
				if attachErr := reg.AttachLink(l, sealer, opener, peer); attachErr != nil {
					_ = l.Close()
				}
			}(lnk)
		}
	}()

	cli, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID: %v", err)
	}
	cliSess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := cli.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, srvPub, psks[0][:], sid, crypto.CarrierBlobAsync, crypto.CipherAES256GCM)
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
		t.Fatalf("NewClientSession: %v", err)
	}
	if serr := cliSess.Start(); serr != nil {
		t.Fatalf("cliSess.Start: %v", serr)
	}

	st, err := cliSess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("hello-stream")); err != nil {
		t.Fatalf("st.Write: %v", err)
	}
	echoBuf := make([]byte, 64)
	if _, err := st.Read(echoBuf); err != nil {
		t.Fatalf("st.Read: %v", err)
	}
	select {
	case <-streamStarted:
	case <-ctx.Done():
		t.Fatal("timed out waiting for server stream handler")
	}

	// Simulate abrupt client death (SIGKILL): cut off all client S3 traffic
	// without sending CloseSession or closing the stream.
	cliBackend.cutoff.Store(true)
	defer func() {
		cancel()
		_ = cli.Close()
		_ = cliSess.Close()
	}()

	// Wait for server link to expire via SessionTTL and mux session to close.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if srv.activeLinkCount() == 0 && reg.Stats().ActiveSessions == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := srv.activeLinkCount(); got != 0 {
		t.Fatalf("server activeLinkCount = %d after abrupt client death, want 0", got)
	}
	if stats := reg.Stats(); stats.ActiveSessions != 0 {
		t.Fatalf("server ActiveSessions = %d after abrupt client death, want 0", stats.ActiveSessions)
	}

	// Wait for cleanupLoop to delete all s2c/c2s objects from S3.
	cleanDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(cleanDeadline) {
		mock.mu.Lock()
		n := len(mock.objects)
		mock.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mock.mu.Lock()
	remaining := len(mock.objects)
	mock.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("remaining S3 objects = %d after server session expiry, want 0", remaining)
	}

	// Confirm zero further server PUTs occur after expiry.
	putsAfterExpiry := srvBackend.putCount.Load()
	time.Sleep(400 * time.Millisecond)
	if got := srvBackend.putCount.Load(); got != putsAfterExpiry {
		t.Fatalf("server performed %d new PUTs after session expiry, want 0", got-putsAfterExpiry)
	}
}
