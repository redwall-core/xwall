package xdrop

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func runFullDuplexTransferCheck(t *testing.T, cliLink, srvLink carrier.Link, dlBytes, ulBytes int) {
	t.Helper()

	dlPayload := make([]byte, dlBytes)
	if _, err := rand.Read(dlPayload); err != nil {
		t.Fatalf("rand.Read dl: %v", err)
	}
	ulPayload := make([]byte, ulBytes)
	if _, err := rand.Read(ulPayload); err != nil {
		t.Fatalf("rand.Read ul: %v", err)
	}
	wantDLHash := sha256.Sum256(dlPayload)
	wantULHash := sha256.Sum256(ulPayload)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	const chunk = 64 << 10
	errCh := make(chan error, 4)

	// Server -> Client (DL)
	go func() {
		for off := 0; off < len(dlPayload); off += chunk {
			end := min(off+chunk, len(dlPayload))
			if err := srvLink.SendBatch(ctx, dlPayload[off:end]); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()

	// Client -> Server (UL)
	go func() {
		for off := 0; off < len(ulPayload); off += chunk {
			end := min(off+chunk, len(ulPayload))
			if err := cliLink.SendBatch(ctx, ulPayload[off:end]); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()

	// Client receives DL
	go func() {
		h := sha256.New()
		buf := make([]byte, 256<<10)
		got := 0
		for got < len(dlPayload) {
			n, err := cliLink.RecvBatch(ctx, buf)
			if err != nil {
				errCh <- err
				return
			}
			h.Write(buf[:n])
			got += n
		}
		if !bytes.Equal(h.Sum(nil), wantDLHash[:]) {
			errCh <- errors.New("DL SHA-256 mismatch")
			return
		}
		errCh <- nil
	}()

	// Server receives UL
	go func() {
		h := sha256.New()
		buf := make([]byte, 256<<10)
		got := 0
		for got < len(ulPayload) {
			n, err := srvLink.RecvBatch(ctx, buf)
			if err != nil {
				errCh <- err
				return
			}
			h.Write(buf[:n])
			got += n
		}
		if !bytes.Equal(h.Sum(nil), wantULHash[:]) {
			errCh <- errors.New("UL SHA-256 mismatch")
			return
		}
		errCh <- nil
	}()

	for i := 0; i < 4; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("full-duplex transfer failed: %v", err)
		}
	}
}

func TestXDropS3FalseFailPut10PercentRecoversCleanly(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	mock.mu.Lock()
	mock.falseFailPutEvery = 10
	mock.mu.Unlock()

	cliBackend, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := fastTestXDropConfig()
	cfg.SegmentBytes = 256 << 10
	cfg.SendInterval = 5 * time.Millisecond
	cfg.ActivePoll = 5 * time.Millisecond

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

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cliLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	if serr := cliLink.SendBatch(ctx, []byte("knock-init")); serr != nil {
		t.Fatalf("initial SendBatch: %v", serr)
	}

	srvLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := srvLink.RecvBatch(ctx, buf)
	if err != nil || string(buf[:n]) != "knock-init" {
		t.Fatalf("initial RecvBatch = (%q, %v)", string(buf[:n]), err)
	}

	runFullDuplexTransferCheck(t, cliLink, srvLink, 4<<20, 2<<20)

	_ = cliLink.Close()
	_ = srvLink.Close()
	_ = cli.Close()
	_ = srv.Close()

	if rem := mock.objectCount(); rem != 0 {
		t.Fatalf("leftover S3 objects after Close() = %d, want 0", rem)
	}
}

func TestGDriveFalseFailPutDeletesAllDuplicates(t *testing.T) {
	t.Parallel()

	mock := newMockGDriveServer(t)
	// Inject false-fail 500 on s2c uploads so the server backend's Put retry
	// creates real duplicate file IDs that DeleteBatch must purge completely.
	// (Client c2s retries that land *after* the server already polled and deleted
	// copy #1 are handled by bucket/folder lifecycle in production, not DeleteBatch.)
	mock.falseFailKeyContains = "/s2c/"
	mock.falseFailUploadEvery.Store(4)

	mkBackend := func() *GDriveBackend {
		b, err := NewGDriveBackend(GDriveConfig{
			FolderID:     mock.folderID,
			ClientID:     mock.clientID,
			ClientSecret: mock.clientSecret,
			RefreshToken: mock.refreshToken,
			TokenURL:     mock.srv.URL + "/token",
			APIBaseURL:   mock.srv.URL,
			RootCAs:      mock.rootCAs(),
		})
		if err != nil {
			t.Fatalf("NewGDriveBackend: %v", err)
		}
		return b
	}
	cliBackend := mkBackend()
	srvBackend := mkBackend()

	sctx, srvPub, psks := makeTestServerCtx(t, 1)
	cfg := fastTestXDropConfig()
	cfg.SegmentBytes = 128 << 10
	cfg.SendInterval = 5 * time.Millisecond
	cfg.ActivePoll = 5 * time.Millisecond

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

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cliLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	if serr := cliLink.SendBatch(ctx, []byte("gdrive-knock")); serr != nil {
		t.Fatalf("initial SendBatch: %v", serr)
	}

	srvLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := srvLink.RecvBatch(ctx, buf)
	if err != nil || string(buf[:n]) != "gdrive-knock" {
		t.Fatalf("initial RecvBatch = (%q, %v)", string(buf[:n]), err)
	}

	// Transfer enough data to trigger multiple false-fail 10% POST uploads in both directions.
	runFullDuplexTransferCheck(t, cliLink, srvLink, 2<<20, 1<<20)

	_ = cliLink.Close()
	_ = srvLink.Close()
	_ = cli.Close()
	_ = srv.Close()

	if rem := mock.fileCount(); rem != 0 {
		t.Fatalf("leftover GDrive files (duplicates leaked) after Close() = %d, want 0", rem)
	}
}

func TestXDropDeleteFailureRetriesAndAvoidsSpam(t *testing.T) {
	t.Parallel()

	t.Run("transient_500_retries_until_zero_objects", func(t *testing.T) {
		t.Parallel()
		mock := newMockS3Server(t, "", true)
		mock.deleteFailLeft.Store(3)

		_, srvBackend := newTestS3Pair(t, mock)
		sctx, _, _ := makeTestServerCtx(t, 1)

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

		keys := []string{"sync/u/a/1/c2s/000000000000", "sync/u/a/1/c2s/000000000001", "sync/u/a/1/s2c/000000000000"}
		for _, k := range keys {
			mock.putDirect(k, []byte("payload"))
			srv.enqueueDelete(k)
		}

		// Trigger flushes until transient 500s clear and all keys are deleted.
		for i := 0; i < 5; i++ {
			_ = srv.flushDeletes()
		}
		if rem := mock.objectCount(); rem != 0 {
			t.Fatalf("objects remaining after transient DeleteObjects 500s = %d, want 0", rem)
		}
	})

	t.Run("permanent_500_backs_off_and_bounds_pending", func(t *testing.T) {
		t.Parallel()
		mock := newMockS3Server(t, "", true)
		mock.deletePermanentCode.Store(500)

		_, srvBackend := newTestS3Pair(t, mock)
		sctx, _, psks := makeTestServerCtx(t, 1)

		userTag := DeriveUserTag(psks[0][:])
		knockKey := knockKeyGet("sync", userTag)
		mock.putDirect(knockKey, []byte("invalid-garbage-knock"))

		cfg := fastTestXDropConfig()
		cfg.SleepPoll = 20 * time.Millisecond
		cfg.ActivePoll = 10 * time.Millisecond
		cfg.WakeMaxPoll = 20 * time.Millisecond

		srv, err := NewServerListener(ServerConfig{
			Config:    cfg,
			Backend:   srvBackend,
			ServerCtx: sctx,
		})
		if err != nil {
			t.Fatalf("NewServerListener: %v", err)
		}
		defer func() { _ = srv.Close() }()

		// Flood delPending beyond maxDeletePending to verify hard cap <= 4096.
		for i := 0; i < 5000; i++ {
			srv.enqueueDelete("sync/u/flood/k/" + string(rune('a'+(i%26))) + "/" + time.Duration(i).String())
		}
		srv.delMu.Lock()
		pendLen := len(srv.delPending)
		srv.delMu.Unlock()
		if pendLen > 4096 {
			t.Fatalf("delPending len = %d, want <= 4096", pendLen)
		}

		// Let initial attempt run, then measure delete request rate over 1s.
		time.Sleep(150 * time.Millisecond)
		before := mock.deleteCount.Load()
		time.Sleep(1 * time.Second)
		after := mock.deleteCount.Load()
		rate := after - before
		if rate > 5 {
			t.Fatalf("permanent-500 DELETE rate = %d req/s, want <= 5 req/s", rate)
		}
	})
}

func TestXDropClockJumpForwardAndBackwardSafe(t *testing.T) {
	t.Parallel()

	var fakeMu sync.Mutex
	fakeNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		fakeMu.Lock()
		defer fakeMu.Unlock()
		return fakeNow
	}
	setClock := func(ts time.Time) {
		fakeMu.Lock()
		fakeNow = ts
		fakeMu.Unlock()
	}

	// 1. rateLimiter must not hang when clock jumps +3h -> -3h -> Unix 0.
	rl := newRateLimiter(1, 64<<10, clock)
	// Drain initial burst.
	if err := rl.wait(context.Background(), int(rl.burst)); err != nil {
		t.Fatalf("initial drain: %v", err)
	}
	// Jump forward +3h, drain burst again.
	setClock(clock().Add(3 * time.Hour))
	if err := rl.wait(context.Background(), int(rl.burst)); err != nil {
		t.Fatalf("after +3h drain: %v", err)
	}
	// Jump backward -3h, then advance 2s in a goroutine while waiting for 125KB.
	setClock(clock().Add(-3 * time.Hour))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- rl.wait(ctx, 10000)
	}()
	time.Sleep(25 * time.Millisecond)
	setClock(clock().Add(1 * time.Second))
	if err := <-done; err != nil {
		t.Fatalf("rateLimiter.wait hung after -3h jump: %v", err)
	}

	// Jump to Unix 0, drain, then advance 1s.
	setClock(time.Unix(0, 0).UTC())
	if err := rl.wait(ctx, 1000); err != nil {
		t.Fatalf("rateLimiter.wait after Unix 0 jump: %v", err)
	}

	// 2. Link SessionTTL with real time.Now() monotonic clock vs fake clock backward jumps.
	// Using fake clock: jumping backward -3h must NOT stretch SessionTTL to 3h+SessionTTL.
	setClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	mock := newMockS3Server(t, "", true)
	_, srvBackend := newTestS3Pair(t, mock)
	cfg := fastTestXDropConfig()
	cfg.SessionTTL = 5 * time.Second
	cfg.Clock = clock
	nc, err := cfg.normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	lnk := newLink(linkParams{
		id:        1,
		role:      carrier.DirectionBidirectional,
		isClient:  false,
		backend:   srvBackend,
		cfg:       nc,
		userTag:   "0123456789abcdef",
		linkIDHex: "00112233445566778899aabbccddeeff",
	})
	defer func() { _ = lnk.Close() }()

	// Jump backward -3h: wait until recvLoop observes the backward jump and rebases,
	// verifying the link stays alive (not falsely killed) AND +6s expires it.
	setClock(clock().Add(-3 * time.Hour))
	rebaseDeadline := time.Now().Add(2 * time.Second)
	for lnk.lastActivityOffsetNs.Load() >= 0 && time.Now().Before(rebaseDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if lnk.lastActivityOffsetNs.Load() >= 0 {
		t.Fatalf("recvLoop did not observe -3h clock jump within 2s")
	}
	if lnk.closedFlag.Load() {
		t.Fatalf("link falsely closed after -3h clock jump")
	}
	// Advance +6s (> SessionTTL=5s): link MUST expire promptly (not stretched by +3h!).
	setClock(clock().Add(6 * time.Second))
	deadline := time.Now().Add(2 * time.Second)
	for !lnk.closedFlag.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !lnk.closedFlag.Load() {
		t.Fatalf("link failed to expire within SessionTTL after backward clock jump (TTL was stretched)")
	}
}

func TestXDropMaxRate1MbpsWith4MiBSegmentNoStall(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	cliBackend, _ := newTestS3Pair(t, mock)
	_, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := fastTestXDropConfig()
	cfg.SegmentBytes = MaxSegmentBytes // 4 MiB
	cfg.MaxRateMbps = 1                // 125 KB/s
	nc, err := cfg.normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}

	lnk := newLink(linkParams{
		id:        1,
		role:      carrier.DirectionBidirectional,
		isClient:  true,
		backend:   cliBackend,
		cfg:       nc,
		userTag:   DeriveUserTag(psks[0][:]),
		linkIDHex: "00112233445566778899aabbccddeeff",
		knockKey:  knockKeyGet("sync", DeriveUserTag(psks[0][:])),
		serverPub: srvPub,
		psk:       psks[0][:],
	})
	defer func() { _ = lnk.Close() }()

	maxPayload := lnk.maxSegmentPayload()
	// At 1 Mbps (125000 B/s), 4s worth of data is 500000 B; must be <= 500000 B, NOT ~4 MiB.
	if maxPayload > 500000 {
		t.Fatalf("maxSegmentPayload() at max_rate_mbps=1 with 4 MiB segment_bytes = %d, want <= 500000 (<= ~4s wait)", maxPayload)
	}
	if maxPayload < MinSegmentBytes-knockHeaderBytes {
		t.Fatalf("maxSegmentPayload() = %d, too small", maxPayload)
	}
}

func TestS3DeleteObjectsMalformedXMLFallsBack(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	mock.malformedDeleteXML.Store(true)

	_, srvBackend := newTestS3Pair(t, mock)
	defer func() { _ = srvBackend.Close() }()

	keys := []string{"sync/k/a", "sync/k/b"}
	for _, k := range keys {
		mock.putDirect(k, []byte("data"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := srvBackend.DeleteBatch(ctx, keys); err != nil {
		t.Fatalf("DeleteBatch with malformed XML fallback failed: %v", err)
	}
	if rem := mock.objectCount(); rem != 0 {
		t.Fatalf("objects remaining after malformed DeleteObjects XML = %d, want 0 (individual fallback did not run)", rem)
	}
}

func TestXDropMultiDeviceGetModeRetriesKnock(t *testing.T) {
	t.Parallel()

	var fakeMu sync.Mutex
	fakeNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		fakeMu.Lock()
		defer fakeMu.Unlock()
		return fakeNow
	}
	advance := func(d time.Duration) {
		fakeMu.Lock()
		fakeNow = fakeNow.Add(d)
		fakeMu.Unlock()
	}

	mock := newMockS3Server(t, "", true)
	cliBackend, _ := newTestS3Pair(t, mock)
	_, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := fastTestXDropConfig()
	cfg.DiscoveryMode = DiscoveryGet
	cfg.SleepPoll = 50 * time.Millisecond
	cfg.ActivePoll = 10 * time.Millisecond
	cfg.WakeMaxPoll = 20 * time.Millisecond
	cfg.Clock = clock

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

	lnk, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	defer func() { _ = lnk.Close() }()

	if err := lnk.SendBatch(ctx, []byte("client-init")); err != nil {
		t.Fatalf("SendBatch: %v", err)
	}

	// Wait for initial knock PUT to complete and knockSent to be recorded.
	rawLnk := lnk.(*Link)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rawLnk.sendMu.Lock()
		sent := rawLnk.knockSent
		rawLnk.sendMu.Unlock()
		if sent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cliBackend.putCount.Load() != 1 {
		t.Fatalf("initial knock putCount = %d, want 1", cliBackend.putCount.Load())
	}

	// Simulate 2nd device overwriting k/<userTag> and server never replying s2c/0.
	// Advance clock past max(SleepPoll+3s, 6s).
	advance(7 * time.Second)

	deadline = time.Now().Add(2 * time.Second)
	for cliBackend.putCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := cliBackend.putCount.Load(); got != 2 {
		t.Fatalf("putCount after 7s without s2c/0 = %d, want 2 (1 knock retry)", got)
	}

	// Verify knock retries are strictly bounded at maxKnockRetries.
	for want := int64(3); want <= 1+maxKnockRetries; want++ {
		advance(15 * time.Second)
		waitStep := time.Now().Add(2 * time.Second)
		for cliBackend.putCount.Load() < want && time.Now().Before(waitStep) {
			time.Sleep(10 * time.Millisecond)
		}
	}
	advance(30 * time.Second)
	time.Sleep(80 * time.Millisecond)
	if got := cliBackend.putCount.Load(); got != 1+maxKnockRetries {
		t.Fatalf("putCount after exhausting retries = %d, want %d (1 initial + %d retries)", got, 1+maxKnockRetries, maxKnockRetries)
	}
}

func TestXDropCloseFlushesSessionCloseToZeroActiveSessions(t *testing.T) {
	t.Parallel()

	mock := newMockS3Server(t, "", true)
	_, srvBackend := newTestS3Pair(t, mock)
	sctx, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := fastTestXDropConfig()
	cfg.SessionTTL = 60 * time.Second // Long TTL to prove SessionClose (not TTL) closes server sessions.
	cfg.MaxRateMbps = 1               // Also verifies closing flush bypasses txLimiter.

	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		IdleTimeout:  30 * time.Second,
		ZeroGrace:    5 * time.Second,
		PingInterval: 5 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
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

	const sessions = 3
	clients := make([]*mux.Session, 0, sessions)
	transports := make([]*ClientTransport, 0, sessions)
	for i := 0; i < sessions; i++ {
		cliBackend, _ := newTestS3Pair(t, mock)
		tr, terr := NewClientTransport(ClientConfig{
			Config:       cfg,
			Backend:      cliBackend,
			ServerPubKey: srvPub,
			PSK:          psks[0][:],
		})
		if terr != nil {
			t.Fatalf("NewClientTransport #%d: %v", i, terr)
		}
		transports = append(transports, tr)

		sid, serr := crypto.GenerateSessionID()
		if serr != nil {
			t.Fatalf("GenerateSessionID #%d: %v", i, serr)
		}
		sess, serr := mux.NewClientSession(ctx, mux.ClientConfig{
			Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
				l, derr := tr.DialLink(dctx, role)
				if derr != nil {
					return nil, nil, nil, 0, derr
				}
				sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, l, srvPub, psks[0][:], sid, crypto.CarrierBlobAsync, crypto.CipherAES256GCM)
				if herr != nil {
					_ = l.Close()
					return nil, nil, nil, 0, herr
				}
				return l, sealer, opener, rtt, nil
			},
			SessionID:    sid,
			PoolSize:     1,
			StartTimeout: 15 * time.Second,
		})
		if serr != nil {
			t.Fatalf("NewClientSession #%d: %v", i, serr)
		}
		if err := sess.Start(); err != nil {
			t.Fatalf("sess.Start #%d: %v", i, err)
		}
		clients = append(clients, sess)
	}

	deadline := time.Now().Add(5 * time.Second)
	for reg.Stats().ActiveSessions < sessions && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := reg.Stats().ActiveSessions; got != sessions {
		t.Fatalf("ActiveSessions before close = %d, want %d", got, sessions)
	}

	// Simulate concurrent PUT /configs teardown storm.
	var wg sync.WaitGroup
	for i := 0; i < sessions; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = clients[idx].Close()
			_ = transports[idx].Close()
		}(i)
	}
	wg.Wait()

	// Server must observe EnvelopeFlagSessionClose and drop ActiveSessions to 0 well before 60s SessionTTL.
	deadline = time.Now().Add(5 * time.Second)
	for reg.Stats().ActiveSessions > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := reg.Stats().ActiveSessions; got != 0 {
		t.Fatalf("ActiveSessions after teardown storm = %d, want 0", got)
	}

	_ = srv.Close()
	<-acceptDone
}
