package xdrop

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

type delayedPutBackend struct {
	StorageBackend
	putDelay     atomic.Int64 // nanoseconds
	failNextPut  atomic.Bool
	failedOnceCt atomic.Int32
}

func (b *delayedPutBackend) Put(ctx context.Context, key string, body []byte) error {
	if delay := time.Duration(b.putDelay.Load()); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if b.failNextPut.CompareAndSwap(true, false) {
		b.failedOnceCt.Add(1)
		return errors.New("simulated transient 503 cloud PUT error during close")
	}
	return b.StorageBackend.Put(ctx, key, body)
}

func TestXDropBulk4MiBDL2MiBULSlowPutSessionClose(t *testing.T) {
	t.Parallel()

	const (
		dlTotalBytes = 4 << 20 // 4 MiB DL
		ulTotalBytes = 2 << 20 // 2 MiB UL
	)

	dlPayload := make([]byte, dlTotalBytes)
	if _, err := rand.Read(dlPayload); err != nil {
		t.Fatalf("rand.Read dlPayload: %v", err)
	}
	ulPayload := make([]byte, ulTotalBytes)
	if _, err := rand.Read(ulPayload); err != nil {
		t.Fatalf("rand.Read ulPayload: %v", err)
	}

	mock := newMockS3Server(t, "", true)
	rawCliBackend, srvBackend := newTestS3Pair(t, mock)
	cliBackend := &delayedPutBackend{StorageBackend: rawCliBackend}
	sctx, srvPub, psks := makeTestServerCtx(t, 1)

	cfg := Config{
		Preset:        PresetBalanced,
		Prefix:        "bulkclose",
		SegmentBytes:  256 << 10,
		SendInterval:  60 * time.Millisecond,
		ActivePoll:    20 * time.Millisecond,
		WakeMaxPoll:   80 * time.Millisecond,
		SleepPoll:     80 * time.Millisecond,
		SleepAfter:    30 * time.Second,
		SessionTTL:    120 * time.Second, // Long TTL proves teardown is driven by EnvelopeFlagSessionClose.
		Concurrency:   2,
		NoPollJitter:  true,
		DiscoveryMode: DiscoveryAuto,
	}

	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		IdleTimeout: 120 * time.Second,
		ZeroGrace:   60 * time.Second,
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				const chunk = 64 << 10
				for off := 0; off < len(dlPayload); off += chunk {
					end := min(off+chunk, len(dlPayload))
					if _, werr := st.Write(dlPayload[off:end]); werr != nil {
						return
					}
				}
			}()
			_, _ = io.Copy(io.Discard, st)
			wg.Wait()
		},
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
					sealer.ClearKeys()
					opener.ClearKeys()
					_ = l.Close()
				}
			}(lnk)
		}
	}()

	cliTr, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cliTr.Close() }()

	// Keep the session parent context independent (matching cmd/xwall and xwallclient).
	sessBaseCtx, cancelSessBase := context.WithCancel(context.Background())
	defer cancelSessBase()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID: %v", err)
	}
	sess, err := mux.NewClientSession(sessBaseCtx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			l, derr := cliTr.DialLink(dctx, role)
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
		SessionID:       sid,
		PoolSize:        1,
		StartTimeout:    15 * time.Second,
		IdlePoolTimeout: -1,
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatalf("sess.Start: %v", serr)
	}

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 443}, nil)
	if err != nil {
		t.Fatalf("sess.OpenStream: %v", err)
	}

	// Simulate realistic WAN S3/GDrive PUT latency (350ms per PUT) under active
	// 4 MiB DL + 2 MiB UL full-duplex bulk load.
	cliBackend.putDelay.Store(int64(350 * time.Millisecond))

	var dlRead atomic.Int64
	var ulWritten atomic.Int64
	ioWG := sync.WaitGroup{}
	ioWG.Add(2)

	go func() {
		defer ioWG.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := st.Read(buf)
			if n > 0 {
				dlRead.Add(int64(n))
			}
			if rerr != nil {
				return
			}
		}
	}()

	go func() {
		defer ioWG.Done()
		const chunk = 64 << 10
		for off := 0; off < len(ulPayload); off += chunk {
			end := min(off+chunk, len(ulPayload))
			n, werr := st.Write(ulPayload[off:end])
			if n > 0 {
				ulWritten.Add(int64(n))
			}
			if werr != nil {
				return
			}
		}
	}()

	// Wait until both 4 MiB DL and 2 MiB UL pipelines are actively saturated
	// and xdrop.Link has in-flight + buffered 350ms cloud PUTs.
	satDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(satDeadline) {
		if dlRead.Load() >= 512<<10 && ulWritten.Load() >= 512<<10 && reg.Stats().TotalRingBytes > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if dlRead.Load() < 512<<10 || ulWritten.Load() < 512<<10 {
		t.Fatalf("bulk saturation did not ramp up: dlRead=%d ulWritten=%d", dlRead.Load(), ulWritten.Load())
	}

	// Also inject one transient cloud PUT failure right as Close() flushes to
	// verify Link-level retry delivers EnvelopeFlagSessionClose reliably.
	cliBackend.failNextPut.Store(true)

	closeStart := time.Now()
	if cerr := sess.Close(); cerr != nil {
		t.Fatalf("sess.Close under 4MiB DL + 2MiB UL + 350ms PUT: %v", cerr)
	}
	cancelSessBase()
	ioWG.Wait()

	if cliBackend.failedOnceCt.Load() != 1 {
		t.Fatalf("expected transient PUT failure injection to trigger once, got %d", cliBackend.failedOnceCt.Load())
	}

	// Server MUST observe EnvelopeFlagSessionClose and reset ActiveSessions == 0,
	// TotalRingBytes == 0, and cloud objectCount == 0 within <= 5s (not 120s SessionTTL).
	zeroDeadline := closeStart.Add(5 * time.Second)
	for time.Now().Before(zeroDeadline) {
		stStats := reg.Stats()
		if stStats.ActiveSessions == 0 && stStats.TotalRingBytes == 0 && mock.objectCount() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	elapsed := time.Since(closeStart)
	finalStats := reg.Stats()
	if finalStats.ActiveSessions != 0 || finalStats.TotalRingBytes != 0 || mock.objectCount() != 0 {
		t.Fatalf("server state after %.3fs (want <= 5s): active_sessions=%d total_ring_bytes=%d cloud_objects=%d",
			elapsed.Seconds(), finalStats.ActiveSessions, finalStats.TotalRingBytes, mock.objectCount())
	}

	_ = srv.Close()
	<-acceptDone
}
