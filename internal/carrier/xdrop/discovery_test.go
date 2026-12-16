package xdrop

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestXDropNightGetKnockRetryCadence(t *testing.T) {
	t.Parallel()

	var fakeMu sync.Mutex
	fakeNow := time.Date(2026, 6, 1, 2, 30, 0, 0, time.UTC)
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

	nightCfg := fastTestXDropConfig()
	nightCfg.DiscoveryMode = DiscoveryGet
	nightCfg.WakeMaxPoll = 2500 * time.Millisecond
	nightCfg.SleepPoll = 10 * time.Second
	nightCfg.NightHours = "00:00-07:00"
	nightCfg.NightScale = 3
	nightCfg.PollJitterPct = 25
	nightCfg.NoPollJitter = false
	nightCfg.Clock = clock

	cli, err := NewClientTransport(ClientConfig{
		Config:       nightCfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	lnk, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	defer func() { _ = lnk.Close() }()
	if serr := lnk.SendBatch(ctx, []byte("device-night-init")); serr != nil {
		t.Fatalf("SendBatch: %v", serr)
	}

	raw := lnk.(*Link)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		raw.sendMu.Lock()
		sent := raw.knockSent
		raw.sendMu.Unlock()
		if sent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := cliBackend.putCount.Load(); got != 1 {
		t.Fatalf("initial putCount = %d, want 1", got)
	}

	// Each retry must fire within <= 5.5s (3.33s..5.0s jittered), allowing >= 8
	// retries across a 45s night-mode connection budget without exhausting maxKnockRetries.
	for wantPut := int64(2); wantPut <= 8; wantPut++ {
		advance(5500 * time.Millisecond)
		deadline = time.Now().Add(3 * time.Second)
		for cliBackend.putCount.Load() < wantPut && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := cliBackend.putCount.Load(); got < wantPut {
			t.Fatalf("putCount after step %d = %d, want >= %d", wantPut-1, got, wantPut)
		}
	}
}

func TestXDropNightGetTwoDevicesSamePSK10Rounds(t *testing.T) {
	// Models night-mode SleepPoll*NightScale / InitTimeout == 30 / 45 (2/3 ratio):
	// effective night sleep = 800ms * 3 = 2.4s (±25% jitter -> up to 3.0s),
	// client session StartTimeout = 3.6s (exact 2.4 / 3.6 == 30 / 45 ratio).
	// Two concurrent clients sharing one PSK in discovery_mode="get" must BOTH
	// connect within StartTimeout 10/10 times with 0 LIST calls and 100% SHA-256.
	const (
		rounds          = 10
		transferPayload = 128 << 10 // 128 KiB bidirectional per device per round
	)

	for round := 0; round < rounds; round++ {
		func(iter int) {
			mock := newMockS3Server(t, "", true)
			_, srvBackend := newTestS3Pair(t, mock)
			sctx, srvPub, psks := makeTestServerCtx(t, 1)

			nightCfg := Config{
				Preset:        PresetBalanced,
				Prefix:        fmt.Sprintf("nightget-%02d", iter),
				SegmentBytes:  128 << 10,
				SendInterval:  15 * time.Millisecond,
				ActivePoll:    15 * time.Millisecond,
				WakeMaxPoll:   160 * time.Millisecond,
				SleepPoll:     800 * time.Millisecond,
				SleepAfter:    30 * time.Second,
				Concurrency:   2,
				NightHours:    "00:00-23:59",
				NightScale:    3, // effective night sleep = 2400ms ± 25%
				DiscoveryMode: DiscoveryGet,
				PollJitterPct: 25,
			}

			srv, err := NewServerListener(ServerConfig{
				Config:    nightCfg,
				Backend:   srvBackend,
				ServerCtx: sctx,
			})
			if err != nil {
				t.Fatalf("round %d NewServerListener: %v", iter, err)
			}
			defer func() { _ = srv.Close() }()

			roundCtx, roundCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer roundCancel()

			reg := mux.NewServerRegistry(roundCtx, mux.ServerConfig{
				IdleTimeout: 30 * time.Second,
				Accept: func(st *mux.Stream) {
					defer func() { _ = st.Close() }()
					_, _ = io.Copy(st, st)
				},
			})
			defer func() { _ = reg.Close() }()

			acceptDone := make(chan struct{})
			go func() {
				defer close(acceptDone)
				for {
					l, aerr := srv.AcceptLink(roundCtx)
					if aerr != nil {
						return
					}
					go func(lnk carrier.Link) {
						peer, sealer, opener, herr := crypto.ServerHandshakeLink(roundCtx, lnk, sctx)
						if herr != nil {
							_ = lnk.Close()
							return
						}
						if aerr2 := reg.AttachLink(lnk, sealer, opener, peer); aerr2 != nil {
							sealer.ClearKeys()
							opener.ClearKeys()
							_ = lnk.Close()
						}
					}(l)
				}
			}()

			// Wait until ServerListener finishes its initial t=0 empty GET poll
			// and is genuinely parked inside its 2.4s night-mode sleep timer.
			waitSleep := time.Now().Add(time.Second)
			for mock.getCount.Load() < 1 && time.Now().Before(waitSleep) {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(20 * time.Millisecond)

			startBarrier := make(chan struct{})
			bothConnected := make(chan struct{})
			var connectedCount sync.WaitGroup
			connectedCount.Add(2)
			go func() {
				connectedCount.Wait()
				close(bothConnected)
			}()

			var wg sync.WaitGroup
			errs := make(chan error, 2)
			for dev := 0; dev < 2; dev++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					connectedSignaled := false
					defer func() {
						if !connectedSignaled {
							connectedCount.Done()
						}
					}()

					cb, _ := newTestS3Pair(t, mock)
					defer func() { _ = cb.Close() }()
					tr, terr := NewClientTransport(ClientConfig{
						Config:       nightCfg,
						Backend:      cb,
						ServerPubKey: srvPub,
						PSK:          psks[0][:],
					})
					if terr != nil {
						errs <- fmt.Errorf("round %d device %d transport: %w", iter, idx, terr)
						return
					}
					defer func() { _ = tr.Close() }()

					sid, gerr := crypto.GenerateSessionID()
					if gerr != nil {
						errs <- fmt.Errorf("round %d device %d sid: %w", iter, idx, gerr)
						return
					}

					<-startBarrier

					sess, serr := mux.NewClientSession(roundCtx, mux.ClientConfig{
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
						SessionID:       sid,
						PoolSize:        1,
						StartTimeout:    3600 * time.Millisecond, // exact 2.4s / 3.6s == 30s / 45s night budget
						IdlePoolTimeout: -1,
					})
					if serr != nil {
						errs <- fmt.Errorf("round %d device %d NewClientSession: %w", iter, idx, serr)
						return
					}
					defer func() { _ = sess.Close() }()

					if stErr := sess.Start(); stErr != nil {
						errs <- fmt.Errorf("round %d device %d Start failed within 30/45 night budget: %w", iter, idx, stErr)
						return
					}
					connectedSignaled = true
					connectedCount.Done()

					select {
					case <-bothConnected:
					case <-roundCtx.Done():
						errs <- fmt.Errorf("round %d device %d timed out waiting for sibling: %w", iter, idx, roundCtx.Err())
						return
					}

					payload := make([]byte, transferPayload)
					if _, rerr := rand.Read(payload); rerr != nil {
						errs <- fmt.Errorf("round %d device %d rand: %w", iter, idx, rerr)
						return
					}
					wantSum := sha256.Sum256(payload)

					st, oerr := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 443}, nil)
					if oerr != nil {
						errs <- fmt.Errorf("round %d device %d OpenStream: %w", iter, idx, oerr)
						return
					}
					defer func() { _ = st.Close() }()

					writeErrCh := make(chan error, 1)
					go func() {
						_, werr := st.Write(payload)
						_ = st.CloseWrite()
						writeErrCh <- werr
					}()

					echoed, rerr := io.ReadAll(st)
					if rerr != nil {
						errs <- fmt.Errorf("round %d device %d ReadAll: %w", iter, idx, rerr)
						return
					}
					if werr := <-writeErrCh; werr != nil {
						errs <- fmt.Errorf("round %d device %d Write: %w", iter, idx, werr)
						return
					}
					gotSum := sha256.Sum256(echoed)
					if !bytes.Equal(gotSum[:], wantSum[:]) {
						errs <- fmt.Errorf("round %d device %d SHA-256 mismatch (len=%d want=%d)", iter, idx, len(echoed), len(payload))
						return
					}
				}(dev)
			}

			close(startBarrier)
			wg.Wait()
			close(errs)
			for e := range errs {
				t.Fatal(e)
			}

			if listCalls := mock.listCount.Load(); listCalls != 0 {
				t.Fatalf("round %d discovery_mode=get issued %d LIST calls, want strictly 0", iter, listCalls)
			}

			roundCancel()
			_ = srv.Close()
			<-acceptDone
		}(round)
	}
}
