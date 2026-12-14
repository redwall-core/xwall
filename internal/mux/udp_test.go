package mux

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

func TestUDPSchedQueueDropTailAndStaleAge(t *testing.T) {
	q := newSchedQueue()
	defer q.discardAll()

	for i := 0; i < maxQueuedUDPFrames+40; i++ {
		buf := acquireUDPBuf()
		buf[0] = 0x01
		buf[1] = 1
		buf[2] = 1
		buf[3] = 1
		buf[4] = 1
		buf[5] = 0
		buf[6] = 53
		buf[7] = byte(i)
		q.push(qframe{
			typ:      frameUDPData,
			streamID: 1,
			udpBuf:   buf,
			udpLen:   8,
			queuedAt: monoNowNs(),
		})
	}

	q.mu.Lock()
	gotCount := q.udpCount
	q.mu.Unlock()
	if gotCount != maxQueuedUDPFrames {
		t.Fatalf("queued UDP frame count = %d, want %d", gotCount, maxQueuedUDPFrames)
	}

	batch, wait := q.popBatch(nil)
	if wait != 0 || len(batch) == 0 {
		t.Fatalf("popBatch got len=%d wait=%v, want non-empty batch wait=0", len(batch), wait)
	}
	// Drain all queued UDP frames across batches (popBatch caps each batch at maxBatchBytes/2).
	all := append([]qframe(nil), batch...)
	for {
		more, _ := q.popBatch(nil)
		if len(more) == 0 {
			break
		}
		all = append(all, more...)
	}
	if len(all) != maxQueuedUDPFrames {
		t.Fatalf("total popped UDP frames = %d, want %d", len(all), maxQueuedUDPFrames)
	}
	// Use first batch for stale-age encodeBatch check.
	staleTS := monoNowNs() - int64(300*time.Millisecond)
	for i := 0; i < len(batch)/2; i++ {
		batch[i].queuedAt = staleTS
	}
	for i := len(batch); i < len(all); i++ {
		if all[i].udpBuf != nil {
			releaseUDPBuf(all[i].udpBuf)
			all[i].udpBuf = nil
		}
	}

	staging := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(staging)
	n, hasData, bulkBytes, hasActivity, _, _, _, _ := encodeBatch(batch, staging[:], nil)
	if hasData || bulkBytes != 0 || !hasActivity {
		t.Fatalf("unexpected encodeBatch flags for UDP: hasData=%v bulkBytes=%d hasActivity=%v", hasData, bulkBytes, hasActivity)
	}
	wantBytes := (len(batch) - len(batch)/2) * (wire.FrameHeaderLen + 8)
	if n != wantBytes {
		t.Fatalf("encodeBatch wrote %d bytes, want %d (only non-stale frames)", n, wantBytes)
	}
	for i := range batch {
		if batch[i].udpBuf != nil {
			t.Fatalf("batch[%d].udpBuf was not cleared/released", i)
		}
	}

	buf := acquireUDPBuf()
	buf[0] = 0x01
	buf[6] = 53
	q.push(qframe{
		typ:      frameUDPData,
		streamID: 2,
		udpBuf:   buf,
		udpLen:   8,
		queuedAt: monoNowNs() - int64(500*time.Millisecond),
	})
	batch, _ = q.popBatch(batch[:0])
	if len(batch) != 1 {
		t.Fatalf("expected 1 stale frame popped, got %d", len(batch))
	}
	n, _, _, _, _, _, _, _ = encodeBatch(batch, staging[:], nil)
	if n != 0 {
		t.Fatalf("stale-only encodeBatch wrote %d bytes, want 0", n)
	}
}

func TestPickUDPSocketPrefersNonBulkAndIdleTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 3, 5, 7}, true)
	s.udpIdleTimeout = 60 * time.Millisecond
	now := monoNowNs()

	scBulk := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scBulk.bulkActiveUntilNs.Store(now + int64(time.Second))
	scBulk.lastRecvNs.Store(now)

	scClean := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scClean.lastRecvNs.Store(now - int64(10*time.Millisecond))

	snap := map[uint32]*linkConn{1: scBulk, 2: scClean}
	s.snap.Store(&snap)

	if got := s.pickUDPSocket(&snap); got != scClean {
		t.Fatalf("pickUDPSocket picked bulk link %d, want clean link %d", got.id, scClean.id)
	}

	flow, err := s.OpenUDPFlow()
	if err != nil {
		t.Fatalf("OpenUDPFlow: %v", err)
	}
	if err := flow.SendTo(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 53}, []byte("dns")); err != nil {
		t.Fatalf("SendTo: %v", err)
	}
	if s.UDPFlowCount() != 1 {
		t.Fatalf("UDPFlowCount = %d, want 1", s.UDPFlowCount())
	}

	s.reapIdleUDPFlows(time.Now(), nil)
	if s.UDPFlowCount() != 1 {
		t.Fatalf("fresh UDPFlow was reaped prematurely")
	}

	flow.lastActivityNs.Store(monoNowNs() - int64(time.Second))
	s.reapIdleUDPFlows(time.Now(), nil)
	if s.UDPFlowCount() != 0 {
		t.Fatalf("idle UDPFlow was not reaped, count=%d", s.UDPFlowCount())
	}
	if !flow.IsClosed() {
		t.Fatal("reaped UDPFlow should be marked closed")
	}
}

func TestSchedQueueLane1TCPStormNeverBlocksUDPAdmission(t *testing.T) {
	t.Run("ReservedUDPSlotsUnderLane1TCPCap", func(t *testing.T) {
		q := newSchedQueue()
		defer q.discardAll()

		wantTCPCap := maxQueuedLane1Frames - maxQueuedUDPFrames
		admittedTCP := 0
		for i := 0; i < maxQueuedLane1Frames+64; i++ {
			if q.push(qframe{
				typ:      frameStreamData,
				streamID: uint32(1 + i%20),
				offset:   uint64(i * 64),
				length:   64,
			}) {
				admittedTCP++
			}
		}
		if admittedTCP != wantTCPCap {
			t.Fatalf("lane1TCP admitted = %d, want reserved cap %d", admittedTCP, wantTCPCap)
		}

		// Even with lane1TCP saturated at its 768 cap, all 256 UDP slots MUST be admitted.
		for i := 0; i < maxQueuedUDPFrames; i++ {
			buf := acquireUDPBuf()
			copy(buf[:7], []byte{0x01, 1, 1, 1, 1, 0, 53})
			if !q.push(qframe{
				typ:      frameUDPData,
				streamID: uint32(100 + i%20),
				udpBuf:   buf,
				udpLen:   64,
				queuedAt: monoNowNs(),
			}) {
				t.Fatalf("UDP admission blocked at slot %d/%d under lane1TCP storm", i, maxQueuedUDPFrames)
			}
		}
		// One more UDP frame beyond maxQueuedUDPFrames must drop cleanly.
		extraBuf := acquireUDPBuf()
		if q.push(qframe{
			typ:      frameUDPData,
			streamID: 999,
			udpBuf:   extraBuf,
			udpLen:   64,
			queuedAt: monoNowNs(),
		}) {
			t.Fatal("expected UDP push beyond maxQueuedUDPFrames to drop")
		}
	})

	t.Run("MixedStorm30Bulk20SmallTCP20UDP", func(t *testing.T) {
		q := newSchedQueue()
		defer q.discardAll()

		var udpSent, udpPopped, udpStale atomic.Int64
		done := make(chan struct{})
		var consumerWG sync.WaitGroup
		consumerWG.Add(1)
		go func() {
			defer consumerWG.Done()
			staging := crypto.AcquireEnvelopeBuf()
			defer crypto.ReleaseEnvelopeBuf(staging)
			var batch []qframe
			for {
				var wait time.Duration
				batch, wait = q.popBatch(batch[:0])
				if len(batch) == 0 {
					select {
					case <-done:
						// Final drain.
						for {
							batch, _ = q.popBatch(batch[:0])
							if len(batch) == 0 {
								return
							}
							for i := range batch {
								if batch[i].typ == frameUDPData {
									if monoNowNs()-batch[i].queuedAt > int64(udpMaxQueueAge) {
										udpStale.Add(1)
									} else {
										udpPopped.Add(1)
									}
									releaseUDPBuf(batch[i].udpBuf)
									batch[i].udpBuf = nil
								}
							}
						}
					case <-q.notify:
					case <-time.After(max(wait, time.Millisecond)):
					}
					continue
				}
				for i := range batch {
					if batch[i].typ == frameUDPData {
						if monoNowNs()-batch[i].queuedAt > int64(udpMaxQueueAge) {
							udpStale.Add(1)
						} else {
							udpPopped.Add(1)
						}
						releaseUDPBuf(batch[i].udpBuf)
						batch[i].udpBuf = nil
					}
				}
			}
		}()

		var prodWG sync.WaitGroup
		// 30 bulk TCP flows (paced across the full UDP storm window so 50 producers
		// overlap continuously with UDP without starving the single consumer on 2 vCPUs).
		for i := 0; i < 30; i++ {
			prodWG.Add(1)
			go func(id uint32) {
				defer prodWG.Done()
				for j := 0; j < 40; j++ {
					q.push(qframe{typ: frameStreamData, streamID: id, offset: uint64(j * 4096), length: 4096})
					time.Sleep(200 * time.Microsecond)
				}
			}(uint32(1 + i))
		}
		// 20 small-TCP flows (< 512 B)
		for i := 0; i < 20; i++ {
			prodWG.Add(1)
			go func(id uint32) {
				defer prodWG.Done()
				for j := 0; j < 60; j++ {
					q.push(qframe{typ: frameStreamData, streamID: id, offset: uint64(j * 128), length: 128})
					time.Sleep(200 * time.Microsecond)
				}
			}(uint32(100 + i))
		}
		// 20 UDP flows (10 packets each = 200 UDP datagrams)
		for i := 0; i < 20; i++ {
			prodWG.Add(1)
			go func(id uint32) {
				defer prodWG.Done()
				for j := 0; j < 10; j++ {
					buf := acquireUDPBuf()
					copy(buf[:7], []byte{0x01, 1, 1, 1, 1, 0, 53})
					if q.push(qframe{typ: frameUDPData, streamID: id, udpBuf: buf, udpLen: 120, queuedAt: monoNowNs()}) {
						udpSent.Add(1)
					}
					time.Sleep(time.Millisecond)
				}
			}(uint32(200 + i))
		}

		prodWG.Wait()
		close(done)
		consumerWG.Wait()

		if gotSent, gotPop, gotStale := udpSent.Load(), udpPopped.Load(), udpStale.Load(); gotSent < 190 || gotPop != gotSent || gotStale != 0 {
			t.Fatalf("mixed storm UDP delivery: sent=%d/200 popped=%d stale=%d (want sent>=190, popped==sent, stale==0)", gotSent, gotPop, gotStale)
		}
	})
}

func TestMuxUDPCloseRaceDoesNotResurrectZombieFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sid := [crypto.SessionIDLen]byte{0x42, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	var nextLinkID atomic.Uint32

	reg := NewServerRegistry(ctx, ServerConfig{
		UDPIdleTimeout: 60 * time.Second,
		AcceptUDP: func(f *UDPFlow) {
			for {
				pkt, ok := f.Recv(ctx)
				if !ok {
					return
				}
				pkt.Release()
			}
		},
	})
	defer func() { _ = reg.Close() }()

	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:       sid,
		PoolSize:        2,
		PoolDialStagger: time.Millisecond,
		UDPIdleTimeout:  60 * time.Second,
		Dial: func(_ context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			id := nextLinkID.Add(1)
			cliLnk, srvLnk := newPipeLinkPair(id, role)
			cs, co, ss, so := testCryptoPair(t, crypto.CipherAES256GCM)
			peer := &crypto.PeerInfo{
				UserName:  "default",
				SessionID: sid,
				LinkID:    id,
				Role:      crypto.RoleFromDirection(role),
			}
			if aerr := reg.AttachLink(srvLnk, ss, so, peer); aerr != nil {
				_ = cliLnk.Close()
				return nil, nil, nil, 0, aerr
			}
			return cliLnk, cs, co, time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	// Wait for both links in PoolSize=2 to come up.
	deadline := time.Now().Add(3 * time.Second)
	for cli.LiveSocketCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cli.LiveSocketCount() < 2 {
		t.Fatalf("expected 2 live links, got %d", cli.LiveSocketCount())
	}

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	const numFlows = 100
	payload := make([]byte, 128)
	target := Target{AddrType: 0x01, Host: "1.1.1.1", Port: 53}

	var wg sync.WaitGroup
	for i := 0; i < numFlows; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			flow, oerr := cli.OpenUDPFlow()
			if oerr != nil {
				t.Errorf("OpenUDPFlow: %v", oerr)
				return
			}
			// Flood datagrams then abruptly close so Lane 0 UDP_CLOSE races
			// against Lane 1 UDP_DATA across both links.
			for j := 0; j < 20; j++ {
				_ = flow.SendTo(target, payload)
			}
			_ = flow.Close()
		}()
	}
	wg.Wait()

	// Allow in-flight batches on both links to finish draining.
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if reg.ActiveUDPFlows() == 0 && cli.UDPFlowCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if got := reg.ActiveUDPFlows(); got != 0 {
		t.Fatalf("server zombie UDP flows leaked: ActiveUDPFlows = %d, want 0", got)
	}
	if got := cli.UDPFlowCount(); got != 0 {
		t.Fatalf("client UDPFlowCount = %d, want 0", got)
	}

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if leak := afterGoroutines - baseGoroutines; leak > 2 {
		t.Fatalf("goroutine leak after UDP close race: base=%d after=%d (delta=%d, want <= 2)", baseGoroutines, afterGoroutines, leak)
	}
}
