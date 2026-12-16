package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

func drainEncodedQueue(sc *linkConn) {
	staging := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(staging)
	for {
		batch := popQueuedBatch(sc)
		if len(batch) == 0 {
			return
		}
		_, _, _, _, _, _, _, _ = encodeBatch(batch, staging[:], nil)
	}
}

func popQueuedBatch(sc *linkConn) []qframe {
	for {
		batch, wait := sc.queue.popBatch(nil)
		if len(batch) > 0 || wait <= 0 {
			return batch
		}
		time.Sleep(wait)
	}
}

func TestHeavyMigration10x4MBNoLane0Cascade(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newSession(ctx, [crypto.SessionIDLen]byte{11}, true)
	conn, peer := newPipeLinkPair(2, carrier.DirectionBidirectional)
	defer func() { _ = conn.Close() }()
	defer func() { _ = peer.Close() }()
	sc := &linkConn{id: 2, role: crypto.RoleBidirectional, link: conn, queue: newSchedQueueWithLink(conn, s, maxDefaultBatchPayload, bulkCoalesceMax)}
	snap := map[uint32]*linkConn{sc.id: sc}
	s.snap.Store(&snap)

	streams := make([]*Stream, 10)
	for i := range streams {
		st := newStream(s, uint32(i+1), Target{}, nil)
		streams[i] = st
		t.Cleanup(func() {
			st.mu.Lock()
			st.releaseResourcesLocked()
			st.mu.Unlock()
		})
		st.mu.Lock()
		st.resizeTXLocked(StreamWindowSize)
		copy(st.txRing, bytes.Repeat([]byte{byte(i + 1)}, StreamWindowSize))
		st.txOffset = StreamWindowSize
		st.mu.Unlock()
		st.onResumeOn(sc, 0)
	}
	sc.queue.mu.Lock()
	rt, bulk, closed := sc.queue.lane0.count, sc.queue.lane2.count, sc.queue.closed
	sc.queue.mu.Unlock()
	if rt != 10 || bulk != 10 || closed || sc.dead.Load() {
		t.Fatalf("migration queue: realtime=%d bulk=%d closed=%v dead=%v", rt, bulk, closed, sc.dead.Load())
	}

	staging := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(staging)
	received := make([]uint64, len(streams))
	for batch := popQueuedBatch(sc); len(batch) > 0; batch = popQueuedBatch(sc) {
		n, _, _, _, _, _, _, _ := encodeBatch(batch, staging[:], nil)
		for raw := staging[:n]; len(raw) > 0; {
			f, size, err := wire.DecodeFrame(raw)
			if err != nil {
				t.Fatal(err)
			}
			raw = raw[size:]
			if f.Type != frameStreamData {
				continue
			}
			idx := int(f.StreamID - 1)
			off := binary.BigEndian.Uint64(f.Payload[:8])
			data := f.Payload[8:]
			if off != received[idx] || !bytes.Equal(data, streams[idx].txRing[off:off+uint64(len(data))]) {
				t.Fatalf("stream %d corrupted at offset %d", f.StreamID, off)
			}
			received[idx] += uint64(len(data))
		}
	}
	for i, n := range received {
		if n != StreamWindowSize {
			t.Fatalf("stream %d received %d/%d bytes", i+1, n, StreamWindowSize)
		}
	}
	// Even a short tail of a bulk retry stays in Lane 1; interactive retries do not.
	st := streams[0]
	for _, size := range []uint64{realtimeDataLen - 1, realtimeDataLen} {
		st.mu.Lock()
		st.ackedOffset = st.txOffset - size
		st.mu.Unlock()
		st.retransmitFrom(st.ackedOffset, 0, false)
		batch := popQueuedBatch(sc)
		if len(batch) != 1 || batch[0].isRealtime() != (size < realtimeDataLen) {
			t.Fatalf("incorrect retry lane for %d bytes", size)
		}
	}
}

func TestPickSocketPrefersWarmest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 2, 3, 4}, true)
	now := monoNowNs()

	scCold := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scCold.lastRecvNs.Store(now - int64(30*time.Second))

	scWarm := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scWarm.lastRecvNs.Store(now - int64(50*time.Millisecond))

	scHotBusy := &linkConn{id: 3, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scHotBusy.lastRecvNs.Store(now)
	scHotBusy.activeStreams.Store(1)
	scHotBusy.queue.push(qframe{typ: framePing})

	snap := map[uint32]*linkConn{
		1: scCold,
		2: scWarm,
		3: scHotBusy,
	}

	// Tier 1: non-bulk sockets with activeStreams == 0 win over scHotBusy
	// (activeStreams == 1); warmest scWarm must beat scCold.
	for range 32 {
		got := s.pickSocket(&snap)
		if got != scWarm {
			t.Fatalf("pickSocket picked socket %d, want warmest free non-bulk socket 2", got.id)
		}
	}

	// If scCold becomes the most recently active socket, it must win immediately.
	scCold.lastRecvNs.Store(now + int64(time.Millisecond))
	if got := s.pickSocket(&snap); got != scCold {
		t.Fatalf("pickSocket picked socket %d after scCold warmed up, want 1", got.id)
	}

	// Bulk isolation: mark scCold (now warmest) as bulk-active; pickSocket must
	// route new/realtime streams to the non-bulk free peer scWarm.
	scCold.bulkActiveUntilNs.Store(monoNowNs() + int64(500*time.Millisecond))
	if got := s.pickSocket(&snap); got != scWarm {
		t.Fatalf("pickSocket picked bulk-busy socket %d instead of free non-bulk socket 2", got.id)
	}

	// If ALL sockets are bulk-active, pickSocket falls back to fewest
	// activeStreams then shallowest queue (scCold: act=0 vs scHotBusy: act=1).
	now2 := monoNowNs()
	scCold.bulkActiveUntilNs.Store(now2 + int64(500*time.Millisecond))
	scWarm.bulkActiveUntilNs.Store(now2 + int64(500*time.Millisecond))
	scHotBusy.bulkActiveUntilNs.Store(now2 + int64(500*time.Millisecond))
	if got := s.pickSocket(&snap); got != scCold {
		t.Fatalf("all-bulk fallback picked socket %d, want free warmest socket 1", got.id)
	}
}

func TestParallelAndSequentialStreamDistribution(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{2, 4, 6, 8}, true)
	now := monoNowNs()
	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	sc3 := &linkConn{id: 3, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	// Make sc2 the hottest socket initially.
	sc1.lastRecvNs.Store(now - int64(2*time.Second))
	sc2.lastRecvNs.Store(now)
	sc3.lastRecvNs.Store(now - int64(5*time.Second))

	snap := map[uint32]*linkConn{1: sc1, 2: sc2, 3: sc3}
	s.snap.Store(&snap)

	target := Target{AddrType: 0x03, Host: "example.com", Port: 443}

	// (a) Sequential single requests after closing the previous one must stick
	// to the same warmest socket (sc2) and keep activeStreams balanced at zero.
	for i := range 4 {
		st, err := s.OpenStream(target, nil)
		if err != nil {
			t.Fatalf("sequential OpenStream %d: %v", i, err)
		}
		st.mu.Lock()
		pin := st.pinLink
		st.mu.Unlock()
		if pin != sc2.id {
			t.Fatalf("sequential stream %d pinned to socket %d, want hot socket %d", i, pin, sc2.id)
		}
		if got := sc2.activeStreams.Load(); got != 1 {
			t.Fatalf("sc2 activeStreams while open = %d, want 1", got)
		}
		// Keep sc2 warmest as if response traffic arrived on it.
		sc2.lastRecvNs.Store(monoNowNs() + int64(i+1)*int64(time.Millisecond))
		st.onClose(CloseEOF)
		if err := st.Close(); err != nil {
			t.Fatalf("sequential Close %d: %v", i, err)
		}
		if got := sc2.activeStreams.Load(); got != 0 {
			t.Fatalf("sc2 activeStreams after close = %d, want 0", got)
		}
	}

	// (b) Three simultaneously opened streams must spread strictly across all 3
	// distinct pool sockets even when no bulk frames (>= 512 B) have flowed yet.
	var open [3]*Stream
	seen := make(map[uint32]bool, 3)
	for i := range open {
		st, err := s.OpenStream(target, nil)
		if err != nil {
			t.Fatalf("parallel OpenStream %d: %v", i, err)
		}
		open[i] = st
		st.mu.Lock()
		pin := st.pinLink
		st.mu.Unlock()
		if seen[pin] {
			t.Fatalf("parallel stream %d collided on socket %d (pins seen: %v)", i, pin, seen)
		}
		seen[pin] = true
	}
	for _, sc := range []*linkConn{sc1, sc2, sc3} {
		if got := sc.activeStreams.Load(); got != 1 {
			t.Fatalf("socket %d activeStreams = %d with 3 concurrent streams, want 1", sc.id, got)
		}
	}

	// A 4th concurrent stream hits the least-loaded non-bulk tier cleanly, and
	// tearing down a pinned stream or socket decrements activeStreams to zero.
	st4, err := s.OpenStream(target, nil)
	if err != nil {
		t.Fatalf("4th concurrent OpenStream: %v", err)
	}
	totalAct := sc1.activeStreams.Load() + sc2.activeStreams.Load() + sc3.activeStreams.Load()
	if totalAct != 4 {
		t.Fatalf("total activeStreams with 4 streams = %d, want 4", totalAct)
	}

	// Simulate socket 1 dying: clearing the pin drops activeStreams back cleanly.
	for _, st := range append(open[:], st4) {
		st.mu.Lock()
		if st.pinLink == sc1.id {
			st.setPinLocked(nil)
		}
		st.mu.Unlock()
		st.onClose(CloseReset)
		_ = st.Close()
	}
	for _, sc := range []*linkConn{sc1, sc2, sc3} {
		if got := sc.activeStreams.Load(); got != 0 {
			t.Fatalf("socket %d leaked activeStreams = %d after stream cleanup", sc.id, got)
		}
	}
}

func TestRTTAdaptiveThresholdsAndPongEWMA(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Default session (explicit timeouts == 0 -> RTT-adaptive).
	s, err := NewClientSession(ctx, ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(sc)
	st.mu.Unlock()

	// Before any PONG arrives (srtt == 0): 2500ms silence, 3s stall timeout.
	if got := s.effectiveSilenceLimit(sc); got != 2500*time.Millisecond {
		t.Fatalf("srtt=0 silenceLimit = %v, want 2500ms", got)
	}
	if got := s.effectiveStallTimeout(st); got != 3*time.Second {
		t.Fatalf("srtt=0 stallTimeout = %v, want 3s", got)
	}

	// Verify real framePong dispatch populates srttNs via EWMA and rejects outliers.
	var payload [8]byte
	var raw [wire.FrameHeaderLen + 8]byte
	encodePong := func(delta time.Duration) []byte {
		ts := time.Now().Add(-delta).UnixNano()
		binary.BigEndian.PutUint64(payload[:], uint64(ts)) // #nosec G115 -- valid test UnixNano timestamp
		n, eerr := wire.EncodeFrame(raw[:], &wire.Frame{Type: framePong, Payload: payload[:]})
		if eerr != nil {
			t.Fatal(eerr)
		}
		return raw[:n]
	}

	nowNs := monoNowNs()
	if !s.dispatchFrames(sc, encodePong(50*time.Millisecond), nowNs) {
		t.Fatal("dispatchFrames rejected valid 50ms PONG")
	}
	firstSRTT := time.Duration(sc.srttNs.Load())
	if firstSRTT < 45*time.Millisecond || firstSRTT > 150*time.Millisecond {
		t.Fatalf("initial srtt = %v from 50ms PONG, want ~50ms", firstSRTT)
	}

	// Inject invalid outliers (> 10s and negative) -> srttNs must stay unchanged.
	beforeOutlier := sc.srttNs.Load()
	s.dispatchFrames(sc, encodePong(12*time.Second), nowNs)
	s.dispatchFrames(sc, encodePong(-500*time.Millisecond), nowNs)
	if sc.srttNs.Load() != beforeOutlier {
		t.Fatalf("srttNs changed on invalid RTT samples: got %d, want %d", sc.srttNs.Load(), beforeOutlier)
	}

	// Check exact EWMA arithmetic 7/8*old + 1/8*sample and adaptive clamps.
	sc.srttNs.Store(0)
	sc.recordRTT(50 * time.Millisecond)
	if got := time.Duration(sc.srttNs.Load()); got != 50*time.Millisecond {
		t.Fatalf("first recordRTT(50ms) = %v, want 50ms", got)
	}
	// Low RTT (50ms): 12*50ms = 600ms -> clamped to 2500ms; stall = 3s.
	if got := s.effectiveSilenceLimit(sc); got != 2500*time.Millisecond {
		t.Fatalf("50ms RTT silenceLimit = %v, want 2500ms", got)
	}
	if got := s.effectiveStallTimeout(st); got != 3*time.Second {
		t.Fatalf("50ms RTT stallTimeout = %v, want 3s", got)
	}

	// Subsequent 300ms sample -> (7*50ms + 300ms)/8 = 81.25ms.
	sc.recordRTT(300 * time.Millisecond)
	wantEWMA := (7*50*time.Millisecond + 300*time.Millisecond) / 8
	if got := time.Duration(sc.srttNs.Load()); got != wantEWMA {
		t.Fatalf("EWMA srtt = %v, want %v", got, wantEWMA)
	}

	// High RTT (300ms): 12*300ms = 3600ms; 450ms -> 5400ms & stall 4.5s; 1s -> 8s & stall 6s.
	sc.srttNs.Store(int64(300 * time.Millisecond))
	if got := s.effectiveSilenceLimit(sc); got != 3600*time.Millisecond {
		t.Fatalf("300ms RTT silenceLimit = %v, want 3600ms", got)
	}
	if got := s.effectiveStallTimeout(st); got != 3*time.Second {
		t.Fatalf("300ms RTT stallTimeout = %v, want 3s", got)
	}

	sc.srttNs.Store(int64(450 * time.Millisecond))
	if got := s.effectiveSilenceLimit(sc); got != 5400*time.Millisecond {
		t.Fatalf("450ms RTT silenceLimit = %v, want 5400ms", got)
	}
	if got := s.effectiveStallTimeout(st); got != 4500*time.Millisecond {
		t.Fatalf("450ms RTT stallTimeout = %v, want 4.5s", got)
	}

	sc.srttNs.Store(int64(1000 * time.Millisecond))
	if got := s.effectiveSilenceLimit(sc); got != 8000*time.Millisecond {
		t.Fatalf("1000ms RTT silenceLimit = %v, want 8000ms", got)
	}
	if got := s.effectiveStallTimeout(st); got != 6*time.Second {
		t.Fatalf("1000ms RTT stallTimeout = %v, want 6s", got)
	}

	// Explicit config overrides must bypass adaptive scaling.
	sExplicit, err := NewClientSession(ctx, ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
		FrozenSocketSilence: 250 * time.Millisecond,
		StallAckTimeout:     400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := sExplicit.effectiveSilenceLimit(sc); got != 250*time.Millisecond {
		t.Fatalf("explicit FrozenSocketSilence override = %v, want 250ms", got)
	}
	if got := sExplicit.effectiveStallTimeout(st); got != 400*time.Millisecond {
		t.Fatalf("explicit StallAckTimeout override = %v, want 400ms", got)
	}
}

func TestHandleOpenPinsToIngressSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 8, 7, 6}, false)
	sc1 := &linkConn{id: 11, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	sc2 := &linkConn{id: 22, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{11: sc1, 22: sc2}
	s.snap.Store(&snap)

	addr, err := EncodeTarget(Target{AddrType: 0x03, Host: "example.com", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	s.handleOpen(sc2, &wire.Frame{Type: frameOpenStream, StreamID: 42, Payload: addr})

	st := s.lookupStream(42)
	if st == nil {
		t.Fatal("expected stream 42 created by handleOpen")
	}
	st.mu.Lock()
	pin := st.pinLink
	st.mu.Unlock()
	if pin != 22 {
		t.Fatalf("server stream pinSocket = %d, want ingress socket 22", pin)
	}
}

func TestDialBackoffBounds(t *testing.T) {
	wantBases := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		15 * time.Second,
		15 * time.Second,
	}
	for i, base := range wantBases {
		fails := i + 1
		lo := base * 75 / 100
		hi := base * 125 / 100
		for range 16 {
			got := dialBackoff(fails)
			if got < lo || got > hi {
				t.Fatalf("dialBackoff(%d) = %v outside [%v, %v]", fails, got, lo, hi)
			}
		}
	}
}

func TestStreamStallScanAndOnResumeAck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 6, 7, 8}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	st.mu.Lock()
	st.txOffset = 4096
	st.ackedOffset = 0
	st.rxOffset = 512
	st.lastAckAdvance = time.Now().Add(-4 * time.Second)
	st.mu.Unlock()

	st.stallScanTick(time.Now(), 3*time.Second)

	batch, wait := sc.queue.popBatch(nil)
	if len(batch) != 1 || wait != 0 {
		t.Fatalf("expected 1 immediate Lane 0 RESUME_STREAM, got len=%d wait=%v", len(batch), wait)
	}
	f := batch[0]
	if f.typ != frameResumeStream || f.streamID != 1 {
		t.Fatalf("unexpected queued frame: type=%v streamID=%d", f.typ, f.streamID)
	}

	// Receiving RESUME_STREAM with peer's rxOffset == 4096 must advance ackedOffset.
	st.onResume(4096)
	st.mu.Lock()
	acked := st.ackedOffset
	st.mu.Unlock()
	if acked != 4096 {
		t.Fatalf("ackedOffset after onResume(4096) = %d, want 4096", acked)
	}
}

func TestStreamDuplicateAndPostFINWindowReturn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 7, 7, 7}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)

	// 1. Fill rxFIFO to rxFIFOCap (4 MB) + leave 8 KB in rxRing, then clear hasUnacked
	// as if ackScanTick already ran; a small Read (< ackThreshold) must arm hasUnacked
	// so the delayed-ACK scanner flushes the newly freed window.
	chunk := make([]byte, 32*1024)
	for off := uint64(0); off < rxFIFOCap; off += uint64(len(chunk)) {
		st.onData(off, chunk)
	}
	extra := make([]byte, 8192)
	st.onData(rxFIFOCap, extra)
	// Drain any ACKs produced so far through encodeBatch (clearing ackQueued).
	drainEncodedQueue(sc)

	st.mu.Lock()
	st.hasUnacked = false
	st.lastAckSent = st.rxOffset
	beforeRX := st.rxOffset
	st.mu.Unlock()

	smallBuf := make([]byte, 4096)
	if n, err := st.Read(smallBuf); err != nil || n != 4096 {
		t.Fatalf("Read(4096) = (%d, %v), want (4096, nil)", n, err)
	}
	st.mu.Lock()
	afterRX := st.rxOffset
	hasUnacked := st.hasUnacked
	st.mu.Unlock()
	if afterRX <= beforeRX {
		t.Fatalf("expected rxOffset to advance after Read freed FIFO space: before=%d after=%d", beforeRX, afterRX)
	}
	if !hasUnacked {
		t.Fatal("expected hasUnacked=true after pumpRXLocked delivered < ackThreshold bytes")
	}
	st.ackScanTick(time.Now().Add(delayedAckMax + time.Millisecond))
	staging := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(staging)
	batch, _ := sc.queue.popBatch(nil)
	if len(batch) != 1 || batch[0].typ != frameStreamAck {
		t.Fatalf("expected delayed STREAM_ACK after small Read, got %+v", batch)
	}
	_, _, _, _, _, _, _, _ = encodeBatch(batch, staging[:], nil)

	// 2. Pure duplicate (end <= rxOffset) must enqueue STREAM_ACK(rxOffset).
	st.onData(0, chunk[:1024])
	batch, _ = sc.queue.popBatch(nil)
	if len(batch) != 1 || batch[0].typ != frameStreamAck {
		t.Fatalf("expected immediate STREAM_ACK on duplicate data, got %+v", batch)
	}
	_, _, _, _, _, _, _, _ = encodeBatch(batch, staging[:], nil)

	// 3. Post-FIN data past rxOffset must be dropped (not delivered to Read)
	// while still flushing STREAM_ACK(rxOffset) so flow control stays unblocked.
	st.onClose(CloseEOF)
	st.mu.Lock()
	rxAtFIN := st.rxOffset
	fifoAtFIN := st.rxFIFOSize
	st.mu.Unlock()

	st.onData(rxAtFIN, []byte("post-fin-forbidden"))
	st.mu.Lock()
	rxAfter := st.rxOffset
	fifoAfter := st.rxFIFOSize
	st.mu.Unlock()
	if rxAfter != rxAtFIN || fifoAfter != fifoAtFIN {
		t.Fatalf("post-FIN data entered stream: rx %d->%d fifo %d->%d", rxAtFIN, rxAfter, fifoAtFIN, fifoAfter)
	}
	batch, _ = sc.queue.popBatch(nil)
	if len(batch) != 1 || batch[0].typ != frameStreamAck || binary.BigEndian.Uint64(batch[0].inline[:8]) != rxAtFIN {
		t.Fatalf("expected STREAM_ACK(%d) on post-FIN frame, got %+v", rxAtFIN, batch)
	}
	_, _, _, _, _, _, _, _ = encodeBatch(batch, staging[:], nil)
}

func TestWatchdogBackwardsClockAndSleepJump(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s, err := NewClientSession(ctx, ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
		ScanInterval:        15 * time.Millisecond,
		FrozenSocketSilence: 400 * time.Millisecond,
		PingInterval:        200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	sc := &linkConn{
		id:         1,
		role:       crypto.RoleBidirectional,
		link:       c1,
		queue:      newSchedQueue(),
		writerDone: make(chan struct{}),
	}
	// Simulate future timestamps (as if clock stepped backwards by 1 hour).
	future := monoNowNs() + int64(time.Hour)
	sc.firstUnackedWriteNs.Store(future)
	sc.pingPendingNs.Store(future)

	s.mu.Lock()
	s.links[1] = sc
	s.publishSnapshotLocked()
	s.mu.Unlock()

	s.wg.Add(1)
	go s.watchdog()
	s.wakeWatch()

	// Watchdog must clamp future timestamps down to <= monoNowNs() rather than
	// killing falsely or staying stuck with a +1h timestamp.
	clampDeadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(clampDeadline) {
		if sc.firstUnackedWriteNs.Load() <= monoNowNs() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := sc.firstUnackedWriteNs.Load(); got > monoNowNs() {
		t.Fatalf("future firstUnackedWriteNs not clamped on backwards clock step: %d", got)
	}
	if sc.dead.Load() {
		t.Fatal("socket killed prematurely right after backwards clock clamp")
	}

	// Now after FrozenSocketSilence (400ms) + probe grace elapses, watchdog kills the frozen socket.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !sc.dead.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !sc.dead.Load() {
		t.Fatal("watchdog did not kill frozen socket after silence limit")
	}
	cancel()
	s.wg.Wait()
}

func TestPickSocketIsolatesActiveUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{3, 3, 3, 3}, true)
	now := monoNowNs()

	// Socket A is idle (activeStreams == 0) and warmest (highest lastRecvNs),
	// but is currently carrying active UDP traffic.
	scA := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scA.lastRecvNs.Store(now)
	scA.udpActiveUntilNs.Store(now + int64(udpActivityHold))

	// Socket B is also idle and slightly colder, with no active UDP.
	scB := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scB.lastRecvNs.Store(now - int64(200*time.Millisecond))

	snap := map[uint32]*linkConn{1: scA, 2: scB}

	// New TCP stream MUST pick clean socket B instead of polluting UDP socket A.
	if got := s.pickSocket(&snap); got != scB {
		t.Fatalf("pickSocket picked UDP-active socket %d, want clean socket %d", got.id, scB.id)
	}

	// Even when clean socket B has 1 active non-bulk stream and socket A has 0,
	// new TCP stream prefers clean socket B over UDP-active socket A.
	scB.activeStreams.Store(1)
	if got := s.pickSocket(&snap); got != scB {
		t.Fatalf("pickSocket picked UDP-active socket %d over clean non-bulk socket %d", got.id, scB.id)
	}

	// Soft fallback: if ALL sockets carry active UDP (e.g. pool=1), pickSocket
	// must still return a valid socket instead of nil.
	nowAllUDP := monoNowNs()
	scA.udpActiveUntilNs.Store(nowAllUDP + int64(udpActivityHold))
	scB.udpActiveUntilNs.Store(nowAllUDP + int64(udpActivityHold))
	if got := s.pickSocket(&snap); got != scA {
		t.Fatalf("all-UDP fallback picked socket %d, want free warmest socket %d", got.id, scA.id)
	}
}

func TestNextRingCapSteps(t *testing.T) {
	if got := nextRingCap(16384, 32768); got != 131072 {
		t.Fatalf("nextRingCap(16K, 32K) = %d, want 131072", got)
	}
	if got := nextRingCap(131072, 262144); got != 524288 {
		t.Fatalf("nextRingCap(128K, 256K) = %d, want 1048576", got)
	}
	if got := nextRingCap(1048576, 2097152); got != 2097152 {
		t.Fatalf("nextRingCap(1M, 2M) = %d, want 2097152", got)
	}
}

func TestBulkWindowIgnoresSmallResponsesAndTriggersOn64KBAndQueueDepth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{4, 2, 4, 2}, true)
	scA := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	scB := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	nowNs := monoNowNs()
	scA.lastRecvNs.Store(nowNs)
	scB.lastRecvNs.Store(nowNs - int64(50*time.Millisecond))
	snap := map[uint32]*linkConn{1: scA, 2: scB}
	s.snap.Store(&snap)

	makeDataFrame := func(off uint64, size int) []byte {
		payload := make([]byte, 8+size)
		binary.BigEndian.PutUint64(payload[:8], off)
		buf := make([]byte, wire.FrameHeaderLen+len(payload))
		n, err := wire.EncodeFrame(buf, &wire.Frame{
			Type:     frameStreamData,
			StreamID: 99,
			Payload:  payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		return buf[:n]
	}

	// 1. Small HTTPS responses (2 KB and 30 KB) MUST NOT mark scA as bulk-active.
	if !s.dispatchFrames(scA, makeDataFrame(0, 2048), nowNs) {
		t.Fatal("dispatchFrames failed on 2KB frame")
	}
	if !s.dispatchFrames(scA, makeDataFrame(2048, 30*1024), nowNs+int64(10*time.Millisecond)) {
		t.Fatal("dispatchFrames failed on 30KB frame")
	}
	if got := scA.bulkActiveUntilNs.Load(); got != 0 {
		t.Fatalf("small 32KB burst poisoned bulkActiveUntilNs = %d, want 0", got)
	}
	if got := s.pickSocket(&snap); got != scA {
		t.Fatalf("pickSocket shifted away from warmest scA after small responses: got %d", got.id)
	}

	// 2. Crossing >= 64 KB inside the 250 ms window DOES trigger bulk isolation.
	step2Ns := monoNowNs()
	scA.rxBulkWinStartNs = step2Ns - int64(10*time.Millisecond)
	if !s.dispatchFrames(scA, makeDataFrame(32*1024, 34*1024), step2Ns) {
		t.Fatal("dispatchFrames failed on 34KB frame")
	}
	if got := scA.bulkActiveUntilNs.Load(); got == 0 {
		t.Fatal("expected >= 64KB in 250ms window to set bulkActiveUntilNs")
	}
	if got := s.pickSocket(&snap); got != scB {
		t.Fatalf("pickSocket picked bulk-active scA (%d) instead of clean scB (%d)", got.id, scB.id)
	}

	// 3. Reset after 250 ms window expires: a fresh 16 KB frame does not re-trigger bulk.
	laterNs := nowNs + int64(300*time.Millisecond)
	scA.bulkActiveUntilNs.Store(0)
	if !s.dispatchFrames(scA, makeDataFrame(66*1024, 16*1024), laterNs) {
		t.Fatal("dispatchFrames failed after window reset")
	}
	if got := scA.bulkActiveUntilNs.Load(); got != 0 {
		t.Fatalf("expected window reset after 250ms, got bulkActiveUntilNs = %d", got)
	}

	// 4. Queue depth >= 16384 immediately isolates scA in pickSocket & pickUDPSocket.
	scA.queue.push(qframe{typ: frameStreamData, streamID: 1, length: 16384})
	if got := s.pickSocket(&snap); got != scB {
		t.Fatalf("pickSocket picked deep-queue scA (%d) instead of scB (%d)", got.id, scB.id)
	}
	if got := s.pickUDPSocket(&snap); got != scB {
		t.Fatalf("pickUDPSocket picked deep-queue scA (%d) instead of scB (%d)", got.id, scB.id)
	}
}

func TestServerAckRTTUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{8, 8, 8, 8}, false)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 7, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[7] = st
	s.mu.Unlock()
	st.mu.Lock()
	st.txOffset = 4096
	st.mu.Unlock()

	t0 := monoNowNs()
	sc.armRTTProbe(7, 4096, t0)

	// Earlier partial ACK (2048 < 4096) must NOT trigger an underestimate sample.
	var p [8]byte
	var raw [wire.FrameHeaderLen + 8]byte
	binary.BigEndian.PutUint64(p[:], 2048)
	n, _ := wire.EncodeFrame(raw[:], &wire.Frame{Type: frameStreamAck, StreamID: 7, Payload: p[:]})
	s.dispatchFrames(sc, raw[:n], t0+int64(5*time.Millisecond))
	if got := sc.srttNs.Load(); got != 0 {
		t.Fatalf("partial ACK updated srttNs = %d, want 0", got)
	}

	// Full ACK (>= 4096) at t0 + 210ms updates srttNs to ~210ms and widens silence limit.
	binary.BigEndian.PutUint64(p[:], 4096)
	n, _ = wire.EncodeFrame(raw[:], &wire.Frame{Type: frameStreamAck, StreamID: 7, Payload: p[:]})
	s.dispatchFrames(sc, raw[:n], t0+int64(210*time.Millisecond))
	if got := time.Duration(sc.srttNs.Load()); got != 210*time.Millisecond {
		t.Fatalf("srttNs after matching ACK = %v, want 210ms", got)
	}
	if got := s.effectiveSilenceLimit(sc); got != 2520*time.Millisecond && got != 2500*time.Millisecond {
		t.Fatalf("silenceLimit = %v", got)
	}
}

func TestWatchdogProbeBeforeKill(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s, err := NewClientSession(ctx, ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
		ScanInterval:        10 * time.Millisecond,
		FrozenSocketSilence: 120 * time.Millisecond,
		PingInterval:        time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	sc := &linkConn{
		id:         1,
		role:       crypto.RoleBidirectional,
		link:       c1,
		queue:      newSchedQueue(),
		writerDone: make(chan struct{}),
	}
	s.mu.Lock()
	s.links[1] = sc
	s.publishSnapshotLocked()
	s.mu.Unlock()

	s.wg.Add(1)
	go s.watchdog()

	// Arm an unacked write 70ms ago (>= limit/2 = 60ms, < limit = 120ms):
	// watchdog must enqueue a Lane 0 PING probe without killing sc.
	sc.firstUnackedWriteNs.Store(monoNowNs() - int64(70*time.Millisecond))
	s.wakeWatch()

	deadline := time.Now().Add(300 * time.Millisecond)
	var probed bool
	for time.Now().Before(deadline) {
		if sc.probeSentNs.Load() != 0 {
			probed = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !probed {
		t.Fatal("watchdog did not send probe at limit/2")
	}
	if sc.dead.Load() {
		t.Fatal("watchdog killed socket right at limit/2 before giving grace")
	}
	batch, wait := sc.queue.popBatch(nil)
	if len(batch) != 1 || wait != 0 || batch[0].typ != framePing {
		t.Fatalf("expected 1 immediate Lane 0 PING probe, got len=%d wait=%v", len(batch), wait)
	}

	// Simulate incoming PING: must NOT clear firstUnackedWriteNs or probeSentNs!
	var pingPayload [8]byte
	var raw [wire.FrameHeaderLen + 8]byte
	nPing, _ := wire.EncodeFrame(raw[:], &wire.Frame{Type: framePing, Payload: pingPayload[:]})
	if !s.dispatchFrames(sc, raw[:nPing], monoNowNs()) {
		t.Fatal("dispatchFrames failed on PING")
	}
	if sc.probeSentNs.Load() == 0 || sc.firstUnackedWriteNs.Load() == 0 {
		t.Fatal("incoming PING unexpectedly cleared firstUnackedWriteNs/probeSentNs")
	}
	drainEncodedQueue(sc)

	// Simulate incoming STREAM_ACK clearing unacked state and probeSentNs.
	st := newStream(s, 9, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.txOffset = 100
	st.mu.Unlock()
	s.mu.Lock()
	s.streams[9] = st
	s.mu.Unlock()
	var ackPayload [8]byte
	binary.BigEndian.PutUint64(ackPayload[:], 100)
	n, _ := wire.EncodeFrame(raw[:], &wire.Frame{Type: frameStreamAck, StreamID: 9, Payload: ackPayload[:]})
	if !s.dispatchFrames(sc, raw[:n], monoNowNs()) {
		t.Fatal("dispatchFrames failed on STREAM_ACK")
	}
	if sc.probeSentNs.Load() != 0 || sc.firstUnackedWriteNs.Load() != 0 {
		t.Fatalf("STREAM_ACK did not reset liveness: probeSentNs=%d first=%d", sc.probeSentNs.Load(), sc.firstUnackedWriteNs.Load())
	}

	// Now let an unacked write age past full limit (120ms) without reply:
	// watchdog must probe first and then kill after elapsedSinceProbe >= limit/2.
	sc.firstUnackedWriteNs.Store(monoNowNs() - int64(70*time.Millisecond))
	s.wakeWatch()
	deadline = time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) && !sc.dead.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !sc.dead.Load() {
		t.Fatal("watchdog did not kill unresponsive socket after probe + silence limit")
	}
	cancel()
	s.wg.Wait()
}

func TestStallScanSkipsActiveOrQueuedSocketAndCapsSameSocketRetransmit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{6, 6, 6, 6}, true)
	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc1, 2: sc2}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(sc1)
	st.resizeTXLocked(512 * 1024)
	st.txOffset = 512 * 1024
	st.ackedOffset = 0
	st.lastAckAdvance = time.Now().Add(-5 * time.Second)
	st.mu.Unlock()

	now := time.Now()
	nowMono := monoNowNs()

	// 1. Non-empty outbound queue on sc1: stallScanTick must skip.
	sc1.lastRecvNs.Store(nowMono - int64(5*time.Second))
	sc1.queue.push(qframe{typ: frameStreamData, streamID: 1, stream: st, offset: perStreamShapeBytes, length: 16000})
	st.stallScanTick(now, 3*time.Second)
	if batch, _ := sc1.queue.popBatch(nil); len(batch) != 1 || batch[0].typ != frameStreamData {
		t.Fatalf("stallScanTick enqueued RESUME_STREAM while sc1 queue non-empty: %+v", batch)
	}

	// 2. Empty outbound queue WITH fresh cross-stream receive traffic on sc1:
	// stallScanTick MUST still recover the stalled stream (not suppressed by lastRecvNs).
	sc1.lastRecvNs.Store(nowMono - int64(50*time.Millisecond))
	st.stallScanTick(now, 3*time.Second)
	if batch, _ := sc1.queue.popBatch(nil); len(batch) != 1 || batch[0].typ != frameResumeStream {
		t.Fatalf("expected stallScanTick RESUME_STREAM even with cross-stream rx on sc1, got %+v", batch)
	}

	// 3. Same-socket onResumeOn when sc1 queue is empty: caps retransmit at 128 KB (8 frames).
	st.onResumeOn(sc1, 0)
	var retxBytes int
	for {
		batch := popQueuedBatch(sc1)
		if len(batch) == 0 {
			break
		}
		for _, f := range batch {
			if f.typ == frameStreamData {
				retxBytes += f.length
			}
		}
	}
	if retxBytes == 0 || retxBytes > maxStallRetransmitBytes {
		t.Fatalf("same-socket onResumeOn retransmitted %d bytes, want in (0, %d]", retxBytes, maxStallRetransmitBytes)
	}

	// 4. Cross-socket migration onResumeOn(sc2) after sc1 dies: re-pins to sc2 and retransmits full 512 KB.
	sc1.dead.Store(true)
	st.needMigrationRetx = true
	st.onResumeOn(sc2, 0)
	st.mu.Lock()
	pin := st.pinConn
	st.mu.Unlock()
	if pin != sc2 {
		t.Fatalf("cross-socket onResumeOn did not re-pin to sc2")
	}
	var migBytes int
	for {
		batch := popQueuedBatch(sc2)
		if len(batch) == 0 {
			break
		}
		for _, f := range batch {
			if f.typ == frameStreamData {
				migBytes += f.length
			}
		}
	}
	if migBytes != 512*1024 {
		t.Fatalf("cross-socket migration retransmitted %d bytes, want %d", migBytes, 512*1024)
	}
}

func TestStreamSparseOOOAndOptimisticACK(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{8, 8, 8, 8}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)

	// 1. Sparse 1-byte OOO gap at the far end of the 4 MB window must NOT
	// inflate rxRing past initialRingSize (16 KB) or count toward rxRingBytes.
	st.onData(StreamWindowSize-1, []byte{'x'})
	st.mu.Lock()
	if got := len(st.rxRing); got != initialRingSize {
		st.mu.Unlock()
		t.Fatalf("sparse 1-byte OOO grew rxRing to %d, want %d", got, initialRingSize)
	}
	if st.rxRingBytes != 0 {
		st.mu.Unlock()
		t.Fatalf("sparse rejected OOO left rxRingBytes = %d, want 0", st.rxRingBytes)
	}
	st.mu.Unlock()

	// 2. Realistic OOO chunks (>= 64 B) grow 16K -> 128K cleanly, and closing
	// the hole flushes a prompt STREAM_ACK immediately.
	drainEncodedQueue(sc)
	chunk := make([]byte, 16000)
	st.onData(16000, chunk)
	st.mu.Lock()
	if got := len(st.rxRing); got != 131072 {
		st.mu.Unlock()
		t.Fatalf("valid 16KB OOO grew rxRing to %d, want 131072", got)
	}
	if st.rxRingBytes != 16000 {
		st.mu.Unlock()
		t.Fatalf("rxRingBytes = %d, want 16000", st.rxRingBytes)
	}
	st.mu.Unlock()

	st.onData(0, chunk)
	st.mu.Lock()
	if st.rxOffset != 32000 || st.rxRingBytes != 0 {
		st.mu.Unlock()
		t.Fatalf("after hole fill: rxOffset=%d rxRingBytes=%d, want 32000 / 0", st.rxOffset, st.rxRingBytes)
	}
	st.mu.Unlock()
	batch, _ := sc.queue.popBatch(nil)
	if len(batch) == 0 || batch[0].typ != frameStreamAck {
		t.Fatalf("expected prompt STREAM_ACK immediately after OOO hole close, got %+v", batch)
	}

	// 3. Optimistic ACK (> txOffset) must be rejected without advancing ackedOffset.
	st.mu.Lock()
	st.resizeTXLocked(131072)
	st.txOffset = 65536
	st.ackedOffset = 0
	st.mu.Unlock()

	if st.onAck(65537) {
		t.Fatal("optimistic ACK beyond txOffset unexpectedly accepted")
	}
	st.mu.Lock()
	if st.ackedOffset != 0 {
		st.mu.Unlock()
		t.Fatalf("ackedOffset moved to %d on optimistic ACK, want 0", st.ackedOffset)
	}
	st.mu.Unlock()
	if !st.onAck(32768) {
		t.Fatal("valid ACK <= txOffset rejected")
	}
}

func TestStreamAckThreshold64KB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 256})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 9, 9, 9}, true)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	st.mu.Lock()
	if got := st.ackThreshold(); got != 16384 {
		st.mu.Unlock()
		t.Fatalf("initial ackThreshold = %d, want 16384", got)
	}
	st.mu.Unlock()

	// Feed 64 KB in-order while rxRing remains at initialRingSize (16384):
	// once rxOffset >= 65536, ackThreshold must reach 65536.
	chunk := make([]byte, 16384)
	for off := uint64(0); off < 65536; off += uint64(len(chunk)) {
		st.onData(off, chunk)
	}
	st.mu.Lock()
	if len(st.rxRing) != initialRingSize {
		st.mu.Unlock()
		t.Fatalf("in-order rxRing grew to %d, want %d", len(st.rxRing), initialRingSize)
	}
	if got := st.ackThreshold(); got != 65536 {
		st.mu.Unlock()
		t.Fatalf("ackThreshold after 64 KB in-order = %d, want 65536", got)
	}
	st.mu.Unlock()

	// Under >= 80% memory pressure, effectiveFIFOCap() shrinks to 16384 and
	// ackThreshold must drop to 4096 to prevent flow-control deadlock.
	reg.totalRingBytes.Store(reg.maxMemoryBytes * 80 / 100)
	if got := s.effectiveFIFOCap(); got != 16384 {
		t.Fatalf("effectiveFIFOCap under 80%% pressure = %d, want 16384", got)
	}
	st.mu.Lock()
	if got := st.ackThreshold(); got != 4096 {
		st.mu.Unlock()
		t.Fatalf("ackThreshold under memory pressure = %d, want 4096", got)
	}
	st.mu.Unlock()
}

func TestOpenStreamCloseRace(t *testing.T) {
	for range 32 {
		ctx, cancel := context.WithCancel(context.Background())
		reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 64})
		s := newSession(ctx, [crypto.SessionIDLen]byte{1, 3, 5, 7}, true)
		s.registry = reg
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 20 {
				_, _ = s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, []byte("hello"))
			}
		}()
		_ = s.Close()
		<-done
		if got := reg.TotalRingBytes(); got != 0 {
			t.Fatalf("TotalRingBytes leaked after OpenStream/Close race: got %d, want 0", got)
		}
		if got := s.StreamCount(); got != 0 {
			t.Fatalf("StreamCount leaked after OpenStream/Close race: got %d, want 0", got)
		}
		_ = reg.Close()
		cancel()
	}
}

func TestPingerSkipsDownlinkOnlyInSplitMode(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s, err := NewClientSession(ctx, ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
		Split:        true,
		PingInterval: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	old := max(monoNowNs()-int64(time.Second), 1)
	scUp := &linkConn{id: 1, role: crypto.RoleUplinkOnly, queue: newSchedQueue()}
	scUp.lastRecvNs.Store(old)
	scUp.lastWriteNs.Store(old)
	scDown := &linkConn{id: 2, role: crypto.RoleDownlinkOnly, queue: newSchedQueue()}
	scDown.lastRecvNs.Store(old)
	scDown.lastWriteNs.Store(old)

	snap := map[uint32]*linkConn{1: scUp, 2: scDown}
	s.snap.Store(&snap)

	s.startPinger()
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) && scUp.queue.depth() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	s.wg.Wait()

	if scUp.queue.depth() == 0 {
		t.Fatal("expected pinger to enqueue PING on RoleUplinkOnly socket")
	}
	if scDown.queue.depth() != 0 {
		t.Fatalf("pinger enqueued %d frames on RoleDownlinkOnly socket, want 0", scDown.queue.depth())
	}
}

type blockingWriteLink struct {
	carrier.Link
	closed chan struct{}
	once   sync.Once
}

func newBlockingWriteLink(id uint32) (*blockingWriteLink, carrier.Link) {
	c1, c2 := newPipeLinkPair(id, carrier.DirectionBidirectional)
	return &blockingWriteLink{
		Link:   c1,
		closed: make(chan struct{}),
	}, c2
}

func (c *blockingWriteLink) SendBatch(ctx context.Context, _ []byte) error {
	select {
	case <-c.closed:
		return carrier.ErrLinkClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *blockingWriteLink) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Link.Close()
}

func TestSessionCloseMultipleBlockedWritersBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 2, 3, 4}, true)
	var key [crypto.KeyLen]byte

	var peers []carrier.Link
	for id := uint32(1); id <= 3; id++ {
		bc, peer := newBlockingWriteLink(id)
		peers = append(peers, peer)
		sealer, err := crypto.NewSealer(key[:])
		if err != nil {
			t.Fatal(err)
		}
		opener, err := crypto.NewOpener(key[:])
		if err != nil {
			t.Fatal(err)
		}
		if err := s.attachLinkWithRTT(bc, id, crypto.RoleBidirectional, sealer, opener, 10*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		// Enqueue a PING on each socket so all 3 writerLoops enter Write() and block.
		s.mu.Lock()
		sc := s.links[id]
		s.mu.Unlock()
		sc.queue.push(qframe{typ: framePing, inlineLen: 8})
	}
	defer func() {
		for _, p := range peers {
			_ = p.Close()
		}
	}()

	time.Sleep(25 * time.Millisecond)

	start := time.Now()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- s.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Session.Close() returned error: %v", err)
		}
	case <-time.After(400 * time.Millisecond):
		t.Fatal("Session.Close() hung on multiple blocked writers")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Session.Close() with 3 blocked writers took %v, expected <= 200ms", elapsed)
	}
}

func TestLane0CoalescingAndAmplificationBound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{4, 5, 6, 7}, false)
	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc1, 2: sc2}
	s.snap.Store(&snap)

	// 1. Flood 1000 PING frames on sc1 without draining writer -> must coalesce to 1 PONG.
	var pingBuf [wire.FrameHeaderLen + 8]byte
	var pingPay [8]byte
	for i := uint64(1); i <= 1000; i++ {
		binary.BigEndian.PutUint64(pingPay[:], i)
		n, err := wire.EncodeFrame(pingBuf[:], &wire.Frame{Type: framePing, Payload: pingPay[:]})
		if err != nil {
			t.Fatal(err)
		}
		if !s.dispatchFrames(sc1, pingBuf[:n], monoNowNs()) {
			t.Fatal("dispatchFrames failed on PING flood")
		}
	}
	batch, _ := sc1.queue.popBatch(nil)
	if len(batch) != 1 || batch[0].typ != framePong {
		t.Fatalf("1000 PINGs queued %d frames, want exactly 1 coalesced PONG", len(batch))
	}
	staging := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(staging)
	nEnc, _, _, _, _, _, _, _ := encodeBatch(batch, staging[:], nil)
	decPong, _, derr := wire.DecodeFrame(staging[:nEnc])
	if derr != nil || decPong.Type != framePong || binary.BigEndian.Uint64(decPong.Payload) != 1000 {
		t.Fatalf("decoded PONG = (%+v, %v), want val=1000", decPong, derr)
	}

	// 2. Flood 1000 duplicate STREAM_DATA frames -> must coalesce to 1 STREAM_ACK.
	st := newStream(s, 11, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[11] = st
	s.mu.Unlock()
	st.mu.Lock()
	st.setPinLocked(sc1)
	st.mu.Unlock()

	st.onData(0, []byte("initial-bytes"))
	drainEncodedQueue(sc1)

	for range 1000 {
		st.onData(0, []byte("i"))
	}
	batch, _ = sc1.queue.popBatch(nil)
	if len(batch) != 1 || batch[0].typ != frameStreamAck {
		t.Fatalf("1000 duplicate STREAM_DATA frames queued %d frames, want 1 STREAM_ACK", len(batch))
	}
	nEnc, _, _, _, _, _, _, _ = encodeBatch(batch, staging[:], nil)
	decAck, _, aerr := wire.DecodeFrame(staging[:nEnc])
	if aerr != nil || binary.BigEndian.Uint64(decAck.Payload) != uint64(len("initial-bytes")) {
		t.Fatalf("coalesced STREAM_ACK = (%+v, %v), want %d", decAck, aerr, len("initial-bytes"))
	}

	// Also verify unpinned st.pending coalesces duplicate ACKs to 1 entry.
	emptySnap := map[uint32]*linkConn{}
	s.snap.Store(&emptySnap)
	st.mu.Lock()
	st.setPinLocked(nil)
	st.mu.Unlock()
	for range 500 {
		st.onData(0, []byte("i"))
	}
	st.mu.Lock()
	pendingLen := len(st.pending)
	st.pending = nil
	st.ackQueued.Store(false)
	st.mu.Unlock()
	if pendingLen != 1 {
		t.Fatalf("unpinned duplicate ACKs grew st.pending to %d, want 1", pendingLen)
	}
	s.snap.Store(&snap)

	// 3. Alternating RESUME_STREAM across sc1 and sc2 200 times within resumeMinInterval
	// must NOT trigger 200 full-window retransmissions.
	st.mu.Lock()
	st.setPinLocked(sc1)
	st.resizeTXLocked(512 * 1024)
	st.txOffset = 512 * 1024
	st.ackedOffset = 0
	st.mu.Unlock()

	for i := range 200 {
		if i%2 == 0 {
			st.onResumeOn(sc2, 0)
		} else {
			st.onResumeOn(sc1, 0)
		}
	}
	totalQueued := sc1.queue.depth() + sc2.queue.depth()
	if totalQueued > 600*1024 {
		t.Fatalf("alternating RESUME_STREAM amplified queue to %d bytes, want <= 600 KB", totalQueued)
	}
}

func TestRXFIFOCoalesces1ByteRunsAndCompacts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 64})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 1, 9, 1}, false)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
	baseBytes := reg.TotalRingBytes()

	// Feed 16,384 1-byte contiguous STREAM_DATA frames without reading.
	const count = 16384
	want := make([]byte, count)
	for i := range count {
		b := byte(i*31 + 7)
		want[i] = b
		st.onData(uint64(i), []byte{b})
	}
	drainEncodedQueue(sc)

	fifoBackingBytes := reg.TotalRingBytes() - baseBytes
	if fifoBackingBytes > 64*1024 {
		t.Fatalf("16384 1-byte runs allocated %d B of rxFIFO chunks, want <= 65536 B", fifoBackingBytes)
	}

	got := make([]byte, count)
	readOff := 0
	for readOff < count {
		n, err := st.Read(got[readOff:])
		if err != nil {
			t.Fatalf("Read at %d: %v", readOff, err)
		}
		readOff += n
	}
	for i := range count {
		if got[i] != want[i] {
			t.Fatalf("byte %d = 0x%02x, want 0x%02x", i, got[i], want[i])
		}
	}

	// Stream 200 full 32 KB chunks while always keeping 1 unread chunk in rxFIFO
	// so rxFIFOIdx never hits len(rxFIFO); verify slice compaction bounds len(rxFIFO).
	bigChunk := make([]byte, rxChunkSize)
	streamOff := uint64(count)
	st.onData(streamOff, bigChunk)
	streamOff += rxChunkSize
	readBuf := make([]byte, rxChunkSize)
	for range 200 {
		st.onData(streamOff, bigChunk)
		streamOff += rxChunkSize
		if n, rerr := st.Read(readBuf); rerr != nil || n != rxChunkSize {
			t.Fatalf("streaming Read = (%d, %v)", n, rerr)
		}
		drainEncodedQueue(sc)
	}
	st.mu.Lock()
	fifoLen := len(st.rxFIFO)
	fifoIdx := st.rxFIFOIdx
	st.releaseResourcesLocked()
	st.mu.Unlock()
	if fifoLen > 64 || fifoIdx >= 64 {
		t.Fatalf("rxFIFO slice was not compacted: len=%d idx=%d", fifoLen, fifoIdx)
	}
}

func TestResumeNoPingPongHighRTT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sA := newSession(ctx, [crypto.SessionIDLen]byte{1, 1, 1, 1}, true)
	sB := newSession(ctx, [crypto.SessionIDLen]byte{1, 1, 1, 1}, false)
	scA := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: sA}
	scB := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: sB}
	// Simulate 350ms trans-oceanic RTT (> resumeMinInterval = 200ms).
	scA.srttNs.Store(int64(350 * time.Millisecond))
	scB.srttNs.Store(int64(350 * time.Millisecond))
	snapA := map[uint32]*linkConn{1: scA}
	snapB := map[uint32]*linkConn{1: scB}
	sA.snap.Store(&snapA)
	sB.snap.Store(&snapB)

	stA := newStream(sA, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	stB := newStream(sB, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	stA.mu.Lock()
	stA.setPinLocked(scA)
	stA.txOffset = 1024
	stA.ackedOffset = 0
	stA.lastAckAdvance = time.Now().Add(-5 * time.Second)
	stA.mu.Unlock()
	stB.mu.Lock()
	stB.setPinLocked(scB)
	stB.rxOffset = 1024
	stB.mu.Unlock()

	// Step 1 (t = 0): A's stallScanTick emits initial RESUME_STREAM.
	stA.stallScanTick(time.Now(), 3*time.Second)
	batchA, _ := scA.queue.popBatch(nil)
	if len(batchA) != 1 || batchA[0].typ != frameResumeStream {
		t.Fatalf("expected 1 RESUME_STREAM from A, got %+v", batchA)
	}

	// Half-RTT = 175ms -> B receives A's RESUME_STREAM and sends 1 symmetric reply.
	time.Sleep(175 * time.Millisecond)
	stB.onResumeOn(scB, binary.BigEndian.Uint64(batchA[0].inline[:8]))
	batchB, _ := scB.queue.popBatch(nil)
	var bResumes int
	var replyOff uint64
	for _, f := range batchB {
		if f.typ == frameResumeStream {
			bResumes++
			replyOff = binary.BigEndian.Uint64(f.inline[:8])
		}
	}
	if bResumes != 1 {
		t.Fatalf("expected 1 symmetric RESUME_STREAM from B, got %d", bResumes)
	}

	// Second half-RTT = 175ms (total RTT = 350ms > 200ms) -> A receives B's reply
	// and MUST suppress any further RESUME_STREAM (breaking the ping-pong loop).
	time.Sleep(175 * time.Millisecond)
	stA.onResumeOn(scA, replyOff)
	batchA2, _ := scA.queue.popBatch(nil)
	for _, f := range batchA2 {
		if f.typ == frameResumeStream {
			t.Fatal("high-RTT ping-pong: A emitted another RESUME_STREAM at 350ms RTT")
		}
	}
}

func TestAttachSocketCloseWaitGroupRace(t *testing.T) {
	for iter := 0; iter < 64; iter++ {
		ctx, cancel := context.WithCancel(context.Background())
		reg := NewServerRegistry(ctx, ServerConfig{
			Accept:    func(st *Stream) { _ = st.Close() },
			AcceptUDP: func(fl *UDPFlow) { _ = fl.Close() },
		})
		var sid [crypto.SessionIDLen]byte
		sid[0] = byte(iter + 1)

		// Seed session with socket 1.
		c1, p1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
		_ = p1.Close()
		_, _, ss1, so1 := testCryptoPair(t, crypto.CipherAES128GCM)
		_ = reg.AttachLink(c1, ss1, so1, &crypto.PeerInfo{
			UserName:    "race-user",
			SessionID:   sid,
			LinkID:      1,
			Role:        crypto.RoleBidirectional,
			CipherSuite: crypto.CipherAES128GCM,
		})

		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func(sockID uint32) {
				defer wg.Done()
				ca, cb := newPipeLinkPair(1, carrier.DirectionBidirectional)
				defer func() { _ = cb.Close() }()
				_, _, ss, so := testCryptoPair(t, crypto.CipherAES128GCM)
				_ = reg.AttachLink(ca, ss, so, &crypto.PeerInfo{
					UserName:    "race-user",
					SessionID:   sid,
					LinkID:      sockID,
					Role:        crypto.RoleBidirectional,
					CipherSuite: crypto.CipherAES128GCM,
				})
			}(uint32(w + 2))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = reg.Close()
		}()
		wg.Wait()
		cancel()
	}
}

func TestServerGlobalLimitsMemorySocketsUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept:               func(_ *Stream) {},
		AcceptUDP:            func(_ *UDPFlow) {},
		MaxMemoryMB:          1, // 1 MiB -> fits at most 30 initial 34 KB streams
		MaxSessionsPerUser:   2,
		MaxSocketsPerSession: 3,
		MaxGlobalSockets:     5,
		MaxGlobalUDPFlows:    2,
	})
	defer func() { _ = reg.Close() }()

	mkSocket := func(user string, sidByte byte, sockID uint32) error {
		ca, cb := newPipeLinkPair(1, carrier.DirectionBidirectional)
		t.Cleanup(func() { _ = ca.Close(); _ = cb.Close() })
		var sid [crypto.SessionIDLen]byte
		sid[0] = sidByte
		_, _, ss, so := testCryptoPair(t, crypto.CipherAES128GCM)
		return reg.AttachLink(ca, ss, so, &crypto.PeerInfo{
			UserName:    user,
			SessionID:   sid,
			LinkID:      sockID,
			Role:        crypto.RoleBidirectional,
			CipherSuite: crypto.CipherAES128GCM,
		})
	}

	// 1. MaxSessionsPerUser = 2: 3rd distinct session for "alice" fails with ErrTooManySessions,
	// while "bob" can still create a session.
	if err := mkSocket("alice", 1, 1); err != nil {
		t.Fatalf("alice sess 1: %v", err)
	}
	if err := mkSocket("alice", 2, 1); err != nil {
		t.Fatalf("alice sess 2: %v", err)
	}
	if err := mkSocket("alice", 3, 1); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("alice sess 3 err = %v, want ErrTooManySessions", err)
	}
	if err := mkSocket("bob", 1, 1); err != nil {
		t.Fatalf("bob sess 1: %v", err)
	}

	// 2. MaxSocketsPerSession = 3 on alice sess 1: sockets 2 and 3 succeed, socket 4 fails.
	if err := mkSocket("alice", 1, 2); err != nil {
		t.Fatalf("alice sess 1 sock 2: %v", err)
	}
	if err := mkSocket("alice", 1, 3); err != nil {
		t.Fatalf("alice sess 1 sock 3 (total global=5): %v", err)
	}
	if err := mkSocket("alice", 1, 4); !errors.Is(err, ErrTooManySockets) {
		t.Fatalf("alice sess 1 sock 4 err = %v, want ErrTooManySockets", err)
	}

	// 3. MaxGlobalSockets = 5: bob sess 1 sock 2 exceeds global socket limit.
	if err := mkSocket("bob", 1, 2); !errors.Is(err, ErrTooManySockets) {
		t.Fatalf("global socket 6 err = %v, want ErrTooManySockets", err)
	}
	if got := reg.ActiveSockets(); got != 5 {
		t.Fatalf("ActiveSockets = %d, want 5", got)
	}

	// Lookup alice's first session for direct handleOpen & handleUDPData limit checks.
	var sid1 [crypto.SessionIDLen]byte
	sid1[0] = 1
	reg.mu.Lock()
	aliceSess := reg.sessions[sessionKey{user: "alice", id: sid1}]
	reg.mu.Unlock()
	if aliceSess == nil {
		t.Fatal("missing alice session 1")
	}

	// 4. Hard MaxMemoryMB (1 MiB) admission on handleOpen: 100 stream opens must cap at the 50% per-user share (<= 15).
	addr, err := EncodeTarget(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	for id := uint32(1); id <= 100; id++ {
		aliceSess.handleOpen(nil, &wire.Frame{Type: frameOpenStream, StreamID: id, Payload: addr})
	}
	maxExpectedStreams := int((1 << 19) / initialStreamRingBytes) // per-user limit = max_memory / 2
	if got := aliceSess.StreamCount(); got != maxExpectedStreams {
		t.Fatalf("StreamCount under 1 MiB hard cap = %d, want %d", got, maxExpectedStreams)
	}
	if used := reg.TotalRingBytes(); used > 1<<20 {
		t.Fatalf("TotalRingBytes = %d exceeded 1 MiB budget", used)
	}

	// 5. MaxGlobalUDPFlows = 2: 3rd UDP flow across sessions is rejected.
	udpPayload := []byte{0x01, 1, 1, 1, 1, 0, 53, 'q'}
	for fid := uint32(1); fid <= 5; fid++ {
		aliceSess.handleUDPData(&wire.Frame{Type: frameUDPData, StreamID: fid, Payload: udpPayload}, monoNowNs())
	}
	if got := reg.ActiveUDPFlows(); got != 2 {
		t.Fatalf("ActiveUDPFlows = %d, want 2", got)
	}

	// Closing registry must return ActiveSockets, ActiveUDPFlows, ActiveStreams, and TotalRingBytes to 0.
	if cerr := reg.Close(); cerr != nil {
		t.Fatalf("reg.Close: %v", cerr)
	}
	if reg.ActiveSockets() != 0 || reg.ActiveUDPFlows() != 0 || reg.ActiveStreams() != 0 || reg.TotalRingBytes() != 0 {
		t.Fatalf("leaked counters after Close: sockets=%d udp=%d streams=%d ringBytes=%d",
			reg.ActiveSockets(), reg.ActiveUDPFlows(), reg.ActiveStreams(), reg.TotalRingBytes())
	}

	// 6. MaxGlobalStreams = 2: 3rd stream across sessions is rejected with CLOSE_STREAM(CloseReset),
	// and closing registry returns ActiveStreams to 0.
	reg2 := NewServerRegistry(ctx, ServerConfig{
		Accept:           func(_ *Stream) {},
		AcceptUDP:        func(_ *UDPFlow) {},
		MaxMemoryMB:      16,
		MaxGlobalStreams: 2,
	})
	defer func() { _ = reg2.Close() }()
	ca, cb := newPipeLinkPair(1, carrier.DirectionBidirectional)
	t.Cleanup(func() { _ = ca.Close(); _ = cb.Close() })
	var sidS [crypto.SessionIDLen]byte
	sidS[0] = 9
	_, _, ss2, so2 := testCryptoPair(t, crypto.CipherAES128GCM)
	if err := reg2.AttachLink(ca, ss2, so2, &crypto.PeerInfo{
		UserName:    "stream-cap",
		SessionID:   sidS,
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		CipherSuite: crypto.CipherAES128GCM,
	}); err != nil {
		t.Fatalf("AttachSocket reg2: %v", err)
	}
	reg2.mu.Lock()
	s2 := reg2.sessions[sessionKey{user: "stream-cap", id: sidS}]
	reg2.mu.Unlock()
	for id := uint32(1); id <= 5; id++ {
		s2.handleOpen(nil, &wire.Frame{Type: frameOpenStream, StreamID: id, Payload: addr})
	}
	if got := reg2.ActiveStreams(); got != 2 {
		t.Fatalf("ActiveStreams under MaxGlobalStreams=2 = %d, want 2", got)
	}
	if cerr := reg2.Close(); cerr != nil {
		t.Fatalf("reg2.Close: %v", cerr)
	}
	if got := reg2.ActiveStreams(); got != 0 {
		t.Fatalf("ActiveStreams after reg2.Close = %d, want 0", got)
	}
}

func TestSplitDownlinkKillSendsOpenBeforeResume(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 8, 7, 6}, true)
	s.split = true
	up := &linkConn{id: 1, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: s}
	downConn, downPeer := newPipeLinkPair(2, carrier.DirectionDownlinkOnly)
	defer func() { _ = downConn.Close() }()
	defer func() { _ = downPeer.Close() }()
	down := &linkConn{id: 2, role: crypto.RoleDownlinkOnly, link: downConn, queue: newSchedQueueWithLink(downConn, s, maxDefaultBatchPayload, bulkCoalesceMax), sess: s}
	s.links[up.id] = up
	s.links[down.id] = down
	snap := map[uint32]*linkConn{up.id: up, down.id: down}
	s.snap.Store(&snap)

	target := Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}
	targetAddr := []byte{0x01, 127, 0, 0, 1, 0, 80}
	st := newStream(s, 1, target, targetAddr)
	s.streams[st.id] = st
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()

	s.killLink(down)
	batch := popQueuedBatch(up)
	if len(batch) != 2 || batch[0].typ != frameOpenStream || batch[1].typ != frameResumeStream {
		t.Fatalf("split downlink migration frames = %+v, want OPEN_STREAM before RESUME_STREAM", batch)
	}
	if batch[0].streamID != st.id || batch[1].streamID != st.id {
		t.Fatalf("migration frames stream IDs = %d/%d, want %d", batch[0].streamID, batch[1].streamID, st.id)
	}
}

func TestPassiveUnknownResetRedrivenOnEligibleSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 4, 3, 2}, false)
	s.split = true
	up := &linkConn{id: 1, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: s}
	s.links[up.id] = up
	snap := map[uint32]*linkConn{up.id: up}
	s.snap.Store(&snap)

	s.passiveResetUnknownStream(77, monoNowNs(), up)
	if batch := popQueuedBatch(up); len(batch) != 0 {
		t.Fatalf("passive reset enqueued on ineligible uplink: %+v", batch)
	}
	s.mu.Lock()
	ent, known := s.closedStreams[77]
	s.mu.Unlock()
	if !known || !ent.attachRetry {
		t.Fatalf("unknown reset tombstone known=%v attachRetry=%v, want known pending retry", known, ent.attachRetry)
	}

	down := &linkConn{id: 2, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: s}
	s.links[down.id] = down
	snap = map[uint32]*linkConn{up.id: up, down.id: down}
	s.snap.Store(&snap)
	s.redriveClosedStreamRetries(down)

	batch := popQueuedBatch(down)
	if len(batch) != 1 || batch[0].typ != frameCloseStream || batch[0].streamID != 77 || batch[0].inline[0] != CloseReset {
		t.Fatalf("redriven passive reset = %+v, want one CLOSE_STREAM reset for stream 77", batch)
	}
	s.mu.Lock()
	ent = s.closedStreams[77]
	s.mu.Unlock()
	if !ent.attachRetry {
		t.Fatal("passive reset retry was cleared after enqueue; tombstone must remain armed until TTL")
	}
}

func TestCloseResetSurvivesSocketDeathTombstone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 16})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{3, 1, 4, 1}, true)
	s.registry = reg

	// Open stream while 0 sockets exist, then immediately CloseReset:
	// heavy buffers must release to 0 immediately, while tombstone stays in
	// s.streams so attaching a fresh socket redrives CLOSE_STREAM(CloseReset).
	st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.CloseWithReason(CloseReset)
	if got := reg.TotalRingBytes(); got != 0 {
		t.Fatalf("TotalRingBytes after CloseReset = %d, want 0 (heavy buffers freed)", got)
	}
	if s.StreamCount() != 1 {
		t.Fatalf("StreamCount = %d, want 1 (tombstone retained while !peerEOF)", s.StreamCount())
	}

	sc := &linkConn{id: 7, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{7: sc}
	s.snap.Store(&snap)
	s.redriveUnpinned()

	batch, _ := sc.queue.popBatch(nil)
	sawReset := false
	for _, f := range batch {
		if f.typ == frameCloseStream && f.streamID == st.ID() && f.inline[0] == CloseReset {
			sawReset = true
		}
	}
	if !sawReset {
		t.Fatalf("expected CLOSE_STREAM(CloseReset) on recovered socket, got %+v", batch)
	}

	// Peer CLOSE_STREAM reaps the tombstone immediately without waiting 5s.
	st.onClose(CloseReset)
	if s.StreamCount() != 0 {
		t.Fatalf("StreamCount after peer close = %d, want 0", s.StreamCount())
	}
}

func TestSplitModePerSocketPongAndDownlinkMigration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Client split-mode: PONG carrying scUp1.id must NOT clear scUp2.pingPendingNs.
	cli, err := NewClientSession(ctx, ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
		Split:        true,
		PingInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	scUp1 := &linkConn{id: 10, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: cli}
	scUp2 := &linkConn{id: 20, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: cli}
	scDownCli := &linkConn{id: 30, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: cli}
	now := monoNowNs()
	scUp1.pingPendingNs.Store(now)
	scUp2.pingPendingNs.Store(now)
	cliSnap := map[uint32]*linkConn{10: scUp1, 20: scUp2, 30: scDownCli}
	cli.snap.Store(&cliSnap)

	ping1 := buildPingPayload(scUp1, now, true)
	var rawPong [wire.FrameHeaderLen + 8]byte
	nPong, _ := wire.EncodeFrame(rawPong[:], &wire.Frame{Type: framePong, Payload: ping1[:8]})
	if !cli.dispatchFrames(scDownCli, rawPong[:nPong], monoNowNs()) {
		t.Fatal("dispatchFrames failed on split-mode PONG")
	}
	if scUp1.pingPendingNs.Load() != 0 {
		t.Fatal("PONG for scUp1 did not clear scUp1.pingPendingNs")
	}
	if scUp2.pingPendingNs.Load() == 0 {
		t.Fatal("PONG for scUp1 falsely cleared blackholed scUp2.pingPendingNs")
	}

	// 2. Server split-mode: RESUME_STREAM on RoleUplinkOnly switches stream off
	// stalled RoleDownlinkOnly socket onto a healthy RoleDownlinkOnly socket.
	srv := newSession(ctx, [crypto.SessionIDLen]byte{8, 9, 10, 11}, false)
	srvUp := &linkConn{id: 1, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: srv}
	srvDownStalled := &linkConn{id: 2, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: srv}
	srvDownHealthy := &linkConn{id: 3, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: srv}
	srvDownStalled.firstUnackedWriteNs.Store(now - int64(2*time.Second))
	srvSnap := map[uint32]*linkConn{1: srvUp, 2: srvDownStalled, 3: srvDownHealthy}
	srv.snap.Store(&srvSnap)

	stSrv := newStream(srv, 5, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
	stSrv.mu.Lock()
	stSrv.setPinLocked(srvDownStalled)
	stSrv.txOffset = 4096
	stSrv.ackedOffset = 0
	stSrv.mu.Unlock()

	stSrv.onResumeOn(srvUp, 0)
	stSrv.mu.Lock()
	newPin := stSrv.pinConn
	stSrv.mu.Unlock()
	if newPin != srvDownHealthy {
		t.Fatalf("server split-mode stream stayed on socket %v, want healthy downlink socket 3", newPin)
	}
}

func TestDiscardAllResetsAckQueuedAfterRebind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 6, 7, 8}, true)
	scOld := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	scNew := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: scOld, 2: scNew}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(scOld)
	st.enqueueAckLocked(1024)
	st.mu.Unlock()

	if !st.ackQueued.Load() {
		t.Fatal("expected ackQueued=true after enqueueAckLocked")
	}

	// Simulate stream rebinding to scNew before scOld's writer tears down and
	// discards its queued frames.
	st.mu.Lock()
	st.setPinLocked(scNew)
	st.mu.Unlock()
	scOld.queue.discardAll()

	if st.ackQueued.Load() {
		t.Fatal("ackQueued remained true after old socket discardAll")
	}

	st.enqueueAck(2048)
	batch, _ := scNew.queue.popBatch(nil)
	if len(batch) != 1 || batch[0].typ != frameStreamAck {
		t.Fatalf("expected 1 STREAM_ACK on scNew after discardAll reset, got %+v", batch)
	}
}

func TestSchedQueueAllowsMultipleFull4MBStreams(t *testing.T) {
	ca, cb := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = ca.Close(); _ = cb.Close() }()

	q := newSchedQueueWithLink(ca, nil, maxDefaultBatchPayload, bulkCoalesceMax)
	// 4 parallel full 4 MiB streams = ~16.8 MiB virtual STREAM_DATA (~1024 frames << maxQueuedFrames=16384).
	framesPerStream := StreamWindowSize / maxDataChunk
	for sid := uint32(1); sid <= 4; sid++ {
		for i := 0; i < framesPerStream; i++ {
			if !q.push(qframe{
				typ:      frameStreamData,
				streamID: sid,
				offset:   uint64(i * maxDataChunk),
				length:   maxDataChunk,
			}) {
				t.Fatalf("schedQueue rejected frame %d of stream %d (4x 4MB streams)", i, sid)
			}
		}
	}

	// Fill Lane 2 up to its QoS reservation cap (maxQueuedFrames - lane01ReservedSlots);
	// the next push must return false (non-fatal backpressure) without closing the queue.
	lane2Cap := maxQueuedFrames - lane01ReservedSlots
	for q.lane0.count+q.lane1TCP.count+q.lane1UDP.count+q.lane2.count < lane2Cap {
		if !q.push(qframe{typ: frameStreamData, streamID: 1, length: 512}) {
			t.Fatal("unexpected push failure below Lane 2 cap")
		}
	}
	if q.push(qframe{typ: frameStreamData, streamID: 1, length: 512}) {
		t.Fatal("expected Lane 2 push above reservation cap to return false")
	}
	if q.isClosed() {
		t.Fatal("expected schedQueue overflow to be non-fatal backpressure, not close queue")
	}
	// Draining batches frees room and allows pushing again on the same live link.
	drained := 0
	for q.lane0.count+q.lane1TCP.count+q.lane1UDP.count+q.lane2.count >= lane2Cap {
		out, _ := q.popBatch(nil)
		if len(out) == 0 {
			t.Fatal("expected popBatch to drain frames after overflow")
		}
		drained += len(out)
	}
	if drained == 0 {
		t.Fatal("expected popBatch to drain at least one frame")
	}
	if !q.push(qframe{typ: frameStreamData, streamID: 1, length: 512}) {
		t.Fatal("expected push to succeed after draining batch")
	}
	if err := ca.SendBatch(context.Background(), []byte{0x01}); err != nil {
		t.Fatalf("expected physical link to remain open after queue backpressure: %v", err)
	}
}

func TestPingerIdleNoBusySpinAndSendsInWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pingEvery := 100 * time.Millisecond
	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 8, 7, 6}, true)
	s.pingEvery = pingEvery

	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	nowNs := monoNowNs()
	sc.lastRecvNs.Store(nowNs)
	sc.lastWriteNs.Store(nowNs)
	sc.pingBaseActNs.Store(nowNs)
	sc.nextPingNs.Store(nowNs + int64(jitteredPingDelay(pingEvery)))

	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	s.wg.Add(1)
	go s.pinger()

	// Before 0.55*pingEvery (55ms), no PING should be queued.
	time.Sleep(45 * time.Millisecond)
	if batch, _ := sc.queue.popBatch(nil); len(batch) != 0 {
		t.Fatalf("pinger fired too early (<0.6*pingEvery): got %d frames", len(batch))
	}

	// Within 1.6*pingEvery (160ms total), at least one PING must be queued.
	deadline := time.Now().Add(150 * time.Millisecond)
	gotPing := false
	for time.Now().Before(deadline) {
		batch, _ := sc.queue.popBatch(nil)
		for _, f := range batch {
			if f.typ == framePing {
				gotPing = true
			}
		}
		if gotPing {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !gotPing {
		t.Fatal("pinger did not emit PING within [0.6*pingEvery, 1.4*pingEvery]")
	}
}

func TestRingGrowthAndFIFORespectMaxMemoryMB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		MaxMemoryMB: 1, // 1 MiB strict hard cap
	})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{4, 3, 2, 1}, true)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	addr, err := EncodeTarget(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443})
	if err != nil {
		t.Fatal(err)
	}

	// Create 12 streams (12 * 67.5 KB = 811 KB), leaving ~237 KB headroom under 1 MiB.
	var streams []*Stream
	for id := uint32(1); id <= 12; id++ {
		if !reg.TryReserveRingBytes(initialStreamRingBytes) {
			t.Fatalf("unexpected reserve failure at stream %d", id)
		}
		st := newStreamPreReserved(s, id, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, addr, true)
		s.mu.Lock()
		s.streams[id] = st
		s.mu.Unlock()
		streams = append(streams, st)
	}

	// Try to grow txRing/rxRing across all streams; TotalRingBytes must NEVER
	// exceed 1 MiB.
	for _, st := range streams {
		st.mu.Lock()
		st.resizeTXLocked(131072)
		st.resizeRXLocked(131072)
		st.mu.Unlock()
		if used := reg.TotalRingBytes(); used > 1<<20 {
			t.Fatalf("TotalRingBytes = %d exceeded 1 MiB hard cap", used)
		}
	}

	if err := s.Close(); err != nil {
		t.Fatalf("session Close: %v", err)
	}
	if used := reg.TotalRingBytes(); used != 0 {
		t.Fatalf("TotalRingBytes after Close = %d, want 0", used)
	}
}

func TestCloseResetAfterCloseEOFReleasesAndSendsReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 16})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{10, 20, 30, 40}, true)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Write unacked bytes so Close() leaves writeClosed=true, closeSent=false (pending EOF).
	if _, werr := st.Write([]byte("hello")); werr != nil {
		t.Fatal(werr)
	}
	drainEncodedQueue(sc)
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	select {
	case <-st.ResetDone():
		t.Fatal("ResetDone closed on half-close CloseEOF")
	default:
	}

	// Now upgrade CloseEOF -> CloseReset: must release ring bytes, close ResetDone,
	// and enqueue CLOSE_STREAM(CloseReset).
	st.CloseWithReason(CloseReset)
	select {
	case <-st.ResetDone():
	default:
		t.Fatal("ResetDone was not closed after CloseWithReason(CloseReset)")
	}
	if got := reg.TotalRingBytes(); got != 0 {
		t.Fatalf("TotalRingBytes after CloseReset = %d, want 0", got)
	}
	batch, _ := sc.queue.popBatch(nil)
	var sawReset bool
	for _, f := range batch {
		if f.typ == frameCloseStream && f.streamID == st.ID() && f.inline[0] == CloseReset {
			sawReset = true
		}
	}
	if !sawReset {
		t.Fatalf("expected CLOSE_STREAM(CloseReset) after CloseEOF->CloseReset upgrade, got %+v", batch)
	}
}

func TestMultiUserPerUserQuotasIsolateNoisyNeighbor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept:      func(_ *Stream) {},
		AcceptUDP:   func(_ *UDPFlow) {},
		MaxMemoryMB: 32, // per-user limit = max(32/2, 16) = 16 MiB
	})
	defer func() { _ = reg.Close() }()
	reg.RegisterUsers([]string{"noisy", "victim"})

	// 1. Noisy user cannot exhaust all sockets (capped at MaxSocketsPerUser = 128 < MaxGlobalSockets = 4096).
	for i := 0; i < MaxSocketsPerUser+10; i++ {
		ca, cb := newPipeLinkPair(1, carrier.DirectionBidirectional)
		t.Cleanup(func() { _ = ca.Close(); _ = cb.Close() })
		var sid [crypto.SessionIDLen]byte
		binary.BigEndian.PutUint32(sid[:4], uint32(i/MaxSocketsPerSession+1))
		_, _, ss, so := testCryptoPair(t, crypto.CipherAES128GCM)
		err := reg.AttachLink(ca, ss, so, &crypto.PeerInfo{
			UserName:    "noisy",
			SessionID:   sid,
			LinkID:      uint32(i + 1),
			Role:        crypto.RoleBidirectional,
			CipherSuite: crypto.CipherAES128GCM,
		})
		if i < MaxSocketsPerUser && err != nil {
			t.Fatalf("noisy socket %d failed unexpectedly: %v", i, err)
		}
		if i >= MaxSocketsPerUser && !errors.Is(err, ErrTooManySockets) {
			t.Fatalf("noisy socket %d err = %v, want ErrTooManySockets", i, err)
		}
	}

	// Victim user can still attach sockets, open streams, open UDP flows, and reserve ring bytes.
	va, vb := newPipeLinkPair(1, carrier.DirectionBidirectional)
	t.Cleanup(func() { _ = va.Close(); _ = vb.Close() })
	var vSid [crypto.SessionIDLen]byte
	vSid[0] = 0xAA
	_, _, vss, vso := testCryptoPair(t, crypto.CipherAES128GCM)
	if err := reg.AttachLink(va, vss, vso, &crypto.PeerInfo{
		UserName:    "victim",
		SessionID:   vSid,
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		CipherSuite: crypto.CipherAES128GCM,
	}); err != nil {
		t.Fatalf("victim AttachSocket failed: %v", err)
	}

	reg.mu.Lock()
	noisyUC := reg.userStats["noisy"]
	victimUC := reg.userStats["victim"]
	reg.mu.Unlock()

	// 2. Noisy user cannot exceed per-user ring budget (16 MiB), leaving 16 MiB for victim.
	if !reg.TryReserveRingBytesForUser(noisyUC, 16<<20) {
		t.Fatal("noisy failed to reserve up to per-user 16 MiB limit")
	}
	if reg.TryReserveRingBytesForUser(noisyUC, initialStreamRingBytes) {
		t.Fatal("noisy exceeded per-user 16 MiB ring limit")
	}
	if !reg.TryReserveRingBytesForUser(victimUC, 8<<20) {
		t.Fatal("victim failed to reserve ring bytes despite noisy hitting per-user cap")
	}
	noisyUC.ringBytes.Add(-(16 << 20))
	reg.totalRingBytes.Add(-(16 << 20))
	victimUC.ringBytes.Add(-(8 << 20))
	reg.totalRingBytes.Add(-(8 << 20))

	// 3. Noisy user cannot exhaust MaxStreamsPerUser (512 < MaxGlobalStreams 1024) or MaxUDPFlowsPerUser (256 < 512).
	for i := 0; i < MaxStreamsPerUser; i++ {
		if !reg.tryAcquireStreamForUser(noisyUC) {
			t.Fatalf("noisy stream %d failed", i)
		}
	}
	if reg.tryAcquireStreamForUser(noisyUC) {
		t.Fatal("noisy exceeded MaxStreamsPerUser")
	}
	if !reg.tryAcquireStreamForUser(victimUC) {
		t.Fatal("victim blocked from opening stream by noisy neighbor")
	}
	reg.releaseStreamSlot(victimUC)
	for i := 0; i < MaxStreamsPerUser; i++ {
		reg.releaseStreamSlot(noisyUC)
	}

	for i := 0; i < MaxUDPFlowsPerUser; i++ {
		if !reg.tryAcquireUDPFlowForUser(noisyUC) {
			t.Fatalf("noisy UDP flow %d failed", i)
		}
	}
	if reg.tryAcquireUDPFlowForUser(noisyUC) {
		t.Fatal("noisy exceeded MaxUDPFlowsPerUser")
	}
	if !reg.tryAcquireUDPFlowForUser(victimUC) {
		t.Fatal("victim blocked from opening UDP flow by noisy neighbor")
	}
	reg.releaseUDPFlowSlot(victimUC)
	for i := 0; i < MaxUDPFlowsPerUser; i++ {
		reg.releaseUDPFlowSlot(noisyUC)
	}
}

func TestPumpRXEmptyFIFOForwardProgressAtMaxMemory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		MaxMemoryMB: 1, // 1 MiB strict hard cap
	})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{11, 22, 33, 44}, true)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[1] = st
	s.mu.Unlock()

	// Saturate remaining registry memory to 100% of maxMemoryBytes.
	used := reg.TotalRingBytes()
	rem := (1 << 20) - used
	if rem > 0 && !reg.TryReserveRingBytes(rem) {
		t.Fatal("failed to saturate remaining memory")
	}

	// Stream with empty rxFIFO must still pump its first 32 KB chunk out of rxRing
	// and advance rxOffset instead of livelocking at 100% max_memory_mb.
	payload := []byte("forward-progress-at-100-percent-memory")
	st.onData(0, payload)

	buf := make([]byte, len(payload))
	n, err := st.Read(buf)
	if err != nil || n != len(payload) || string(buf) != string(payload) {
		t.Fatalf("Read at 100%% memory = (%q, %d, %v), want %q", string(buf[:n]), n, err, string(payload))
	}
	if rem > 0 {
		reg.totalRingBytes.Add(-rem)
	}
}

func TestResumeLiveSocketRepinBackoffPreventsAmplification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{55, 66, 77, 88}, true)
	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc1, 2: sc2}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(sc1)
	st.resizeTXLocked(512 * 1024)
	st.txOffset = 512 * 1024
	st.ackedOffset = 0
	st.mu.Unlock()

	// Initial migration on sc2 emits full window once.
	st.onResumeOn(sc2, 0)
	drainEncodedQueue(sc2)

	// Immediate alternating RESUME(0) on live sc1 & sc2 without ACK progress must
	// trigger zero-progress backoff (no full-window retransmission).
	st.onResumeOn(sc1, 0)
	batch1, _ := sc1.queue.popBatch(nil)
	var dataBytes1 int
	for _, f := range batch1 {
		if f.typ == frameStreamData {
			dataBytes1 += f.length
		}
	}
	if dataBytes1 > maxStallRetransmitBytes {
		t.Fatalf("live repin without ACK progress retransmitted %d bytes > %d", dataBytes1, maxStallRetransmitBytes)
	}

	// Real socket death (sc1.dead = true + needMigrationRetx) must still allow
	// full-window retransmission once resumeMinInterval elapses.
	st.mu.Lock()
	st.lastMigRetx = time.Now().Add(-resumeMinInterval - time.Millisecond)
	st.needMigrationRetx = true
	st.mu.Unlock()
	sc1.dead.Store(true)
	st.onResumeOn(sc2, 0)
	var dataBytes2 int
	for {
		batch2 := popQueuedBatch(sc2)
		if len(batch2) == 0 {
			break
		}
		for _, f := range batch2 {
			if f.typ == frameStreamData {
				dataBytes2 += f.length
			}
		}
	}
	if dataBytes2 != 512*1024 {
		t.Fatalf("real migration after socket death retransmitted %d bytes, want %d", dataBytes2, 512*1024)
	}
}

func TestSplitModeDownlinkBlackholeDetectedAndPongRotated(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Server split-mode PONG rotation: pickDownlinkForPong chooses the downlink
	// with minimum lastWriteNs, rotating away from a busy/blackholed downlink.
	srv := newSession(ctx, [crypto.SessionIDLen]byte{12, 34, 56, 78}, false)
	srv.split = true
	srv.pingEvery = 50 * time.Millisecond
	cDown1, pDown1 := newPipeLinkPair(2, carrier.DirectionDownlinkOnly)
	defer func() { _ = cDown1.Close(); _ = pDown1.Close() }()
	srvUp := &linkConn{id: 1, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: srv}
	srvDown1 := &linkConn{id: 2, role: crypto.RoleDownlinkOnly, link: cDown1, queue: newSchedQueueWithLink(cDown1, srv, maxDefaultBatchPayload, bulkCoalesceMax), sess: srv}
	srvDown2 := &linkConn{id: 3, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: srv}
	now := monoNowNs()
	srvDown1.lastWriteNs.Store(now)
	srvDown2.lastWriteNs.Store(now - int64(time.Second))
	snap := map[uint32]*linkConn{1: srvUp, 2: srvDown1, 3: srvDown2}
	srv.snap.Store(&snap)

	var pingPayload [8]byte
	var rawPing [wire.FrameHeaderLen + 8]byte
	nPing, _ := wire.EncodeFrame(rawPing[:], &wire.Frame{Type: framePing, Payload: pingPayload[:]})
	if !srv.dispatchFrames(srvUp, rawPing[:nPing], now) {
		t.Fatal("dispatchFrames failed on uplink PING")
	}
	batchDown2, _ := srvDown2.queue.popBatch(nil)
	if len(batchDown2) != 1 || batchDown2[0].typ != framePong {
		t.Fatalf("expected PONG routed to oldest-write downlink srvDown2, got %+v", batchDown2)
	}

	// 2. Server pinger + watchdog detects blackholed RoleDownlinkOnly when
	// pingPendingNs exceeds 2*pingEvery without killing healthy RoleUplinkOnly.
	srvDown1.pingPendingNs.Store(now - int64(200*time.Millisecond))
	srv.scanEvery = 10 * time.Millisecond
	srv.wg.Add(1)
	go srv.watchdog()
	srv.wakeWatch()

	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if srvDown1.dead.Load() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !srvDown1.dead.Load() {
		t.Fatal("server watchdog did not kill blackholed RoleDownlinkOnly")
	}
	if srvUp.dead.Load() {
		t.Fatal("server watchdog killed healthy RoleUplinkOnly")
	}
}

func TestMuxFirst8KBOrderedInLane1(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 8, 7, 6}, false)
	q := newSchedQueueWithLink(nil, s, 4096, 0)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: q, sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[1] = st
	s.mu.Unlock()

	// Write 16 KiB spanning first-8KiB shaping zone and bulk tail.
	payload := make([]byte, 16384)
	if n, err := st.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write failed: n=%d err=%v", n, err)
	}

	var nextExpected uint64
	var seenPre8K int
	var out []qframe
	for {
		batch, _ := q.popBatch(out)
		if len(batch) == 0 {
			break
		}
		for _, f := range batch {
			if f.typ != frameStreamData {
				continue
			}
			if f.offset < perStreamShapeBytes {
				seenPre8K++
				if f.laneClass() != 1 {
					t.Fatalf("first 8KiB chunk off=%d len=%d routed to lane %d, want 1", f.offset, f.length, f.laneClass())
				}
			}
			if f.offset != nextExpected {
				t.Fatalf("out-of-order frame emitted: off=%d len=%d, want next=%d", f.offset, f.length, nextExpected)
			}
			nextExpected += uint64(f.length)
		}
		out = batch[:0]
	}
	if seenPre8K == 0 || nextExpected != uint64(len(payload)) {
		t.Fatalf("unexpected total emitted: pre8K=%d nextExpected=%d", seenPre8K, nextExpected)
	}
}

func TestLaneBufRespectsMemoryBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Tiny global budget (64 KiB) so laneBuf cannot double endlessly past budget.
	reg := NewServerRegistry(ctx, ServerConfig{})
	defer func() { _ = reg.Close() }()
	reg.maxMemoryBytes = 64 << 10

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 4, 3, 2}, true)
	s.registry = reg
	q := newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, 0)

	var pushed int
	for i := 0; i < maxQueuedFrames-1; i++ {
		if !q.push(qframe{typ: frameStreamData, streamID: 1, offset: uint64(i * 1024), length: 1024}) {
			break
		}
		pushed++
	}
	if pushed == 0 {
		t.Fatal("expected at least initial pooled laneBuf frames to fit")
	}
	if got := reg.totalRingBytes.Load(); got > reg.maxMemoryBytes {
		t.Fatalf("laneBuf exceeded maxMemoryBytes: got=%d max=%d", got, reg.maxMemoryBytes)
	}
	q.mu.Lock()
	q.lane2.discardAll(s)
	q.mu.Unlock()
	if got := reg.totalRingBytes.Load(); got != 0 {
		t.Fatalf("expected totalRingBytes == 0 after discardAll, got %d", got)
	}
}

func TestControlFramesSurviveFullMemoryBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{})
	defer func() { _ = reg.Close() }()
	reg.maxMemoryBytes = 1024 // Exhausted budget (100% full before pushes)
	reg.totalRingBytes.Store(1024)

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 2, 3, 4}, true)
	s.registry = reg
	q := newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, 0)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: q, sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[1] = st
	s.mu.Unlock()

	// All Lane 0 control frames (including OPEN with openPayload and RESUME/ACK/CLOSE/PONG)
	// MUST be admitted despite 100% full max_memory_mb, while resetting pongQueued/ackQueued cleanly on drain.
	openPayload := make([]byte, 32)
	if !q.push(qframe{typ: frameOpenStream, streamID: 1, openPayload: openPayload}) {
		t.Fatal("OPEN_STREAM dropped under full memory budget")
	}
	var ackInline [16]byte
	binary.BigEndian.PutUint64(ackInline[:8], 512)
	st.mu.Lock()
	if !st.enqueueAckLocked(512) {
		st.mu.Unlock()
		t.Fatal("STREAM_ACK dropped under full memory budget")
	}
	st.mu.Unlock()
	if !q.push(qframe{typ: frameResumeStream, streamID: 1, inlineLen: 8}) {
		t.Fatal("RESUME_STREAM dropped under full memory budget")
	}
	if !q.push(qframe{typ: frameCloseStream, streamID: 1, inlineLen: 1}) {
		t.Fatal("CLOSE_STREAM dropped under full memory budget")
	}
	sc.pongQueued.Store(true)
	if !q.push(qframe{typ: framePong, link: sc, inlineLen: 8}) {
		t.Fatal("PONG dropped under full memory budget")
	}

	batch, _ := q.popBatch(nil)
	if len(batch) != 5 {
		t.Fatalf("expected all 5 control frames in Lane 0 batch, got %d", len(batch))
	}
	// If a link closes, pongQueued & ackQueued must reset on dropped control frames too.
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	sc.pongQueued.Store(true)
	st.ackQueued.Store(true)
	if q.push(qframe{typ: framePong, link: sc, inlineLen: 8}) {
		t.Fatal("expected push into closed queue to fail")
	}
	if sc.pongQueued.Load() {
		t.Fatal("pongQueued stayed stuck true after closed queue reject")
	}
	if q.push(qframe{typ: frameStreamAck, streamID: 1, stream: st, inlineLen: 8}) {
		t.Fatal("expected ACK push into closed queue to fail")
	}
	if st.ackQueued.Load() {
		t.Fatal("ackQueued stayed stuck true after closed queue reject")
	}

	// Clean up openPayload accounting + synthetic 1024 baseline.
	s.addRingBytes(-int64(len(openPayload)))
	q.mu.Lock()
	q.lane0.discardAll(s)
	q.mu.Unlock()
	reg.totalRingBytes.Store(0)
}

func TestOuterSendBatchPreservesFirst8KBShaping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 6, 5, 4}, false)
	s.isClient = true
	q := newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, 0)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: q, sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	initialClientHello := bytes.Repeat([]byte{0x16}, 1600)
	st, err := s.OpenStream(Target{AddrType: 0x01, Host: "93.184.216.34", Port: 443}, initialClientHello)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	var out []qframe
	var shapedBatches, shapedFrames int
	var bulkBatches int
	for {
		batch, _ := q.popBatch(out)
		if len(batch) == 0 {
			break
		}
		out = batch
		hasEarly := false
		for _, f := range batch {
			if f.typ == frameOpenStream && len(f.openPayload) > len(st.targetAddr) {
				t.Fatalf("OPEN_STREAM leaked %d initial bytes instead of using shaper", len(f.openPayload)-len(st.targetAddr))
			}
			if f.typ == frameStreamData && f.offset < perStreamShapeBytes {
				hasEarly = true
				shapedFrames++
			}
		}
		if hasEarly {
			shapedBatches++
			if len(batch) != 1 {
				t.Fatalf("shaped batch coalesced %d frames together, want 1", len(batch))
			}
		} else {
			for _, f := range batch {
				if f.typ == frameStreamData {
					bulkBatches++
				}
			}
		}
	}
	if shapedBatches < 3 || shapedFrames != shapedBatches || bulkBatches != 0 {
		t.Fatalf("unexpected shaping counts: batches=%d frames=%d bulk=%d", shapedBatches, shapedFrames, bulkBatches)
	}
}

func TestAsyncStorageAckCadenceBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{8, 8, 8, 8}, false)
	sc := &linkConn{
		id:    1,
		role:  crypto.RoleBidirectional,
		caps:  carrier.Capabilities{AsyncStorage: true},
		queue: newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, 0),
		sess:  s,
	}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[1] = st
	st.setPinLocked(sc)
	st.rxOffset = 1024
	st.lastAckSent = 0
	st.hasUnacked = true
	st.firstUnacked = time.Now().Add(-50 * time.Millisecond) // > 10ms delayedAckMax, < 250ms asyncDelayedAckMax
	s.mu.Unlock()

	st.ackScanTick(time.Now())
	st.mu.Lock()
	if !st.hasUnacked {
		st.mu.Unlock()
		t.Fatal("async storage stream flushed ACK after 50ms, want >= 250ms delay")
	}
	st.firstUnacked = time.Now().Add(-260 * time.Millisecond)
	st.mu.Unlock()

	st.ackScanTick(time.Now())
	st.mu.Lock()
	flushed := !st.hasUnacked && st.lastAckSent == 1024
	st.mu.Unlock()
	if !flushed {
		t.Fatal("async storage stream did not flush ACK after 260ms")
	}
}

func TestMuxPopIntoLargeBatchRangeRetransmitNoOverflow(t *testing.T) {
	var l laneBuf
	const totalPayload = 300 * 1024
	const batchMax = 256 * 1024
	if !l.push(qframe{
		typ:      frameStreamData,
		streamID: 1,
		offset:   65536, // >= perStreamShapeBytes so coalescing is exercised
		length:   totalPayload,
	}, nil) {
		t.Fatal("push failed")
	}

	var gotBytes int
	var out []qframe
	for l.count > 0 {
		var poppedBytes int
		out, poppedBytes, _ = l.popInto(out, batchMax, 0, 0, nil)
		if len(out) == 0 {
			t.Fatalf("popInto returned empty batch with %d remaining in laneBuf", l.count)
		}
		if poppedBytes > batchMax {
			t.Fatalf("poppedBytes=%d exceeded batchMax=%d", poppedBytes, batchMax)
		}
		var wireSum int
		for _, f := range out {
			wireSum += f.encodedSize()
			gotBytes += f.length
		}
		if wireSum > batchMax {
			t.Fatalf("wireSum=%d exceeded batchMax=%d", wireSum, batchMax)
		}
	}
	if gotBytes != totalPayload {
		t.Fatalf("total popped payload=%d, want %d", gotBytes, totalPayload)
	}
}

func TestMuxRetransmitBucketNoOverflowAfter300sIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 9, 9, 9}, false)
	nowNs := monoNowNs()
	s.migRetxLastNs = nowNs - int64(300*time.Second)
	s.migRetxTokens = 0
	if !s.allowRetransmitBytesAt(int(migRetxBurstBytes), true, nowNs) {
		t.Fatal("expected allowRetransmitBytes(migRetxBurstBytes) after 300s idle to succeed")
	}
	if s.migRetxTokens < 0 || s.migRetxTokens > migRetxBurstBytes {
		t.Fatalf("migRetxTokens=%d out of [0, %d]", s.migRetxTokens, migRetxBurstBytes)
	}
	if s.allowRetransmitBytesAt(1, true, nowNs) {
		t.Fatal("expected bucket to be empty right after consuming full migRetxBurstBytes")
	}

	s.stallRetxLastNs = nowNs - int64(300*time.Second)
	s.stallRetxTokens = 0
	if !s.allowRetransmitBytesAt(int(stallRetxBurstBytes), false, nowNs) {
		t.Fatal("expected allowRetransmitBytes(stallRetxBurstBytes) after 300s idle to succeed")
	}
	if s.stallRetxTokens < 0 || s.stallRetxTokens > stallRetxBurstBytes {
		t.Fatalf("stallRetxTokens=%d out of [0, %d]", s.stallRetxTokens, stallRetxBurstBytes)
	}
}

func TestMuxCloseEOFNotReapedWhilePending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 7, 7, 7}, false)
	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	defer st.mu.Unlock()
	st.writeClosed = true
	st.closeSent = true
	st.closeReason = CloseEOF
	st.peerEOF = true
	st.pending = append(st.pending, qframe{
		typ:      frameStreamData,
		streamID: 1,
		offset:   0,
		length:   100,
	})
	if st.isTerminatedLocked() {
		t.Fatal("CloseEOF stream with pending frames reported terminated before drain")
	}
	st.pending = nil
	if !st.isTerminatedLocked() {
		t.Fatal("CloseEOF stream with empty pending and peerEOF should be terminated")
	}
}

func TestClientSessionStartTimeout(t *testing.T) {
	t.Parallel()

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}

	t.Run("succeeds_within_custom_timeout", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var peerLink *pipeLink
		defer func() {
			if peerLink != nil {
				_ = peerLink.Close()
			}
		}()

		sess, err := NewClientSession(ctx, ClientConfig{
			Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
				select {
				case <-time.After(1200 * time.Millisecond):
				case <-dctx.Done():
					return nil, nil, nil, 0, dctx.Err()
				}
				cLink, sLink := newPipeLinkPair(1, role)
				peerLink = sLink
				sealer, serr := crypto.NewSealer(key[:])
				if serr != nil {
					return nil, nil, nil, 0, serr
				}
				opener, oerr := crypto.NewOpener(key[:])
				if oerr != nil {
					return nil, nil, nil, 0, oerr
				}
				return cLink, sealer, opener, 10 * time.Millisecond, nil
			},
			PoolSize:     1,
			StartTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewClientSession: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.Start(); err != nil {
			t.Fatalf("Start with 2s StartTimeout and 1.2s dial failed: %v", err)
		}
	})

	t.Run("expires_when_dial_exceeds_custom_timeout", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sess, err := NewClientSession(ctx, ClientConfig{
			Dial: func(dctx context.Context, _ carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
				select {
				case <-time.After(600 * time.Millisecond):
					return nil, nil, nil, 0, errors.New("too slow")
				case <-dctx.Done():
					return nil, nil, nil, 0, dctx.Err()
				}
			},
			PoolSize:     1,
			StartTimeout: 150 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewClientSession: %v", err)
		}
		defer func() { _ = sess.Close() }()

		start := time.Now()
		err = sess.Start()
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected Start to fail when dial exceeds 150ms StartTimeout")
		}
		if elapsed > 1*time.Second {
			t.Fatalf("Start took %v, expected ~150ms custom StartTimeout", elapsed)
		}
	})
}

func TestBufferedDownlinkFastNativeProbeTimings(t *testing.T) {
	if got := adaptiveNativeProbeTimeout(0); got != 750*time.Millisecond {
		t.Fatalf("adaptiveNativeProbeTimeout(0) = %v, want 750ms", got)
	}
	if got := adaptiveNativeProbeTimeout(100 * time.Millisecond); got != 750*time.Millisecond {
		t.Fatalf("adaptiveNativeProbeTimeout(100ms) = %v, want 750ms", got)
	}
	if got := adaptiveNativeProbeTimeout(200 * time.Millisecond); got != 1000*time.Millisecond {
		t.Fatalf("adaptiveNativeProbeTimeout(200ms) = %v, want 1000ms", got)
	}
	if got := adaptiveNativeProbeTimeout(600 * time.Millisecond); got != 2000*time.Millisecond {
		t.Fatalf("adaptiveNativeProbeTimeout(600ms) = %v, want 2000ms", got)
	}

	if got := adaptiveBufferedNativeSilence(80*time.Millisecond, true); got != 800*time.Millisecond {
		t.Fatalf("adaptiveBufferedNativeSilence(80ms, dl) = %v, want 800ms", got)
	}
	if got := adaptiveBufferedNativeSilence(200*time.Millisecond, true); got != 1200*time.Millisecond {
		t.Fatalf("adaptiveBufferedNativeSilence(200ms, dl) = %v, want 1200ms", got)
	}
	if got := adaptiveBufferedNativeSilence(400*time.Millisecond, true); got != 1500*time.Millisecond {
		t.Fatalf("adaptiveBufferedNativeSilence(400ms, dl) = %v, want 1500ms", got)
	}
	if got := adaptiveBufferedNativeSilence(80*time.Millisecond, false); got != 1000*time.Millisecond {
		t.Fatalf("adaptiveBufferedNativeSilence(80ms, reply) = %v, want 1000ms", got)
	}
	if got := adaptiveBufferedNativeSilence(400*time.Millisecond, false); got != 2000*time.Millisecond {
		t.Fatalf("adaptiveBufferedNativeSilence(400ms, reply) = %v, want 2000ms", got)
	}
}
