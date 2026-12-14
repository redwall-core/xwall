package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

func countQueuedResumes(sc *linkConn) int {
	n := 0
	for {
		batch := popQueuedBatch(sc)
		if len(batch) == 0 {
			return n
		}
		for i := range batch {
			if batch[i].typ == frameResumeStream {
				n++
			}
		}
	}
}

func TestSparseOOODoesNotTriggerResumeStorm(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 5, 5, 5}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)
	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	drainEncodedQueue(sc)

	st.onData(200000, []byte{'x'})
	st.onData(0, []byte{'y'})
	st.mu.Lock()
	if st.rxTruncated || st.rxTruncatedEnd != 0 {
		st.mu.Unlock()
		t.Fatalf("sparse OOO armed truncation: truncated=%v end=%d", st.rxTruncated, st.rxTruncatedEnd)
	}
	st.mu.Unlock()

	buf := make([]byte, 8)
	if n, err := st.Read(buf); err != nil || n != 1 {
		t.Fatalf("Read = %d, %v; want 1 byte", n, err)
	}
	_ = st.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := st.Read(buf); err == nil {
		t.Fatal("second Read unexpectedly returned data")
	}
	if got := countQueuedResumes(sc); got != 0 {
		t.Fatalf("parasitic RESUME_STREAM frames = %d, want 0", got)
	}
}

func TestMemoryCappedTruncResumeBackoffAndCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 16})
	defer func() { _ = reg.Close() }()
	s := newSession(ctx, [crypto.SessionIDLen]byte{6, 6, 6, 6}, true)
	s.registry = reg
	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)

	reg.totalRingBytes.Store(reg.maxMemoryBytes) // budget exhausted: ring cannot grow
	st.onData(20000, make([]byte, 100))
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.rxTruncated || st.rxTruncatedEnd != 20100 {
		t.Fatalf("memory cap did not arm truncation: truncated=%v end=%d", st.rxTruncated, st.rxTruncatedEnd)
	}

	now := time.Now()
	if _, ok := st.truncResumeLocked(now); !ok {
		t.Fatal("first recovery probe not issued")
	}
	if _, ok := st.truncResumeLocked(now.Add(5 * time.Millisecond)); ok {
		t.Fatal("probe issued inside 20 ms throttle")
	}
	probes := 1
	prevGap := time.Duration(0)
	for range 40 {
		wait := st.truncRetryWaitLocked()
		if wait < prevGap || wait > 1280*time.Millisecond {
			t.Fatalf("backoff wait %v not monotonic/capped (prev %v)", wait, prevGap)
		}
		prevGap = wait
		now = now.Add(wait)
		if _, ok := st.truncResumeLocked(now); !ok {
			break
		}
		probes++
	}
	if probes != 9 {
		t.Fatalf("zero-progress probes = %d, want 9 (1 + 8 retries)", probes)
	}
	if st.rxTruncated || st.rxTruncatedEnd != 0 || st.truncZeroProgCount != 0 {
		t.Fatalf("recovery not abandoned: truncated=%v end=%d zero=%d", st.rxTruncated, st.rxTruncatedEnd, st.truncZeroProgCount)
	}
}

func TestMultiUserLowMemoryBudgetIsolatesUsers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept:      func(_ *Stream) {},
		MaxMemoryMB: 16,
	})
	defer func() { _ = reg.Close() }()
	reg.RegisterUsers([]string{"a", "b"})
	reg.mu.Lock()
	a, b := reg.userStats["a"], reg.userStats["b"]
	reg.mu.Unlock()

	if got, want := reg.perUserRingLimit(), int64(8<<20); got != want {
		t.Fatalf("perUserRingLimit = %d, want %d", got, want)
	}
	if !reg.TryReserveRingBytesForUser(a, 8<<20) {
		t.Fatal("user A could not reserve its 50% share")
	}
	if reg.TryReserveRingBytesForUser(a, initialStreamRingBytes) {
		t.Fatal("user A exceeded 50% of a 16 MiB budget")
	}
	if !reg.TryReserveRingBytesForUser(b, initialStreamRingBytes) {
		t.Fatal("user B starved by user A")
	}
	if !reg.tryAcquireStreamForUser(b) {
		t.Fatal("user B cannot open streams")
	}
	reg.releaseStreamSlot(b)
}

func TestCloseTargetReleasesResourcesAndReaps(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 7, 7, 7}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)
	st := newStream(s, 1, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	s.mu.Lock()
	s.streams[st.id] = st
	s.mu.Unlock()

	st.onData(0, []byte("hello"))
	st.CloseWithReason(CloseTarget)

	st.mu.Lock()
	if st.rxRing != nil || st.txRing != nil || st.rxBits != nil || st.rxFIFOSize != 0 {
		st.mu.Unlock()
		t.Fatal("CloseTarget did not release stream buffers")
	}
	if st.resetReapAt.IsZero() {
		st.mu.Unlock()
		t.Fatal("CloseTarget tombstone has no reap deadline")
	}
	off := st.rxOffset
	st.mu.Unlock()

	st.onData(off, []byte("late"))
	st.mu.Lock()
	if st.rxOffset != off || st.rxRing != nil {
		st.mu.Unlock()
		t.Fatal("data accepted after local CloseTarget")
	}
	st.mu.Unlock()
	if _, err := st.Read(make([]byte, 4)); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("Read after local CloseTarget = %v, want ErrStreamClosed", err)
	}
	if s.StreamCount() != 1 || st.isTerminated() {
		t.Fatal("tombstone reaped before TTL")
	}

	st.mu.Lock()
	st.resetReapAt = time.Now().Add(-time.Second)
	st.mu.Unlock()
	s.reapStream(st)
	if s.StreamCount() != 0 {
		t.Fatal("CloseTarget tombstone not reaped after TTL")
	}
}

func TestOnResumeRepinsBeforeDeferredCloseAndRedrivesClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{8, 8, 8, 8}, true)
	oldPin := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	newSock := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: oldPin, 2: newSock}
	s.snap.Store(&snap)

	st := newStream(s, 10, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	s.mu.Lock()
	s.streams[st.id] = st
	s.mu.Unlock()

	st.mu.Lock()
	st.setPinLocked(oldPin)
	st.mu.Unlock()

	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	drainEncodedQueue(oldPin)
	drainEncodedQueue(newSock)

	// Deferred CLOSE_STREAM(CloseEOF) must be emitted on newSock (after re-pin),
	// never on oldPin.
	st.onResumeOn(newSock, 5)
	if got := popQueuedBatch(oldPin); len(got) != 0 {
		t.Fatalf("oldPin received %d frames after re-pin, want 0", len(got))
	}
	var newCloseCount int
	for _, f := range popQueuedBatch(newSock) {
		if f.typ == frameCloseStream && f.inline[0] == CloseEOF {
			newCloseCount++
		}
	}
	if newCloseCount != 1 {
		t.Fatalf("newSock deferred CLOSE_STREAM count = %d, want 1", newCloseCount)
	}

	// Subsequent migration RESUME on another socket must re-drive already-sent CLOSE_STREAM.
	sock3 := &linkConn{id: 3, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap2 := map[uint32]*linkConn{1: oldPin, 2: newSock, 3: sock3}
	s.snap.Store(&snap2)
	st.onResumeOn(sock3, 5)
	var redriveCount int
	for _, f := range popQueuedBatch(sock3) {
		if f.typ == frameCloseStream && f.inline[0] == CloseEOF {
			redriveCount++
		}
	}
	if redriveCount != 1 {
		t.Fatalf("sock3 redriven CLOSE_STREAM count = %d, want 1", redriveCount)
	}
}

func TestPassiveClosedStreamReplyNoOverflowKill(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 9, 9, 9}, false)
	c1, c2 := newPipeLinkPair(1, 0)
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	sc := &linkConn{
		id:    1,
		role:  crypto.RoleBidirectional,
		link:  c1,
		queue: newSchedQueueWithLink(c1, s, maxDefaultBatchPayload, bulkCoalesceMax),
	}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	addr, err := EncodeTarget(Target{AddrType: 0x03, Host: "example.com", Port: 443})
	if err != nil {
		t.Fatalf("EncodeTarget: %v", err)
	}
	st := newStream(s, 42, Target{AddrType: 0x03, Host: "example.com", Port: 443}, addr)
	s.mu.Lock()
	s.streams[st.id] = st
	s.mu.Unlock()
	st.CloseWithReason(CloseEOF)
	st.onClose(CloseEOF)
	if s.StreamCount() != 0 {
		t.Fatalf("StreamCount = %d, want 0 after reap", s.StreamCount())
	}
	drainEncodedQueue(sc)

	// Incoming RESUME_STREAM for reaped stream must trigger passive CLOSE_STREAM.
	var resumePayload [8]byte
	binary.BigEndian.PutUint64(resumePayload[:], 0)
	var enc [64]byte
	n, err := wire.EncodeFrame(enc[:], &wire.Frame{
		Type:     frameResumeStream,
		StreamID: 42,
		Payload:  resumePayload[:],
	})
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	if !s.dispatchFrames(sc, enc[:n], monoNowNs()) {
		t.Fatal("dispatchFrames returned false")
	}
	batch := popQueuedBatch(sc)
	if len(batch) != 1 || batch[0].typ != frameCloseStream || batch[0].streamID != 42 || batch[0].inline[0] != CloseEOF {
		t.Fatalf("unexpected passive reply after RESUME_STREAM: %+v", batch)
	}

	// Bypass rate-limit to test OPEN_STREAM for reaped stream.
	s.mu.Lock()
	ent := s.closedStreams[42]
	ent.lastReplyNs = 0
	s.closedStreams[42] = ent
	s.mu.Unlock()

	s.handleOpen(sc, &wire.Frame{
		Type:     frameOpenStream,
		StreamID: 42,
		Payload:  addr,
	})
	if s.StreamCount() != 0 {
		t.Fatalf("handleOpen recreated closed stream, StreamCount = %d", s.StreamCount())
	}
	batch = popQueuedBatch(sc)
	if len(batch) != 1 || batch[0].typ != frameCloseStream || batch[0].streamID != 42 || batch[0].inline[0] != CloseEOF {
		t.Fatalf("unexpected passive reply after OPEN_STREAM: %+v", batch)
	}

	// Fill Lane 0 past maxQueuedLane0Frames - nonFatalQueueHeadroom; tryPushNonFatal
	// must drop without closing the socket or marking the queue closed.
	for i := 0; i < maxQueuedLane0Frames-nonFatalQueueHeadroom; i++ {
		if !sc.queue.push(qframe{typ: framePing, inlineLen: 8}) {
			t.Fatalf("setup push %d failed unexpectedly", i)
		}
	}
	s.mu.Lock()
	ent = s.closedStreams[42]
	ent.lastReplyNs = 0
	s.closedStreams[42] = ent
	s.mu.Unlock()
	if !s.dispatchFrames(sc, enc[:n], monoNowNs()) {
		t.Fatal("dispatchFrames returned false under congested Lane 0")
	}
	if sc.queue.tryPushNonFatal(qframe{typ: frameCloseStream, streamID: 42, inlineLen: 1}) {
		t.Fatal("tryPushNonFatal succeeded under congested Lane 0")
	}
	if sc.queue.isClosed() {
		t.Fatal("tryPushNonFatal closed congested socket queue")
	}
}

func TestUnknownStreamPassiveResetAndTokenBucket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 7, 7, 7}, false)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	var enc [64]byte
	var offPayload [8]byte

	// 1. RESUME_STREAM for unknown StreamID -> CLOSE_STREAM(CloseReset).
	n, err := wire.EncodeFrame(enc[:], &wire.Frame{
		Type:     frameResumeStream,
		StreamID: 1001,
		Payload:  offPayload[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	nowNs := monoNowNs()
	if !s.dispatchFrames(sc, enc[:n], nowNs) {
		t.Fatal("dispatchFrames returned false on unknown RESUME_STREAM")
	}
	batch := popQueuedBatch(sc)
	if len(batch) != 1 || batch[0].typ != frameCloseStream || batch[0].streamID != 1001 || batch[0].inline[0] != CloseReset {
		t.Fatalf("unexpected reply to unknown RESUME_STREAM: %+v", batch)
	}

	// 2. STREAM_DATA for unknown StreamID -> CLOSE_STREAM(CloseReset).
	var dataPayload [9]byte
	dataPayload[8] = 'x'
	n, err = wire.EncodeFrame(enc[:], &wire.Frame{
		Type:     frameStreamData,
		StreamID: 1002,
		Payload:  dataPayload[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.dispatchFrames(sc, enc[:n], nowNs) {
		t.Fatal("dispatchFrames returned false on unknown STREAM_DATA")
	}
	batch = popQueuedBatch(sc)
	if len(batch) != 1 || batch[0].typ != frameCloseStream || batch[0].streamID != 1002 || batch[0].inline[0] != CloseReset {
		t.Fatalf("unexpected reply to unknown STREAM_DATA: %+v", batch)
	}

	// 3. Known closed stream inside 200 ms rate-limit window must NOT get CloseReset.
	s.mu.Lock()
	s.recordClosedStreamLocked(1003, CloseEOF, nowNs)
	ent := s.closedStreams[1003]
	ent.lastReplyNs = nowNs
	s.closedStreams[1003] = ent
	s.mu.Unlock()

	n, err = wire.EncodeFrame(enc[:], &wire.Frame{
		Type:     frameResumeStream,
		StreamID: 1003,
		Payload:  offPayload[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.dispatchFrames(sc, enc[:n], nowNs+int64(50*time.Millisecond)) {
		t.Fatal("dispatchFrames returned false on rate-limited closed stream")
	}
	if batch = popQueuedBatch(sc); len(batch) != 0 {
		t.Fatalf("expected no reply within 200ms rate-limit window, got %+v", batch)
	}

	// 4. Token bucket: burst of MaxStreamsPerSession (256) passes; 257th is dropped without closing socket.
	s2 := newSession(ctx, [crypto.SessionIDLen]byte{8, 8, 8, 8}, false)
	sc2 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue()}
	snap2 := map[uint32]*linkConn{1: sc2}
	s2.snap.Store(&snap2)

	t0 := monoNowNs()
	for i := uint32(1); i <= MaxStreamsPerSession; i++ {
		n, err = wire.EncodeFrame(enc[:], &wire.Frame{
			Type:     frameResumeStream,
			StreamID: 5000 + i,
			Payload:  offPayload[:],
		})
		if err != nil {
			t.Fatal(err)
		}
		if !s2.dispatchFrames(sc2, enc[:n], t0) {
			t.Fatalf("dispatchFrames returned false at burst %d", i)
		}
		b := popQueuedBatch(sc2)
		if len(b) != 1 || b[0].typ != frameCloseStream || b[0].inline[0] != CloseReset {
			t.Fatalf("burst %d expected CloseReset, got %+v", i, b)
		}
	}

	// 257th unknown StreamID at the same timestamp must be dropped silently.
	n, err = wire.EncodeFrame(enc[:], &wire.Frame{
		Type:     frameResumeStream,
		StreamID: 9999,
		Payload:  offPayload[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s2.dispatchFrames(sc2, enc[:n], t0) {
		t.Fatal("dispatchFrames returned false on 257th unknown StreamID")
	}
	if b := popQueuedBatch(sc2); len(b) != 0 {
		t.Fatalf("expected 257th unknown StreamID to be dropped, got %+v", b)
	}
	if sc2.queue.isClosed() {
		t.Fatal("token bucket drop unexpectedly closed socket queue")
	}
}

func TestMuxResolveUnpinnedPreservesNeedMig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 2, 3, 4}, true)
	c1, p1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	c2, p2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	defer func() {
		_ = c1.Close()
		_ = p1.Close()
		_ = c2.Close()
		_ = p2.Close()
	}()

	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, link: c1, queue: newSchedQueue()}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, link: c2, queue: newSchedQueue()}

	st := newStream(s, 7, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	st.mu.Lock()
	st.established = true
	st.setPinLocked(sc1)
	st.setPinLocked(nil)
	if !st.unpinnedNeedMig {
		st.mu.Unlock()
		t.Fatal("expected unpinnedNeedMig to be armed after unpinning")
	}

	snap := map[uint32]*linkConn{sc2.id: sc2}
	s.snap.Store(&snap)

	gotSC, migFrames := s.resolveStreamSocketLocked(st)
	needMig := st.needMigrationRetx
	st.mu.Unlock()

	if gotSC != sc2 {
		t.Fatalf("resolved socket = %v, want sc2", gotSC)
	}
	if !needMig {
		t.Fatal("expected needMigrationRetx to be armed when resolving unpinned stream with unpinnedNeedMig")
	}
	if len(migFrames) == 0 {
		t.Fatal("expected migration RESUME_STREAM frame to be returned")
	}
}

func TestMuxRetransmitFailureDoesNotAdvanceBackoffOrBurnTokens(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 6, 7, 8}, true)
	st := newStream(s, 9, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)

	st.mu.Lock()
	copy(st.txRing, make([]byte, 4096))
	st.txOffset = 4096
	st.needMigrationRetx = true
	for i := 0; i < maxPendingFramesPerStream; i++ {
		st.pending = append(st.pending, qframe{typ: frameStreamData, streamID: st.id, length: 64})
	}
	st.mu.Unlock()

	s.retxMu.Lock()
	tokensBefore := s.migRetxTokens
	s.retxMu.Unlock()

	st.onResumeOn(nil, 0)

	s.retxMu.Lock()
	tokensAfter := s.migRetxTokens
	s.retxMu.Unlock()

	st.mu.Lock()
	stillNeedMig := st.needMigrationRetx
	lastMig := st.lastMigRetx
	st.mu.Unlock()

	if tokensAfter != tokensBefore {
		t.Fatalf("migRetxTokens changed on failed enqueue: before=%d after=%d", tokensBefore, tokensAfter)
	}
	if !stillNeedMig {
		t.Fatal("expected needMigrationRetx to remain true after failed enqueue")
	}
	if !lastMig.IsZero() {
		t.Fatalf("expected lastMigRetx to stay zero on failed enqueue, got %v", lastMig)
	}
}

func TestMuxAckScannerNoSpinAfterDuplicateAckDrop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 10, 11, 12}, true)
	st := newStream(s, 11, Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)

	st.mu.Lock()
	st.rxOffset = 256
	st.lastAckSent = 256
	for i := 0; i < maxPendingFramesPerStream; i++ {
		st.pending = append(st.pending, qframe{typ: frameStreamData, streamID: st.id, length: 64})
	}
	st.mu.Unlock()

	st.onData(0, make([]byte, 128))

	st.mu.Lock()
	hasUnacked := st.hasUnacked
	st.mu.Unlock()
	if hasUnacked {
		t.Fatal("hasUnacked must stay false for duplicate data when rxOffset == lastAckSent")
	}
	if st.needsFastAckScan() {
		t.Fatal("needsFastAckScan must be false when rxOffset == lastAckSent")
	}

	st.mu.Lock()
	st.hasUnacked = true
	st.mu.Unlock()
	st.ackScanTick(time.Now())
	st.mu.Lock()
	hasUnackedAfterTick := st.hasUnacked
	st.mu.Unlock()
	if hasUnackedAfterTick {
		t.Fatal("ackScanTick must clear hasUnacked when rxOffset == lastAckSent")
	}
}

func TestMuxMigrationOpenAlwaysBeforeData(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sid := [crypto.SessionIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	newPair := func() (*crypto.Sealer, *crypto.Opener, *crypto.Sealer, *crypto.Opener) {
		cs, _ := crypto.NewSealer(key[:])
		co, _ := crypto.NewOpener(key[:])
		ss, _ := crypto.NewSealer(key[:])
		so, _ := crypto.NewOpener(key[:])
		return cs, co, ss, so
	}

	cli := newSession(ctx, sid, true)
	srv := newSession(ctx, sid, false)
	accepted := make(chan *Stream, 4)
	srv.accept = func(st *Stream) {
		accepted <- st
	}
	defer func() { _ = cli.Close(); _ = srv.Close() }()

	// Link 1 exists only on client side (closed before server ever sees OPEN_STREAM).
	ca1, cb1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	cs1, co1, _, _ := newPair()
	if err := cli.attachLinkWithRTT(ca1, 1, crypto.RoleBidirectional, cs1, co1, time.Millisecond); err != nil {
		t.Fatalf("attach link 1: %v", err)
	}

	st, err := cli.OpenStream(Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Kill link 1 before OPEN_STREAM reaches the server.
	cli.mu.Lock()
	sc1 := cli.links[1]
	cli.mu.Unlock()
	if sc1 != nil {
		cli.killLink(sc1)
	}
	_ = ca1.Close()
	_ = cb1.Close()

	// Continue writing data while unpinned so STREAM_DATA lands in st.pending.
	payload := bytes.Repeat([]byte("M"), 16*1024)
	if _, werr := st.Write(payload); werr != nil {
		t.Fatalf("Write while unpinned: %v", werr)
	}
	if cerr := st.CloseWrite(); cerr != nil {
		t.Fatalf("CloseWrite: %v", cerr)
	}

	// Bring up link 2 between client and server.
	ca2, cb2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	cs2, co2, ss2, so2 := newPair()
	if serr := srv.attachLinkWithRTT(cb2, 2, crypto.RoleBidirectional, ss2, so2, time.Millisecond); serr != nil {
		t.Fatalf("srv attach link 2: %v", serr)
	}
	if aerr := cli.attachLinkWithRTT(ca2, 2, crypto.RoleBidirectional, cs2, co2, time.Millisecond); aerr != nil {
		t.Fatalf("cli attach link 2: %v", aerr)
	}

	var srvSt *Stream
	select {
	case srvSt = <-accepted:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for server Accept: %v", ctx.Err())
	}
	got, err := io.ReadAll(srvSt)
	if err != nil {
		t.Fatalf("server ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("server got %d bytes, want %d", len(got), len(payload))
	}
	_ = srvSt.Close()

	st.mu.Lock()
	gotReset := st.writeClosed && st.closeReason == CloseReset && st.peerEOF
	st.mu.Unlock()
	if gotReset {
		t.Fatal("stream received unexpected CloseReset from server")
	}
}

func TestMuxKillOneOfTwoLinksFastFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sid := [crypto.SessionIDLen]byte{9, 8, 7, 6, 5, 4, 3, 2}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 10)
	}
	newPair := func() (*crypto.Sealer, *crypto.Opener, *crypto.Sealer, *crypto.Opener) {
		cs, _ := crypto.NewSealer(key[:])
		co, _ := crypto.NewOpener(key[:])
		ss, _ := crypto.NewSealer(key[:])
		so, _ := crypto.NewOpener(key[:])
		return cs, co, ss, so
	}

	cli := newSession(ctx, sid, true)
	srv := newSession(ctx, sid, false)
	accepted := make(chan *Stream, 4)
	srv.accept = func(st *Stream) {
		accepted <- st
	}
	cli.wg.Add(1)
	go cli.ackScanner()
	srv.wg.Add(1)
	go srv.ackScanner()
	defer func() { _ = cli.Close(); _ = srv.Close() }()

	// Attach link 1 first so the stream pins to link 1.
	ca1, cb1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	cs1, co1, ss1, so1 := newPair()
	if err := srv.attachLinkWithRTT(cb1, 1, crypto.RoleBidirectional, ss1, so1, time.Millisecond); err != nil {
		t.Fatalf("srv attach link 1: %v", err)
	}
	if err := cli.attachLinkWithRTT(ca1, 1, crypto.RoleBidirectional, cs1, co1, time.Millisecond); err != nil {
		t.Fatalf("cli attach link 1: %v", err)
	}

	st, err := cli.OpenStream(Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Send an initial chunk to establish the stream on the server over link 1.
	initMsg := bytes.Repeat([]byte("I"), 1024)
	if _, werr := st.Write(initMsg); werr != nil {
		t.Fatalf("initial Write: %v", werr)
	}

	var srvSt *Stream
	select {
	case srvSt = <-accepted:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for server Accept: %v", ctx.Err())
	}
	buf := make([]byte, len(initMsg))
	if _, rerr := io.ReadFull(srvSt, buf); rerr != nil {
		t.Fatalf("server ReadFull init: %v", rerr)
	}

	// Attach link 2 (pool=2, h2_streams=1 equivalent).
	ca2, cb2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	cs2, co2, ss2, so2 := newPair()
	if err := srv.attachLinkWithRTT(cb2, 2, crypto.RoleBidirectional, ss2, so2, time.Millisecond); err != nil {
		t.Fatalf("srv attach link 2: %v", err)
	}
	if err := cli.attachLinkWithRTT(ca2, 2, crypto.RoleBidirectional, cs2, co2, time.Millisecond); err != nil {
		t.Fatalf("cli attach link 2: %v", err)
	}

	// Simulate an earlier migration 20ms ago (within resumeMinInterval=200ms)
	// and kill only the client side of link 1 first (half-open on server).
	cli.mu.Lock()
	sc1 := cli.links[1]
	cli.mu.Unlock()
	if sc1 == nil {
		t.Fatal("missing link 1 on client")
	}

	// Server writes continuous chunks while client reads.
	const chunkSz = 4096
	const totalChunks = 64
	doneWrite := make(chan error, 1)
	go func() {
		chunk := bytes.Repeat([]byte("D"), chunkSz)
		for i := 0; i < totalChunks; i++ {
			if _, werr := srvSt.Write(chunk); werr != nil {
				doneWrite <- werr
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		doneWrite <- srvSt.CloseWrite()
	}()

	// Read first 4 chunks on link 1, then kill link 1 (ca1 + cb1).
	readBuf := make([]byte, chunkSz)
	for i := 0; i < 4; i++ {
		if _, rerr := io.ReadFull(st, readBuf); rerr != nil {
			t.Fatalf("client ReadFull chunk %d: %v", i, rerr)
		}
	}

	killAt := time.Now()
	_ = ca1.Close()
	_ = cb1.Close()

	// Next chunk must arrive within < 100ms (must not stall for 500ms stallTick or 200ms resumeMinInterval).
	if _, rerr := io.ReadFull(st, readBuf); rerr != nil {
		t.Fatalf("client ReadFull after kill: %v", rerr)
	}
	recovery := time.Since(killAt)
	if recovery >= 100*time.Millisecond {
		t.Fatalf("failover recovery took %v, want < 100ms", recovery)
	}
	t.Logf("failover recovery after killing 1 of 2 links: %v", recovery)

	// Drain remaining chunks.
	readDone := make(chan struct{})
	var rest []byte
	var rerr error
	go func() {
		rest, rerr = io.ReadAll(st)
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(1500 * time.Millisecond):
		st.mu.Lock()
		cRx, cPeerEOF := st.rxOffset, st.peerEOF
		st.mu.Unlock()
		srvSt.mu.Lock()
		sTx, sAck, sCloseSent, sReason := srvSt.txOffset, srvSt.ackedOffset, srvSt.closeSent, srvSt.closeReason
		srvSt.mu.Unlock()
		t.Fatalf("timed out draining rest: cli(rx=%d peerEOF=%v) srv(tx=%d ack=%d closeSent=%v reason=%d)", cRx, cPeerEOF, sTx, sAck, sCloseSent, sReason)
	}
	if rerr != nil {
		t.Fatalf("client ReadAll rest: %v", rerr)
	}
	if len(rest) != (totalChunks-5)*chunkSz {
		t.Fatalf("remaining bytes=%d, want %d", len(rest), (totalChunks-5)*chunkSz)
	}
	if werr := <-doneWrite; werr != nil {
		t.Fatalf("server write error: %v", werr)
	}
}

func TestMuxHalfOpenKillOneOfTwoLinksFastFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sid := [crypto.SessionIDLen]byte{1, 3, 5, 7, 9, 2, 4, 6}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 20)
	}
	newPair := func() (*crypto.Sealer, *crypto.Opener, *crypto.Sealer, *crypto.Opener) {
		cs, _ := crypto.NewSealer(key[:])
		co, _ := crypto.NewOpener(key[:])
		ss, _ := crypto.NewSealer(key[:])
		so, _ := crypto.NewOpener(key[:])
		return cs, co, ss, so
	}

	cli := newSession(ctx, sid, true)
	srv := newSession(ctx, sid, false)
	accepted := make(chan *Stream, 4)
	srv.accept = func(st *Stream) {
		accepted <- st
	}
	cli.wg.Add(1)
	go cli.ackScanner()
	srv.wg.Add(1)
	go srv.ackScanner()
	defer func() { _ = cli.Close(); _ = srv.Close() }()

	ca1, cb1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	cs1, co1, ss1, so1 := newPair()
	if err := srv.attachLinkWithRTT(cb1, 1, crypto.RoleBidirectional, ss1, so1, time.Millisecond); err != nil {
		t.Fatalf("srv attach link 1: %v", err)
	}
	if err := cli.attachLinkWithRTT(ca1, 1, crypto.RoleBidirectional, cs1, co1, time.Millisecond); err != nil {
		t.Fatalf("cli attach link 1: %v", err)
	}

	st, err := cli.OpenStream(Target{AddrType: 0x03, Host: "example.com", Port: 443}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	initMsg := bytes.Repeat([]byte("U"), 1024)
	if _, werr := st.Write(initMsg); werr != nil {
		t.Fatalf("initial Write: %v", werr)
	}
	var srvSt *Stream
	select {
	case srvSt = <-accepted:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for server Accept: %v", ctx.Err())
	}
	buf := make([]byte, len(initMsg))
	if _, rerr := io.ReadFull(srvSt, buf); rerr != nil {
		t.Fatalf("server ReadFull init: %v", rerr)
	}

	ca2, cb2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	cs2, co2, ss2, so2 := newPair()
	if err := srv.attachLinkWithRTT(cb2, 2, crypto.RoleBidirectional, ss2, so2, time.Millisecond); err != nil {
		t.Fatalf("srv attach link 2: %v", err)
	}
	if err := cli.attachLinkWithRTT(ca2, 2, crypto.RoleBidirectional, cs2, co2, time.Millisecond); err != nil {
		t.Fatalf("cli attach link 2: %v", err)
	}

	// Client uploads a chunk, then link 1 is killed ONLY on client side while
	// server's link 1 has not yet seen EOF (half-open), and client writes another chunk.
	// Note: we simulate a packet lost on link 1 by calling cli.killLink(sc1) right after Write
	// without closing cb1 yet, or closing ca1.
	_ = cb1
	cli.mu.Lock()
	sc1 := cli.links[1]
	cli.mu.Unlock()
	if sc1 == nil {
		t.Fatal("missing link 1 on client")
	}

	// Write a chunk on link 1, then immediately kill link 1 on client side (before server acks),
	// and close ca1 without closing cb1 (or close ca1 -> cb1 gets EOF, wait: pipeLinkPair closes both?).
	// Let's check: in pipeLinkPair, closing ca1 closes the pipe. Instead, kill sc1 on client
	// while server's sc1 is still !dead.Load().
	chunk := bytes.Repeat([]byte("X"), 4096)
	if _, werr := st.Write(chunk); werr != nil {
		t.Fatalf("Write before kill: %v", werr)
	}
	// Drain ca1's write side without delivering to cb1 by killing sc1 immediately.
	killAt := time.Now()
	cli.killLink(sc1)

	readBuf := make([]byte, len(chunk))
	if _, rerr := io.ReadFull(srvSt, readBuf); rerr != nil {
		t.Fatalf("server ReadFull after half-open kill: %v", rerr)
	}
	recovery := time.Since(killAt)
	if recovery >= 100*time.Millisecond {
		t.Fatalf("half-open failover recovery took %v, want < 100ms", recovery)
	}
	t.Logf("half-open failover recovery: %v", recovery)
}
