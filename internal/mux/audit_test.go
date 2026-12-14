package mux

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/memblob"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

func TestMuxResumeAmplificationBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 2, 3, 4}, true)
	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc1, 2: sc2}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(sc1)
	st.resizeTXLocked(StreamWindowSize)
	st.txOffset = StreamWindowSize
	st.ackedOffset = 0
	st.mu.Unlock()

	// Alternate RESUME_STREAM(acked+1) across two LIVE links every 201ms.
	// Must NOT trigger 4 MiB amplification; exponential backoff + 128 KiB cap
	// + token bucket must keep total queued retransmissions strictly bounded.
	var totalRetx int
	for i := uint64(0); i < 12; i++ {
		sc := sc1
		if i%2 == 0 {
			sc = sc2
		}
		st.mu.Lock()
		st.lastMigRetx = st.lastMigRetx.Add(-205 * time.Millisecond)
		st.mu.Unlock()
		st.onResumeOn(sc, i+1) // +1 byte advance each time!
		for _, scCheck := range []*linkConn{sc1, sc2} {
			for {
				b := popQueuedBatch(scCheck)
				if len(b) == 0 {
					break
				}
				for _, f := range b {
					if f.typ == frameStreamData {
						totalRetx += f.length
					}
				}
			}
		}
	}
	// With real backoff, +1 byte does NOT reset migZeroProgCount, so after the
	// initial burst, retries quickly back off to 400ms, 800ms, 1600ms... and
	// never emit 4 MiB.
	if totalRetx >= StreamWindowSize {
		t.Fatalf("RESUME_STREAM(+1) amplified to %d bytes (>= 4 MiB)", totalRetx)
	}
}

func TestMuxSplitModeHealthyDownlinkNoFalseRepin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := newSession(ctx, [crypto.SessionIDLen]byte{8, 9, 10, 11}, false)
	srv.split = true
	srvUp := &linkConn{id: 1, role: crypto.RoleUplinkOnly, queue: newSchedQueue(), sess: srv}
	srvDown1 := &linkConn{id: 2, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: srv}
	srvDown2 := &linkConn{id: 3, role: crypto.RoleDownlinkOnly, queue: newSchedQueue(), sess: srv}
	srvSnap := map[uint32]*linkConn{1: srvUp, 2: srvDown1, 3: srvDown2}
	srv.snap.Store(&srvSnap)

	st := newStream(srv, 5, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
	st.mu.Lock()
	st.setPinLocked(srvDown1)
	st.txOffset = 16384
	st.ackedOffset = 0 // Unacked bytes in flight, but srvDown1 is completely healthy!
	st.mu.Unlock()

	st.onResumeOn(srvUp, 0)
	st.mu.Lock()
	pin := st.pinConn
	st.mu.Unlock()
	if pin != srvDown1 {
		t.Fatalf("healthy downlink was falsely re-pinned to %v", pin)
	}
}

func TestMuxDrainingRepinPreservesCloseEOF(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{4, 4, 4, 4}, true)
	sc1 := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	sc2 := &linkConn{id: 2, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc1, 2: sc2}
	s.snap.Store(&snap)

	st := newStream(s, 7, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(sc1)
	st.established = true
	st.writeClosed = true
	st.closeSent = true
	st.closeReason = CloseEOF
	st.mu.Unlock()

	// sc1 starts draining; concurrent resolveStreamSocketLocked re-pins to sc2.
	sc1.draining.Store(true)
	st.mu.Lock()
	newSC, migFrames := s.resolveStreamSocketLocked(st)
	st.mu.Unlock()

	if newSC != sc2 {
		t.Fatalf("expected re-pin to sc2, got %v", newSC)
	}
	var sawCloseEOF bool
	for _, f := range migFrames {
		if f.typ == frameCloseStream && f.inline[0] == CloseEOF {
			sawCloseEOF = true
		}
	}
	if !sawCloseEOF {
		t.Fatalf("draining re-pin lost CLOSE_STREAM(CloseEOF): %+v", migFrames)
	}
}

func TestMuxUDPFloodDoesNotStarveControlFrames(t *testing.T) {
	q := newSchedQueue()
	defer q.discardAll()

	// Flood 64 UDP_DATA frames (Lane 1).
	for i := 0; i < maxQueuedUDPFrames; i++ {
		buf := acquireUDPBuf()
		copy(buf[:7], []byte{0x01, 1, 1, 1, 1, 0, 53})
		if !q.push(qframe{typ: frameUDPData, streamID: 1, udpBuf: buf, udpLen: 500, queuedAt: monoNowNs()}) {
			t.Fatalf("UDP push %d failed", i)
		}
	}

	// Push 1 Lane 0 control frame (STREAM_ACK) AFTER the UDP flood.
	if !q.push(qframe{typ: frameStreamAck, streamID: 99, inlineLen: 8}) {
		t.Fatal("STREAM_ACK push failed under UDP flood")
	}

	// Lane 0 MUST preempt Lane 1 immediately.
	batch, wait := q.popBatch(nil)
	if wait != 0 || len(batch) != 1 || batch[0].typ != frameStreamAck {
		t.Fatalf("expected Lane 0 STREAM_ACK to preempt UDP flood, got len=%d typ=%v", len(batch), batch)
	}
}

func TestMuxUDPCloseFloodRateLimited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{3, 2, 1, 0}, false)
	s.acceptUDP = func(f *UDPFlow) { _ = f.Close() }
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	// Fill MaxUDPFlowsPerSession active flows so subsequent unknown FlowIDs hit rejection.
	for id := uint32(1); id <= MaxUDPFlowsPerSession; id++ {
		s.mu.Lock()
		s.udpFlows[id] = newUDPFlow(s, id)
		s.mu.Unlock()
	}

	nowNs := monoNowNs()
	payload := []byte{0x01, 1, 1, 1, 1, 0, 53, 'a'}
	for id := uint32(1000); id < 1500; id++ {
		s.handleUDPData(&wire.Frame{Type: frameUDPData, StreamID: id, Payload: payload}, nowNs)
	}

	var closeCount int
	for {
		b, _ := sc.queue.popBatch(nil)
		if len(b) == 0 {
			break
		}
		for _, f := range b {
			if f.typ == frameUDPClose {
				closeCount++
			}
		}
	}
	if closeCount != MaxUDPFlowsPerSession {
		t.Fatalf("UDP_CLOSE replies = %d, want rate-limited burst %d", closeCount, MaxUDPFlowsPerSession)
	}
	if sc.queue.isClosed() {
		t.Fatal("UDP_CLOSE flood closed queue")
	}
}

func TestMuxMemoryBudgetIncludesQueuesAndUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 1})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 8, 9, 10}, true)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, bulkCoalesceMax), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	// 1. schedQueue UDP buffers increase TotalRingBytes and discardAll returns to 0.
	buf := acquireUDPBuf()
	copy(buf[:7], []byte{0x01, 1, 1, 1, 1, 0, 53})
	if !sc.queue.push(qframe{typ: frameUDPData, streamID: 1, udpBuf: buf, udpLen: 100, queuedAt: monoNowNs()}) {
		t.Fatal("schedQueue UDP push failed")
	}
	if got := reg.TotalRingBytes(); got < udpBufSize {
		t.Fatalf("TotalRingBytes=%d did not include queued UDP buffer (%d)", got, udpBufSize)
	}
	sc.queue.discardAll()
	if got := reg.TotalRingBytes(); got != 0 {
		t.Fatalf("TotalRingBytes after discardAll = %d, want 0", got)
	}

	// 2. UDPFlow.rxCh buffers are accounted and released on pkt.Release().
	flow, err := s.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	flow.deliver([]byte{0x01, 1, 1, 1, 1, 0, 53, 'x'}, 7, monoNowNs())
	if got := reg.TotalRingBytes(); got != udpBufSize {
		t.Fatalf("TotalRingBytes after UDP deliver = %d, want %d", got, udpBufSize)
	}
	pkt, ok := flow.Recv(ctx)
	if !ok {
		t.Fatal("Recv failed")
	}
	pkt.Release()
	if got := reg.TotalRingBytes(); got != 0 {
		t.Fatalf("TotalRingBytes after pkt.Release = %d, want 0", got)
	}
	_ = flow.Close()

	// 3. st.pending is accounted when unpinned and released on Close.
	emptySnap := map[uint32]*linkConn{}
	s.snap.Store(&emptySnap)
	st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, []byte("pending-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if got := reg.TotalRingBytes(); got <= initialStreamRingBytes {
		t.Fatalf("TotalRingBytes=%d did not include st.pending above initialStreamRingBytes=%d", got, initialStreamRingBytes)
	}
	_ = st
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got := reg.TotalRingBytes(); got != 0 {
		t.Fatalf("TotalRingBytes after Session.Close = %d, want 0", got)
	}
}

func TestMuxAckScannerZeroIdleSpin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{2, 2, 2, 2}, true)
	s.wg.Add(2)
	go s.ackScanner()
	go s.watchdog()

	// Wait for idle sleep when 0 streams exist.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		ackSleep, watchSleep := s.IsIdleSleeping()
		if ackSleep && watchSleep {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	ackSleep, watchSleep := s.IsIdleSleeping()
	if !ackSleep || !watchSleep {
		t.Fatalf("expected both scanners idle-sleeping, got ack=%v watch=%v", ackSleep, watchSleep)
	}

	// Open an idle stream (has no unacked RX bytes): needsFastAckScan must be false!
	st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.needsFastAckScan() {
		t.Fatal("idle stream unexpectedly required fast 5ms ack scan")
	}

	// Inject unacked RX bytes -> needsFastAckScan becomes true until ACK flushes.
	st.onData(0, []byte("hello"))
	if !st.needsFastAckScan() {
		t.Fatal("stream with unacked RX did not arm fast ack scan")
	}
	deadline = time.Now().Add(250 * time.Millisecond)
	for st.needsFastAckScan() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st.needsFastAckScan() {
		t.Fatal("ackScanner did not flush delayed ACK and return to 0 Hz fast-tick")
	}
}

// blackholeLink wraps pipeLink and silently drops all inbound RecvBatch messages
// AND optionally fails Ping once blackhole is enabled.
type blackholeLink struct {
	carrier.Link
	blackholed atomic.Bool
}

func (b *blackholeLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	for {
		n, err := b.Link.RecvBatch(ctx, dst)
		if err != nil {
			return 0, err
		}
		if b.blackholed.Load() {
			continue // drop silently like a frozen/blackholed downlink
		}
		return n, nil
	}
}

func (b *blackholeLink) Ping(ctx context.Context) error {
	if b.blackholed.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func TestMuxSingleLinkDownlinkBlackholeFastRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var srvGotReq atomic.Bool
	reg := NewServerRegistry(ctx, ServerConfig{
		Accept: func(st *Stream) {
			defer func() { _ = st.Close() }()
			buf := make([]byte, 64)
			n, err := st.Read(buf)
			if err != nil {
				return
			}
			srvGotReq.Store(true)
			// Delay response slightly so client blackholes its first downlink first.
			time.Sleep(150 * time.Millisecond)
			_, _ = st.Write([]byte("PONG:" + string(buf[:n])))
		},
	})
	defer func() { _ = reg.Close() }()

	sid, _ := crypto.GenerateSessionID()
	var dialCount atomic.Int32
	var firstLink *blackholeLink

	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:             sid,
		PoolSize:              1,
		IdlePoolTimeout:       -1,
		ReplyBlackholeSilence: 250 * time.Millisecond, // fast unit-test silence threshold; default is 3.5s+3s=6.5s (< 8s)
		ScanInterval:          20 * time.Millisecond,
		Dial: func(_ context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			id := uint32(dialCount.Add(1))
			cLink, sLink := newPipeLinkPair(id, role)
			bh := &blackholeLink{Link: cLink}
			if id == 1 {
				firstLink = bh
				bh.blackholed.Store(true) // downlink 1 is blackholed!
			}
			cliS, cliO, srvS, srvO := testCryptoPair(t, crypto.CipherAES128GCM)
			if err := reg.AttachLink(sLink, srvS, srvO, &crypto.PeerInfo{
				UserName:    "default",
				SessionID:   sid,
				LinkID:      id,
				Role:        crypto.RoleFromDirection(role),
				CipherSuite: crypto.CipherAES128GCM,
			}); err != nil {
				return nil, nil, nil, 0, err
			}
			return bh, cliS, cliO, 5 * time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	if serr := cli.Start(); serr != nil {
		t.Fatal(serr)
	}

	start := time.Now()
	st, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, []byte("REQ"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(st)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ReadAll after blackhole recovery failed: %v", err)
	}
	if string(resp) != "PONG:REQ" {
		t.Fatalf("got %q, want PONG:REQ", resp)
	}
	if dialCount.Load() < 2 || !firstLink.blackholed.Load() {
		t.Fatalf("expected recovery onto link 2, dialCount=%d", dialCount.Load())
	}
	if elapsed >= 8*time.Second {
		t.Fatalf("blackhole recovery took %v >= 8s", elapsed)
	}
}

func TestPerStreamShapingBreaksTLSInTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 1, 2, 2}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	var key [crypto.KeyLen]byte
	sealer, err := crypto.NewSealerWithCipher(key[:], crypto.CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	staging := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(staging)
	envBuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(envBuf)

	// Open 50 sequential streams on the SAME link, writing a 1600-byte nested
	// TLS-like payload on the 50th stream. Every stream must get chunk splitting
	// AND [100, 1200] B per-stream early padding in SealEnvelope!
	var fiftieth *Stream
	for i := 0; i < 50; i++ {
		st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
		if err != nil {
			t.Fatal(err)
		}
		fiftieth = st
		drainEncodedQueue(sc)
	}

	nestedTLS := bytes.Repeat([]byte{0x16}, 1600)
	if _, err := fiftieth.Write(nestedTLS); err != nil {
		t.Fatal(err)
	}

	var chunkCount int
	var sawEarlyShaping bool
	for {
		batch, _ := sc.queue.popBatch(nil)
		if len(batch) == 0 {
			break
		}
		for _, f := range batch {
			if f.typ == frameStreamData {
				chunkCount++
				if f.length > 768 {
					t.Fatalf("50th stream initial chunk was NOT fragmented: len=%d", f.length)
				}
			}
		}
		n, _, _, _, _, _, _, earlyStream := encodeBatch(batch, staging[:], s)
		if !earlyStream {
			t.Fatal("50th stream first 8 KiB did not trigger earlyStream shaping flag")
		}
		env, err := crypto.SealEnvelope(sealer, staging[:n], earlyStream, crypto.DefaultMaxBatchBytes, envBuf[:])
		if err != nil {
			t.Fatal(err)
		}
		// Envelope length >= n + EnvelopeOverhead + 100 (min early pad)
		if len(env) >= n+crypto.EnvelopeOverhead+100 {
			sawEarlyShaping = true
		}
	}
	if chunkCount < 2 {
		t.Fatalf("expected 1600-byte 50th stream write fragmented into >=2 chunks, got %d", chunkCount)
	}
	if !sawEarlyShaping {
		t.Fatal("50th stream did not receive [100,1200] B random padding")
	}
}

func TestMuxOverMemBlobCarrier(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Artificial 100 ms storage latency, zero ListObjectsV2.
	store := memblob.NewStore(100 * time.Millisecond)
	tr := memblob.NewTransport(store, memblob.Config{MaxBatchBytes: memblob.DefaultMaxBatchBytes, CoalesceWindow: 40 * time.Millisecond})
	defer func() { _ = tr.Close() }()
	ln := memblob.NewListener(store, memblob.Config{MaxBatchBytes: memblob.DefaultMaxBatchBytes, CoalesceWindow: 40 * time.Millisecond})
	defer func() { _ = ln.Close() }()

	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept: func(st *Stream) {
			defer func() { _ = st.Close() }()
			_, _ = io.Copy(st, st)
		},
		AcceptUDP: func(f *UDPFlow) {
			defer func() { _ = f.Close() }()
			for {
				pkt, ok := f.Recv(ctx)
				if !ok {
					return
				}
				tgt, terr := pkt.DecodeTarget()
				if terr == nil {
					_ = f.SendTo(tgt, pkt.Payload())
				}
				pkt.Release()
			}
		},
	})
	defer func() { _ = reg.Close() }()

	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			lnk, aerr := ln.AcceptLink(ctx)
			if aerr != nil {
				return
			}
			acceptWG.Add(1)
			go func(l carrier.Link) {
				defer acceptWG.Done()
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, l, srvCtx)
				if herr != nil {
					_ = l.Close()
					return
				}
				_ = reg.AttachLink(l, sealer, opener, peer)
			}(lnk)
		}
	}()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	var linkMu sync.Mutex
	var activeLinks []*memblob.Link
	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:       sid,
		PoolSize:        1,
		IdlePoolTimeout: -1,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pub, psk[:], sid, crypto.CarrierMemBlob, crypto.CipherAES128GCM)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			linkMu.Lock()
			activeLinks = append(activeLinks, lnk.(*memblob.Link))
			linkMu.Unlock()
			return lnk, sealer, opener, rtt, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	if serr := cli.Start(); serr != nil {
		t.Fatal(serr)
	}

	// 1. FullCone UDP echo over 100ms memblob.
	udpFlow, err := cli.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	if serr := udpFlow.SendTo(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 53}, []byte("dns-over-memblob")); serr != nil {
		t.Fatal(serr)
	}
	pkt, ok := udpFlow.Recv(ctx)
	if !ok || string(pkt.Payload()) != "dns-over-memblob" {
		t.Fatalf("UDP over memblob failed: ok=%v", ok)
	}
	pkt.Release()
	_ = udpFlow.Close()

	// 2. TCP echo + mid-transfer link Break() -> zero-drop migration over memblob!
	st, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = byte(i * 17)
	}
	wantSum := sha256.Sum256(payload)

	errCh := make(chan error, 1)
	go func() {
		half := len(payload) / 2
		if _, werr := st.Write(payload[:half]); werr != nil {
			errCh <- werr
			return
		}
		// Break the active memblob link mid-transfer!
		time.Sleep(150 * time.Millisecond)
		linkMu.Lock()
		if len(activeLinks) > 0 {
			activeLinks[0].Break()
		}
		linkMu.Unlock()
		if _, werr := st.Write(payload[half:]); werr != nil {
			errCh <- werr
			return
		}
		errCh <- st.CloseWrite()
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("TCP ReadAll over memblob failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("TCP Write over memblob failed: %v", werr)
	}
	if gotSum := sha256.Sum256(got); gotSum != wantSum {
		t.Fatalf("SHA-256 mismatch over memblob migration: got %d bytes", len(got))
	}
	_ = ln.Close()
	acceptWG.Wait()
}

func TestMuxOpenStreamCloseNoDeadlock(t *testing.T) {
	for iter := 0; iter < 20; iter++ {
		ctx, cancel := context.WithCancel(context.Background())
		s := newSession(ctx, [crypto.SessionIDLen]byte{11, 22, 33, byte(iter)}, true)
		sc := &linkConn{
			id:    1,
			role:  crypto.RoleBidirectional,
			queue: newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, bulkCoalesceMax),
			sess:  s,
		}
		snap := map[uint32]*linkConn{1: sc}
		s.snap.Store(&snap)

		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
				if err == nil && st != nil {
					_ = st.Close()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Close()
		}()
		wg.Wait()
		cancel()
	}
}

func TestMuxRetainPendingControlBudgetAndDedup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 1})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{5, 6, 7, 8}, true)
	s.registry = reg
	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, []byte{1, 1, 1, 1, 1, 0, 80})
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()

	var r1, r2, r3 [16]byte
	binary.BigEndian.PutUint64(r1[:8], 100)
	binary.BigEndian.PutUint64(r2[:8], 500)
	binary.BigEndian.PutUint64(r3[:8], 200)

	var cEOF, cTarget, cReset [16]byte
	cEOF[0] = CloseEOF
	cTarget[0] = CloseTarget
	cReset[0] = CloseReset

	frames := []qframe{
		{typ: frameOpenStream, streamID: 1, openPayload: []byte{1, 1, 1, 1, 1, 0, 80}},
		{typ: frameOpenStream, streamID: 1, openPayload: []byte{1, 1, 1, 1, 1, 0, 80}},
		{typ: frameResumeStream, streamID: 1, inlineLen: 8, inline: r1},
		{typ: frameResumeStream, streamID: 1, inlineLen: 8, inline: r2},
		{typ: frameResumeStream, streamID: 1, inlineLen: 8, inline: r3},
		{typ: frameCloseStream, streamID: 1, inlineLen: 1, inline: cEOF},
		{typ: frameCloseStream, streamID: 1, inlineLen: 1, inline: cTarget},
		{typ: frameCloseStream, streamID: 1, inlineLen: 1, inline: cReset},
	}

	st.mu.Lock()
	s.retainPendingLocked(st, frames)
	if len(st.pending) != 3 {
		st.mu.Unlock()
		t.Fatalf("deduped pending len = %d, want 3", len(st.pending))
	}
	var gotResume uint64
	var gotClose byte
	for _, f := range st.pending {
		switch f.typ {
		case frameResumeStream:
			gotResume = binary.BigEndian.Uint64(f.inline[:8])
		case frameCloseStream:
			gotClose = f.inline[0]
		case wire.FrameOpenStream, wire.FrameStreamData, wire.FrameStreamAck, wire.FramePing, wire.FramePong, wire.FrameUDPData, wire.FrameUDPClose:
		}
	}
	if gotResume != 500 {
		st.mu.Unlock()
		t.Fatalf("RESUME_STREAM offset = %d, want 500", gotResume)
	}
	if gotClose != CloseReset {
		st.mu.Unlock()
		t.Fatalf("CLOSE_STREAM reason = %d, want CloseReset (%d)", gotClose, CloseReset)
	}

	// Exhaust control budget and verify RESUME_STREAM is dropped before OPEN/CLOSE.
	// Keep st.pendingCtrlBytes covering OPEN+CLOSE, then exhaust remaining global budget.
	s.retainPendingLocked(st, []qframe{
		{typ: frameOpenStream, streamID: 1, openPayload: []byte{1, 1, 1, 1, 1, 0, 80}},
		{typ: frameCloseStream, streamID: 1, inlineLen: 1, inline: cReset},
	})
	avail := reg.maxControlBytes - reg.controlRingBytes.Load()
	if avail > 0 {
		reg.addControlRingBytesForUser(nil, avail)
		defer reg.addControlRingBytesForUser(nil, -avail)
	}
	s.retainPendingLocked(st, st.pending, qframe{typ: frameResumeStream, streamID: 1, inlineLen: 8, inline: r2})
	hasOpen, hasClose, hasResume := false, false, false
	for _, f := range st.pending {
		switch f.typ {
		case frameOpenStream:
			hasOpen = true
		case frameCloseStream:
			hasClose = true
		case frameResumeStream:
			hasResume = true
		case wire.FrameStreamData, wire.FrameStreamAck, wire.FramePing, wire.FramePong, wire.FrameUDPData, wire.FrameUDPClose:
		}
	}
	st.mu.Unlock()
	if !hasOpen || !hasClose || hasResume {
		t.Fatalf("budget exhaustion priority failed: open=%v close=%v resume=%v", hasOpen, hasClose, hasResume)
	}
}

func TestMuxMigrationNoWorkClearsNeedMigrationRetx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{1, 3, 5, 7}, true)
	sc := &linkConn{
		id:    1,
		role:  crypto.RoleBidirectional,
		queue: newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, bulkCoalesceMax),
		sess:  s,
	}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, []byte{1, 1, 1, 1, 1, 0, 80})
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()

	st.mu.Lock()
	st.txOffset = 1024
	st.ackedOffset = 1024
	st.needMigrationRetx = true
	st.established = false
	st.mu.Unlock()

	st.onResumeOn(sc, 1024)

	st.mu.Lock()
	gotNeed := st.needMigrationRetx
	gotEst := st.established
	st.mu.Unlock()
	if gotNeed {
		t.Fatal("needMigrationRetx remained true after retxNoWork")
	}
	if !gotEst {
		t.Fatal("established was not set to true in onResumeOn")
	}
}

func TestMuxRetransmitRetainedInPendingDoesNotRefundTokens(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{2, 4, 6, 8}, true)
	emptySnap := map[uint32]*linkConn{}
	s.snap.Store(&emptySnap)
	s.retxMu.Lock()
	s.migRetxTokens = 4096
	s.migRetxLastNs = monoNowNs() + int64(time.Hour)
	s.retxMu.Unlock()

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, []byte{1, 1, 1, 1, 1, 0, 80})
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()

	st.mu.Lock()
	st.txOffset = 1024
	st.ackedOffset = 0
	st.mu.Unlock()

	res := st.retransmitFrom(0, 1024, true)
	if res != retxEnqueued {
		t.Fatalf("retransmitFrom = %d, want retxEnqueued", res)
	}
	s.retxMu.Lock()
	tokens := s.migRetxTokens
	s.retxMu.Unlock()
	if tokens > 3072 {
		t.Fatalf("migRetxTokens = %d, expected <= 3072 (retained frame must not refund tokens)", tokens)
	}
}

func TestMuxRetainPendingFullControlBudgetNeverLeavesDataWithoutOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 1})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{6, 7, 8, 9}, true)
	s.registry = reg
	targetAddr := []byte{0x01, 1, 1, 1, 1, 0, 80}
	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, targetAddr)
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()

	sc := &linkConn{id: 99, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	st.mu.Lock()
	st.setPinLocked(sc)
	st.mu.Unlock()

	avail := reg.maxControlBytes - reg.controlRingBytes.Load()
	if avail > 0 {
		reg.addControlRingBytesForUser(nil, avail)
		defer reg.addControlRingBytesForUser(nil, -avail)
	}

	var closeInline [16]byte
	closeInline[0] = CloseReset
	st.mu.Lock()
	s.retainPendingLocked(st, []qframe{
		{typ: frameOpenStream, streamID: st.id, openPayload: append([]byte(nil), targetAddr...)},
		{typ: frameStreamData, streamID: st.id, stream: st, offset: 0, length: 64},
		{typ: frameCloseStream, streamID: st.id, inlineLen: 1, inline: closeInline},
	})
	hasOpen, hasData, hasClose := false, false, false
	for _, f := range st.pending {
		switch f.typ {
		case frameOpenStream:
			hasOpen = true
		case frameStreamData:
			hasData = true
		case frameCloseStream:
			hasClose = true
		case frameStreamAck, frameResumeStream, framePing, framePong, frameUDPData, frameUDPClose:
		}
	}
	pin := st.pinConn
	needMig := st.unpinnedNeedMig
	closeRetry := st.closeRetryNeeded
	st.mu.Unlock()

	if hasOpen {
		t.Fatal("OPEN_STREAM unexpectedly fit an exhausted control budget")
	}
	if hasData {
		t.Fatal("DATA remained pending without OPEN_STREAM for an unestablished stream")
	}
	if hasClose {
		t.Fatal("CLOSE_STREAM unexpectedly fit an exhausted control budget")
	}
	if pin != nil || !needMig {
		t.Fatalf("stream pin state = (%v, needMig=%v), want unpinned migration pending", pin, needMig)
	}
	if !closeRetry {
		t.Fatal("dropped CLOSE_STREAM did not arm closeRetryNeeded")
	}
}

func TestMuxClientAttachRedrivesClosedStreamRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{7, 7, 7, 7}, true)
	s.mu.Lock()
	s.recordClosedStreamLocked(77, CloseReset, monoNowNs())
	ent := s.closedStreams[77]
	ent.attachRetry = true
	s.closedStreams[77] = ent
	s.mu.Unlock()

	cliLink, peerLink := newPipeLinkPair(21, carrier.DirectionBidirectional)
	defer func() { _ = cliLink.Close() }()
	defer func() { _ = peerLink.Close() }()
	cliS, cliO, _, srvO := testCryptoPair(t, crypto.CipherAES128GCM)
	if err := s.attachLinkWithRTT(cliLink, 21, crypto.RoleBidirectional, cliS, cliO, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	readCtx, readCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer readCancel()
	buf := make([]byte, crypto.DefaultMaxBatchBytes)
	n, err := peerLink.RecvBatch(readCtx, buf)
	if err != nil {
		t.Fatalf("client attach did not redrive tombstone CLOSE_STREAM: %v", err)
	}
	frames, closeNotify, err := crypto.OpenEnvelope(srvO, buf[:n], buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if closeNotify {
		t.Fatal("unexpected close_notify before tombstone CLOSE_STREAM")
	}
	f, consumed, err := wire.DecodeFrame(frames)
	if err != nil {
		t.Fatal(err)
	}
	if consumed <= 0 || f.Type != frameCloseStream || f.StreamID != 77 || len(f.Payload) != 1 || f.Payload[0] != CloseReset {
		t.Fatalf("first redriven frame = type %v stream %d payload %x, want CLOSE_STREAM reset for 77", f.Type, f.StreamID, f.Payload)
	}
}

func TestMuxReapResetTombstoneMarksAttachRetry(t *testing.T) {
	tests := []struct {
		name       string
		closeRetry bool
		liveLink   bool
		wantRetry  bool
	}{
		{name: "close retry with live link", closeRetry: true, liveLink: true, wantRetry: true},
		{name: "no eligible links", closeRetry: false, liveLink: false, wantRetry: true},
		{name: "sent close with live link", closeRetry: false, liveLink: true, wantRetry: true},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			s := newSession(ctx, [crypto.SessionIDLen]byte{8, 8, 8, byte(i)}, false)
			if tc.liveLink {
				sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
				s.mu.Lock()
				s.links[sc.id] = sc
				s.mu.Unlock()
				snap := map[uint32]*linkConn{sc.id: sc}
				s.snap.Store(&snap)
			}

			st := newStream(s, 9, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
			s.mu.Lock()
			s.streams[st.id] = st
			s.mu.Unlock()
			st.mu.Lock()
			st.writeClosed = true
			st.closeSent = true
			st.closeReason = CloseReset
			st.closeRetryNeeded = tc.closeRetry
			st.resetReapAt = time.Now().Add(-time.Second)
			st.mu.Unlock()

			s.reapStream(st)
			if s.StreamCount() != 0 {
				t.Fatal("expired reset tombstone was not reaped")
			}
			s.mu.Lock()
			ent, ok := s.closedStreams[st.id]
			s.mu.Unlock()
			if !ok {
				t.Fatal("reaped reset tombstone missing closed-stream entry")
			}
			if ent.attachRetry != tc.wantRetry {
				t.Fatalf("attachRetry = %v, want %v", ent.attachRetry, tc.wantRetry)
			}
		})
	}
}

func TestMuxCloseTargetAfterPeerEOFZeroLinkRedrives(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{9, 9, 9, 9}, true)
	defer func() { _ = s.Close() }()
	st, err := s.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.CloseWithReason(CloseTarget)
	st.onClose(CloseEOF)
	if got := s.StreamCount(); got != 1 {
		t.Fatalf("StreamCount after peer EOF with unsent CloseTarget = %d, want 1", got)
	}
	st.mu.Lock()
	closeRetry := st.closeRetryNeeded
	st.mu.Unlock()
	if !closeRetry {
		t.Fatal("zero-link CloseTarget did not arm closeRetryNeeded")
	}

	sc := &linkConn{id: 7, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{7: sc}
	s.snap.Store(&snap)
	s.redriveUnpinned()

	batch := popQueuedBatch(sc)
	sawClose := false
	for _, f := range batch {
		if f.typ == frameCloseStream && f.streamID == st.id && f.inline[0] == CloseTarget {
			sawClose = true
		}
	}
	if !sawClose {
		t.Fatalf("expected redriven CLOSE_STREAM(CloseTarget), got %+v", batch)
	}
}

func TestMuxInvalidAckOffsetsHaveNoSideEffects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{10, 10, 10, 10}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	defer func() {
		st.mu.Lock()
		st.releaseResourcesLocked()
		st.mu.Unlock()
	}()
	st.mu.Lock()
	st.txOffset = 64
	st.established = false
	st.mu.Unlock()

	_ = st.onAck(65)
	st.mu.Lock()
	estAfterAck := st.established
	st.mu.Unlock()
	if estAfterAck {
		t.Fatal("invalid STREAM_ACK offset marked stream established")
	}

	_ = st.onResumeOn(sc, 65)
	st.mu.Lock()
	estAfterResume := st.established
	pin := st.pinConn
	needMig := st.needMigrationRetx
	st.mu.Unlock()
	if estAfterResume || pin != nil || needMig {
		t.Fatalf("invalid RESUME_STREAM side effects: established=%v pin=%v needMig=%v", estAfterResume, pin, needMig)
	}
	if depth := sc.queue.depth(); depth != 0 {
		t.Fatalf("invalid RESUME_STREAM queued %d bytes", depth)
	}
}

func TestMuxRXOffsetNearUint64NoWrap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{11, 11, 11, 11}, true)
	base := uint64(math.MaxUint64) - 8

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.rxOffset = base
	st.mu.Unlock()
	st.onData(base, []byte("abcd"))
	st.mu.Lock()
	rxOff := st.rxOffset
	fifoLen := st.rxFIFOSize
	st.releaseResourcesLocked()
	st.mu.Unlock()
	if rxOff != base+4 || fifoLen != 4 {
		t.Fatalf("RX near uint64 end: rxOffset=%d fifo=%d, want rxOffset=%d fifo=4", rxOff, fifoLen, base+4)
	}

	stResize := newStream(s, 2, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	stResize.mu.Lock()
	stResize.rxOffset = base
	ringWrite(stResize.rxRing, base, []byte("abc"))
	stResize.rxBitSetAndCountNew(base, 3)
	stResize.resizeRXLocked(len(stResize.rxRing) * 2)
	preserved := stResize.rxBitTest(base) && stResize.rxBitTest(base+1) && stResize.rxBitTest(base+2)
	stResize.releaseResourcesLocked()
	stResize.mu.Unlock()
	if !preserved {
		t.Fatal("resizeRXLocked dropped RX bits near uint64 end")
	}
}

func TestDecodeTargetRejectsIPv4MappedIPv6(t *testing.T) {
	mapped := []byte{
		0x04,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
		0, 80,
	}
	if _, _, err := DecodeTarget(mapped); err == nil {
		t.Fatal("DecodeTarget accepted IPv4-mapped IPv6 target")
	}
	if _, err := EncodeTarget(Target{AddrType: 0x04, Host: "::ffff:127.0.0.1", Port: 80}); err == nil {
		t.Fatal("EncodeTarget accepted IPv4-mapped IPv6 target")
	}

	valid, err := EncodeTarget(Target{AddrType: 0x04, Host: "2001:db8::1", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	decoded, consumed, err := DecodeTarget(valid)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != len(valid) || decoded.Host != "2001:db8::1" || decoded.Port != 443 {
		t.Fatalf("IPv6 round trip = %+v consumed %d, want host 2001:db8::1 port 443 consumed %d", decoded, consumed, len(valid))
	}
	roundTrip, err := EncodeTarget(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(roundTrip, valid) {
		t.Fatalf("IPv6 EncodeTarget(DecodeTarget()) = %x, want %x", roundTrip, valid)
	}
}

func TestWireCryptoEnvelopeConstantMatch(t *testing.T) {
	if wire.MaxPackedFramesLen != crypto.DefaultMaxFramesPerEnvelope {
		t.Fatalf("wire.MaxPackedFramesLen (%d) != crypto.DefaultMaxFramesPerEnvelope (%d)",
			wire.MaxPackedFramesLen, crypto.DefaultMaxFramesPerEnvelope)
	}
}

func TestServerRegistryAttachLinkFailureDoesNotCountConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		MaxSocketsPerSession: 1,
	})
	defer func() { _ = reg.Close() }()

	sid := [crypto.SessionIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	_, _, srvSealer1, srvOpener1 := testCryptoPair(t, crypto.CipherAES128GCM)
	lnk1, peer1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = peer1.Close() }()

	if err := reg.AttachLink(lnk1, srvSealer1, srvOpener1, &crypto.PeerInfo{
		UserName:  "alice",
		SessionID: sid,
		LinkID:    1,
		Role:      crypto.RoleBidirectional,
	}); err != nil {
		t.Fatalf("first AttachLink failed: %v", err)
	}

	_, _, srvSealer2, srvOpener2 := testCryptoPair(t, crypto.CipherAES128GCM)
	lnk2, peer2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	defer func() { _ = peer2.Close() }()

	err := reg.AttachLink(lnk2, srvSealer2, srvOpener2, &crypto.PeerInfo{
		UserName:  "alice",
		SessionID: sid,
		LinkID:    2,
		Role:      crypto.RoleBidirectional,
	})
	if !errors.Is(err, ErrTooManySockets) {
		t.Fatalf("second AttachLink error = %v, want ErrTooManySockets", err)
	}

	snap := reg.Stats()
	var aliceConns int64 = -1
	for _, u := range snap.Users {
		if u.Name == "alice" {
			aliceConns = u.TotalConnections
			break
		}
	}
	if aliceConns != 1 {
		t.Fatalf("TotalConnections = %d, want 1", aliceConns)
	}
}

type blockingCapsLink struct {
	carrier.Link
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingCapsLink) Capabilities() carrier.Capabilities {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.Link.Capabilities()
}

func TestServerRegistryConcurrentAttachRollbackKeepsLiveSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		MaxSocketsPerSession: 1,
	})
	defer func() { _ = reg.Close() }()

	sid := [crypto.SessionIDLen]byte{9, 8, 7, 6, 5, 4, 3, 2}
	_, _, srvSealer1, srvOpener1 := testCryptoPair(t, crypto.CipherAES128GCM)
	raw1, peer1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = peer1.Close() }()
	lnk1 := &blockingCapsLink{
		Link:    raw1,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- reg.AttachLink(lnk1, srvSealer1, srvOpener1, &crypto.PeerInfo{
			UserName:  "bob",
			SessionID: sid,
			LinkID:    1,
			Role:      crypto.RoleBidirectional,
		})
	}()

	<-lnk1.entered

	_, _, srvSealer2, srvOpener2 := testCryptoPair(t, crypto.CipherAES128GCM)
	lnk2, peer2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	defer func() { _ = peer2.Close() }()
	if err := reg.AttachLink(lnk2, srvSealer2, srvOpener2, &crypto.PeerInfo{
		UserName:  "bob",
		SessionID: sid,
		LinkID:    2,
		Role:      crypto.RoleBidirectional,
	}); err != nil {
		close(lnk1.release)
		t.Fatalf("concurrent AttachLink failed: %v", err)
	}

	close(lnk1.release)
	if err := <-errCh; !errors.Is(err, ErrTooManySockets) {
		t.Fatalf("first AttachLink error = %v, want ErrTooManySockets", err)
	}

	if got := reg.SessionCount(); got != 1 {
		t.Fatalf("SessionCount = %d, want 1 (live session was killed by rollback)", got)
	}
	if got := reg.ActiveSockets(); got != 1 {
		t.Fatalf("ActiveSockets = %d, want 1", got)
	}
}

func TestMuxCleanSessionCloseTearsDownServerImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept: func(st *Stream) {
			defer func() { _ = st.Close() }()
			_, _ = io.Copy(st, st)
		},
		AcceptUDP: func(f *UDPFlow) {
			defer func() { _ = f.Close() }()
			for {
				pkt, ok := f.Recv(ctx)
				if !ok {
					return
				}
				tgt, err := pkt.DecodeTarget()
				if err == nil {
					_ = f.SendTo(tgt, pkt.Payload())
				}
				pkt.Release()
			}
		},
	})
	defer func() { _ = reg.Close() }()

	// Warm up runtime and record baseline goroutines.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	const cycles = 100
	const numTCP = 10
	const numUDP = 5
	udpTarget := Target{AddrType: 0x01, Host: "1.1.1.1", Port: 53}
	tcpTarget := Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}
	tcpPayload := bytes.Repeat([]byte("xwall-soak-tcp"), 16)
	udpPayload := []byte("xwall-soak-udp")

	for c := 0; c < cycles; c++ {
		var sid [crypto.SessionIDLen]byte
		binary.BigEndian.PutUint64(sid[:], uint64(c+1))

		cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES128GCM)
		cliLink, srvLink := newPipeLinkPair(uint32(c+1), carrier.DirectionBidirectional)

		if err := reg.AttachLink(srvLink, srvSealer, srvOpener, &crypto.PeerInfo{
			UserName:  "soak",
			SessionID: sid,
			LinkID:    uint32(c + 1),
			Role:      crypto.RoleBidirectional,
		}); err != nil {
			t.Fatalf("cycle %d AttachLink: %v", c, err)
		}

		cliSess, err := NewClientSession(ctx, ClientConfig{
			SessionID:       sid,
			PoolSize:        1,
			IdlePoolTimeout: -1,
			Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
				return cliLink, cliSealer, cliOpener, time.Millisecond, nil
			},
		})
		if err != nil {
			t.Fatalf("cycle %d NewClientSession: %v", c, err)
		}
		if err := cliSess.Start(); err != nil {
			t.Fatalf("cycle %d Start: %v", c, err)
		}

		var wg sync.WaitGroup
		for i := 0; i < numTCP; i++ {
			st, oerr := cliSess.OpenStream(tcpTarget, nil)
			if oerr != nil {
				t.Fatalf("cycle %d OpenStream %d: %v", c, i, oerr)
			}
			wg.Add(1)
			go func(s *Stream) {
				defer wg.Done()
				_, _ = s.Write(tcpPayload)
				buf := make([]byte, len(tcpPayload))
				_, _ = io.ReadFull(s, buf)
			}(st)
		}
		for i := 0; i < numUDP; i++ {
			uf, uerr := cliSess.OpenUDPFlow()
			if uerr != nil {
				t.Fatalf("cycle %d OpenUDPFlow %d: %v", c, i, uerr)
			}
			wg.Add(1)
			go func(f *UDPFlow) {
				defer wg.Done()
				_ = f.SendTo(udpTarget, udpPayload)
				if pkt, ok := f.Recv(ctx); ok {
					pkt.Release()
				}
			}(uf)
		}
		wg.Wait()

		if err := cliSess.Close(); err != nil {
			t.Fatalf("cycle %d cliSess.Close: %v", c, err)
		}
	}

	runtime.GC()
	teardownDeadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(teardownDeadline) {
		if reg.TotalRingBytes() == 0 && reg.SessionCount() == 0 && reg.ActiveStreams() == 0 && reg.ActiveUDPFlows() == 0 && reg.ActiveSockets() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if got := reg.TotalRingBytes(); got != 0 {
		t.Fatalf("TotalRingBytes = %d, want 0", got)
	}
	if got := reg.controlRingBytes.Load(); got != 0 {
		t.Fatalf("controlRingBytes = %d, want 0", got)
	}
	if got := reg.ActiveSockets(); got != 0 {
		t.Fatalf("ActiveSockets = %d, want 0", got)
	}
	if got := reg.ActiveStreams(); got != 0 {
		t.Fatalf("ActiveStreams = %d, want 0", got)
	}
	if got := reg.ActiveUDPFlows(); got != 0 {
		t.Fatalf("ActiveUDPFlows = %d, want 0", got)
	}
	if got := reg.SessionCount(); got != 0 {
		t.Fatalf("SessionCount = %d, want 0", got)
	}
	nowGoroutines := runtime.NumGoroutine()
	growth := nowGoroutines - baseGoroutines
	if growth > 2 {
		t.Fatalf("goroutine growth = %d (base=%d now=%d), want <= 2", growth, baseGoroutines, nowGoroutines)
	}
	t.Logf("100-cycle soak: TotalRingBytes=%d controlRingBytes=%d ActiveSockets=%d ActiveStreams=%d ActiveUDPFlows=%d SessionCount=%d goroutines=%d->%d (growth=%d)",
		reg.TotalRingBytes(), reg.controlRingBytes.Load(), reg.ActiveSockets(), reg.ActiveStreams(), reg.ActiveUDPFlows(), reg.SessionCount(), baseGoroutines, nowGoroutines, growth)
}

func TestMuxCloseLocalPreservesAckedPayloadOnTalkativePeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvCh := make(chan *Stream, 1)
	reg := NewServerRegistry(ctx, ServerConfig{
		Accept: func(st *Stream) {
			srvCh <- st
		},
	})
	defer func() { _ = reg.Close() }()

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x42
	cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES256GCM)
	cliLink, srvLink := newPipeLinkPair(1, carrier.DirectionBidirectional)

	if err := reg.AttachLink(srvLink, srvSealer, srvOpener, &crypto.PeerInfo{
		UserName:  "alice",
		SessionID: sid,
		LinkID:    1,
		Role:      crypto.RoleBidirectional,
	}); err != nil {
		t.Fatalf("AttachLink: %v", err)
	}

	cliSess, err := NewClientSession(ctx, ClientConfig{
		SessionID:       sid,
		PoolSize:        1,
		IdlePoolTimeout: -1,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return cliLink, cliSealer, cliOpener, time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	if serr := cliSess.Start(); serr != nil {
		t.Fatalf("Start: %v", serr)
	}
	defer func() { _ = cliSess.Close() }()

	cliStream, err := cliSess.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	const payloadLen = 65536
	payload := bytes.Repeat([]byte{0x5a}, payloadLen)
	if n, werr := cliStream.Write(payload); werr != nil || n != payloadLen {
		t.Fatalf("cliStream.Write: n=%d err=%v", n, werr)
	}

	// Wait until all 65536 bytes are ACKed by the server.
	deadline := time.Now().Add(3 * time.Second)
	for {
		cliStream.mu.Lock()
		acked := cliStream.ackedOffset
		cliStream.mu.Unlock()
		if acked == payloadLen {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for ackedOffset == %d (got %d)", payloadLen, acked)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Client closes locally before reading any server response.
	cliStream.CloseLocal()

	var srvStream *Stream
	select {
	case srvStream = <-srvCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server stream")
	}

	// Talkative server writes 1 byte back BEFORE reading the 64 KiB payload.
	if _, werr := srvStream.Write([]byte{0x01}); werr != nil {
		t.Fatalf("srvStream.Write(1 byte): %v", werr)
	}
	time.Sleep(50 * time.Millisecond)

	// Server must still be able to read all 65536 ACKed bytes without ErrStreamReset.
	got := make([]byte, payloadLen)
	n, err := io.ReadFull(srvStream, got)
	if err != nil {
		t.Fatalf("io.ReadFull(srvStream): n=%d err=%v", n, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
	// Next read should return io.EOF since client sent clean CloseEOF.
	var one [1]byte
	if rn, rerr := srvStream.Read(one[:]); !errors.Is(rerr, io.EOF) || rn != 0 {
		t.Fatalf("post-payload Read: n=%d err=%v, want 0, io.EOF", rn, rerr)
	}

	// Advance client half-close reap TTL and trigger stallScanTick.
	cliStream.mu.Lock()
	cliStream.eofDoneAt = time.Now().Add(-eofHalfCloseReapTTL - 100*time.Millisecond)
	cliStream.mu.Unlock()
	cliStream.stallScanTick(time.Now(), 100*time.Millisecond)

	// Server write after TTL reset must fail and stream must eventually reap.
	writeDeadline := time.Now().Add(3 * time.Second)
	for {
		_, werr := srvStream.Write([]byte{0x02})
		if werr != nil {
			if !errors.Is(werr, ErrStreamReset) && !errors.Is(werr, ErrStreamClosed) {
				t.Fatalf("unexpected srvStream.Write error after TTL: %v", werr)
			}
			break
		}
		if time.Now().After(writeDeadline) {
			t.Fatal("timed out waiting for srvStream.Write to fail after CloseLocal TTL")
		}
		time.Sleep(10 * time.Millisecond)
	}
	srvStream.CloseLocal()

	reapDeadline := time.Now().Add(3 * time.Second)
	for reg.ActiveStreams() != 0 {
		if time.Now().After(reapDeadline) {
			t.Fatalf("timed out waiting for ActiveStreams == 0 (got %d)", reg.ActiveStreams())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMuxCloseLocal100StreamMixedStormNoDataLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const (
		totalStreams = 100
		silentCount  = 50
		cliPayloadSz = 64 << 10
		srvReplySz   = 16 << 10
	)

	var (
		srvDoneWg sync.WaitGroup
		errCh     = make(chan error, totalStreams*4)
	)
	srvDoneWg.Add(totalStreams)

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept: func(st *Stream) {
			idx := int(st.Target.Port - 8000)
			go func(streamIdx int, s *Stream) {
				defer srvDoneWg.Done()
				if streamIdx >= silentCount {
					reply := bytes.Repeat([]byte{byte(streamIdx)}, srvReplySz)
					if _, werr := s.Write(reply); werr != nil {
						_ = werr
					}
				}
				got := make([]byte, cliPayloadSz)
				n, rerr := io.ReadFull(s, got)
				if rerr != nil {
					errCh <- fmt.Errorf("stream %d ReadFull(n=%d): %w", streamIdx, n, rerr)
					s.CloseLocal()
					return
				}
				wantByte := byte(streamIdx + 1)
				for j, b := range got {
					if b != wantByte {
						errCh <- fmt.Errorf("stream %d byte[%d]=%d, want %d", streamIdx, j, b, wantByte)
						break
					}
				}
				var one [1]byte
				if rn, eofErr := s.Read(one[:]); !errors.Is(eofErr, io.EOF) || rn != 0 {
					errCh <- fmt.Errorf("stream %d post-payload Read=(%d, %w), want (0, io.EOF)", streamIdx, rn, eofErr)
				}
				s.CloseLocal()
			}(idx, st)
		},
	})
	defer func() { _ = reg.Close() }()

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x43
	cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES256GCM)
	cliLink, srvLink := newPipeLinkPair(1, carrier.DirectionBidirectional)

	if err := reg.AttachLink(srvLink, srvSealer, srvOpener, &crypto.PeerInfo{
		UserName:  "alice",
		SessionID: sid,
		LinkID:    1,
		Role:      crypto.RoleBidirectional,
	}); err != nil {
		t.Fatalf("AttachLink: %v", err)
	}

	cliSess, err := NewClientSession(ctx, ClientConfig{
		SessionID:       sid,
		PoolSize:        1,
		IdlePoolTimeout: -1,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return cliLink, cliSealer, cliOpener, time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClientSession: %v", err)
	}
	if serr := cliSess.Start(); serr != nil {
		t.Fatalf("Start: %v", serr)
	}
	defer func() { _ = cliSess.Close() }()

	var cliWg sync.WaitGroup
	cliWg.Add(totalStreams)
	for i := 0; i < totalStreams; i++ {
		go func(idx int) {
			defer cliWg.Done()
			st, oerr := cliSess.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: uint16(8000 + idx)}, nil)
			if oerr != nil {
				errCh <- fmt.Errorf("OpenStream %d: %w", idx, oerr)
				return
			}
			payload := bytes.Repeat([]byte{byte(idx + 1)}, cliPayloadSz)
			if n, werr := st.Write(payload); werr != nil || n != cliPayloadSz {
				errCh <- fmt.Errorf("Write %d: n=%d err=%w", idx, n, werr)
				st.CloseLocal()
				return
			}
			st.CloseLocal()
		}(i)
	}
	cliWg.Wait()
	srvDoneWg.Wait()

	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	reapDeadline := time.Now().Add(eofHalfCloseReapTTL + 3*time.Second)
	for reg.ActiveStreams() != 0 || reg.TotalRingBytes() != 0 {
		if time.Now().After(reapDeadline) {
			t.Fatalf("timed out waiting for cleanup: ActiveStreams=%d TotalRingBytes=%d", reg.ActiveStreams(), reg.TotalRingBytes())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type stubNativePingLink struct {
	carrier.Link
	pingCalls atomic.Int32
	pingErr   atomic.Value // stores error
	dropRecv  atomic.Bool
}

func (l *stubNativePingLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	for {
		n, err := l.Link.RecvBatch(ctx, dst)
		if err != nil {
			return 0, err
		}
		if l.dropRecv.Load() {
			continue
		}
		return n, nil
	}
}

func (l *stubNativePingLink) Ping(ctx context.Context) error {
	l.pingCalls.Add(1)
	if v := l.pingErr.Load(); v != nil {
		if err, ok := v.(error); ok && err != nil {
			return err
		}
	}
	return nil
}

func TestMuxWatchdogNativePingRaceDoesNotKillHealthyLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x51
	cliSealer, cliOpener, _, _ := testCryptoPair(t, crypto.CipherAES256GCM)
	cPipe, sPipe := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = sPipe.Close() }()
	nLink := &stubNativePingLink{Link: cPipe}

	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:             sid,
		PoolSize:              1,
		IdlePoolTimeout:       -1,
		ScanInterval:          10 * time.Millisecond,
		FrozenSocketSilence:   200 * time.Millisecond,
		ReplyBlackholeSilence: 100 * time.Millisecond,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nLink, cliSealer, cliOpener, 5 * time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cli.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = cli.Close() }()

	sc := (*cli.snap.Load())[1]
	if sc == nil {
		t.Fatal("missing attached link")
	}

	// Simulate the race window where nativePinging is still true while
	// replyProbeSentNs is 0 and suspectFrozen is armed with stale lastRecvNs.
	sc.lastRecvNs.Store(monoNowNs() - int64(2*time.Second))
	sc.nativePinging.Store(true)
	sc.suspectFrozen.Store(true)
	cli.wakeWatch()

	// Wait long enough for watchdog to attempt probeLinkNativeOrPing while
	// nativePinging is true, then release nativePinging.
	time.Sleep(40 * time.Millisecond)
	sc.nativePinging.Store(false)

	// Wait past probeTimeout (200ms). Without rollback of replyProbeSentNs,
	// watchdog will have left replyProbeSentNs armed without sending a ping
	// and killed the healthy link.
	time.Sleep(320 * time.Millisecond)
	if sc.dead.Load() {
		t.Fatal("healthy link was killed due to replyProbeSentNs vs nativePinging race")
	}
	if nLink.pingCalls.Load() == 0 {
		t.Fatal("expected native Ping to run once nativePinging cleared")
	}
}

func TestMuxWatchdogHopByHopPingEscalatesToE2EMuxPing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x52
	cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES256GCM)
	cPipe, sPipe := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = sPipe.Close() }()
	nLink := &stubNativePingLink{Link: cPipe}

	var sawE2EPing atomic.Bool
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, crypto.DefaultMaxBatchBytes)
		envBuf := make([]byte, crypto.DefaultMaxBatchBytes)
		acked := false
		for {
			n, err := sPipe.RecvBatch(ctx, buf)
			if err != nil {
				return
			}
			frames, _, oerr := crypto.OpenEnvelope(srvOpener, buf[:n], buf[:n])
			if oerr != nil {
				return
			}
			for len(frames) > 0 {
				f, consumed, derr := wire.DecodeFrame(frames)
				if derr != nil {
					return
				}
				frames = frames[consumed:]
				if f.Type == frameStreamData && !acked {
					acked = true
					// ACK the request so firstUnackedWriteNs clears and only
					// awaitingReply triggers the reply-blackhole probe path.
					var ackFrame [wire.FrameHeaderLen + 8]byte
					ackFrame[0] = byte(frameStreamAck)
					binary.BigEndian.PutUint32(ackFrame[1:5], f.StreamID)
					binary.BigEndian.PutUint16(ackFrame[5:7], 8)
					binary.BigEndian.PutUint64(ackFrame[7:15], uint64(len(f.Payload)-8))
					env, serr := crypto.SealEnvelope(srvSealer, ackFrame[:], false, crypto.DefaultMaxBatchBytes, envBuf)
					if serr == nil {
						_ = sPipe.SendBatch(ctx, env)
					}
				}
				if f.Type == framePing {
					sawE2EPing.Store(true)
				}
			}
		}
	}()

	var dialed atomic.Int32
	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:             sid,
		PoolSize:              1,
		IdlePoolTimeout:       -1,
		ScanInterval:          15 * time.Millisecond,
		FrozenSocketSilence:   250 * time.Millisecond,
		ReplyBlackholeSilence: 120 * time.Millisecond,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			if dialed.Add(1) == 1 {
				return nLink, cliSealer, cliOpener, 5 * time.Millisecond, nil
			}
			<-dctx.Done()
			return nil, nil, nil, 0, dctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cli.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = cli.Close() }()

	sc := (*cli.snap.Load())[1]
	if sc == nil {
		t.Fatal("missing attached link")
	}

	// Open a stream and send a request so awaitingReply is armed.
	st, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, []byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.CloseLocal()

	// Wait until the ACK is received (so firstUnackedWriteNs == 0), then blackhole E2E RX.
	ackWait := time.Now().Add(time.Second)
	for time.Now().Before(ackWait) {
		st.mu.Lock()
		acked := st.ackedOffset
		st.mu.Unlock()
		if acked > 0 && sc.firstUnackedWriteNs.Load() == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if sc.firstUnackedWriteNs.Load() != 0 {
		t.Fatalf("did not reach post-ACK state: firstUnacked=%d", sc.firstUnackedWriteNs.Load())
	}
	// Simulate CDN/Nginx alive (Ping() returns nil) while CDN -> xwall
	// is blackholed (no further E2E envelopes arrive on RecvBatch).
	nLink.dropRecv.Store(true)
	postAckRecv := sc.lastRecvNs.Load()

	// Expect:
	// 1. First probe uses hop-by-hop native Ping (succeeds, does NOT advance lastRecvNs).
	// 2. Second probe escalates to E2E mux FramePing (Lane 0).
	// 3. Because E2E FramePong never arrives, watchdog kills the blackholed link within < 2s.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sc.dead.Load() && sawE2EPing.Load() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if nLink.pingCalls.Load() != 1 {
		t.Fatalf("native hop-by-hop Ping calls = %d, want exactly 1 before escalating to E2E mux Ping", nLink.pingCalls.Load())
	}
	if sc.lastRecvNs.Load() != postAckRecv {
		t.Fatalf("hop-by-hop Ping falsified E2E lastRecvNs: got %d, want %d", sc.lastRecvNs.Load(), postAckRecv)
	}
	if !sawE2EPing.Load() {
		t.Fatal("watchdog did not escalate to E2E mux FramePing after hop-by-hop Ping")
	}
	if !sc.dead.Load() {
		t.Fatal("watchdog did not kill blackholed link after E2E mux FramePing timed out")
	}
	_ = sPipe.Close()
	<-srvDone
}

func TestMuxStressAbruptKillBrokenLinkAndCloseLocalCleanup(t *testing.T) {
	runSoak := func(t *testing.T, killAllLinks bool, zeroGrace time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		reg := NewServerRegistry(ctx, ServerConfig{
			IdleTimeout:  30 * time.Second,
			ZeroGrace:    zeroGrace,
			ScanInterval: 20 * time.Millisecond,
			Accept: func(st *Stream) {
				defer st.CloseLocal()
				buf := make([]byte, 1024)
				for {
					n, err := st.Read(buf)
					if n > 0 {
						_, _ = st.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			},
		})
		defer func() { _ = reg.Close() }()

		// Warm up runtime and establish goroutine baseline.
		runtime.GC()
		time.Sleep(30 * time.Millisecond)
		baseGoroutines := runtime.NumGoroutine()

		const (
			cycles        = 100
			silentCount   = 5
			talkativeCnt  = 5
			talkPayloadSz = 1024
		)
		payload := bytes.Repeat([]byte{0x5A}, talkPayloadSz)

		for c := 0; c < cycles; c++ {
			var sid [crypto.SessionIDLen]byte
			binary.BigEndian.PutUint64(sid[:], uint64(c+1))
			var nextID atomic.Uint32

			cli, err := NewClientSession(ctx, ClientConfig{
				SessionID:             sid,
				PoolSize:              2,
				IdlePoolTimeout:       -1,
				PoolDialStagger:       time.Millisecond,
				ScanInterval:          20 * time.Millisecond,
				ReplyBlackholeSilence: 200 * time.Millisecond,
				Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
					id := nextID.Add(1)
					cPipe, sPipe := newPipeLinkPair(id, role)
					nLink := &stubNativePingLink{Link: cPipe}
					cliS, cliO, srvS, srvO := testCryptoPair(t, crypto.CipherAES256GCM)
					if aerr := reg.AttachLink(sPipe, srvS, srvO, &crypto.PeerInfo{
						UserName:    "default",
						SessionID:   sid,
						LinkID:      id,
						Role:        crypto.RoleFromDirection(role),
						CipherSuite: crypto.CipherAES256GCM,
					}); aerr != nil {
						_ = cPipe.Close()
						_ = sPipe.Close()
						return nil, nil, nil, 0, aerr
					}
					return nLink, cliS, cliO, 2 * time.Millisecond, nil
				},
			})
			if err != nil {
				t.Fatalf("cycle %d NewClientSession: %v", c, err)
			}
			if err := cli.Start(); err != nil {
				t.Fatalf("cycle %d Start: %v", c, err)
			}
			// Wait briefly for 2nd link to attach so pool has 2 links.
			poolWait := time.Now().Add(200 * time.Millisecond)
			for cli.LiveSocketCount() < 2 && time.Now().Before(poolWait) {
				time.Sleep(2 * time.Millisecond)
			}

			streams := make([]*Stream, 0, silentCount+talkativeCnt)
			for i := 0; i < silentCount; i++ {
				st, oerr := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: uint16(10000 + i)}, nil)
				if oerr == nil {
					streams = append(streams, st)
				}
			}
			for i := 0; i < talkativeCnt; i++ {
				st, oerr := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: uint16(20000 + i)}, payload)
				if oerr == nil {
					streams = append(streams, st)
				}
			}

			// Abruptly kill one link (or all links) while setting suspectFrozen on remaining.
			snap := *cli.snap.Load()
			killedOne := false
			for _, sc := range snap {
				if killAllLinks || !killedOne {
					cli.killBrokenLink(sc)
					killedOne = true
				} else {
					sc.suspectFrozen.Store(true)
					cli.wakeWatch()
				}
			}

			for _, st := range streams {
				st.CloseLocal()
			}
			_ = cli.Close()
		}

		// Wait for server sessions/streams to drain.
		waitDur := 2 * time.Second
		if killAllLinks {
			waitDur = 3 * time.Second
		}
		deadline := time.Now().Add(waitDur)
		for time.Now().Before(deadline) {
			if reg.SessionCount() == 0 && reg.ActiveStreams() == 0 &&
				reg.ActiveUDPFlows() == 0 && reg.TotalRingBytes() == 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if reg.SessionCount() != 0 || reg.ActiveStreams() != 0 ||
			reg.ActiveUDPFlows() != 0 || reg.TotalRingBytes() != 0 {
			t.Fatalf("server leak after %d cycles (killAll=%v): SessionCount=%d ActiveStreams=%d ActiveUDPFlows=%d TotalRingBytes=%d goroutines=+%d",
				cycles, killAllLinks, reg.SessionCount(), reg.ActiveStreams(), reg.ActiveUDPFlows(), reg.TotalRingBytes(), runtime.NumGoroutine()-baseGoroutines)
		}

		// Allow exiting goroutines to settle and verify bounded goroutine growth <= 2.
		gDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(gDeadline) {
			runtime.GC()
			if runtime.NumGoroutine()-baseGoroutines <= 2 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if growth := runtime.NumGoroutine() - baseGoroutines; growth > 2 {
			t.Fatalf("goroutine growth after %d cycles (killAll=%v): +%d (base=%d, now=%d), want <= 2",
				cycles, killAllLinks, growth, baseGoroutines, runtime.NumGoroutine())
		}
	}

	t.Run("GracefulSessionCloseAfterKillBrokenLink", func(t *testing.T) {
		runSoak(t, false, 30*time.Second)
	})
	t.Run("AbruptAllLinksKilledZeroGraceReap", func(t *testing.T) {
		runSoak(t, true, 200*time.Millisecond)
	})
}

func TestMuxCloseEOFDropRetriesUntilDelivered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create a session with an exhausted control budget and no live links so
	// enqueueClose(CloseEOF) returns false (enqDropped).
	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 1})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{0x61}, true)
	s.registry = reg

	st := newStream(s, 42, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[st.id] = st
	s.mu.Unlock()

	// Peer has already sent clean EOF, so if CloseEOF were falsely marked
	// closeSent=true on enqDropped, the stream would be reaped immediately
	// without ever delivering CloseEOF to the peer.
	st.onClose(CloseEOF)

	// Exhaust control ring bytes so appendPendingLocked for CloseEOF fails.
	exhaust := reg.maxControlBytes
	reg.controlRingBytes.Store(exhaust)

	st.CloseLocal()

	// Stream MUST NOT be reaped while CloseEOF has not been enqueued!
	if s.StreamCount() != 1 {
		t.Fatalf("stream was prematurely reaped despite dropped CloseEOF (StreamCount=%d)", s.StreamCount())
	}
	st.mu.Lock()
	if st.closeSent {
		st.mu.Unlock()
		t.Fatal("closeSent was left true after enqueueClose(CloseEOF) dropped")
	}
	st.mu.Unlock()

	// Restore control budget and attach a live link; redriveUnpinned/stallScanTick
	// must deliver CloseEOF and reap the stream.
	reg.controlRingBytes.Store(0)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueueWithLink(nil, s, maxDefaultBatchPayload, bulkCoalesceMax), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st.stallScanTick(time.Now(), 100*time.Millisecond)
	if st.isTerminated() {
		s.reapStream(st)
	}

	var sawCloseEOF bool
	for {
		b := popQueuedBatch(sc)
		if len(b) == 0 {
			break
		}
		for _, f := range b {
			if f.typ == frameCloseStream && f.inlineLen > 0 && f.inline[0] == CloseEOF {
				sawCloseEOF = true
			}
		}
	}
	if !sawCloseEOF {
		t.Fatal("CloseEOF was not retried and delivered after control budget recovered")
	}
	if s.StreamCount() != 0 {
		t.Fatalf("stream was not reaped after CloseEOF delivery (StreamCount=%d)", s.StreamCount())
	}
}

func TestMuxCloseLocalSlow1ByteACKRespectsAbsoluteCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(ctx, [crypto.SessionIDLen]byte{0x62}, true)
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 77, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	s.mu.Lock()
	s.streams[st.id] = st
	s.mu.Unlock()

	st.mu.Lock()
	st.setPinLocked(sc)
	st.txOffset = 1024 * 1024
	st.ackedOffset = 0
	st.mu.Unlock()

	st.CloseLocal()

	// Simulate an attacker sending +1 byte ACK right now (which refreshes
	// closeLastAckAt to now), while closeLocalAt is already past 60s.
	st.onAck(1)
	st.mu.Lock()
	st.closeLocalAt = time.Now().Add(-61 * time.Second)
	st.mu.Unlock()

	st.stallScanTick(time.Now(), 100*time.Millisecond)

	st.mu.Lock()
	reason := st.closeReason
	txReleased := st.txRing == nil
	st.mu.Unlock()
	if reason != CloseReset || !txReleased {
		t.Fatalf("slow 1-byte ACK bypassed absolute close cap: closeReason=%d txReleased=%v, want CloseReset/true", reason, txReleased)
	}
}

func TestMuxAES128GCMProactiveRecordLimitRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x71
	var dialCount atomic.Int32
	rotated := make(chan uint32, 4)

	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:       sid,
		PoolSize:        1,
		IdlePoolTimeout: -1,
		Drain: DrainConfig{
			MaxAge:       time.Hour,
			MaxBytes:     1 << 30,
			Grace:        20 * time.Millisecond,
			ScanInterval: 20 * time.Millisecond,
		},
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			id := uint32(dialCount.Add(1))
			cPipe, sPipe := newPipeLinkPair(id, role)
			go func() {
				<-dctx.Done()
				_ = sPipe.Close()
			}()
			cliS, cliO, _, _ := testCryptoPair(t, crypto.CipherAES128GCM)
			if id == 1 {
				cliS.SetMaxRecordsForTest(16)
			}
			select {
			case rotated <- id:
			default:
			}
			return cPipe, cliS, cliO, time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cli.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = cli.Close() }()

	// Consume initial link dial (id=1).
	<-rotated

	// Advance link 1's AES-128-GCM sealer to 7/8 of its record limit (14 of 16)
	// without hitting age/byte thresholds or ErrRecordLimitReached.
	sc1 := (*cli.snap.Load())[1]
	if sc1 == nil {
		t.Fatal("missing initial link 1")
	}
	envBuf := make([]byte, crypto.DefaultMaxBatchBytes)
	for sc1.sealer.Seq() < 14 {
		if _, serr := crypto.SealEnvelope(sc1.sealer, []byte("x"), false, crypto.DefaultMaxBatchBytes, envBuf); serr != nil {
			t.Fatalf("SealEnvelope: %v", serr)
		}
	}

	// Trigger drainScan; link 1 MUST proactively rotate to link 2 before hitting limit 16.
	cli.drainScan()

	select {
	case id := <-rotated:
		if id != 2 {
			t.Fatalf("unexpected rotated link id=%d, want 2", id)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("AES-128-GCM link at 7/8 of record limit did not proactively rotate")
	}
}

func TestMuxAES128GCMHighConcurrencyZeroNonceExhausted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const (
		numStreams    = 8
		perStreamSize = 1 << 20 // 1 MiB per stream × 8 = 8 MiB each way -> forces multiple rotations at limit=256
		recordLimit   = 256
	)

	ulPayloads := make([][]byte, numStreams)
	dlPayloads := make([][]byte, numStreams)
	ulHashes := make([][32]byte, numStreams)
	dlHashes := make([][32]byte, numStreams)
	for i := 0; i < numStreams; i++ {
		ulPayloads[i] = make([]byte, perStreamSize)
		dlPayloads[i] = make([]byte, perStreamSize)
		for j := range ulPayloads[i] {
			ulPayloads[i][j] = byte((i*31 + j*17 + 3) & 0xff)
			dlPayloads[i][j] = byte((i*53 + j*13 + 7) & 0xff)
		}
		ulHashes[i] = sha256.Sum256(ulPayloads[i])
		dlHashes[i] = sha256.Sum256(dlPayloads[i])
	}

	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x72
	var dialCount atomic.Uint32
	srvErrCh := make(chan error, numStreams*2)

	reg := NewServerRegistry(ctx, ServerConfig{
		Accept: func(st *Stream) {
			defer func() { _ = st.Close() }()
			idx := int(st.Target.Port) - 1000
			if idx < 0 || idx >= numStreams {
				srvErrCh <- fmt.Errorf("invalid stream idx %d", idx)
				return
			}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for off := 0; off < len(dlPayloads[idx]); off += 8 << 10 {
					end := min(off+(8<<10), len(dlPayloads[idx]))
					if _, werr := st.Write(dlPayloads[idx][off:end]); werr != nil {
						srvErrCh <- fmt.Errorf("srv stream %d write: %w", idx, werr)
						return
					}
				}
				_ = st.CloseWrite()
			}()

			h := sha256.New()
			buf := make([]byte, 16<<10)
			got := 0
			for got < len(ulPayloads[idx]) {
				n, rerr := st.Read(buf)
				if n > 0 {
					_, _ = h.Write(buf[:n])
					got += n
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) && got == len(ulPayloads[idx]) {
						break
					}
					srvErrCh <- fmt.Errorf("srv stream %d read at %d: %w", idx, got, rerr)
					wg.Wait()
					return
				}
			}
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			if sum != ulHashes[idx] {
				srvErrCh <- fmt.Errorf("srv stream %d UL SHA-256 mismatch", idx)
			}
			wg.Wait()
		},
	})
	defer func() { _ = reg.Close() }()

	cli, err := NewClientSession(ctx, ClientConfig{
		SessionID:       sid,
		PoolSize:        2,
		PoolDialStagger: time.Millisecond,
		IdlePoolTimeout: -1,
		Drain: DrainConfig{
			MaxAge:       time.Hour,
			MaxBytes:     1 << 30,
			Grace:        20 * time.Millisecond,
			ScanInterval: time.Second, // intentionally 1s to catch missing writerLoop trigger
		},
		Dial: func(_ context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			id := dialCount.Add(1)
			cPipe, sPipe := newPipeLinkPair(id, role)
			cliS, cliO, srvS, srvO := testCryptoPair(t, crypto.CipherAES128GCM)
			cliS.SetMaxRecordsForTest(recordLimit)
			cliO.SetMaxRecordsForTest(recordLimit)
			srvS.SetMaxRecordsForTest(recordLimit)
			srvO.SetMaxRecordsForTest(recordLimit)
			peer := &crypto.PeerInfo{
				UserName:    "default",
				SessionID:   sid,
				LinkID:      id,
				Role:        crypto.RoleFromDirection(role),
				CipherSuite: crypto.CipherAES128GCM,
			}
			if aerr := reg.AttachLink(sPipe, srvS, srvO, peer); aerr != nil {
				_ = cPipe.Close()
				return nil, nil, nil, 0, aerr
			}
			return cPipe, cliS, cliO, time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cli.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = cli.Close() }()

	settleDeadline := time.Now().Add(3 * time.Second)
	for cli.LiveSocketCount() < 2 && time.Now().Before(settleDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)

	var cliWG sync.WaitGroup
	cliErrCh := make(chan error, numStreams*2)
	for i := 0; i < numStreams; i++ {
		cliWG.Add(1)
		go func(idx int) {
			defer cliWG.Done()
			st, oerr := cli.OpenStream(Target{AddrType: 0x01, Host: "127.0.0.1", Port: uint16(1000 + idx)}, nil)
			if oerr != nil {
				cliErrCh <- fmt.Errorf("cli stream %d open: %w", idx, oerr)
				return
			}
			defer func() { _ = st.Close() }()

			var wwg sync.WaitGroup
			wwg.Add(1)
			go func() {
				defer wwg.Done()
				for off := 0; off < len(ulPayloads[idx]); off += 8 << 10 {
					end := min(off+(8<<10), len(ulPayloads[idx]))
					if _, werr := st.Write(ulPayloads[idx][off:end]); werr != nil {
						cliErrCh <- fmt.Errorf("cli stream %d write: %w", idx, werr)
						return
					}
				}
				_ = st.CloseWrite()
			}()

			h := sha256.New()
			buf := make([]byte, 16<<10)
			got := 0
			for got < len(dlPayloads[idx]) {
				n, rerr := st.Read(buf)
				if n > 0 {
					_, _ = h.Write(buf[:n])
					got += n
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) && got == len(dlPayloads[idx]) {
						break
					}
					cliErrCh <- fmt.Errorf("cli stream %d read at %d: %w", idx, got, rerr)
					wwg.Wait()
					return
				}
			}
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			if sum != dlHashes[idx] {
				cliErrCh <- fmt.Errorf("cli stream %d DL SHA-256 mismatch", idx)
			}
			wwg.Wait()
		}(i)
	}
	cliWG.Wait()
	close(cliErrCh)
	for err := range cliErrCh {
		t.Fatal(err)
	}
	select {
	case err := <-srvErrCh:
		t.Fatal(err)
	default:
	}

	if got := cli.NonceExhaustedCount(); got != 0 {
		t.Fatalf("client hit ErrNonceExhausted %d times, want 0", got)
	}
	if got := reg.NonceExhaustedCount(); got != 0 {
		t.Fatalf("server hit ErrNonceExhausted %d times, want 0", got)
	}
	if dialCount.Load() < 3 {
		t.Fatalf("expected proactive rotations to dial >= 3 links, got %d", dialCount.Load())
	}
}

func TestSchedQueueLane2SaturationNeverStarvesLane0OrLane1(t *testing.T) {
	q := newSchedQueue()
	defer q.discardAll()

	// Saturate Lane 2 (bulk TCP >= 512 B) until rejection.
	lane2Pushed := 0
	for i := 0; i < maxQueuedFrames+16; i++ {
		if !q.push(qframe{
			typ:      frameStreamData,
			streamID: 1,
			offset:   uint64(i * 1024),
			length:   1024,
		}) {
			break
		}
		lane2Pushed++
	}
	wantMaxL2 := maxQueuedFrames - 512
	if lane2Pushed != wantMaxL2 {
		t.Fatalf("Lane 2 pushed = %d, want %d (must reserve 512 slots for Lane 0 + Lane 1)", lane2Pushed, wantMaxL2)
	}

	// Lane 1 (realtime TCP < 512 B + UDP_DATA) MUST still be accepted after Lane 2 saturation.
	udpBuf := acquireUDPBuf()
	copy(udpBuf[:7], []byte{0x01, 1, 1, 1, 1, 0, 53})
	if !q.push(qframe{typ: frameUDPData, streamID: 2, udpBuf: udpBuf, udpLen: 128, queuedAt: monoNowNs()}) {
		t.Fatal("Lane 1 UDP_DATA rejected after Lane 2 saturation")
	}
	lane1Pushed := 1
	for i := 0; i < maxQueuedFrames; i++ {
		if !q.push(qframe{
			typ:      frameStreamData,
			streamID: 3,
			offset:   uint64(i * 128),
			length:   128,
		}) {
			break
		}
		lane1Pushed++
	}
	// Total after Lane 2 (1536) + Lane 1 MUST stop at maxQueuedFrames - 128 (1920),
	// leaving 128 slots strictly reserved for Lane 0 control frames.
	wantL1 := (maxQueuedFrames - 128) - lane2Pushed
	if lane1Pushed != wantL1 {
		t.Fatalf("Lane 1 pushed = %d, want %d (must reserve 128 slots for Lane 0)", lane1Pushed, wantL1)
	}

	// Lane 0 (control) MUST still be accepted for all 128 reserved slots.
	lane0Pushed := 0
	for i := 0; i < 128; i++ {
		if !q.push(qframe{
			typ:       frameStreamAck,
			streamID:  uint32(10 + i),
			inlineLen: 8,
		}) {
			t.Fatalf("Lane 0 control frame %d rejected while Lane 1+2 saturated", i)
		}
		lane0Pushed++
	}
	if lane0Pushed != 128 {
		t.Fatalf("Lane 0 pushed = %d, want 128", lane0Pushed)
	}
	// Queue is now completely full (2048); one more Lane 0 push must fail cleanly.
	if q.push(qframe{typ: framePing, streamID: 0, inlineLen: 8}) {
		t.Fatal("expected Lane 0 push to fail when total reaches maxQueuedFrames")
	}
}

func TestServerRegistryZeroGraceReaperPreventsSessionResurrection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		IdleTimeout: 5 * time.Second,
		ZeroGrace:   40 * time.Millisecond,
	})
	defer func() { _ = reg.Close() }()

	sid := [crypto.SessionIDLen]byte{0x42, 0x24, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	c1, s1 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	_, _, srvS1, srvO1 := testCryptoPair(t, crypto.CipherAES256GCM)
	peer1 := &crypto.PeerInfo{
		UserName:  "alice",
		SessionID: sid,
		LinkID:    1,
		Role:      crypto.RoleBidirectional,
	}
	if err := reg.AttachLink(s1, srvS1, srvO1, peer1); err != nil {
		t.Fatalf("initial AttachLink failed: %v", err)
	}
	if got := reg.SessionCount(); got != 1 {
		t.Fatalf("SessionCount = %d, want 1", got)
	}

	// Drop the only link so the session has 0 live links and becomes eligible for zeroGrace reap.
	_ = c1.Close()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if reg.SessionCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := reg.SessionCount(); got != 0 {
		t.Fatalf("session was not reaped after zeroGrace; SessionCount = %d", got)
	}

	// A stale/late AttachLink with the same (user, SessionID) MUST be rejected with ErrSessionClosed.
	c2, s2 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	defer func() { _ = c2.Close() }()
	_, _, srvS2, srvO2 := testCryptoPair(t, crypto.CipherAES256GCM)
	peer2 := &crypto.PeerInfo{
		UserName:  "alice",
		SessionID: sid,
		LinkID:    2,
		Role:      crypto.RoleBidirectional,
	}
	err := reg.AttachLink(s2, srvS2, srvO2, peer2)
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("AttachLink after zeroGrace reap = %v, want ErrSessionClosed", err)
	}
	if got := reg.SessionCount(); got != 0 {
		t.Fatalf("SessionCount resurrected to %d after rejected AttachLink", got)
	}
}

type delayedPkt struct {
	deliverAt time.Time
	data      []byte
}

// delayedPipeLink wraps a FIFO pipe with a configurable one-way delivery delay
// and an optional write-first RST trigger (SendBatch fails immediately while
// RecvBatch remains open until Close is called, mimicking TCP/H2 write-side RST).
type delayedPipeLink struct {
	id         uint32
	dir        carrier.Direction
	oneWay     time.Duration
	txIn       chan delayedPkt
	txCh       chan []byte
	rxCh       chan []byte
	writeReset atomic.Bool
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once
}

func newDelayedPipeLinkPair(id uint32, dir carrier.Direction, oneWay time.Duration) (*delayedPipeLink, *delayedPipeLink) {
	a2b := make(chan []byte, 256)
	b2a := make(chan []byte, 256)
	a := &delayedPipeLink{id: id, dir: dir, oneWay: oneWay, txIn: make(chan delayedPkt, 256), txCh: a2b, rxCh: b2a, closeCh: make(chan struct{})}
	b := &delayedPipeLink{id: id, dir: dir, oneWay: oneWay, txIn: make(chan delayedPkt, 256), txCh: b2a, rxCh: a2b, closeCh: make(chan struct{})}
	go a.pump()
	go b.pump()
	return a, b
}

func (l *delayedPipeLink) pump() {
	for {
		select {
		case <-l.closeCh:
			return
		case p := <-l.txIn:
			if wait := time.Until(p.deliverAt); wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-t.C:
				case <-l.closeCh:
					t.Stop()
					return
				}
			}
			if l.closed.Load() || l.writeReset.Load() {
				continue
			}
			select {
			case l.txCh <- p.data:
			case <-l.closeCh:
				return
			}
		}
	}
}

func (l *delayedPipeLink) ID() uint32 { return l.id }

func (l *delayedPipeLink) Capabilities() carrier.Capabilities {
	return carrier.Capabilities{
		Direction:     l.dir,
		MaxBatchBytes: crypto.DefaultMaxBatchBytes,
	}
}

func (l *delayedPipeLink) SendBatch(ctx context.Context, payload []byte) error {
	if l.closed.Load() || l.writeReset.Load() {
		return io.ErrClosedPipe
	}
	cp := append([]byte(nil), payload...)
	select {
	case l.txIn <- delayedPkt{deliverAt: time.Now().Add(l.oneWay), data: cp}:
		return nil
	case <-l.closeCh:
		return io.ErrClosedPipe
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *delayedPipeLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-l.closeCh:
		return 0, io.EOF
	case pkt := <-l.rxCh:
		if l.closed.Load() {
			return 0, io.EOF
		}
		n := copy(dst, pkt)
		return n, nil
	}
}

func (l *delayedPipeLink) Close() error {
	l.closed.Store(true)
	l.closeOnce.Do(func() { close(l.closeCh) })
	return nil
}

func TestMuxRSTOneOfTwoLinks30msRTTLowReadGap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const oneWay = 15 * time.Millisecond // 30ms RTT
	sid := [crypto.SessionIDLen]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}
	cli := newSession(ctx, sid, true)
	srv := newSession(ctx, sid, false)
	accepted := make(chan *Stream, 2)
	srv.accept = func(st *Stream) { accepted <- st }
	cli.wg.Add(1)
	go cli.ackScanner()
	srv.wg.Add(1)
	go srv.ackScanner()
	defer func() { _ = cli.Close(); _ = srv.Close() }()

	ca1, cb1 := newDelayedPipeLinkPair(1, carrier.DirectionBidirectional, oneWay)
	cs1, co1, ss1, so1 := testCryptoPair(t, crypto.CipherAES256GCM)
	if err := srv.attachLinkWithRTT(cb1, 1, crypto.RoleBidirectional, ss1, so1, 2*oneWay); err != nil {
		t.Fatal(err)
	}
	if err := cli.attachLinkWithRTT(ca1, 1, crypto.RoleBidirectional, cs1, co1, 2*oneWay); err != nil {
		t.Fatal(err)
	}

	st, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(bytes.Repeat([]byte("A"), 512)); err != nil {
		t.Fatal(err)
	}
	var srvSt *Stream
	select {
	case srvSt = <-accepted:
	case <-ctx.Done():
		t.Fatal("timed out waiting for server accept")
	}
	if _, err := io.ReadFull(srvSt, make([]byte, 512)); err != nil {
		t.Fatal(err)
	}

	// Attach second healthy link (pool=2).
	ca2, cb2 := newDelayedPipeLinkPair(2, carrier.DirectionBidirectional, oneWay)
	cs2, co2, ss2, so2 := testCryptoPair(t, crypto.CipherAES256GCM)
	if err := srv.attachLinkWithRTT(cb2, 2, crypto.RoleBidirectional, ss2, so2, 2*oneWay); err != nil {
		t.Fatal(err)
	}
	if err := cli.attachLinkWithRTT(ca2, 2, crypto.RoleBidirectional, cs2, co2, 2*oneWay); err != nil {
		t.Fatal(err)
	}

	// Server streams 4 KiB chunks every 5ms.
	const chunkSz = 4096
	const totalChunks = 60
	writeErrCh := make(chan error, 1)
	go func() {
		chunk := bytes.Repeat([]byte("R"), chunkSz)
		for i := 0; i < totalChunks; i++ {
			if _, werr := srvSt.Write(chunk); werr != nil {
				writeErrCh <- werr
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		writeErrCh <- srvSt.CloseWrite()
	}()

	buf := make([]byte, chunkSz)
	for i := 0; i < 6; i++ {
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("pre-RST ReadFull %d: %v", i, err)
		}
	}

	// Trigger write-first RST on client side of link 1 while uploading a request
	// (SendBatch fails immediately while RecvBatch is still open until writerLoop
	// calls killLink). Without the writerLoop drainTimer fix, client writerLoop
	// stalls for 50ms before calling killLink, pushing read gap to 80ms+.
	// Then also test a second RST within resumeMinInterval (200ms) across link 2 -> link 3.
	ca3, cb3 := newDelayedPipeLinkPair(3, carrier.DirectionBidirectional, oneWay)
	cs3, co3, ss3, so3 := testCryptoPair(t, crypto.CipherAES256GCM)
	if err := srv.attachLinkWithRTT(cb3, 3, crypto.RoleBidirectional, ss3, so3, 2*oneWay); err != nil {
		t.Fatal(err)
	}
	if err := cli.attachLinkWithRTT(ca3, 3, crypto.RoleBidirectional, cs3, co3, 2*oneWay); err != nil {
		t.Fatal(err)
	}

	// 1. Write-first RST on link 1 (no further writes on client side to mask drainTimer).
	rst1At := time.Now()
	ca1.writeReset.Store(true)
	// Force client writerLoop to hit SendBatch error immediately via a small write.
	if _, err := st.Write([]byte("ping1")); err != nil {
		t.Fatalf("client Write before RST 1: %v", err)
	}
	// Server echoes nothing on link 1; once client kills link 1 and migrates to link 2,
	// server receives "ping1" on link 2 and sends chunk 6.. on link 2.
	if _, err := io.ReadFull(srvSt, make([]byte, 5)); err != nil {
		t.Fatalf("server ReadFull ping1: %v", err)
	}
	gap1 := time.Since(rst1At)
	t.Logf("RST #1 (write-first, 30ms RTT) migration gap: %v", gap1)
	if gap1 > 55*time.Millisecond {
		t.Fatalf("RST #1 gap = %v, want <= 55ms (writerLoop 50ms drainTimer stalled failover)", gap1)
	}

	// Read chunks on link 2, then kill link 2 within 200ms (resumeMinInterval) to verify
	// a second dead-link migration is never throttled by resumeMinInterval.
	for i := 6; i < 10; i++ {
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("link 2 ReadFull %d: %v", i, err)
		}
	}
	rst2At := time.Now()
	_ = ca2.Close()
	_ = cb2.Close()
	var maxGap2 time.Duration
	lastRead := rst2At
	for i := 10; i < 20; i++ {
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("post-RST2 ReadFull %d: %v", i, err)
		}
		now := time.Now()
		if gap := now.Sub(lastRead); gap > maxGap2 {
			maxGap2 = gap
		}
		lastRead = now
	}
	t.Logf("RST #2 (within 200ms, 30ms RTT) max application read gap: %v", maxGap2)
	if maxGap2 > 55*time.Millisecond {
		t.Fatalf("RST #2 read gap = %v, want <= 55ms (resumeMinInterval throttled dead-link migration)", maxGap2)
	}

	if _, err := io.ReadAll(st); err != nil {
		t.Fatalf("ReadAll remainder: %v", err)
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("server write error: %v", err)
	}
}

func TestActiveOutageDialBackoffAndImmediateZeroLinkDial(t *testing.T) {
	// 1. Verify activeOutageDialBackoff progression: 250ms -> 500ms -> 1s -> 2s -> 4s -> 8s -> 15s (±25%).
	wantBases := []time.Duration{
		250 * time.Millisecond,
		500 * time.Millisecond,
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
			got := activeOutageDialBackoff(fails)
			if got < lo || got > hi {
				t.Fatalf("activeOutageDialBackoff(%d) = %v outside [%v, %v]", fails, got, lo, hi)
			}
		}
	}

	// 2. Verify adaptiveBlackholeProbeTimeout floor is 1200ms at low SRTT.
	if got := adaptiveBlackholeProbeTimeout(30 * time.Millisecond); got != 1200*time.Millisecond {
		t.Fatalf("adaptiveBlackholeProbeTimeout(30ms) = %v, want 1200ms", got)
	}

	// 3. Verify poolReplenisher starts first replacement dial immediately when liveLinkCount()==0
	//    even when PoolDialStagger is 600ms.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var dialCount atomic.Int32
	secondDialAt := make(chan time.Time, 1)
	cli, err := NewClientSession(ctx, ClientConfig{
		PoolSize:        1,
		PoolDialStagger: 600 * time.Millisecond,
		IdlePoolTimeout: -1,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			id := uint32(dialCount.Add(1))
			if id == 2 {
				select {
				case secondDialAt <- time.Now():
				default:
				}
			}
			cPipe, sPipe := newPipeLinkPair(id, role)
			go func() {
				<-dctx.Done()
				_ = sPipe.Close()
			}()
			cs, co, _, _ := testCryptoPair(t, crypto.CipherAES256GCM)
			return cPipe, cs, co, 10 * time.Millisecond, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	sc1 := (*cli.snap.Load())[1]
	if sc1 == nil {
		t.Fatal("missing initial link 1")
	}
	killAt := time.Now()
	cli.killBrokenLink(sc1)

	select {
	case dialedAt := <-secondDialAt:
		delay := dialedAt.Sub(killAt)
		t.Logf("replacement dial delay after killBrokenLink (live=0, stagger=600ms): %v", delay)
		if delay > 150*time.Millisecond {
			t.Fatalf("replacement dial delayed by %v (poolDialStagger not bypassed on 0 live links)", delay)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for replacement dial")
	}
}

func TestMuxTotalRetxBytesExported(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{})
	defer func() { _ = reg.Close() }()

	s := newSession(ctx, [crypto.SessionIDLen]byte{0xaa, 0xbb, 0xcc, 0xdd}, false)
	s.registry = reg
	sc := &linkConn{id: 1, role: crypto.RoleBidirectional, queue: newSchedQueue(), sess: s}
	defer sc.queue.discardAll()
	snap := map[uint32]*linkConn{1: sc}
	s.snap.Store(&snap)

	st := newStream(s, 1, Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	st.mu.Lock()
	st.setPinLocked(sc)
	st.txOffset = 8192
	st.ackedOffset = 2048
	st.mu.Unlock()

	if res := st.retransmitFrom(2048, 0, true); res != retxEnqueued {
		t.Fatalf("retransmitFrom = %v, want retxEnqueued", res)
	}
	const want uint64 = 8192 - 2048
	if got := s.TotalRetxBytes(); got != want {
		t.Fatalf("Session.TotalRetxBytes() = %d, want %d", got, want)
	}
	if got := reg.TotalRetxBytes(); got != want {
		t.Fatalf("ServerRegistry.TotalRetxBytes() = %d, want %d", got, want)
	}
	if got := reg.Stats().TotalRetxBytes; got != want {
		t.Fatalf("ServerRegistry.Stats().TotalRetxBytes = %d, want %d", got, want)
	}
}

func TestSchedQueueUDPNotStarvedBehindLane1SmallTCPStorm(t *testing.T) {
	q := newSchedQueue()
	defer q.discardAll()

	// Fill Lane 2 with 1350 bulk TCP frames, then lane1TCP with 500 small-TCP
	// frames (early-shaped < 8 KiB so each would otherwise occupy a single-frame
	// batch if UDP sat behind them in one FIFO), leaving room under
	// maxQueuedFrames-lane0ReservedSlots (1920) for 50 UDP frames (1350+500+50=1900).
	const bulkTCPCount = 1350
	for i := 0; i < bulkTCPCount; i++ {
		if !q.push(qframe{typ: frameStreamData, streamID: 1, offset: uint64(perStreamShapeBytes + i*512), length: 512}) {
			t.Fatalf("Lane 2 push %d failed unexpectedly", i)
		}
	}

	const smallTCPCount = 500
	for i := 0; i < smallTCPCount; i++ {
		if !q.push(qframe{typ: frameStreamData, streamID: uint32(10 + i), offset: 0, length: 256}) {
			t.Fatalf("Lane 1 small-TCP push %d failed unexpectedly", i)
		}
	}

	// Now push 50 UDP frames after the 500 small-TCP frames.
	const udpCount = 50
	for i := 0; i < udpCount; i++ {
		buf := acquireUDPBuf()
		buf[0] = 0x01
		buf[6] = 53
		buf[7] = byte(i)
		if !q.push(qframe{
			typ:      frameUDPData,
			streamID: 77,
			udpBuf:   buf,
			udpLen:   8,
			queuedAt: monoNowNs(),
		}) {
			t.Fatalf("Lane 1 UDP push %d failed unexpectedly", i)
		}
	}

	// The very first popBatch MUST immediately pop UDP frames (not wait behind 500 small-TCP frames).
	firstBatch, wait := q.popBatch(nil)
	if wait != 0 || len(firstBatch) == 0 {
		t.Fatalf("first popBatch = len %d wait %v, want non-empty UDP batch", len(firstBatch), wait)
	}
	if firstBatch[0].typ != frameUDPData {
		t.Fatalf("first popped frame type = %v, want frameUDPData (UDP starved behind Lane 1 TCP)", firstBatch[0].typ)
	}
	if len(firstBatch) > maxUDPFramesPerFairBatch {
		t.Fatalf("first UDP batch len = %d, want <= %d (fairness cap while lane1TCP is non-empty)", len(firstBatch), maxUDPFramesPerFairBatch)
	}

	// Drain all remaining frames, verifying that all 50 UDP frames arrive quickly
	// (within the first 20 batches, long before 500 small-TCP frames finish) and
	// that 0 TCP frames and 0 UDP frames are lost or stale.
	udpDelivered := 0
	tcpL1Bytes := 0
	tcpL2Bytes := 0
	lastUDPBatch := 0

	processBatch := func(batchIdx int, batch []qframe) {
		for _, f := range batch {
			if f.typ == frameUDPData {
				if f.queuedAt > 0 && monoNowNs()-f.queuedAt <= int64(udpMaxQueueAge) {
					udpDelivered++
				}
				lastUDPBatch = batchIdx
				if f.udpBuf != nil {
					releaseUDPBuf(f.udpBuf)
				}
				continue
			}
			if f.typ == frameStreamData {
				if f.streamID == 1 {
					tcpL2Bytes += f.length
				} else {
					tcpL1Bytes += f.length
				}
			}
		}
	}

	processBatch(1, firstBatch)
	batchNum := 1
	var buf []qframe
	for {
		var w time.Duration
		buf, w = q.popBatch(buf[:0])
		if len(buf) == 0 {
			if w < 0 {
				break
			}
			time.Sleep(w)
			continue
		}
		batchNum++
		processBatch(batchNum, buf)
	}

	if udpDelivered != udpCount {
		t.Fatalf("UDP delivered = %d/%d, want 100%% (>90%%) non-stale", udpDelivered, udpCount)
	}
	if lastUDPBatch > 20 {
		t.Fatalf("last UDP batch = %d, want <= 20 (UDP must not wait behind 500 small-TCP frames)", lastUDPBatch)
	}
	if tcpL1Bytes != smallTCPCount*256 {
		t.Fatalf("Lane 1 TCP bytes = %d, want %d (0 TCP loss)", tcpL1Bytes, smallTCPCount*256)
	}
	if tcpL2Bytes != bulkTCPCount*512 {
		t.Fatalf("Lane 2 TCP bytes = %d, want %d (0 TCP loss)", tcpL2Bytes, bulkTCPCount*512)
	}
}

func TestMuxKillLinkSalvagesQueuedUDPFramesUnderLane1Storm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var linkSeq atomic.Uint32
	var udpReceived atomic.Int64
	var udpStaleDrops atomic.Int64

	const (
		tcpStreams     = 16
		tcpChunksEach  = 128
		tcpChunkSize   = 256 // < realtimeDataLen (512 B) -> Lane 1 TCP
		udpFlows       = 20
		udpPktsPerFlow = 25
	)

	reg := NewServerRegistry(ctx, ServerConfig{
		MaxMemoryMB: 64,
		Accept: func(st *Stream) {
			defer func() { _ = st.Close() }()
			// Echo SHA-256 of all received bytes back to client.
			h := sha256.New()
			buf := make([]byte, 4096)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					_, _ = h.Write(buf[:n])
				}
				if err != nil {
					break
				}
			}
			sum := h.Sum(nil)
			_, _ = st.Write(sum)
		},
		AcceptUDP: func(f *UDPFlow) {
			defer func() { _ = f.Close() }()
			for {
				pkt, ok := f.Recv(ctx)
				if !ok {
					return
				}
				udpReceived.Add(1)
				pkt.Release()
			}
		},
	})
	defer func() { _ = reg.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}

	dial := func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
		id := linkSeq.Add(1)
		cliLink, srvLink := newPipeLinkPair(id, role)
		cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES256GCM)
		if aerr := reg.AttachLink(srvLink, srvSealer, srvOpener, &crypto.PeerInfo{
			SessionID: sid,
			LinkID:    id,
			Role:      crypto.RoleBidirectional,
			UserName:  "default",
		}); aerr != nil {
			_ = cliLink.Close()
			_ = srvLink.Close()
			return nil, nil, nil, 0, aerr
		}
		return cliLink, cliSealer, cliOpener, time.Millisecond, nil
	}

	cli, err := NewClientSession(ctx, ClientConfig{
		Dial:            dial,
		SessionID:       sid,
		PoolSize:        3,
		PoolDialStagger: 10 * time.Millisecond,
		ScanInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}

	// Wait until at least 2 links are active before starting the storm.
	waitDeadline := time.Now().Add(3 * time.Second)
	for len(*cli.snap.Load()) < 2 && time.Now().Before(waitDeadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Kill one active link every 150 ms while the storm runs.
	killStop := make(chan struct{})
	var killWG sync.WaitGroup
	killWG.Add(1)
	go func() {
		defer killWG.Done()
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-killStop:
				return
			case <-ticker.C:
				snap := *cli.snap.Load()
				if len(snap) < 2 {
					continue
				}
				for _, sc := range snap {
					if !sc.dead.Load() {
						cli.killLink(sc)
						break
					}
				}
			}
		}
	}()

	var stormWG sync.WaitGroup
	tcpErrCh := make(chan error, tcpStreams)
	for i := 0; i < tcpStreams; i++ {
		stormWG.Add(1)
		go func(idx int) {
			defer stormWG.Done()
			st, oerr := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: uint16(8000 + idx)}, nil)
			if oerr != nil {
				tcpErrCh <- oerr
				return
			}
			defer func() { _ = st.Close() }()
			h := sha256.New()
			chunk := make([]byte, tcpChunkSize)
			for c := 0; c < tcpChunksEach; c++ {
				for b := range chunk {
					chunk[b] = byte((idx*31 + c*17 + b) & 0xff)
				}
				_, _ = h.Write(chunk)
				if _, werr := st.Write(chunk); werr != nil {
					tcpErrCh <- werr
					return
				}
				if c%8 == 0 {
					time.Sleep(3 * time.Millisecond)
				}
			}
			if cerr := st.CloseWrite(); cerr != nil {
				tcpErrCh <- cerr
				return
			}
			gotSum := make([]byte, 32)
			if _, rerr := io.ReadFull(st, gotSum); rerr != nil {
				tcpErrCh <- fmt.Errorf("stream %d read sha256: %w", idx, rerr)
				return
			}
			wantSum := h.Sum(nil)
			if !bytes.Equal(gotSum, wantSum) {
				tcpErrCh <- fmt.Errorf("stream %d SHA-256 mismatch", idx)
			}
		}(i)
	}

	udpSentTotal := int64(udpFlows * udpPktsPerFlow)
	udpErrCh := make(chan error, udpFlows)
	for i := 0; i < udpFlows; i++ {
		stormWG.Add(1)
		go func(idx int) {
			defer stormWG.Done()
			flow, oerr := cli.OpenUDPFlow()
			if oerr != nil {
				udpErrCh <- oerr
				return
			}
			defer func() { _ = flow.Close() }()
			tgt := Target{AddrType: 0x01, Host: "8.8.8.8", Port: uint16(5300 + idx)}
			payload := make([]byte, 64)
			for p := 0; p < udpPktsPerFlow; p++ {
				payload[0] = byte(idx)
				payload[1] = byte(p)
				sentAt := monoNowNs()
				if serr := flow.SendTo(tgt, payload); serr != nil {
					udpErrCh <- serr
					return
				}
				if monoNowNs()-sentAt > int64(udpMaxQueueAge) {
					udpStaleDrops.Add(1)
				}
				time.Sleep(15 * time.Millisecond)
			}
		}(i)
	}

	stormWG.Wait()
	close(killStop)
	killWG.Wait()

	// Allow in-flight UDP frames to drain on the server.
	drainDeadline := time.Now().Add(1 * time.Second)
	for udpReceived.Load() < udpSentTotal && time.Now().Before(drainDeadline) {
		time.Sleep(10 * time.Millisecond)
	}

	close(tcpErrCh)
	for err := range tcpErrCh {
		t.Fatalf("TCP Lane 1 stream error: %v", err)
	}
	close(udpErrCh)
	for err := range udpErrCh {
		t.Fatalf("UDP flow error: %v", err)
	}

	gotUDP := udpReceived.Load()
	deliveryPct := float64(gotUDP) * 100 / float64(udpSentTotal)
	t.Logf("Lane1 storm + 150ms killLink: TCP 16/16 SHA-256 OK, UDP %d/%d (%.2f%%), staleDrops=%d",
		gotUDP, udpSentTotal, deliveryPct, udpStaleDrops.Load())

	if deliveryPct < 90.0 {
		t.Fatalf("UDP delivery = %d/%d (%.2f%%), want >= 90%%", gotUDP, udpSentTotal, deliveryPct)
	}
	if udpStaleDrops.Load() != 0 {
		t.Fatalf("udpStaleDrops = %d, want 0", udpStaleDrops.Load())
	}

	// Verify 0 ring-buffer leaks on server registry after closing client and registry.
	_ = cli.Close()
	_ = reg.Close()
	if gotRing := reg.TotalRingBytes(); gotRing != 0 {
		t.Fatalf("TotalRingBytes after close = %d, want 0", gotRing)
	}

	t.Run("DirectCloseAndSalvageUDPAccounting", func(t *testing.T) {
		r2 := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 16})
		defer func() { _ = r2.Close() }()
		s2 := newSession(ctx, sid, false)
		s2.registry = r2
		q := newSchedQueueWithLink(nil, s2, maxDefaultBatchPayload, 0)
		now := monoNowNs()
		// 2 fresh UDP frames + 1 stale UDP frame.
		for i := 0; i < 3; i++ {
			b := acquireUDPBuf()
			ts := now
			if i == 2 {
				ts = now - int64(udpMaxQueueAge) - int64(time.Millisecond)
			}
			if !q.push(qframe{typ: frameUDPData, streamID: 1, udpBuf: b, udpLen: 16, queuedAt: ts}) {
				t.Fatalf("push %d failed", i)
			}
		}
		salvaged := q.closeAndSalvageUDP(now)
		if len(salvaged) != 2 {
			t.Fatalf("salvaged len = %d, want 2 (1 stale dropped)", len(salvaged))
		}
		for _, f := range salvaged {
			releaseUDPBuf(f.udpBuf)
		}
		if got := r2.TotalRingBytes(); got != 0 {
			t.Fatalf("TotalRingBytes after closeAndSalvageUDP = %d, want 0", got)
		}
	})
}

func TestMuxSessionConcurrentStartAndCloseNoRace(t *testing.T) {
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	for i := 0; i < 50; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		dial := func(dctx context.Context, _ carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			<-dctx.Done()
			return nil, nil, nil, 0, dctx.Err()
		}
		sess, err := NewClientSession(ctx, ClientConfig{
			Dial:     dial,
			PoolSize: 1,
		})
		if err != nil {
			cancel()
			t.Fatalf("cycle %d NewClientSession: %v", i, err)
		}

		startCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-startCh
			_ = sess.Start()
		}()
		go func() {
			defer wg.Done()
			<-startCh
			_ = sess.Close()
		}()
		close(startCh)
		wg.Wait()
		_ = sess.Close()
		cancel()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseG+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after 50 Start/Close races: before=%d after=%d", baseG, runtime.NumGoroutine())
}
