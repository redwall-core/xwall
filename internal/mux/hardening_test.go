package mux

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

// bufferingDownlinkProxyLink wraps a carrier.Link and buffers server->client
// SendBatch payloads until at least threshold bytes accumulate (emulating a
// 16 KiB buffering reverse proxy / CDN).
type bufferingDownlinkProxyLink struct {
	inner     carrier.Link
	threshold int
	mu        sync.Mutex
	buf       [][]byte
	bufBytes  int
}

func (l *bufferingDownlinkProxyLink) ID() uint32 { return l.inner.ID() }
func (l *bufferingDownlinkProxyLink) Capabilities() carrier.Capabilities {
	caps := l.inner.Capabilities()
	caps.BufferedDownlink = true
	return caps
}
func (l *bufferingDownlinkProxyLink) Close() error { return l.inner.Close() }
func (l *bufferingDownlinkProxyLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	return l.inner.RecvBatch(ctx, dst)
}
func (l *bufferingDownlinkProxyLink) SendBatch(ctx context.Context, p []byte) error {
	cp := append([]byte(nil), p...)
	l.mu.Lock()
	l.buf = append(l.buf, cp)
	l.bufBytes += len(cp)
	if l.bufBytes < l.threshold {
		l.mu.Unlock()
		return nil
	}
	toSend := l.buf
	l.buf = nil
	l.bufBytes = 0
	l.mu.Unlock()
	for _, b := range toSend {
		if err := l.inner.SendBatch(ctx, b); err != nil {
			return err
		}
	}
	return nil
}

func TestBufferedDownlinkFlushPadEscalate16KiB(t *testing.T) {
	cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES256GCM)

	rawCli, rawSrv := newPipeLinkPair(1, carrier.DirectionBidirectional)
	bufferedSrv := &bufferingDownlinkProxyLink{
		inner:     rawSrv,
		threshold: 16384, // 16 KiB buffering CDN/proxy
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		IdleTimeout: 30 * time.Second,
		Accept: func(st *Stream) {
			defer func() { _ = st.Close() }()
			var req [16]byte
			if _, rerr := io.ReadFull(st, req[:]); rerr != nil {
				return
			}
			_, _ = st.Write(req[:])
		},
	})
	defer func() { _ = reg.Close() }()
	if aerr := reg.AttachLink(bufferedSrv, srvSealer, srvOpener, &crypto.PeerInfo{
		SessionID: sid,
		LinkID:    1,
		Role:      crypto.RoleBidirectional,
		UserName:  "flushpad-user",
	}); aerr != nil {
		t.Fatal(aerr)
	}

	cliSess := newSession(ctx, sid, true)
	defer func() { _ = cliSess.Close() }()
	if aerr := cliSess.attachLinkWithRTT(rawCli, 1, crypto.RoleBidirectional, cliSealer, cliOpener, 0); aerr != nil {
		t.Fatal(aerr)
	}

	st, err := cliSess.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	payload := []byte("ping-16kib-proxy")
	start := time.Now()
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull behind 16 KiB proxy failed after %v: %v", time.Since(start), err)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", got, payload)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("16 KiB FlushPad escalation took %v, want < 1.5s", elapsed)
	}
}

func TestKilledLinkClearsSealerAndOpenerKeys(t *testing.T) {
	cliSealer, cliOpener, srvSealer, srvOpener := testCryptoPair(t, crypto.CipherAES256GCM)

	rawCli, rawSrv := newPipeLinkPair(1, carrier.DirectionBidirectional)
	sid, _ := crypto.GenerateSessionID()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		IdleTimeout: 30 * time.Second,
		Accept:      func(st *Stream) { _ = st.Close() },
	})
	defer func() { _ = reg.Close() }()
	if err := reg.AttachLink(rawSrv, srvSealer, srvOpener, &crypto.PeerInfo{
		SessionID: sid,
		LinkID:    1,
		Role:      crypto.RoleBidirectional,
		UserName:  "kill-user",
	}); err != nil {
		t.Fatal(err)
	}

	cliSess := newSession(ctx, sid, true)
	defer func() { _ = cliSess.Close() }()
	if err := cliSess.attachLinkWithRTT(rawCli, 1, crypto.RoleBidirectional, cliSealer, cliOpener, 0); err != nil {
		t.Fatal(err)
	}

	cliSess.mu.Lock()
	var sc *linkConn
	for _, c := range cliSess.links {
		sc = c
		break
	}
	cliSess.mu.Unlock()
	if sc == nil {
		t.Fatal("expected active link")
	}

	cliSess.killLink(sc)
	<-sc.writerDone
	<-sc.readerDone

	if cliSealer.Seq() != 0 {
		t.Fatalf("killed link sealer not cleared: Seq() = %d, want 0", cliSealer.Seq())
	}
	if cliOpener.Next() != 0 {
		t.Fatalf("killed link opener not cleared: Next() = %d, want 0", cliOpener.Next())
	}
}

func TestDynamicPerUserRingLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := NewServerRegistry(ctx, ServerConfig{MaxMemoryMB: 16})
	defer func() { _ = reg.Close() }()

	// 0 or 1 active user -> capped at maxMemoryBytes/2 = 8 MiB.
	if got := reg.perUserRingLimit(); got != 8<<20 {
		t.Fatalf("perUserRingLimit(0 users) = %d, want %d", got, 8<<20)
	}
	reg.activeUsers.Store(4)
	if got := reg.perUserRingLimit(); got != 4<<20 {
		t.Fatalf("perUserRingLimit(4 users) = %d, want %d", got, 4<<20)
	}
	reg.activeUsers.Store(10)
	if got := reg.perUserRingLimit(); got != 2<<20 {
		t.Fatalf("perUserRingLimit(10 users) = %d, want %d (2 MiB floor)", got, 2<<20)
	}
}

func TestSetReadDeadlineWakesUploadPacer(t *testing.T) {
	streamCh := make(chan *Stream, 1)
	// Very low upload rate (0.05 Mbps = ~6.25 KiB/s) so a 32 KiB read after burst
	// depletion sleeps for several seconds unless woken by SetReadDeadline.
	cliSess, cleanup := setupPacedMuxPair(t, 0.05, func(st *Stream) {
		streamCh <- st
	}, nil)
	defer cleanup()

	cliSt, err := cliSess.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliSt.Close() }()

	// Drain initial burst and mark stream as bulk (>4 KiB) by sending 160 KiB.
	bulk := bytes.Repeat([]byte("A"), 160<<10)
	go func() {
		_, _ = cliSt.Write(bulk)
	}()

	srvSt := <-streamCh
	defer func() { _ = srvSt.Close() }()

	// Drain burst (128 KiB) first so the next Read enters uploadPacer.waitDynamic.
	buf := make([]byte, 32<<10)
	total := 0
	for total < uploadPacerBurstBytes+4096 {
		n, rerr := srvSt.Read(buf)
		if rerr != nil {
			t.Fatalf("burst Read: %v", rerr)
		}
		total += n
	}

	// Set a long read deadline (5s), start Read, then shorten it to now after 50ms.
	_ = srvSt.SetReadDeadline(time.Now().Add(5 * time.Second))
	readDone := make(chan time.Duration, 1)
	go func() {
		t0 := time.Now()
		_, _ = srvSt.Read(buf)
		readDone <- time.Since(t0)
	}()
	time.Sleep(50 * time.Millisecond)
	_ = srvSt.SetReadDeadline(time.Now())

	select {
	case dur := <-readDone:
		if dur > 400*time.Millisecond {
			t.Fatalf("SetReadDeadline took %v to wake uploadPacer.waitDynamic, want < 400ms", dur)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("SetReadDeadline did not wake sleeping uploadPacer.waitDynamic")
	}
}

func TestTombstoneFIFOOrderOnDuplicate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sid, _ := crypto.GenerateSessionID()
	sess := newSession(ctx, sid, false)
	defer func() { _ = sess.Close() }()

	base := int64(1_000_000_000)

	// 1. closedStreams: record 1 at base, 2 at base+1s, refresh 1 at base+20s.
	// At base+32s (past 2's 30s TTL, before 1's new 50s TTL), 2 must be purged!
	sess.mu.Lock()
	sess.recordClosedStreamLocked(1, CloseEOF, base)
	sess.recordClosedStreamLocked(2, CloseEOF, base+int64(time.Second))
	sess.recordClosedStreamLocked(1, CloseEOF, base+int64(20*time.Second))
	sess.purgeExpiredClosedStreamsLocked(base + int64(32*time.Second))
	_, has1 := sess.closedStreams[1]
	_, has2 := sess.closedStreams[2]
	sess.mu.Unlock()
	if !has1 || has2 {
		t.Fatalf("closedStreams FIFO order broken: has1=%v has2=%v, want true/false", has1, has2)
	}

	// 2. closedUDPFlows: same check.
	sess.mu.Lock()
	sess.recordClosedUDPFlowLocked(10, base)
	sess.recordClosedUDPFlowLocked(20, base+int64(time.Second))
	sess.recordClosedUDPFlowLocked(10, base+int64(20*time.Second))
	sess.purgeExpiredClosedUDPFlowsLocked(base + int64(32*time.Second))
	_, hasU10 := sess.closedUDPFlows[10]
	_, hasU20 := sess.closedUDPFlows[20]
	sess.mu.Unlock()
	if !hasU10 || hasU20 {
		t.Fatalf("closedUDPFlows FIFO order broken: has10=%v has20=%v, want true/false", hasU10, hasU20)
	}

	// 3. closedSessions in ServerRegistry: same check.
	reg := NewServerRegistry(ctx, ServerConfig{})
	defer func() { _ = reg.Close() }()
	k1 := sessionKey{user: "u1", id: sid}
	var sid2 [crypto.SessionIDLen]byte
	sid2[0] = 1
	k2 := sessionKey{user: "u2", id: sid2}
	reg.mu.Lock()
	reg.recordClosedSessionLocked(k1, base)
	reg.recordClosedSessionLocked(k2, base+int64(time.Second))
	reg.recordClosedSessionLocked(k1, base+int64(20*time.Second))
	reg.purgeExpiredClosedSessionsLocked(base + int64(32*time.Second))
	_, hasK1 := reg.closedSessions[k1]
	_, hasK2 := reg.closedSessions[k2]
	reg.mu.Unlock()
	if !hasK1 || hasK2 {
		t.Fatalf("closedSessions FIFO order broken: hasK1=%v hasK2=%v, want true/false", hasK1, hasK2)
	}
}
