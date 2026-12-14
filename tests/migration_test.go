package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

func TestSplitModeBlackholeRecoversAtProductionPingInterval(t *testing.T) {
	for _, role := range []carrier.Direction{carrier.DirectionUplinkOnly, carrier.DirectionDownlinkOnly} {
		name := "uplink"
		if role == carrier.DirectionDownlinkOnly {
			name = "downlink"
		}
		t.Run(name, func(t *testing.T) {
			srv := startMuxServer(t, echoStream)
			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			base := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, newConnTracker(), 0)
			var dropped atomic.Bool
			sess, err := mux.NewClientSession(srv.ctx, mux.ClientConfig{
				SessionID: sid, PoolSize: 1, Split: true, PingInterval: 25 * time.Second,
				Dial: func(ctx context.Context, r carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
					lnk, sealer, opener, rtt, derr := base(ctx, r)
					if derr == nil && r == role && dropped.CompareAndSwap(false, true) {
						lnk = &splitBlackholeLink{Link: lnk, role: r, done: make(chan struct{})}
					}
					return lnk, sealer, opener, rtt, derr
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sess.Close() }()
			if serr := sess.Start(); serr != nil {
				t.Fatal(serr)
			}
			st, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if derr := st.SetDeadline(start.Add(8 * time.Second)); derr != nil {
				t.Fatal(derr)
			}
			payload := bytes.Repeat([]byte("split-blackhole"), 4096)
			if _, werr := st.Write(payload); werr != nil {
				t.Fatal(werr)
			}
			if cerr := st.CloseWrite(); cerr != nil {
				t.Fatal(cerr)
			}
			got, err := io.ReadAll(st)
			if err != nil || !bytes.Equal(got, payload) || time.Since(start) >= 8*time.Second {
				t.Fatalf("recovery after %v: bytes=%d/%d err=%v", time.Since(start), len(got), len(payload), err)
			}
			t.Logf("%s recovered in %v with 25s PING interval", name, time.Since(start))
		})
	}
}

func TestLowMemoryCap40StreamsNoStarvation(t *testing.T) {
	gate := make(chan struct{})
	var openOnce sync.Once
	openGate := func() { openOnce.Do(func() { close(gate) }) }
	defer openGate()
	srv := startMuxServerConfig(t, mux.ServerConfig{
		MaxMemoryMB: 16,
		Accept: func(st *mux.Stream) {
			select {
			case <-gate:
				echoStream(st)
			case <-st.SessionDone():
			}
		},
	})
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(srv.ctx, mux.ClientConfig{
		SessionID: sid, PoolSize: 3,
		Dial: makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, newConnTracker(), 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Start(); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("fair-memory-cap!"), 65536)
	results := make(chan error, 40)
	start := time.Now()
	for range 40 {
		st, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetDeadline(start.Add(20 * time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() {
			written := make(chan error, 1)
			go func() {
				werr := writeAllStream(st, payload, 16*1024)
				if werr == nil {
					werr = st.CloseWrite()
				}
				written <- werr
			}()
			got, rerr := io.ReadAll(st)
			werr := <-written
			switch {
			case rerr != nil || werr != nil:
				results <- fmt.Errorf("transfer: %w", errors.Join(rerr, werr))
			case !bytes.Equal(got, payload):
				results <- fmt.Errorf("payload mismatch: got %d/%d bytes", len(got), len(payload))
			default:
				results <- nil
			}
		}()
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	release := time.NewTimer(500 * time.Millisecond)
	defer release.Stop()
	timeout := time.NewTimer(22 * time.Second)
	defer timeout.Stop()
	var peak int64
	for complete := 0; complete < 40; {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
			complete++
		case <-release.C:
			openGate()
		case <-tick.C:
			peak = max(peak, srv.registry.TotalRingBytes())
		case <-timeout.C:
			t.Fatalf("only %d/40 streams completed", complete)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.registry.ActiveStreams() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if peak > 16<<20 || srv.registry.TotalRingBytes() != 0 || srv.registry.ActiveStreams() != 0 {
		t.Fatalf("memory: peak=%d final=%d streams=%d", peak, srv.registry.TotalRingBytes(), srv.registry.ActiveStreams())
	}
	t.Logf("40/40 streams completed in %v; peak ring bytes=%d", time.Since(start), peak)
}

// writeAllStream writes all of payload in chunks, returning on first error.
func writeAllStream(s *mux.Stream, payload []byte, chunk int) error {
	for off := 0; off < len(payload); off += chunk {
		end := off + chunk
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := s.Write(payload[off:end]); err != nil {
			return err
		}
	}
	return nil
}

// readExactStream reads exactly len(buf) bytes unless the stream ends first.
func readExactStream(s *mux.Stream, buf []byte) error {
	total := 0
	for total < len(buf) {
		n, err := s.Read(buf[total:])
		total += n
		if err != nil {
			return err
		}
	}
	return nil
}

// ---- tests ------------------------------------------------------------------

// TestMuxBasicEcho validates the foundation — open, write, echo, close —
// before any chaos enters the picture.
func TestMuxBasicEcho(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tracker := newConnTracker()
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     2,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	// Initial data rides inside OPEN_STREAM; the echo must return it.
	stream, err := sess.OpenStream(echoTarget, []byte("zero-rtt initial bytes"))
	if err != nil {
		t.Fatal(err)
	}
	more := []byte(" plus follow-up writes")
	if _, err := stream.Write(more); err != nil {
		t.Fatal(err)
	}
	want := append([]byte("zero-rtt initial bytes"), more...)
	got := make([]byte, len(want))
	if err := readExactStream(stream, got); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestChaosMigration is the wire specification's gate test: a 10 MB payload
// echoed through a 3-socket pool while a chaos goroutine kills one live TCP
// socket every 500 ms. The received SHA-256 must match exactly — zero
// stream errors, zero dropped bytes.
func TestChaosMigration(t *testing.T) {
	startMuxServerEcho := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The uplink is throttled to 4 MB/s so the 10 MB transfer spans
	// multiple 500 ms kill cycles; unthrottled loopback would finish
	// before chaos even starts and the migration machinery would go
	// untested.
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            makeDialer(startMuxServerEcho.addr.String(), startMuxServerEcho.pub, startMuxServerEcho.psk, sid, tracker, 4*1024*1024),
		SessionID:       sid,
		PoolSize:        3,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}

	const payloadLen = 10 << 20 // 10 MB
	payload := make([]byte, payloadLen)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)

	// Chaos: kill one live socket every 500 ms.
	chaosStop := make(chan struct{})
	var chaosWg sync.WaitGroup
	chaosWg.Add(1)
	go func() {
		defer chaosWg.Done()
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-chaosStop:
				return
			case <-tick.C:
				tracker.killRandom()
			}
		}
	}()

	// Writer: push the full payload through the migrating stream.
	writeErr := make(chan error, 1)
	go func() {
		writeErr <- writeAllStream(stream, payload, 32*1024)
	}()

	// Reader: collect the echo and hash it.
	received := make([]byte, payloadLen)
	readErr := make(chan error, 1)
	go func() {
		readErr <- readExactStream(stream, received)
	}()

	select {
	case err := <-writeErr:
		if err != nil {
			t.Fatalf("stream write failed: %v", err)
		}
	case <-time.After(120 * time.Second):
		t.Fatal("writer timed out")
	}

	select {
	case err := <-readErr:
		if err != nil {
			t.Fatalf("stream read failed: %v", err)
		}
	case <-time.After(120 * time.Second):
		t.Fatal("reader timed out")
	}

	close(chaosStop)
	chaosWg.Wait()

	gotHash := sha256.Sum256(received)
	if gotHash != wantHash {
		t.Fatalf("SHA-256 mismatch after migration chaos:\n got %s\nwant %s",
			hex.EncodeToString(gotHash[:]), hex.EncodeToString(wantHash[:]))
	}

	// Migration proof: several kills must have happened and replacements
	// must have been dialed, or the test exercised nothing. Allow brief time
	// for an in-flight replacement dial triggered by the final kill.
	kills := tracker.killCount()
	if kills < 3 {
		t.Fatalf("chaos barely ran: only %d kills", kills)
	}
	dialDeadline := time.Now().Add(1 * time.Second)
	for tracker.dialCount() < 3+kills && time.Now().Before(dialDeadline) {
		time.Sleep(15 * time.Millisecond)
	}
	dials := tracker.dialCount()
	t.Logf("chaos summary: %d sockets killed, %d total dials", kills, dials)
	if dials < 3+kills {
		t.Fatalf("replacement dialing lagged: %d dials for %d kills", dials, kills)
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestQoSPreemption floods the bulk lane with large frames over a throttled
// uplink, then measures echo round-trips of small realtime frames. The
// realtime lane must preempt bulk: round-trips stay in the millisecond
// range although the bulk backlog would take seconds to drain FIFO.
func TestQoSPreemption(t *testing.T) {
	srv := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const throttle = 512 * 1024 // 512 KB/s — one full record costs ~8 ms
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, throttle),
		SessionID:    sid,
		PoolSize:     1, // single socket forces both streams onto one lane pair
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	bulk, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Flood: 2 MB of bulk enqueue almost instantly against a 512 KB/s
	// uplink — multiple seconds of lane-1 backlog.
	bulkPayload := make([]byte, 2<<20)
	_, _ = rand.Read(bulkPayload)
	bulkDone := make(chan error, 1)
	go func() {
		bulkDone <- writeAllStream(bulk, bulkPayload, 4096)
	}()
	// The bulk echo must be drained or the server-side flow control jams
	// the return path for the realtime echo as well.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			if _, err := bulk.Read(buf); err != nil {
				return
			}
		}
	}()

	// Let the backlog build.
	time.Sleep(200 * time.Millisecond)

	const probes = 20
	rtts := make([]time.Duration, 0, probes)
	probe := []byte("latency-probe-packet")
	echoBuf := make([]byte, len(probe))
	for i := 0; i < probes; i++ {
		start := time.Now()
		if _, err := rt.Write(probe); err != nil {
			t.Fatalf("realtime write: %v", err)
		}
		if err := readExactStream(rt, echoBuf); err != nil {
			t.Fatalf("realtime read: %v", err)
		}
		rtts = append(rtts, time.Since(start))
		time.Sleep(10 * time.Millisecond)
	}

	var maxRTT time.Duration
	var sum time.Duration
	for _, d := range rtts {
		if d > maxRTT {
			maxRTT = d
		}
		sum += d
	}
	avg := sum / probes
	t.Logf("realtime RTT under bulk flood: avg %v, max %v", avg, maxRTT)

	// FIFO (non-preemptive) behavior would serialize each probe behind up
	// to seconds of bulk backlog. Anything under a generous 400 ms ceiling
	// proves preemption; the expected value is a few tens of milliseconds.
	if maxRTT > 400*time.Millisecond {
		t.Fatalf("realtime frames did not preempt bulk: max RTT %v", maxRTT)
	}

	if berr := <-bulkDone; berr != nil {
		t.Fatalf("bulk flood: %v", berr)
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestSplitSocketMode verifies end-to-end transfer when the client uses
// separate uplink-only and downlink-only sockets attached to the same
// SessionID.
func TestSplitSocketMode(t *testing.T) {
	srv := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:       sid,
		PoolSize:        2,
		Split:           true,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	// Wait for the full split pool to materialize: 2 uplink + 2 downlink.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		up, down, _ := tracker.roleCounts()
		if up >= 2 && down >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	up, down, bidir := tracker.roleCounts()
	if up < 2 || down < 2 {
		t.Fatalf("split pool incomplete: up=%d down=%d bidir=%d", up, down, bidir)
	}

	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	want := sha256.Sum256(payload)

	go func() {
		_ = writeAllStream(stream, payload, 16*1024)
	}()
	received := make([]byte, len(payload))
	if err := readExactStream(stream, received); err != nil {
		t.Fatalf("split-mode read: %v", err)
	}
	if sha256.Sum256(received) != want {
		t.Fatal("split-mode payload hash mismatch")
	}

	// All split sockets must share one server-side session.
	if n := srv.registry.SessionCount(); n != 1 {
		t.Fatalf("server session count = %d, want 1", n)
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestProactiveDrainer configures a tiny byte threshold and verifies the
// client rotates sockets proactively while the transfer continues
// uninterrupted.
func TestProactiveDrainer(t *testing.T) {
	srv := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:      makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 4*1024*1024),
		SessionID: sid,
		PoolSize:  1,
		Drain: mux.DrainConfig{
			MaxBytes:     256 * 1024,
			BytesJitter:  0,
			MaxAge:       time.Hour, // isolate the byte trigger
			AgeJitter:    0,
			Grace:        200 * time.Millisecond,
			ScanInterval: 20 * time.Millisecond,
		},
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 2<<20) // 2 MB — roughly eight 85%-threshold rotations
	_, _ = rand.Read(payload)
	want := sha256.Sum256(payload)

	writeErr := make(chan error, 1)
	go func() {
		writeErr <- writeAllStream(stream, payload, 16*1024)
	}()
	received := make([]byte, len(payload))
	readErr := make(chan error, 1)
	go func() {
		readErr <- readExactStream(stream, received)
	}()

	if err := <-writeErr; err != nil {
		t.Fatalf("drainer write: %v", err)
	}
	if err := <-readErr; err != nil {
		t.Fatalf("drainer read: %v", err)
	}
	if sha256.Sum256(received) != want {
		t.Fatal("drainer payload hash mismatch")
	}

	// Rotation proof: the dial count must exceed the initial pool socket.
	if n := tracker.dialCount(); n < 2 {
		t.Fatalf("expected proactive rotation dials, got %d total dials", n)
	}
	t.Logf("total dials during 2 MB transfer with 256 KB threshold: %d", tracker.dialCount())

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMuxCleanShutdown verifies that closing the session and server leaves
// no leaked goroutines behind after a real transfer.
func TestMuxCleanShutdown(t *testing.T) {
	before := runtime.NumGoroutine()

	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     2,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("shutdown probe")
	if _, err := stream.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if err := readExactStream(stream, buf); err != nil {
		t.Fatal(err)
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	cancel()
	srv.cancel()
	_ = srv.listener.Close()
	_ = srv.registry.Close()
	srv.wg.Wait()

	// Goroutines need a moment to observe cancellation; poll briefly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutines leaked: before=%d after=%d", before, runtime.NumGoroutine())
}

// TestMuxBulkHalfCloseNoTruncation verifies that calling stream.Close()
// immediately after writing >= 512 B bulk data does not let Lane 0
// CLOSE_STREAM overtake Lane 1 STREAM_DATA on a throttled socket.
func TestMuxBulkHalfCloseNoTruncation(t *testing.T) {
	const payloadLen = 128 * 1024
	payload := make([]byte, payloadLen)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)

	serverGot := make(chan []byte, 1)
	serverErr := make(chan error, 1)
	srv := startMuxServer(t, func(s *mux.Stream) {
		defer func() { _ = s.Close() }()
		data, err := io.ReadAll(s)
		if err != nil {
			serverErr <- err
			return
		}
		serverGot <- data
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 512*1024),
		SessionID:    sid,
		PoolSize:     1,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAllStream(stream, payload, 16*1024); err != nil {
		t.Fatalf("bulk write: %v", err)
	}
	// Close immediately after bulk writes; CLOSE_STREAM must wait for ACKs.
	if err := stream.Close(); err != nil {
		t.Fatalf("stream close: %v", err)
	}

	select {
	case err := <-serverErr:
		t.Fatalf("server read error: %v", err)
	case got := <-serverGot:
		if len(got) != payloadLen {
			t.Fatalf("truncated payload: got %d bytes, want %d", len(got), payloadLen)
		}
		if sha256.Sum256(got) != wantHash {
			t.Fatal("payload hash mismatch after half-close")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for server to receive full payload")
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMuxStreamResetUnblocksWrite verifies that a peer CloseWithReason(CloseReset)
// wakes a Write blocked on a full 4 MB tx window with ErrStreamReset.
func TestMuxStreamResetUnblocksWrite(t *testing.T) {
	resetTrigger := make(chan struct{})
	srv := startMuxServer(t, func(s *mux.Stream) {
		<-resetTrigger
		s.CloseWithReason(mux.CloseReset)
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     1,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Fill server rxFIFO (4 MB, acked) and then fill the 4 MB tx window
	// (sitting unacked in server rxRing because server does not Read).
	chunk := make([]byte, mux.StreamWindowSize)
	if _, err := stream.Write(chunk); err != nil {
		t.Fatalf("first window write: %v", err)
	}
	if _, err := stream.Write(chunk); err != nil {
		t.Fatalf("second window write: %v", err)
	}

	aboutToBlock := make(chan struct{})
	writeDone := make(chan error, 1)
	go func() {
		close(aboutToBlock)
		_, werr := stream.Write(make([]byte, 4096))
		writeDone <- werr
	}()

	<-aboutToBlock
	time.Sleep(50 * time.Millisecond)
	close(resetTrigger)

	select {
	case werr := <-writeDone:
		if !errors.Is(werr, mux.ErrStreamReset) {
			t.Fatalf("blocked Write error = %v, want ErrStreamReset", werr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked Write did not unblock on peer reset")
	}

	var rbuf [16]byte
	if _, rerr := stream.Read(rbuf[:]); !errors.Is(rerr, mux.ErrStreamReset) {
		t.Fatalf("Read after reset = %v, want ErrStreamReset", rerr)
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMuxStreamAndSessionReaping verifies that terminated streams are reaped
// from both client and server stream tables and that idle server sessions are
// reaped after IdleTimeout.
func TestMuxStreamAndSessionReaping(t *testing.T) {
	srv := startMuxServerConfig(t, mux.ServerConfig{
		Accept:       echoStream,
		ScanInterval: 20 * time.Millisecond,
		IdleTimeout:  200 * time.Millisecond,
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stopRedial atomic.Bool
	baseDial := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0)
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			if stopRedial.Load() {
				return nil, nil, nil, 0, errors.New("test: redial disabled for idle reap verification")
			}
			return baseDial(dctx, role)
		},
		SessionID:    sid,
		PoolSize:     2,
		PingInterval: time.Hour, // keep session silent so IdleTimeout triggers
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	const numStreams = 20
	for i := 0; i < numStreams; i++ {
		st, err := sess.OpenStream(echoTarget, []byte("ping-stream"))
		if err != nil {
			t.Fatalf("open stream %d: %v", i, err)
		}
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("close stream %d: %v", i, cerr)
		}
		got, err := io.ReadAll(st)
		if err != nil {
			t.Fatalf("read stream %d: %v", i, err)
		}
		if string(got) != "ping-stream" {
			t.Fatalf("stream %d echo = %q, want %q", i, got, "ping-stream")
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sess.StreamCount() == 0 && srv.registry.StreamCount() == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if c, s := sess.StreamCount(), srv.registry.StreamCount(); c != 0 || s != 0 {
		t.Fatalf("streams not reaped: client=%d server=%d", c, s)
	}

	if n := srv.registry.SessionCount(); n != 1 {
		t.Fatalf("expected 1 active server session before idle timeout, got %d", n)
	}

	// Prevent client poolReplenisher from re-creating the server session once
	// the server idle reaper closes the quiet sockets.
	stopRedial.Store(true)

	// Wait for the server registry idle reaper to close and remove the quiet session.
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.registry.SessionCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := srv.registry.SessionCount(); n != 0 {
		t.Fatalf("idle server session not reaped: count=%d", n)
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMuxLocalResetUnblocksRead verifies that calling CloseWithReason(CloseReset)
// locally immediately unblocks a concurrent Read with ErrStreamClosed.
func TestMuxLocalResetUnblocksRead(t *testing.T) {
	srv := startMuxServer(t, func(s *mux.Stream) {
		// Hold the stream open without sending data or closing.
		buf := make([]byte, 16)
		_, _ = s.Read(buf)
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     1,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	stream, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}

	readErr := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, rerr := stream.Read(buf[:])
		readErr <- rerr
	}()

	time.Sleep(40 * time.Millisecond)
	stream.CloseWithReason(mux.CloseReset)

	select {
	case rerr := <-readErr:
		if !errors.Is(rerr, mux.ErrStreamClosed) {
			t.Fatalf("Read after local CloseReset = %v, want ErrStreamClosed", rerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not unblock on local CloseReset")
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMuxStaggeredPoolStartup verifies that Start() returns immediately once
// the first socket attaches (0-RTT) while subsequent pool sockets stagger in.
func TestMuxStaggeredPoolStartup(t *testing.T) {
	srv := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:       sid,
		PoolSize:        3,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Start() blocked for staggered sockets: %v", elapsed)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tracker.dialCount() >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tracker.dialCount() < 3 {
		t.Fatalf("staggered pool did not reach 3 dials: got %d", tracker.dialCount())
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// is not killed by watchdog() when it finally sends data after sitting silent
// longer than FrozenSocketSilence.
func TestMuxIdleThenWriteNotKilled(t *testing.T) {
	srv := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:                makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:           sid,
		PoolSize:            1,
		PingInterval:        time.Hour, // keep socket strictly silent while idle
		ScanInterval:        20 * time.Millisecond,
		FrozenSocketSilence: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	// Stay idle past FrozenSocketSilence before transmitting any data.
	time.Sleep(350 * time.Millisecond)

	st, err := sess.OpenStream(echoTarget, []byte("after-idle-payload"))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("after-idle-payload"))
	if rerr := readExactStream(st, buf); rerr != nil {
		t.Fatalf("read after idle: %v", rerr)
	}
	if string(buf) != "after-idle-payload" {
		t.Fatalf("echo = %q, want after-idle-payload", buf)
	}
	if kills := tracker.dialCount(); kills != 1 {
		t.Fatalf("healthy idle socket was killed/re-dialed: dialCount=%d, want 1", kills)
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

// dropS2CAfterLink wraps a server-side carrier.Link and silently discards S2C
// writes once written > dropAfter, simulating lost STREAM_ACKs right before rotation.
type dropS2CAfterLink struct {
	carrier.Link
	dropAfter int64
	written   atomic.Int64
}

func (c *dropS2CAfterLink) SendBatch(ctx context.Context, p []byte) error {
	if c.written.Add(int64(len(p))) > c.dropAfter {
		return nil
	}
	return c.Link.SendBatch(ctx, p)
}

// TestMuxStalledAckRecovery verifies that when STREAM_ACK frames are lost
// during socket rotation and the stream stalls with txOffset > ackedOffset,
// ackScanner forces RESUME_STREAM on Lane 0 after StallAckTimeout and
// completes the transfer without hanging.
func TestMuxStalledAckRecovery(t *testing.T) {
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
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var serverRecvBytes atomic.Int64
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(s *mux.Stream) {
			defer func() { _ = s.Close() }()
			buf := make([]byte, 32*1024)
			var h = sha256.New()
			for {
				n, rerr := s.Read(buf)
				if n > 0 {
					serverRecvBytes.Add(int64(n))
					_, _ = h.Write(buf[:n])
				}
				if rerr != nil {
					_, _ = s.Write(h.Sum(nil))
					return
				}
			}
		},
		ScanInterval:    20 * time.Millisecond,
		StallAckTimeout: 120 * time.Millisecond,
	})

	var linkID atomic.Uint32
	var connSeq atomic.Int32
	var srvWg sync.WaitGroup
	srvWg.Add(1)
	go func() {
		defer srvWg.Done()
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWg.Add(1)
			go func(c net.Conn) {
				defer srvWg.Done()
				var lnk carrier.Link = newTCPFrameLink(c, linkID.Add(1), carrier.DirectionBidirectional)
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, srvCtx)
				if herr != nil || peer == nil {
					_ = lnk.Close()
					return
				}
				if connSeq.Add(1) == 1 {
					lnk = &dropS2CAfterLink{Link: lnk, dropAfter: 16}
				}
				if aerr := registry.AttachLink(lnk, sealer, opener, peer); aerr != nil {
					_ = lnk.Close()
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		_ = registry.Close()
		srvWg.Wait()
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:                makeDialer(ln.Addr().String(), pub, psk[:], sid, tracker, 8*1024*1024),
		SessionID:           sid,
		PoolSize:            1,
		PingInterval:        time.Hour,
		ScanInterval:        20 * time.Millisecond,
		FrozenSocketSilence: 10 * time.Second,
		StallAckTimeout:     120 * time.Millisecond,
		Drain: mux.DrainConfig{
			MaxBytes:     256 * 1024,
			MaxAge:       time.Hour,
			Grace:        50 * time.Millisecond,
			ScanInterval: 15 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	// Write > StreamWindowSize so the sender must advance ackedOffset via
	// stalled-ACK RESUME_STREAM recovery to finish without timing out.
	payloadLen := mux.StreamWindowSize + 256*1024
	payload := make([]byte, payloadLen)
	if _, rerr := rand.Read(payload); rerr != nil {
		t.Fatal(rerr)
	}
	wantHash := sha256.Sum256(payload)

	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	doneCh := make(chan error, 1)
	go func() {
		if werr := writeAllStream(st, payload, 32*1024); werr != nil {
			doneCh <- werr
			return
		}
		if cerr := st.Close(); cerr != nil {
			doneCh <- cerr
			return
		}
		var gotHash [sha256.Size]byte
		if rerr := readExactStream(st, gotHash[:]); rerr != nil {
			doneCh <- rerr
			return
		}
		if gotHash != wantHash {
			doneCh <- errors.New("sha256 mismatch after stalled-ack recovery")
			return
		}
		doneCh <- nil
	}()

	select {
	case werr := <-doneCh:
		if werr != nil {
			t.Fatalf("stalled-ack recovery failed: %v", werr)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("stalled-ack recovery timed out (serverRecv=%d)", serverRecvBytes.Load())
	}

	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
}

type writeCountingLink struct {
	carrier.Link
	bytesWritten atomic.Int64
}

func (c *writeCountingLink) SendBatch(ctx context.Context, p []byte) error {
	if len(p) > 0 {
		c.bytesWritten.Add(int64(len(p)))
	}
	return c.Link.SendBatch(ctx, p)
}

// TestMuxNoInitialPingAfterAttach verifies that attaching an idle pooled link
// emits zero immediate PING frames and seeds srttNs from handshake RTT.
func TestMuxNoInitialPingAfterAttach(t *testing.T) {
	srv := startMuxServer(t, echoStream)

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	baseDial := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, nil, 0)

	var countedLink *writeCountingLink
	var observedRTT atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, sealer, opener, rtt, derr := baseDial(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			observedRTT.Store(int64(rtt))
			cc := &writeCountingLink{Link: lnk}
			countedLink = cc
			return cc, sealer, opener, rtt, nil
		},
		SessionID:    sid,
		PoolSize:     1,
		PingInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	time.Sleep(100 * time.Millisecond)
	if countedLink == nil {
		t.Fatal("expected dialer to attach one link")
	}
	if got := countedLink.bytesWritten.Load(); got != 0 {
		t.Fatalf("idle link wrote %d data-phase bytes immediately after attach (expected 0; no initial PING)", got)
	}
	if observedRTT.Load() <= 0 {
		t.Fatalf("expected positive handshake RTT from LinkDialer, got %d", observedRTT.Load())
	}
}

// TestMuxIdleSleepZeroWakeups verifies that ackScanner and watchdog stop their
// tickers and park on event-driven wakeup channels when StreamCount() == 0,
// wake up during active transfers, and return to sleep once streams reap.
func TestMuxIdleSleepZeroWakeups(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     1,
		PingInterval: time.Hour,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	waitSleep := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			ackSleep, watchSleep := sess.IsIdleSleeping()
			if (ackSleep && watchSleep) == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		ackSleep, watchSleep := sess.IsIdleSleeping()
		t.Fatalf("idle sleeping state = (ack=%v, watch=%v), want both %v", ackSleep, watchSleep, want)
	}

	// Initially 0 streams -> both workers sleep with stopped tickers.
	waitSleep(true)

	// Open and complete a stream -> workers wake, then return to sleep after reap.
	st, err := sess.OpenStream(echoTarget, []byte("wake-check"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "wake-check" {
		t.Fatalf("echo = %q err=%v", got, err)
	}
	waitSleep(true)
}

// TestMuxIdlePoolScaleDownAndRampUp verifies that idle_pool_timeout scales an
// idle 3-socket pool down to 1 standby socket and ramps back up to 3 sockets
// immediately upon OpenStream.
func TestMuxIdlePoolScaleDownAndRampUp(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:       sid,
		PoolSize:        3,
		PoolDialStagger: 10 * time.Millisecond,
		IdlePoolTimeout: 150 * time.Millisecond,
		PingInterval:    time.Hour,
		ScanInterval:    20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	// Wait for initial pool of 3 sockets.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.LiveSocketCount() < 3 {
		time.Sleep(15 * time.Millisecond)
	}
	if got := sess.LiveSocketCount(); got != 3 {
		t.Fatalf("initial live socket count = %d, want 3", got)
	}

	// Remain idle past IdlePoolTimeout -> v2 pool scales down to 0 idle links.
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.LiveSocketCount() != 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := sess.LiveSocketCount(); got != 0 {
		t.Fatalf("scaled-down live socket count = %d, want 0", got)
	}

	// Open a stream -> data works over standby socket and pool ramps back up to 3.
	st, err := sess.OpenStream(echoTarget, []byte("ramp-up"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != "ramp-up" {
		t.Fatalf("echo after scale-down = %q err=%v", got, err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.LiveSocketCount() < 3 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := sess.LiveSocketCount(); got != 3 {
		t.Fatalf("ramped-up live socket count = %d, want 3", got)
	}
}

// TestMuxServerMemoryBudgetAndPoolReturn verifies that MaxMemoryMB bounds total
// server stream ring growth under multi-MB transfers and returns all ring
// buffers to sync.Pool (TotalRingBytes == 0) once streams terminate and reap.
func TestMuxServerMemoryBudgetAndPoolReturn(t *testing.T) {
	srv := startMuxServerConfig(t, mux.ServerConfig{
		Accept:       echoStream,
		ScanInterval: 20 * time.Millisecond,
		MaxMemoryMB:  1, // 1 MB global server ring budget
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     1,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	// Open 4 concurrent streams pushing 512 KB each (2 MB total). Without the
	// 1 MB budget each stream could grow up to >8 MB; with MaxMemoryMB=1,
	// TotalRingBytes stays strictly bounded and returns to 0 on reap.
	const numStreams = 4
	const perStream = 512 * 1024
	var maxObserved int64
	var obsMu sync.Mutex
	stopObs := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopObs:
				return
			default:
				cur := srv.registry.TotalRingBytes()
				obsMu.Lock()
				if cur > maxObserved {
					maxObserved = cur
				}
				obsMu.Unlock()
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, perStream)
			_, _ = rand.Read(payload)
			want := sha256.Sum256(payload)
			st, oerr := sess.OpenStream(echoTarget, nil)
			if oerr != nil {
				errCh <- oerr
				return
			}
			go func() {
				_ = writeAllStream(st, payload, 32*1024)
				_ = st.Close()
			}()
			got, rerr := io.ReadAll(st)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if sha256.Sum256(got) != want {
				errCh <- errors.New("hash mismatch under memory budget")
			}
		}()
	}
	wg.Wait()
	close(stopObs)
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatal(e)
		}
	}

	obsMu.Lock()
	peak := maxObserved
	obsMu.Unlock()
	if peak <= 0 || peak > 2<<20 {
		t.Fatalf("server peak TotalRingBytes = %d under 1 MB budget, expected in (0, 2 MB]", peak)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && srv.registry.TotalRingBytes() != 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if rem := srv.registry.TotalRingBytes(); rem != 0 {
		t.Fatalf("TotalRingBytes after stream reap = %d, want 0 (rings not returned to pool)", rem)
	}
}

func TestUDPMigrationChaos(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := startMuxServerConfig(t, mux.ServerConfig{
		Accept:       echoStream,
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 20 * time.Millisecond,
	})

	udpSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpSrv.Close() }()
	udpTargetAddr := udpSrv.LocalAddr().(*net.UDPAddr)

	portsCh := make(chan int, 64)
	go func() {
		buf := make([]byte, 16384)
		for {
			n, raddr, rerr := udpSrv.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			select {
			case portsCh <- raddr.Port:
			default:
			}
			_, _ = udpSrv.WriteToUDP(buf[:n], raddr)
		}
	}()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:       sid,
		PoolSize:        3,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.LiveSocketCount() < 3 {
		time.Sleep(15 * time.Millisecond)
	}
	if sess.LiveSocketCount() < 2 {
		t.Fatalf("expected >= 2 live sockets, got %d", sess.LiveSocketCount())
	}

	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatalf("OpenUDPFlow: %v", err)
	}
	defer func() { _ = flow.Close() }()

	target := mux.Target{
		AddrType: 0x01,
		Host:     udpTargetAddr.IP.String(),
		Port:     uint16(udpTargetAddr.Port),
	}

	sendRecv := func(tag string) {
		t.Helper()
		msg := []byte(tag)
		if serr := flow.SendTo(target, msg); serr != nil {
			t.Fatalf("SendTo(%s): %v", tag, serr)
		}
		rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
		defer rcancel()
		pkt, ok := flow.Recv(rctx)
		if !ok {
			t.Fatalf("Recv(%s) timed out or closed", tag)
		}
		if !bytes.Equal(pkt.Payload(), msg) {
			pkt.Release()
			t.Fatalf("echo mismatch for %s", tag)
		}
		pkt.Release()
	}

	for i := 0; i < 4; i++ {
		sendRecv(fmt.Sprintf("pre-kill-%d", i))
	}
	initialPort := <-portsCh

	// Kill two pooled TCP sockets sequentially mid-UDP session and verify
	// FullCone NAT port survival and continuous UDP delivery on remaining sockets.
	for killRound := 1; killRound <= 2; killRound++ {
		if !tracker.killRandom() {
			t.Fatalf("killRound %d: no tracked socket left to kill", killRound)
		}
		// Allow readerLoop teardown to remove the dead socket from snapshot.
		time.Sleep(50 * time.Millisecond)
		for i := 0; i < 4; i++ {
			sendRecv(fmt.Sprintf("post-kill-%d-%d", killRound, i))
		}
	}

drainPorts:
	for {
		select {
		case p := <-portsCh:
			if p != initialPort {
				t.Fatalf("FullCone NAT port changed after TCP migration: got %d, want %d", p, initialPort)
			}
		default:
			break drainPorts
		}
	}
}

func TestUDPDropTailNonBlocking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := startMuxServerConfig(t, mux.ServerConfig{
		Accept:       echoStream,
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 20 * time.Millisecond,
	})
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	// 16 KB/s throttled socket forces queue saturation during burst.
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 16*1024),
		SessionID:       sid,
		PoolSize:        1,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	flow, err := sess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 4096)
	target := mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 9}

	start := time.Now()
	for i := 0; i < 200; i++ {
		if serr := flow.SendTo(target, payload); serr != nil {
			t.Fatalf("SendTo %d failed: %v", i, serr)
		}
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("UDP burst blocked caller for %v (expected non-blocking Drop-Tail)", elapsed)
	}
	_ = flow.Close()
}

// BenchmarkMuxStreamThroughput measures sustained mux Stream throughput and
// per-MB allocation cost over a real local client-server mux session.
func BenchmarkMuxStreamThroughput(b *testing.B) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		b.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		b.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		b.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(s *mux.Stream) {
			defer func() { _ = s.Close() }()
			buf := make([]byte, 32*1024)
			for {
				n, rerr := s.Read(buf)
				if n > 0 {
					w := 0
					for w < n {
						m, werr := s.Write(buf[w:n])
						if werr != nil {
							return
						}
						w += m
					}
				}
				if rerr != nil {
					return
				}
			}
		},
	})
	var nextBenchLinkID atomic.Uint32
	var srvWg sync.WaitGroup
	srvWg.Add(1)
	go func() {
		defer srvWg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWg.Add(1)
			go func(conn net.Conn) {
				defer srvWg.Done()
				lnk := newTCPFrameLink(conn, nextBenchLinkID.Add(1), carrier.DirectionBidirectional)
				p, s, o, herr := crypto.ServerHandshakeLink(ctx, lnk, srvCtx)
				if herr != nil || p == nil {
					_ = lnk.Close()
					return
				}
				if aerr := registry.AttachLink(lnk, s, o, p); aerr != nil {
					_ = lnk.Close()
				}
			}(c)
		}
	}()
	b.Cleanup(func() {
		cancel()
		_ = ln.Close()
		_ = registry.Close()
		srvWg.Wait()
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		b.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:      makeDialer(ln.Addr().String(), pub, psk[:], sid, nil, 0),
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		b.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		b.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const chunkBytes = 1 << 20 // 1 MB per iteration
	payload := make([]byte, chunkBytes)
	_, _ = rand.Read(payload)
	recvBuf := make([]byte, 32*1024)

	reqCh := make(chan struct{}, 1)
	ackCh := make(chan error, 1)
	go func() {
		for range reqCh {
			ackCh <- writeAllStream(st, payload, 32*1024)
		}
	}()
	defer close(reqCh)

	b.ReportAllocs()
	b.SetBytes(chunkBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reqCh <- struct{}{}
		rem := chunkBytes
		for rem > 0 {
			want := len(recvBuf)
			if rem < want {
				want = rem
			}
			n, rerr := st.Read(recvBuf[:want])
			if rerr != nil {
				b.Fatal(rerr)
			}
			rem -= n
		}
		if err := <-ackCh; err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

// TestMuxHalfCloseClientCloseWriteServer256KB verifies TCP half-close tail
// preservation: the server writes 256 KB and immediately sends CloseEOF (FIN),
// the client calls CloseWrite() first and reads later, and must receive all
// 256 KB up to a clean io.EOF.
func TestMuxHalfCloseClientCloseWriteServer256KB(t *testing.T) {
	const payloadLen = 256 * 1024
	payload := make([]byte, payloadLen)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(payload)

	serverDone := make(chan error, 1)
	srv := startMuxServer(t, func(s *mux.Stream) {
		if err := writeAllStream(s, payload, 16*1024); err != nil {
			serverDone <- err
			return
		}
		serverDone <- s.Close()
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:         makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:    sid,
		PoolSize:     1,
		ScanInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := st.CloseWrite(); cerr != nil {
		t.Fatalf("client CloseWrite: %v", cerr)
	}
	// Pause intentionally so server writes + FIN arrive before client begins reading.
	time.Sleep(150 * time.Millisecond)

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("client ReadAll after CloseWrite: %v", err)
	}
	if len(got) != payloadLen {
		t.Fatalf("received %d bytes, want %d", len(got), payloadLen)
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatal("256 KB payload hash mismatch after half-close")
	}
	if serr := <-serverDone; serr != nil {
		t.Fatalf("server write/close: %v", serr)
	}
}

// TestMuxZeroLenRead verifies that Read(make([]byte, 0)) returns immediately
// without blocking or consuming buffered data or window space.
func TestMuxZeroLenRead(t *testing.T) {
	srv := startMuxServer(t, func(s *mux.Stream) {
		defer func() { _ = s.Close() }()
		time.Sleep(60 * time.Millisecond)
		_, _ = s.Write([]byte("after-zero-read"))
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:      makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var n0 int
	var err0 error
	go func() {
		n0, err0 = st.Read(make([]byte, 0))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Read(make([]byte, 0)) blocked")
	}
	if n0 != 0 || err0 != nil {
		t.Fatalf("Read(0) = (%d, %v), want (0, nil)", n0, err0)
	}

	got, err := io.ReadAll(st)
	if err != nil || string(got) != "after-zero-read" {
		t.Fatalf("ReadAll = (%q, %v), want (%q, nil)", got, err, "after-zero-read")
	}
	if nEOF, errEOF := st.Read(make([]byte, 0)); nEOF != 0 || !errors.Is(errEOF, io.EOF) {
		t.Fatalf("Read(0) at EOF = (%d, %v), want (0, io.EOF)", nEOF, errEOF)
	}
	st.CloseWithReason(mux.CloseReset)
	if nCls, errCls := st.Read(make([]byte, 0)); nCls != 0 || !errors.Is(errCls, mux.ErrStreamClosed) {
		t.Fatalf("Read(0) after CloseReset = (%d, %v), want (0, ErrStreamClosed)", nCls, errCls)
	}
}

// TestMuxStreamDeadlines verifies that SetReadDeadline / SetWriteDeadline wake
// already-blocked Read / Write goroutines immediately and that clearing a read
// deadline preserves buffered rxFIFO bytes.
func TestMuxStreamDeadlines(t *testing.T) {
	srvSend := make(chan []byte, 1)
	pauseRead := make(chan struct{})
	srv := startMuxServer(t, func(s *mux.Stream) {
		defer func() { _ = s.Close() }()
		if data := <-srvSend; len(data) > 0 {
			_, _ = s.Write(data)
		}
		<-pauseRead
	})
	t.Cleanup(func() { close(pauseRead) })

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:      makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Blocked Read woken immediately by SetReadDeadline in the past.
	readErrCh := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, rerr := st.Read(buf[:])
		readErrCh <- rerr
	}()
	time.Sleep(30 * time.Millisecond)
	_ = st.SetReadDeadline(time.Now().Add(-time.Second))
	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("past SetReadDeadline err = %v, want os.ErrDeadlineExceeded", rerr)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("past SetReadDeadline did not wake blocked Read")
	}

	// 2. Blocked Read woken by 20ms SetReadDeadline, and buffered data sent
	// concurrently/before clearing deadline is preserved after SetReadDeadline(zero).
	go func() {
		var buf [64]byte
		_, rerr := st.Read(buf[:])
		readErrCh <- rerr
	}()
	time.Sleep(20 * time.Millisecond)
	_ = st.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("20ms SetReadDeadline err = %v, want os.ErrDeadlineExceeded", rerr)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("20ms SetReadDeadline did not wake blocked Read")
	}

	// Send bytes from server, ensure expired deadline still rejects Read without
	// dropping rxFIFO, then clear deadline and read the buffered bytes intact.
	srvSend <- []byte("buffered-across-deadline")
	time.Sleep(50 * time.Millisecond)
	var tmp [64]byte
	if _, rerr := st.Read(tmp[:]); !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("expired deadline Read = %v, want os.ErrDeadlineExceeded", rerr)
	}
	_ = st.SetReadDeadline(time.Time{})
	want := "buffered-across-deadline"
	got := make([]byte, len(want))
	if err := readExactStream(st, got); err != nil || string(got) != want {
		t.Fatalf("Read after clearing deadline = (%q, %v), want (%q, nil)", got, err, want)
	}

	// 3. Blocked Write (window filled to 4 MB because server isn't reading)
	// woken immediately by SetWriteDeadline.
	writeErrCh := make(chan error, 1)
	go func() {
		chunk := make([]byte, 256*1024)
		for {
			if _, werr := st.Write(chunk); werr != nil {
				writeErrCh <- werr
				return
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	_ = st.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	select {
	case werr := <-writeErrCh:
		if !errors.Is(werr, os.ErrDeadlineExceeded) {
			t.Fatalf("SetWriteDeadline err = %v, want os.ErrDeadlineExceeded", werr)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetWriteDeadline did not wake blocked Write")
	}
	st.CloseWithReason(mux.CloseReset)
}

// TestMuxOSSleepRecovery verifies that killing dead sockets / stale watchdog
// timestamps (simulating a sudden forward time jump after OS sleep) cleanly
// tears down frozen sockets and replenishes the pool without deadlocking.
func TestMuxOSSleepRecovery(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:                makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0),
		SessionID:           sid,
		PoolSize:            2,
		PingInterval:        40 * time.Millisecond,
		ScanInterval:        15 * time.Millisecond,
		FrozenSocketSilence: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.LiveSocketCount() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if sess.LiveSocketCount() < 2 {
		t.Fatalf("expected 2 live sockets, got %d", sess.LiveSocketCount())
	}

	// Open a stream, write initial traffic, then blackhole existing sockets to
	// simulate NAT/TCP death across an OS sleep cycle.
	st, err := sess.OpenStream(echoTarget, []byte("pre-sleep"))
	if err != nil {
		t.Fatal(err)
	}
	pre := make([]byte, len("pre-sleep"))
	if err := readExactStream(st, pre); err != nil || string(pre) != "pre-sleep" {
		t.Fatalf("pre-sleep echo: (%q, %v)", pre, err)
	}

	for tracker.killRandom() {
	}

	// Write post-wake data: watchdog + pinger detect the dead sockets and
	// poolReplenisher dials fresh sockets so the stream completes without drop.
	if _, werr := st.Write([]byte("-post-wake")); werr != nil {
		t.Fatalf("post-wake write: %v", werr)
	}
	post := make([]byte, len("-post-wake"))
	if rerr := readExactStream(st, post); rerr != nil || string(post) != "-post-wake" {
		t.Fatalf("post-wake echo failed: (%q, %v)", post, rerr)
	}
	_ = st.Close()
}

// TestMigrationInitiatorRetransmitsFullWindowUnderCrossTraffic verifies that
// when a client socket carrying >512 KB of unacknowledged in-flight data is
// reset mid-flight while another stream keeps generating continuous receive
// cross-traffic on the surviving socket, needMigrationRetx retransmits the
// entire missing window immediately without byte loss or stallScanTick deadlock.
func TestMigrationInitiatorRetransmitsFullWindowUnderCrossTraffic(t *testing.T) {
	var serverHold sync.WaitGroup
	serverHold.Add(1)
	unblockServer := make(chan struct{})
	var closeUnblock sync.Once
	releaseServer := func() {
		closeUnblock.Do(func() {
			close(unblockServer)
			serverHold.Done()
		})
	}
	defer releaseServer()

	var mainStreamID atomic.Uint32
	srv := startMuxServerConfig(t, mux.ServerConfig{
		Accept: func(s *mux.Stream) {
			if s.Target.Host == "cross.test" {
				echoStream(s)
				return
			}
			mainStreamID.Store(s.ID())
			defer func() { _ = s.Close() }()
			<-unblockServer
			data, rerr := io.ReadAll(s)
			if rerr != nil {
				return
			}
			sum := sha256.Sum256(data)
			_, _ = s.Write(sum[:])
		},
		ScanInterval:    20 * time.Millisecond,
		StallAckTimeout: 200 * time.Millisecond,
	})

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var muLinks sync.Mutex
	var links []carrier.Link
	baseDial := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, newConnTracker(), 0)
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, sl, op, rtt, derr := baseDial(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			muLinks.Lock()
			idx := len(links)
			links = append(links, lnk)
			muLinks.Unlock()
			if idx == 0 {
				return &throttleLink{Link: lnk, rate: 256 * 1024}, sl, op, rtt, nil
			}
			return lnk, sl, op, rtt, nil
		},
		SessionID:       sid,
		PoolSize:        2,
		PoolDialStagger: 5 * time.Millisecond,
		ScanInterval:    20 * time.Millisecond,
		StallAckTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sess.LiveSocketCount() < 2 {
		time.Sleep(10 * time.Millisecond)
	}

	// Stream 1: push 1 MB (> 512 KB) onto socket 0 and half-close write side.
	const payloadSize = 1 << 20
	payload := make([]byte, payloadSize)
	if _, rerr := rand.Read(payload); rerr != nil {
		t.Fatal(rerr)
	}
	wantHash := sha256.Sum256(payload)

	mainSt, err := sess.OpenStream(mux.Target{AddrType: 0x03, Host: "main.test", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Stream 2: continuous cross-traffic echo on the second socket every 10ms so
	// lastRecvNs on the surviving socket is perpetually fresh.
	crossSt, err := sess.OpenStream(mux.Target{AddrType: 0x03, Host: "cross.test", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stopCross := make(chan struct{})
	var crossWg sync.WaitGroup
	crossWg.Add(1)
	go func() {
		defer crossWg.Done()
		var ping [32]byte
		var pong [32]byte
		for {
			select {
			case <-stopCross:
				return
			default:
			}
			if _, werr := crossSt.Write(ping[:]); werr != nil {
				return
			}
			if rerr := readExactStream(crossSt, pong[:]); rerr != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer func() {
		close(stopCross)
		_ = crossSt.Close()
		crossWg.Wait()
	}()

	doneCh := make(chan error, 1)
	go func() {
		if werr := writeAllStream(mainSt, payload, 32*1024); werr != nil {
			doneCh <- werr
			return
		}
		if cerr := mainSt.CloseWrite(); cerr != nil {
			doneCh <- cerr
			return
		}
		var gotHash [sha256.Size]byte
		if rerr := readExactStream(mainSt, gotHash[:]); rerr != nil {
			doneCh <- rerr
			return
		}
		if gotHash != wantHash {
			doneCh <- errors.New("sha256 mismatch after initiator migration under cross-traffic")
			return
		}
		doneCh <- nil
	}()

	// Let ~64 KB cross socket 0 while >900 KB remains unacked in flight, then
	// kill socket 0 and release the server reader.
	time.Sleep(120 * time.Millisecond)
	muLinks.Lock()
	sock0 := links[0]
	muLinks.Unlock()
	_ = sock0.Close()
	releaseServer()

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("initiator migration failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("initiator migration deadlocked under cross-stream traffic")
	}
}
