package mux

import (
	"context"
	"crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestUploadBucketZeroRate(t *testing.T) {
	if b := newUploadTokenBucket(0); b != nil {
		t.Fatalf("newUploadTokenBucket(0) = %v, want nil", b)
	}
	if b := newUploadTokenBucket(-5); b != nil {
		t.Fatalf("newUploadTokenBucket(-5) = %v, want nil", b)
	}
	var nilBucket *uploadTokenBucket
	done := make(chan struct{})
	nilBucket.wait(done, time.Time{}, 65536)
	if !nilBucket.tryInteractive(256) {
		t.Fatal("nil bucket tryInteractive should return true")
	}
}

func TestUploadBucketInitialBurst(t *testing.T) {
	b := newUploadTokenBucket(0.5)
	done := make(chan struct{})

	start := time.Now()
	b.wait(done, time.Time{}, uploadPacerBurstBytes)
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("initial burst (%d B) took %v, want immediate", uploadPacerBurstBytes, elapsed)
	}
}

func TestUploadBucketFractionalRate(t *testing.T) {
	cases := []struct {
		name     string
		mbps     float64
		chunk    int
		total    int
		minRatio float64
		maxRatio float64
	}{
		{name: "0.5Mbps", mbps: 0.5, chunk: 4096, total: 24576, minRatio: 0.65, maxRatio: 1.35},
		{name: "1.0Mbps", mbps: 1.0, chunk: 8192, total: 49152, minRatio: 0.65, maxRatio: 1.35},
		{name: "1.5Mbps", mbps: 1.5, chunk: 8192, total: 65536, minRatio: 0.65, maxRatio: 1.35},
		{name: "1000Mbps", mbps: 1000.0, chunk: 32768, total: 16 << 20, minRatio: 0.55, maxRatio: 1.50},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newUploadTokenBucket(tc.mbps)
			done := make(chan struct{})
			// Drain initial burst completely so we measure steady-state pacing.
			b.wait(done, time.Time{}, uploadPacerBurstBytes)

			start := time.Now()
			for sent := 0; sent < tc.total; sent += tc.chunk {
				n := tc.chunk
				if sent+n > tc.total {
					n = tc.total - sent
				}
				b.wait(done, time.Time{}, n)
			}
			elapsed := time.Since(start)
			if elapsed <= 0 {
				t.Fatalf("elapsed=%v, want > 0", elapsed)
			}
			actualMbps := float64(tc.total) * 8.0 / elapsed.Seconds() / 1_000_000.0
			ratio := actualMbps / tc.mbps
			if ratio < tc.minRatio || ratio > tc.maxRatio {
				t.Fatalf("rate %.2f Mbps: got %.2f Mbps (ratio %.2f, want [%.2f, %.2f]) in %v",
					tc.mbps, actualMbps, ratio, tc.minRatio, tc.maxRatio, elapsed)
			}
		})
	}
}

func TestUploadBucketCancellation(t *testing.T) {
	b := newUploadTokenBucket(0.5)
	done := make(chan struct{})
	b.wait(done, time.Time{}, uploadPacerBurstBytes)

	go func() {
		time.Sleep(25 * time.Millisecond)
		close(done)
	}()

	start := time.Now()
	// 64 KiB at 0.5 Mbps would take ~1.05s without cancellation.
	b.wait(done, time.Time{}, 64<<10)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("wait did not exit promptly on done close: %v", elapsed)
	}
	// Already-closed done returns immediately.
	start = time.Now()
	b.wait(done, time.Time{}, 64<<10)
	if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
		t.Fatalf("wait with closed done took %v", elapsed)
	}
}

func TestUploadBucketReadDeadlineDebtCarryover(t *testing.T) {
	// 1 Mbps = 125,000 B/s.
	b := newUploadTokenBucket(1.0)
	done := make(chan struct{})
	b.wait(done, time.Time{}, uploadPacerBurstBytes)

	// Interrupt a 50,000 B wait (400 ms cost) after a 20 ms deadline.
	dl := time.Now().Add(20 * time.Millisecond)
	start := time.Now()
	b.wait(done, dl, 50_000)
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("deadline-interrupted wait took %v, expected ~20ms", d)
	}

	// The remaining ~380 ms of unpaid debt MUST carry over into the next call
	// so repeated short read deadlines cannot erode the upload cap.
	start2 := time.Now()
	b.wait(done, time.Time{}, 1000)
	if d := time.Since(start2); d < 250*time.Millisecond {
		t.Fatalf("debt did not carry over after deadline expiry: follow-up wait took only %v (want >= 250ms)", d)
	}
}

func TestUploadBucketMultipleIndependentInstances(t *testing.T) {
	bSlow := newUploadTokenBucket(0.5)
	bFast := newUploadTokenBucket(50.0)
	done := make(chan struct{})

	bSlow.wait(done, time.Time{}, uploadPacerBurstBytes)
	bFast.wait(done, time.Time{}, uploadPacerBurstBytes)

	var wg sync.WaitGroup
	var fastDur time.Duration
	wg.Add(2)
	go func() {
		defer wg.Done()
		bSlow.wait(done, time.Time{}, 16384)
	}()
	go func() {
		defer wg.Done()
		s := time.Now()
		bFast.wait(done, time.Time{}, 65536)
		fastDur = time.Since(s)
	}()
	wg.Wait()

	if fastDur > 150*time.Millisecond {
		t.Fatalf("fast bucket was affected by slow bucket: took %v", fastDur)
	}
}

// setupPacedMuxPair builds a direct in-memory client/server Session pair with
// server-side MaxUploadMbps enabled.
func setupPacedMuxPair(t *testing.T, serverMaxUploadMbps float64, onStream func(*Stream), onUDP func(*UDPFlow)) (*Session, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var sessID [crypto.SessionIDLen]byte
	_, _ = rand.Read(sessID[:])

	cliLink, srvLink := newPipeLinkPair(1, carrier.DirectionBidirectional)
	cliS, cliO, srvS, srvO := testCryptoPair(t, crypto.CipherAES256GCM)

	reg := NewServerRegistry(ctx, ServerConfig{
		IdleTimeout:   30 * time.Second,
		MaxUploadMbps: serverMaxUploadMbps,
		Accept:        onStream,
		AcceptUDP:     onUDP,
	})
	if err := reg.AttachLink(srvLink, srvS, srvO, &crypto.PeerInfo{
		SessionID: sessID,
		Role:      crypto.RoleBidirectional,
		UserName:  "paced-user",
	}); err != nil {
		cancel()
		t.Fatalf("server AttachLink: %v", err)
	}

	cliSess := newSession(ctx, sessID, true)
	if err := cliSess.attachLinkWithRTT(cliLink, 1, crypto.RoleBidirectional, cliS, cliO, 0); err != nil {
		cancel()
		t.Fatalf("client attachLinkWithRTT: %v", err)
	}

	cleanup := func() {
		_ = cliSess.Close()
		_ = reg.Close()
		cancel()
	}
	return cliSess, cleanup
}

// TestUploadCapSmallFramesNoBypass verifies that neither a single stream
// sending small (< 512 B) frames nor a burst of fresh 8 KiB streams can
// bypass ServerConfig.MaxUploadMbps, while genuine interactive traffic stays
// low-latency under bulk load.
func TestUploadCapSmallFramesNoBypass(t *testing.T) {
	t.Run("SingleStreamSmallFrames", func(t *testing.T) {
		const capMbps = 1.0 // 125 KB/s
		// Total 256 KiB (128 KiB burst + 128 KiB paced => >= ~0.9s at 1 Mbps).
		const totalBytes = 256 << 10
		const frameSize = 300 // strictly < realtimeDataLen (512 B)

		doneCh := make(chan time.Duration, 1)
		cli, cleanup := setupPacedMuxPair(t, capMbps, func(st *Stream) {
			defer func() { _ = st.Close() }()
			buf := make([]byte, 4096)
			start := time.Now()
			var got int
			for got < totalBytes {
				n, rerr := st.Read(buf)
				got += n
				if rerr != nil {
					break
				}
			}
			doneCh <- time.Since(start)
		}, nil)
		defer cleanup()

		cst, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		chunk := make([]byte, frameSize)
		for sent := 0; sent < totalBytes; {
			n := frameSize
			if sent+n > totalBytes {
				n = totalBytes - sent
			}
			if _, werr := cst.Write(chunk[:n]); werr != nil {
				t.Fatalf("Write: %v", werr)
			}
			sent += n
		}
		_ = cst.CloseWrite()

		elapsed := <-doneCh
		// 128 KiB burst is free; remaining 128 KiB at 1 Mbps takes ~1.048s.
		if elapsed < 700*time.Millisecond {
			t.Fatalf("small-frame stream bypassed 1 Mbps cap: 256 KiB read in %v (want >= 700ms)", elapsed)
		}
	})

	t.Run("TwentyFresh8KiBStreams", func(t *testing.T) {
		const capMbps = 1.0 // 125 KB/s
		const numStreams = 28
		const perStream = 8 << 10 // 8 KiB each => 224 KiB total

		var (
			srvDoneCount   atomic.Int64
			deliveredBytes atomic.Int64
			allSrvDone     = make(chan struct{})
			srvErrCh       = make(chan error, numStreams)
		)
		cli, cleanup := setupPacedMuxPair(t, capMbps, func(st *Stream) {
			defer func() {
				_ = st.Close()
				if srvDoneCount.Add(1) == numStreams {
					close(allSrvDone)
				}
			}()
			n, rerr := io.Copy(io.Discard, st)
			deliveredBytes.Add(n)
			if rerr != nil {
				srvErrCh <- rerr
			}
		}, nil)
		defer cleanup()

		start := time.Now()
		payload := make([]byte, perStream)
		cliErrCh := make(chan error, numStreams)
		var cliWG sync.WaitGroup
		for i := 0; i < numStreams; i++ {
			cliWG.Add(1)
			go func() {
				defer cliWG.Done()
				cst, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
				if err != nil {
					cliErrCh <- err
					return
				}
				// Write in 320-byte chunks (< 512 B).
				for off := 0; off < len(payload); off += 320 {
					end := off + 320
					if end > len(payload) {
						end = len(payload)
					}
					if _, werr := cst.Write(payload[off:end]); werr != nil {
						cliErrCh <- werr
						_ = cst.Close()
						return
					}
				}
				_ = cst.Close()
			}()
		}
		cliWG.Wait()
		close(cliErrCh)
		for err := range cliErrCh {
			t.Fatalf("client stream error: %v", err)
		}
		select {
		case <-allSrvDone:
		case <-time.After(15 * time.Second):
			t.Fatalf("timed out waiting for server streams: done=%d/%d", srvDoneCount.Load(), numStreams)
		}
		close(srvErrCh)
		for err := range srvErrCh {
			t.Fatalf("server io.Copy error: %v", err)
		}
		if got := deliveredBytes.Load(); got != numStreams*perStream {
			t.Fatalf("delivered bytes = %d, want %d", got, numStreams*perStream)
		}
		elapsed := time.Since(start)
		if elapsed < 500*time.Millisecond {
			t.Fatalf("multi-stream 8KiB attack bypassed 1 Mbps cap: %d KiB delivered in %v (want >= 500ms)",
				numStreams*8, elapsed)
		}
	})

	t.Run("Sub4KiBFreshStreamsAttack", func(t *testing.T) {
		const capMbps = 1.0    // 125 KB/s
		const numStreams = 64  // 64 fresh streams
		const perStream = 3584 // 3.5 KiB each (< 4 KiB) => 224 KiB total
		const chunkSize = 400  // strictly < 512 B realtime threshold

		var (
			srvDoneCount   atomic.Int64
			deliveredBytes atomic.Int64
			allSrvDone     = make(chan struct{})
			srvErrCh       = make(chan error, numStreams)
		)
		cli, cleanup := setupPacedMuxPair(t, capMbps, func(st *Stream) {
			defer func() {
				_ = st.Close()
				if srvDoneCount.Add(1) == numStreams {
					close(allSrvDone)
				}
			}()
			n, rerr := io.Copy(io.Discard, st)
			deliveredBytes.Add(n)
			if rerr != nil {
				srvErrCh <- rerr
			}
		}, nil)
		defer cleanup()

		start := time.Now()
		payload := make([]byte, perStream)
		cliErrCh := make(chan error, numStreams)
		var cliWG sync.WaitGroup
		for i := 0; i < numStreams; i++ {
			cliWG.Add(1)
			go func() {
				defer cliWG.Done()
				cst, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 443}, nil)
				if err != nil {
					cliErrCh <- err
					return
				}
				for off := 0; off < len(payload); off += chunkSize {
					end := min(off+chunkSize, len(payload))
					if _, werr := cst.Write(payload[off:end]); werr != nil {
						cliErrCh <- werr
						_ = cst.Close()
						return
					}
				}
				_ = cst.Close()
			}()
		}
		cliWG.Wait()
		close(cliErrCh)
		for err := range cliErrCh {
			t.Fatalf("client sub-4KiB stream error: %v", err)
		}
		select {
		case <-allSrvDone:
		case <-time.After(15 * time.Second):
			t.Fatalf("timed out waiting for sub-4KiB server streams: done=%d/%d", srvDoneCount.Load(), numStreams)
		}
		close(srvErrCh)
		for err := range srvErrCh {
			t.Fatalf("server sub-4KiB io.Copy error: %v", err)
		}
		if got := deliveredBytes.Load(); got != numStreams*perStream {
			t.Fatalf("sub-4KiB delivered bytes = %d, want %d", got, numStreams*perStream)
		}
		elapsed := time.Since(start)
		if elapsed < 500*time.Millisecond {
			t.Fatalf("sub-4KiB multi-stream attack bypassed 1 Mbps cap: %d bytes delivered in %v (want >= 500ms)",
				numStreams*perStream, elapsed)
		}
	})

	t.Run("InteractiveAndUDPRemainFastUnderBulk", func(t *testing.T) {
		const capMbps = 1.0
		const burstPastThreshold = 160 << 10 // > 128 KiB burst so pacer is deterministically active

		bulkPacingReady := make(chan struct{})
		var bulkReadyOnce sync.Once

		cli, cleanup := setupPacedMuxPair(t, capMbps, func(st *Stream) {
			defer func() { _ = st.Close() }()
			if st.Target.Port == 9999 {
				buf := make([]byte, 16<<10)
				var total int64
				for {
					n, rerr := st.Read(buf)
					if n > 0 {
						total += int64(n)
						if total >= burstPastThreshold {
							bulkReadyOnce.Do(func() { close(bulkPacingReady) })
						}
					}
					if rerr != nil {
						return
					}
				}
			}
			buf := make([]byte, 256)
			n, _ := st.Read(buf)
			if n > 0 {
				_, _ = st.Write(buf[:n])
			}
		}, func(flow *UDPFlow) {
			defer func() { _ = flow.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for {
				pkt, ok := flow.Recv(ctx)
				if !ok {
					return
				}
				_ = flow.SendRaw(pkt.AddrPrefix(), pkt.Payload())
				pkt.Release()
			}
		})
		defer cleanup()

		bulk, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 9999}, nil)
		if err != nil {
			t.Fatalf("OpenStream bulk: %v", err)
		}
		defer func() { _ = bulk.Close() }()
		bulkBuf := make([]byte, 32<<10)
		go func() {
			for i := 0; i < 12; i++ {
				if _, werr := bulk.Write(bulkBuf); werr != nil {
					return
				}
			}
		}()

		select {
		case <-bulkPacingReady:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for bulk stream to exceed burst threshold")
		}

		// 1. Genuine small interactive TCP request (39 B) must stay fast.
		ist, err := cli.OpenStream(Target{AddrType: 0x01, Host: "1.1.1.1", Port: 80}, nil)
		if err != nil {
			t.Fatalf("OpenStream interactive: %v", err)
		}
		defer func() { _ = ist.Close() }()
		req := []byte("HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		t0 := time.Now()
		if _, werr := ist.Write(req); werr != nil {
			t.Fatalf("interactive Write: %v", werr)
		}
		resp := make([]byte, len(req))
		if _, rerr := io.ReadFull(ist, resp); rerr != nil {
			t.Fatalf("interactive ReadFull: %v", rerr)
		}
		if rtt := time.Since(t0); rtt > 350*time.Millisecond {
			t.Fatalf("interactive small request stalled behind bulk pacer: rtt=%v", rtt)
		}

		// 2. Real UDP datagram echo must stay fast while bulk is actively paced.
		udpFlow, err := cli.OpenUDPFlow()
		if err != nil {
			t.Fatalf("OpenUDPFlow: %v", err)
		}
		defer func() { _ = udpFlow.Close() }()
		udpPayload := []byte("udp-ping-under-bulk")
		udpT0 := time.Now()
		if err := udpFlow.SendTo(Target{AddrType: 0x01, Host: "8.8.8.8", Port: 53}, udpPayload); err != nil {
			t.Fatalf("UDP SendTo: %v", err)
		}
		recvCtx, recvCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer recvCancel()
		pkt, ok := udpFlow.Recv(recvCtx)
		if !ok {
			t.Fatal("timed out waiting for UDP echo under bulk load")
		}
		gotUDP := string(pkt.Payload())
		pkt.Release()
		if gotUDP != string(udpPayload) {
			t.Fatalf("UDP echo payload = %q, want %q", gotUDP, string(udpPayload))
		}
		if udpRTT := time.Since(udpT0); udpRTT > 350*time.Millisecond {
			t.Fatalf("UDP datagram stalled behind bulk pacer: rtt=%v", udpRTT)
		}
	})
}
