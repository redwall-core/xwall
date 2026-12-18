package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/carrier/xmine"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

// ---- percentile helpers ------------------------------------------------------

func benchPercentile(ds []time.Duration, p float64) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), ds...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	if len(cp) == 1 {
		return cp[0]
	}
	pos := p / 100 * float64(len(cp)-1)
	lo := int(pos)
	hi := lo + 1
	if hi >= len(cp) {
		return cp[len(cp)-1]
	}
	frac := pos - float64(lo)
	return cp[lo] + time.Duration(frac*float64(cp[hi]-cp[lo]))
}

func benchMs(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// ---- ordered one-way latency proxy -------------------------------------------

type benchLatencyProxy struct {
	addr     string
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	links    []*benchLatencyLink
	delay    time.Duration
}

type benchLatencyLink struct {
	client   net.Conn
	upstream net.Conn
	closeCh  chan struct{}
	once     sync.Once
}

func startBenchLatencyProxy(tb testing.TB, target string, oneWayDelay time.Duration) *benchLatencyProxy {
	tb.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		tb.Fatal(err)
	}
	p := &benchLatencyProxy{addr: ln.Addr().String(), listener: ln, ctx: ctx, cancel: cancel, delay: oneWayDelay}
	p.wg.Add(1)
	go p.acceptLoop(target)
	tb.Cleanup(p.close)
	return p
}

func (p *benchLatencyProxy) acceptLoop(target string) {
	defer p.wg.Done()
	for {
		c, err := p.listener.Accept()
		if err != nil {
			return
		}
		up, err := new(net.Dialer).DialContext(p.ctx, "tcp", target)
		if err != nil {
			_ = c.Close()
			continue
		}
		link := &benchLatencyLink{client: c, upstream: up, closeCh: make(chan struct{})}
		p.mu.Lock()
		p.links = append(p.links, link)
		p.mu.Unlock()
		p.wg.Add(2)
		go link.pipeDelayed(c, up, p.delay, &p.wg)
		go link.pipeDelayed(up, c, p.delay, &p.wg)
	}
}

func (l *benchLatencyLink) pipeDelayed(dst, src net.Conn, delay time.Duration, wg *sync.WaitGroup) {
	defer wg.Done()
	type delayedChunk struct {
		data []byte
		due  time.Time
	}
	// Due timestamps preserve ordering while allowing packets to pipeline through
	// the emulated propagation delay. The queue is deliberately deep enough that
	// the harness itself does not become a bandwidth bottleneck: excess buffering
	// remains governed by TCP and by the xwall scheduler under test.
	q := make(chan delayedChunk, 512)
	go func() {
		defer close(q)
		buf := make([]byte, 16*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				select {
				case q <- delayedChunk{data: cp, due: time.Now().Add(delay)}:
				case <-l.closeCh:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for item := range q {
		if wait := time.Until(item.due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-l.closeCh:
				t.Stop()
				return
			}
		}
		data := item.data
		for off := 0; off < len(data); {
			n, err := dst.Write(data[off:])
			if err != nil {
				l.close()
				return
			}
			off += n
		}
	}
	l.close()
}

func (l *benchLatencyLink) close() {
	l.once.Do(func() {
		close(l.closeCh)
		_ = l.client.Close()
		_ = l.upstream.Close()
	})
}

func (p *benchLatencyProxy) close() {
	p.cancel()
	_ = p.listener.Close()
	p.mu.Lock()
	links := append([]*benchLatencyLink(nil), p.links...)
	p.mu.Unlock()
	for _, l := range links {
		l.close()
	}
	p.wg.Wait()
}

// ---- stream measurement primitives ------------------------------------------

func benchOpenEchoTTFB(sess *mux.Session) (time.Duration, error) {
	start := time.Now()
	st, err := sess.OpenStream(echoTarget, []byte{0x42})
	if err != nil {
		return 0, err
	}
	defer func() { _ = st.Close() }()
	if err := st.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return 0, err
	}
	var one [1]byte
	if _, err := io.ReadFull(st, one[:]); err != nil {
		return 0, err
	}
	if one[0] != 0x42 {
		return 0, fmt.Errorf("echo byte = %#x", one[0])
	}
	return time.Since(start), nil
}

func benchTinyRTT(st *mux.Stream) (time.Duration, error) {
	msg := bytes.Repeat([]byte{0x42}, 64)
	if err := st.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := st.Write(msg); err != nil {
		return 0, err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		return 0, err
	}
	if !bytes.Equal(got, msg) {
		return 0, errors.New("tiny echo mismatch")
	}
	_ = st.SetDeadline(time.Time{})
	return time.Since(start), nil
}

func benchColdTTFB(tb testing.TB, srv *compServer, serverAddr string) time.Duration {
	tb.Helper()
	start := time.Now()
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		tb.Fatal(err)
	}
	cfg := compClientConfig(tb, serverAddr, "", srv.pub, srv.psk, 1, false)
	sess := compStartSession(context.Background(), tb, cfg, sid, 1, false, func(c *mux.ClientConfig) {
		c.PoolDialStagger = time.Millisecond
	})
	defer func() { _ = sess.Close() }()
	if _, err := benchOpenEchoTTFB(sess); err != nil {
		tb.Fatal(err)
	}
	return time.Since(start)
}

func benchmarkReportRecord16KiBCipher(b *testing.B, cipherSuite uint16) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		b.Fatal(err)
	}
	sealer, err := crypto.NewSealerWithCipher(key, cipherSuite)
	if err != nil {
		b.Fatal(err)
	}
	opener, err := crypto.NewOpenerWithCipher(key, cipherSuite)
	if err != nil {
		b.Fatal(err)
	}
	frames := make([]byte, crypto.DefaultMaxFramesPerEnvelope)
	if _, err := rand.Read(frames); err != nil {
		b.Fatal(err)
	}
	buf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(buf)
	rbuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(rbuf)
	b.ReportAllocs()
	b.SetBytes(int64(len(frames)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := crypto.SealEnvelope(sealer, frames, false, crypto.DefaultMaxBatchBytes, buf[:])
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := crypto.OpenEnvelope(opener, env, rbuf[:]); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReportRecord16KiB measures SealEnvelope+OpenEnvelope of a full 16 KiB
// Envelope batch for each supported AEAD cipher. The input carries the maximum
// DefaultMaxFramesPerEnvelope (16358 bytes) of packed frames; together with
// EnvelopeOverhead (26 bytes), each batch occupies exactly 16384 bytes on wire.
func BenchmarkReportRecord16KiB(b *testing.B) {
	cases := []struct {
		name string
		id   uint16
	}{
		{"AES128GCM", crypto.CipherAES128GCM},
		{"AES256GCM", crypto.CipherAES256GCM},
		{"ChaCha20Poly1305", crypto.CipherChaCha20Poly1305},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) { benchmarkReportRecord16KiBCipher(b, tc.id) })
	}
}

// BenchmarkReportHandshakePQ measures the complete hybrid X25519 + ML-KEM-1024
// + 256-bit PSK authenticated handshake, including ClientInit construction,
// server AcceptClientInit, ServerResp verification, and ClientConfirm completion.
func BenchmarkReportHandshakePQ(b *testing.B) {
	pskArr, err := crypto.GeneratePSK()
	if err != nil {
		b.Fatal(err)
	}
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		b.Fatal(err)
	}
	srv2, err := crypto.NewServerContext(priv, pskArr[:])
	if err != nil {
		b.Fatal(err)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		if i > 0 && i%1024 == 0 {
			b.StopTimer()
			srv2.Replay = crypto.NewReplayCache()
			b.StartTimer()
		}
		packet, st, err := crypto.BuildClientInitAt(pub, pskArr[:], sid, crypto.RoleBidirectional, uint32(i+1), crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305, now) // #nosec G115 -- benchmark iteration count is small
		if err != nil {
			b.Fatal(err)
		}
		resp, pending, err := srv2.AcceptClientInit(packet, now)
		if err != nil {
			b.Fatal(err)
		}
		if aerr := st.AcceptServerResp(resp); aerr != nil {
			b.Fatal(aerr)
		}
		fin, err := st.BuildClientConfirm()
		if err != nil {
			b.Fatal(err)
		}
		if _, ferr := srv2.CompleteClientConfirm(pending, fin, now); ferr != nil {
			b.Fatal(ferr)
		}
	}
	elapsed := time.Since(start)
	b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N)/1000, "us/op")
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "handshakes/sec")
}

// BenchmarkReportStreamOpenRTT50ms measures cold full-handshake TTFB versus
// warm 0-RTT stream-open TTFB through an ordered 25 ms + 25 ms latency proxy.
func BenchmarkReportStreamOpenRTT50ms(b *testing.B) {
	for iter := 0; iter < b.N; iter++ {
		srv := startCompServer(b, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
		lp := startBenchLatencyProxy(b, srv.addr, 25*time.Millisecond)
		cold := make([]time.Duration, 0, 5)
		for i := 0; i < 5; i++ {
			cold = append(cold, benchColdTTFB(b, srv, lp.addr))
		}

		sid, err := crypto.GenerateSessionID()
		if err != nil {
			b.Fatal(err)
		}
		cfg := compClientConfig(b, lp.addr, "", srv.pub, srv.psk, 3, false)
		sess := compStartSession(context.Background(), b, cfg, sid, 3, false, func(c *mux.ClientConfig) {
			c.PoolDialStagger = time.Millisecond
		})
		compWaitPoolReady(b, sess, 3)
		warm := make([]time.Duration, 0, 20)
		for i := 0; i < 20; i++ {
			d, err := benchOpenEchoTTFB(sess)
			if err != nil {
				b.Fatal(err)
			}
			warm = append(warm, d)
		}
		_ = sess.Close()

		for _, p := range []float64{50, 95, 99} {
			name := fmt.Sprintf("cold_p%.0f_ms", p)
			b.ReportMetric(benchMs(benchPercentile(cold, p)), name)
			name = fmt.Sprintf("warm_p%.0f_ms", p)
			b.ReportMetric(benchMs(benchPercentile(warm, p)), name)
		}
		if base := benchPercentile(warm, 50); base > 0 {
			b.ReportMetric(float64(benchPercentile(cold, 50))/float64(base), "cold_warm_ratio")
		}
	}
}

// ---- QoS bulk load -----------------------------------------------------------

func benchStartBulkLoad(tb testing.TB, sess *mux.Session, n int) func() {
	tb.Helper()
	stop := make(chan struct{})
	streams := make([]*mux.Stream, 0, n)
	var streamsMu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		st, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			tb.Fatal(err)
		}
		streamsMu.Lock()
		streams = append(streams, st)
		streamsMu.Unlock()
		wg.Add(1)
		go func(seed byte, st *mux.Stream) {
			defer wg.Done()
			go func() { _, _ = io.Copy(io.Discard, st) }()
			payload := compPayload(seed, 16*1024)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := st.Write(payload); err != nil {
					return
				}
			}
		}(byte(90+i), st)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			streamsMu.Lock()
			for _, st := range streams {
				_ = st.Close()
			}
			streamsMu.Unlock()
			wg.Wait()
		})
	}
}

// BenchmarkReportQoSUnderBulkRTT50ms measures Lane-1 64-byte realtime TCP RTT
// in idle conditions and while four bulk streams saturate Lane 2 over the same
// emulated 50 ms RTT path.
func BenchmarkReportQoSUnderBulkRTT50ms(b *testing.B) {
	for iter := 0; iter < b.N; iter++ {
		srv := startCompServer(b, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
		lp := startBenchLatencyProxy(b, srv.addr, 25*time.Millisecond)
		sid, err := crypto.GenerateSessionID()
		if err != nil {
			b.Fatal(err)
		}
		cfg := compClientConfig(b, lp.addr, "", srv.pub, srv.psk, 3, false)
		sess := compStartSession(context.Background(), b, cfg, sid, 3, false, func(c *mux.ClientConfig) {
			c.PoolDialStagger = time.Millisecond
		})
		compWaitPoolReady(b, sess, 3)
		rt, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			b.Fatal(err)
		}
		idle := make([]time.Duration, 0, 20)
		for i := 0; i < 20; i++ {
			d, err := benchTinyRTT(rt)
			if err != nil {
				b.Fatal(err)
			}
			idle = append(idle, d)
		}
		stopBulk := benchStartBulkLoad(b, sess, 4)
		time.Sleep(300 * time.Millisecond)
		loaded := make([]time.Duration, 0, 20)
		for i := 0; i < 20; i++ {
			d, err := benchTinyRTT(rt)
			if err != nil {
				stopBulk()
				b.Fatal(err)
			}
			loaded = append(loaded, d)
		}
		stopBulk()
		_ = rt.Close()
		_ = sess.Close()
		for _, p := range []float64{50, 95, 99} {
			b.ReportMetric(benchMs(benchPercentile(idle, p)), fmt.Sprintf("idle_p%.0f_ms", p))
			b.ReportMetric(benchMs(benchPercentile(loaded, p)), fmt.Sprintf("bulk_p%.0f_ms", p))
		}
		b.ReportMetric(benchMs(benchPercentile(loaded, 50)-benchPercentile(idle, 50)), "delta_p50_ms")
	}
}

// ---- throughput and memory ---------------------------------------------------

func benchMeasureParallelEcho(tb testing.TB, sess *mux.Session, streams, bytesPerStream int) (int64, time.Duration) {
	tb.Helper()
	errs := make(chan error, streams)
	start := time.Now()
	for i := 0; i < streams; i++ {
		st, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			tb.Fatal(err)
		}
		go func(seed byte, st *mux.Stream) {
			defer func() { _ = st.Close() }()
			payload := compPayload(seed, bytesPerStream)
			got, err := compWriteCloseAndRead(st, payload, 64*1024)
			if err == nil && !bytes.Equal(got, payload) {
				err = fmt.Errorf("echo sha mismatch got %x want %x", sha256.Sum256(got), sha256.Sum256(payload))
			}
			errs <- err
		}(byte(120+i), st)
	}
	for i := 0; i < streams; i++ {
		if err := <-errs; err != nil {
			tb.Fatal(err)
		}
	}
	return int64(streams * bytesPerStream), time.Since(start)
}

func benchReportThroughputMetrics(b *testing.B, prefix string, totalBytes int64, elapsed time.Duration) {
	mib := float64(totalBytes) / (1024 * 1024) / elapsed.Seconds()
	gbps := float64(totalBytes) * 8 / 1e9 / elapsed.Seconds()
	b.ReportMetric(mib, prefix+"_MiBps")
	b.ReportMetric(gbps, prefix+"_Gbps")
}

func benchMemoryPoint(tb testing.TB, sess *mux.Session, reg *mux.ServerRegistry, count int) int64 {
	tb.Helper()
	streams := make([]*mux.Stream, 0, count)
	payload := compPayload(170, 64*1024)
	for i := 0; i < count; i++ {
		st, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			tb.Fatal(err)
		}
		streams = append(streams, st)
		go func(st *mux.Stream) { _, _ = st.Write(payload) }(st)
	}
	var peak int64
	deadline := time.Now().Add(700 * time.Millisecond)
	for time.Now().Before(deadline) {
		if v := reg.TotalRingBytes(); v > peak {
			peak = v
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, st := range streams {
		_ = st.Close()
	}
	compWait(tb, 4*time.Second, "memory streams close", func() bool { return reg.ActiveStreams() == 0 })
	return peak
}

// BenchmarkReportThroughputAndMemory measures loopback tunnel throughput for
// one and four parallel streams across all three data ciphers, then reports
// server ring-memory scaling at 1/10/50/100 concurrently active streams.
func BenchmarkReportThroughputAndMemory(b *testing.B) {
	for iter := 0; iter < b.N; iter++ {
		ciphers := []struct {
			name string
			id   uint16
		}{
			{"aes128", crypto.CipherAES128GCM},
			{"aes256", crypto.CipherAES256GCM},
			{"chacha20", crypto.CipherChaCha20Poly1305},
		}
		for _, cc := range ciphers {
			srv := startCompServer(b, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
			sid, err := crypto.GenerateSessionID()
			if err != nil {
				b.Fatal(err)
			}
			sess, err := mux.NewClientSession(b.Context(), mux.ClientConfig{
				Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
					conn, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, "tcp", srv.addr)
					if derr != nil {
						return nil, nil, nil, 0, derr
					}
					if tcp, ok := conn.(*net.TCPConn); ok {
						_ = tcp.SetNoDelay(true)
						_ = tcp.SetKeepAlive(false)
					}
					id := nextTestLinkID.Add(1)
					if id == 0 {
						id = nextTestLinkID.Add(1)
					}
					lnk := newTCPFrameLink(conn, id, role)
					sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, srv.pub, srv.psk, sid, crypto.CarrierH2Stream, cc.id)
					if herr != nil {
						_ = lnk.Close()
						return nil, nil, nil, 0, herr
					}
					return lnk, sealer, opener, rtt, nil
				},
				SessionID:       sid,
				PoolSize:        3,
				PoolDialStagger: time.Millisecond,
				ScanInterval:    15 * time.Millisecond,
			})
			if err != nil {
				b.Fatal(err)
			}
			if serr := sess.Start(); serr != nil {
				_ = sess.Close()
				b.Fatal(serr)
			}
			compWaitPoolReady(b, sess, 3)
			n, elapsed := benchMeasureParallelEcho(b, sess, 1, 8<<20)
			benchReportThroughputMetrics(b, cc.name+"_1stream", n, elapsed)
			n, elapsed = benchMeasureParallelEcho(b, sess, 4, 4<<20)
			benchReportThroughputMetrics(b, cc.name+"_4stream", n, elapsed)
			_ = sess.Close()
			srv.close()
		}

		srv := startCompServer(b, mux.ServerConfig{ScanInterval: 10 * time.Millisecond, MaxMemoryMB: 64}, nil, false)
		sess := compStartDefaultSession(b, srv, 3, false, func(c *mux.ClientConfig) {
			c.PoolDialStagger = time.Millisecond
		})
		compWaitPoolReady(b, sess, 3)
		reg := srv.registry.Load()
		for _, count := range []int{1, 10, 50, 100} {
			peak := benchMemoryPoint(b, sess, reg, count)
			if peak > 64<<20 {
				b.Fatalf("ring memory %d exceeded 64 MiB benchmark budget", peak)
			}
			b.ReportMetric(float64(peak)/1024, fmt.Sprintf("ring_%dstreams_KiB", count))
			b.ReportMetric(float64(peak)/float64(count)/1024, fmt.Sprintf("ring_%dstreams_KiB_per_stream", count))
		}
		_ = sess.Close()
		srv.close()
	}
}

// ---- chaos migration ---------------------------------------------------------

func benchReadEchoWithGap(tb testing.TB, st *mux.Stream, want []byte, resetAt *atomic.Int64) (maxGap, firstAfterReset time.Duration) {
	tb.Helper()
	buf := make([]byte, 64*1024)
	got := make([]byte, 0, len(want))
	last := time.Now()
	deadline := time.Now().Add(20 * time.Second)
	for {
		_ = st.SetReadDeadline(deadline)
		n, err := st.Read(buf)
		if n > 0 {
			now := time.Now()
			if gap := now.Sub(last); gap > maxGap {
				maxGap = gap
			}
			last = now
			if rst := resetAt.Load(); rst != 0 && firstAfterReset == 0 {
				firstAfterReset = time.Duration(now.UnixNano() - rst)
			}
			got = append(got, buf[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			tb.Fatalf("chaos read: %v", err)
		}
		if time.Now().After(deadline) {
			tb.Fatal("chaos transfer deadline exceeded")
		}
	}
	if !bytes.Equal(got, want) {
		tb.Fatalf("chaos echo sha mismatch got %x want %x", sha256.Sum256(got), sha256.Sum256(want))
	}
	return maxGap, firstAfterReset
}

func benchStartPayloadWriter(st *mux.Stream, payload []byte) chan error {
	done := make(chan error, 1)
	go func() {
		err := writeAllStream(st, payload, 64*1024)
		if err == nil {
			err = st.CloseWrite()
		}
		done <- err
	}()
	return done
}

// BenchmarkReportChaosMigration measures application-visible recovery gaps and
// verifies zero data loss for forced TCP RST migration and proactive rotation.
func BenchmarkReportChaosMigration(b *testing.B) {
	for iter := 0; iter < b.N; iter++ {
		srv := startCompServer(b, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
		mw := startCompChaosProxy(b, srv.addr)
		mw.setWriteDelay(250 * time.Microsecond)
		sess := compSessionViaProxy(b, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
			c.FrozenSocketSilence = 300 * time.Millisecond
			c.ScanInterval = 10 * time.Millisecond
		})
		mw.waitLinks(b, 3, 2*time.Second)
		st, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			b.Fatal(err)
		}
		payload := compPayload(211, 4<<20)
		writeDone := benchStartPayloadWriter(st, payload)
		link := compWaitUplinkActivity(b, mw, 64*1024)
		link.reset()
		var resetAt atomic.Int64
		resetAt.Store(time.Now().UnixNano())
		rstMaxGap, rstFirst := benchReadEchoWithGap(b, st, payload, &resetAt)
		if werr := <-writeDone; werr != nil {
			b.Fatal(werr)
		}
		_ = st.Close()
		_ = sess.Close()
		b.ReportMetric(benchMs(rstMaxGap), "rst_max_read_gap_ms")
		b.ReportMetric(benchMs(rstFirst), "rst_recovery_gap_ms")
		b.ReportMetric(0, "rst_loss_percent")
		b.ReportMetric(1, "rst_sha256_match")

		srv = startCompServer(b, mux.ServerConfig{ScanInterval: 10 * time.Millisecond}, nil, false)
		mw = startCompChaosProxy(b, srv.addr)
		sess = compSessionViaProxy(b, srv, mw.addr, "", 3, false, func(c *mux.ClientConfig) {
			c.Drain = mux.DrainConfig{MaxBytes: 1 << 20, Grace: 5 * time.Second, ScanInterval: 5 * time.Millisecond}
		})
		st, err = sess.OpenStream(echoTarget, nil)
		if err != nil {
			b.Fatal(err)
		}
		payload = compPayload(212, 8<<20)
		writeDone = benchStartPayloadWriter(st, payload)
		var neverReset atomic.Int64
		rotMaxGap, _ := benchReadEchoWithGap(b, st, payload, &neverReset)
		if err := <-writeDone; err != nil {
			b.Fatal(err)
		}
		_ = st.Close()
		_ = sess.Close()
		b.ReportMetric(benchMs(rotMaxGap), "rotation_max_read_gap_ms")
		b.ReportMetric(float64(mw.dialCount()), "rotation_carrier_dials")
		b.ReportMetric(0, "rotation_loss_percent")
		b.ReportMetric(1, "rotation_sha256_match")
	}
}

// ---- real loopback uTLS (TLS 1.3) + HTTP/2 transport benchmarks -------------

func benchSelfSignedCertFiles(tb testing.TB, sni string) (certPath, keyPath string, pool *x509.CertPool) {
	tb.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{sni},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		tb.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		tb.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	dir := tb.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if werr := os.WriteFile(certPath, certPEM, 0o600); werr != nil {
		tb.Fatal(werr)
	}
	if werr := os.WriteFile(keyPath, keyPEM, 0o600); werr != nil {
		tb.Fatal(werr)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

// BenchmarkReportH2Transports measures real loopback uTLS (TLS 1.3) + HTTP/2
// throughput (8 MiB echo) and warm stream-open TTFB across stream, split, and
// packet-up modes.
func BenchmarkReportH2Transports(b *testing.B) {
	modes := []struct {
		name         string
		splitMode    bool
		packetUpMode bool
		carrierMode  crypto.CarrierMode
	}{
		{name: "stream", carrierMode: crypto.CarrierH2Stream},
		{name: "split", splitMode: true, carrierMode: crypto.CarrierH2Split},
		{name: "packet-up", packetUpMode: true, carrierMode: crypto.CarrierH2Split},
	}
	const sni = "edge.example.com"
	const path = "/bench-tun"
	const splitPath = "/bench-up"

	for _, mode := range modes {
		b.Run(mode.name, func(b *testing.B) {
			certPath, keyPath, rootCAs := benchSelfSignedCertFiles(b, sni)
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

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var lc net.ListenConfig
			ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
				Accept: func(st *mux.Stream) {
					defer func() { _ = st.Close() }()
					_, _ = io.Copy(st, st)
				},
				ScanInterval: 20 * time.Millisecond,
			})
			srv, err := h2.NewServer(h2.ServerConfig{
				Listen:    ln.Addr().String(),
				Transport: "tls",
				TLSCert:   certPath,
				TLSKey:    keyPath,
				Path:      path,
				SplitPath: splitPath,
				SrvCtx:    srvCtx,
				OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
					return reg.AttachLink(link, sealer, opener, peer)
				},
			})
			if err != nil {
				_ = ln.Close()
				b.Fatal(err)
			}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = srv.ServeListener(ctx, ln)
			}()
			defer func() {
				cancel()
				_ = ln.Close()
				_ = reg.Close()
				wg.Wait()
			}()

			tr, err := h2.NewClientTransport(h2.ClientConfig{
				ServerAddr:   ln.Addr().String(),
				SNI:          sni,
				Path:         path,
				SplitPath:    splitPath,
				SplitMode:    mode.splitMode,
				PacketUpMode: mode.packetUpMode,
				Fingerprint:  "chrome",
				H2Streams:    1,
				ServerPubKey: pub,
				PSK:          psk[:],
				RootCAs:      rootCAs,
			})
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			sid, err := crypto.GenerateSessionID()
			if err != nil {
				b.Fatal(err)
			}
			sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
				Dial:            proxy.NewLinkDialer(tr, pub, psk[:], sid, mode.carrierMode, crypto.CipherAES256GCM),
				SessionID:       sid,
				PoolSize:        2,
				PoolDialStagger: time.Millisecond,
				ScanInterval:    15 * time.Millisecond,
			})
			if err != nil {
				b.Fatal(err)
			}
			if err := sess.Start(); err != nil {
				_ = sess.Close()
				b.Fatal(err)
			}
			defer func() { _ = sess.Close() }()
			compWaitPoolReady(b, sess, 2)

			b.ResetTimer()
			for iter := 0; iter < b.N; iter++ {
				warm := make([]time.Duration, 0, 10)
				for i := 0; i < 10; i++ {
					d, terr := benchOpenEchoTTFB(sess)
					if terr != nil {
						b.Fatal(terr)
					}
					warm = append(warm, d)
				}
				n, elapsed := benchMeasureParallelEcho(b, sess, 1, 8<<20)
				benchReportThroughputMetrics(b, "1stream", n, elapsed)
				b.ReportMetric(benchMs(benchPercentile(warm, 50)), "warm_ttfb_p50_ms")
				b.ReportMetric(benchMs(benchPercentile(warm, 95)), "warm_ttfb_p95_ms")
			}
		})
	}
}

// BenchmarkReportXMineTransport measures real loopback XMINE (Minecraft Java
// Edition TCP masquerade) throughput (1-stream 8 MiB echo, AES-256-GCM,
// pool_size=1, max_upload_mbps=0) and warm stream-open TTFB p50/p95.
func BenchmarkReportXMineTransport(b *testing.B) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		b.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		b.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{{
		Name:   "bench",
		PSK:    psk,
		UserID: crypto.DeriveUserID(psk[:]),
	}})
	if err != nil {
		b.Fatal(err)
	}
	defer srvCtx.ClearKeys()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			_, _ = io.Copy(st, st)
		},
		ScanInterval:  20 * time.Millisecond,
		MaxUploadMbps: 0,
	})
	srv, err := xmine.NewServer(xmine.ServerConfig{
		SrvCtx: srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		_ = ln.Close()
		b.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.Serve(ctx, ln)
	}()
	defer func() {
		cancel()
		_ = srv.Close()
		_ = ln.Close()
		_ = reg.Close()
		wg.Wait()
	}()

	tr, err := xmine.NewClientTransport(xmine.ClientConfig{
		ServerAddr:    ln.Addr().String(),
		ServerPubKey:  pub,
		PSK:           psk[:],
		MaxUploadMbps: 0,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		b.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierXMine, crypto.CipherAES256GCM),
		SessionID:       sid,
		PoolSize:        1,
		PoolDialStagger: time.Millisecond,
		ScanInterval:    15 * time.Millisecond,
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := sess.Start(); err != nil {
		_ = sess.Close()
		b.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	compWaitPoolReady(b, sess, 1)

	b.ResetTimer()
	for iter := 0; iter < b.N; iter++ {
		warm := make([]time.Duration, 0, 10)
		for i := 0; i < 10; i++ {
			d, terr := benchOpenEchoTTFB(sess)
			if terr != nil {
				b.Fatal(terr)
			}
			warm = append(warm, d)
		}
		n, elapsed := benchMeasureParallelEcho(b, sess, 1, 8<<20)
		benchReportThroughputMetrics(b, "1stream", n, elapsed)
		b.ReportMetric(benchMs(benchPercentile(warm, 50)), "warm_ttfb_p50_ms")
		b.ReportMetric(benchMs(benchPercentile(warm, 95)), "warm_ttfb_p95_ms")
	}
}

// BenchmarkReportXDropEconomics measures exact S3 API operation counts (LIST,
// PUT, GET, DELETE) for a 4 MiB download + 2 MiB upload transfer over XDrop
// (preset="balanced", discovery_mode="auto", AsyncStorage ACK coalescing).
func BenchmarkReportXDropEconomics(b *testing.B) {
	const dlSize = 4 << 20
	const ulSize = 2 << 20
	dlPayload := compPayload(0xA5, dlSize)
	ulPayload := compPayload(0x5A, ulSize)

	for iter := 0; iter < b.N; iter++ {
		mock := &e2eMockS3{
			bucket:  "bench-bucket",
			objects: make(map[string][]byte),
		}
		mock.srv = httptest.NewTLSServer(http.HandlerFunc(mock.handle))

		priv, pub, err := crypto.GenerateServerKeypair()
		if err != nil {
			mock.srv.Close()
			b.Fatal(err)
		}
		psk, err := crypto.GeneratePSK()
		if err != nil {
			mock.srv.Close()
			b.Fatal(err)
		}
		srvCtx, err := crypto.NewServerContext(priv, psk[:])
		if err != nil {
			mock.srv.Close()
			b.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
			Accept: func(st *mux.Stream) {
				defer func() { _ = st.Close() }()
				// Read 2 MiB upload from client, then write 4 MiB download back.
				if _, rerr := io.CopyN(io.Discard, st, ulSize); rerr != nil {
					return
				}
				_, _ = st.Write(dlPayload)
				_ = st.CloseWrite()
			},
			IdleTimeout: 60 * time.Second,
			MaxMemoryMB: 64,
		})

		xdropCfg := xdrop.Config{
			Preset:        xdrop.PresetBalanced,
			Prefix:        "sync",
			DiscoveryMode: xdrop.DiscoveryAuto,
			PollJitterPct: 0,
		}
		srvBackend, err := xdrop.NewS3Backend(xdrop.S3Config{
			Endpoint:    mock.srv.URL,
			Region:      "ru-central1",
			Bucket:      mock.bucket,
			AccessKey:   "YOUR_SERVER_ACCESS_KEY",
			SecretKey:   "YOUR_SECRET_KEY",
			PathStyle:   true,
			Fingerprint: "chrome",
			RootCAs:     mock.rootCAs(),
		})
		if err != nil {
			cancel()
			mock.srv.Close()
			b.Fatal(err)
		}
		ln, err := xdrop.NewServerListener(xdrop.ServerConfig{
			Config:    xdropCfg,
			Backend:   srvBackend,
			ServerCtx: srvCtx,
		})
		if err != nil {
			cancel()
			mock.srv.Close()
			b.Fatal(err)
		}
		go func() {
			for {
				lnk, aerr := ln.AcceptLink(ctx)
				if aerr != nil {
					return
				}
				go func(l carrier.Link) {
					hsCtx, hcancel := context.WithTimeout(ctx, crypto.AsyncStorageHandshakeTTL)
					peer, sealer, opener, herr := crypto.ServerHandshakeLink(hsCtx, l, srvCtx)
					hcancel()
					if herr != nil {
						_ = l.Close()
						return
					}
					if aerr := reg.AttachLink(l, sealer, opener, peer); aerr != nil {
						_ = l.Close()
					}
				}(lnk)
			}
		}()

		cliBackend, err := xdrop.NewS3Backend(xdrop.S3Config{
			Endpoint:    mock.srv.URL,
			Region:      "ru-central1",
			Bucket:      mock.bucket,
			AccessKey:   "YOUR_CLIENT_ACCESS_KEY",
			SecretKey:   "YOUR_SECRET_KEY",
			PathStyle:   true,
			Fingerprint: "chrome",
			RootCAs:     mock.rootCAs(),
		})
		if err != nil {
			cancel()
			_ = ln.Close()
			mock.srv.Close()
			b.Fatal(err)
		}
		cliTr, err := xdrop.NewClientTransport(xdrop.ClientConfig{
			Config:       xdropCfg,
			Backend:      cliBackend,
			ServerPubKey: pub,
			PSK:          psk[:],
		})
		if err != nil {
			cancel()
			_ = ln.Close()
			mock.srv.Close()
			b.Fatal(err)
		}
		sid, err := crypto.GenerateSessionID()
		if err != nil {
			cancel()
			_ = ln.Close()
			mock.srv.Close()
			b.Fatal(err)
		}
		sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
			Dial:         proxy.NewLinkDialer(cliTr, pub, psk[:], sid, crypto.CarrierBlobAsync, crypto.CipherAES256GCM),
			SessionID:    sid,
			PoolSize:     1,
			ScanInterval: 50 * time.Millisecond,
		})
		if err != nil {
			cancel()
			_ = ln.Close()
			mock.srv.Close()
			b.Fatal(err)
		}
		if serr := sess.Start(); serr != nil {
			_ = sess.Close()
			cancel()
			_ = ln.Close()
			mock.srv.Close()
			b.Fatal(serr)
		}
		compWaitPoolReady(b, sess, 1)

		// Reset counters after handshake to measure pure 4 MiB DL + 2 MiB UL data plane.
		mock.cliPuts.Store(0)
		mock.cliGets.Store(0)
		mock.cliLists.Store(0)
		mock.cliDels.Store(0)
		mock.srvPuts.Store(0)
		mock.srvGets.Store(0)
		mock.srvLists.Store(0)
		mock.srvDels.Store(0)

		st, err := sess.OpenStream(echoTarget, nil)
		if err != nil {
			b.Fatal(err)
		}
		start := time.Now()
		if err := writeAllStream(st, ulPayload, 64*1024); err != nil {
			b.Fatal(err)
		}
		got := make([]byte, dlSize)
		if _, err := io.ReadFull(st, got); err != nil {
			b.Fatal(err)
		}
		elapsed := time.Since(start)
		if !bytes.Equal(got, dlPayload) {
			b.Fatal("xdrop download payload mismatch")
		}
		_ = st.Close()
		_ = sess.Close()
		_ = cliTr.Close()
		cancel()
		_ = ln.Close()
		_ = reg.Close()
		mock.srv.Close()

		b.ReportMetric(float64(mock.cliLists.Load()+mock.srvLists.Load()), "total_list_ops")
		b.ReportMetric(float64(mock.cliPuts.Load()+mock.srvPuts.Load()), "total_put_ops")
		b.ReportMetric(float64(mock.cliGets.Load()+mock.srvGets.Load()), "total_get_ops")
		b.ReportMetric(float64(mock.cliDels.Load()+mock.srvDels.Load()), "total_del_ops")
		b.ReportMetric(float64(mock.cliPuts.Load()), "cli_put_ops")
		b.ReportMetric(float64(mock.srvPuts.Load()), "srv_put_ops")
		b.ReportMetric(float64(dlSize+ulSize)/(1024*1024)/elapsed.Seconds(), "combined_MiBps")
	}
}
