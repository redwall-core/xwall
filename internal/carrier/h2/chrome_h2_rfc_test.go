package h2

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type rawH2TestPeer struct {
	conn   net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	framer *http2.Framer
	wmu    sync.Mutex
	hbuf   bytes.Buffer
	henc   *hpack.Encoder
}

func newRawH2TestPeer(t *testing.T, serverConn net.Conn) *rawH2TestPeer {
	t.Helper()
	br := bufio.NewReaderSize(serverConn, 64<<10)
	bw := bufio.NewWriterSize(serverConn, 64<<10)
	p := &rawH2TestPeer{
		conn:   serverConn,
		br:     br,
		bw:     bw,
		framer: http2.NewFramer(bw, br),
	}
	p.framer.ReadMetaHeaders = hpack.NewDecoder(chromeHeaderTableSize, nil)
	p.henc = hpack.NewEncoder(&p.hbuf)
	return p
}

func (p *rawH2TestPeer) acceptPreface(t *testing.T) error {
	t.Helper()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(p.br, preface); err != nil {
		return err
	}
	if string(preface) != http2.ClientPreface {
		return errors.New("invalid client preface")
	}
	// Expect initial SETTINGS + initial conn WINDOW_UPDATE.
	f1, err := p.framer.ReadFrame()
	if err != nil {
		return err
	}
	if sf, ok := f1.(*http2.SettingsFrame); !ok || sf.IsAck() {
		return errors.New("expected initial SETTINGS")
	}
	f2, err := p.framer.ReadFrame()
	if err != nil {
		return err
	}
	if _, ok := f2.(*http2.WindowUpdateFrame); !ok {
		return errors.New("expected initial WINDOW_UPDATE")
	}
	p.wmu.Lock()
	_ = p.framer.WriteSettings(
		http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 128},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20},
	)
	_ = p.framer.WriteSettingsAck()
	_ = p.framer.WriteWindowUpdate(0, 4<<20)
	err = p.bw.Flush()
	p.wmu.Unlock()
	return err
}

func (p *rawH2TestPeer) writeHeaders(streamID uint32, endStream bool, fields ...hpack.HeaderField) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.hbuf.Reset()
	for _, hf := range fields {
		_ = p.henc.WriteField(hf)
	}
	if err := p.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: p.hbuf.Bytes(),
		EndStream:     endStream,
		EndHeaders:    true,
	}); err != nil {
		return err
	}
	return p.bw.Flush()
}

func (p *rawH2TestPeer) writeRawFrame(fType http2.FrameType, flags http2.Flags, streamID uint32, payload []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := p.framer.WriteRawFrame(fType, flags, streamID, payload); err != nil {
		return err
	}
	return p.bw.Flush()
}

func (p *rawH2TestPeer) waitNextHeaders() (*http2.MetaHeadersFrame, error) {
	for {
		f, err := p.framer.ReadFrame()
		if err != nil {
			return nil, err
		}
		if mh, ok := f.(*http2.MetaHeadersFrame); ok {
			return mh, nil
		}
	}
}

func (p *rawH2TestPeer) waitRSTStream(wantStream uint32) (http2.ErrCode, error) {
	for {
		f, err := p.framer.ReadFrame()
		if err != nil {
			return 0, err
		}
		if rst, ok := f.(*http2.RSTStreamFrame); ok && (wantStream == 0 || rst.StreamID == wantStream) {
			return rst.ErrCode, nil
		}
	}
}

func (p *rawH2TestPeer) waitGoAway() (http2.ErrCode, error) {
	for {
		f, err := p.framer.ReadFrame()
		if err != nil {
			return 0, err
		}
		if ga, ok := f.(*http2.GoAwayFrame); ok {
			return ga.ErrCode, nil
		}
	}
}

func assertNoGoroutineLeak(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur <= baseline+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: baseline=%d current=%d", baseline, cur)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// blockedWriteConn wraps a net.Conn and blocks Write after allowWrites writes
// until Close or SetWriteDeadline triggers.
type blockedWriteConn struct {
	net.Conn
	allowWrites atomic.Int32
	writeCount  atomic.Int32
	blockedCh   chan struct{}
	blockOnce   sync.Once

	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	dlCh     chan struct{}
	dlChange chan struct{}
	dlGen    uint64
}

func newBlockedWriteConn(base net.Conn, allowWrites int32) *blockedWriteConn {
	b := &blockedWriteConn{
		Conn:      base,
		blockedCh: make(chan struct{}),
		closedCh:  make(chan struct{}),
		dlChange:  make(chan struct{}),
	}
	b.allowWrites.Store(allowWrites)
	return b
}

func (b *blockedWriteConn) Write(p []byte) (int, error) {
	n := b.writeCount.Add(1)
	if n <= b.allowWrites.Load() {
		return b.Conn.Write(p)
	}
	b.blockOnce.Do(func() { close(b.blockedCh) })
	for {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return 0, net.ErrClosed
		}
		dlCh := b.dlCh
		dlChange := b.dlChange
		b.mu.Unlock()

		select {
		case <-b.closedCh:
			return 0, net.ErrClosed
		case <-dlCh:
			return 0, osTimeoutErr{}
		case <-dlChange:
		}
	}
}

func (b *blockedWriteConn) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	b.dlGen++
	gen := b.dlGen
	close(b.dlChange)
	b.dlChange = make(chan struct{})
	if t.IsZero() {
		b.dlCh = nil
		b.mu.Unlock()
		return b.Conn.SetWriteDeadline(t)
	}
	ch := make(chan struct{})
	b.dlCh = ch
	d := time.Until(t)
	b.mu.Unlock()
	if d <= 0 {
		close(ch)
	} else {
		time.AfterFunc(d, func() {
			b.mu.Lock()
			if b.dlGen == gen && b.dlCh == ch {
				close(ch)
			}
			b.mu.Unlock()
		})
	}
	return b.Conn.SetWriteDeadline(t)
}

func (b *blockedWriteConn) Close() error {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.closedCh)
	}
	b.mu.Unlock()
	return b.Conn.Close()
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

// P0: CRITICAL-1 — 20 MiB without WINDOW_UPDATE triggers FLOW_CONTROL_ERROR,
// buffers stay <= 6 MiB, 0 goroutine leaks.
func TestChromeH2InboundFlowControlEnforcement(t *testing.T) {
	t.Run("StreamWindowOverflow", func(t *testing.T) {
		runtime.GC()
		baseG := runtime.NumGoroutine()

		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		errCh := make(chan error, 1)

		go func() {
			if err := peer.acceptPreface(t); err != nil {
				errCh <- err
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				errCh <- err
				return
			}
			if err := peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
				errCh <- err
				return
			}
			rstStop := make(chan struct{})
			// Read client frames concurrently so TCP doesn't deadlock while we blast 20 MiB.
			go func() {
				code, rerr := peer.waitRSTStream(mh.StreamID)
				if rerr == nil {
					rstCh <- code
					close(rstStop)
				}
			}()

			chunk := bytes.Repeat([]byte("X"), 16384)
			const totalBytes = 20 << 20
			sent := 0
			for sent < totalBytes {
				peer.wmu.Lock()
				werr := peer.framer.WriteData(mh.StreamID, false, chunk)
				if werr == nil {
					werr = peer.bw.Flush()
				}
				peer.wmu.Unlock()
				if werr != nil {
					break
				}
				sent += len(chunk)
				select {
				case <-rstStop:
					return
				default:
				}
			}
		}()

		runtime.GC()
		var memBefore runtime.MemStats
		runtime.ReadMemStats(&memBefore)

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/flood", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		st := resp.Body.(*chromeH2Stream)

		// Do NOT read resp.Body; wait for server to overflow the 6 MiB stream window.
		select {
		case code := <-rstCh:
			if code != http2.ErrCodeFlowControl {
				t.Fatalf("RST_STREAM code = %v, want FLOW_CONTROL_ERROR", code)
			}
		case serr := <-errCh:
			t.Fatalf("server error: %v", serr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(FLOW_CONTROL_ERROR)")
		}

		var memAfter runtime.MemStats
		runtime.ReadMemStats(&memAfter)
		if memAfter.HeapAlloc > memBefore.HeapAlloc {
			growth := memAfter.HeapAlloc - memBefore.HeapAlloc
			if growth > 12<<20 {
				t.Fatalf("heap growth during 20 MiB flood = %d bytes, want <= 12 MiB", growth)
			}
		}

		st.rbMu.Lock()
		buffered := int(st.recvBufBytes)
		st.rbMu.Unlock()
		if buffered > chromeInitialWindowSize {
			t.Fatalf("buffered bytes = %d, exceeds 6 MiB window %d", buffered, chromeInitialWindowSize)
		}

		var buf [64]byte
		_, rerr := resp.Body.Read(buf[:])
		var se http2.StreamError
		if !errors.As(rerr, &se) || se.Code != http2.ErrCodeFlowControl {
			t.Fatalf("Read error = %v, want StreamError(FLOW_CONTROL_ERROR)", rerr)
		}
		_ = resp.Body.Close()
		_ = cc.Close()
		<-cc.doneCh
		_ = sRaw.Close()
		assertNoGoroutineLeak(t, baseG)
	})

	t.Run("ConnectionWindowOverflowAcrossStreams", func(t *testing.T) {
		runtime.GC()
		baseG := runtime.NumGoroutine()

		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		goAwayCh := make(chan http2.ErrCode, 1)
		errCh := make(chan error, 1)

		go func() {
			if err := peer.acceptPreface(t); err != nil {
				errCh <- err
				return
			}
			var streamIDs []uint32
			for len(streamIDs) < 3 {
				mh, err := peer.waitNextHeaders()
				if err != nil {
					errCh <- err
					return
				}
				streamIDs = append(streamIDs, mh.StreamID)
				if err := peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
					errCh <- err
					return
				}
			}
			go func() {
				code, gerr := peer.waitGoAway()
				if gerr == nil {
					goAwayCh <- code
				}
			}()

			// Send 6 MiB on stream 1, 6 MiB on stream 3, and 4 MiB on stream 5 = 16 MiB > 15 MiB conn window.
			chunk := bytes.Repeat([]byte("Y"), 16384)
			perStream := []int{6 << 20, 6 << 20, 4 << 20}
			for i, sid := range streamIDs {
				sent := 0
				for sent < perStream[i] {
					peer.wmu.Lock()
					werr := peer.framer.WriteData(sid, false, chunk)
					if werr == nil {
						werr = peer.bw.Flush()
					}
					peer.wmu.Unlock()
					if werr != nil {
						return
					}
					sent += len(chunk)
				}
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := 0; i < 3; i++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/multi", nil)
			resp, rerr := cc.RoundTrip(req)
			if rerr != nil {
				t.Fatalf("RoundTrip[%d]: %v", i, rerr)
			}
			defer func() { _ = resp.Body.Close() }()
		}

		select {
		case code := <-goAwayCh:
			if code != http2.ErrCodeFlowControl {
				t.Fatalf("GOAWAY code = %v, want FLOW_CONTROL_ERROR", code)
			}
		case serr := <-errCh:
			t.Fatalf("server error: %v", serr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for GOAWAY(FLOW_CONTROL_ERROR)")
		}

		select {
		case <-cc.doneCh:
		case <-time.After(3 * time.Second):
			t.Fatal("client readLoop did not exit after connection FLOW_CONTROL_ERROR")
		}
		_ = cc.Close()
		_ = sRaw.Close()
		assertNoGoroutineLeak(t, baseG)
	})
}

// P0: CRITICAL-2 — Context cancel/timeout unblocks RoundTrip during blocked
// net.Conn.Write on both GET/HEADERS and POST/DATA with 0 goroutine leaks.
func TestChromeH2CancelDuringBlockedSocketWrite(t *testing.T) {
	t.Run("BlockedOnHeadersCancel", func(t *testing.T) {
		runtime.GC()
		baseG := runtime.NumGoroutine()

		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = sRaw.Close() }()
		bwc := newBlockedWriteConn(cRaw, 1) // allow preface Flush, block next Write (HEADERS)

		cc, err := newChromeH2Conn(bwc)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/stall", nil)
			resp, rerr := cc.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			done <- rerr
		}()

		select {
		case <-bwc.blockedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("HEADERS write did not block as expected")
		}
		cancel()

		select {
		case rerr := <-done:
			if !errors.Is(rerr, context.Canceled) {
				t.Fatalf("RoundTrip error = %v, want context.Canceled", rerr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RoundTrip did not unblock after ctx cancel on blocked HEADERS write")
		}

		<-cc.doneCh
		_ = sRaw.Close()
		assertNoGoroutineLeak(t, baseG)
	})

	t.Run("BlockedOnDataTimeout", func(t *testing.T) {
		runtime.GC()
		baseG := runtime.NumGoroutine()

		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = sRaw.Close() }()
		bwc := newBlockedWriteConn(cRaw, 2) // allow preface + HEADERS, block DATA

		cc, err := newChromeH2Conn(bwc)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		body := bytes.NewReader(bytes.Repeat([]byte("D"), 8192))
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/upload", body)

		start := time.Now()
		resp, rerr := cc.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		elapsed := time.Since(start)
		if !errors.Is(rerr, context.DeadlineExceeded) {
			t.Fatalf("RoundTrip error = %v, want context.DeadlineExceeded", rerr)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("RoundTrip took %v, expected prompt timeout unblock", elapsed)
		}

		<-cc.doneCh
		_ = sRaw.Close()
		assertNoGoroutineLeak(t, baseG)
	})
}

// P0: HIGH-1 — req.Context() deadline/cancel after 200 headers unblocks Body.Read
// immediately with ctx.Err() and emits RST_STREAM(CANCEL).
func TestChromeH2ResponseBodyContextCancelAfterHeaders(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	rstCh := make(chan http2.ErrCode, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		// Send 200 OK without END_STREAM and never send body data.
		_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
			rstCh <- code
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/stream", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var buf [64]byte
	_, rerr := resp.Body.Read(buf[:])
	if !errors.Is(rerr, context.DeadlineExceeded) {
		t.Fatalf("Body.Read error = %v, want context.DeadlineExceeded", rerr)
	}

	select {
	case code := <-rstCh:
		if code != http2.ErrCodeCancel {
			t.Fatalf("RST_STREAM code = %v, want CANCEL", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected RST_STREAM(CANCEL) after req.Context() deadline")
	}
}

// P0: HIGH-5 & HIGH-6 — Reject DATA before final headers (PROTOCOL_ERROR) and
// DATA after END_STREAM (STREAM_CLOSED) with 0 extra bytes in body.
func TestChromeH2RejectsDataBeforeHeadersAndAfterEndStream(t *testing.T) {
	t.Run("DataBeforeHeaders", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			peer.wmu.Lock()
			_ = peer.framer.WriteData(mh.StreamID, false, []byte("early-data"))
			_ = peer.bw.Flush()
			peer.wmu.Unlock()
			if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
				rstCh <- code
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/early", nil)
		resp, rerr := cc.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		var se http2.StreamError
		if !errors.As(rerr, &se) || se.Code != http2.ErrCodeProtocol {
			t.Fatalf("RoundTrip error = %v, want StreamError(PROTOCOL_ERROR)", rerr)
		}
		select {
		case code := <-rstCh:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("RST_STREAM code = %v, want PROTOCOL_ERROR", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
		}
	})

	t.Run("DataAfterEndStream", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
			peer.wmu.Lock()
			_ = peer.framer.WriteData(mh.StreamID, true, []byte("legit"))
			_ = peer.framer.WriteData(mh.StreamID, false, []byte("smuggled-after-eof"))
			_ = peer.bw.Flush()
			peer.wmu.Unlock()
			if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
				rstCh <- code
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/after-eof", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(body) != "legit" {
			t.Fatalf("body = %q, want %q (0 extra bytes after END_STREAM)", string(body), "legit")
		}
		select {
		case code := <-rstCh:
			if code != http2.ErrCodeStreamClosed {
				t.Fatalf("RST_STREAM code = %v, want STREAM_CLOSED", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(STREAM_CLOSED)")
		}
	})
}

// P0: HIGH-8 — Complete buffered response survives GOAWAY / TCP close while
// request upload body is still open.
func TestChromeH2CompleteResponseSurvivesConnErrorWhileUploadOpen(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	gotHeaders := make(chan struct{})
	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		peer.wmu.Lock()
		_ = peer.framer.WriteData(mh.StreamID, true, []byte("complete-response-payload"))
		_ = peer.bw.Flush()
		peer.wmu.Unlock()

		// Wait until client has received the headers before sending GOAWAY + FIN/close,
		// avoiding Windows TCP RST discarding unread buffered frames.
		<-gotHeaders
		peer.wmu.Lock()
		_ = peer.framer.WriteGoAway(0, http2.ErrCodeNo, nil)
		_ = peer.bw.Flush()
		peer.wmu.Unlock()
		if tc, ok := sRaw.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/upload", pr)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		close(gotHeaders)
		t.Fatalf("RoundTrip: %v", err)
	}
	// Ensure DATA(END_STREAM) has been processed before triggering server GOAWAY + close.
	st := resp.Body.(*chromeH2Stream)
	eofWait := time.Now().Add(2 * time.Second)
	for !st.isRecvEOF() {
		if time.Now().After(eofWait) {
			close(gotHeaders)
			t.Fatal("timed out waiting for response END_STREAM")
		}
		time.Sleep(time.Millisecond)
	}
	close(gotHeaders)
	// Wait until connection finishes closing from server GOAWAY + TCP close.
	select {
	case <-cc.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected client readLoop to observe server close")
	}

	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll after conn error = %v, want nil (clean EOF)", err)
	}
	if string(got) != "complete-response-payload" {
		t.Fatalf("body = %q, want %q", string(got), "complete-response-payload")
	}
}

// P0: HIGH-7 — WINDOW_UPDATE increment=0 on stream > 0 resets only that stream
// (conn stays alive), whereas stream 0 closes the connection with PROTOCOL_ERROR.
func TestChromeH2WindowUpdateIncrementZeroStreamVsConnection(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	rstCh := make(chan http2.ErrCode, 1)
	goAwayCh := make(chan http2.ErrCode, 1)
	stream3Done := make(chan struct{})

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		mh1, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		// Send stream-level WINDOW_UPDATE increment=0 on stream 1.
		var zero [4]byte
		_ = peer.writeRawFrame(http2.FrameWindowUpdate, 0, mh1.StreamID, zero[:])
		if code, rerr := peer.waitRSTStream(mh1.StreamID); rerr == nil {
			rstCh <- code
		}
		// Now serve stream 3 cleanly to prove the connection stayed alive.
		mh3, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		_ = peer.writeHeaders(mh3.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
		close(stream3Done)

		// Now send connection-level WINDOW_UPDATE increment=0 on stream 0.
		_ = peer.writeRawFrame(http2.FrameWindowUpdate, 0, 0, zero[:])
		if code, gerr := peer.waitGoAway(); gerr == nil {
			goAwayCh <- code
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/s1", nil)
	resp1, err1 := cc.RoundTrip(req1)
	if resp1 != nil {
		_ = resp1.Body.Close()
	}
	var se http2.StreamError
	if !errors.As(err1, &se) || se.Code != http2.ErrCodeProtocol {
		t.Fatalf("stream 1 error = %v, want StreamError(PROTOCOL_ERROR)", err1)
	}
	select {
	case code := <-rstCh:
		if code != http2.ErrCodeProtocol {
			t.Fatalf("stream 1 RST_STREAM = %v, want PROTOCOL_ERROR", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream 1 RST_STREAM")
	}
	if cc.IsClosedOrClosing() {
		t.Fatal("connection closed after stream-level WINDOW_UPDATE(0), want alive")
	}

	req3, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/s3", nil)
	resp3, err3 := cc.RoundTrip(req3)
	if err3 != nil {
		t.Fatalf("stream 3 failed after stream 1 WINDOW_UPDATE(0): %v", err3)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusNoContent {
		t.Fatalf("stream 3 status = %d, want 204", resp3.StatusCode)
	}
	<-stream3Done

	select {
	case code := <-goAwayCh:
		if code != http2.ErrCodeProtocol {
			t.Fatalf("conn GOAWAY = %v, want PROTOCOL_ERROR", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GOAWAY(PROTOCOL_ERROR) on stream 0 WINDOW_UPDATE(0)")
	}
	select {
	case <-cc.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("client readLoop did not close after conn-level WINDOW_UPDATE(0)")
	}
}

// P0: HIGH-4 — Reject 32 KiB DATA frame (> 16384 B) with FRAME_SIZE_ERROR.
func TestChromeH2RejectsOversizedReadFrame(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	goAwayCh := make(chan http2.ErrCode, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		// Write raw 32 KiB DATA frame exceeding SETTINGS_MAX_FRAME_SIZE (16384).
		big := make([]byte, 32<<10)
		_ = peer.writeRawFrame(http2.FrameData, 0, mh.StreamID, big)
		if code, gerr := peer.waitGoAway(); gerr == nil {
			goAwayCh <- code
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/oversized", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	_, rerr := io.ReadAll(resp.Body)
	if !errors.Is(rerr, http2.ErrFrameTooLarge) {
		t.Fatalf("ReadAll error = %v, want http2.ErrFrameTooLarge", rerr)
	}
	select {
	case code := <-goAwayCh:
		if code != http2.ErrCodeFrameSize {
			t.Fatalf("GOAWAY code = %v, want FRAME_SIZE_ERROR", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GOAWAY(FRAME_SIZE_ERROR)")
	}
}

// P1: MEDIUM-2 & MEDIUM-3 — Valid grpc-status in resp.Trailer, trailers without
// END_STREAM, pseudo-header in trailers, 2nd trailers block, and PADDED DATA.
func TestChromeH2TrailersMatrix(t *testing.T) {
	t.Run("ValidGRPCTrailersAndPaddedData", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false,
				hpack.HeaderField{Name: ":status", Value: "200"},
				hpack.HeaderField{Name: "content-type", Value: "application/grpc"},
			)
			// Send PADDED DATA frame: padLen=100, data="hello-grpc", 100 zero pad bytes.
			padded := make([]byte, 0, 1+len("hello-grpc")+100)
			padded = append(padded, 100)
			padded = append(padded, []byte("hello-grpc")...)
			padded = append(padded, make([]byte, 100)...)
			_ = peer.writeRawFrame(http2.FrameData, http2.FlagDataPadded, mh.StreamID, padded)

			_ = peer.writeHeaders(mh.StreamID, true,
				hpack.HeaderField{Name: "grpc-status", Value: "0"},
				hpack.HeaderField{Name: "grpc-message", Value: "ok"},
			)
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/grpc", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(body) != "hello-grpc" {
			t.Fatalf("body = %q, want %q", string(body), "hello-grpc")
		}
		if got := resp.Trailer.Get("grpc-status"); got != "0" {
			t.Fatalf("Trailer grpc-status = %q, want %q", got, "0")
		}
		if got := resp.Trailer.Get("grpc-message"); got != "ok" {
			t.Fatalf("Trailer grpc-message = %q, want %q", got, "ok")
		}
	})

	t.Run("TrailersWithoutEndStreamRejected", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
			_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: "grpc-status", Value: "0"})
			if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
				rstCh <- code
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/t1", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var se http2.StreamError
		if !errors.As(rerr, &se) || se.Code != http2.ErrCodeProtocol {
			t.Fatalf("ReadAll error = %v, want StreamError(PROTOCOL_ERROR)", rerr)
		}
		select {
		case code := <-rstCh:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("RST_STREAM = %v, want PROTOCOL_ERROR", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
		}
	})

	t.Run("PseudoHeaderInTrailersRejected", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
			_ = peer.writeHeaders(mh.StreamID, true,
				hpack.HeaderField{Name: ":status", Value: "200"},
				hpack.HeaderField{Name: "grpc-status", Value: "0"},
			)
			if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
				rstCh <- code
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/t2", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var se http2.StreamError
		if !errors.As(rerr, &se) || se.Code != http2.ErrCodeProtocol {
			t.Fatalf("ReadAll error = %v, want StreamError(PROTOCOL_ERROR)", rerr)
		}
		select {
		case code := <-rstCh:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("RST_STREAM = %v, want PROTOCOL_ERROR", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
		}
	})

	t.Run("SecondTrailersBlockRejected", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
			_ = peer.writeHeaders(mh.StreamID, true, hpack.HeaderField{Name: "grpc-status", Value: "0"})
			_ = peer.writeHeaders(mh.StreamID, true, hpack.HeaderField{Name: "x-second", Value: "bad"})
			if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
				rstCh <- code
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/t3", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		select {
		case code := <-rstCh:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("RST_STREAM = %v, want PROTOCOL_ERROR", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR) on 2nd trailers")
		}
	})
}

// P1: MEDIUM-4 — Framer StreamError (uppercase header on stream 1) resets only
// stream 1 while parallel stream 3 completes cleanly.
func TestChromeH2StreamLevelFramerErrorKeepsConnAlive(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	rstCh := make(chan http2.ErrCode, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		mh1, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		mh3, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		// Stream 1: invalid uppercase header name triggers http2.StreamError in ReadFrame.
		_ = peer.writeHeaders(mh1.StreamID, true,
			hpack.HeaderField{Name: ":status", Value: "200"},
			hpack.HeaderField{Name: "X-Invalid-Upper", Value: "bad"},
		)
		// Stream 3: completely valid response.
		_ = peer.writeHeaders(mh3.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		peer.wmu.Lock()
		_ = peer.framer.WriteData(mh3.StreamID, true, []byte("stream3-ok"))
		_ = peer.bw.Flush()
		peer.wmu.Unlock()

		if code, rerr := peer.waitRSTStream(mh1.StreamID); rerr == nil {
			rstCh <- code
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	err1Ch := make(chan error, 1)
	go func() {
		req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/bad", nil)
		resp1, rerr := cc.RoundTrip(req1)
		if resp1 != nil {
			_ = resp1.Body.Close()
		}
		err1Ch <- rerr
	}()

	// Wait briefly so stream 1 is allocated first, then launch stream 3.
	time.Sleep(15 * time.Millisecond)
	req3, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/good", nil)
	resp3, err3 := cc.RoundTrip(req3)
	if err3 != nil {
		t.Fatalf("stream 3 RoundTrip failed: %v", err3)
	}
	body3, err := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if err != nil || string(body3) != "stream3-ok" {
		t.Fatalf("stream 3 body = %q err=%v, want %q", string(body3), err, "stream3-ok")
	}

	err1 := <-err1Ch
	var se http2.StreamError
	if !errors.As(err1, &se) || se.Code != http2.ErrCodeProtocol {
		t.Fatalf("stream 1 error = %v, want StreamError(PROTOCOL_ERROR)", err1)
	}
	select {
	case code := <-rstCh:
		if code != http2.ErrCodeProtocol {
			t.Fatalf("stream 1 RST_STREAM = %v, want PROTOCOL_ERROR", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for RST_STREAM on stream 1")
	}
	if cc.IsClosedOrClosing() {
		t.Fatal("connection closed after stream-level framer error, want alive")
	}
}

// P1: MEDIUM-5 & MEDIUM-6 — Content-Length excess data rejected with
// PROTOCOL_ERROR; short body returns io.ErrUnexpectedEOF.
func TestChromeH2ContentLengthMismatch(t *testing.T) {
	t.Run("ExcessData", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false,
				hpack.HeaderField{Name: ":status", Value: "200"},
				hpack.HeaderField{Name: "content-length", Value: "5"},
			)
			peer.wmu.Lock()
			_ = peer.framer.WriteData(mh.StreamID, true, []byte("0123456789"))
			_ = peer.bw.Flush()
			peer.wmu.Unlock()
			if code, rerr := peer.waitRSTStream(mh.StreamID); rerr == nil {
				rstCh <- code
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/excess", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var se http2.StreamError
		if !errors.As(rerr, &se) || se.Code != http2.ErrCodeProtocol {
			t.Fatalf("ReadAll error = %v, want StreamError(PROTOCOL_ERROR)", rerr)
		}
		select {
		case code := <-rstCh:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("RST_STREAM = %v, want PROTOCOL_ERROR", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
		}
	})

	t.Run("ShortBody", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			mh, err := peer.waitNextHeaders()
			if err != nil {
				return
			}
			_ = peer.writeHeaders(mh.StreamID, false,
				hpack.HeaderField{Name: ":status", Value: "200"},
				hpack.HeaderField{Name: "content-length", Value: "20"},
			)
			peer.wmu.Lock()
			_ = peer.framer.WriteData(mh.StreamID, true, []byte("short"))
			_ = peer.bw.Flush()
			peer.wmu.Unlock()
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() { _ = cc.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/short", nil)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		got, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !errors.Is(rerr, io.ErrUnexpectedEOF) {
			t.Fatalf("ReadAll error = %v (got=%q), want io.ErrUnexpectedEOF", rerr, string(got))
		}
	})
}

// P1: SETTINGS_INITIAL_WINDOW_SIZE shrink pushes active stream sendWin negative,
// blocking upload until WINDOW_UPDATE restores it to > 0.
func TestChromeH2NegativeInitialWindowRegression(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	gotBody := make(chan []byte, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		// Start with small initial window 4096.
		peer.wmu.Lock()
		_ = peer.framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4096})
		_ = peer.bw.Flush()
		peer.wmu.Unlock()

		var sid uint32
		var buf bytes.Buffer
		shrunk := false
		for {
			f, err := peer.framer.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.MetaHeadersFrame:
				sid = f.StreamID
			case *http2.DataFrame:
				buf.Write(f.Data())
				if !shrunk && buf.Len() >= 4096 {
					shrunk = true
					// Shrink INITIAL_WINDOW_SIZE to 0 -> client stream sendWin becomes -4096.
					peer.wmu.Lock()
					_ = peer.framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
					_ = peer.bw.Flush()
					peer.wmu.Unlock()
					time.Sleep(40 * time.Millisecond)
					// Restore with WINDOW_UPDATE(8192) -> sendWin becomes +4096.
					peer.wmu.Lock()
					_ = peer.framer.WriteWindowUpdate(sid, 8192)
					_ = peer.bw.Flush()
					peer.wmu.Unlock()
				}
				if f.StreamEnded() {
					gotBody <- buf.Bytes()
					_ = peer.writeHeaders(sid, true, hpack.HeaderField{Name: ":status", Value: "204"})
					return
				}
			}
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	// Give SETTINGS(4096) a moment to apply.
	time.Sleep(30 * time.Millisecond)

	payload := bytes.Repeat([]byte("W"), 8192)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/win", bytes.NewReader(payload))
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()

	select {
	case b := <-gotBody:
		if !bytes.Equal(b, payload) {
			t.Fatalf("received %d bytes, want %d", len(b), len(payload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for full upload after negative window recovery")
	}
}

// P1: Fragmented CONTINUATION + 100/103 informational + 1xx with END_STREAM
// rejection (MEDIUM-1) + PADDED DATA + HPACK dynamic table size update.
func TestChromeH2ContinuationInformationalPaddedHPACKRegression(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	rst1xxCh := make(chan http2.ErrCode, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			return
		}
		// Advertise smaller HPACK dynamic table size to exercise SetMaxDynamicTableSizeLimit.
		peer.wmu.Lock()
		_ = peer.framer.WriteSettings(http2.Setting{ID: http2.SettingHeaderTableSize, Val: 4096})
		_ = peer.bw.Flush()
		peer.wmu.Unlock()

		// Stream 1: 100 Continue -> 103 Early Hints -> fragmented HEADERS + CONTINUATION (200) -> PADDED DATA.
		mh1, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		_ = peer.writeHeaders(mh1.StreamID, false, hpack.HeaderField{Name: ":status", Value: "100"})
		_ = peer.writeHeaders(mh1.StreamID, false,
			hpack.HeaderField{Name: ":status", Value: "103"},
			hpack.HeaderField{Name: "link", Value: "</style.css>; rel=preload"},
		)

		// Encode 200 headers and split across HEADERS + CONTINUATION.
		peer.wmu.Lock()
		peer.hbuf.Reset()
		_ = peer.henc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = peer.henc.WriteField(hpack.HeaderField{Name: "x-frag", Value: strings.Repeat("v", 64)})
		block := append([]byte(nil), peer.hbuf.Bytes()...)
		mid := len(block) / 2
		_ = peer.framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      mh1.StreamID,
			BlockFragment: block[:mid],
			EndStream:     false,
			EndHeaders:    false,
		})
		_ = peer.framer.WriteContinuation(mh1.StreamID, true, block[mid:])
		_ = peer.bw.Flush()
		peer.wmu.Unlock()

		// Send PADDED DATA with END_STREAM.
		padded := append([]byte{32}, []byte("padded-ok")...)
		padded = append(padded, make([]byte, 32)...)
		_ = peer.writeRawFrame(http2.FrameData, http2.FlagDataPadded|http2.FlagDataEndStream, mh1.StreamID, padded)

		// Stream 3: 100 Continue WITH END_STREAM -> must be rejected with PROTOCOL_ERROR (MEDIUM-1).
		mh3, err := peer.waitNextHeaders()
		if err != nil {
			return
		}
		_ = peer.writeHeaders(mh3.StreamID, true, hpack.HeaderField{Name: ":status", Value: "100"})
		if code, rerr := peer.waitRSTStream(mh3.StreamID); rerr == nil {
			rst1xxCh <- code
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/cont", nil)
	resp1, err := cc.RoundTrip(req1)
	if err != nil {
		t.Fatalf("stream 1 RoundTrip: %v", err)
	}
	body1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if err != nil || string(body1) != "padded-ok" {
		t.Fatalf("stream 1 body = %q err=%v, want %q", string(body1), err, "padded-ok")
	}
	if resp1.Header.Get("X-Frag") != strings.Repeat("v", 64) {
		t.Fatalf("stream 1 X-Frag header mismatch")
	}

	req3, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/bad1xx", nil)
	resp3, err3 := cc.RoundTrip(req3)
	if resp3 != nil {
		_ = resp3.Body.Close()
	}
	var se http2.StreamError
	if !errors.As(err3, &se) || se.Code != http2.ErrCodeProtocol {
		t.Fatalf("stream 3 (1xx+END_STREAM) error = %v, want StreamError(PROTOCOL_ERROR)", err3)
	}
	select {
	case code := <-rst1xxCh:
		if code != http2.ErrCodeProtocol {
			t.Fatalf("stream 3 RST_STREAM = %v, want PROTOCOL_ERROR", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR) on 1xx+END_STREAM")
	}
}

// P1: handlePing ACK echo, Ping ctx cancel, Ping on closed conn, and Ping write failure.
func TestChromeH2PingCancellationAndWriteFailure(t *testing.T) {
	t.Run("ServerPingAckAndClientPingCancel", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		ackGot := make(chan [8]byte, 1)

		go func() {
			if err := peer.acceptPreface(t); err != nil {
				return
			}
			// Send server-initiated PING; expect client to echo ACK.
			wantData := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
			peer.wmu.Lock()
			_ = peer.framer.WritePing(false, wantData)
			_ = peer.bw.Flush()
			peer.wmu.Unlock()

			for {
				f, err := peer.framer.ReadFrame()
				if err != nil {
					return
				}
				if pf, ok := f.(*http2.PingFrame); ok {
					if pf.IsAck() {
						ackGot <- pf.Data
					}
					// Intentionally do NOT reply to client PING so client ctx timeout fires.
				}
			}
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}

		select {
		case d := <-ackGot:
			if d != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} {
				t.Fatalf("PING ACK data = %x", d)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("client did not echo server PING ACK")
		}

		pCtx, pCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer pCancel()
		if perr := cc.Ping(pCtx); !errors.Is(perr, context.DeadlineExceeded) {
			t.Fatalf("Ping timeout error = %v, want DeadlineExceeded", perr)
		}

		_ = cc.Close()
		if perr := cc.Ping(context.Background()); !errors.Is(perr, errH2ConnClosed) {
			t.Fatalf("Ping after Close = %v, want errH2ConnClosed", perr)
		}
	})

	t.Run("PingWriteFailureClosesConn", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = sRaw.Close() }()
		bwc := newBlockedWriteConn(cRaw, 1) // allow preface, block PING write

		cc, err := newChromeH2Conn(bwc)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}

		pCtx, pCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer pCancel()
		perr := cc.Ping(pCtx)
		if !errors.Is(perr, context.DeadlineExceeded) {
			t.Fatalf("Ping on blocked write = %v, want DeadlineExceeded", perr)
		}
		select {
		case <-cc.doneCh:
		case <-time.After(2 * time.Second):
			t.Fatal("conn did not close after Ping write timeout")
		}
	})
}

func TestChromeH2TinyDataFrameMemoryBound(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	const totalBytes = 512 << 10 // 512 KiB delivered as 524,288 1-byte DATA frames
	peer := newRawH2TestPeer(t, sRaw)
	floodStart := make(chan struct{})
	errCh := make(chan error, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			errCh <- err
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			errCh <- err
			return
		}
		if err := peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
			errCh <- err
			return
		}
		<-floodStart
		var b [1]byte
		for i := 0; i < totalBytes; i++ {
			b[0] = byte(i)
			endStream := i == totalBytes-1
			peer.wmu.Lock()
			werr := peer.framer.WriteData(mh.StreamID, endStream, b[:])
			if werr == nil && (i&511 == 511 || endStream) {
				werr = peer.bw.Flush()
			}
			peer.wmu.Unlock()
			if werr != nil {
				errCh <- werr
				return
			}
		}
		errCh <- nil
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() {
		_ = cc.Close()
		<-cc.doneCh
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/tiny", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	st := resp.Body.(*chromeH2Stream)

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	close(floodStart)

	select {
	case serr := <-errCh:
		if serr != nil {
			t.Fatalf("server error: %v", serr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for server to send 512 KiB of 1-byte DATA frames")
	}

	// Wait until readLoop has buffered all 512 KiB (END_STREAM received) without reading resp.Body.
	deadline := time.Now().Add(15 * time.Second)
	for !st.isRecvEOF() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for stream recvEOF")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Measure live heap while all 512 KiB are still retained in st.recvChunks (NOT after fail/close).
	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)

	st.rbMu.Lock()
	buffered := st.recvBufBytes
	chunkCount := len(st.recvChunks)
	st.rbMu.Unlock()

	if buffered != totalBytes {
		t.Fatalf("buffered = %d, want %d", buffered, totalBytes)
	}
	if chunkCount > totalBytes/chromeRecvChunkSize {
		t.Fatalf("chunkCount = %d, want <= %d (coalesced %d B chunks)", chunkCount, totalBytes/chromeRecvChunkSize, chromeRecvChunkSize)
	}
	var heapGrowth uint64
	if memAfter.HeapAlloc > memBefore.HeapAlloc {
		heapGrowth = memAfter.HeapAlloc - memBefore.HeapAlloc
		if heapGrowth >= 4<<20 {
			t.Fatalf("live heap growth for 512 KiB of 1-byte DATA frames = %d bytes, want < 4 MiB", heapGrowth)
		}
	}
	totalAllocDelta := memAfter.TotalAlloc - memBefore.TotalAlloc
	mallocsDelta := memAfter.Mallocs - memBefore.Mallocs
	t.Logf("tiny DATA frame flood (%d KiB, %d frames): liveHeapGrowth=%d B, TotalAllocDelta=%d B (%.2fx payload), MallocsDelta=%d",
		totalBytes>>10, totalBytes, heapGrowth, totalAllocDelta, float64(totalAllocDelta)/float64(totalBytes), mallocsDelta)
	if totalAllocDelta >= 4<<20 {
		t.Fatalf("TotalAlloc delta for 512 KiB of 1-byte DATA frames = %d bytes (%.2fx payload), want < 4 MiB",
			totalAllocDelta, float64(totalAllocDelta)/float64(totalBytes))
	}
	if mallocsDelta >= 10000 {
		t.Fatalf("Mallocs delta for 512 KiB of 1-byte DATA frames = %d, want < 10000", mallocsDelta)
	}

	// Verify byte-for-byte integrity and full memory release on drain.
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != totalBytes {
		t.Fatalf("ReadAll len = %d, want %d", len(got), totalBytes)
	}
	for i := 0; i < totalBytes; i++ {
		if got[i] != byte(i) {
			t.Fatalf("byte[%d] = 0x%02x, want 0x%02x", i, got[i], byte(i))
		}
	}
	st.rbMu.Lock()
	remChunks := len(st.recvChunks)
	remBytes := st.recvBufBytes
	st.rbMu.Unlock()
	if remChunks != 0 || remBytes != 0 {
		t.Fatalf("after full read: chunks=%d bytes=%d, want 0/0", remChunks, remBytes)
	}
	_ = resp.Body.Close()
}

func TestChromeH2IdleStreamFramesTriggerProtocolError(t *testing.T) {
	cases := []struct {
		name string
		send func(p *rawH2TestPeer) error
	}{
		{
			name: "DataOnIdleClientStream99",
			send: func(p *rawH2TestPeer) error {
				p.wmu.Lock()
				defer p.wmu.Unlock()
				if err := p.framer.WriteData(99, false, []byte("idle")); err != nil {
					return err
				}
				return p.bw.Flush()
			},
		},
		{
			name: "WindowUpdateOnIdleClientStream99",
			send: func(p *rawH2TestPeer) error {
				p.wmu.Lock()
				defer p.wmu.Unlock()
				if err := p.framer.WriteWindowUpdate(99, 1024); err != nil {
					return err
				}
				return p.bw.Flush()
			},
		},
		{
			name: "RSTStreamOnIdleClientStream99",
			send: func(p *rawH2TestPeer) error {
				p.wmu.Lock()
				defer p.wmu.Unlock()
				if err := p.framer.WriteRSTStream(99, http2.ErrCodeCancel); err != nil {
					return err
				}
				return p.bw.Flush()
			},
		},
		{
			name: "HeadersOnServerInitiatedStream2",
			send: func(p *rawH2TestPeer) error {
				return p.writeHeaders(2, true, hpack.HeaderField{Name: ":status", Value: "200"})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cRaw, sRaw := newLocalTCPPair(t)
			defer func() { _ = cRaw.Close() }()
			defer func() { _ = sRaw.Close() }()

			peer := newRawH2TestPeer(t, sRaw)
			goAwayCh := make(chan http2.ErrCode, 1)
			errCh := make(chan error, 1)

			go func() {
				if err := peer.acceptPreface(t); err != nil {
					errCh <- err
					return
				}
				if err := tc.send(peer); err != nil {
					errCh <- err
					return
				}
				code, err := peer.waitGoAway()
				if err != nil {
					errCh <- err
					return
				}
				goAwayCh <- code
			}()

			cc, err := newChromeH2Conn(cRaw)
			if err != nil {
				t.Fatalf("newChromeH2Conn: %v", err)
			}
			defer func() { _ = cc.Close() }()

			select {
			case code := <-goAwayCh:
				if code != http2.ErrCodeProtocol {
					t.Fatalf("GOAWAY code = %v, want PROTOCOL_ERROR", code)
				}
			case serr := <-errCh:
				t.Fatalf("server error: %v", serr)
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for GOAWAY(PROTOCOL_ERROR)")
			}

			select {
			case <-cc.doneCh:
			case <-time.After(2 * time.Second):
				t.Fatal("connection did not close after idle-stream PROTOCOL_ERROR")
			}
		})
	}
}

func TestChromeH2PushPromiseRejectedProtocolError(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	goAwayCh := make(chan http2.ErrCode, 1)
	errCh := make(chan error, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			errCh <- err
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			errCh <- err
			return
		}
		var hbuf bytes.Buffer
		enc := hpack.NewEncoder(&hbuf)
		_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "example.com"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/pushed"})

		peer.wmu.Lock()
		werr := peer.framer.WritePushPromise(http2.PushPromiseParam{
			StreamID:      mh.StreamID,
			PromiseID:     2,
			BlockFragment: hbuf.Bytes(),
			EndHeaders:    true,
		})
		if werr == nil {
			werr = peer.bw.Flush()
		}
		peer.wmu.Unlock()
		if werr != nil {
			errCh <- werr
			return
		}
		code, err := peer.waitGoAway()
		if err != nil {
			errCh <- err
			return
		}
		goAwayCh <- code
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = cc.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/push", nil)
	resp, rtErr := cc.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if rtErr == nil {
		t.Fatal("expected RoundTrip error after PUSH_PROMISE")
	}

	select {
	case code := <-goAwayCh:
		if code != http2.ErrCodeProtocol {
			t.Fatalf("GOAWAY code = %v, want PROTOCOL_ERROR", code)
		}
	case serr := <-errCh:
		t.Fatalf("server error: %v", serr)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for GOAWAY(PROTOCOL_ERROR) on PUSH_PROMISE")
	}

	select {
	case <-cc.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("connection did not close after PUSH_PROMISE")
	}
}

func TestChromeH2MalformedResponseHeadersRejected(t *testing.T) {
	cases := []struct {
		name  string
		field hpack.HeaderField
	}{
		{name: "ConnectionHeader", field: hpack.HeaderField{Name: "connection", Value: "keep-alive"}},
		{name: "TransferEncoding", field: hpack.HeaderField{Name: "transfer-encoding", Value: "chunked"}},
		{name: "KeepAlive", field: hpack.HeaderField{Name: "keep-alive", Value: "timeout=5"}},
		{name: "Upgrade", field: hpack.HeaderField{Name: "upgrade", Value: "websocket"}},
		{name: "TEInvalidValue", field: hpack.HeaderField{Name: "te", Value: "gzip"}},
		{name: "TETrailersInResponse", field: hpack.HeaderField{Name: "te", Value: "trailers"}},
		{name: "ContentLengthPlusSign", field: hpack.HeaderField{Name: "content-length", Value: "+5"}},
		{name: "ContentLengthNegativeZero", field: hpack.HeaderField{Name: "content-length", Value: "-0"}},
		{name: "LeadingSpaceValue", field: hpack.HeaderField{Name: "x-test", Value: " bad"}},
		{name: "TrailingTabValue", field: hpack.HeaderField{Name: "x-test", Value: "bad\t"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cRaw, sRaw := newLocalTCPPair(t)
			defer func() { _ = cRaw.Close() }()
			defer func() { _ = sRaw.Close() }()

			peer := newRawH2TestPeer(t, sRaw)
			rstCh := make(chan http2.ErrCode, 1)
			errCh := make(chan error, 1)

			go func() {
				if err := peer.acceptPreface(t); err != nil {
					errCh <- err
					return
				}
				mh1, err := peer.waitNextHeaders()
				if err != nil {
					errCh <- err
					return
				}
				if werr := peer.writeHeaders(mh1.StreamID, true,
					hpack.HeaderField{Name: ":status", Value: "200"},
					tc.field,
				); werr != nil {
					errCh <- werr
					return
				}
				code, err := peer.waitRSTStream(mh1.StreamID)
				if err != nil {
					errCh <- err
					return
				}
				rstCh <- code

				// Verify connection stays healthy for a second valid request.
				mh2, err := peer.waitNextHeaders()
				if err != nil {
					errCh <- err
					return
				}
				_ = peer.writeHeaders(mh2.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
			}()

			cc, err := newChromeH2Conn(cRaw)
			if err != nil {
				t.Fatalf("newChromeH2Conn: %v", err)
			}
			defer func() {
				_ = cc.Close()
				<-cc.doneCh
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/bad", nil)
			resp1, rtErr := cc.RoundTrip(req1)
			if resp1 != nil {
				_ = resp1.Body.Close()
			}
			var se http2.StreamError
			if !errors.As(rtErr, &se) || se.Code != http2.ErrCodeProtocol {
				t.Fatalf("RoundTrip error = %v, want StreamError(PROTOCOL_ERROR)", rtErr)
			}

			select {
			case code := <-rstCh:
				if code != http2.ErrCodeProtocol {
					t.Fatalf("RST_STREAM code = %v, want PROTOCOL_ERROR", code)
				}
			case serr := <-errCh:
				t.Fatalf("server error: %v", serr)
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
			}

			req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/ok", nil)
			resp2, err := cc.RoundTrip(req2)
			if err != nil {
				t.Fatalf("follow-up RoundTrip failed: %v", err)
			}
			_ = resp2.Body.Close()
			if resp2.StatusCode != http.StatusNoContent {
				t.Fatalf("follow-up status = %d, want 204", resp2.StatusCode)
			}
		})
	}
}

func TestChromeH2Rejects101SwitchingProtocols(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	rstCh := make(chan http2.ErrCode, 1)
	errCh := make(chan error, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			errCh <- err
			return
		}
		mh1, err := peer.waitNextHeaders()
		if err != nil {
			errCh <- err
			return
		}
		if werr := peer.writeHeaders(mh1.StreamID, false, hpack.HeaderField{Name: ":status", Value: "101"}); werr != nil {
			errCh <- werr
			return
		}
		code, err := peer.waitRSTStream(mh1.StreamID)
		if err != nil {
			errCh <- err
			return
		}
		rstCh <- code

		mh2, err := peer.waitNextHeaders()
		if err != nil {
			errCh <- err
			return
		}
		_ = peer.writeHeaders(mh2.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() {
		_ = cc.Close()
		<-cc.doneCh
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/upgrade", nil)
	resp1, rtErr := cc.RoundTrip(req1)
	if resp1 != nil {
		_ = resp1.Body.Close()
	}
	var se http2.StreamError
	if !errors.As(rtErr, &se) || se.Code != http2.ErrCodeProtocol {
		t.Fatalf("RoundTrip error = %v, want StreamError(PROTOCOL_ERROR)", rtErr)
	}

	select {
	case code := <-rstCh:
		if code != http2.ErrCodeProtocol {
			t.Fatalf("RST_STREAM code = %v, want PROTOCOL_ERROR", code)
		}
	case serr := <-errCh:
		t.Fatalf("server error: %v", serr)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR) on 101")
	}

	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/ok", nil)
	resp2, err := cc.RoundTrip(req2)
	if err != nil {
		t.Fatalf("follow-up RoundTrip failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		t.Fatalf("follow-up status = %d, want 204", resp2.StatusCode)
	}
}

func TestChromeH2StrictStatusAndTrailerTERejected(t *testing.T) {
	statusCases := []struct {
		name   string
		status string
	}{
		{name: "PlusSignStatus", status: "+200"},
		{name: "FourDigitStatus", status: "0200"},
		{name: "NegativeStatus", status: "-200"},
	}

	for _, tc := range statusCases {
		t.Run("Status/"+tc.name, func(t *testing.T) {
			cRaw, sRaw := newLocalTCPPair(t)
			defer func() { _ = cRaw.Close() }()
			defer func() { _ = sRaw.Close() }()

			peer := newRawH2TestPeer(t, sRaw)
			rstCh := make(chan http2.ErrCode, 1)
			errCh := make(chan error, 1)

			go func() {
				if err := peer.acceptPreface(t); err != nil {
					errCh <- err
					return
				}
				mh1, err := peer.waitNextHeaders()
				if err != nil {
					errCh <- err
					return
				}
				if werr := peer.writeHeaders(mh1.StreamID, true, hpack.HeaderField{Name: ":status", Value: tc.status}); werr != nil {
					errCh <- werr
					return
				}
				code, err := peer.waitRSTStream(mh1.StreamID)
				if err != nil {
					errCh <- err
					return
				}
				rstCh <- code

				mh2, err := peer.waitNextHeaders()
				if err != nil {
					errCh <- err
					return
				}
				_ = peer.writeHeaders(mh2.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
			}()

			cc, err := newChromeH2Conn(cRaw)
			if err != nil {
				t.Fatalf("newChromeH2Conn: %v", err)
			}
			defer func() {
				_ = cc.Close()
				<-cc.doneCh
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/bad-status", nil)
			resp1, rtErr := cc.RoundTrip(req1)
			if resp1 != nil {
				_ = resp1.Body.Close()
			}
			var se http2.StreamError
			if !errors.As(rtErr, &se) || se.Code != http2.ErrCodeProtocol {
				t.Fatalf("RoundTrip error = %v, want StreamError(PROTOCOL_ERROR)", rtErr)
			}

			select {
			case code := <-rstCh:
				if code != http2.ErrCodeProtocol {
					t.Fatalf("RST_STREAM code = %v, want PROTOCOL_ERROR", code)
				}
			case serr := <-errCh:
				t.Fatalf("server error: %v", serr)
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
			}

			req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/ok", nil)
			resp2, err := cc.RoundTrip(req2)
			if err != nil {
				t.Fatalf("follow-up RoundTrip failed: %v", err)
			}
			_ = resp2.Body.Close()
			if resp2.StatusCode != http.StatusNoContent {
				t.Fatalf("follow-up status = %d, want 204", resp2.StatusCode)
			}
		})
	}

	t.Run("ResponseTrailerTETrailers", func(t *testing.T) {
		cRaw, sRaw := newLocalTCPPair(t)
		defer func() { _ = cRaw.Close() }()
		defer func() { _ = sRaw.Close() }()

		peer := newRawH2TestPeer(t, sRaw)
		rstCh := make(chan http2.ErrCode, 1)
		errCh := make(chan error, 1)

		go func() {
			if err := peer.acceptPreface(t); err != nil {
				errCh <- err
				return
			}
			mh1, err := peer.waitNextHeaders()
			if err != nil {
				errCh <- err
				return
			}
			if werr := peer.writeHeaders(mh1.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"}); werr != nil {
				errCh <- werr
				return
			}
			if werr := peer.writeHeaders(mh1.StreamID, true, hpack.HeaderField{Name: "te", Value: "trailers"}); werr != nil {
				errCh <- werr
				return
			}
			code, err := peer.waitRSTStream(mh1.StreamID)
			if err != nil {
				errCh <- err
				return
			}
			rstCh <- code

			mh2, err := peer.waitNextHeaders()
			if err != nil {
				errCh <- err
				return
			}
			_ = peer.writeHeaders(mh2.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
		}()

		cc, err := newChromeH2Conn(cRaw)
		if err != nil {
			t.Fatalf("newChromeH2Conn: %v", err)
		}
		defer func() {
			_ = cc.Close()
			<-cc.doneCh
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/bad-trailer-te", nil)
		resp1, err := cc.RoundTrip(req1)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_, readErr := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		var se http2.StreamError
		if !errors.As(readErr, &se) || se.Code != http2.ErrCodeProtocol {
			t.Fatalf("ReadAll error = %v, want StreamError(PROTOCOL_ERROR)", readErr)
		}

		select {
		case code := <-rstCh:
			if code != http2.ErrCodeProtocol {
				t.Fatalf("RST_STREAM code = %v, want PROTOCOL_ERROR", code)
			}
		case serr := <-errCh:
			t.Fatalf("server error: %v", serr)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for RST_STREAM(PROTOCOL_ERROR)")
		}

		req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/ok", nil)
		resp2, err := cc.RoundTrip(req2)
		if err != nil {
			t.Fatalf("follow-up RoundTrip failed: %v", err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusNoContent {
			t.Fatalf("follow-up status = %d, want 204", resp2.StatusCode)
		}
	})
}
