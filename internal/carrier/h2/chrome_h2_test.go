package h2

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func readClientPrefaceAndSettings(t *testing.T, r io.Reader) (*http2.Framer, []http2.Setting) {
	t.Helper()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(r, preface); err != nil {
		t.Fatalf("read client preface: %v", err)
	}
	if string(preface) != http2.ClientPreface {
		t.Fatalf("unexpected client preface %q", string(preface))
	}
	framer := http2.NewFramer(io.Discard, r)
	framer.ReadMetaHeaders = hpack.NewDecoder(chromeHeaderTableSize, nil)

	f, err := framer.ReadFrame()
	if err != nil {
		t.Fatalf("read initial settings frame: %v", err)
	}
	sf, ok := f.(*http2.SettingsFrame)
	if !ok || sf.IsAck() {
		t.Fatalf("expected non-ACK SETTINGS frame, got %T", f)
	}
	var settings []http2.Setting
	if ferr := sf.ForeachSetting(func(s http2.Setting) error {
		settings = append(settings, s)
		return nil
	}); ferr != nil {
		t.Fatalf("iterate settings: %v", ferr)
	}
	// Drain the initial connection-level WINDOW_UPDATE written in the same Flush().
	wf, err := framer.ReadFrame()
	if err != nil {
		t.Fatalf("read initial window update frame: %v", err)
	}
	wuf, ok := wf.(*http2.WindowUpdateFrame)
	if !ok || wuf.StreamID != 0 || wuf.Increment != chromeInitialConnWindowUpdate {
		t.Fatalf("unexpected initial WINDOW_UPDATE frame: %T (stream=%d inc=%d)", wf, wuf.StreamID, wuf.Increment)
	}
	return framer, settings
}

func newLocalTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		srvCh <- c
	}()

	d := &net.Dialer{Timeout: 3 * time.Second}
	cli, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	select {
	case srv := <-srvCh:
		return cli, srv
	case aerr := <-errCh:
		_ = cli.Close()
		t.Fatalf("accept tcp: %v", aerr)
		return nil, nil
	case <-time.After(3 * time.Second):
		_ = cli.Close()
		t.Fatal("timed out accepting local tcp pair")
		return nil, nil
	}
}

func TestChromeH2InitialSettingsMatchChrome(t *testing.T) {
	clientRaw, serverRaw := newLocalTCPPair(t)
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()

	done := make(chan []http2.Setting, 1)
	go func() {
		_, settings := readClientPrefaceAndSettings(t, serverRaw)
		done <- settings
	}()

	conn, err := newChromeH2Conn(clientRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = conn.Close() }()

	select {
	case settings := <-done:
		want := []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: chromeHeaderTableSize},
			{ID: http2.SettingEnablePush, Val: chromeEnablePush},
			{ID: http2.SettingInitialWindowSize, Val: chromeInitialWindowSize},
			{ID: http2.SettingMaxHeaderListSize, Val: chromeMaxHeaderListSize},
		}
		if len(settings) != len(want) {
			t.Fatalf("SETTINGS count = %d (%v), want %d (%v)", len(settings), settings, len(want), want)
		}
		for i := range want {
			if settings[i] != want[i] {
				t.Fatalf("SETTINGS[%d] = %v, want %v", i, settings[i], want[i])
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for client initial SETTINGS")
	}
}

func TestChromeH2ConcurrentRoundTripStreamIDMonotonicity(t *testing.T) {
	clientRaw, serverRaw := newLocalTCPPair(t)
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()

	const concurrency = 32

	var (
		serverErrMu sync.Mutex
		serverErr   error
		seenIDs     []uint32
	)
	setServerErr := func(err error) {
		serverErrMu.Lock()
		if serverErr == nil {
			serverErr = err
		}
		serverErrMu.Unlock()
	}

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		br := bufio.NewReaderSize(serverRaw, 64<<10)
		bw := bufio.NewWriterSize(serverRaw, 64<<10)
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(br, preface); err != nil {
			setServerErr(err)
			return
		}
		framer := http2.NewFramer(bw, br)
		framer.ReadMetaHeaders = hpack.NewDecoder(chromeHeaderTableSize, nil)

		var wmu sync.Mutex
		writeResp := func(streamID uint32) error {
			wmu.Lock()
			defer wmu.Unlock()
			var hdrBuf bytes.Buffer
			enc := hpack.NewEncoder(&hdrBuf)
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "204"})
			if err := framer.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      streamID,
				BlockFragment: hdrBuf.Bytes(),
				EndStream:     true,
				EndHeaders:    true,
			}); err != nil {
				return err
			}
			return bw.Flush()
		}

		// Send server SETTINGS so client knows peer limits.
		wmu.Lock()
		_ = framer.WriteSettings(
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 256},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20},
		)
		_ = framer.WriteWindowUpdate(0, 4<<20)
		_ = bw.Flush()
		wmu.Unlock()

		var (
			maxSeen   uint32
			responded int
		)
		for responded < concurrency {
			f, err := framer.ReadFrame()
			if err != nil {
				setServerErr(err)
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					wmu.Lock()
					_ = framer.WriteSettingsAck()
					_ = bw.Flush()
					wmu.Unlock()
				}
			case *http2.MetaHeadersFrame:
				if f.StreamID <= maxSeen {
					setServerErr(fmt.Errorf("non-monotonic streamID on wire: got %d after %d", f.StreamID, maxSeen))
					return
				}
				maxSeen = f.StreamID
				seenIDs = append(seenIDs, f.StreamID)
				if f.StreamEnded() {
					if err := writeResp(f.StreamID); err != nil {
						setServerErr(err)
						return
					}
					responded++
				}
			case *http2.DataFrame:
				// Wait for request body END_STREAM before replying 204 so the client's
				// writeRequestBody goroutine finishes before its per-request defer cancel().
				if f.StreamEnded() {
					if err := writeResp(f.StreamID); err != nil {
						setServerErr(err)
						return
					}
					responded++
				}
			}
		}
	}()

	conn, err := newChromeH2Conn(clientRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = conn.Close() }()

	start := make(chan struct{})
	errCh := make(chan error, concurrency)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/upload", bytes.NewReader([]byte("payload")))
			if err != nil {
				errCh <- fmt.Errorf("worker %d: NewRequestWithContext: %w", idx, err)
				return
			}
			resp, err := conn.RoundTrip(req)
			if err != nil {
				errCh <- fmt.Errorf("worker %d: RoundTrip: %w", idx, err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				errCh <- fmt.Errorf("worker %d: unexpected status code %d", idx, resp.StatusCode)
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errCh)

	var rtErrs []error
	for err := range errCh {
		if err != nil {
			rtErrs = append(rtErrs, err)
		}
	}
	if len(rtErrs) > 0 {
		_ = conn.Close()
		<-serverDone
		serverErrMu.Lock()
		serr := serverErr
		serverErrMu.Unlock()
		t.Fatalf("concurrent RoundTrip failed (%d/%d errors, first=%v, serverErr=%v, seenIDs=%d)",
			len(rtErrs), concurrency, rtErrs[0], serr, len(seenIDs))
	}

	select {
	case <-serverDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server loop did not finish")
	}

	serverErrMu.Lock()
	serr := serverErr
	serverErrMu.Unlock()
	if serr != nil {
		t.Fatalf("server protocol verification failed: %v", serr)
	}
	if len(seenIDs) != concurrency {
		t.Fatalf("server saw %d streams, want %d", len(seenIDs), concurrency)
	}
	for i, id := range seenIDs {
		want := uint32(1 + 2*i)
		if id != want {
			t.Fatalf("stream[%d] = %d, want strictly ascending %d", i, id, want)
		}
	}
}

func TestChromeH2ConcurrentRSTStreamNoErrorMidBodyKeepsConnAlive(t *testing.T) {
	clientRaw, serverRaw := newLocalTCPPair(t)
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()

	var (
		firstStreamResetSent atomic.Bool
		secondStreamOK       atomic.Bool
		serverErr            error
		serverErrMu          sync.Mutex
	)
	setServerErr := func(err error) {
		serverErrMu.Lock()
		if serverErr == nil {
			serverErr = err
		}
		serverErrMu.Unlock()
	}

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		br := bufio.NewReaderSize(serverRaw, 64<<10)
		bw := bufio.NewWriterSize(serverRaw, 64<<10)
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(br, preface); err != nil {
			setServerErr(err)
			return
		}
		framer := http2.NewFramer(bw, br)
		framer.ReadMetaHeaders = hpack.NewDecoder(chromeHeaderTableSize, nil)

		_ = framer.WriteSettings(
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 128},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20},
		)
		_ = framer.WriteWindowUpdate(0, 4<<20)
		_ = bw.Flush()

		send204 := func(streamID uint32, rstNoError bool) error {
			var hdrBuf bytes.Buffer
			enc := hpack.NewEncoder(&hdrBuf)
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "204"})
			if err := framer.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      streamID,
				BlockFragment: hdrBuf.Bytes(),
				EndStream:     true,
				EndHeaders:    true,
			}); err != nil {
				return err
			}
			if rstNoError {
				if err := framer.WriteRSTStream(streamID, http2.ErrCodeNo); err != nil {
					return err
				}
			}
			return bw.Flush()
		}

		for !secondStreamOK.Load() {
			f, err := framer.ReadFrame()
			if err != nil {
				if !secondStreamOK.Load() {
					setServerErr(err)
				}
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = framer.WriteSettingsAck()
					_ = bw.Flush()
				}
			case *http2.MetaHeadersFrame:
				switch f.StreamID {
				case 1:
					// Immediately respond 204 + RST_STREAM(NO_ERROR) while the
					// client is still streaming its request body.
					if werr := send204(1, true); werr != nil {
						setServerErr(werr)
						return
					}
					firstStreamResetSent.Store(true)
				case 3:
					if werr := send204(3, false); werr != nil {
						setServerErr(werr)
						return
					}
					secondStreamOK.Store(true)
					return
				}
			case *http2.DataFrame:
				// Consume in-flight DATA frames on stream 1 without failing.
			}
		}
	}()

	conn, err := newChromeH2Conn(clientRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() { _ = conn.Close() }()

	pr, pw := io.Pipe()
	bodyDone := make(chan struct{})
	go func() {
		defer close(bodyDone)
		chunk := bytes.Repeat([]byte("A"), 4096)
		for i := 0; i < 64; i++ {
			if _, werr := pw.Write(chunk); werr != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
		_ = pw.Close()
	}()

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	req1, err := http.NewRequestWithContext(ctx1, http.MethodPost, "https://example.com/upload", pr)
	if err != nil {
		t.Fatalf("new req1: %v", err)
	}
	resp1, err := conn.RoundTrip(req1)
	if err != nil {
		t.Fatalf("req1 RoundTrip: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusNoContent {
		t.Fatalf("req1 status = %d, want 204", resp1.StatusCode)
	}

	// Wait for the streaming request body goroutine to observe the reset and exit.
	select {
	case <-bodyDone:
	case <-time.After(3 * time.Second):
		t.Fatal("req1 body writer did not stop after RST_STREAM(NO_ERROR)")
	}

	if conn.IsClosedOrClosing() {
		t.Fatal("connection was closed after server RST_STREAM(NO_ERROR), want alive")
	}

	// Verify the same H2 connection cleanly serves a follow-up request.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	req2, err := http.NewRequestWithContext(ctx2, http.MethodPost, "https://example.com/upload", bytes.NewReader([]byte("follow-up")))
	if err != nil {
		t.Fatalf("new req2: %v", err)
	}
	resp2, err := conn.RoundTrip(req2)
	if err != nil {
		t.Fatalf("req2 RoundTrip failed on reused conn: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		t.Fatalf("req2 status = %d, want 204", resp2.StatusCode)
	}

	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("server loop did not finish")
	}

	serverErrMu.Lock()
	serr := serverErr
	serverErrMu.Unlock()
	if serr != nil {
		t.Fatalf("server error: %v", serr)
	}
	if !firstStreamResetSent.Load() || !secondStreamOK.Load() {
		t.Fatalf("expected both streams to complete: resetSent=%v secondOK=%v", firstStreamResetSent.Load(), secondStreamOK.Load())
	}
}

func TestWaitStreamSlotLifecycle(t *testing.T) {
	var nilConn *chromeH2Conn
	if got := nilConn.PeerMaxStreams(); got != 0 {
		t.Fatalf("nilConn.PeerMaxStreams() = %d, want 0", got)
	}
	if err := nilConn.WaitStreamSlot(context.Background()); !errors.Is(err, errH2ConnClosed) {
		t.Fatalf("nilConn.WaitStreamSlot = %v, want errH2ConnClosed", err)
	}

	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	raiseLimitCh := make(chan struct{})
	errCh := make(chan error, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			errCh <- err
			return
		}
		// Advertise MAX_CONCURRENT_STREAMS = 1.
		peer.wmu.Lock()
		werr := peer.framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
		if werr == nil {
			werr = peer.bw.Flush()
		}
		peer.wmu.Unlock()
		if werr != nil {
			errCh <- werr
			return
		}
		mh, err := peer.waitNextHeaders()
		if err != nil {
			errCh <- err
			return
		}
		// Respond headers without END_STREAM so stream 1 stays active and holds the slot.
		if werr = peer.writeHeaders(mh.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"}); werr != nil {
			errCh <- werr
			return
		}
		<-raiseLimitCh
		peer.wmu.Lock()
		werr = peer.framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 2})
		if werr == nil {
			werr = peer.bw.Flush()
		}
		peer.wmu.Unlock()
		if werr != nil {
			errCh <- werr
			return
		}
		mh2, err := peer.waitNextHeaders()
		if err != nil {
			errCh <- err
			return
		}
		if werr := peer.writeHeaders(mh2.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"}); werr != nil {
			errCh <- werr
			return
		}
		for {
			if _, rerr := peer.framer.ReadFrame(); rerr != nil {
				return
			}
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() {
		_ = cc.Close()
		<-cc.doneCh
	}()

	// Wait until SETTINGS(MAX_CONCURRENT_STREAMS=1) is applied.
	deadline := time.Now().Add(3 * time.Second)
	for cc.PeerMaxStreams() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("PeerMaxStreams = %d, want 1", cc.PeerMaxStreams())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Open stream 1 to saturate the single stream slot.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/hold", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Context timeout while slot is full must return DeadlineExceeded.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer shortCancel()
	if werr := cc.WaitStreamSlot(shortCtx); !errors.Is(werr, context.DeadlineExceeded) {
		t.Fatalf("WaitStreamSlot with full slots = %v, want DeadlineExceeded", werr)
	}

	// Raising MAX_CONCURRENT_STREAMS to 2 unblocks WaitStreamSlot cleanly.
	waitDone := make(chan error, 1)
	go func() {
		wCtx, wCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer wCancel()
		waitDone <- cc.WaitStreamSlot(wCtx)
	}()
	close(raiseLimitCh)
	select {
	case werr := <-waitDone:
		if werr != nil {
			t.Fatalf("WaitStreamSlot after SETTINGS raise = %v, want nil", werr)
		}
	case serr := <-errCh:
		t.Fatalf("server error: %v", serr)
	case <-time.After(3 * time.Second):
		t.Fatal("WaitStreamSlot did not unblock after SETTINGS raise")
	}
	if got := cc.PeerMaxStreams(); got != 2 {
		t.Fatalf("PeerMaxStreams after raise = %d, want 2", got)
	}

	// Closing the connection while a caller is blocked in WaitStreamSlot must
	// wake it up via closedCh with an error.
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/hold2", nil)
	resp2, err := cc.RoundTrip(req2)
	if err != nil {
		t.Fatalf("RoundTrip 2: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()

	closeWaitCh := make(chan error, 1)
	go func() {
		closeWaitCh <- cc.WaitStreamSlot(context.Background())
	}()
	// Give the goroutine a moment to enter the select before closing.
	time.Sleep(25 * time.Millisecond)
	_ = cc.Close()
	select {
	case cerr := <-closeWaitCh:
		if !errors.Is(cerr, errH2ConnClosed) {
			t.Fatalf("WaitStreamSlot unblocked by Close = %v, want errH2ConnClosed", cerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitStreamSlot did not unblock when connection closed")
	}

	// Calling WaitStreamSlot on an already-closed conn returns errH2ConnClosed immediately.
	if err := cc.WaitStreamSlot(context.Background()); !errors.Is(err, errH2ConnClosed) {
		t.Fatalf("WaitStreamSlot after Close = %v, want errH2ConnClosed", err)
	}
}

func TestStreamSlotNotificationAfterCompletion(t *testing.T) {
	cRaw, sRaw := newLocalTCPPair(t)
	defer func() { _ = cRaw.Close() }()
	defer func() { _ = sRaw.Close() }()

	peer := newRawH2TestPeer(t, sRaw)
	finishStreamCh := make(chan struct{})
	errCh := make(chan error, 1)

	go func() {
		if err := peer.acceptPreface(t); err != nil {
			errCh <- err
			return
		}
		peer.wmu.Lock()
		werr := peer.framer.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
		if werr == nil {
			werr = peer.bw.Flush()
		}
		peer.wmu.Unlock()
		if werr != nil {
			errCh <- werr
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
		<-finishStreamCh
		// Complete stream 1 with empty END_STREAM DATA frame so slot frees up.
		peer.wmu.Lock()
		werr = peer.framer.WriteData(mh.StreamID, true, nil)
		if werr == nil {
			werr = peer.bw.Flush()
		}
		peer.wmu.Unlock()
		if werr != nil {
			errCh <- werr
			return
		}
		for {
			if _, rerr := peer.framer.ReadFrame(); rerr != nil {
				return
			}
		}
	}()

	cc, err := newChromeH2Conn(cRaw)
	if err != nil {
		t.Fatalf("newChromeH2Conn: %v", err)
	}
	defer func() {
		_ = cc.Close()
		<-cc.doneCh
	}()

	deadline := time.Now().Add(3 * time.Second)
	for cc.PeerMaxStreams() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("PeerMaxStreams = %d, want 1", cc.PeerMaxStreams())
		}
		time.Sleep(5 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/one", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	slotCh := make(chan error, 1)
	go func() {
		wCtx, wCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer wCancel()
		slotCh <- cc.WaitStreamSlot(wCtx)
	}()

	// Waiter must remain blocked while stream 1 is open.
	select {
	case err := <-slotCh:
		t.Fatalf("WaitStreamSlot returned early (%v) while stream 1 was still active", err)
	case <-time.After(40 * time.Millisecond):
	}

	// Completing stream 1 must wake up WaitStreamSlot immediately.
	close(finishStreamCh)
	select {
	case err := <-slotCh:
		if err != nil {
			t.Fatalf("WaitStreamSlot after stream completion = %v, want nil", err)
		}
	case serr := <-errCh:
		t.Fatalf("server error: %v", serr)
	case <-time.After(3 * time.Second):
		t.Fatal("WaitStreamSlot did not wake up after stream completion")
	}

	// SetDoNotReuse makes WaitStreamSlot return errH2ConnNotUsable.
	cc.SetDoNotReuse()
	if err := cc.WaitStreamSlot(context.Background()); !errors.Is(err, errH2ConnNotUsable) {
		t.Fatalf("WaitStreamSlot after SetDoNotReuse = %v, want errH2ConnNotUsable", err)
	}
}
