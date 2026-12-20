package h2

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	// Chrome 139+ HTTP/2 initial SETTINGS and flow-control constants.
	chromeHeaderTableSize             = 65536
	chromeEnablePush                  = 0
	chromeInitialWindowSize           = 6291456 // 6 MiB per stream
	chromeMaxFrameSize                = 16384   // 16 KiB
	chromeMaxHeaderListSize           = 262144  // 256 KiB
	chromeInitialConnWindowUpdate     = 15663105
	chromeInitialConnRecvWindow       = h2DefaultInitialWindow + chromeInitialConnWindowUpdate // 15 MiB
	chromeStreamWindowUpdateThreshold = 3 << 20                                                // 3 MiB (half of 6 MiB)
	chromeConnWindowUpdateThreshold   = 7864320                                                // 7.5 MiB (half of 15 MiB)

	h2DefaultInitialWindow = 65535
	h2MaxFlowControlWindow = (1 << 31) - 1
	h2WriteBufSize         = 64 << 10
	h2FramerReadBufSize    = 64 << 10
	h2DefaultPeerMaxStream = 1000
	h2GoAwayWriteTimeout   = 50 * time.Millisecond
	h2ClosedStreamTrackCap = 128
	h2MaxContinuations     = 64
	h2MaxInfoResponses     = 5
	h2DataBurstFrames      = 4
)

var (
	h2ControlWriteTimeout = 2 * time.Second
	h2WriteBodyBufPool    = sync.Pool{
		New: func() any {
			b := make([]byte, h2MaxDataPayloadBytes)
			return &b
		},
	}
	chromeRecvChunkPool = sync.Pool{
		New: func() any {
			return new([chromeRecvChunkSize]byte)
		},
	}
)

type finiteBytesBody interface {
	finiteBytes() []byte
}

// h2ContinuationGuardReader enforces an upper bound on consecutive
// CONTINUATION frames per header block before http2.Framer decodes them,
// preventing unbounded 0-byte CONTINUATION floods.
type h2ContinuationGuardReader struct {
	r          io.Reader
	hdr        [9]byte
	hdrPos     int
	remPayload uint32
	contCount  int
	maxCont    int
}

func (g *h2ContinuationGuardReader) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	if n > 0 {
		b := p[:n]
		for len(b) > 0 {
			if g.remPayload > 0 {
				skip := uint32(len(b)) // #nosec G115 -- len(b) bounded by caller slice
				if skip > g.remPayload {
					skip = g.remPayload
				}
				g.remPayload -= skip
				b = b[skip:]
				continue
			}
			need := 9 - g.hdrPos
			take := min(need, len(b))
			copy(g.hdr[g.hdrPos:g.hdrPos+take], b[:take])
			g.hdrPos += take
			b = b[take:]
			if g.hdrPos == 9 {
				frameLen := uint32(g.hdr[0])<<16 | uint32(g.hdr[1])<<8 | uint32(g.hdr[2])
				frameType := http2.FrameType(g.hdr[3])
				g.hdrPos = 0
				g.remPayload = frameLen
				if frameType == http2.FrameContinuation {
					g.contCount++
					if g.contCount > g.maxCont {
						return 0, http2.ConnectionError(http2.ErrCodeProtocol)
					}
				} else {
					g.contCount = 0
				}
			}
		}
	}
	return n, err
}

var (
	errH2ConnClosed        = errors.New("xwall h2: client conn is closed")
	errH2ConnNotUsable     = errors.New("xwall h2: client conn not usable")
	errH2GoAway            = errors.New("xwall h2: server sent GOAWAY")
	errH2MaxStreams        = errors.New("xwall h2: max concurrent streams reached")
	errH2StreamClosed      = errors.New("xwall h2: stream closed")
	errH2FlowControl       = errors.New("xwall h2: flow control window overflow")
	errH2ProtocolViolation = errors.New("xwall h2: protocol error")
	h2ClientPrefaceBytes   = []byte(http2.ClientPreface)
)

// chromeH2Conn is a minimal, race-free HTTP/2 client multiplexer built directly
// on golang.org/x/net/http2.Framer + hpack. It matches Chromium 139+ wire
// fingerprints (preface, SETTINGS, 15 MiB initial conn WINDOW_UPDATE, 6 MiB
// stream / 15 MiB conn half-window WINDOW_UPDATE cadence, pseudo-header order,
// and exact 16375 B DATA frames -> 16401 B TLS 1.3 records).
type chromeH2Conn struct {
	raw    net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	framer *http2.Framer

	peerMaxFrameSize atomic.Uint32

	// wsem is a 1-slot semaphore protecting framer writes, HPACK encoding,
	// bw.Flush, and atomic streamID allocation + HEADERS emission while
	// allowing context-cancellable acquisition.
	// Lock order: wsem -> mu -> fcMu. Leaf locks: pingMu, st.rbMu.
	wsem     chan struct{}
	hpackBuf bytes.Buffer
	hpackEnc *hpack.Encoder

	// mu protects connection lifecycle and stream registry.
	mu                sync.Mutex
	streams           map[uint32]*chromeH2Stream
	localResetStreams map[uint32]struct{}
	nextStreamID      uint32
	peerMaxStreams    uint32
	streamSlotCh      chan struct{}
	goAway            bool
	doNotReuse        bool
	closeErrVal       error

	// fcMu protects send and receive flow-control state.
	fcMu             sync.Mutex
	connSendWin      int64
	peerInitialWin   int32
	connRecvWin      int64
	connRecvConsumed int32
	fcNotify         chan struct{}

	// pingMu protects in-flight PING waiters.
	pingMu  sync.Mutex
	pingSeq atomic.Uint64
	pings   map[[8]byte]chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
	doneCh    chan struct{}
}

func newChromeH2Conn(raw net.Conn) (*chromeH2Conn, error) {
	br := bufio.NewReaderSize(raw, h2FramerReadBufSize)
	bw := bufio.NewWriterSize(raw, h2WriteBufSize)
	guard := &h2ContinuationGuardReader{r: br, maxCont: h2MaxContinuations}
	framer := http2.NewFramer(bw, guard)
	framer.SetReuseFrames()
	framer.SetMaxReadFrameSize(chromeMaxFrameSize)
	framer.ReadMetaHeaders = hpack.NewDecoder(chromeHeaderTableSize, nil)
	framer.MaxHeaderListSize = chromeMaxHeaderListSize

	c := &chromeH2Conn{
		raw:               raw,
		br:                br,
		bw:                bw,
		framer:            framer,
		wsem:              make(chan struct{}, 1),
		streams:           make(map[uint32]*chromeH2Stream),
		localResetStreams: make(map[uint32]struct{}),
		nextStreamID:      1,
		peerMaxStreams:    h2DefaultPeerMaxStream,
		streamSlotCh:      make(chan struct{}),
		connSendWin:       h2DefaultInitialWindow,
		peerInitialWin:    h2DefaultInitialWindow,
		connRecvWin:       chromeInitialConnRecvWindow,
		fcNotify:          make(chan struct{}),
		pings:             make(map[[8]byte]chan struct{}),
		closedCh:          make(chan struct{}),
		doneCh:            make(chan struct{}),
	}
	c.peerMaxFrameSize.Store(chromeMaxFrameSize)
	c.hpackEnc = hpack.NewEncoder(&c.hpackBuf)

	if err := c.writeClientPreface(); err != nil {
		return nil, err
	}
	go c.readLoop()
	return c, nil
}

func (c *chromeH2Conn) acquireWriteLock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return c.closeErr()
	}
	select {
	case c.wsem <- struct{}{}:
		if c.closed.Load() {
			<-c.wsem
			return c.closeErr()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closedCh:
		return c.closeErr()
	}
}

func (c *chromeH2Conn) releaseWriteLock() {
	<-c.wsem
}

func (c *chromeH2Conn) withWriteCancel(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return c.closeErr()
	}
	var (
		dlMu      sync.Mutex
		writeDone bool
	)
	var stop func() bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, func() {
			dlMu.Lock()
			if !writeDone {
				_ = c.raw.SetWriteDeadline(time.Now())
			}
			dlMu.Unlock()
		})
	}
	dl, hasDL := ctx.Deadline()
	if hasDL {
		dlMu.Lock()
		_ = c.raw.SetWriteDeadline(dl)
		dlMu.Unlock()
	}
	err := fn()
	dlMu.Lock()
	writeDone = true
	if (hasDL || stop != nil) && !c.closed.Load() {
		_ = c.raw.SetWriteDeadline(time.Time{})
	}
	dlMu.Unlock()
	if stop != nil {
		stop()
	}
	if err != nil {
		closeErr := err
		if cerr := ctx.Err(); cerr != nil {
			err = cerr
			closeErr = errH2ConnClosed
		} else if hasDL {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				err = context.DeadlineExceeded
				closeErr = errH2ConnClosed
			}
		}
		c.closeWithErr(closeErr)
		return err
	}
	return nil
}

func (c *chromeH2Conn) writeClientPreface() error {
	c.wsem <- struct{}{}
	defer func() { <-c.wsem }()

	if _, err := c.bw.Write(h2ClientPrefaceBytes); err != nil {
		return err
	}
	if err := c.framer.WriteSettings(
		http2.Setting{ID: http2.SettingHeaderTableSize, Val: chromeHeaderTableSize},
		http2.Setting{ID: http2.SettingEnablePush, Val: chromeEnablePush},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: chromeInitialWindowSize},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: chromeMaxHeaderListSize},
	); err != nil {
		return err
	}
	if err := c.framer.WriteWindowUpdate(0, chromeInitialConnWindowUpdate); err != nil {
		return err
	}
	return c.bw.Flush()
}

func (c *chromeH2Conn) notifyStreamSlotLocked() {
	close(c.streamSlotCh)
	c.streamSlotCh = make(chan struct{})
}

func (c *chromeH2Conn) PeerMaxStreams() uint32 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	v := c.peerMaxStreams
	c.mu.Unlock()
	return v
}

func (c *chromeH2Conn) WaitStreamSlot(ctx context.Context) error {
	if c == nil || c.closed.Load() {
		return errH2ConnClosed
	}
	for {
		c.mu.Lock()
		if c.closed.Load() {
			err := c.closeErrVal
			c.mu.Unlock()
			if err == nil {
				err = errH2ConnClosed
			}
			return err
		}
		if c.goAway || c.doNotReuse || c.nextStreamID >= (1<<31)-2 {
			c.mu.Unlock()
			return errH2ConnNotUsable
		}
		if uint64(len(c.streams)) < uint64(c.peerMaxStreams) {
			c.mu.Unlock()
			return nil
		}
		ch := c.streamSlotCh
		c.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closedCh:
			return c.closeErr()
		}
	}
}

func (c *chromeH2Conn) CanTakeNewRequest() bool {
	if c == nil || c.closed.Load() {
		return false
	}
	c.mu.Lock()
	ok := !c.closed.Load() &&
		!c.goAway &&
		!c.doNotReuse &&
		c.nextStreamID < (1<<31)-2 &&
		uint64(len(c.streams)) < uint64(c.peerMaxStreams)
	c.mu.Unlock()
	return ok
}

func (c *chromeH2Conn) SetDoNotReuse() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.doNotReuse = true
	c.notifyStreamSlotLocked()
	c.mu.Unlock()
}

func (c *chromeH2Conn) IsClosedOrClosing() bool {
	if c == nil || c.closed.Load() {
		return true
	}
	c.mu.Lock()
	res := c.closed.Load() || c.goAway || c.doNotReuse
	c.mu.Unlock()
	return res
}

func (c *chromeH2Conn) Close() error {
	if c == nil {
		return nil
	}
	c.closeWithErr(errH2ConnClosed)
	return nil
}

func (c *chromeH2Conn) closeErr() error {
	c.mu.Lock()
	err := c.closeErrVal
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return errH2ConnClosed
}

func (c *chromeH2Conn) closeWithErr(err error) {
	if err == nil {
		err = errH2ConnClosed
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)

		c.mu.Lock()
		if c.closeErrVal == nil {
			c.closeErrVal = err
		}
		finalErr := c.closeErrVal
		streams := make([]*chromeH2Stream, 0, len(c.streams))
		for id, st := range c.streams {
			streams = append(streams, st)
			delete(c.streams, id)
		}
		c.notifyStreamSlotLocked()
		c.fcMu.Lock()
		c.notifyFlowControlLocked()
		c.fcMu.Unlock()
		c.mu.Unlock()

		close(c.closedCh)
		_ = c.raw.Close()

		for _, st := range streams {
			st.fail(finalErr)
		}

		c.pingMu.Lock()
		for k, ch := range c.pings {
			delete(c.pings, k)
			close(ch)
		}
		c.pingMu.Unlock()
	})
}

func (c *chromeH2Conn) notifyFlowControlLocked() {
	close(c.fcNotify)
	c.fcNotify = make(chan struct{})
}

func (c *chromeH2Conn) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return c.closeErr()
	}

	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], c.pingSeq.Add(1))
	ch := make(chan struct{})

	c.pingMu.Lock()
	if c.closed.Load() {
		c.pingMu.Unlock()
		return c.closeErr()
	}
	c.pings[payload] = ch
	c.pingMu.Unlock()

	defer func() {
		c.pingMu.Lock()
		delete(c.pings, payload)
		c.pingMu.Unlock()
	}()

	if err := c.acquireWriteLock(ctx); err != nil {
		return err
	}
	werr := c.withWriteCancel(ctx, func() error {
		if err := c.framer.WritePing(false, payload); err != nil {
			return err
		}
		return c.bw.Flush()
	})
	c.releaseWriteLock()
	if werr != nil {
		c.closeWithErr(werr)
		return werr
	}

	select {
	case <-ch:
		if c.closed.Load() {
			return c.closeErr()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closedCh:
		return c.closeErr()
	}
}

func (c *chromeH2Conn) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	hasBody := req.Body != nil && req.Body != http.NoBody
	bodyOwned := false
	defer func() {
		if hasBody && !bodyOwned {
			_ = req.Body.Close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	hdrMeta := prepareRequestHeaders(req)

	// Hold wsem across streamID allocation and HEADERS emission so concurrent
	// RoundTrip calls strictly preserve ascending streamID order on the wire
	// (RFC 9113 Section 5.1.1).
	if err := c.acquireWriteLock(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed.Load() {
		err := c.closeErrVal
		c.mu.Unlock()
		c.releaseWriteLock()
		if err == nil {
			err = errH2ConnClosed
		}
		return nil, err
	}
	if c.goAway || c.doNotReuse || c.nextStreamID >= (1<<31)-2 {
		c.mu.Unlock()
		c.releaseWriteLock()
		return nil, errH2ConnNotUsable
	}
	if uint64(len(c.streams)) >= uint64(c.peerMaxStreams) {
		c.mu.Unlock()
		c.releaseWriteLock()
		return nil, errH2MaxStreams
	}
	streamID := c.nextStreamID
	c.nextStreamID += 2

	c.fcMu.Lock()
	initWin := c.peerInitialWin
	c.fcMu.Unlock()

	st := newChromeH2Stream(ctx, c, streamID, initWin, hdrMeta.method, req.Body)
	if !hasBody {
		st.sendDone = true
		st.sendEndSent = true
	}
	c.streams[streamID] = st
	c.mu.Unlock()

	err := c.withWriteCancel(ctx, func() error {
		return c.writeRequestHeadersLocked(streamID, req, hdrMeta, !hasBody)
	})
	c.releaseWriteLock()
	if err != nil {
		c.removeStream(streamID)
		st.stopCtxWatcher()
		st.closeReqBody()
		c.closeWithErr(err)
		return nil, err
	}

	if hasBody {
		bodyOwned = true
		go c.writeRequestBody(ctx, st, req.Body)
	}

	select {
	case <-st.headersReady:
		if st.headerErr != nil {
			return nil, st.headerErr
		}
		return st.resp, nil
	case <-ctx.Done():
		c.cancelStreamWithErr(st, http2.ErrCodeCancel, ctx.Err())
		return nil, ctx.Err()
	case <-c.closedCh:
		select {
		case <-st.headersReady:
			if st.headerErr == nil {
				return st.resp, nil
			}
		default:
		}
		return nil, c.closeErr()
	}
}

type preparedRequestHeaders struct {
	method           string
	authority        string
	scheme           string
	reqPath          string
	keys             []string
	hasContentLength bool
}

func prepareRequestHeaders(req *http.Request) preparedRequestHeaders {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	authority := req.Host
	if authority == "" && req.URL != nil {
		authority = req.URL.Host
	}
	scheme := "https"
	if req.URL != nil && req.URL.Scheme != "" {
		scheme = req.URL.Scheme
	}
	reqPath := "/"
	if req.URL != nil {
		if p := req.URL.RequestURI(); p != "" {
			reqPath = p
		}
	}

	keys := make([]string, 0, len(req.Header))
	hasContentLength := false
	for k := range req.Header {
		lk := strings.ToLower(k)
		switch lk {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "host":
			continue
		case "content-length":
			hasContentLength = true
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	return preparedRequestHeaders{
		method:           method,
		authority:        authority,
		scheme:           scheme,
		reqPath:          reqPath,
		keys:             keys,
		hasContentLength: hasContentLength,
	}
}

func (c *chromeH2Conn) writeRequestHeadersLocked(streamID uint32, req *http.Request, meta preparedRequestHeaders, endStream bool) error {
	if c.closed.Load() {
		return errH2ConnClosed
	}

	c.hpackBuf.Reset()
	// Exact Chrome pseudo-header order: :method, :authority, :scheme, :path.
	_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: ":method", Value: meta.method})
	_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: ":authority", Value: meta.authority})
	_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: ":scheme", Value: meta.scheme})
	_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: ":path", Value: meta.reqPath})

	if !meta.hasContentLength && req.ContentLength > 0 {
		_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.FormatInt(req.ContentLength, 10)})
	}

	for _, k := range meta.keys {
		lk := strings.ToLower(k)
		vals := req.Header[k]
		if lk == "te" {
			for _, v := range vals {
				if strings.EqualFold(v, "trailers") {
					_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: "te", Value: "trailers"})
					break
				}
			}
			continue
		}
		for _, v := range vals {
			_ = c.hpackEnc.WriteField(hpack.HeaderField{Name: lk, Value: v})
		}
	}

	block := c.hpackBuf.Bytes()
	maxFrame := int(c.peerMaxFrameSize.Load())
	if maxFrame < chromeMaxFrameSize {
		maxFrame = chromeMaxFrameSize
	}

	first := true
	for len(block) > 0 || first {
		chunkLen := len(block)
		if chunkLen > maxFrame {
			chunkLen = maxFrame
		}
		chunk := block[:chunkLen]
		block = block[chunkLen:]
		endHeaders := len(block) == 0

		var err error
		if first {
			first = false
			err = c.framer.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      streamID,
				BlockFragment: chunk,
				EndStream:     endStream,
				EndHeaders:    endHeaders,
			})
		} else {
			err = c.framer.WriteContinuation(streamID, endHeaders, chunk)
		}
		if err != nil {
			return err
		}
	}
	return c.bw.Flush()
}

func (c *chromeH2Conn) writeRequestBody(ctx context.Context, st *chromeH2Stream, body io.ReadCloser) {
	defer st.closeReqBody()

	if fb, ok := body.(finiteBytesBody); ok {
		c.writeFiniteRequestBody(ctx, st, fb.finiteBytes())
		return
	}

	bp := h2WriteBodyBufPool.Get().(*[]byte)
	defer h2WriteBodyBufPool.Put(bp)
	buf := *bp
	sentEnd := false

	for {
		if ctx.Err() != nil || c.closed.Load() || st.isReset() {
			if !sentEnd && !c.closed.Load() && !st.isReset() {
				c.cancelStream(st, http2.ErrCodeCancel)
			}
			return
		}

		n, rerr := body.Read(buf)
		if n > 0 {
			off := 0
			for off < n {
				maxChunk := h2MaxDataPayloadBytes
				if pmf := int(c.peerMaxFrameSize.Load()); pmf > 0 && pmf < maxChunk {
					maxChunk = pmf
				}
				want := n - off
				if want > maxChunk {
					want = maxChunk
				}
				take, ferr := c.takeSendWindow(ctx, st, want)
				if ferr != nil {
					if !c.closed.Load() && !st.isReset() {
						c.cancelStream(st, http2.ErrCodeCancel)
					}
					return
				}
				isEOF := rerr == io.EOF && off+take == n
				skipped, werr := c.writeDataFrame(ctx, st, isEOF, buf[off:off+take])
				if werr != nil {
					if ctx.Err() != nil && !c.closed.Load() {
						c.cancelStreamWithErr(st, http2.ErrCodeCancel, ctx.Err())
					} else {
						c.closeWithErr(werr)
					}
					return
				}
				if skipped {
					return
				}
				if isEOF {
					sentEnd = true
				}
				off += take
			}
		}

		if rerr == io.EOF {
			if !sentEnd {
				skipped, werr := c.writeDataFrame(ctx, st, true, nil)
				if werr != nil {
					if ctx.Err() != nil && !c.closed.Load() {
						c.cancelStreamWithErr(st, http2.ErrCodeCancel, ctx.Err())
					} else {
						c.closeWithErr(werr)
					}
					return
				}
				if skipped {
					return
				}
			}
			c.markStreamSideDone(st, false, true)
			return
		}
		if rerr != nil {
			if !c.closed.Load() && !st.isReset() {
				c.cancelStream(st, http2.ErrCodeCancel)
			}
			return
		}
	}
}

func (c *chromeH2Conn) writeFiniteRequestBody(ctx context.Context, st *chromeH2Stream, data []byte) {
	if len(data) == 0 {
		skipped, werr := c.writeDataFrame(ctx, st, true, nil)
		if werr != nil {
			if ctx.Err() != nil && !c.closed.Load() {
				c.cancelStreamWithErr(st, http2.ErrCodeCancel, ctx.Err())
			} else {
				c.closeWithErr(werr)
			}
			return
		}
		if !skipped {
			c.markStreamSideDone(st, false, true)
		}
		return
	}

	off := 0
	for off < len(data) {
		if ctx.Err() != nil || c.closed.Load() || st.isReset() {
			if !c.closed.Load() && !st.isReset() {
				c.cancelStream(st, http2.ErrCodeCancel)
			}
			return
		}
		maxChunk := h2MaxDataPayloadBytes
		if pmf := int(c.peerMaxFrameSize.Load()); pmf > 0 && pmf < maxChunk {
			maxChunk = pmf
		}
		want := min(len(data)-off, maxChunk*h2DataBurstFrames)
		take, ferr := c.takeSendWindow(ctx, st, want)
		if ferr != nil {
			if !c.closed.Load() && !st.isReset() {
				c.cancelStream(st, http2.ErrCodeCancel)
			}
			return
		}
		isEOF := off+take == len(data)
		skipped, werr := c.writeDataBurst(ctx, st, isEOF, data[off:off+take], maxChunk)
		if werr != nil {
			if ctx.Err() != nil && !c.closed.Load() {
				c.cancelStreamWithErr(st, http2.ErrCodeCancel, ctx.Err())
			} else {
				c.closeWithErr(werr)
			}
			return
		}
		if skipped {
			return
		}
		off += take
	}
	c.markStreamSideDone(st, false, true)
}

func (c *chromeH2Conn) writeDataBurst(ctx context.Context, st *chromeH2Stream, endStream bool, data []byte, maxChunk int) (bool, error) {
	if err := c.acquireWriteLock(ctx); err != nil {
		if len(data) > 0 {
			c.fcMu.Lock()
			c.connSendWin += int64(len(data))
			st.sendWin += int32(len(data)) // #nosec G115 -- len(data) <= h2DataBurstFrames*h2MaxDataPayloadBytes
			c.notifyFlowControlLocked()
			c.fcMu.Unlock()
		}
		return false, err
	}
	defer c.releaseWriteLock()

	c.fcMu.Lock()
	aborted := st.sendEndSent || st.resetErr != nil
	if aborted && len(data) > 0 {
		c.connSendWin += int64(len(data))
		c.notifyFlowControlLocked()
	}
	c.fcMu.Unlock()
	if aborted {
		return true, nil
	}
	err := c.withWriteCancel(ctx, func() error {
		for p := 0; p < len(data); {
			n := min(len(data)-p, maxChunk)
			frameEnd := endStream && p+n == len(data)
			if werr := c.framer.WriteData(st.id, frameEnd, data[p:p+n]); werr != nil {
				return werr
			}
			p += n
		}
		if endStream {
			st.sendEndSent = true
		}
		return c.bw.Flush()
	})
	if err != nil {
		return false, err
	}
	return false, nil
}

func (c *chromeH2Conn) takeSendWindow(ctx context.Context, st *chromeH2Stream, want int) (int, error) {
	c.fcMu.Lock()
	for {
		if c.closed.Load() {
			c.fcMu.Unlock()
			return 0, c.closeErr()
		}
		if st.resetErr != nil {
			err := st.resetErr
			c.fcMu.Unlock()
			return 0, err
		}
		avail := c.connSendWin
		if int64(st.sendWin) < avail {
			avail = int64(st.sendWin)
		}
		if avail > 0 {
			take := want
			if int64(take) > avail {
				take = int(avail)
			}
			c.connSendWin -= int64(take)
			st.sendWin -= int32(take) // #nosec G115 -- take <= h2MaxDataPayloadBytes
			c.fcMu.Unlock()
			return take, nil
		}
		ch := c.fcNotify
		c.fcMu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-c.closedCh:
			return 0, c.closeErr()
		}
		c.fcMu.Lock()
	}
}

func (c *chromeH2Conn) writeDataFrame(ctx context.Context, st *chromeH2Stream, endStream bool, data []byte) (bool, error) {
	if err := c.acquireWriteLock(ctx); err != nil {
		if len(data) > 0 {
			c.fcMu.Lock()
			c.connSendWin += int64(len(data))
			st.sendWin += int32(len(data)) // #nosec G115 -- len(data) <= h2MaxDataPayloadBytes
			c.notifyFlowControlLocked()
			c.fcMu.Unlock()
		}
		return false, err
	}
	defer c.releaseWriteLock()

	c.fcMu.Lock()
	aborted := st.sendEndSent || st.resetErr != nil
	if aborted && len(data) > 0 {
		c.connSendWin += int64(len(data))
		c.notifyFlowControlLocked()
	}
	c.fcMu.Unlock()
	if aborted {
		return true, nil
	}
	err := c.withWriteCancel(ctx, func() error {
		if werr := c.framer.WriteData(st.id, endStream, data); werr != nil {
			return werr
		}
		if endStream {
			st.sendEndSent = true
		}
		return c.bw.Flush()
	})
	if err != nil {
		return false, err
	}
	return false, nil
}

func (c *chromeH2Conn) writeControl(fn func() error) error {
	if c.closed.Load() {
		return c.closeErr()
	}
	ctx, cancel := context.WithTimeout(context.Background(), h2ControlWriteTimeout)
	defer cancel()
	if err := c.acquireWriteLock(ctx); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.closeWithErr(err)
		}
		return err
	}
	defer c.releaseWriteLock()
	if c.closed.Load() {
		return c.closeErr()
	}
	return c.withWriteCancel(ctx, fn)
}

func (c *chromeH2Conn) writeRSTStream(st *chromeH2Stream, code http2.ErrCode) {
	_ = c.writeControl(func() error {
		if st.rstSent {
			return nil
		}
		st.sendEndSent = true
		st.rstSent = true
		c.recordLocalReset(st.id)
		if err := c.framer.WriteRSTStream(st.id, code); err != nil {
			return err
		}
		return c.bw.Flush()
	})
}

func (c *chromeH2Conn) writeRSTStreamID(streamID uint32, code http2.ErrCode) {
	if streamID == 0 || c.closed.Load() {
		return
	}
	_ = c.writeControl(func() error {
		c.recordLocalReset(streamID)
		if err := c.framer.WriteRSTStream(streamID, code); err != nil {
			return err
		}
		return c.bw.Flush()
	})
}

func (c *chromeH2Conn) writeGoAway(code http2.ErrCode) {
	if c.closed.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), h2GoAwayWriteTimeout)
	defer cancel()
	if err := c.acquireWriteLock(ctx); err != nil {
		return
	}
	defer c.releaseWriteLock()
	if c.closed.Load() {
		return
	}
	_ = c.raw.SetWriteDeadline(time.Now().Add(h2GoAwayWriteTimeout))
	if err := c.framer.WriteGoAway(0, code, nil); err == nil {
		_ = c.bw.Flush()
	}
}

func (c *chromeH2Conn) recordLocalReset(streamID uint32) {
	c.mu.Lock()
	if len(c.localResetStreams) >= h2ClosedStreamTrackCap {
		clear(c.localResetStreams)
	}
	c.localResetStreams[streamID] = struct{}{}
	c.mu.Unlock()
}

func (c *chromeH2Conn) isIdleStream(streamID uint32) bool {
	if streamID == 0 {
		return false
	}
	if streamID%2 == 0 {
		return true
	}
	c.mu.Lock()
	idle := streamID >= c.nextStreamID
	c.mu.Unlock()
	return idle
}

func (c *chromeH2Conn) isClosedNonResetClientStream(streamID uint32) bool {
	if streamID == 0 || streamID%2 == 0 {
		return false
	}
	c.mu.Lock()
	opened := streamID < c.nextStreamID
	_, wasReset := c.localResetStreams[streamID]
	c.mu.Unlock()
	return opened && !wasReset
}

func (c *chromeH2Conn) creditRecvWindow(streamID uint32, streamInc uint32, connDelta int32) {
	var connInc uint32
	if connDelta > 0 {
		c.fcMu.Lock()
		c.connRecvConsumed += connDelta
		if c.connRecvConsumed >= chromeConnWindowUpdateThreshold {
			connInc = uint32(c.connRecvConsumed) // #nosec G115 -- positive threshold check
			c.connRecvConsumed = 0
			c.connRecvWin += int64(connInc)
		}
		c.fcMu.Unlock()
	}
	if streamInc == 0 && connInc == 0 {
		return
	}
	_ = c.writeControl(func() error {
		if connInc > 0 {
			if err := c.framer.WriteWindowUpdate(0, connInc); err != nil {
				return err
			}
		}
		if streamInc > 0 && streamID > 0 {
			if err := c.framer.WriteWindowUpdate(streamID, streamInc); err != nil {
				return err
			}
		}
		return c.bw.Flush()
	})
}

func (c *chromeH2Conn) getStream(streamID uint32) *chromeH2Stream {
	c.mu.Lock()
	st := c.streams[streamID]
	c.mu.Unlock()
	return st
}

func (c *chromeH2Conn) removeStream(streamID uint32) *chromeH2Stream {
	c.mu.Lock()
	st := c.streams[streamID]
	if st != nil {
		delete(c.streams, streamID)
		c.notifyStreamSlotLocked()
	}
	shouldClose := c.goAway && len(c.streams) == 0
	c.mu.Unlock()
	if shouldClose {
		c.closeWithErr(errH2GoAway)
	}
	return st
}

func (c *chromeH2Conn) markStreamSideDone(st *chromeH2Stream, recvDone, sendDone bool) {
	c.mu.Lock()
	if recvDone {
		st.recvDone = true
	}
	if sendDone {
		st.sendDone = true
	}
	remove := st.recvDone && st.sendDone
	if remove {
		if _, exists := c.streams[st.id]; exists {
			delete(c.streams, st.id)
			c.notifyStreamSlotLocked()
		}
	}
	shouldClose := c.goAway && len(c.streams) == 0
	c.mu.Unlock()
	if remove {
		st.stopCtxWatcher()
	}
	if shouldClose {
		c.closeWithErr(errH2GoAway)
	}
}

func (c *chromeH2Conn) cancelStream(st *chromeH2Stream, code http2.ErrCode) {
	c.cancelStreamWithErr(st, code, http2.StreamError{StreamID: st.id, Code: code})
}

func (c *chromeH2Conn) cancelStreamWithErr(st *chromeH2Stream, code http2.ErrCode, err error) {
	removed := c.removeStream(st.id)
	st.fail(err)
	if removed != nil && !c.closed.Load() {
		c.writeRSTStream(st, code)
	}
}

func (c *chromeH2Conn) handleFramerStreamError(se http2.StreamError) {
	st := c.getStream(se.StreamID)
	if st != nil {
		c.cancelStreamWithErr(st, se.Code, se)
		return
	}
	if se.StreamID > 0 {
		c.writeRSTStreamID(se.StreamID, se.Code)
	}
}

func (c *chromeH2Conn) readLoop() {
	defer close(c.doneCh)

	for {
		f, err := c.framer.ReadFrame()
		if err != nil {
			var se http2.StreamError
			if errors.As(err, &se) {
				c.handleFramerStreamError(se)
				continue
			}
			if errors.Is(err, http2.ErrFrameTooLarge) {
				c.writeGoAway(http2.ErrCodeFrameSize)
			} else {
				var ce http2.ConnectionError
				if errors.As(err, &ce) {
					c.writeGoAway(http2.ErrCode(ce))
				}
			}
			c.closeWithErr(err)
			return
		}
		if err := c.handleFrame(f); err != nil {
			c.closeWithErr(err)
			return
		}
	}
}

func (c *chromeH2Conn) handleFrame(f http2.Frame) error {
	switch f := f.(type) {
	case *http2.SettingsFrame:
		return c.handleSettings(f)
	case *http2.WindowUpdateFrame:
		return c.handleWindowUpdate(f)
	case *http2.PingFrame:
		return c.handlePing(f)
	case *http2.MetaHeadersFrame:
		return c.handleHeaders(f)
	case *http2.DataFrame:
		return c.handleData(f)
	case *http2.RSTStreamFrame:
		return c.handleRSTStream(f)
	case *http2.PushPromiseFrame:
		c.writeGoAway(http2.ErrCodeProtocol)
		return errH2ProtocolViolation
	case *http2.GoAwayFrame:
		c.handleGoAway(f)
		return nil
	default:
		return nil
	}
}

func (c *chromeH2Conn) handleSettings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	var (
		hasMaxStreams bool
		maxStreams    uint32
		hasInitWin    bool
		initWin       uint32
		hasTableSize  bool
		tableSize     uint32
	)
	err := f.ForeachSetting(func(s http2.Setting) error {
		switch s.ID {
		case http2.SettingMaxConcurrentStreams:
			hasMaxStreams = true
			maxStreams = s.Val
		case http2.SettingInitialWindowSize:
			if s.Val > h2MaxFlowControlWindow {
				return errH2FlowControl
			}
			hasInitWin = true
			initWin = s.Val
		case http2.SettingMaxFrameSize:
			if s.Val < chromeMaxFrameSize || s.Val > (1<<24)-1 {
				return errH2ProtocolViolation
			}
			c.peerMaxFrameSize.Store(s.Val)
		case http2.SettingHeaderTableSize:
			hasTableSize = true
			tableSize = s.Val
		case http2.SettingEnablePush,
			http2.SettingMaxHeaderListSize,
			http2.SettingEnableConnectProtocol,
			http2.SettingNoRFC7540Priorities:
			// Ignored client-side.
		default:
			// Ignore unknown extension settings per RFC 9113 Section 6.5.2.
		}
		return nil
	})
	if err != nil {
		return err
	}

	if hasMaxStreams || hasInitWin {
		c.mu.Lock()
		if hasMaxStreams {
			if maxStreams > c.peerMaxStreams {
				c.notifyStreamSlotLocked()
			}
			c.peerMaxStreams = maxStreams
		}
		if hasInitWin {
			c.fcMu.Lock()
			delta := int64(initWin) - int64(c.peerInitialWin)
			c.peerInitialWin = int32(initWin) // #nosec G115 -- checked <= h2MaxFlowControlWindow
			for _, st := range c.streams {
				next := int64(st.sendWin) + delta
				if next > h2MaxFlowControlWindow {
					c.fcMu.Unlock()
					c.mu.Unlock()
					c.writeGoAway(http2.ErrCodeFlowControl)
					return errH2FlowControl
				}
				st.sendWin = int32(next) // #nosec G115 -- checked <= h2MaxFlowControlWindow
			}
			c.notifyFlowControlLocked()
			c.fcMu.Unlock()
		}
		c.mu.Unlock()
	}

	return c.writeControl(func() error {
		if hasTableSize {
			c.hpackEnc.SetMaxDynamicTableSizeLimit(tableSize)
		}
		if werr := c.framer.WriteSettingsAck(); werr != nil {
			return werr
		}
		return c.bw.Flush()
	})
}

func (c *chromeH2Conn) handleWindowUpdate(f *http2.WindowUpdateFrame) error {
	inc := int64(f.Increment)
	if f.StreamID == 0 {
		if inc == 0 {
			c.writeGoAway(http2.ErrCodeProtocol)
			return errH2ProtocolViolation
		}
		c.fcMu.Lock()
		if c.connSendWin+inc > h2MaxFlowControlWindow {
			c.fcMu.Unlock()
			c.writeGoAway(http2.ErrCodeFlowControl)
			return errH2FlowControl
		}
		c.connSendWin += inc
		c.notifyFlowControlLocked()
		c.fcMu.Unlock()
		return nil
	}

	st := c.getStream(f.StreamID)
	if st == nil {
		if c.isIdleStream(f.StreamID) {
			c.writeGoAway(http2.ErrCodeProtocol)
			return errH2ProtocolViolation
		}
		if inc == 0 {
			c.writeRSTStreamID(f.StreamID, http2.ErrCodeProtocol)
		}
		return nil
	}
	if inc == 0 {
		c.cancelStream(st, http2.ErrCodeProtocol)
		return nil
	}
	c.fcMu.Lock()
	if int64(st.sendWin)+inc > h2MaxFlowControlWindow {
		c.fcMu.Unlock()
		c.cancelStream(st, http2.ErrCodeFlowControl)
		return nil
	}
	st.sendWin += int32(inc) // #nosec G115 -- checked <= h2MaxFlowControlWindow
	c.notifyFlowControlLocked()
	c.fcMu.Unlock()
	return nil
}

func (c *chromeH2Conn) handlePing(f *http2.PingFrame) error {
	if f.IsAck() {
		c.pingMu.Lock()
		ch := c.pings[f.Data]
		if ch != nil {
			delete(c.pings, f.Data)
			close(ch)
		}
		c.pingMu.Unlock()
		return nil
	}
	return c.writeControl(func() error {
		if err := c.framer.WritePing(true, f.Data); err != nil {
			return err
		}
		return c.bw.Flush()
	})
}

func hasLeadingOrTrailingOWS(v string) bool {
	if len(v) == 0 {
		return false
	}
	first, last := v[0], v[len(v)-1]
	return first == ' ' || first == '\t' || last == ' ' || last == '\t'
}

func isValidResponseHeaderField(name, value string) bool {
	switch name {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te":
		return false
	}
	return !hasLeadingOrTrailingOWS(value)
}

func parseStrictStatusCode(s string) (int, bool) {
	if len(s) != 3 {
		return 0, false
	}
	d0, d1, d2 := s[0], s[1], s[2]
	if d0 < '1' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9' {
		return 0, false
	}
	return int(d0-'0')*100 + int(d1-'0')*10 + int(d2-'0'), true
}

func parseStrictContentLength(s string) (int64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := int64(c - '0')
		if n > (math.MaxInt64-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}

func (c *chromeH2Conn) handleHeaders(f *http2.MetaHeadersFrame) error {
	st := c.getStream(f.StreamID)
	if st == nil {
		if c.isIdleStream(f.StreamID) {
			c.writeGoAway(http2.ErrCodeProtocol)
			return errH2ProtocolViolation
		}
		if c.isClosedNonResetClientStream(f.StreamID) {
			c.writeRSTStreamID(f.StreamID, http2.ErrCodeProtocol)
		}
		return nil
	}
	if st.hasHeaders.Load() {
		// Trailers frame: RFC 9113 Section 8.1 allows at most one trailers
		// block, strictly with END_STREAM and no pseudo-header fields.
		if st.isRecvEOF() || st.trailersSeen.Load() || !f.StreamEnded() {
			if st.isRecvEOF() {
				st.cancelSend(http2.StreamError{StreamID: st.id, Code: http2.ErrCodeProtocol})
				c.removeStream(st.id)
				c.writeRSTStream(st, http2.ErrCodeProtocol)
			} else {
				c.cancelStream(st, http2.ErrCodeProtocol)
			}
			return nil
		}
		for _, hf := range f.Fields {
			if strings.HasPrefix(hf.Name, ":") || !isValidResponseHeaderField(hf.Name, hf.Value) {
				c.cancelStream(st, http2.ErrCodeProtocol)
				return nil
			}
		}
		st.trailersSeen.Store(true)
		if st.resp != nil && len(f.Fields) > 0 {
			for _, hf := range f.Fields {
				st.resp.Trailer.Add(hf.Name, hf.Value)
			}
		}
		if st.checkContentLen && st.recvBytes < st.expectedContentLen {
			st.failRecvUnexpectedEOF()
			c.markStreamSideDone(st, true, false)
			return nil
		}
		st.markRecvEOF()
		c.markStreamSideDone(st, true, false)
		return nil
	}

	var (
		statusStr string
		hasStatus bool
	)
	hdr := make(http.Header)
	for _, hf := range f.Fields {
		if hf.Name == ":status" {
			if hasStatus || hasLeadingOrTrailingOWS(hf.Value) {
				c.cancelStream(st, http2.ErrCodeProtocol)
				return nil
			}
			statusStr = hf.Value
			hasStatus = true
			continue
		}
		if strings.HasPrefix(hf.Name, ":") || !isValidResponseHeaderField(hf.Name, hf.Value) {
			c.cancelStream(st, http2.ErrCodeProtocol)
			return nil
		}
		hdr.Add(hf.Name, hf.Value)
	}
	code, ok := parseStrictStatusCode(statusStr)
	if !hasStatus || !ok {
		c.cancelStream(st, http2.ErrCodeProtocol)
		return nil
	}
	if code == http.StatusSwitchingProtocols {
		c.cancelStream(st, http2.ErrCodeProtocol)
		return nil
	}
	if code >= 100 && code <= 199 {
		if f.StreamEnded() {
			c.cancelStream(st, http2.ErrCodeProtocol)
			return nil
		}
		st.infoHeaders++
		if st.infoHeaders > h2MaxInfoResponses {
			c.cancelStream(st, http2.ErrCodeProtocol)
			return nil
		}
		// Ignore 1xx informational headers (other than 101) and wait for final headers.
		return nil
	}

	contentLen := int64(-1)
	if cls := hdr.Values("Content-Length"); len(cls) > 0 {
		first := cls[0]
		n, ok := parseStrictContentLength(first)
		if !ok {
			c.cancelStream(st, http2.ErrCodeProtocol)
			return nil
		}
		for _, other := range cls[1:] {
			if other != first {
				c.cancelStream(st, http2.ErrCodeProtocol)
				return nil
			}
		}
		contentLen = n
	}

	st.forbidBody = st.reqMethod == http.MethodHead ||
		code == http.StatusNoContent ||
		code == http.StatusNotModified
	st.expectedContentLen = contentLen
	st.checkContentLen = contentLen >= 0 && !st.forbidBody

	resp := &http.Response{
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		StatusCode:    code,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        hdr,
		Trailer:       make(http.Header),
		ContentLength: contentLen,
		Body:          st,
	}

	if f.StreamEnded() {
		if st.checkContentLen && st.expectedContentLen > 0 {
			st.failRecvUnexpectedEOF()
			c.markStreamSideDone(st, true, false)
		} else {
			st.markRecvEOF()
			c.markStreamSideDone(st, true, false)
		}
	}
	st.deliverHeaders(resp)
	return nil
}

func (c *chromeH2Conn) handleData(f *http2.DataFrame) error {
	flowLen := int32(f.Header().Length) // #nosec G115 -- RFC 9113 frame length <= 2^24-1
	if flowLen > 0 {
		c.fcMu.Lock()
		c.connRecvWin -= int64(flowLen)
		connUnderflow := c.connRecvWin < 0
		c.fcMu.Unlock()
		if connUnderflow {
			c.writeGoAway(http2.ErrCodeFlowControl)
			return errH2FlowControl
		}
	}

	data := f.Data()
	st := c.getStream(f.StreamID)
	if st == nil {
		if c.isIdleStream(f.StreamID) {
			c.writeGoAway(http2.ErrCodeProtocol)
			return errH2ProtocolViolation
		}
		if flowLen > 0 {
			c.creditRecvWindow(0, 0, flowLen)
		}
		if c.isClosedNonResetClientStream(f.StreamID) {
			c.writeRSTStreamID(f.StreamID, http2.ErrCodeStreamClosed)
		}
		return nil
	}
	if !st.hasHeaders.Load() {
		if flowLen > 0 {
			c.creditRecvWindow(0, 0, flowLen)
		}
		c.cancelStream(st, http2.ErrCodeProtocol)
		return nil
	}

	padLen := flowLen - int32(len(data)) // #nosec G115 -- len(data) <= flowLen
	res := st.acceptRecvData(flowLen, data)
	switch res {
	case recvDataOK:
	case recvDataAfterEOF:
		if flowLen > 0 {
			c.creditRecvWindow(0, 0, flowLen)
		}
		st.cancelSend(http2.StreamError{StreamID: st.id, Code: http2.ErrCodeStreamClosed})
		c.removeStream(st.id)
		c.writeRSTStream(st, http2.ErrCodeStreamClosed)
		return nil
	case recvDataFlowControlError:
		if flowLen > 0 {
			c.creditRecvWindow(0, 0, flowLen)
		}
		c.cancelStream(st, http2.ErrCodeFlowControl)
		return nil
	case recvDataContentLengthExcess:
		if flowLen > 0 {
			c.creditRecvWindow(0, 0, flowLen)
		}
		c.cancelStream(st, http2.ErrCodeProtocol)
		return nil
	case recvDataClosedLocally:
		if flowLen > 0 {
			c.creditRecvWindow(0, 0, flowLen)
		}
		return nil
	}

	if padLen > 0 {
		streamInc := st.creditPad(padLen)
		c.creditRecvWindow(st.id, streamInc, padLen)
	}
	if f.StreamEnded() {
		if st.checkContentLen && st.recvBytes < st.expectedContentLen {
			st.failRecvUnexpectedEOF()
		} else {
			st.markRecvEOF()
		}
		c.markStreamSideDone(st, true, false)
	}
	return nil
}

func (c *chromeH2Conn) handleRSTStream(f *http2.RSTStreamFrame) error {
	st := c.removeStream(f.StreamID)
	if st == nil {
		if c.isIdleStream(f.StreamID) {
			c.writeGoAway(http2.ErrCodeProtocol)
			return errH2ProtocolViolation
		}
		return nil
	}
	se := http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode}
	if f.ErrCode == http2.ErrCodeNo && st.isRecvEOF() {
		// Per RFC 9113 Section 8.1, servers send RST_STREAM(NO_ERROR) after
		// response END_STREAM to stop an unfinished request body; preserve
		// buffered response bytes and clean EOF for the response reader.
		st.cancelSend(se)
		return nil
	}
	st.fail(se)
	return nil
}

func (c *chromeH2Conn) handleGoAway(f *http2.GoAwayFrame) {
	c.mu.Lock()
	c.goAway = true
	var rejected []*chromeH2Stream
	for id, st := range c.streams {
		if id > f.LastStreamID {
			rejected = append(rejected, st)
			delete(c.streams, id)
		}
	}
	c.notifyStreamSlotLocked()
	shouldClose := len(c.streams) == 0
	c.mu.Unlock()

	for _, st := range rejected {
		st.fail(errH2GoAway)
	}
	if shouldClose {
		c.closeWithErr(errH2GoAway)
	}
}

type recvDataResult uint8

const (
	recvDataOK recvDataResult = iota
	recvDataAfterEOF
	recvDataFlowControlError
	recvDataContentLengthExcess
	recvDataClosedLocally
)

const chromeRecvChunkSize = 16 * 1024

type recvChunk struct {
	buf *[chromeRecvChunkSize]byte
	n   int
}

type chromeH2Stream struct {
	conn          *chromeH2Conn
	id            uint32
	reqCtx        context.Context
	reqMethod     string
	reqBod        io.ReadCloser
	reqBodyFinite bool

	reqBodyCloseOnce sync.Once
	ctxStopMu        sync.Mutex
	stopCtxWatch     func() bool

	// Protected by conn.wsem:
	sendEndSent bool
	rstSent     bool

	// Protected by conn.mu:
	recvDone bool
	sendDone bool

	// Protected by conn.fcMu:
	sendWin  int32
	resetErr error

	// Owned by readLoop:
	expectedContentLen int64
	checkContentLen    bool
	forbidBody         bool
	infoHeaders        uint8
	recvBytes          int64

	hasHeaders   atomic.Bool
	trailersSeen atomic.Bool
	headersOnce  sync.Once
	headersReady chan struct{}
	resp         *http.Response
	headerErr    error

	rbMu          sync.Mutex
	recvChunks    []recvChunk
	recvHeadOff   int
	recvBufBytes  int32
	recvEOF       bool
	recvErr       error
	recvClosed    bool
	streamRecvWin int32
	recvConsumed  int32
	rbNotify      chan struct{}
	rbClosed      chan struct{}
	rbClosedDone  bool
}

func newChromeH2Stream(reqCtx context.Context, conn *chromeH2Conn, id uint32, initSendWin int32, reqMethod string, reqBody io.ReadCloser) *chromeH2Stream {
	_, reqBodyFinite := reqBody.(finiteBytesBody)
	st := &chromeH2Stream{
		conn:               conn,
		id:                 id,
		reqCtx:             reqCtx,
		reqMethod:          reqMethod,
		reqBod:             reqBody,
		reqBodyFinite:      reqBodyFinite,
		sendWin:            initSendWin,
		expectedContentLen: -1,
		headersReady:       make(chan struct{}),
		streamRecvWin:      chromeInitialWindowSize,
		rbNotify:           make(chan struct{}, 1),
		rbClosed:           make(chan struct{}),
	}
	if reqCtx != nil && reqCtx.Done() != nil {
		st.stopCtxWatch = context.AfterFunc(reqCtx, st.onReqContextDone)
	}
	return st
}

func (s *chromeH2Stream) stopCtxWatcher() {
	s.ctxStopMu.Lock()
	stop := s.stopCtxWatch
	s.stopCtxWatch = nil
	s.ctxStopMu.Unlock()
	if stop != nil {
		stop()
	}
}

func (s *chromeH2Stream) onReqContextDone() {
	err := s.reqCtx.Err()
	if err == nil {
		err = context.Canceled
	}
	s.rbMu.Lock()
	doneRecv := s.recvEOF || s.recvClosed
	s.rbMu.Unlock()
	if doneRecv {
		s.cancelSend(err)
		return
	}
	s.conn.cancelStreamWithErr(s, http2.ErrCodeCancel, err)
}

func (s *chromeH2Stream) closeReqBody() {
	s.reqBodyCloseOnce.Do(func() {
		if s.reqBod != nil && s.reqBod != http.NoBody {
			_ = s.reqBod.Close()
		}
	})
}

func (s *chromeH2Stream) isReset() bool {
	s.conn.fcMu.Lock()
	res := s.resetErr != nil
	s.conn.fcMu.Unlock()
	return res
}

func (s *chromeH2Stream) deliverHeaders(resp *http.Response) {
	s.headersOnce.Do(func() {
		s.resp = resp
		s.hasHeaders.Store(true)
		close(s.headersReady)
	})
}

func (s *chromeH2Stream) notifyDataLocked() {
	select {
	case s.rbNotify <- struct{}{}:
	default:
	}
}

func (s *chromeH2Stream) closeReadNotifyLocked() {
	if !s.rbClosedDone {
		s.rbClosedDone = true
		close(s.rbClosed)
	}
}

func (s *chromeH2Stream) acceptRecvData(flowLen int32, data []byte) recvDataResult {
	s.rbMu.Lock()
	if s.recvEOF {
		s.rbMu.Unlock()
		return recvDataAfterEOF
	}
	if s.recvClosed || s.recvErr != nil {
		s.rbMu.Unlock()
		return recvDataClosedLocally
	}
	if flowLen > 0 {
		s.streamRecvWin -= flowLen
		if s.streamRecvWin < 0 {
			s.rbMu.Unlock()
			return recvDataFlowControlError
		}
	}
	if s.forbidBody && len(data) > 0 {
		s.rbMu.Unlock()
		return recvDataContentLengthExcess
	}
	s.recvBytes += int64(len(data))
	if s.checkContentLen && s.recvBytes > s.expectedContentLen {
		s.rbMu.Unlock()
		return recvDataContentLengthExcess
	}
	if len(data) > 0 {
		origLen := len(data)
		for len(data) > 0 {
			if len(s.recvChunks) == 0 || s.recvChunks[len(s.recvChunks)-1].n == chromeRecvChunkSize {
				bp := chromeRecvChunkPool.Get().(*[chromeRecvChunkSize]byte)
				s.recvChunks = append(s.recvChunks, recvChunk{buf: bp})
			}
			tail := &s.recvChunks[len(s.recvChunks)-1]
			avail := chromeRecvChunkSize - tail.n
			n := min(avail, len(data))
			copy(tail.buf[tail.n:tail.n+n], data[:n])
			tail.n += n
			data = data[n:]
		}
		s.recvBufBytes += int32(origLen) // #nosec G115 -- bounded by 6 MiB flow control window
		s.notifyDataLocked()
	}
	s.rbMu.Unlock()
	return recvDataOK
}

func (s *chromeH2Stream) releaseRecvChunksLocked() {
	for i := range s.recvChunks {
		if s.recvChunks[i].buf != nil {
			chromeRecvChunkPool.Put(s.recvChunks[i].buf)
			s.recvChunks[i] = recvChunk{}
		}
	}
	s.recvChunks = nil
	s.recvHeadOff = 0
	s.recvBufBytes = 0
}

func (s *chromeH2Stream) creditPad(padLen int32) uint32 {
	s.rbMu.Lock()
	defer s.rbMu.Unlock()
	if s.recvEOF || s.recvClosed {
		return 0
	}
	s.recvConsumed += padLen
	if s.recvConsumed >= chromeStreamWindowUpdateThreshold {
		inc := uint32(s.recvConsumed) // #nosec G115 -- positive threshold check
		s.recvConsumed = 0
		s.streamRecvWin += int32(inc) // #nosec G115 -- bounded by 6 MiB
		return inc
	}
	return 0
}

func (s *chromeH2Stream) isRecvEOF() bool {
	s.rbMu.Lock()
	eof := s.recvEOF
	s.rbMu.Unlock()
	return eof
}

func (s *chromeH2Stream) cancelSend(err error) {
	s.conn.fcMu.Lock()
	if s.resetErr == nil {
		s.resetErr = err
	}
	s.conn.notifyFlowControlLocked()
	s.conn.fcMu.Unlock()
	if !s.reqBodyFinite {
		s.closeReqBody()
	}
}

func (s *chromeH2Stream) markRecvEOF() {
	s.rbMu.Lock()
	if !s.recvEOF {
		s.recvEOF = true
		s.closeReadNotifyLocked()
	}
	s.rbMu.Unlock()
}

func (s *chromeH2Stream) failRecvUnexpectedEOF() {
	s.rbMu.Lock()
	if !s.recvEOF && s.recvErr == nil {
		s.recvErr = io.ErrUnexpectedEOF
		s.closeReadNotifyLocked()
	}
	s.rbMu.Unlock()
}

func (s *chromeH2Stream) fail(err error) {
	if err == nil {
		err = errH2StreamClosed
	}

	s.conn.fcMu.Lock()
	if s.resetErr == nil {
		s.resetErr = err
	}
	s.conn.notifyFlowControlLocked()
	s.conn.fcMu.Unlock()

	s.headersOnce.Do(func() {
		s.headerErr = err
		close(s.headersReady)
	})

	s.rbMu.Lock()
	if s.recvEOF {
		// Response already reached clean END_STREAM; keep buffered response
		// chunks and EOF intact even if the upload or connection later fails.
		s.rbMu.Unlock()
		s.stopCtxWatcher()
		if !s.reqBodyFinite {
			s.closeReqBody()
		}
		return
	}
	if s.recvErr == nil {
		s.recvErr = err
	}
	unread := s.recvBufBytes
	s.releaseRecvChunksLocked()
	s.closeReadNotifyLocked()
	s.rbMu.Unlock()

	s.stopCtxWatcher()
	if unread > 0 {
		s.conn.creditRecvWindow(0, 0, unread)
	}
	if !s.reqBodyFinite {
		s.closeReqBody()
	}
}

func (s *chromeH2Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.rbMu.Lock()
		if len(s.recvChunks) > 0 {
			if !s.recvEOF && s.reqCtx != nil && s.reqCtx.Err() != nil {
				err := s.reqCtx.Err()
				s.rbMu.Unlock()
				return 0, err
			}
			head := s.recvChunks[0].buf[s.recvHeadOff:s.recvChunks[0].n]
			n := copy(p, head)
			s.recvHeadOff += n
			s.recvBufBytes -= int32(n) // #nosec G115 -- n <= len(head) <= chromeRecvChunkSize
			if s.recvHeadOff == s.recvChunks[0].n {
				chromeRecvChunkPool.Put(s.recvChunks[0].buf)
				s.recvChunks[0] = recvChunk{}
				s.recvChunks = s.recvChunks[1:]
				s.recvHeadOff = 0
				if len(s.recvChunks) == 0 {
					s.recvChunks = nil
				} else if cap(s.recvChunks) > 64 && len(s.recvChunks)*2 < cap(s.recvChunks) {
					compacted := make([]recvChunk, len(s.recvChunks))
					copy(compacted, s.recvChunks)
					s.recvChunks = compacted
				}
			}

			s.recvConsumed += int32(n) // #nosec G115 -- n <= len(head) <= 16 KiB
			var streamInc uint32
			if !s.recvEOF && !s.recvClosed && s.recvConsumed >= chromeStreamWindowUpdateThreshold {
				streamInc = uint32(s.recvConsumed) // #nosec G115 -- positive threshold check
				s.recvConsumed = 0
				s.streamRecvWin += int32(streamInc) // #nosec G115 -- bounded by 6 MiB
			}
			s.rbMu.Unlock()

			s.conn.creditRecvWindow(s.id, streamInc, int32(n)) // #nosec G115 -- n <= 16 KiB
			return n, nil
		}
		if s.recvClosed {
			s.rbMu.Unlock()
			return 0, errH2StreamClosed
		}
		if s.recvErr != nil {
			err := s.recvErr
			s.rbMu.Unlock()
			return 0, err
		}
		if s.recvEOF {
			s.rbMu.Unlock()
			return 0, io.EOF
		}
		if s.reqCtx != nil && s.reqCtx.Err() != nil {
			err := s.reqCtx.Err()
			s.rbMu.Unlock()
			return 0, err
		}
		s.rbMu.Unlock()

		if s.reqCtx != nil && s.reqCtx.Done() != nil {
			select {
			case <-s.rbNotify:
			case <-s.rbClosed:
			case <-s.reqCtx.Done():
				return 0, s.reqCtx.Err()
			}
		} else {
			select {
			case <-s.rbNotify:
			case <-s.rbClosed:
			}
		}
	}
}

func (s *chromeH2Stream) Close() error {
	s.rbMu.Lock()
	if s.recvClosed {
		s.rbMu.Unlock()
		return nil
	}
	s.recvClosed = true
	unread := s.recvBufBytes
	s.releaseRecvChunksLocked()
	needRST := !s.recvEOF && s.recvErr == nil
	s.closeReadNotifyLocked()
	s.rbMu.Unlock()

	s.stopCtxWatcher()
	if unread > 0 {
		s.conn.creditRecvWindow(0, 0, unread)
	}
	if needRST {
		s.conn.cancelStream(s, http2.ErrCodeCancel)
	} else {
		s.conn.markStreamSideDone(s, true, false)
	}
	return nil
}
