package h2

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	// DefaultPacketUpConcurrency is the default number of concurrent in-flight
	// finite POST requests per packet-up link.
	DefaultPacketUpConcurrency = 2
	// MaxPacketUpConcurrency is the maximum configurable packet-up POST concurrency.
	MaxPacketUpConcurrency = 4

	packetUpCoalesceMax       = 12 * time.Millisecond
	packetUpPostTimeout       = 6 * time.Second
	packetUpDrainTimeout      = 500 * time.Millisecond
	packetUpWorkerStopTimeout = 300 * time.Millisecond
	packetUpEOFWait           = 150 * time.Millisecond
	packetUpMaxAttempts       = 3
)

type clientPacketUpLink struct {
	id          uint32
	caps        carrier.Capabilities
	tr          *ClientTransport
	upConnMu    sync.Mutex
	rolloverMu  sync.Mutex
	upConn      *pooledH2Conn
	dnConn      *pooledH2Conn
	upSameAsDn  bool
	upSlots     int
	dnSlots     int
	maxEachPost int
	concurrency int
	pairID      [crypto.GatePairIDLen]byte
	scheme      string
	linkCtx     context.Context
	linkCancel  context.CancelFunc

	startGet     sync.Once
	initDoneOnce sync.Once
	initDone     chan struct{}

	getRespCh  chan respOrErr
	getBody    io.ReadCloser
	getReader  *bufio.Reader
	getRespErr error

	rmu       sync.Mutex
	bodyMu    sync.Mutex
	readEpoch atomic.Uint64

	// Uplink state protected by bufMu.
	bufMu       sync.Mutex
	initSent    bool
	uplinkID    [crypto.PacketUpUplinkIDLen]byte
	macKey      [crypto.PacketUpMACKeyLen]byte
	nextSeq     uint64
	buf         []byte
	inFlight    int
	draining    bool
	workersOnce sync.Once
	workerWG    sync.WaitGroup
	workersDone chan struct{}
	dataCh      chan struct{}
	fullCh      chan struct{}
	spaceCh     chan struct{}
	idleCh      chan struct{}
	drainCh     chan struct{}

	closed     atomic.Bool
	closing    atomic.Bool
	brokenUp   atomic.Bool
	brokenDn   atomic.Bool
	recvActive atomic.Bool
	eofOnce    sync.Once
	eofCh      chan struct{}
	closeOnce  sync.Once
	doneCh     chan struct{}
}

func newClientPacketUpLink(tr *ClientTransport, upConn, dnConn *pooledH2Conn, sameConn bool, slots int, id uint32, role carrier.Direction) (*clientPacketUpLink, error) {
	var pairID [crypto.GatePairIDLen]byte
	if _, err := rand.Read(pairID[:]); err != nil {
		return nil, err
	}
	scheme := "https"
	if tr.cfg.PlainHTTP2 {
		scheme = "http"
	}
	maxPost := tr.cfg.MaxEachPostBytes
	if maxPost <= 0 {
		maxPost = DefaultMaxEachPostBytes
	}
	conc := tr.cfg.PacketUpConcurrency
	if conc <= 0 {
		conc = DefaultPacketUpConcurrency
	}
	if conc > MaxPacketUpConcurrency {
		conc = MaxPacketUpConcurrency
	}
	linkCtx, linkCancel := context.WithCancel(context.Background())
	upSlots := 1
	dnSlots := 1
	if sameConn {
		upSlots = slots
		dnSlots = slots
	}
	return &clientPacketUpLink{
		id: id,
		caps: carrier.Capabilities{
			Direction:        role,
			MaxBatchBytes:    tr.cfg.MaxBatchBytes,
			NativeKeepalive:  false,
			BufferedDownlink: true,
		},
		tr:          tr,
		upConn:      upConn,
		dnConn:      dnConn,
		upSameAsDn:  sameConn,
		upSlots:     upSlots,
		dnSlots:     dnSlots,
		maxEachPost: maxPost,
		concurrency: conc,
		pairID:      pairID,
		scheme:      scheme,
		linkCtx:     linkCtx,
		linkCancel:  linkCancel,
		initDone:    make(chan struct{}),
		nextSeq:     1,
		getRespCh:   make(chan respOrErr, 1),
		workersDone: make(chan struct{}),
		dataCh:      make(chan struct{}, 1),
		fullCh:      make(chan struct{}, 1),
		spaceCh:     make(chan struct{}, 1),
		idleCh:      make(chan struct{}, 1),
		drainCh:     make(chan struct{}),
		eofCh:       make(chan struct{}),
		doneCh:      make(chan struct{}),
	}, nil
}

func (l *clientPacketUpLink) ID() uint32                         { return l.id }
func (l *clientPacketUpLink) Capabilities() carrier.Capabilities { return l.caps }
func (l *clientPacketUpLink) InitialRTT() time.Duration          { return l.dnConn.initialRTT }

func (l *clientPacketUpLink) getUpConn() *pooledH2Conn {
	l.upConnMu.Lock()
	uc := l.upConn
	l.upConnMu.Unlock()
	return uc
}

func (l *clientPacketUpLink) markInitDone() {
	l.initDoneOnce.Do(func() { close(l.initDone) })
}

func (l *clientPacketUpLink) rolloverUpConn(ctx context.Context, failed *pooledH2Conn) (*pooledH2Conn, error) {
	l.rolloverMu.Lock()
	defer l.rolloverMu.Unlock()

	if l.closed.Load() || l.brokenUp.Load() {
		return nil, carrier.ErrLinkClosed
	}
	l.upConnMu.Lock()
	cur := l.upConn
	if cur != failed && cur != nil && cur.canTakeNewRequest() {
		l.upConnMu.Unlock()
		return cur, nil
	}
	l.upConnMu.Unlock()

	newConn, err := l.tr.acquireConn(ctx, l.tr.cfg.ServerAddr, l.tr.cfg.SNI, l.tr.hasCertPin, l.tr.certPin, 1)
	if err != nil {
		return nil, err
	}

	l.upConnMu.Lock()
	if l.closed.Load() || l.brokenUp.Load() {
		l.upConnMu.Unlock()
		l.tr.releaseConn(newConn, 1, false)
		return nil, carrier.ErrLinkClosed
	}
	oldConn := l.upConn
	oldSame := l.upSameAsDn
	oldSlots := l.upSlots
	l.upConn = newConn
	l.upSameAsDn = false
	l.upSlots = 1
	l.upConnMu.Unlock()

	// Never close/release dnConn while it is still serving the active GET downlink.
	if !oldSame && oldConn != nil {
		oldBroken := oldConn.dead.Load() || oldConn.cc == nil || oldConn.cc.IsClosedOrClosing()
		l.tr.releaseConn(oldConn, oldSlots, oldBroken)
	}
	return newConn, nil
}

func isUpConnRolloverErr(err error, uc *pooledH2Conn) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errH2MaxStreams) {
		return false
	}
	if uc != nil && (uc.dead.Load() || uc.cc == nil || uc.cc.IsClosedOrClosing()) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "GOAWAY") ||
		strings.Contains(msg, "client conn is closed") ||
		strings.Contains(msg, "connection is closed") ||
		strings.Contains(msg, "client conn not usable")
}

func packetUp5xxBackoff(attempt int) time.Duration {
	base := 50 * time.Millisecond
	if attempt >= 1 {
		base = 150 * time.Millisecond
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	// ±20% jitter
	jitterRange := int64(base / 5)
	if jitterRange <= 0 {
		return base
	}
	span := uint64(2*jitterRange + 1)                                 // #nosec G115 -- jitterRange > 0
	offset := int64(binary.BigEndian.Uint64(b[:])%span) - jitterRange // #nosec G115 -- result in [-jitterRange, +jitterRange]
	return base + time.Duration(offset)
}

func packetUpRetryDelay(status int, retryAfter string, attempt int) time.Duration {
	if status == http.StatusTooManyRequests && retryAfter != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d > time.Second {
				return time.Second
			}
			return d
		}
	}
	return packetUp5xxBackoff(attempt)
}

func (l *clientPacketUpLink) MarkBroken() {
	if l.caps.Direction == carrier.DirectionDownlinkOnly {
		l.brokenDn.Store(true)
		l.tr.forceCloseConn(l.dnConn)
		return
	}
	l.upConnMu.Lock()
	uc := l.upConn
	same := l.upSameAsDn
	l.upConnMu.Unlock()

	l.brokenUp.Store(true)
	l.tr.forceCloseConn(uc)
	if !same && l.dnConn != nil {
		l.brokenDn.Store(true)
		l.tr.forceCloseConn(l.dnConn)
	}
}

func (l *clientPacketUpLink) Ping(ctx context.Context) error {
	pingOne := func(p *pooledH2Conn, brokenFlag *atomic.Bool) error {
		startRecv := p.lastRecvNs.Load()
		err := p.cc.Ping(ctx)
		if err != nil && errors.Is(err, context.DeadlineExceeded) && p.lastRecvNs.Load() > startRecv {
			return nil
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			brokenFlag.Store(true)
			l.tr.forceCloseConn(p)
		}
		return err
	}
	if l.caps.Direction == carrier.DirectionDownlinkOnly {
		return pingOne(l.dnConn, &l.brokenDn)
	}
	l.upConnMu.Lock()
	uc := l.upConn
	same := l.upSameAsDn
	l.upConnMu.Unlock()
	if l.caps.Direction == carrier.DirectionBidirectional && !same {
		dnCh := make(chan error, 1)
		go func() {
			dnCh <- pingOne(l.dnConn, &l.brokenDn)
		}()
		upErr := pingOne(uc, &l.brokenUp)
		dnErr := <-dnCh
		if upErr != nil {
			return upErr
		}
		return dnErr
	}
	return pingOne(uc, &l.brokenUp)
}

func (l *clientPacketUpLink) ensureGETStarted() {
	l.startGet.Do(func() {
		psk, ok := l.tr.copyPSK()
		defer clear(psk[:])
		if !ok {
			l.getRespCh <- respOrErr{err: ErrTransportClosed}
			return
		}
		gateTok, _, macKey, err := crypto.BuildHeaderGateWithRole(l.tr.serverPub[:], psk[:], l.tr.cfg.Path, l.pairID, crypto.GateRolePacketUpGET, time.Now())
		clear(macKey[:])
		if err != nil {
			l.getRespCh <- respOrErr{err: err}
			return
		}
		getHost := l.tr.downlinkSNI
		req, err := http.NewRequestWithContext(l.linkCtx, http.MethodGet, l.scheme+"://"+getHost+l.tr.cfg.Path, nil)
		if err != nil {
			l.getRespCh <- respOrErr{err: err}
			return
		}
		req.Header.Set("Cookie", buildGateCookieHeader(gateTok))
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("User-Agent", defaultUserAgent(l.dnConn.profile))
		go func() {
			resp, rerr := l.dnConn.cc.RoundTrip(req) //nolint:bodyclose // closed in RoundTrip closed check, RecvBatch error path, or Close; #nosec G704 -- configured operator endpoint
			if rerr != nil {
				l.getRespCh <- respOrErr{err: rerr}
				return
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				l.getRespCh <- respOrErr{err: errLinkRejected{status: resp.StatusCode}}
				return
			}
			l.bodyMu.Lock()
			if l.closed.Load() {
				l.bodyMu.Unlock()
				_ = resp.Body.Close()
				l.getRespCh <- respOrErr{err: carrier.ErrLinkClosed}
				return
			}
			l.getBody = resp.Body
			l.getReader = bufio.NewReaderSize(resp.Body, h2ReadBufSize)
			l.bodyMu.Unlock()
			l.getRespCh <- respOrErr{resp: resp}
		}()
	})
}

func (l *clientPacketUpLink) ensureWorkersStarted() {
	l.workersOnce.Do(func() {
		l.workerWG.Add(l.concurrency)
		for i := 0; i < l.concurrency; i++ {
			go l.postWorker()
		}
		go func() {
			l.workerWG.Wait()
			close(l.workersDone)
		}()
	})
}

func (l *clientPacketUpLink) triggerAsyncClose() {
	if !l.closing.Swap(true) {
		go func() { _ = l.Close() }()
	}
}

func (l *clientPacketUpLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() || l.brokenUp.Load() {
		return carrier.ErrLinkClosed
	}
	if maxBatch := l.caps.MaxBatchBytes; maxBatch > 0 && len(payload) > maxBatch {
		return carrier.ErrBatchTooLarge
	}
	if len(payload) > maxCarrierMessageBytes {
		return ErrMessageTooLarge
	}

	l.ensureGETStarted()

	l.bufMu.Lock()
	if l.closed.Load() || l.draining {
		l.bufMu.Unlock()
		return carrier.ErrLinkClosed
	}
	if !l.initSent {
		psk, ok := l.tr.copyPSK()
		if !ok {
			l.bufMu.Unlock()
			return ErrTransportClosed
		}
		gateTok, uplinkID, macKey, err := crypto.BuildHeaderGateWithRole(l.tr.serverPub[:], psk[:], l.tr.cfg.SplitPath, l.pairID, crypto.GateRolePacketUpPOST, time.Now())
		clear(psk[:])
		if err != nil {
			clear(macKey[:])
			l.bufMu.Unlock()
			return err
		}
		framed := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(framed[:4], uint32(len(payload))) // #nosec G115 -- len(payload) <= maxCarrierMessageBytes
		copy(framed[4:], payload)
		l.uplinkID = uplinkID
		l.macKey = macKey
		l.initSent = true
		l.inFlight++
		l.workerWG.Add(1)
		l.bufMu.Unlock()

		l.ensureWorkersStarted()
		go func() {
			defer l.workerWG.Done()
			err := l.sendFinitePOSTBuf(0, gateTok, nil, framed, packetUpPostTimeout, false)
			if err == nil {
				l.markInitDone()
			}
			l.bufMu.Lock()
			l.inFlight--
			if l.inFlight == 0 {
				select {
				case l.idleCh <- struct{}{}:
				default:
				}
			}
			l.bufMu.Unlock()
			if err != nil {
				uc := l.getUpConn()
				if shouldMarkConnBroken(err, uc) {
					l.brokenUp.Store(true)
					uc.markDoNotReuse()
				}
				l.triggerAsyncClose()
			}
		}()
		return nil
	}

	// Backpressure cap: 2x (maxEachPost * concurrency) so SendBatch cannot grow unboundedly.
	maxBuf := l.maxEachPost * l.concurrency * 2
	for len(l.buf) >= maxBuf && !l.closed.Load() && !l.draining {
		l.bufMu.Unlock()
		select {
		case <-l.spaceCh:
		case <-l.doneCh:
			return carrier.ErrLinkClosed
		case <-ctx.Done():
			return ctx.Err()
		}
		l.bufMu.Lock()
	}
	if l.closed.Load() || l.draining {
		l.bufMu.Unlock()
		return carrier.ErrLinkClosed
	}
	l.buf = binary.BigEndian.AppendUint32(l.buf, uint32(len(payload))) // #nosec G115 -- len(payload) <= maxCarrierMessageBytes
	l.buf = append(l.buf, payload...)
	if len(l.buf) >= l.coalesceTarget() {
		select {
		case l.fullCh <- struct{}{}:
		default:
		}
	}
	l.bufMu.Unlock()

	select {
	case l.dataCh <- struct{}{}:
	default:
	}
	return nil
}

func (l *clientPacketUpLink) postWorker() {
	defer l.workerWG.Done()
	select {
	case <-l.initDone:
	case <-l.linkCtx.Done():
		return
	case <-l.doneCh:
		return
	}
	for {
		chunkBuf, chunk, seq, tok, draining, ok := l.popNextChunk()
		if !ok {
			return
		}
		timeout := packetUpPostTimeout
		allowRetry := true
		if draining {
			timeout = packetUpDrainTimeout
			allowRetry = false
		}
		err := l.sendFinitePOSTBuf(seq, tok, chunkBuf, chunk, timeout, allowRetry)
		chunkBuf.release()

		l.bufMu.Lock()
		l.inFlight--
		inFlight := l.inFlight
		hasMore := len(l.buf) > 0
		if inFlight == 0 {
			select {
			case l.idleCh <- struct{}{}:
			default:
			}
		}
		l.bufMu.Unlock()

		if inFlight == 0 && hasMore {
			select {
			case l.dataCh <- struct{}{}:
			default:
			}
		}
		if err != nil {
			uc := l.getUpConn()
			if shouldMarkConnBroken(err, uc) {
				l.brokenUp.Store(true)
				uc.markDoNotReuse()
			}
			l.triggerAsyncClose()
			return
		}
	}
}

func (l *clientPacketUpLink) coalesceTarget() int {
	maxBatch := l.caps.MaxBatchBytes
	if maxBatch <= 0 {
		maxBatch = defaultH2SplitMaxBatch
	}
	target := l.maxEachPost - (maxBatch + 4)
	if target <= 0 {
		return l.maxEachPost
	}
	return target
}

func (l *clientPacketUpLink) popNextChunk() (chunkBuf *packetUpBuf, chunk []byte, seq uint64, tok string, draining bool, ok bool) {
	target := l.coalesceTarget()
	for {
		l.bufMu.Lock()
		if l.closed.Load() || l.brokenUp.Load() {
			l.bufMu.Unlock()
			return nil, nil, 0, "", false, false
		}
		if len(l.buf) == 0 {
			if l.draining {
				l.bufMu.Unlock()
				return nil, nil, 0, "", false, false
			}
			l.bufMu.Unlock()
			select {
			case <-l.dataCh:
			case <-l.drainCh:
			case <-l.doneCh:
				return nil, nil, 0, "", false, false
			}
			continue
		}

		// Zero-delay on idle link (inFlight == 0) or full chunk or draining.
		// When another POST is already in flight and buffer < target, drain any
		// stale wakeups under bufMu and coalesce until full, idle, draining, or
		// packetUpCoalesceMax elapses.
		if l.inFlight > 0 && len(l.buf) < target && !l.draining {
			select {
			case <-l.idleCh:
			default:
			}
			select {
			case <-l.fullCh:
			default:
			}
			l.bufMu.Unlock()
			timer := time.NewTimer(packetUpCoalesceMax)
			select {
			case <-timer.C:
			case <-l.fullCh:
			case <-l.idleCh:
			case <-l.drainCh:
			case <-l.doneCh:
				timer.Stop()
				return nil, nil, 0, "", false, false
			}
			timer.Stop()
			l.bufMu.Lock()
			if l.closed.Load() || l.brokenUp.Load() || len(l.buf) == 0 {
				l.bufMu.Unlock()
				continue
			}
		}

		take := sliceCompleteFrames(l.buf, l.maxEachPost)
		chunkBuf, chunk = getPacketUpBuf(take)
		copy(chunk, l.buf[:take])
		rem := len(l.buf) - take
		if rem == 0 {
			l.buf = l.buf[:0]
		} else {
			copy(l.buf, l.buf[take:])
			l.buf = l.buf[:rem]
		}
		seq = l.nextSeq
		l.nextSeq++
		tok = crypto.EncodePacketUpToken(l.uplinkID, seq, l.macKey[:])
		l.inFlight++
		draining = l.draining
		moreData := len(l.buf) > 0
		l.bufMu.Unlock()

		select {
		case l.spaceCh <- struct{}{}:
		default:
		}
		if moreData {
			select {
			case l.dataCh <- struct{}{}:
			default:
			}
		}
		return chunkBuf, chunk, seq, tok, draining, true
	}
}

// sliceCompleteFrames returns the byte count of complete 4B-length-prefixed
// frames from buf fitting within maxBytes (always taking at least one complete frame).
func sliceCompleteFrames(buf []byte, maxBytes int) int {
	pos := 0
	for pos+4 <= len(buf) {
		msgLen := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
		frameLen := 4 + msgLen
		if pos+frameLen > len(buf) {
			break
		}
		if pos > 0 && pos+frameLen > maxBytes {
			break
		}
		pos += frameLen
		if pos >= maxBytes {
			break
		}
	}
	if pos == 0 {
		return len(buf)
	}
	return pos
}

func (l *clientPacketUpLink) sendFinitePOST(seq uint64, tok string, body []byte, timeout time.Duration, allowRetry bool) error {
	return l.sendFinitePOSTBuf(seq, tok, nil, body, timeout, allowRetry)
}

func (l *clientPacketUpLink) sendFinitePOSTBuf(seq uint64, tok string, bodyBuf *packetUpBuf, body []byte, timeout time.Duration, allowRetry bool) error {
	if hook := l.tr.cfg.packetUpDebugPostHook; hook != nil {
		hook(seq)
	}
	maxAttempts := 1
	if allowRetry {
		maxAttempts = packetUpMaxAttempts
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if l.closed.Load() || l.brokenUp.Load() {
			return carrier.ErrLinkClosed
		}
		reqCtx, cancel := context.WithTimeout(l.linkCtx, timeout)
		var (
			uc   *pooledH2Conn
			resp *http.Response
			rerr error
		)
		for {
			if l.closed.Load() || l.brokenUp.Load() {
				cancel()
				return carrier.ErrLinkClosed
			}
			uc = l.getUpConn()
			if uc == nil || uc.dead.Load() || uc.cc == nil || uc.cc.IsClosedOrClosing() {
				rolled, rollErr := l.rolloverUpConn(reqCtx, uc)
				if rollErr != nil {
					cancel()
					return rollErr
				}
				uc = rolled
			}
			bodyBuf.retain()
			bodyReader := &cappedChunkReader{data: body, maxChunk: h2MaxWriteChunkBytes, owner: bodyBuf}
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, l.scheme+"://"+l.tr.cfg.SNI+l.tr.cfg.SplitPath, bodyReader)
			if err != nil {
				_ = bodyReader.Close()
				cancel()
				return err
			}
			req.ContentLength = int64(len(body))
			req.Header.Set("Cookie", buildGateCookieHeader(tok))
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			req.Header.Set("Cache-Control", "no-store")
			req.Header.Set("Sec-Fetch-Dest", "empty")
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("User-Agent", defaultUserAgent(uc.profile))

			resp, rerr = uc.cc.RoundTrip(req) // #nosec G704 -- configured operator endpoint
			if !errors.Is(rerr, errH2MaxStreams) {
				break
			}
			if reqCtx.Err() != nil {
				rerr = reqCtx.Err()
				break
			}
			// Transient MAX_CONCURRENT_STREAMS pressure: do not burn an attempt
			// and do not tear down the link. If sharing dnConn with limit <= 1
			// (GET holds the only slot), roll over to a dedicated upConn;
			// otherwise wait briefly for a slot before spilling to another conn.
			l.upConnMu.Lock()
			sameAsDn := l.upSameAsDn
			l.upConnMu.Unlock()
			if sameAsDn && uc.cc.PeerMaxStreams() <= 1 {
				if _, rollErr := l.rolloverUpConn(reqCtx, uc); rollErr != nil {
					rerr = rollErr
					break
				}
				continue
			}
			slotCtx, slotCancel := context.WithTimeout(reqCtx, 15*time.Millisecond)
			werr := uc.cc.WaitStreamSlot(slotCtx)
			slotCancel()
			if werr == nil {
				continue
			}
			if errors.Is(werr, errH2ConnClosed) || errors.Is(werr, errH2ConnNotUsable) || errors.Is(werr, context.DeadlineExceeded) {
				if reqCtx.Err() != nil {
					rerr = reqCtx.Err()
					break
				}
				_, _ = l.rolloverUpConn(reqCtx, uc)
				continue
			}
			rerr = werr
			break
		}
		if rerr != nil {
			cancel()
			lastErr = rerr
			if errors.Is(rerr, context.Canceled) || l.closed.Load() || l.brokenUp.Load() {
				return rerr
			}
			if errors.Is(rerr, context.DeadlineExceeded) && l.linkCtx.Err() == nil {
				l.tr.forceCloseConn(uc)
			}
			if isUpConnRolloverErr(rerr, uc) && attempt+1 < maxAttempts {
				rollCtx, rollCancel := context.WithTimeout(l.linkCtx, timeout)
				_, _ = l.rolloverUpConn(rollCtx, uc)
				rollCancel()
			}
			continue
		}
		if resp.StatusCode == http.StatusNoContent {
			_ = resp.Body.Close()
			cancel()
			uc.lastRecvNs.Store(time.Now().UnixNano())
			return nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusOK {
			uc.lastRecvNs.Store(time.Now().UnixNano())
			return nil
		}
		isRetryable := (resp.StatusCode >= 500 && resp.StatusCode <= 599) ||
			resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusRequestTimeout
		if isRetryable {
			lastErr = errLinkRejected{status: resp.StatusCode}
			if attempt+1 < maxAttempts {
				delay := packetUpRetryDelay(resp.StatusCode, resp.Header.Get("Retry-After"), attempt)
				t := time.NewTimer(delay)
				select {
				case <-t.C:
				case <-l.linkCtx.Done():
					t.Stop()
					return l.linkCtx.Err()
				case <-l.doneCh:
					t.Stop()
					return carrier.ErrLinkClosed
				}
				continue
			}
			return lastErr
		}
		return errLinkRejected{status: resp.StatusCode}
	}
	return lastErr
}

func (l *clientPacketUpLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}

	l.rmu.Lock()
	defer l.rmu.Unlock()
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}
	l.ensureGETStarted()
	l.bodyMu.Lock()
	if l.getReader == nil && l.getBody != nil {
		l.getReader = bufio.NewReaderSize(l.getBody, h2ReadBufSize)
	}
	gb := l.getReader
	stickyErr := l.getRespErr
	l.bodyMu.Unlock()
	if gb == nil && stickyErr != nil {
		return 0, stickyErr
	}
	if gb == nil {
		select {
		case res := <-l.getRespCh:
			if res.err != nil {
				if shouldMarkConnBroken(res.err, l.dnConn) {
					l.brokenDn.Store(true)
				}
				l.bodyMu.Lock()
				if l.getRespErr == nil {
					l.getRespErr = res.err
				}
				stickyErr = l.getRespErr
				l.bodyMu.Unlock()
				return 0, stickyErr
			}
			l.bodyMu.Lock()
			gb = l.getReader
			l.bodyMu.Unlock()
			if gb == nil {
				return 0, carrier.ErrLinkClosed
			}
		case <-ctx.Done():
			_ = l.Close()
			return 0, ctx.Err()
		case <-l.doneCh:
			return 0, carrier.ErrLinkClosed
		}
	}

	var stop func() bool
	if ctx.Done() != nil {
		ep := l.readEpoch.Add(1)
		stop = context.AfterFunc(ctx, func() {
			if l.readEpoch.Load() == ep {
				_ = l.Close()
			}
		})
	}

	l.recvActive.Store(true)
	n, err := readMessage(gb, false, dst)
	l.recvActive.Store(false)
	if err != nil {
		l.eofOnce.Do(func() { close(l.eofCh) })
	}
	if stop != nil {
		l.readEpoch.Add(1)
		stop()
	}
	if err != nil {
		if shouldMarkConnBroken(err, l.dnConn) {
			l.brokenDn.Store(true)
		}
		return 0, err
	}
	l.dnConn.lastRecvNs.Store(time.Now().UnixNano())
	l.markInitDone()
	return n, nil
}

func (l *clientPacketUpLink) Close() error {
	l.closeOnce.Do(func() {
		l.closing.Store(true)
		l.bufMu.Lock()
		workersStarted := l.initSent
		l.draining = true
		close(l.drainCh)
		l.bufMu.Unlock()

		// Wake workers so they flush any trailing SessionClose batch immediately.
		select {
		case l.dataCh <- struct{}{}:
		default:
		}
		select {
		case l.idleCh <- struct{}{}:
		default:
		}

		if !l.brokenUp.Load() && workersStarted {
			timer := time.NewTimer(packetUpDrainTimeout)
			select {
			case <-l.workersDone:
			case <-timer.C:
			}
			timer.Stop()
		}

		l.bodyMu.Lock()
		gb := l.getBody
		l.bodyMu.Unlock()

		if !l.brokenUp.Load() && !l.brokenDn.Load() && gb != nil && l.recvActive.Load() {
			timer := time.NewTimer(packetUpEOFWait)
			select {
			case <-l.eofCh:
			case <-timer.C:
			}
			timer.Stop()
		}

		l.bodyMu.Lock()
		l.closed.Store(true)
		gb = l.getBody
		l.getBody = nil
		l.bodyMu.Unlock()

		close(l.doneCh)
		l.linkCancel()
		if workersStarted {
			stopTimer := time.NewTimer(packetUpWorkerStopTimeout)
			select {
			case <-l.workersDone:
				stopTimer.Stop()
			case <-stopTimer.C:
				l.brokenUp.Store(true)
				uc := l.getUpConn()
				l.tr.forceCloseConn(uc)
				if l.dnConn != nil && l.dnConn != uc {
					l.brokenDn.Store(true)
					l.tr.forceCloseConn(l.dnConn)
				}
				<-l.workersDone
			}
		}

		l.bufMu.Lock()
		clear(l.macKey[:])
		l.buf = nil
		l.bufMu.Unlock()

		if gb != nil {
			_ = gb.Close()
		}
		l.upConnMu.Lock()
		uc := l.upConn
		upSame := l.upSameAsDn
		upSlots := l.upSlots
		l.upConnMu.Unlock()
		if upSame {
			l.tr.releaseConn(l.dnConn, l.dnSlots, l.brokenUp.Load() || l.brokenDn.Load())
		} else {
			l.tr.releaseConn(uc, upSlots, l.brokenUp.Load())
			l.tr.releaseConn(l.dnConn, l.dnSlots, l.brokenDn.Load())
		}
	})
	return nil
}

var (
	_ carrier.Link        = (*clientPacketUpLink)(nil)
	_ carrier.Pinger      = (*clientPacketUpLink)(nil)
	_ carrier.RTTProvider = (*clientPacketUpLink)(nil)
)
