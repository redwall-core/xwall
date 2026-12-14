package xdrop

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	linkIDBytes       = 16
	batchLenHdrBytes  = 4
	knockHeaderBytes  = crypto.GatePayloadLen + linkIDBytes // 72 + 16 = 88
	segmentHeadroom   = 128
	maxCapBatchBytes  = 256 << 10 // 256 KiB cap for carrier.Capabilities.MaxBatchBytes
	s2cCleanupLag     = 8
	closeFlushTimeout = 2 * time.Second
	recvQueueDepth    = 64
	minPollFloor      = 10 * time.Millisecond

	maxConsecutivePermanentErrors = 3
	minErrorBackoffCap            = 30 * time.Second
)

func segmentKey(prefix, userTag, linkIDHex, dir string, seq uint64) string {
	return fmt.Sprintf("%s/u/%s/%s/%s/%012d", prefix, userTag, linkIDHex, dir, seq)
}

func knockKeyGet(prefix, userTag string) string {
	return fmt.Sprintf("%s/k/%s", prefix, userTag)
}

func knockKeyList(prefix, userTag, linkIDHex string) string {
	return fmt.Sprintf("%s/k/%s-%s", prefix, userTag, linkIDHex)
}

func gatePathForUser(prefix, userTag string) string {
	return "/" + prefix + "/k/" + userTag
}

func effectiveMaxSegmentBytes(cfg normalizedConfig) int {
	seg := cfg.SegmentBytes
	if cfg.MaxRateMbps > 0 {
		// Cap per-segment upload size so a single txLimiter wait stays <= ~4s,
		// preventing async stall/frozen timeouts when max_rate_mbps is low.
		rateCap := max(MinSegmentBytes, cfg.MaxRateMbps*125000*4)
		if rateCap < seg {
			seg = rateCap
		}
	}
	return seg
}

func linkMaxBatchBytes(segmentBytes int) int {
	maxB := segmentBytes - segmentHeadroom
	if maxB > maxCapBatchBytes {
		maxB = maxCapBatchBytes
	}
	if maxB < crypto.DefaultMaxBatchBytes {
		maxB = crypto.DefaultMaxBatchBytes
	}
	return maxB
}

// unpackBatches parses one or more [4 B uint32 BE len][payload] entries from data.
func unpackBatches(data []byte, maxBatchBytes int) ([][]byte, error) {
	if len(data) < batchLenHdrBytes {
		return nil, fmt.Errorf("%w: empty segment", ErrInvalidFraming)
	}
	var out [][]byte
	off := 0
	for off < len(data) {
		if len(data)-off < batchLenHdrBytes {
			return nil, fmt.Errorf("%w: truncated length header", ErrInvalidFraming)
		}
		n := int(binary.BigEndian.Uint32(data[off : off+batchLenHdrBytes]))
		off += batchLenHdrBytes
		if n <= 0 || n > maxBatchBytes || off+n > len(data) {
			return nil, fmt.Errorf("%w: invalid batch length %d (remaining %d, max %d)", ErrInvalidFraming, n, len(data)-off, maxBatchBytes)
		}
		cp := make([]byte, n)
		copy(cp, data[off:off+n])
		out = append(out, cp)
		off += n
	}
	return out, nil
}

type prefetchResult struct {
	seq   uint64
	key   string
	data  []byte
	found bool
	err   error
}

type rateLimiter struct {
	mu       sync.Mutex
	rateBps  float64
	burst    float64
	tokens   float64
	lastTime time.Time
	clock    func() time.Time
}

func newRateLimiter(mbps, segmentBytes int, clock func() time.Time) *rateLimiter {
	if mbps <= 0 {
		return nil
	}
	rateBps := float64(mbps) * 1_000_000.0 / 8.0
	burst := max(rateBps, float64(segmentBytes))
	return &rateLimiter{
		rateBps:  rateBps,
		burst:    burst,
		tokens:   burst,
		lastTime: clock(),
		clock:    clock,
	}
}

func (r *rateLimiter) wait(ctx context.Context, n int) error {
	if r == nil || n <= 0 {
		return nil
	}
	need := float64(n)
	for {
		r.mu.Lock()
		now := r.clock()
		elapsed := now.Sub(r.lastTime)
		if elapsed < 0 {
			// Clock jumped backward: reset baseline so tokens resume refilling immediately.
			r.lastTime = now
		} else if elapsed > 0 {
			r.tokens += elapsed.Seconds() * r.rateBps
			if r.tokens > r.burst {
				r.tokens = r.burst
			}
			r.lastTime = now
		}
		if r.tokens >= need {
			r.tokens -= need
			r.mu.Unlock()
			return nil
		}
		deficit := need - r.tokens
		waitDur := time.Duration(deficit / r.rateBps * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		r.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Link implements carrier.Link over XDrop S3-compatible object storage.
type Link struct {
	id          uint32
	role        carrier.Direction
	isClient    bool
	backend     StorageBackend
	cfg         normalizedConfig
	caps        carrier.Capabilities
	userTag     string
	linkIDHex   string
	linkIDBytes [linkIDBytes]byte
	txDir       string
	rxDir       string
	knockKey    string
	serverPub   []byte
	psk         []byte

	onDelete func(key string)
	onClose  func(linkIDHex string)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	sendMu            sync.Mutex
	pending           []byte
	closing           bool
	sendErr           error
	txSeq             uint64
	maxAttemptedTxSeq uint64
	knockSent         bool
	knockRetried      bool
	knockSentAt       time.Time
	knockBatch        []byte
	s2cDeletedUpTo    uint64
	sendWakeCh        chan struct{}
	sendSpaceCh       chan struct{}
	flushDoneCh       chan struct{}
	txLimiter         *rateLimiter

	recvCh    chan []byte
	recvErrMu sync.Mutex
	recvErr   error

	createdAt            time.Time
	lastActivityOffsetNs atomic.Int64
	closeOnce            sync.Once
	closedFlag           atomic.Bool
}

type linkParams struct {
	id             uint32
	role           carrier.Direction
	isClient       bool
	backend        StorageBackend
	cfg            normalizedConfig
	userTag        string
	linkIDHex      string
	linkIDBytes    [linkIDBytes]byte
	knockKey       string
	serverPub      []byte
	psk            []byte
	initialBatches [][]byte
	onDelete       func(key string)
	onClose        func(linkIDHex string)
}

func newLink(p linkParams) *Link {
	ctx, cancel := context.WithCancel(context.Background())
	txDir, rxDir := "s2c", "c2s"
	if p.isClient {
		txDir, rxDir = "c2s", "s2c"
	}
	effSeg := effectiveMaxSegmentBytes(p.cfg)
	maxBatch := linkMaxBatchBytes(effSeg)
	now := p.cfg.Clock()
	var pskOwned []byte
	if len(p.psk) > 0 {
		pskOwned = make([]byte, len(p.psk))
		copy(pskOwned, p.psk)
	}
	l := &Link{
		id:          p.id,
		role:        p.role,
		isClient:    p.isClient,
		backend:     p.backend,
		cfg:         p.cfg,
		userTag:     p.userTag,
		linkIDHex:   p.linkIDHex,
		linkIDBytes: p.linkIDBytes,
		txDir:       txDir,
		rxDir:       rxDir,
		knockKey:    p.knockKey,
		serverPub:   p.serverPub,
		psk:         pskOwned,
		onDelete:    p.onDelete,
		onClose:     p.onClose,
		caps: carrier.Capabilities{
			Direction:       carrier.DirectionBidirectional,
			MaxBatchBytes:   maxBatch,
			CoalesceWindow:  p.cfg.SendInterval,
			NativeKeepalive: false,
			AsyncStorage:    true,
		},
		ctx:         ctx,
		cancel:      cancel,
		knockSent:   !p.isClient,
		sendWakeCh:  make(chan struct{}, 1),
		sendSpaceCh: make(chan struct{}, 1),
		flushDoneCh: make(chan struct{}),
		txLimiter:   newRateLimiter(p.cfg.MaxRateMbps, effSeg, p.cfg.Clock),
		recvCh:      make(chan []byte, recvQueueDepth),
		createdAt:   now,
	}
	l.lastActivityOffsetNs.Store(0)

	l.wg.Add(2)
	go l.sendLoop()
	go l.recvLoop(p.initialBatches)
	return l
}

// ID returns the non-zero 32-bit carrier link identifier.
func (l *Link) ID() uint32 {
	return l.id
}

// Capabilities returns the immutable capability descriptor for this XDrop link.
func (l *Link) Capabilities() carrier.Capabilities {
	return l.caps
}

// SendBatch queues one complete message payload for coalesced segment upload.
func (l *Link) SendBatch(ctx context.Context, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	if len(payload) > l.caps.MaxBatchBytes {
		return fmt.Errorf("%w: %d > %d", carrier.ErrBatchTooLarge, len(payload), l.caps.MaxBatchBytes)
	}
	maxPayload := l.maxSegmentPayload()

	for {
		l.sendMu.Lock()
		if l.closing || l.closedFlag.Load() {
			l.sendMu.Unlock()
			return carrier.ErrLinkClosed
		}
		if l.sendErr != nil {
			err := l.sendErr
			l.sendMu.Unlock()
			return err
		}
		if len(l.pending) == 0 || len(l.pending)+batchLenHdrBytes+len(payload) <= maxPayload {
			var hdr [batchLenHdrBytes]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(payload))) // #nosec G115 -- bounded by MaxBatchBytes
			l.pending = append(l.pending, hdr[:]...)
			l.pending = append(l.pending, payload...)
			l.sendMu.Unlock()
			l.signalSendWake()
			return nil
		}
		l.sendMu.Unlock()

		// Backpressure: wait for sendLoop to drain the full segment buffer.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.ctx.Done():
			return carrier.ErrLinkClosed
		case <-l.sendSpaceCh:
		}
	}
}

// RecvBatch reads the next strictly in-order batch into dst.
func (l *Link) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	select {
	case batch, ok := <-l.recvCh:
		if !ok {
			return 0, l.getRecvErr()
		}
		if len(batch) > len(dst) {
			return 0, fmt.Errorf("%w: need %d, have %d", carrier.ErrShortBuffer, len(batch), len(dst))
		}
		return copy(dst, batch), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// Close flushes any pending final batch (such as EnvelopeFlagSessionClose)
// within a bounded timeout, cancels background loops, and waits for all
// goroutines to exit cleanly.
func (l *Link) Close() error {
	l.closeOnce.Do(func() {
		l.closedFlag.Store(true)
		l.sendMu.Lock()
		l.closing = true
		l.sendMu.Unlock()
		l.signalSendWake()

		// Give sendLoop up to closeFlushTimeout to upload the final batch.
		timer := time.NewTimer(closeFlushTimeout)
		select {
		case <-l.flushDoneCh:
		case <-timer.C:
			// Storage is stalled; cancel context to abort any stuck PUT.
			l.cancel()
		}
		timer.Stop()

		l.cancel()
		l.wg.Wait()
		clear(l.psk)

		// On server, schedule cleanup for any remaining s2c objects up to maxAttemptedTxSeq.
		if !l.isClient && l.onDelete != nil {
			l.sendMu.Lock()
			from := l.s2cDeletedUpTo
			to := max(l.txSeq, l.maxAttemptedTxSeq)
			l.s2cDeletedUpTo = to
			l.sendMu.Unlock()
			for seq := from; seq < to; seq++ {
				l.onDelete(segmentKey(l.cfg.Prefix, l.userTag, l.linkIDHex, l.txDir, seq))
			}
		}

		if l.onClose != nil {
			l.onClose(l.linkIDHex)
		}
	})
	return nil
}

func (l *Link) maxSegmentPayload() int {
	// Reserve space for knock header on client's first upload so the full
	// object never exceeds effectiveMaxSegmentBytes(l.cfg).
	return effectiveMaxSegmentBytes(l.cfg) - knockHeaderBytes
}

func (l *Link) recordActivity(now time.Time) {
	l.lastActivityOffsetNs.Store(now.Sub(l.createdAt).Nanoseconds())
}

func (l *Link) idleDuration(now time.Time) time.Duration {
	cur := now.Sub(l.createdAt).Nanoseconds()
	last := l.lastActivityOffsetNs.Load()
	if cur < last {
		// Synthetic/non-monotonic clock jumped backward: rebase so SessionTTL
		// neither kills a live link nor stretches past SessionTTL.
		l.lastActivityOffsetNs.CompareAndSwap(last, cur)
		return 0
	}
	return time.Duration(cur - last)
}

func (l *Link) signalSendWake() {
	select {
	case l.sendWakeCh <- struct{}{}:
	default:
	}
}

func (l *Link) signalSendSpace() {
	select {
	case l.sendSpaceCh <- struct{}{}:
	default:
	}
}

func (l *Link) setSendErr(err error) {
	l.sendMu.Lock()
	if l.sendErr == nil {
		l.sendErr = err
	}
	l.sendMu.Unlock()
	l.signalSendSpace()
}

func (l *Link) setRecvErr(err error) {
	l.recvErrMu.Lock()
	if l.recvErr == nil {
		l.recvErr = err
	}
	l.recvErrMu.Unlock()
}

func (l *Link) getRecvErr() error {
	l.recvErrMu.Lock()
	err := l.recvErr
	l.recvErrMu.Unlock()
	if err != nil {
		return err
	}
	return carrier.ErrLinkClosed
}

func (l *Link) sendLoop() {
	defer l.wg.Done()
	defer close(l.flushDoneCh)

	maxPayload := l.maxSegmentPayload()

	for {
		l.sendMu.Lock()
		hasPending := len(l.pending) > 0
		closing := l.closing
		immediate := !l.knockSent || l.txSeq == 0 || len(l.pending) >= maxPayload || closing
		l.sendMu.Unlock()

		if !hasPending {
			if closing {
				return
			}
			select {
			case <-l.ctx.Done():
				return
			case <-l.sendWakeCh:
				continue
			}
		}

		if !immediate && l.cfg.SendInterval > 0 {
			timer := time.NewTimer(l.cfg.SendInterval)
			waitMore := true
			for waitMore {
				select {
				case <-l.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					waitMore = false
				case <-l.sendWakeCh:
					l.sendMu.Lock()
					if l.closing || len(l.pending) >= maxPayload {
						waitMore = false
					}
					l.sendMu.Unlock()
				}
			}
			timer.Stop()
		}

		l.sendMu.Lock()
		if len(l.pending) == 0 {
			closing = l.closing
			l.sendMu.Unlock()
			if closing {
				return
			}
			continue
		}
		batch := l.pending
		l.pending = nil
		isKnock := l.isClient && !l.knockSent
		seq := l.txSeq
		if !isKnock && seq+1 > l.maxAttemptedTxSeq {
			l.maxAttemptedTxSeq = seq + 1
		}
		closing = l.closing
		l.sendMu.Unlock()
		l.signalSendSpace()

		putCtx := l.ctx
		var putCancel context.CancelFunc
		if closing {
			putCtx, putCancel = context.WithTimeout(l.ctx, closeFlushTimeout)
		}

		err := l.uploadSegment(putCtx, isKnock, seq, batch, closing)
		if putCancel != nil {
			putCancel()
		}
		if err != nil {
			l.setSendErr(err)
			l.cancel()
			go func() { _ = l.Close() }()
			return
		}

		l.sendMu.Lock()
		if isKnock {
			l.knockSent = true
			l.knockSentAt = l.cfg.Clock()
			if l.cfg.DiscoveryMode != DiscoveryList {
				l.knockBatch = append([]byte(nil), batch...)
			}
		} else {
			l.txSeq++
			cleanupLag := uint64(s2cCleanupLag)
			if l.cfg.SegmentBytes > 0 {
				winLag := uint64((4<<20)/l.cfg.SegmentBytes) + 2 // #nosec G115 -- SegmentBytes >= 64 KiB
				if winLag > cleanupLag {
					cleanupLag = winLag
				}
			}
			if !l.isClient && l.onDelete != nil && l.txSeq > cleanupLag {
				delTarget := l.txSeq - cleanupLag
				for s := l.s2cDeletedUpTo; s < delTarget; s++ {
					l.onDelete(segmentKey(l.cfg.Prefix, l.userTag, l.linkIDHex, l.txDir, s))
				}
				l.s2cDeletedUpTo = delTarget
			}
		}
		l.sendMu.Unlock()
		if l.isClient {
			l.recordActivity(l.cfg.Clock())
		}
	}
}

func (l *Link) uploadSegment(ctx context.Context, isKnock bool, seq uint64, batch []byte, bypassRateLimit bool) error {
	if isKnock {
		gatePath := gatePathForUser(l.cfg.Prefix, l.userTag)
		tok, _, err := crypto.BuildHeaderGate(l.serverPub, l.psk, gatePath, l.cfg.Clock())
		if err != nil {
			return fmt.Errorf("xdrop build gate: %w", err)
		}
		rawGate, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || len(rawGate) != crypto.GatePayloadLen {
			return fmt.Errorf("xdrop decode gate: %w", err)
		}
		body := make([]byte, knockHeaderBytes+len(batch))
		copy(body[:crypto.GatePayloadLen], rawGate)
		copy(body[crypto.GatePayloadLen:knockHeaderBytes], l.linkIDBytes[:])
		copy(body[knockHeaderBytes:], batch)
		return l.backend.Put(ctx, l.knockKey, body)
	}
	if !bypassRateLimit {
		if err := l.txLimiter.wait(ctx, len(batch)); err != nil {
			return err
		}
	}
	key := segmentKey(l.cfg.Prefix, l.userTag, l.linkIDHex, l.txDir, seq)
	return l.backend.Put(ctx, key, batch)
}

func (l *Link) recvLoop(initialBatches [][]byte) {
	defer l.wg.Done()
	defer close(l.recvCh)

	for _, b := range initialBatches {
		select {
		case l.recvCh <- b:
		case <-l.ctx.Done():
			return
		}
	}

	nextSeq := uint64(0)
	pollDelay := l.cfg.ActivePoll
	maxObjBytes := int64(l.cfg.SegmentBytes)

	prefetched := make(map[uint64]prefetchResult)
	inFlight := make(map[uint64]struct{})
	prefetchCh := make(chan prefetchResult, l.cfg.Concurrency)
	var prefetchWG sync.WaitGroup
	defer func() {
		if !l.isClient && l.onDelete != nil {
			for {
				select {
				case r := <-prefetchCh:
					if r.seq >= nextSeq {
						prefetched[r.seq] = r
					}
				default:
					goto drained
				}
			}
		drained:
			for _, r := range prefetched {
				if r.found && r.key != "" {
					l.onDelete(r.key)
				}
			}
		}
	}()
	defer prefetchWG.Wait()

	launchGet := func(seq uint64) {
		if _, busy := inFlight[seq]; busy {
			return
		}
		if _, have := prefetched[seq]; have {
			return
		}
		inFlight[seq] = struct{}{}
		key := segmentKey(l.cfg.Prefix, l.userTag, l.linkIDHex, l.rxDir, seq)
		prefetchWG.Add(1)
		go func() {
			defer prefetchWG.Done()
			data, _, found, err := l.backend.Get(l.ctx, key, maxObjBytes)
			select {
			case prefetchCh <- prefetchResult{seq: seq, key: key, data: data, found: found, err: err}:
			case <-l.ctx.Done():
			}
		}()
	}

	var missingSince time.Time
	consecutivePermErrs := 0
	var errBackoff time.Duration
	maxErrBackoff := max(l.cfg.SleepPoll, minErrorBackoffCap)

	checkServerSessionTTL := func(now time.Time) bool {
		if !l.isClient && l.cfg.SessionTTL > 0 {
			if l.idleDuration(now) >= l.cfg.SessionTTL {
				l.setRecvErr(carrier.ErrLinkClosed)
				l.cancel()
				go func() { _ = l.Close() }()
				return true
			}
		}
		return false
	}

	sleepClampedTTL := func(base time.Duration, checkTTL bool) bool {
		if checkTTL && !l.isClient && l.cfg.SessionTTL > 0 {
			rem := l.cfg.SessionTTL - l.idleDuration(l.cfg.Clock())
			if rem <= 0 {
				return true
			}
			if base > rem {
				return l.sleepRaw(rem)
			}
		}
		return l.sleepWithJitter(base)
	}

	for {
		if l.ctx.Err() != nil {
			return
		}

		// Drain any already completed prefetch results first.
		draining := true
		for draining {
			select {
			case res := <-prefetchCh:
				delete(inFlight, res.seq)
				if res.seq >= nextSeq {
					prefetched[res.seq] = res
				}
			default:
				draining = false
			}
		}

		res, ready := prefetched[nextSeq]
		if !ready {
			launchGet(nextSeq)
			for !ready {
				select {
				case <-l.ctx.Done():
					return
				case r := <-prefetchCh:
					delete(inFlight, r.seq)
					if r.seq == nextSeq {
						res = r
						ready = true
					} else if r.seq > nextSeq {
						prefetched[r.seq] = r
					}
				}
			}
		} else {
			delete(prefetched, nextSeq)
		}

		if res.err != nil {
			if errors.Is(res.err, ErrObjectTooLarge) {
				// Server Echelon 2: immediately delete oversized abuse object and close link.
				if !l.isClient && l.onDelete != nil {
					l.onDelete(res.key)
				}
				l.setRecvErr(res.err)
				l.cancel()
				go func() { _ = l.Close() }()
				return
			}
			if l.ctx.Err() != nil {
				return
			}
			// Always check server SessionTTL before retrying storage errors so
			// abandoned/broken links release s.links and return discovery to Sleep.
			if checkServerSessionTTL(l.cfg.Clock()) {
				return
			}
			if isPermanentStorageErr(res.err) {
				consecutivePermErrs++
				if consecutivePermErrs >= maxConsecutivePermanentErrors {
					l.setRecvErr(res.err)
					l.cancel()
					go func() { _ = l.Close() }()
					return
				}
			} else {
				consecutivePermErrs = 0
			}
			if errBackoff == 0 {
				errBackoff = pollDelay
			} else {
				errBackoff = nextWakeDelay(errBackoff, maxErrBackoff)
			}
			if !sleepClampedTTL(errBackoff, true) {
				return
			}
			continue
		}

		consecutivePermErrs = 0
		errBackoff = 0

		if !res.found {
			// Check if a higher prefetched seq already exists (gap detection).
			hasHigher := false
			for s, r := range prefetched {
				if s > nextSeq && r.found {
					hasHigher = true
					break
				}
			}
			now := l.cfg.Clock()
			if hasHigher {
				if missingSince.IsZero() || now.Before(missingSince) {
					missingSince = now
				} else if now.Sub(missingSince) >= l.cfg.MissingSegmentTimeout {
					l.setRecvErr(ErrMissingSegment)
					l.cancel()
					go func() { _ = l.Close() }()
					return
				}
			} else if checkServerSessionTTL(now) {
				return
			}

			// Multi-device get-mode resilience: if s2c/000000000000 has not arrived
			// within max(SleepPoll+3s, 6s), re-upload the doorbell knock once in case
			// a second device overwrote k/<userTag> in the same polling window.
			if l.isClient && nextSeq == 0 && l.cfg.DiscoveryMode != DiscoveryList {
				retryAfter := max(l.cfg.SleepPoll+3*time.Second, 6*time.Second)
				var retryBatch []byte
				l.sendMu.Lock()
				if l.knockSent && !l.knockRetried && len(l.knockBatch) > 0 {
					if now.Before(l.knockSentAt) {
						l.knockSentAt = now
					} else if now.Sub(l.knockSentAt) >= retryAfter {
						l.knockRetried = true
						retryBatch = l.knockBatch
					}
				}
				l.sendMu.Unlock()
				if len(retryBatch) > 0 {
					_ = l.uploadSegment(l.ctx, true, 0, retryBatch, true)
				}
			}

			if !sleepClampedTTL(pollDelay, !hasHigher) {
				return
			}
			pollDelay = nextWakeDelay(pollDelay, l.cfg.WakeMaxPoll)
			continue
		}

		// Valid object received: server immediately queues c2s object for DeleteBatch.
		if !l.isClient && l.onDelete != nil {
			l.onDelete(res.key)
		}

		batches, uerr := unpackBatches(res.data, l.caps.MaxBatchBytes)
		if uerr != nil {
			l.setRecvErr(uerr)
			l.cancel()
			go func() { _ = l.Close() }()
			return
		}

		// Transition immediately to Active phase.
		if nextSeq == 0 && l.isClient {
			l.sendMu.Lock()
			l.knockBatch = nil
			l.sendMu.Unlock()
		}
		nextSeq++
		pollDelay = l.cfg.ActivePoll
		missingSince = time.Time{}
		l.recordActivity(l.cfg.Clock())

		// Speculatively prefetch next segments while in Active phase.
		if l.cfg.Concurrency > 1 {
			for i := 0; i < l.cfg.Concurrency; i++ {
				launchGet(nextSeq + uint64(i))
			}
		}

		for _, b := range batches {
			select {
			case l.recvCh <- b:
			case <-l.ctx.Done():
				return
			}
		}
	}
}

func (l *Link) sleepWithJitter(base time.Duration) bool {
	floor := minPollFloor
	if l.cfg.ActivePoll < floor {
		floor = l.cfg.ActivePoll
	}
	return l.sleepRaw(applyPollJitter(base, l.cfg.PollJitterPct, floor))
}

func (l *Link) sleepRaw(d time.Duration) bool {
	if d <= 0 {
		return l.ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-l.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextWakeDelay(cur, maxPoll time.Duration) time.Duration {
	if cur <= 0 {
		return maxPoll
	}
	next := cur * 2
	if next > maxPoll {
		return maxPoll
	}
	return next
}
