package xdrop

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	deleteFlushInterval     = 2 * time.Second
	maxDeleteBackoff        = 60 * time.Second
	immediateKnockDelTimout = 3 * time.Second
	deleteFlushBatch        = 100
	maxDeletePending        = 4096
	maxDeleteRetries        = 6
	failedKnockCooldown     = 10 * time.Second
	acceptQueueCap          = 128
	maxListKnockKeys        = 256
)

type pendingDelete struct {
	key      string
	attempts int
}

// knockIDBackend is an optional internal interface implemented by backends
// (such as GDriveBackend) where multiple files may share the same knock key
// name and deleting only the exact read fileID avoids clobbering concurrent
// devices in get-mode discovery.
type knockIDBackend interface {
	getKnock(ctx context.Context, key string, maxBytes int64) (data []byte, size int64, found bool, fileID string, err error)
	deleteKnockID(ctx context.Context, key, fileID string) error
}

// ServerConfig configures an XDrop ServerListener.
type ServerConfig struct {
	Config
	Backend   StorageBackend
	ServerCtx *crypto.ServerContext
}

// ServerListener implements carrier.Listener over XDrop StorageBackend.
// It polls doorbell knock keys in zero-LIST GET mode (<= 10 users) or LIST
// mode (> 10 users), validates the 72-byte _sid gate in O(1), protects the
// bucket against oversized or unauthenticated garbage objects, and performs
// free batched cleanup via DeleteBatch.
type ServerListener struct {
	cfg       normalizedConfig
	backend   StorageBackend
	serverCtx *crypto.ServerContext

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	nextID    atomic.Uint32
	closeOnce sync.Once
	closed    atomic.Bool

	acceptCh chan carrier.Link

	mu        sync.Mutex
	links     map[string]*Link
	seenLinks map[string]time.Time

	delMu      sync.Mutex
	delPending []pendingDelete
	delWakeCh  chan struct{}
}

// NewServerListener creates and starts a server-side XDrop carrier listener.
func NewServerListener(cfg ServerConfig) (*ServerListener, error) {
	if cfg.Backend == nil {
		return nil, fmt.Errorf("%w: backend is required", ErrInvalidConfig)
	}
	if cfg.ServerCtx == nil {
		return nil, fmt.Errorf("%w: ServerCtx is required", ErrInvalidConfig)
	}
	nc, err := cfg.normalize()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	l := &ServerListener{
		cfg:       nc,
		backend:   cfg.Backend,
		serverCtx: cfg.ServerCtx,
		ctx:       ctx,
		cancel:    cancel,
		acceptCh:  make(chan carrier.Link, acceptQueueCap),
		links:     make(map[string]*Link),
		seenLinks: make(map[string]time.Time),
		delWakeCh: make(chan struct{}, 1),
	}

	l.wg.Add(2)
	go l.discoveryLoop()
	go l.cleanupLoop()
	return l, nil
}

// AcceptLink waits for and returns the next authenticated incoming XDrop Link.
func (s *ServerListener) AcceptLink(ctx context.Context) (carrier.Link, error) {
	select {
	case lnk, ok := <-s.acceptCh:
		if !ok {
			return nil, carrier.ErrListenerClosed
		}
		return lnk, nil
	case <-s.ctx.Done():
		return nil, carrier.ErrListenerClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close stops discovery, closes all active links, flushes all queued object
// deletions via DeleteBatch, and closes the underlying StorageBackend.
func (s *ServerListener) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)

		// Stop discovery and close all active links before final delete flush.
		s.cancel()

		s.mu.Lock()
		all := make([]*Link, 0, len(s.links))
		for _, lnk := range s.links {
			all = append(all, lnk)
		}
		clear(s.links)
		s.mu.Unlock()

		for _, lnk := range all {
			_ = lnk.Close()
		}

		// Wait for discoveryLoop and cleanupLoop to finish.
		s.wg.Wait()

		// Flush any deletions queued by links that closed after cleanupLoop exited.
		_ = s.flushDeletes()

		_ = s.backend.Close()
	})
	return nil
}

func (s *ServerListener) enqueueDelete(key string) {
	if key == "" {
		return
	}
	s.delMu.Lock()
	if len(s.delPending) >= maxDeletePending {
		s.delPending = s.delPending[len(s.delPending)-maxDeletePending+1:]
	}
	s.delPending = append(s.delPending, pendingDelete{key: key})
	shouldWake := len(s.delPending) >= deleteFlushBatch
	s.delMu.Unlock()
	if shouldWake {
		s.wakeCleanup()
	}
}

func (s *ServerListener) wakeCleanup() {
	select {
	case s.delWakeCh <- struct{}{}:
	default:
	}
}

func (s *ServerListener) drainDeletePending() []pendingDelete {
	s.delMu.Lock()
	if len(s.delPending) == 0 {
		s.delMu.Unlock()
		return nil
	}
	items := s.delPending
	s.delPending = nil
	s.delMu.Unlock()
	return items
}

func (s *ServerListener) requeueFailedDeletes(items []pendingDelete) {
	if len(items) == 0 {
		return
	}
	retry := make([]pendingDelete, 0, len(items))
	for _, it := range items {
		if it.attempts+1 < maxDeleteRetries {
			retry = append(retry, pendingDelete{key: it.key, attempts: it.attempts + 1})
		}
	}
	if len(retry) == 0 {
		return
	}
	s.delMu.Lock()
	retry = append(retry, s.delPending...)
	if len(retry) > maxDeletePending {
		retry = retry[len(retry)-maxDeletePending:]
	}
	s.delPending = retry
	s.delMu.Unlock()
}

func (s *ServerListener) flushDeletes() error {
	items := s.drainDeletePending()
	if len(items) == 0 {
		return nil
	}
	// Deduplicate keys before DeleteBatch, preserving highest retry count.
	seen := make(map[string]int, len(items))
	uniqueItems := make([]pendingDelete, 0, len(items))
	uniqueKeys := make([]string, 0, len(items))
	for _, it := range items {
		if idx, ok := seen[it.key]; ok {
			if it.attempts > uniqueItems[idx].attempts {
				uniqueItems[idx].attempts = it.attempts
			}
			continue
		}
		seen[it.key] = len(uniqueItems)
		uniqueItems = append(uniqueItems, it)
		uniqueKeys = append(uniqueKeys, it.key)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.backend.DeleteBatch(ctx, uniqueKeys); err != nil {
		s.requeueFailedDeletes(uniqueItems)
		return err
	}
	return nil
}

func (s *ServerListener) cleanupLoop() {
	defer s.wg.Done()
	var delBackoff time.Duration

	for {
		wait := deleteFlushInterval
		inBackoff := delBackoff > 0
		if inBackoff {
			wait = delBackoff
		}
		timer := time.NewTimer(wait)
		if inBackoff {
			select {
			case <-s.ctx.Done():
				timer.Stop()
				_ = s.flushDeletes()
				return
			case <-timer.C:
			}
		} else {
			select {
			case <-s.ctx.Done():
				timer.Stop()
				_ = s.flushDeletes()
				return
			case <-timer.C:
			case <-s.delWakeCh:
				timer.Stop()
			}
		}

		if err := s.flushDeletes(); err != nil {
			if delBackoff == 0 {
				delBackoff = deleteFlushInterval
			} else {
				delBackoff = min(delBackoff*2, maxDeleteBackoff)
			}
		} else {
			delBackoff = 0
		}
	}
}

func (s *ServerListener) activeLinkCount() int {
	s.mu.Lock()
	n := len(s.links)
	s.mu.Unlock()
	return n
}

func (s *ServerListener) discoveryBurstWindow() time.Duration {
	win := max(6*s.cfg.WakeMaxPoll, s.cfg.SleepPoll*3/2)
	if win < 500*time.Millisecond {
		win = 500 * time.Millisecond
	}
	if win > 18*time.Second {
		win = 18 * time.Second
	}
	return win
}

func (s *ServerListener) discoveryBurstInterval() time.Duration {
	iv := max(s.cfg.ActivePoll*2, s.cfg.WakeMaxPoll/5)
	if iv < s.cfg.ActivePoll {
		iv = s.cfg.ActivePoll
	}
	if iv > 600*time.Millisecond {
		iv = 600 * time.Millisecond
	}
	return iv
}

func (s *ServerListener) discoveryLoop() {
	defer s.wg.Done()
	defer close(s.acceptCh)

	var errBackoff time.Duration
	maxErrBackoff := max(s.cfg.SleepPoll*time.Duration(s.cfg.NightScale), 60*time.Second)
	failedKnocks := make(map[[sha256.Size]byte]time.Time)
	burstUntil := make(map[string]time.Time)
	var nextFullPollAt time.Time

	for {
		if s.ctx.Err() != nil {
			return
		}

		s.pruneSeenLinks()
		now := s.cfg.Clock()
		for h, exp := range failedKnocks {
			if !now.Before(exp) {
				delete(failedKnocks, h)
			}
		}
		for tag, exp := range burstUntil {
			if !now.Before(exp) {
				delete(burstUntil, tag)
			}
		}
		tags := s.serverCtx.DeriveUserTags(DeriveUserTag)
		mode := ResolveDiscoveryMode(s.cfg.DiscoveryMode, len(tags))

		hadErr := false
		didFullScan := true
		if mode == DiscoveryGet {
			if !nextFullPollAt.IsZero() && nextFullPollAt.Sub(now) > maxErrBackoff*2 {
				nextFullPollAt = now
			}
			targetedBurstOnly := len(burstUntil) > 0 && !nextFullPollAt.IsZero() && now.Before(nextFullPollAt)
			if targetedBurstOnly {
				didFullScan = false
			}
			burstWin := s.discoveryBurstWindow()
			for userTag, userName := range tags {
				if s.ctx.Err() != nil {
					return
				}
				if targetedBurstOnly {
					if _, activeBurst := burstUntil[userTag]; !activeBurst {
						continue
					}
				} else {
					delete(burstUntil, userTag)
				}
				key := knockKeyGet(s.cfg.Prefix, userTag)
				accepted, perr := s.pollKnockKey(key, userTag, userName, failedKnocks)
				if perr {
					hadErr = true
				}
				if accepted {
					burstUntil[userTag] = s.cfg.Clock().Add(burstWin)
				}
			}
		} else {
			clear(burstUntil)
			knockPrefix := s.cfg.Prefix + "/k/"
			items, err := s.backend.List(s.ctx, knockPrefix, maxListKnockKeys)
			if err != nil {
				if s.ctx.Err() == nil {
					hadErr = true
				}
			} else {
				for _, meta := range items {
					if s.ctx.Err() != nil {
						return
					}
					if meta.Size > int64(s.cfg.SegmentBytes) {
						// Oversized knock object: delete immediately without downloading.
						s.enqueueDelete(meta.Key)
						s.wakeCleanup()
						continue
					}
					userTag := extractUserTagFromKnockKey(meta.Key, knockPrefix)
					expectedUser, known := tags[userTag]
					if !known {
						// Garbage key under k/ not belonging to any registered user.
						s.enqueueDelete(meta.Key)
						s.wakeCleanup()
						continue
					}
					if _, perr := s.pollKnockKey(meta.Key, userTag, expectedUser, failedKnocks); perr {
						hadErr = true
					}
				}
			}
		}

		// Determine next discovery poll interval:
		// Sleep phase (0 active links): sleep_poll * night_scale ± jitter.
		// Active links present: slower background discovery (wake_max_poll ± jitter).
		// Wake burst (just consumed a get-mode knock): short targeted burst on that
		// userTag so a concurrent sibling device sharing the same PSK connects fast
		// without adding any idle requests.
		// Storage errors: exponential backoff capped at max(sleep_poll*night_scale, 60s).
		postNow := s.cfg.Clock()
		for tag, exp := range burstUntil {
			if !postNow.Before(exp) {
				delete(burstUntil, tag)
			}
		}

		var rawBaseDelay time.Duration
		if s.activeLinkCount() == 0 {
			rawBaseDelay = s.cfg.sleepBaseInterval(postNow)
		} else {
			rawBaseDelay = s.cfg.WakeMaxPoll
		}

		var fullDelay time.Duration
		if hadErr {
			if errBackoff == 0 {
				errBackoff = rawBaseDelay
			} else {
				errBackoff = nextWakeDelay(errBackoff, maxErrBackoff)
			}
			fullDelay = applyPollJitter(errBackoff, s.cfg.PollJitterPct, s.cfg.ActivePoll)
		} else {
			errBackoff = 0
			fullDelay = applyPollJitter(rawBaseDelay, s.cfg.PollJitterPct, s.cfg.ActivePoll)
		}

		if didFullScan || nextFullPollAt.IsZero() {
			nextFullPollAt = postNow.Add(fullDelay)
		}

		delay := fullDelay
		if !didFullScan {
			rem := nextFullPollAt.Sub(postNow)
			if rem < 0 {
				rem = 0
			}
			delay = rem
		}
		if !hadErr && mode == DiscoveryGet && len(burstUntil) > 0 {
			burstDelay := applyPollJitter(s.discoveryBurstInterval(), s.cfg.PollJitterPct, s.cfg.ActivePoll)
			if burstDelay < delay {
				delay = burstDelay
			}
		}

		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func extractUserTagFromKnockKey(key, knockPrefix string) string {
	rest := strings.TrimPrefix(key, knockPrefix)
	if idx := strings.IndexByte(rest, '-'); idx >= 0 {
		return rest[:idx]
	}
	return rest
}

func (s *ServerListener) deleteKnockImmediate(key, fileID string) error {
	if key == "" {
		return nil
	}
	delCtx, cancel := context.WithTimeout(s.ctx, immediateKnockDelTimout)
	var err error
	if kb, ok := s.backend.(knockIDBackend); ok && fileID != "" {
		err = kb.deleteKnockID(delCtx, key, fileID)
	} else {
		err = s.backend.DeleteBatch(delCtx, []string{key})
	}
	cancel()
	if err != nil {
		// Queue for cleanupLoop retry with backoff; do not wakeCleanup() on
		// the same tick to avoid hammering a failing storage backend.
		s.enqueueDelete(key)
		return err
	}
	return nil
}

func (s *ServerListener) pollKnockKey(key, userTag, expectedUser string, failedKnocks map[[sha256.Size]byte]time.Time) (accepted, hadErr bool) {
	var (
		data   []byte
		found  bool
		fileID string
		err    error
	)
	if kb, ok := s.backend.(knockIDBackend); ok {
		data, _, found, fileID, err = kb.getKnock(s.ctx, key, int64(s.cfg.SegmentBytes))
	} else {
		data, _, found, err = s.backend.Get(s.ctx, key, int64(s.cfg.SegmentBytes))
	}
	if errors.Is(err, ErrObjectTooLarge) {
		// Echelon 2: oversized knock object — delete immediately without allocating.
		return false, s.deleteKnockImmediate(key, fileID) != nil
	}
	if err != nil {
		return false, s.ctx.Err() == nil
	}
	if !found {
		return false, false
	}

	knockHash := sha256.Sum256(data)
	if exp, ok := failedKnocks[knockHash]; ok && s.cfg.Clock().Before(exp) {
		// Already processed this undeleted knock recently; stay in error backoff
		// until cleanupLoop removes it.
		return false, true
	}

	// Delete consumed knock object synchronously (valid or invalid) to minimize
	// overwrite window for concurrent devices; fall back to cleanupLoop on error.
	delErr := s.deleteKnockImmediate(key, fileID)
	if delErr != nil {
		failedKnocks[knockHash] = s.cfg.Clock().Add(failedKnockCooldown)
	} else {
		delete(failedKnocks, knockHash)
	}
	hadDelErr := delErr != nil

	if len(data) < knockHeaderBytes+batchLenHdrBytes {
		return false, hadDelErr
	}

	gateToken := base64.RawURLEncoding.EncodeToString(data[:crypto.GatePayloadLen])
	gatePath := gatePathForUser(s.cfg.Prefix, userTag)
	_, authedUser, verr := s.serverCtx.VerifyHeaderGate(gateToken, gatePath, s.cfg.Clock())
	if verr != nil || authedUser != expectedUser {
		return false, hadDelErr
	}

	var rawID [linkIDBytes]byte
	copy(rawID[:], data[crypto.GatePayloadLen:knockHeaderBytes])
	linkIDHex := hex.EncodeToString(rawID[:])

	maxBatch := linkMaxBatchBytes(s.cfg.SegmentBytes)
	batches, uerr := unpackBatches(data[knockHeaderBytes:], maxBatch)
	if uerr != nil || len(batches) == 0 {
		return false, hadDelErr
	}

	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return false, hadDelErr
	}
	if _, exists := s.links[linkIDHex]; exists {
		s.mu.Unlock()
		return false, hadDelErr
	}
	if _, seen := s.seenLinks[linkIDHex]; seen {
		s.mu.Unlock()
		return false, hadDelErr
	}

	id := s.nextID.Add(1)
	if id == 0 {
		id = s.nextID.Add(1)
	}
	lnk := newLink(linkParams{
		id:             id,
		role:           carrier.DirectionBidirectional,
		isClient:       false,
		backend:        s.backend,
		cfg:            s.cfg,
		userTag:        userTag,
		linkIDHex:      linkIDHex,
		linkIDBytes:    rawID,
		initialBatches: batches,
		onDelete:       s.enqueueDelete,
		onClose: func(hexID string) {
			s.mu.Lock()
			delete(s.links, hexID)
			s.mu.Unlock()
			s.wakeCleanup()
		},
	})
	s.links[linkIDHex] = lnk
	s.seenLinks[linkIDHex] = s.cfg.Clock()
	s.mu.Unlock()

	select {
	case s.acceptCh <- lnk:
		return true, hadDelErr
	case <-s.ctx.Done():
		_ = lnk.Close()
		return false, hadDelErr
	}
}

func (s *ServerListener) pruneSeenLinks() {
	ttl := s.cfg.SessionTTL
	if ttl < time.Minute {
		ttl = time.Minute
	}
	cutoff := s.cfg.Clock().Add(-ttl)
	s.mu.Lock()
	for id, ts := range s.seenLinks {
		if ts.Before(cutoff) {
			delete(s.seenLinks, id)
		}
	}
	s.mu.Unlock()
}
