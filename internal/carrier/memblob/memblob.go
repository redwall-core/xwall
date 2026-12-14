// Package memblob implements an in-memory object-storage carrier emulator
// supporting only Put/Get/Head/Delete (no ListObjectsV2), artificial object
// latency, deterministic keys s/<sid>/<dir>/<seq>, and a doorbell knock
// mechanism. It validates that xwall's mux layer operates cleanly over
// asynchronous storage carriers alongside production cloud storage backends (S3, Google Drive).
package memblob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

const (
	// DefaultMaxBatchBytes is the default 256 KiB object-batch cap for memblob.
	DefaultMaxBatchBytes = 262144
	// DefaultCoalesceWindow is the storage-friendly bulk coalescing window.
	DefaultCoalesceWindow = 40 * time.Millisecond
	// DefaultOpLatency is the default artificial Put/Get/Head latency.
	DefaultOpLatency = 100 * time.Millisecond
)

var (
	// ErrNotFound is returned by Get/Head/Delete when a key does not exist.
	ErrNotFound = errors.New("memblob: object not found")
)

type memObject struct {
	data      []byte
	createdAt time.Time
}

// Store is an in-memory S3-like object store exposing Put, Get, Head, Delete,
// prefix/TTL garbage collection, and an explicit Knock doorbell (intentionally
// without ListObjectsV2).
type Store struct {
	latency time.Duration

	mu      sync.Mutex
	objects map[string]memObject

	acceptCh chan string

	bellMu sync.Mutex
	bells  map[string]chan struct{}
}

// NewStore creates an in-memory object store with the given per-operation
// artificial latency (if zero, uses DefaultOpLatency; negative disables latency).
func NewStore(latency time.Duration) *Store {
	if latency == 0 {
		latency = DefaultOpLatency
	} else if latency < 0 {
		latency = 0
	}
	return &Store{
		latency:  latency,
		objects:  make(map[string]memObject),
		acceptCh: make(chan string, 256),
		bells:    make(map[string]chan struct{}),
	}
}

func (s *Store) waitLatency(ctx context.Context) error {
	if s.latency <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(s.latency)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Put stores a copy of data under key after simulating storage latency.
func (s *Store) Put(ctx context.Context, key string, data []byte) error {
	if err := s.waitLatency(ctx); err != nil {
		return err
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	s.mu.Lock()
	s.objects[key] = memObject{data: cp, createdAt: time.Now()}
	s.mu.Unlock()
	return nil
}

// Get retrieves the object stored at key after simulating storage latency.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if err := s.waitLatency(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	v, ok := s.objects[key]
	s.mu.Unlock()
	if !ok {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(v.data))
	copy(cp, v.data)
	return cp, nil
}

// Head checks whether key exists and returns its byte size.
func (s *Store) Head(ctx context.Context, key string) (int, bool, error) {
	if err := s.waitLatency(ctx); err != nil {
		return 0, false, err
	}
	s.mu.Lock()
	v, ok := s.objects[key]
	s.mu.Unlock()
	if !ok {
		return 0, false, nil
	}
	return len(v.data), true, nil
}

// Delete removes key from the object store.
func (s *Store) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.objects, key)
	s.mu.Unlock()
	return nil
}

// DeletePrefix deletes all objects whose key starts with prefix and returns the count removed.
func (s *Store) DeletePrefix(prefix string) int {
	removed := 0
	s.mu.Lock()
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) {
			delete(s.objects, k)
			removed++
		}
	}
	s.mu.Unlock()
	return removed
}

// SweepExpired deletes objects older than ttl and returns the count removed.
func (s *Store) SweepExpired(ttl time.Duration) int {
	cutoff := time.Now().Add(-ttl)
	removed := 0
	s.mu.Lock()
	for k, obj := range s.objects {
		if !obj.createdAt.After(cutoff) {
			delete(s.objects, k)
			removed++
		}
	}
	s.mu.Unlock()
	return removed
}

// ObjectCount returns the current number of stored objects (for leak checks).
func (s *Store) ObjectCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.objects)
}

// DoorbellCount returns the current number of tracked doorbell channels (for leak checks).
func (s *Store) DoorbellCount() int {
	s.bellMu.Lock()
	defer s.bellMu.Unlock()
	return len(s.bells)
}

func (s *Store) doorbellChan(channelKey string) chan struct{} {
	s.bellMu.Lock()
	ch, ok := s.bells[channelKey]
	if !ok {
		ch = make(chan struct{}, 1)
		s.bells[channelKey] = ch
	}
	s.bellMu.Unlock()
	return ch
}

func (s *Store) deleteDoorbell(channelKey string) {
	s.bellMu.Lock()
	delete(s.bells, channelKey)
	s.bellMu.Unlock()
}

func (s *Store) deleteDoorbellIfEmpty(channelKey string) {
	s.bellMu.Lock()
	if ch, ok := s.bells[channelKey]; ok && len(ch) == 0 {
		delete(s.bells, channelKey)
	}
	s.bellMu.Unlock()
}

// Knock rings the doorbell for channelKey so waiting readers wake immediately
// without polling ListObjectsV2.
func (s *Store) Knock(channelKey string) {
	ch := s.doorbellChan(channelKey)
	select {
	case ch <- struct{}{}:
	default:
	}
}

// KnockNewLink notifies the Listener that a new link sidTag has written seq 0.
func (s *Store) KnockNewLink(sidTag string) {
	select {
	case s.acceptCh <- sidTag:
	default:
	}
}

func objectKey(sidTag, dir string, seq uint64) string {
	return fmt.Sprintf("s/%s/%s/%d", sidTag, dir, seq)
}

// Config configures a memblob Transport or Listener.
type Config struct {
	MaxBatchBytes  int
	CoalesceWindow time.Duration
	PollFallback   time.Duration
}

func (c Config) withDefaults() Config {
	if c.MaxBatchBytes <= 0 {
		c.MaxBatchBytes = DefaultMaxBatchBytes
	}
	if c.CoalesceWindow <= 0 {
		c.CoalesceWindow = DefaultCoalesceWindow
	}
	if c.PollFallback <= 0 {
		c.PollFallback = 50 * time.Millisecond
	}
	return c
}

// Transport dials carrier.Links backed by Store.
type Transport struct {
	store  *Store
	cfg    Config
	nextID atomic.Uint32
	closed atomic.Bool

	mu    sync.Mutex
	links map[uint32]*Link
}

// NewTransport creates a client-side memblob Transport over store.
func NewTransport(store *Store, cfg Config) *Transport {
	return &Transport{
		store: store,
		cfg:   cfg.withDefaults(),
		links: make(map[uint32]*Link),
	}
}

// DialLink allocates a deterministic link key space and returns a memblob Link.
func (t *Transport) DialLink(ctx context.Context, role carrier.Direction) (carrier.Link, error) {
	if t.closed.Load() {
		return nil, carrier.ErrTransportClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := t.nextID.Add(1)
	var tagBuf [16]byte
	if _, err := rand.Read(tagBuf[:]); err != nil {
		return nil, fmt.Errorf("memblob random tag: %w", err)
	}
	sidTag := hex.EncodeToString(tagBuf[:])

	link := newMemLink(t.store, id, sidTag, role, true, t.cfg)
	t.mu.Lock()
	if t.closed.Load() {
		t.mu.Unlock()
		_ = link.Close()
		return nil, carrier.ErrTransportClosed
	}
	t.links[id] = link
	t.mu.Unlock()
	return link, nil
}

// Close closes the transport and all links it created.
func (t *Transport) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	t.mu.Lock()
	all := make([]*Link, 0, len(t.links))
	for _, l := range t.links {
		all = append(all, l)
	}
	clear(t.links)
	t.mu.Unlock()
	for _, l := range all {
		_ = l.Close()
		t.store.DeletePrefix("s/" + l.sidTag + "/")
	}
	return nil
}

// Listener accepts incoming memblob Links announced via Store.KnockNewLink.
type Listener struct {
	store  *Store
	cfg    Config
	nextID atomic.Uint32
	closed atomic.Bool
	done   chan struct{}
}

// NewListener creates a server-side memblob Listener over store.
func NewListener(store *Store, cfg Config) *Listener {
	return &Listener{
		store: store,
		cfg:   cfg.withDefaults(),
		done:  make(chan struct{}),
	}
}

// AcceptLink blocks until a client announces a new link via doorbell knock.
func (l *Listener) AcceptLink(ctx context.Context) (carrier.Link, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-l.done:
			return nil, carrier.ErrListenerClosed
		case sidTag := <-l.store.acceptCh:
			id := l.nextID.Add(1)
			return newMemLink(l.store, id, sidTag, carrier.DirectionBidirectional, false, l.cfg), nil
		}
	}
}

// Close closes the listener.
func (l *Listener) Close() error {
	if l.closed.CompareAndSwap(false, true) {
		close(l.done)
	}
	return nil
}

// Link is one memblob-backed carrier.Link.
type Link struct {
	store    *Store
	id       uint32
	sidTag   string
	isClient bool
	caps     carrier.Capabilities
	pollWait time.Duration

	txDir string
	rxDir string

	txMu  sync.Mutex
	txSeq uint64

	rxMu  sync.Mutex
	rxSeq uint64

	closed atomic.Bool
	broken atomic.Bool
	ctx    context.Context
	cancel context.CancelFunc
	done   <-chan struct{}
}

func newMemLink(store *Store, id uint32, sidTag string, role carrier.Direction, isClient bool, cfg Config) *Link {
	txDir, rxDir := "c2s", "s2c"
	if !isClient {
		txDir, rxDir = "s2c", "c2s"
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Link{
		store:    store,
		id:       id,
		sidTag:   sidTag,
		isClient: isClient,
		caps: carrier.Capabilities{
			Direction:       role,
			MaxBatchBytes:   cfg.MaxBatchBytes,
			CoalesceWindow:  cfg.CoalesceWindow,
			NativeKeepalive: false,
			AsyncStorage:    true,
		},
		pollWait: cfg.PollFallback,
		txDir:    txDir,
		rxDir:    rxDir,
		ctx:      ctx,
		cancel:   cancel,
		done:     ctx.Done(),
	}
}

// ID returns the link identifier.
func (l *Link) ID() uint32 { return l.id }

// Capabilities returns the link capabilities.
func (l *Link) Capabilities() carrier.Capabilities { return l.caps }

// Break simulates an abrupt transport failure (fault injection for migration tests).
func (l *Link) Break() {
	l.broken.Store(true)
	_ = l.Close()
}

// SendBatch writes payload as the next sequential deterministic object and rings
// the peer's doorbell.
func (l *Link) SendBatch(ctx context.Context, payload []byte) error {
	if l.closed.Load() || l.broken.Load() {
		return carrier.ErrLinkClosed
	}
	if len(payload) > l.caps.MaxBatchBytes {
		return carrier.ErrBatchTooLarge
	}

	l.txMu.Lock()
	defer l.txMu.Unlock()
	if l.closed.Load() || l.broken.Load() {
		return carrier.ErrLinkClosed
	}

	seq := l.txSeq
	key := objectKey(l.sidTag, l.txDir, seq)
	sendCtx, cancel := context.WithCancel(ctx)
	stopWatch := context.AfterFunc(l.ctx, cancel)
	defer func() {
		stopWatch()
		cancel()
	}()
	if err := l.store.Put(sendCtx, key, payload); err != nil {
		if l.closed.Load() {
			return carrier.ErrLinkClosed
		}
		return err
	}
	l.txSeq++
	if l.isClient && seq == 0 {
		l.store.KnockNewLink(l.sidTag)
	}
	l.store.Knock(l.sidTag + "/" + l.txDir)
	return nil
}

// RecvBatch waits on the doorbell (with fallback Head polling) for the next
// sequential deterministic object, copies it into dst, and deletes the object.
func (l *Link) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if l.closed.Load() || l.broken.Load() {
		return 0, carrier.ErrLinkClosed
	}

	l.rxMu.Lock()
	defer l.rxMu.Unlock()

	key := objectKey(l.sidTag, l.rxDir, l.rxSeq)
	bell := l.store.doorbellChan(l.sidTag + "/" + l.rxDir)

	for {
		if l.closed.Load() || l.broken.Load() {
			return 0, carrier.ErrLinkClosed
		}
		recvCtx, cancel := context.WithCancel(ctx)
		stopWatch := context.AfterFunc(l.ctx, cancel)
		data, err := l.store.Get(recvCtx, key)
		stopWatch()
		cancel()

		if err == nil {
			if len(data) > len(dst) {
				return 0, fmt.Errorf("%w: need %d, got %d", carrier.ErrShortBuffer, len(data), len(dst))
			}
			n := copy(dst, data)
			_ = l.store.Delete(context.Background(), key)
			l.rxSeq++
			return n, nil
		}
		if !errors.Is(err, ErrNotFound) {
			if l.closed.Load() {
				return 0, carrier.ErrLinkClosed
			}
			return 0, err
		}

		timer := time.NewTimer(l.pollWait)
		select {
		case <-l.done:
			timer.Stop()
			return 0, carrier.ErrLinkClosed
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-bell:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Close closes the link, unblocks any pending SendBatch/RecvBatch calls,
// collects unread inbound objects addressed to this link, and removes doorbells.
func (l *Link) Close() error {
	if l.closed.CompareAndSwap(false, true) {
		l.cancel()
		l.store.DeletePrefix("s/" + l.sidTag + "/" + l.rxDir + "/")
		l.store.deleteDoorbell(l.sidTag + "/" + l.rxDir)
		l.store.deleteDoorbellIfEmpty(l.sidTag + "/" + l.txDir)
	}
	return nil
}

var (
	_ carrier.Link      = (*Link)(nil)
	_ carrier.Transport = (*Transport)(nil)
	_ carrier.Listener  = (*Listener)(nil)
)
