package xdrop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

// ClientConfig configures an XDrop ClientTransport.
type ClientConfig struct {
	Config
	Backend      StorageBackend
	ServerPubKey []byte
	PSK          []byte
}

// ClientTransport implements carrier.Transport over XDrop StorageBackend.
// It never issues LIST or DELETE requests.
type ClientTransport struct {
	cfg       normalizedConfig
	backend   StorageBackend
	serverPub [crypto.KeyLen]byte
	psk       [crypto.PSKLen]byte
	userTag   string

	nextID atomic.Uint32
	closed atomic.Bool

	mu    sync.Mutex
	links map[string]*Link
}

// NewClientTransport creates a client-side XDrop carrier transport.
func NewClientTransport(cfg ClientConfig) (*ClientTransport, error) {
	if cfg.Backend == nil {
		return nil, fmt.Errorf("%w: backend is required", ErrInvalidConfig)
	}
	if len(cfg.ServerPubKey) != crypto.KeyLen {
		return nil, fmt.Errorf("%w: server_pubkey len %d, want %d", ErrInvalidConfig, len(cfg.ServerPubKey), crypto.KeyLen)
	}
	if len(cfg.PSK) != crypto.PSKLen {
		return nil, fmt.Errorf("%w: psk len %d, want %d", ErrInvalidConfig, len(cfg.PSK), crypto.PSKLen)
	}
	nc, err := cfg.normalize()
	if err != nil {
		return nil, err
	}
	tr := &ClientTransport{
		cfg:     nc,
		backend: cfg.Backend,
		userTag: DeriveUserTag(cfg.PSK),
		links:   make(map[string]*Link),
	}
	copy(tr.serverPub[:], cfg.ServerPubKey)
	copy(tr.psk[:], cfg.PSK)
	return tr, nil
}

// DialLink allocates a new XDrop Link with a fresh 128-bit linkID.
// The initial ClientInit batch is piggybacked into the doorbell knock object
// so zero extra round-trips or PUTs are spent on link establishment.
func (t *ClientTransport) DialLink(ctx context.Context, role carrier.Direction) (carrier.Link, error) {
	if t.closed.Load() {
		return nil, carrier.ErrTransportClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := t.nextID.Add(1)
	if id == 0 {
		id = t.nextID.Add(1)
	}

	var rawID [linkIDBytes]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return nil, fmt.Errorf("xdrop link id: %w", err)
	}
	linkIDHex := hex.EncodeToString(rawID[:])

	kKey := knockKeyGet(t.cfg.Prefix, t.userTag)
	if t.cfg.DiscoveryMode == DiscoveryList {
		kKey = knockKeyList(t.cfg.Prefix, t.userTag, linkIDHex)
	}

	var pskCopy [crypto.PSKLen]byte
	t.mu.Lock()
	if t.closed.Load() {
		t.mu.Unlock()
		return nil, carrier.ErrTransportClosed
	}
	copy(pskCopy[:], t.psk[:])
	t.mu.Unlock()
	defer clear(pskCopy[:])

	lnk := newLink(linkParams{
		id:          id,
		role:        role,
		isClient:    true,
		backend:     t.backend,
		cfg:         t.cfg,
		userTag:     t.userTag,
		linkIDHex:   linkIDHex,
		linkIDBytes: rawID,
		knockKey:    kKey,
		serverPub:   t.serverPub[:],
		psk:         pskCopy[:],
		onClose: func(hexID string) {
			t.mu.Lock()
			delete(t.links, hexID)
			t.mu.Unlock()
		},
	})

	t.mu.Lock()
	if t.closed.Load() {
		t.mu.Unlock()
		_ = lnk.Close()
		return nil, carrier.ErrTransportClosed
	}
	t.links[linkIDHex] = lnk
	t.mu.Unlock()
	return lnk, nil
}

// Close closes all active client links and the underlying StorageBackend.
func (t *ClientTransport) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	t.mu.Lock()
	all := make([]*Link, 0, len(t.links))
	for _, lnk := range t.links {
		all = append(all, lnk)
	}
	clear(t.links)
	clear(t.psk[:])
	t.mu.Unlock()

	for _, lnk := range all {
		_ = lnk.Close()
	}
	return t.backend.Close()
}
