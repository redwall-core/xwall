package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

type memXDropBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newMemXDropBackend() *memXDropBackend {
	return &memXDropBackend{objects: make(map[string][]byte)}
}

func (m *memXDropBackend) Put(_ context.Context, key string, body []byte) error {
	cp := make([]byte, len(body))
	copy(cp, body)
	m.mu.Lock()
	m.objects[key] = cp
	m.mu.Unlock()
	return nil
}

func (m *memXDropBackend) Get(_ context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	m.mu.Lock()
	b, ok := m.objects[key]
	m.mu.Unlock()
	if !ok {
		return nil, 0, false, nil
	}
	if maxBytes > 0 && int64(len(b)) > maxBytes {
		return nil, int64(len(b)), true, xdrop.ErrObjectTooLarge
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, int64(len(cp)), true, nil
}

func (m *memXDropBackend) List(_ context.Context, prefix string, maxKeys int) ([]xdrop.ObjectMeta, error) {
	m.mu.Lock()
	var keys []string
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]xdrop.ObjectMeta, 0, len(keys))
	for _, k := range keys {
		if maxKeys > 0 && len(out) >= maxKeys {
			break
		}
		out = append(out, xdrop.ObjectMeta{Key: k, Size: int64(len(m.objects[k]))})
	}
	m.mu.Unlock()
	return out, nil
}

func (m *memXDropBackend) DeleteBatch(_ context.Context, keys []string) error {
	m.mu.Lock()
	for _, k := range keys {
		delete(m.objects, k)
	}
	m.mu.Unlock()
	return nil
}

func (m *memXDropBackend) Close() error { return nil }

type dirOverrideLink struct {
	carrier.Link
	dir carrier.Direction
}

func (l *dirOverrideLink) Capabilities() carrier.Capabilities {
	caps := l.Link.Capabilities()
	caps.Direction = l.dir
	return caps
}

func TestServeXDropListenerRejectsInvalidPeerModeAndRole(t *testing.T) {
	t.Parallel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct {
		name       string
		dir        carrier.Direction
		mode       crypto.CarrierMode
		wantAttach bool
	}
	cases := []testCase{
		{
			name:       "WrongRole_DownlinkOnly",
			dir:        carrier.DirectionDownlinkOnly,
			mode:       crypto.CarrierBlobAsync,
			wantAttach: false,
		},
		{
			name:       "WrongMode_H2Stream",
			dir:        carrier.DirectionBidirectional,
			mode:       crypto.CarrierH2Stream,
			wantAttach: false,
		},
		{
			name:       "Valid_BlobAsync_Bidirectional",
			dir:        carrier.DirectionBidirectional,
			mode:       crypto.CarrierBlobAsync,
			wantAttach: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backend := newMemXDropBackend()
			cfg := xdrop.Config{
				Prefix:        "xdrop-test",
				SegmentBytes:  64 << 10,
				SendInterval:  5 * time.Millisecond,
				ActivePoll:    5 * time.Millisecond,
				SleepPoll:     30 * time.Millisecond,
				SessionTTL:    30 * time.Second,
				DiscoveryMode: xdrop.DiscoveryGet,
			}

			runCtx, cancel := context.WithCancel(context.Background())
			defer cancel()

			registry := mux.NewServerRegistry(runCtx, mux.ServerConfig{
				Accept: func(s *mux.Stream) { _ = s.Close() },
			})
			defer func() { _ = registry.Close() }()

			ln, err := xdrop.NewServerListener(xdrop.ServerConfig{
				Config:    cfg,
				Backend:   backend,
				ServerCtx: srvCtx,
			})
			if err != nil {
				t.Fatalf("NewServerListener: %v", err)
			}
			defer func() { _ = ln.Close() }()

			srvDone := make(chan error, 1)
			go func() {
				srvDone <- serveXDropListener(runCtx, ln, srvCtx, registry)
			}()
			defer func() {
				cancel()
				_ = ln.Close()
				if serr := <-srvDone; serr != nil {
					t.Errorf("serveXDropListener: %v", serr)
				}
			}()

			cli, err := xdrop.NewClientTransport(xdrop.ClientConfig{
				Config:       cfg,
				Backend:      backend,
				ServerPubKey: priv.PublicKey().Bytes(),
				PSK:          psk[:],
			})
			if err != nil {
				t.Fatalf("NewClientTransport: %v", err)
			}
			defer func() { _ = cli.Close() }()

			dialCtx, dialCancel := context.WithTimeout(runCtx, 5*time.Second)
			defer dialCancel()

			rawLink, err := cli.DialLink(dialCtx, carrier.DirectionBidirectional)
			if err != nil {
				t.Fatalf("DialLink: %v", err)
			}
			defer func() { _ = rawLink.Close() }()

			wrapped := &dirOverrideLink{Link: rawLink, dir: tc.dir}
			var sid [crypto.SessionIDLen]byte
			_, _ = rand.Read(sid[:])
			if _, _, _, herr := crypto.ClientHandshakeLink(dialCtx, wrapped, priv.PublicKey().Bytes(), psk[:], sid, tc.mode, crypto.CipherAES256GCM); herr != nil {
				t.Fatalf("ClientHandshakeLink: %v", herr)
			}

			// Allow server goroutine time to complete handshake and (optionally) AttachLink.
			deadline := time.Now().Add(400 * time.Millisecond)
			for time.Now().Before(deadline) {
				if registry.Stats().ActiveSessions > 0 {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}

			got := registry.Stats().ActiveSessions
			if tc.wantAttach && got != 1 {
				t.Fatalf("%s: ActiveSessions = %d, want 1", tc.name, got)
			}
			if !tc.wantAttach && got != 0 {
				t.Fatalf("%s: ActiveSessions = %d, want 0 (should be rejected before AttachLink)", tc.name, got)
			}
		})
	}
}
