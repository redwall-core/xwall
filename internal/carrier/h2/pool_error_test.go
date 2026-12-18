package h2

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// P2: Exercise ClientTransport pool error paths: failed dial/handshake,
// forceCloseConn, idle timer eviction, and reuse/replacement after GOAWAY.
func TestH2ConnPoolErrorPaths(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])

	t.Run("FailedDialHandshake", func(t *testing.T) {
		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   "127.0.0.1:1",
			ServerPubKey: priv.PublicKey().Bytes(),
			PSK:          psk[:],
			SNI:          "example.com",
			Path:         "/grpc",
			PlainHTTP2:   true,
			DialBase: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("synthetic dial failure")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		_, derr := tr.DialLink(context.Background(), carrier.DirectionBidirectional)
		if derr == nil {
			t.Fatal("expected dial error, got nil")
		}
	})

	t.Run("ForceCloseAndIdleEviction", func(t *testing.T) {
		var dialCount atomic.Int32
		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   "127.0.0.1:1",
			ServerPubKey: priv.PublicKey().Bytes(),
			PSK:          psk[:],
			SNI:          "example.com",
			Path:         "/grpc",
			H2Streams:    2,
			PlainHTTP2:   true,
			DialBase: func(context.Context, string, string) (net.Conn, error) {
				dialCount.Add(1)
				c, s := newLocalTCPPair(t)
				peer := newRawH2TestPeer(t, s)
				go func() {
					defer func() { _ = s.Close() }()
					if err := peer.acceptPreface(t); err != nil {
						return
					}
					for {
						if _, rerr := peer.framer.ReadFrame(); rerr != nil {
							return
						}
					}
				}()
				return c, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		p1, err := tr.acquireConn(context.Background(), tr.cfg.ServerAddr, tr.cfg.SNI, false, tr.certPin, 1)
		if err != nil {
			t.Fatalf("acquireConn 1: %v", err)
		}
		// Force-closing p1 must evict it and close its underlying chromeH2Conn.
		tr.forceCloseConn(p1)
		if !p1.cc.IsClosedOrClosing() {
			t.Fatal("expected p1 to be closed after forceCloseConn")
		}
		tr.releaseConn(p1, 1, false)

		// Next acquireConn must dial a fresh connection.
		p2, err := tr.acquireConn(context.Background(), tr.cfg.ServerAddr, tr.cfg.SNI, false, tr.certPin, 1)
		if err != nil {
			t.Fatalf("acquireConn 2: %v", err)
		}
		if p2 == p1 {
			t.Fatal("expected fresh pooledH2Conn after forceCloseConn")
		}
		// Release p2 cleanly so idle timer starts, then wait for idle eviction.
		tr.releaseConn(p2, 1, false)
		deadline := time.Now().Add(2 * time.Second)
		for !p2.cc.IsClosedOrClosing() {
			if time.Now().After(deadline) {
				t.Fatal("expected idle timer to evict and close p2")
			}
			time.Sleep(25 * time.Millisecond)
		}
		if dialCount.Load() < 2 {
			t.Fatalf("dialCount = %d, want >= 2", dialCount.Load())
		}
	})

	t.Run("ReuseAfterGoAwayDialsFreshConn", func(t *testing.T) {
		var dialCount atomic.Int32
		goAwaySent := make(chan struct{}, 1)

		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   "127.0.0.1:1",
			ServerPubKey: priv.PublicKey().Bytes(),
			PSK:          psk[:],
			SNI:          "example.com",
			Path:         "/grpc",
			H2Streams:    4,
			PlainHTTP2:   true,
			DialBase: func(context.Context, string, string) (net.Conn, error) {
				n := dialCount.Add(1)
				c, s := newLocalTCPPair(t)
				peer := newRawH2TestPeer(t, s)
				go func() {
					defer func() { _ = s.Close() }()
					if err := peer.acceptPreface(t); err != nil {
						return
					}
					if n == 1 {
						// Serve first stream, then send GOAWAY so conn 1 cannot take new requests.
						mh, rerr := peer.waitNextHeaders()
						if rerr != nil {
							return
						}
						_ = peer.writeHeaders(mh.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
						peer.wmu.Lock()
						_ = peer.framer.WriteGoAway(mh.StreamID, http2.ErrCodeNo, nil)
						_ = peer.bw.Flush()
						peer.wmu.Unlock()
						select {
						case goAwaySent <- struct{}{}:
						default:
						}
						for {
							if _, err := peer.framer.ReadFrame(); err != nil {
								return
							}
						}
					}
					mh, rerr := peer.waitNextHeaders()
					if rerr != nil {
						return
					}
					_ = peer.writeHeaders(mh.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
					// Keep server conn open draining frames until client closes so Windows
					// does not emit a TCP RST while unread SETTINGS ACK bytes are in flight.
					for {
						if _, err := peer.framer.ReadFrame(); err != nil {
							return
						}
					}
				}()
				return c, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		p1, err := tr.acquireConn(context.Background(), tr.cfg.ServerAddr, tr.cfg.SNI, false, tr.certPin, 1)
		if err != nil {
			t.Fatalf("acquireConn 1: %v", err)
		}
		req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/1", nil)
		resp1, err := p1.cc.RoundTrip(req1)
		if err != nil {
			t.Fatalf("RoundTrip 1: %v", err)
		}
		_ = resp1.Body.Close()

		<-goAwaySent
		deadline := time.Now().Add(2 * time.Second)
		for p1.canTakeNewRequest() {
			if time.Now().After(deadline) {
				t.Fatal("p1 still reports canTakeNewRequest after GOAWAY")
			}
			time.Sleep(10 * time.Millisecond)
		}
		tr.releaseConn(p1, 1, false)

		p2, err := tr.acquireConn(context.Background(), tr.cfg.ServerAddr, tr.cfg.SNI, false, tr.certPin, 1)
		if err != nil {
			t.Fatalf("acquireConn 2 after GOAWAY: %v", err)
		}
		defer tr.releaseConn(p2, 1, false)
		if p2 == p1 {
			t.Fatal("expected pool to replace GOAWAY conn with a fresh conn")
		}
		req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/2", nil)
		resp2, err := p2.cc.RoundTrip(req2)
		if err != nil {
			t.Fatalf("RoundTrip 2 on replacement conn: %v", err)
		}
		_ = resp2.Body.Close()
		if dialCount.Load() != 2 {
			t.Fatalf("dialCount = %d, want 2", dialCount.Load())
		}
	})
}
