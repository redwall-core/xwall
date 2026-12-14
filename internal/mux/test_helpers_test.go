package mux

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

// pipeLink is an in-memory carrier.Link pair used by mux unit tests.
type pipeLink struct {
	id          uint32
	caps        carrier.Capabilities
	txCh        chan []byte
	rxCh        chan []byte
	localDone   chan struct{}
	remoteDone  chan struct{}
	localClosed atomic.Bool
	remoteClose atomic.Bool
	peer        *pipeLink
}

func newPipeLinkPair(id uint32, role carrier.Direction) (a, b *pipeLink) {
	chAB := make(chan []byte, 256)
	chBA := make(chan []byte, 256)
	a = &pipeLink{
		id:         id,
		caps:       carrier.Capabilities{Direction: role, MaxBatchBytes: crypto.DefaultMaxBatchBytes},
		txCh:       chAB,
		rxCh:       chBA,
		localDone:  make(chan struct{}),
		remoteDone: make(chan struct{}),
	}
	b = &pipeLink{
		id:         id,
		caps:       carrier.Capabilities{Direction: role, MaxBatchBytes: crypto.DefaultMaxBatchBytes},
		txCh:       chBA,
		rxCh:       chAB,
		localDone:  make(chan struct{}),
		remoteDone: make(chan struct{}),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (l *pipeLink) ID() uint32                         { return l.id }
func (l *pipeLink) Capabilities() carrier.Capabilities { return l.caps }

func (l *pipeLink) SendBatch(ctx context.Context, payload []byte) error {
	if l.localClosed.Load() || l.remoteClose.Load() {
		return carrier.ErrLinkClosed
	}
	cp := append([]byte(nil), payload...)
	select {
	case l.txCh <- cp:
		return nil
	case <-l.localDone:
		return carrier.ErrLinkClosed
	case <-l.remoteDone:
		return carrier.ErrLinkClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *pipeLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if l.localClosed.Load() {
		return 0, carrier.ErrLinkClosed
	}
	// Drain buffered peer frames before observing remote close (matches TCP/HTTP2 EOF).
	select {
	case msg := <-l.rxCh:
		if len(msg) > len(dst) {
			return 0, fmt.Errorf("%w: need %d, have %d", carrier.ErrShortBuffer, len(msg), len(dst))
		}
		return copy(dst, msg), nil
	default:
	}
	select {
	case msg := <-l.rxCh:
		if len(msg) > len(dst) {
			return 0, fmt.Errorf("%w: need %d, have %d", carrier.ErrShortBuffer, len(msg), len(dst))
		}
		return copy(dst, msg), nil
	case <-l.localDone:
		return 0, carrier.ErrLinkClosed
	case <-l.remoteDone:
		select {
		case msg := <-l.rxCh:
			if len(msg) > len(dst) {
				return 0, fmt.Errorf("%w: need %d, have %d", carrier.ErrShortBuffer, len(msg), len(dst))
			}
			return copy(dst, msg), nil
		default:
			return 0, carrier.ErrLinkClosed
		}
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (l *pipeLink) Close() error {
	if l.localClosed.CompareAndSwap(false, true) {
		close(l.localDone)
		if l.peer != nil {
			l.peer.closeRemote()
		}
	}
	return nil
}

func (l *pipeLink) closeRemote() {
	if l.remoteClose.CompareAndSwap(false, true) {
		close(l.remoteDone)
	}
}

//nolint:unparam // cipherSuite kept for multi-cipher test flexibility
func testCryptoPair(t testingT, cipherSuite uint16) (cliSealer *crypto.Sealer, cliOpener *crypto.Opener, srvSealer *crypto.Sealer, srvOpener *crypto.Opener) {
	t.Helper()
	var c2s, s2c [crypto.KeyLen]byte
	c2s[0] = 0x11
	s2c[0] = 0x22
	var err error
	if cliSealer, err = crypto.NewSealerWithCipher(c2s[:], cipherSuite); err != nil {
		t.Fatal(err)
	}
	if srvOpener, err = crypto.NewOpenerWithCipher(c2s[:], cipherSuite); err != nil {
		t.Fatal(err)
	}
	if srvSealer, err = crypto.NewSealerWithCipher(s2c[:], cipherSuite); err != nil {
		t.Fatal(err)
	}
	if cliOpener, err = crypto.NewOpenerWithCipher(s2c[:], cipherSuite); err != nil {
		t.Fatal(err)
	}
	return
}

type testingT interface {
	Helper()
	Fatal(args ...any)
}

var _ carrier.Link = (*pipeLink)(nil)
