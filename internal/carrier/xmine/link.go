package xmine

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	// maxFrameBytes bounds the largest post-login AES-128-CTR framed message
	// accepted on the wire (256 KiB) to prevent OOM on corrupted streams.
	maxFrameBytes = 256 << 10
	// coalesceFrameBufSize holds a standard 16 KiB batch plus its 4-byte length prefix.
	coalesceFrameBufSize = 16400

	// Server-first post-gate CTR prologue constants:
	// magic(4) || padLen(2 BE) || randPad(96..288 B) => 102..294 B s2c.
	xminePrologueMinPad  = 96
	xminePrologueMaxPad  = 288
	xminePrologueTimeout = 5 * time.Second

	// Client first-frame (PQ ClientInit) chunking bounds to break up the ~2 KiB
	// post-login client burst into realistic Minecraft-sized TCP segments.
	firstSendMinChunk = 320
	firstSendMaxChunk = 640
	firstSendMinGapMs = 2
	firstSendMaxGapMs = 8
)

var (
	xminePrologueMagic = [4]byte{'X', 'M', 'P', 0x01}

	// ErrFrameTooLarge is returned when an incoming post-login frame length is
	// zero or exceeds maxFrameBytes.
	ErrFrameTooLarge = errors.New("xwall xmine: framed message exceeds limit")

	frameBufPool = sync.Pool{
		New: func() any { return new([coalesceFrameBufSize]byte) },
	}
	hdrBufPool = sync.Pool{
		New: func() any { return new([4]byte) },
	}
)

var (
	_ carrier.Link            = (*xmineLink)(nil)
	_ carrier.RTTProvider     = (*xmineLink)(nil)
	_ carrier.ClosingNotifier = (*xmineLink)(nil)
	_ carrier.ClosingAborter  = (*xmineLink)(nil)
)

// xmineLink is a bidirectional carrier.Link over a TCP connection obfuscated
// with post-login AES-128-CTR and length-prefixed uint32BE framing.
type xmineLink struct {
	id             uint32
	conn           net.Conn
	caps           carrier.Capabilities
	initialRTT     time.Duration
	chunkFirstSend bool

	wmu       sync.Mutex
	encStream cipher.Stream
	sendPacer *tokenPacer

	rmu       sync.Mutex
	decReader io.Reader

	sendFrames atomic.Uint64

	beginCloseOnce sync.Once
	beginCloseCh   chan struct{}
	closing        atomic.Bool

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func newXMineLink(
	id uint32,
	conn net.Conn,
	br *bufio.Reader,
	txKey, txIV, rxKey, rxIV []byte,
	initialRTT time.Duration,
	sendPacer *tokenPacer,
	chunkFirstSend bool,
) (*xmineLink, error) {
	txBlock, err := aes.NewCipher(txKey)
	if err != nil {
		return nil, fmt.Errorf("xwall xmine: tx aes: %w", err)
	}
	rxBlock, err := aes.NewCipher(rxKey)
	if err != nil {
		return nil, fmt.Errorf("xwall xmine: rx aes: %w", err)
	}
	var src io.Reader
	if br != nil && br.Buffered() > 0 {
		if br.Size() < 64<<10 {
			src = bufio.NewReaderSize(br, 64<<10)
		} else {
			src = br
		}
	} else {
		src = bufio.NewReaderSize(conn, 64<<10)
	}
	return &xmineLink{
		id:             id,
		conn:           conn,
		initialRTT:     initialRTT,
		chunkFirstSend: chunkFirstSend,
		caps: carrier.Capabilities{
			Direction:        carrier.DirectionBidirectional,
			MaxBatchBytes:    crypto.DefaultMaxBatchBytes,
			CoalesceWindow:   0,
			NativeKeepalive:  false,
			AsyncStorage:     false,
			BufferedDownlink: false,
		},
		encStream:    cipher.NewCTR(txBlock, txIV),
		decReader:    cipher.StreamReader{S: cipher.NewCTR(rxBlock, rxIV), R: src},
		sendPacer:    sendPacer,
		beginCloseCh: make(chan struct{}),
	}, nil
}

// sendServerPrologue writes the server-first encrypted CTR prologue
// (magic(4) || padLen(2) || randPad(96..288)) immediately after the covert gate
// succeeds, matching vanilla Minecraft's server-first post-encryption flow.
func (l *xmineLink) sendServerPrologue() error {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() || l.encStream == nil {
		return carrier.ErrLinkClosed
	}
	padLen := xminePrologueMinPad + randIntRange(xminePrologueMaxPad-xminePrologueMinPad+1)
	var buf [6 + xminePrologueMaxPad]byte
	total := 6 + padLen
	copy(buf[0:4], xminePrologueMagic[:])
	binary.BigEndian.PutUint16(buf[4:6], uint16(padLen)) // #nosec G115 -- bounded to [96, 288]
	if _, err := rand.Read(buf[6:total]); err != nil {
		return err
	}
	l.encStream.XORKeyStream(buf[:total], buf[:total])
	err := writeFull(l.conn, buf[:total])
	clear(buf[:total])
	return err
}

// readServerPrologue waits for and validates the server-first encrypted CTR
// prologue. A clean EOF or invalid magic/padLen (e.g. vanilla AES-CFB8 kick
// decrypted under the wrong CTR keystream) returns carrier.ErrPermanent +
// carrier.ErrAuthRejected so callers fail fast on wrong PSK or deleted users.
func (l *xmineLink) readServerPrologue(ctx context.Context) error {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	if l.closed.Load() || l.decReader == nil {
		return carrier.ErrLinkClosed
	}

	dl := time.Now().Add(xminePrologueTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = l.conn.SetReadDeadline(dl)
	defer func() { _ = l.conn.SetReadDeadline(time.Time{}) }()

	var hdr [6]byte
	if _, err := io.ReadFull(l.decReader, hdr[:]); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: %w: server closed connection after encryption response", carrier.ErrPermanent, carrier.ErrAuthRejected)
		}
		return err
	}
	if hdr[0] != xminePrologueMagic[0] || hdr[1] != xminePrologueMagic[1] ||
		hdr[2] != xminePrologueMagic[2] || hdr[3] != xminePrologueMagic[3] {
		return fmt.Errorf("%w: %w: server rejected xmine pre-auth gate", carrier.ErrPermanent, carrier.ErrAuthRejected)
	}
	padLen := int(binary.BigEndian.Uint16(hdr[4:6]))
	if padLen < xminePrologueMinPad || padLen > xminePrologueMaxPad {
		return fmt.Errorf("%w: %w: invalid server prologue length %d", carrier.ErrPermanent, carrier.ErrAuthRejected, padLen)
	}
	var pad [xminePrologueMaxPad]byte
	if _, err := io.ReadFull(l.decReader, pad[:padLen]); err != nil {
		clear(pad[:padLen])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: %w: truncated server prologue", carrier.ErrPermanent, carrier.ErrAuthRejected)
		}
		return err
	}
	clear(pad[:padLen])
	return nil
}

func (l *xmineLink) ID() uint32 {
	return l.id
}

func (l *xmineLink) Capabilities() carrier.Capabilities {
	return l.caps
}

func (l *xmineLink) InitialRTT() time.Duration {
	return l.initialRTT
}

// BeginClose wakes any blocked sendPacer so Session.Close can flush
// EnvelopeFlagSessionClose immediately.
func (l *xmineLink) BeginClose() {
	l.closing.Store(true)
	l.beginCloseOnce.Do(func() {
		close(l.beginCloseCh)
	})
}

// AbortClose immediately closes the underlying connection when the remote peer
// has already terminated the session.
func (l *xmineLink) AbortClose() {
	l.BeginClose()
	_ = l.Close()
}

func isBypassPacerPayload(payload []byte) bool {
	if len(payload) <= pacerBypassSmallBytes {
		return true
	}
	if len(payload) >= crypto.EnvelopeHeaderLen && payload[0] == crypto.EnvelopeTypeCloseNotify {
		return true
	}
	return false
}

func (l *xmineLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if len(payload) == 0 || len(payload) > maxFrameBytes || (l.caps.MaxBatchBytes > 0 && len(payload) > l.caps.MaxBatchBytes) {
		return carrier.ErrBatchTooLarge
	}

	frameNum := l.sendFrames.Add(1)
	if l.sendPacer != nil && frameNum > 2 && !l.closing.Load() && !isBypassPacerPayload(payload) {
		if err := l.sendPacer.Wait(ctx, l.beginCloseCh, len(payload)+4); err != nil {
			return err
		}
	}

	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() || l.encStream == nil {
		return carrier.ErrLinkClosed
	}

	if dl, hasDL := ctx.Deadline(); hasDL {
		_ = l.conn.SetWriteDeadline(dl)
		defer func() { _ = l.conn.SetWriteDeadline(time.Time{}) }()
	}

	buf := frameBufPool.Get().(*[coalesceFrameBufSize]byte)
	defer func() {
		clear(buf[:min(4+len(payload), len(buf))])
		frameBufPool.Put(buf)
	}()

	binary.BigEndian.PutUint32(buf[0:4], uint32(len(payload))) // #nosec G115 -- bounded by maxFrameBytes
	total := 4 + len(payload)
	if total <= len(buf) {
		copy(buf[4:total], payload)
		l.encStream.XORKeyStream(buf[:total], buf[:total])
		if l.chunkFirstSend && frameNum == 1 && total > firstSendMaxChunk {
			return l.writeChunked(ctx, buf[:total])
		}
		if err := writeFull(l.conn, buf[:total]); err != nil {
			if l.closed.Load() {
				return carrier.ErrLinkClosed
			}
			return err
		}
		return nil
	}

	// Fallback for frames larger than 16 KiB (if MaxBatchBytes is raised):
	// encrypt header then chunk payload through the pooled buffer.
	l.encStream.XORKeyStream(buf[:4], buf[:4])
	if err := writeFull(l.conn, buf[:4]); err != nil {
		if l.closed.Load() {
			return carrier.ErrLinkClosed
		}
		return err
	}
	rem := payload
	for len(rem) > 0 {
		n := len(rem)
		if n > len(buf) {
			n = len(buf)
		}
		l.encStream.XORKeyStream(buf[:n], rem[:n])
		if err := writeFull(l.conn, buf[:n]); err != nil {
			if l.closed.Load() {
				return carrier.ErrLinkClosed
			}
			return err
		}
		rem = rem[n:]
	}
	return nil
}

// writeChunked splits the first post-login client frame (PQ ClientInit) into
// 320..640 B TCP writes separated by 2..8 ms micro-pauses so passive observers
// see a natural post-login exchange instead of a monolithic >2 KiB client burst.
func (l *xmineLink) writeChunked(ctx context.Context, data []byte) error {
	for len(data) > 0 {
		chunk := firstSendMinChunk + randIntRange(firstSendMaxChunk-firstSendMinChunk+1)
		if chunk > len(data) {
			chunk = len(data)
		}
		if err := writeFull(l.conn, data[:chunk]); err != nil {
			if l.closed.Load() {
				return carrier.ErrLinkClosed
			}
			return err
		}
		data = data[chunk:]
		if len(data) > 0 {
			gap := time.Duration(firstSendMinGapMs+randIntRange(firstSendMaxGapMs-firstSendMinGapMs+1)) * time.Millisecond
			timer := time.NewTimer(gap)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-l.beginCloseCh:
				timer.Stop()
			case <-timer.C:
			}
		}
	}
	return nil
}

func (l *xmineLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}

	l.rmu.Lock()
	defer l.rmu.Unlock()
	if l.closed.Load() || l.decReader == nil {
		return 0, carrier.ErrLinkClosed
	}

	if dl, hasDL := ctx.Deadline(); hasDL {
		_ = l.conn.SetReadDeadline(dl)
		defer func() { _ = l.conn.SetReadDeadline(time.Time{}) }()
	}

	hdr := hdrBufPool.Get().(*[4]byte)
	defer func() {
		clear(hdr[:])
		hdrBufPool.Put(hdr)
	}()

	if _, err := io.ReadFull(l.decReader, hdr[:]); err != nil {
		if l.closed.Load() {
			return 0, carrier.ErrLinkClosed
		}
		return 0, err
	}
	msgLen := int(binary.BigEndian.Uint32(hdr[:]))
	if msgLen <= 0 || msgLen > maxFrameBytes {
		return 0, fmt.Errorf("%w: length %d", ErrFrameTooLarge, msgLen)
	}
	if msgLen > len(dst) {
		return 0, carrier.ErrShortBuffer
	}
	if _, err := io.ReadFull(l.decReader, dst[:msgLen]); err != nil {
		if l.closed.Load() {
			return 0, carrier.ErrLinkClosed
		}
		return 0, err
	}
	return msgLen, nil
}

func (l *xmineLink) Close() error {
	l.closeOnce.Do(func() {
		l.BeginClose()
		l.closed.Store(true)
		l.closeErr = l.conn.Close()

		// Release cipher state references once conn.Close has unblocked I/O.
		l.wmu.Lock()
		l.encStream = nil
		l.wmu.Unlock()

		l.rmu.Lock()
		l.decReader = nil
		l.rmu.Unlock()
	})
	return l.closeErr
}

// randIntRange returns a cryptographically random integer in [0, n).
func randIntRange(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n)) // #nosec G115 -- n > 1
}
