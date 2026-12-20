package h2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

const (
	// maxCarrierMessageBytes caps a single length-prefixed HTTP/2 message to
	// guard against malformed or adversarial length headers (64 KiB).
	maxCarrierMessageBytes = 64 << 10
	// h2MaxReadFrameSize matches the RFC 9113 / Chrome default
	// SETTINGS_MAX_FRAME_SIZE (16 KiB).
	h2MaxReadFrameSize = 16384
	// h2MaxDataPayloadBytes is the exact HTTP/2 DATA payload length (16375 B)
	// such that 9 B H2 frame header + 16375 B DATA = 16384 B TLS 1.3 plaintext
	// -> 16401 B TLS 1.3 ciphertext record, matching Chromium.
	h2MaxDataPayloadBytes = h2MaxReadFrameSize - 9
	// defaultH2StreamMaxBatch caps stream-mode batches (5 B gRPC header) so
	// each full bulk batch emits exactly one 16375 B DATA frame (16401 B TLS).
	defaultH2StreamMaxBatch = h2MaxDataPayloadBytes - 5
	// defaultH2SplitMaxBatch caps split / packet-up batches (4 B length header)
	// so each full bulk batch emits exactly one 16375 B DATA frame (16401 B TLS).
	defaultH2SplitMaxBatch = h2MaxDataPayloadBytes - 4
	// h2MaxWriteChunkBytes caps each HTTP/2 request-body Read chunk so every
	// emitted DATA frame (9 B header + 16375 B payload) fits inside one exact
	// 16384-byte TLS 1.3 plaintext record without split-tail fragmentation.
	h2MaxWriteChunkBytes = h2MaxDataPayloadBytes
	// h2ReadBufSize sizes the buffered HTTP/2 body reader (>= 32 KiB) so
	// length-prefix reads do not issue separate small Reads.
	h2ReadBufSize = 64 << 10
	// coalesceFrameBufSize holds a standard 16 KiB batch plus its 5-byte header.
	coalesceFrameBufSize = 16400
)

// cappedChunkReader reads from a fixed byte slice while capping each Read call
// to maxChunk bytes so x/net/http2 emits DATA frames that fit inside a single
// 16 KiB TLS 1.3 record without split-tail fragmentation.
type cappedChunkReader struct {
	data     []byte
	off      int
	maxChunk int
	owner    *packetUpBuf
	closed   atomic.Bool
}

func (r *cappedChunkReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := len(r.data) - r.off
	if len(p) < n {
		n = len(p)
	}
	if r.maxChunk > 0 && n > r.maxChunk {
		n = r.maxChunk
	}
	copy(p[:n], r.data[r.off:r.off+n])
	r.off += n
	if r.off >= len(r.data) {
		return n, io.EOF
	}
	return n, nil
}

func (r *cappedChunkReader) Close() error {
	if r.owner != nil && !r.closed.Swap(true) {
		r.owner.release()
	}
	return nil
}

func (r *cappedChunkReader) finiteBytes() []byte {
	if r.off >= len(r.data) {
		return nil
	}
	b := r.data[r.off:]
	r.off = len(r.data)
	return b
}

// packetUpBuf wraps a pooled packet-up POST chunk buffer with an atomic
// reference count so the buffer is returned to packetUpChunkBufPool only after
// both postWorker and any background chromeH2Conn.writeRequestBody goroutine
// have finished referencing it (e.g. on an early HTTP/2 204/200 response).
type packetUpBuf struct {
	buf    []byte
	refs   atomic.Int32
	pooled bool
}

func (pb *packetUpBuf) retain() {
	if pb != nil {
		pb.refs.Add(1)
	}
}

func (pb *packetUpBuf) release() {
	if pb == nil {
		return
	}
	if pb.refs.Add(-1) == 0 && pb.pooled && cap(pb.buf) == DefaultMaxEachPostBytes {
		pb.buf = pb.buf[:cap(pb.buf)]
		packetUpChunkBufPool.Put(pb)
	}
}

var (
	frameBufPool = sync.Pool{
		New: func() any { return new([coalesceFrameBufSize]byte) },
	}
	hdrBufPool = sync.Pool{
		New: func() any { return new([5]byte) },
	}
	packetUpChunkBufPool = sync.Pool{
		New: func() any {
			return &packetUpBuf{
				buf:    make([]byte, DefaultMaxEachPostBytes),
				pooled: true,
			}
		},
	}
)

func getPacketUpBuf(n int) (*packetUpBuf, []byte) {
	if n <= DefaultMaxEachPostBytes {
		pb := packetUpChunkBufPool.Get().(*packetUpBuf)
		pb.refs.Store(1)
		return pb, pb.buf[:n]
	}
	pb := &packetUpBuf{buf: make([]byte, n)}
	pb.refs.Store(1)
	return pb, pb.buf[:n]
}

func putPacketUpBuf(pb *packetUpBuf) {
	pb.release()
}

var (
	// ErrMessageTooLarge is returned when an incoming HTTP/2 framing header
	// exceeds maxCarrierMessageBytes or the caller destination buffer.
	ErrMessageTooLarge = errors.New("xwall h2: framed message exceeds buffer limit")
	// ErrInvalidFrame is returned when a gRPC frame uses an unexpected flag byte.
	ErrInvalidFrame = errors.New("xwall h2: invalid frame compression flag")
)

// writeMessage writes one length-prefixed batch to w and flushes if flusher is
// non-nil. When grpcPrefix is true it writes the 5-byte gRPC header
// (0x00 || uint32_be(len)); otherwise it writes the 4-byte uint32_be(len)
// header used in split mode. Payloads up to 16 KiB are assembled into a pooled
// buffer to emit a single HTTP/2 DATA frame without heap allocation.
func writeMessage(w io.Writer, flusher http.Flusher, grpcPrefix bool, payload []byte) error {
	if len(payload) > maxCarrierMessageBytes {
		return ErrMessageTooLarge
	}
	hdrLen := 4
	if grpcPrefix {
		hdrLen = 5
	}
	buf := frameBufPool.Get().(*[coalesceFrameBufSize]byte)
	defer frameBufPool.Put(buf)

	if grpcPrefix {
		buf[0] = 0x00
		binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload))) // #nosec G115 -- len(payload) <= maxCarrierMessageBytes
	} else {
		binary.BigEndian.PutUint32(buf[0:4], uint32(len(payload))) // #nosec G115 -- len(payload) <= maxCarrierMessageBytes
	}

	// Coalesce up to 16 KiB + header into one Write call so http2 sends a
	// single DATA frame rather than splitting header and body.
	if hdrLen+len(payload) <= len(buf) {
		copy(buf[hdrLen:hdrLen+len(payload)], payload)
		if err := writeFull(w, buf[:hdrLen+len(payload)]); err != nil {
			return err
		}
	} else {
		if err := writeFull(w, buf[:hdrLen]); err != nil {
			return err
		}
		if err := writeFull(w, payload); err != nil {
			return err
		}
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

// readMessage reads one length-prefixed batch from r into dst.
func readMessage(r io.Reader, grpcPrefix bool, dst []byte) (int, error) {
	hdrLen := 4
	if grpcPrefix {
		hdrLen = 5
	}
	hdr := hdrBufPool.Get().(*[5]byte)
	defer hdrBufPool.Put(hdr)

	if _, err := io.ReadFull(r, hdr[:hdrLen]); err != nil {
		return 0, err
	}
	var msgLen uint32
	if grpcPrefix {
		if hdr[0] != 0x00 {
			return 0, fmt.Errorf("%w: 0x%02x", ErrInvalidFrame, hdr[0])
		}
		msgLen = binary.BigEndian.Uint32(hdr[1:5])
	} else {
		msgLen = binary.BigEndian.Uint32(hdr[0:4])
	}
	if msgLen > maxCarrierMessageBytes {
		return 0, ErrMessageTooLarge
	}
	if int(msgLen) > len(dst) {
		if drained, derr := io.CopyN(io.Discard, r, int64(msgLen)); derr != nil {
			if errors.Is(derr, io.EOF) {
				return 0, fmt.Errorf("%w: drained %d/%d bytes", io.ErrUnexpectedEOF, drained, msgLen)
			}
			return 0, derr
		}
		return 0, fmt.Errorf("%w: need %d, have %d", carrier.ErrShortBuffer, msgLen, len(dst))
	}
	n := int(msgLen)
	if n == 0 {
		return 0, nil
	}
	if _, err := io.ReadFull(r, dst[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
