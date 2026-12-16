package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
)

// Envelope wire constants for authenticated data-phase batches over any
// carrier.Link:
//
//	+----------+----------+-------------+--------------------------------------+
//	| Type(1B) | Flags(1B)| BodyLen(4B) | AEAD_Seal(FramesLen(4B)||Frames||Pad)|
//	+----------+----------+-------------+--------------------------------------+
//
// Header(6B) is authenticated as AEAD AAD.
const (
	// EnvelopeHeaderLen is the unencrypted envelope header size (Type + Flags + BodyLen).
	EnvelopeHeaderLen = 6
	// EnvelopeFramesLenLen is the 4-byte packed-frames length prefix inside plaintext.
	EnvelopeFramesLenLen = 4
	// EnvelopeTagLen is the 16-byte AEAD authentication tag size.
	EnvelopeTagLen = 16
	// EnvelopeOverhead is the total per-envelope byte overhead on the wire.
	EnvelopeOverhead = EnvelopeHeaderLen + EnvelopeFramesLenLen + EnvelopeTagLen // 26

	// EnvelopeTypeData carries packed inner mux frames.
	EnvelopeTypeData byte = 0x01
	// EnvelopeTypeCloseNotify signals clean link shutdown.
	EnvelopeTypeCloseNotify byte = 0x02

	// EnvelopeFlagSessionClose marks a close_notify envelope as a full session
	// teardown signal (client Session.Close) rather than a single-link drain.
	EnvelopeFlagSessionClose byte = 0x01

	// DefaultMaxBatchBytes is the standard 16 KiB carrier batch ceiling (HTTP/2).
	DefaultMaxBatchBytes = 16384
	// DefaultMaxFramesPerEnvelope is the largest packed-frames blob fitting inside
	// a DefaultMaxBatchBytes envelope (16384 - 26 = 16358).
	DefaultMaxFramesPerEnvelope = DefaultMaxBatchBytes - EnvelopeOverhead
)

var (
	// ErrShortEnvelopeBuf is returned when a caller buffer cannot hold the envelope.
	ErrShortEnvelopeBuf = errors.New("xwall crypto: short envelope buffer")
	// ErrInvalidEnvelope is returned when an envelope fails structural validation.
	ErrInvalidEnvelope = errors.New("xwall crypto: invalid envelope")
)

var envelope16KPool = sync.Pool{
	New: func() any { return new([DefaultMaxBatchBytes]byte) },
}

// AcquireEnvelopeBuf returns a pooled 16 KiB envelope backing array.
func AcquireEnvelopeBuf() *[DefaultMaxBatchBytes]byte {
	return envelope16KPool.Get().(*[DefaultMaxBatchBytes]byte)
}

// ReleaseEnvelopeBuf returns a 16 KiB envelope backing array to the pool.
func ReleaseEnvelopeBuf(buf *[DefaultMaxBatchBytes]byte) {
	if buf != nil {
		envelope16KPool.Put(buf)
	}
}

// SealEnvelope encrypts frames into dst with zero heap allocations.
// dst must have len(dst) >= EnvelopeOverhead+len(frames). If maxBatchBytes > 0,
// the resulting envelope never exceeds min(len(dst), maxBatchBytes).
// frames is borrowed for the call only; the returned slice aliases dst.
func SealEnvelope(sealer *Sealer, frames []byte, earlyStream bool, maxBatchBytes int, dst []byte) ([]byte, error) {
	need := EnvelopeOverhead + len(frames)
	if len(dst) < need {
		return nil, fmt.Errorf("%w: need %d, have %d", ErrShortEnvelopeBuf, need, len(dst))
	}
	maxTotal := len(dst)
	if maxBatchBytes > 0 && maxBatchBytes < maxTotal {
		maxTotal = maxBatchBytes
	}
	if maxTotal < need {
		return nil, fmt.Errorf("%w: maxBatchBytes %d < need %d", ErrShortEnvelopeBuf, maxTotal, need)
	}
	maxFramesPlusPad := maxTotal - EnvelopeOverhead
	padLen := sealer.NextPadLen(len(frames), maxFramesPlusPad, earlyStream)
	ptLen := EnvelopeFramesLenLen + len(frames) + padLen
	bodyLen := ptLen + EnvelopeTagLen
	if int64(len(frames)) > int64(math.MaxUint32) || int64(bodyLen) > int64(math.MaxUint32) {
		return nil, fmt.Errorf("%w: envelope body length overflow", ErrInvalidEnvelope)
	}
	totalLen := EnvelopeHeaderLen + bodyLen

	out := dst[:totalLen]
	out[0] = EnvelopeTypeData
	out[1] = 0x00
	binary.BigEndian.PutUint32(out[2:6], uint32(bodyLen))      // #nosec G115 -- bounded by maxTotal
	binary.BigEndian.PutUint32(out[6:10], uint32(len(frames))) // #nosec G115 -- len(frames) bounded by maxBatchBytes <= 16 MiB
	copy(out[10:], frames)
	if padLen > 0 {
		clear(out[10+len(frames) : EnvelopeHeaderLen+ptLen])
	}
	if _, err := sealer.Seal(out[EnvelopeHeaderLen:EnvelopeHeaderLen], out[EnvelopeHeaderLen:EnvelopeHeaderLen+ptLen], out[:EnvelopeHeaderLen]); err != nil {
		return nil, err
	}
	return out, nil
}

// SealEnvelopeFlushPad seals a zero-frame data envelope padded to at least
// targetTotalBytes (clamped to min(len(dst), maxBatchBytes)) with zero heap
// allocations. It is used on CDN-buffered downlinks (such as packet-up GET) to
// push trailing interactive replies past intermediate proxy response buffers
// without altering the v2 wire format.
func SealEnvelopeFlushPad(sealer *Sealer, targetTotalBytes, maxBatchBytes int, dst []byte) ([]byte, error) {
	if len(dst) < EnvelopeOverhead {
		return nil, fmt.Errorf("%w: need %d, have %d", ErrShortEnvelopeBuf, EnvelopeOverhead, len(dst))
	}
	maxTotal := len(dst)
	if maxBatchBytes > 0 && maxBatchBytes < maxTotal {
		maxTotal = maxBatchBytes
	}
	if maxTotal < EnvelopeOverhead {
		return nil, fmt.Errorf("%w: maxBatchBytes %d < need %d", ErrShortEnvelopeBuf, maxTotal, EnvelopeOverhead)
	}
	totalLen := targetTotalBytes
	if totalLen < EnvelopeOverhead {
		totalLen = EnvelopeOverhead
	}
	if totalLen > maxTotal {
		totalLen = maxTotal
	}
	padLen := totalLen - EnvelopeOverhead
	ptLen := EnvelopeFramesLenLen + padLen
	bodyLen := ptLen + EnvelopeTagLen

	out := dst[:totalLen]
	out[0] = EnvelopeTypeData
	out[1] = 0x00
	binary.BigEndian.PutUint32(out[2:6], uint32(bodyLen)) // #nosec G115 -- bounded by maxTotal
	binary.BigEndian.PutUint32(out[6:10], 0)
	if padLen > 0 {
		clear(out[10 : EnvelopeHeaderLen+ptLen])
	}
	if _, err := sealer.Seal(out[EnvelopeHeaderLen:EnvelopeHeaderLen], out[EnvelopeHeaderLen:EnvelopeHeaderLen+ptLen], out[:EnvelopeHeaderLen]); err != nil {
		return nil, err
	}
	return out, nil
}

// SealEnvelopeCloseNotify seals a zero-frame close_notify envelope into dst
// without heap allocations. The returned slice aliases dst.
func SealEnvelopeCloseNotify(sealer *Sealer, dst []byte) ([]byte, error) {
	return sealCloseNotify(sealer, 0x00, dst)
}

// SealEnvelopeSessionClose seals a zero-frame close_notify envelope with
// EnvelopeFlagSessionClose into dst without heap allocations. The returned
// slice aliases dst.
func SealEnvelopeSessionClose(sealer *Sealer, dst []byte) ([]byte, error) {
	return sealCloseNotify(sealer, EnvelopeFlagSessionClose, dst)
}

func sealCloseNotify(sealer *Sealer, flags byte, dst []byte) ([]byte, error) {
	if len(dst) < EnvelopeOverhead {
		return nil, fmt.Errorf("%w: close_notify needs %d bytes", ErrShortEnvelopeBuf, EnvelopeOverhead)
	}
	const bodyLen = EnvelopeFramesLenLen + EnvelopeTagLen
	const totalLen = EnvelopeHeaderLen + bodyLen
	out := dst[:totalLen]
	out[0] = EnvelopeTypeCloseNotify
	out[1] = flags
	binary.BigEndian.PutUint32(out[2:6], bodyLen)
	binary.BigEndian.PutUint32(out[6:10], 0)
	if _, err := sealer.Seal(out[EnvelopeHeaderLen:EnvelopeHeaderLen], out[EnvelopeHeaderLen:EnvelopeHeaderLen+EnvelopeFramesLenLen], out[:EnvelopeHeaderLen]); err != nil {
		return nil, err
	}
	return out, nil
}

// IsSessionCloseEnvelope reports whether src begins with a close_notify header
// carrying EnvelopeFlagSessionClose. Callers must only trust the result after
// OpenEnvelope succeeds.
func IsSessionCloseEnvelope(src []byte) bool {
	return len(src) >= EnvelopeHeaderLen && src[0] == EnvelopeTypeCloseNotify && src[1] == EnvelopeFlagSessionClose
}

// OpenEnvelope authenticates and decrypts src into dst (which may alias src at
// offset 0 for in-place zero-allocation decryption). Returns the packed inner
// frames slice (aliased into dst), whether the envelope carried close_notify,
// and any validation or authentication error.
func OpenEnvelope(opener *Opener, src, dst []byte) (frames []byte, closeNotify bool, err error) {
	if len(src) < EnvelopeOverhead {
		return nil, false, fmt.Errorf("%w: short envelope (%d bytes)", ErrInvalidEnvelope, len(src))
	}
	typ := src[0]
	validFlags := src[1] == 0x00 || (typ == EnvelopeTypeCloseNotify && src[1] == EnvelopeFlagSessionClose)
	if (typ != EnvelopeTypeData && typ != EnvelopeTypeCloseNotify) || !validFlags {
		return nil, false, fmt.Errorf("%w: unexpected type/flags %02x/%02x", ErrInvalidEnvelope, typ, src[1])
	}
	bodyLen := binary.BigEndian.Uint32(src[2:6])
	if uint64(bodyLen) != uint64(len(src)-EnvelopeHeaderLen) { // #nosec G115 -- len(src) >= EnvelopeOverhead > EnvelopeHeaderLen
		return nil, false, fmt.Errorf("%w: body length %d != %d", ErrInvalidEnvelope, bodyLen, len(src)-EnvelopeHeaderLen)
	}
	if len(dst) < len(src) {
		return nil, false, fmt.Errorf("%w: dst %d < src %d", ErrShortEnvelopeBuf, len(dst), len(src))
	}
	plain, err := opener.Open(dst[EnvelopeHeaderLen:EnvelopeHeaderLen], src[EnvelopeHeaderLen:], src[:EnvelopeHeaderLen])
	if err != nil {
		return nil, false, err
	}
	if len(plain) < EnvelopeFramesLenLen {
		return nil, false, fmt.Errorf("%w: plaintext %d bytes", ErrInvalidEnvelope, len(plain))
	}
	framesLen := binary.BigEndian.Uint32(plain[0:4])
	if uint64(EnvelopeFramesLenLen)+uint64(framesLen) > uint64(len(plain)) {
		return nil, false, fmt.Errorf("%w: frames len %d exceeds plaintext %d", ErrInvalidEnvelope, framesLen, len(plain))
	}
	if typ == EnvelopeTypeCloseNotify {
		return plain[EnvelopeFramesLenLen : EnvelopeFramesLenLen+int(framesLen)], true, nil
	}
	return plain[EnvelopeFramesLenLen : EnvelopeFramesLenLen+int(framesLen)], false, nil
}
