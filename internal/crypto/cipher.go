package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	randv2 "math/rand/v2"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	// ErrNonceExhausted is returned when the uint64 record sequence number wraps
	// or the Sealer/Opener has been cleared.
	ErrNonceExhausted = errors.New("xwall crypto: record nonce space exhausted")
	// ErrRecordLimitReached is returned when the per-key safe record count
	// (e.g. 2^23 for AES-128-GCM) is exceeded, requiring clean link rotation.
	ErrRecordLimitReached = errors.New("xwall crypto: per-key record limit reached")
	// ErrOpenFailed is returned when envelope authentication fails; on an
	// authenticated link this MUST trigger link teardown and stream migration.
	ErrOpenFailed = errors.New("xwall crypto: envelope authentication failure")
)

const (
	// AES128KeyLen is the key size consumed by AES-128-GCM data-phase ciphers.
	AES128KeyLen = 16
	// MaxRecordsAES128GCM caps records encrypted under one AES-128-GCM key at 2^23.
	MaxRecordsAES128GCM uint64 = 1 << 23
	// MaxRecordsDefault caps records encrypted under 256-bit AEAD keys at 2^32.
	MaxRecordsDefault uint64 = 1 << 32
)

// Supported data-phase AEAD cipher suites.
const (
	// CipherAES128GCM is TLS_AES_128_GCM_SHA256 (0x1301, uses key[:16]).
	CipherAES128GCM uint16 = 0x1301
	// CipherAES256GCM is TLS_AES_256_GCM_SHA384 (0x1302, uses key[:32]).
	CipherAES256GCM uint16 = 0x1302
	// CipherChaCha20Poly1305 is TLS_CHACHA20_POLY1305_SHA256 (0x1303, uses key[:32]).
	CipherChaCha20Poly1305 uint16 = 0x1303
)

// ValidDataCipher reports whether cipherSuite is one of the three supported
// AEAD suites (0x1301, 0x1302, 0x1303).
func ValidDataCipher(cipherSuite uint16) bool {
	return cipherSuite == CipherAES128GCM ||
		cipherSuite == CipherAES256GCM ||
		cipherSuite == CipherChaCha20Poly1305
}

func maxRecordsForCipher(cipherSuite uint16) uint64 {
	if cipherSuite == CipherAES128GCM {
		return MaxRecordsAES128GCM
	}
	return MaxRecordsDefault
}

func newDataAEAD(key []byte, cipherSuite uint16) (cipher.AEAD, error) {
	switch cipherSuite {
	case CipherAES128GCM:
		blk, err := aes.NewCipher(key[:AES128KeyLen])
		if err != nil {
			return nil, fmt.Errorf("aes-128: %w", err)
		}
		aead, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, fmt.Errorf("aes-128-gcm: %w", err)
		}
		return aead, nil
	case CipherAES256GCM:
		blk, err := aes.NewCipher(key[:KeyLen])
		if err != nil {
			return nil, fmt.Errorf("aes-256: %w", err)
		}
		aead, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, fmt.Errorf("aes-256-gcm: %w", err)
		}
		return aead, nil
	case CipherChaCha20Poly1305:
		aead, err := chacha20poly1305.New(key[:KeyLen])
		if err != nil {
			return nil, fmt.Errorf("chacha20poly1305: %w", err)
		}
		return aead, nil
	default:
		return nil, fmt.Errorf("xwall crypto: unsupported data cipher 0x%04x", cipherSuite)
	}
}

const (
	earlyMinPadLen = 100
	earlyMaxPadLen = 1200
	steadyPadMask  = 0xFF // 0..255 bytes
)

// Sealer encrypts data-phase envelopes using the negotiated AEAD cipher suite
// (0x1301 AES-128-GCM, 0x1302 AES-256-GCM, or 0x1303 ChaCha20-Poly1305) and a
// monotonic uint64 sequence number as the implicit 12-byte nonce:
//
//	nonce = 0x00 0x00 0x00 0x00 || uint64_be(SeqNum)
//
// A Sealer is NOT safe for concurrent use: each direction of a carrier Link is
// owned by a single writer goroutine.
type Sealer struct {
	aead        cipher.AEAD
	cipherSuite uint16
	seq         atomic.Uint64
	maxRecords  atomic.Uint64
	rng         randv2.ChaCha8
	nonce       [NonceLen]byte
	cleared     bool
}

// NewSealer builds an envelope sealer from a 32-byte HKDF-derived data-phase
// key using AES-256-GCM (0x1302). The caller retains ownership of key.
func NewSealer(key []byte) (*Sealer, error) {
	return NewSealerWithCipher(key, CipherAES256GCM)
}

// NewSealerWithCipher builds an envelope sealer from a 32-byte HKDF-derived
// data-phase key for the specified AEAD cipher suite. The caller retains
// ownership of key.
func NewSealerWithCipher(key []byte, cipherSuite uint16) (*Sealer, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("xwall crypto: sealer key len %d, want %d", len(key), KeyLen)
	}
	aead, err := newDataAEAD(key, cipherSuite)
	if err != nil {
		return nil, fmt.Errorf("sealer %w", err)
	}
	var seed [32]byte
	if _, rerr := rand.Read(seed[:]); rerr != nil {
		return nil, fmt.Errorf("sealer prng seed: %w", rerr)
	}
	defer clear(seed[:])
	// Value-embedded ChaCha8 avoids a second heap allocation per Sealer and
	// keeps NextPadLen at 0 B/op with cryptographic unpredictability.
	s := &Sealer{
		aead:        aead,
		cipherSuite: cipherSuite,
		rng:         *randv2.NewChaCha8(seed),
	}
	s.seq.Store(1)
	s.maxRecords.Store(maxRecordsForCipher(cipherSuite))
	return s, nil
}

// ClearKeys scrubs mutable key/nonce state and marks the Sealer unusable.
func (s *Sealer) ClearKeys() {
	if s == nil {
		return
	}
	clear(s.nonce[:])
	s.rng.Seed([32]byte{})
	s.aead = nil
	s.seq.Store(0)
	s.maxRecords.Store(0)
	s.cleared = true
}

// SetMaxRecordsForTest overrides the per-key record limit; intended for tests.
func (s *Sealer) SetMaxRecordsForTest(limit uint64) {
	s.maxRecords.Store(limit)
}

// NextPadLen computes per-envelope zero-padding length using the sealer's
// zero-alloc ChaCha8 CSPRNG. When earlyStream is true (batches carrying the
// first 8 KiB of a logical stream), padding is drawn from [100, 1200] bytes to
// defeat TLS-in-TLS fingerprinting; otherwise steady-state padding is [0, 255]
// bytes, always clamped so framesLen + pad <= maxFramesPlusPad.
func (s *Sealer) NextPadLen(framesLen, maxFramesPlusPad int, earlyStream bool) int {
	avail := maxFramesPlusPad - framesLen
	if avail <= 0 || s.cleared {
		return 0
	}
	r := s.rng.Uint64()
	var pad int
	if earlyStream {
		pad = earlyMinPadLen + int(r%uint64(earlyMaxPadLen-earlyMinPadLen+1)) // #nosec G115 -- bounded <= 1200
	} else {
		pad = int(r & steadyPadMask) // #nosec G115 -- masked to [0, 255]
	}
	if pad > avail {
		pad = avail
	}
	return pad
}

// Seal appends the authenticated encryption of plaintext to dst and returns the
// extended slice without heap allocations when dst has capacity.
func (s *Sealer) Seal(dst, plaintext, aad []byte) ([]byte, error) {
	seq := s.seq.Load()
	if s.cleared || s.aead == nil || seq == 0 {
		return nil, ErrNonceExhausted
	}
	if lim := s.maxRecords.Load(); lim > 0 && seq >= lim {
		return nil, ErrRecordLimitReached
	}
	// Bytes 0..4 remain zero; only the big-endian sequence counter changes per envelope.
	binary.BigEndian.PutUint64(s.nonce[4:12], seq)
	s.seq.Store(seq + 1)
	return s.aead.Seal(dst, s.nonce[:], plaintext, aad), nil
}

// Seq returns the sequence number that will be used for the next envelope.
// Safe for concurrent read access from link rotation scanners.
func (s *Sealer) Seq() uint64 {
	if s == nil {
		return 0
	}
	return s.seq.Load()
}

// Limit returns the per-key safe record limit for the Sealer (0 if unlimited).
// Safe for concurrent read access from link rotation scanners.
func (s *Sealer) Limit() uint64 {
	if s == nil {
		return 0
	}
	return s.maxRecords.Load()
}

// Cipher returns the negotiated AEAD cipher suite ID (e.g. CipherAES128GCM).
func (s *Sealer) Cipher() uint16 {
	if s == nil {
		return 0
	}
	return s.cipherSuite
}

// Overhead returns the per-envelope AEAD authentication tag size in bytes.
func (s *Sealer) Overhead() int {
	if s.aead == nil {
		return 0
	}
	return s.aead.Overhead()
}

// Opener decrypts data-phase envelopes using the negotiated AEAD cipher suite,
// deriving the same implicit nonce sequence as the peer Sealer.
//
// An Opener is NOT safe for concurrent use: each direction of a carrier Link is
// owned by a single reader goroutine.
type Opener struct {
	aead       cipher.AEAD
	next       uint64
	maxRecords uint64
	nonce      [NonceLen]byte
	cleared    bool
}

// NewOpener builds an envelope opener from a 32-byte HKDF-derived data-phase
// key using AES-256-GCM (0x1302). The caller retains ownership of key.
func NewOpener(key []byte) (*Opener, error) {
	return NewOpenerWithCipher(key, CipherAES256GCM)
}

// NewOpenerWithCipher builds an envelope opener from a 32-byte HKDF-derived
// data-phase key for the specified AEAD cipher suite. The caller retains
// ownership of key.
func NewOpenerWithCipher(key []byte, cipherSuite uint16) (*Opener, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("xwall crypto: opener key len %d, want %d", len(key), KeyLen)
	}
	aead, err := newDataAEAD(key, cipherSuite)
	if err != nil {
		return nil, fmt.Errorf("opener %w", err)
	}
	return &Opener{
		aead:       aead,
		next:       1,
		maxRecords: maxRecordsForCipher(cipherSuite),
	}, nil
}

// ClearKeys scrubs mutable key/nonce state and marks the Opener unusable.
func (o *Opener) ClearKeys() {
	if o == nil {
		return
	}
	clear(o.nonce[:])
	o.aead = nil
	o.next = 0
	o.maxRecords = 0
	o.cleared = true
}

// SetMaxRecordsForTest overrides the per-key record limit; intended for tests.
func (o *Opener) SetMaxRecordsForTest(limit uint64) {
	o.maxRecords = limit
}

// Open authenticates and decrypts ciphertext, appending the plaintext to dst
// without heap allocations when dst has capacity.
func (o *Opener) Open(dst, ciphertext, aad []byte) ([]byte, error) {
	if o.cleared || o.aead == nil || o.next == 0 {
		return nil, ErrNonceExhausted
	}
	if o.maxRecords > 0 && o.next >= o.maxRecords {
		return nil, ErrRecordLimitReached
	}
	binary.BigEndian.PutUint64(o.nonce[4:12], o.next)
	plain, err := o.aead.Open(dst, o.nonce[:], ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOpenFailed, err)
	}
	o.next++
	return plain, nil
}

// Next returns the sequence number expected for the next envelope.
func (o *Opener) Next() uint64 {
	return o.next
}
