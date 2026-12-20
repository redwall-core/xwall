package mux

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	randv2 "math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	// initialRingSize is the starting per-stream ring capacity (16 KB).
	initialRingSize = 16384
	// initialStreamRingBytes accounts 16 KB TX ring + 16 KB RX ring + 2 KB
	// bitmap + 1 pre-reserved 32 KB rxFIFO forward-progress chunk = 67584 bytes.
	initialStreamRingBytes = 2*initialRingSize + initialRingSize/8 + rxChunkSize
	// StreamWindowSize is the maximum per-stream TX/RX window (4 MB).
	StreamWindowSize = 4194304
	// maxDataChunk is the default single-frame chunk size for 16 KB carriers.
	maxDataChunk = 16330
	// rxWindowLen bounds out-of-order reassembly ahead of rxOffset.
	rxWindowLen = StreamWindowSize
	// delayedAckMax is the maximum time contiguous bytes wait before ACK flush.
	delayedAckMax = 10 * time.Millisecond
	// asyncDelayedAckMax reduces PUT chatter on high-latency async storage links.
	asyncDelayedAckMax = 250 * time.Millisecond
	// rxFIFOCap bounds the contiguous application-facing delivery buffer.
	rxFIFOCap = StreamWindowSize
	// maxAckThreshold caps prompt STREAM_ACK trigger at 64 KB.
	maxAckThreshold = 65536
	// asyncMaxAckThreshold raises prompt STREAM_ACK trigger to 256 KB on
	// AsyncStorage carriers to avoid excessive small PUT requests during bulk DL.
	asyncMaxAckThreshold = 262144
	// rxChunkSize is the fixed pooled buffer size used by rxFIFO chunks.
	rxChunkSize = 32768
	// realtimeDataLen separates Lane 1 realtime TCP (< 512 B) from Lane 2 bulk.
	realtimeDataLen = 512
	// rxBulkStreamThreshold escalates any server-side receive stream to bulk
	// upload pacing once its cumulative received payload exceeds 4 KiB,
	// preventing small-frame (< 512 B) bypass of ServerConfig.MaxUploadMbps.
	rxBulkStreamThreshold = 4096
	// perStreamShapeBytes applies fragmenting and padding to the first 8 KiB
	// of every logical stream to prevent TLS-in-TLS fingerprinting.
	perStreamShapeBytes = 8192
	// resumeMinInterval rate-limits RESUME_STREAM and retransmission intervals.
	resumeMinInterval = 200 * time.Millisecond
	// maxStallRetransmitBytes caps live-link/stall retransmissions at 128 KiB.
	maxStallRetransmitBytes = 128 * 1024
	// realAckProgressMinBytes is the minimum ackedOffset delta required to
	// reset migration/stall zero-progress backoff counters.
	realAckProgressMinBytes = 65536
	// resetTombstoneTTL retains a zero-buffer tombstone after CloseReset.
	resetTombstoneTTL = 5 * time.Second
	// eofHalfCloseReapTTL caps FIN_WAIT2 waiting for peerEOF after TX drains.
	eofHalfCloseReapTTL = 5 * time.Second
	// closeFlushMaxWait caps total TX drain wait after full CloseLocal.
	closeFlushMaxWait = 10 * time.Second
	// closeAbsoluteMaxWait caps total lifetime after CloseLocal even under slow +1-byte ACKs.
	closeAbsoluteMaxWait = 60 * time.Second
)

// Stream lifecycle sentinel errors.
var (
	ErrStreamClosed  = errors.New("xwall mux: stream closed")
	ErrStreamReset   = errors.New("xwall mux: stream reset by peer")
	ErrSessionClosed = errors.New("xwall mux: session closed")
)

// CLOSE_STREAM wire reason codes.
const (
	CloseEOF    byte = 0x00
	CloseTarget byte = 0x01
	CloseReset  byte = 0x02
)

// Target is the parsed destination address of an OPEN_STREAM payload.
type Target struct {
	AddrType byte
	Host     string
	Port     uint16
}

func (t Target) String() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

// EncodeTarget serializes target into AddrType(1) || Addr || Port(2 BE).
func EncodeTarget(t Target) ([]byte, error) {
	switch t.AddrType {
	case 0x01:
		ip := net.ParseIP(t.Host).To4()
		if ip == nil {
			return nil, fmt.Errorf("xwall mux: invalid IPv4 target %q", t.Host)
		}
		out := make([]byte, 7)
		out[0] = 0x01
		copy(out[1:5], ip)
		binary.BigEndian.PutUint16(out[5:7], t.Port)
		return out, nil
	case 0x03:
		if len(t.Host) == 0 || len(t.Host) > 255 {
			return nil, fmt.Errorf("xwall mux: domain target length %d out of range", len(t.Host))
		}
		out := make([]byte, 1+1+len(t.Host)+2)
		out[0] = 0x03
		out[1] = byte(len(t.Host)) // #nosec G115 -- checked in [1,255]
		copy(out[2:], t.Host)
		binary.BigEndian.PutUint16(out[2+len(t.Host):], t.Port)
		return out, nil
	case 0x04:
		ip := net.ParseIP(t.Host)
		if ip == nil || ip.To4() != nil {
			return nil, fmt.Errorf("xwall mux: invalid IPv6 target %q", t.Host)
		}
		out := make([]byte, 19)
		out[0] = 0x04
		copy(out[1:17], ip.To16())
		binary.BigEndian.PutUint16(out[17:19], t.Port)
		return out, nil
	default:
		return nil, fmt.Errorf("xwall mux: unknown target address type 0x%02x", t.AddrType)
	}
}

// DecodeTarget parses the address prefix of an OPEN_STREAM payload.
func DecodeTarget(payload []byte) (Target, int, error) {
	var t Target
	if len(payload) < 5 {
		return t, 0, fmt.Errorf("xwall mux: open payload too short: %d", len(payload))
	}
	t.AddrType = payload[0]
	switch t.AddrType {
	case 0x01:
		if len(payload) < 7 {
			return t, 0, fmt.Errorf("xwall mux: ipv4 open payload too short: %d", len(payload))
		}
		t.Host = net.IP(payload[1:5]).String()
		t.Port = binary.BigEndian.Uint16(payload[5:7])
		return t, 7, nil
	case 0x03:
		dlen := int(payload[1])
		if dlen < 1 || len(payload) < 2+dlen+2 {
			return t, 0, fmt.Errorf("xwall mux: domain open payload malformed")
		}
		t.Host = string(payload[2 : 2+dlen])
		t.Port = binary.BigEndian.Uint16(payload[2+dlen:])
		return t, 2 + dlen + 2, nil
	case 0x04:
		if len(payload) < 19 {
			return t, 0, fmt.Errorf("xwall mux: ipv6 open payload too short: %d", len(payload))
		}
		ip := net.IP(payload[1:17])
		if ip.To4() != nil {
			return t, 0, fmt.Errorf("xwall mux: ipv4-mapped ipv6 target rejected")
		}
		t.Host = ip.String()
		t.Port = binary.BigEndian.Uint16(payload[17:19])
		return t, 19, nil
	default:
		return t, 0, fmt.Errorf("xwall mux: unknown target address type 0x%02x", t.AddrType)
	}
}

// Stream is one logical bidirectional byte stream multiplexed over carrier links.
type Stream struct {
	id   uint32
	sess *Session

	targetAddr []byte
	Target     Target

	mu sync.Mutex

	// ---- tx state ----
	txOffset            uint64
	ackedOffset         uint64
	txRing              []byte
	lastAckAdvance      time.Time
	lastStallProbe      time.Time
	lastStallRetransmit time.Time
	lastStallAcked      uint64
	stallZeroProgCount  int
	lastMigRetx         time.Time
	lastMigAcked        uint64
	migZeroProgCount    int
	needMigrationRetx   bool
	stallRetxPending    bool
	stallRetxTarget     uint64
	awaitingReplySince  int64 // monoNs when client tx sent and no RX/EOF observed yet
	lastRXActivityNs    int64 // monoNs of last client RX activity while !peerEOF

	// ---- rx state ----
	rxOffset           uint64
	rxRing             []byte
	rxBits             []byte
	rxRingBytes        int
	rxTruncated        bool
	rxTruncatedEnd     uint64
	lastTruncResumeAt  time.Time
	lastTruncResumeOff uint64
	truncZeroProgCount int
	rxFIFO             []rxChunk
	rxFIFOIdx          int
	rxFIFOHead         int
	rxFIFOSize         int
	firstRXReserved    bool
	rxBulk             bool
	lastAckSent        uint64
	pendingAckOffset   uint64
	ackQueued          atomic.Bool
	firstUnacked       time.Time
	hasUnacked         bool

	// ---- lifecycle state ----
	established         bool
	peerEOF             bool
	peerHadCleanEOF     bool
	peerReset           bool
	peerCloseReason     byte
	writeClosed         bool
	localReadClosed     bool
	closeLocalAt        time.Time
	closeLastAck        uint64
	closeLastAckAt      time.Time
	eofDoneAt           time.Time
	closeSent           bool
	closeSentAt         time.Time
	closeReason         byte
	closeRetryNeeded    bool
	closeEOFRetryNeeded bool
	lastCloseRetx       time.Time
	lastResumeAt        time.Time
	resetReapAt         time.Time

	pinLink          uint32
	pinConn          *linkConn
	unpinnedNeedMig  bool
	pending          []qframe
	pendingDataBytes int64
	pendingCtrlBytes int64

	readNotify     chan struct{}
	readDeadlineCh chan struct{}
	writeNotify    chan struct{}
	resetCh        chan struct{}
	resetClosed    bool

	readDeadline      time.Time
	readDeadlineNs    atomic.Int64
	writeDeadline     time.Time
	countedInRegistry bool
	regReleaseOnce    sync.Once
}

func (s *Stream) releaseRegistrySlot() {
	if s.countedInRegistry && s.sess != nil && s.sess.registry != nil {
		s.regReleaseOnce.Do(func() {
			s.sess.registry.releaseStreamSlot(s.sess.userStats)
		})
	}
}

type rxChunk struct {
	backing *[rxChunkSize]byte
	data    []byte
}

var rxChunkPool = sync.Pool{
	New: func() any { return new([rxChunkSize]byte) },
}

func acquireRXChunk() *[rxChunkSize]byte {
	return rxChunkPool.Get().(*[rxChunkSize]byte)
}

func releaseRXChunk(b *[rxChunkSize]byte) {
	if b != nil {
		rxChunkPool.Put(b)
	}
}

// Complete power-of-two ring and bitmap pools from 16 KiB to 4 MiB so
// intermediate max_memory_mb limits (e.g. 16 MiB -> 512 KiB, 64 MiB -> 2 MiB)
// stay pooled with zero GC churn.
var (
	ringPool16K  = sync.Pool{New: func() any { return new([16384]byte) }}
	ringPool32K  = sync.Pool{New: func() any { return new([32768]byte) }}
	ringPool64K  = sync.Pool{New: func() any { return new([65536]byte) }}
	ringPool128K = sync.Pool{New: func() any { return new([131072]byte) }}
	ringPool256K = sync.Pool{New: func() any { return new([262144]byte) }}
	ringPool512K = sync.Pool{New: func() any { return new([524288]byte) }}
	ringPool1M   = sync.Pool{New: func() any { return new([1048576]byte) }}
	ringPool2M   = sync.Pool{New: func() any { return new([2097152]byte) }}
	ringPool4M   = sync.Pool{New: func() any { return new([4194304]byte) }}

	bitsPool2K   = sync.Pool{New: func() any { return new([2048]byte) }}
	bitsPool4K   = sync.Pool{New: func() any { return new([4096]byte) }}
	bitsPool8K   = sync.Pool{New: func() any { return new([8192]byte) }}
	bitsPool16K  = sync.Pool{New: func() any { return new([16384]byte) }}
	bitsPool32K  = sync.Pool{New: func() any { return new([32768]byte) }}
	bitsPool64K  = sync.Pool{New: func() any { return new([65536]byte) }}
	bitsPool128K = sync.Pool{New: func() any { return new([131072]byte) }}
	bitsPool256K = sync.Pool{New: func() any { return new([262144]byte) }}
	bitsPool512K = sync.Pool{New: func() any { return new([524288]byte) }}
)

func acquireRing(capBytes int) []byte {
	switch capBytes {
	case 16384:
		return ringPool16K.Get().(*[16384]byte)[:]
	case 32768:
		return ringPool32K.Get().(*[32768]byte)[:]
	case 65536:
		return ringPool64K.Get().(*[65536]byte)[:]
	case 131072:
		return ringPool128K.Get().(*[131072]byte)[:]
	case 262144:
		return ringPool256K.Get().(*[262144]byte)[:]
	case 524288:
		return ringPool512K.Get().(*[524288]byte)[:]
	case 1048576:
		return ringPool1M.Get().(*[1048576]byte)[:]
	case 2097152:
		return ringPool2M.Get().(*[2097152]byte)[:]
	case 4194304:
		return ringPool4M.Get().(*[4194304]byte)[:]
	default:
		return make([]byte, capBytes)
	}
}

func releaseRing(b []byte) {
	switch cap(b) {
	case 16384:
		ringPool16K.Put((*[16384]byte)(b[:16384]))
	case 32768:
		ringPool32K.Put((*[32768]byte)(b[:32768]))
	case 65536:
		ringPool64K.Put((*[65536]byte)(b[:65536]))
	case 131072:
		ringPool128K.Put((*[131072]byte)(b[:131072]))
	case 262144:
		ringPool256K.Put((*[262144]byte)(b[:262144]))
	case 524288:
		ringPool512K.Put((*[524288]byte)(b[:524288]))
	case 1048576:
		ringPool1M.Put((*[1048576]byte)(b[:1048576]))
	case 2097152:
		ringPool2M.Put((*[2097152]byte)(b[:2097152]))
	case 4194304:
		ringPool4M.Put((*[4194304]byte)(b[:4194304]))
	}
}

func acquireBits(ringCap int) []byte {
	switch ringCap {
	case 16384:
		return bitsPool2K.Get().(*[2048]byte)[:]
	case 32768:
		return bitsPool4K.Get().(*[4096]byte)[:]
	case 65536:
		return bitsPool8K.Get().(*[8192]byte)[:]
	case 131072:
		return bitsPool16K.Get().(*[16384]byte)[:]
	case 262144:
		return bitsPool32K.Get().(*[32768]byte)[:]
	case 524288:
		return bitsPool64K.Get().(*[65536]byte)[:]
	case 1048576:
		return bitsPool128K.Get().(*[131072]byte)[:]
	case 2097152:
		return bitsPool256K.Get().(*[262144]byte)[:]
	case 4194304:
		return bitsPool512K.Get().(*[524288]byte)[:]
	default:
		return make([]byte, ringCap/8)
	}
}

func releaseBits(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	switch cap(b) {
	case 2048:
		bitsPool2K.Put((*[2048]byte)(b[:2048]))
	case 4096:
		bitsPool4K.Put((*[4096]byte)(b[:4096]))
	case 8192:
		bitsPool8K.Put((*[8192]byte)(b[:8192]))
	case 16384:
		bitsPool16K.Put((*[16384]byte)(b[:16384]))
	case 32768:
		bitsPool32K.Put((*[32768]byte)(b[:32768]))
	case 65536:
		bitsPool64K.Put((*[65536]byte)(b[:65536]))
	case 131072:
		bitsPool128K.Put((*[131072]byte)(b[:131072]))
	case 262144:
		bitsPool256K.Put((*[262144]byte)(b[:262144]))
	case 524288:
		bitsPool512K.Put((*[524288]byte)(b[:524288]))
	}
}

func newStream(sess *Session, id uint32, target Target, targetAddr []byte) *Stream {
	return newStreamPreReserved(sess, id, target, targetAddr, false)
}

func newStreamPreReserved(sess *Session, id uint32, target Target, targetAddr []byte, preReserved bool) *Stream {
	s := &Stream{
		id:              id,
		sess:            sess,
		Target:          target,
		txRing:          acquireRing(initialRingSize),
		rxRing:          acquireRing(initialRingSize),
		rxBits:          acquireBits(initialRingSize),
		firstRXReserved: true,
		readNotify:      make(chan struct{}, 1),
		readDeadlineCh:  make(chan struct{}, 1),
		writeNotify:     make(chan struct{}, 1),
		resetCh:         make(chan struct{}),
	}
	if sess != nil && !preReserved {
		sess.addRingBytes(int64(len(s.txRing) + len(s.rxRing) + len(s.rxBits) + rxChunkSize))
	}
	if targetAddr != nil {
		s.targetAddr = append([]byte(nil), targetAddr...)
	}
	return s
}

func (s *Stream) clearRXFIFOLocked() {
	var extraChunks int
	for i := s.rxFIFOIdx; i < len(s.rxFIFO); i++ {
		if s.rxFIFO[i].backing != nil {
			releaseRXChunk(s.rxFIFO[i].backing)
			extraChunks++
		}
		s.rxFIFO[i] = rxChunk{}
	}
	if extraChunks > 0 && s.sess != nil {
		// One chunk slot remains in firstRXReserved if rxFIFO wasn't already empty.
		if !s.firstRXReserved {
			extraChunks--
			s.firstRXReserved = true
		}
		if extraChunks > 0 {
			s.sess.addRingBytes(-int64(extraChunks) * rxChunkSize)
		}
	}
	s.rxFIFO = s.rxFIFO[:0]
	s.rxFIFOIdx = 0
	s.rxFIFOHead = 0
	s.rxFIFOSize = 0
}

func (s *Stream) clearPendingLocked() {
	for i := range s.pending {
		if s.pending[i].udpBuf != nil {
			releaseUDPBuf(s.pending[i].udpBuf)
		}
		if s.pending[i].typ == frameStreamAck {
			s.ackQueued.Store(false)
		}
		s.pending[i] = qframe{}
	}
	s.pending = nil
	if s.pendingDataBytes > 0 && s.sess != nil {
		s.sess.addRingBytes(-s.pendingDataBytes)
	}
	if s.pendingCtrlBytes > 0 && s.sess != nil {
		s.sess.addControlRingBytes(-s.pendingCtrlBytes)
	}
	s.pendingDataBytes = 0
	s.pendingCtrlBytes = 0
}

func (s *Stream) releaseResourcesLocked() {
	s.clearPendingLocked()
	s.clearRXFIFOLocked()
	s.rxFIFO = nil
	var released int64
	if s.firstRXReserved {
		released += rxChunkSize
		s.firstRXReserved = false
	}
	if s.txRing != nil {
		released += int64(len(s.txRing))
		releaseRing(s.txRing)
		s.txRing = nil
	}
	if s.rxRing != nil {
		released += int64(len(s.rxRing))
		releaseRing(s.rxRing)
		s.rxRing = nil
	}
	if s.rxBits != nil {
		released += int64(len(s.rxBits))
		releaseBits(s.rxBits)
		s.rxBits = nil
	}
	if released > 0 && s.sess != nil {
		s.sess.addRingBytes(-released)
	}
}

func (s *Stream) closeResetChLocked() {
	if s.resetCh != nil && !s.resetClosed {
		s.resetClosed = true
		close(s.resetCh)
	}
}

// ResetDone returns a channel closed when the stream receives a peer reset.
func (s *Stream) ResetDone() <-chan struct{} { return s.resetCh }

// ID returns the logical stream identifier.
func (s *Stream) ID() uint32 { return s.id }

// UserName returns the authenticated user name associated with the stream session.
func (s *Stream) UserName() string {
	if s.sess == nil {
		return ""
	}
	return s.sess.userName
}

// Context returns the parent session context, or context.Background() if detached.
func (s *Stream) Context() context.Context {
	if s.sess == nil || s.sess.ctx == nil {
		return context.Background()
	}
	return s.sess.ctx
}

// SessionDone returns a channel closed when the parent session terminates.
func (s *Stream) SessionDone() <-chan struct{} {
	if s.sess == nil {
		return nil
	}
	return s.sess.done
}

func (s *Stream) signalRead() {
	select {
	case s.readNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) signalWrite() {
	select {
	case s.writeNotify <- struct{}{}:
	default:
	}
}

// ---- ring helpers ----

func ringIdx(off uint64, capLen int) int {
	return int(off & uint64(capLen-1)) // #nosec G115 -- capLen is positive power of two
}

func ringWrite(ring []byte, off uint64, src []byte) {
	capLen := len(ring)
	start := ringIdx(off, capLen)
	n := len(src)
	if start+n <= capLen {
		copy(ring[start:start+n], src)
		return
	}
	first := capLen - start
	copy(ring[start:], src[:first])
	copy(ring[:n-first], src[first:])
}

func ringRead(ring []byte, off uint64, dst []byte) {
	capLen := len(ring)
	start := ringIdx(off, capLen)
	n := len(dst)
	if start+n <= capLen {
		copy(dst, ring[start:start+n])
		return
	}
	first := capLen - start
	copy(dst[:first], ring[start:])
	copy(dst[first:], ring[:n-first])
}

func nextRingCap(cur, want int) int {
	if cur <= 0 {
		cur = initialRingSize
	}
	for cur < want && cur < StreamWindowSize {
		switch {
		case cur < 131072:
			cur = 131072
		case cur < 524288:
			cur = 524288
		case cur < 1048576:
			cur = 1048576
		case cur < 2097152:
			cur = 2097152
		default:
			cur = StreamWindowSize
		}
	}
	if cur > StreamWindowSize {
		cur = StreamWindowSize
	}
	return cur
}

func (s *Stream) resizeTXLocked(want int) {
	oldCap := len(s.txRing)
	maxCap := StreamWindowSize
	if s.sess != nil {
		maxCap = s.sess.maxAllowedRingCap(oldCap)
	}
	if oldCap >= maxCap {
		return
	}
	if want > maxCap {
		want = maxCap
	}
	newCap := nextRingCap(oldCap, want)
	if newCap > maxCap {
		newCap = maxCap
	}
	if newCap <= oldCap {
		return
	}
	delta := int64(newCap - oldCap)
	if s.sess != nil && !s.sess.tryReserveResizeBytes(delta) {
		return
	}
	newRing := acquireRing(newCap)
	for off := s.ackedOffset; off < s.txOffset; {
		oldIdx := ringIdx(off, oldCap)
		newIdx := ringIdx(off, newCap)
		step := int(s.txOffset - off) // #nosec G115 -- bounded by oldCap
		if remOld := oldCap - oldIdx; step > remOld {
			step = remOld
		}
		if remNew := newCap - newIdx; step > remNew {
			step = remNew
		}
		copy(newRing[newIdx:newIdx+step], s.txRing[oldIdx:oldIdx+step])
		off += uint64(step) // #nosec G115 -- step >= 1
	}
	oldRing := s.txRing
	s.txRing = newRing
	releaseRing(oldRing)
}

func (s *Stream) resizeRXLocked(want int) {
	oldCap := len(s.rxRing)
	maxCap := StreamWindowSize
	if s.sess != nil {
		maxCap = s.sess.maxAllowedRingCap(oldCap)
	}
	if oldCap >= maxCap {
		return
	}
	if want > maxCap {
		want = maxCap
	}
	newCap := nextRingCap(oldCap, want)
	if newCap > maxCap {
		newCap = maxCap
	}
	if newCap <= oldCap {
		return
	}
	delta := int64((newCap - oldCap) + (newCap/8 - oldCap/8))
	if s.sess != nil && !s.sess.tryReserveResizeBytes(delta) {
		return
	}
	newRing := acquireRing(newCap)
	newBits := acquireBits(newCap)
	for rel := uint64(0); rel < uint64(oldCap); {
		if rel > ^uint64(0)-s.rxOffset {
			break
		}
		off := s.rxOffset + rel
		oldIdx := ringIdx(off, oldCap)
		b := s.rxBits[oldIdx>>3]
		if b == 0 {
			rel += uint64(8 - (oldIdx & 7)) // #nosec G115 -- 1..8
			continue
		}
		if b&(1<<(oldIdx&7)) != 0 {
			newIdx := ringIdx(off, newCap)
			newRing[newIdx] = s.rxRing[oldIdx]
			newBits[newIdx>>3] |= 1 << (newIdx & 7)
		}
		rel++
	}
	oldRing := s.rxRing
	oldBits := s.rxBits
	s.rxRing = newRing
	s.rxBits = newBits
	releaseRing(oldRing)
	releaseBits(oldBits)
}

func (s *Stream) ackThreshold() uint64 {
	t := uint64(16384)
	if s.rxOffset >= 65536 {
		if s.sess != nil && s.sess.isAsyncStorage() {
			t = asyncMaxAckThreshold
		} else {
			t = maxAckThreshold
			if len(s.rxRing) >= 512<<10 {
				adaptive := min(uint64(len(s.rxRing))/4, 128<<10) // #nosec G115 -- rxRing <= StreamWindowSize
				if adaptive > t {
					t = adaptive
				}
			}
		}
	}
	fifoCap := rxFIFOCap
	if s.sess != nil {
		fifoCap = s.sess.effectiveFIFOCap()
		if !s.sess.isClient && s.sess.uploadPacer != nil && s.rxBulk && fifoCap > uploadPacerBurstBytes {
			fifoCap = uploadPacerBurstBytes
		}
	}
	capLimit := uint64(fifoCap) / 4 // #nosec G115 -- fifoCap >= 16384
	if capLimit < 4096 {
		capLimit = 4096
	}
	if t > capLimit {
		t = capLimit
	}
	return t
}

func (s *Stream) rxBitTest(off uint64) bool {
	idx := ringIdx(off, len(s.rxRing))
	return s.rxBits[idx>>3]&(1<<(idx&7)) != 0
}

func (s *Stream) rxBitSetAndCountNew(off, n uint64) int {
	if n == 0 {
		return 0
	}
	capLen := len(s.rxRing)
	start := ringIdx(off, capLen)
	count := int(n) // #nosec G115 -- n <= len(rxRing)
	if start+count <= capLen {
		return setBitsContiguous(s.rxBits, start, start+count)
	}
	added := setBitsContiguous(s.rxBits, start, capLen)
	added += setBitsContiguous(s.rxBits, 0, start+count-capLen)
	return added
}

func (s *Stream) rxBitClearRange(off, n uint64) {
	if n == 0 {
		return
	}
	capLen := len(s.rxRing)
	start := ringIdx(off, capLen)
	count := int(n) // #nosec G115 -- n <= len(rxRing)
	if start+count <= capLen {
		clearBitsContiguous(s.rxBits, start, start+count)
		return
	}
	clearBitsContiguous(s.rxBits, start, capLen)
	clearBitsContiguous(s.rxBits, 0, start+count-capLen)
}

func setBitsContiguous(bitsSlice []byte, lo, hi int) int {
	if lo >= hi {
		return 0
	}
	firstByte := lo >> 3
	lastByte := (hi - 1) >> 3
	loMask := byte(0xFF << (lo & 7))
	hiMask := byte(0xFF >> (7 - ((hi - 1) & 7)))
	if firstByte == lastByte {
		m := loMask & hiMask
		cur := bitsSlice[firstByte]
		added := bits.OnesCount8(m &^ cur)
		bitsSlice[firstByte] = cur | m
		return added
	}
	curFirst := bitsSlice[firstByte]
	added := bits.OnesCount8(loMask &^ curFirst)
	bitsSlice[firstByte] = curFirst | loMask
	for i := firstByte + 1; i < lastByte; i++ {
		cur := bitsSlice[i]
		if cur != 0xFF {
			added += 8 - bits.OnesCount8(cur)
			bitsSlice[i] = 0xFF
		}
	}
	curLast := bitsSlice[lastByte]
	added += bits.OnesCount8(hiMask &^ curLast)
	bitsSlice[lastByte] = curLast | hiMask
	return added
}

func clearBitsContiguous(bits []byte, lo, hi int) {
	if lo >= hi {
		return
	}
	firstByte := lo >> 3
	lastByte := (hi - 1) >> 3
	loMask := byte(0xFF << (lo & 7))
	hiMask := byte(0xFF >> (7 - ((hi - 1) & 7)))
	if firstByte == lastByte {
		bits[firstByte] &^= loMask & hiMask
		return
	}
	bits[firstByte] &^= loMask
	if lastByte > firstByte+1 {
		clear(bits[firstByte+1 : lastByte])
	}
	bits[lastByte] &^= hiMask
}

func (s *Stream) allowRXResizeLocked(need, dataLen int) bool {
	cur := len(s.rxRing)
	if need <= cur {
		return true
	}
	if need <= 131072 {
		return dataLen >= 64 || need <= cur*2 || s.rxRingBytes >= 2048
	}
	if need <= 1048576 {
		return s.rxRingBytes >= 32768
	}
	return s.rxRingBytes >= 131072
}

// ---- application interface ----

func encodeDeadlineNs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	ns := t.UnixNano()
	if ns <= 0 {
		return 1
	}
	return ns
}

func (s *Stream) signalReadDeadline() {
	if s.readDeadlineCh == nil {
		return
	}
	select {
	case s.readDeadlineCh <- struct{}{}:
	default:
	}
}

// SetDeadline sets both the read and write deadlines on the stream.
func (s *Stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.readDeadlineNs.Store(encodeDeadlineNs(t))
	s.writeDeadline = t
	s.mu.Unlock()
	s.signalRead()
	s.signalReadDeadline()
	s.signalWrite()
	return nil
}

// SetReadDeadline sets the read deadline on the stream.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.readDeadlineNs.Store(encodeDeadlineNs(t))
	s.mu.Unlock()
	s.signalRead()
	s.signalReadDeadline()
	return nil
}

// SetWriteDeadline sets the write deadline on the stream.
// SetWriteDeadline sets the write deadline on the stream.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	s.mu.Unlock()
	s.signalWrite()
	return nil
}

func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		switch {
		case s.writeClosed:
			s.mu.Unlock()
			return 0, ErrStreamClosed
		case s.peerReset:
			s.mu.Unlock()
			return 0, ErrStreamReset
		case s.txRing == nil:
			s.mu.Unlock()
			return 0, ErrStreamClosed
		case !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline):
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		s.mu.Unlock()
		select {
		case <-s.sess.done:
			return 0, ErrSessionClosed
		default:
			return 0, nil
		}
	}
	written := 0
	for written < len(p) {
		s.mu.Lock()
		for {
			if s.writeClosed {
				s.mu.Unlock()
				return written, ErrStreamClosed
			}
			if s.peerReset {
				s.mu.Unlock()
				return written, ErrStreamReset
			}
			if s.txRing == nil {
				s.mu.Unlock()
				return written, ErrStreamClosed
			}
			if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
				s.mu.Unlock()
				return written, os.ErrDeadlineExceeded
			}
			inflight := int(s.txOffset - s.ackedOffset) // #nosec G115 -- <= StreamWindowSize
			curCap := len(s.txRing)
			remNeed := len(p) - written
			if curCap < StreamWindowSize && inflight+remNeed > curCap {
				want := inflight + remNeed
				if want > StreamWindowSize {
					want = StreamWindowSize
				}
				if want > curCap {
					s.resizeTXLocked(want)
					curCap = len(s.txRing)
				}
			}
			if inflight < curCap {
				break
			}
			dl := s.writeDeadline
			s.mu.Unlock()
			if !dl.IsZero() {
				rem := time.Until(dl)
				if rem <= 0 {
					return written, os.ErrDeadlineExceeded
				}
				timer := time.NewTimer(rem)
				select {
				case <-s.writeNotify:
					timer.Stop()
				case <-timer.C:
				case <-s.sess.done:
					timer.Stop()
					return written, ErrSessionClosed
				}
			} else {
				select {
				case <-s.writeNotify:
				case <-s.sess.done:
					return written, ErrSessionClosed
				}
			}
			s.mu.Lock()
		}

		inflight := s.txOffset - s.ackedOffset
		space := len(s.txRing) - int(inflight) // #nosec G115 -- inflight < len(txRing)
		chunk := len(p) - written
		if chunk > space {
			chunk = space
		}
		base := s.txOffset
		if s.txOffset == s.ackedOffset {
			s.lastAckAdvance = time.Now()
		}
		if s.sess != nil && s.sess.isClient && s.awaitingReplySince == 0 && !s.peerEOF {
			s.awaitingReplySince = monoNowNs()
		}
		ringWrite(s.txRing, base, p[written:written+chunk])
		s.txOffset += uint64(chunk)

		isBulkWrite := len(p) >= realtimeDataLen || inflight >= realtimeDataLen
		end := written + chunk
		pos := written
		var stackFrames [16]qframe
		frames := stackFrames[:0]
		for pos < end {
			curOff := base + uint64(pos-written)
			n := end - pos
			// Per-stream Anti-TLS-in-TLS shaping: fragment the first 8 KiB of
			// every logical stream into randomized 256..510 B chunks (< realtimeDataLen)
			// so all shaped chunks stay in Lane 1 without offset inversion.
			if curOff < perStreamShapeBytes && n >= realtimeDataLen && (s.sess == nil || !s.sess.isAsyncStorage()) {
				n = 256 + randv2.IntN(255)
				if n > end-pos {
					n = end - pos
				}
			} else if n > maxDataChunk {
				n = maxDataChunk
			}
			frames = append(frames, qframe{
				typ:       frameStreamData,
				streamID:  s.id,
				stream:    s,
				offset:    curOff,
				length:    n,
				forceBulk: isBulkWrite && curOff >= perStreamShapeBytes,
			})
			pos += n
		}
		written = end
		s.sess.enqueueStreamFramesLocked(s, frames)
		s.mu.Unlock()
	}
	return written, nil
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		if s.localReadClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if s.writeClosed && (s.closeReason == CloseReset || s.closeReason == CloseTarget) {
			s.mu.Unlock()
			return 0, ErrStreamClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if s.rxFIFOSize == 0 {
			if s.peerEOF {
				cleanEOF := s.peerHadCleanEOF
				reset := s.peerReset
				s.mu.Unlock()
				if cleanEOF {
					return 0, io.EOF
				}
				if reset {
					return 0, ErrStreamReset
				}
				return 0, io.EOF
			}
			s.mu.Unlock()
			select {
			case <-s.sess.done:
				return 0, ErrSessionClosed
			default:
				return 0, nil
			}
		}
		s.mu.Unlock()
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.localReadClosed {
			terminated := s.isTerminatedLocked()
			s.mu.Unlock()
			if terminated {
				s.sess.reapStream(s)
			}
			return 0, net.ErrClosed
		}
		if s.writeClosed && (s.closeReason == CloseReset || s.closeReason == CloseTarget) {
			terminated := s.isTerminatedLocked()
			s.mu.Unlock()
			if terminated {
				s.sess.reapStream(s)
			}
			return 0, ErrStreamClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if s.rxFIFOSize > 0 {
			head := &s.rxFIFO[s.rxFIFOIdx]
			n := copy(p, head.data[s.rxFIFOHead:])
			s.rxFIFOHead += n
			s.rxFIFOSize -= n
			if s.rxFIFOHead == len(head.data) {
				releaseRXChunk(head.backing)
				*head = rxChunk{}
				s.rxFIFOIdx++
				s.rxFIFOHead = 0
				if s.rxFIFOIdx == len(s.rxFIFO) {
					s.rxFIFO = s.rxFIFO[:0]
					s.rxFIFOIdx = 0
					s.firstRXReserved = true
				} else {
					if s.sess != nil {
						s.sess.addRingBytes(-rxChunkSize)
					}
					if s.rxFIFOIdx >= 64 && s.rxFIFOIdx*2 >= len(s.rxFIFO) {
						rem := copy(s.rxFIFO, s.rxFIFO[s.rxFIFOIdx:])
						clear(s.rxFIFO[rem:])
						s.rxFIFO = s.rxFIFO[:rem]
						s.rxFIFOIdx = 0
					}
				}
			}
			paceUpload := s.sess != nil && !s.sess.isClient && s.sess.uploadPacer != nil
			if paceUpload && !s.rxBulk && s.sess.uploadPacer.tryInteractive(n) {
				paceUpload = false
			}
			dl := s.readDeadline
			if !paceUpload {
				s.pumpRXLocked()
				rx, resumeTruncated := s.truncResumeLocked(time.Now())
				terminated := s.isTerminatedLocked()
				s.mu.Unlock()
				if resumeTruncated {
					s.enqueueResume(rx)
				}
				if terminated {
					s.sess.reapStream(s)
				}
				return n, nil
			}
			s.mu.Unlock()
			s.sess.uploadPacer.waitDynamic(s.sess.done, s.readDeadlineCh, &s.readDeadlineNs, dl, n)
			s.mu.Lock()
			s.pumpRXLocked()
			rx, resumeTruncated := s.truncResumeLocked(time.Now())
			terminated := s.isTerminatedLocked()
			s.mu.Unlock()
			if resumeTruncated {
				s.enqueueResume(rx)
			}
			if terminated {
				s.sess.reapStream(s)
			}
			return n, nil
		}
		if s.peerEOF {
			cleanEOF := s.peerHadCleanEOF
			reset := s.peerReset
			terminated := s.isTerminatedLocked()
			s.mu.Unlock()
			if terminated {
				s.sess.reapStream(s)
			}
			if cleanEOF {
				return 0, io.EOF
			}
			if reset {
				return 0, ErrStreamReset
			}
			return 0, io.EOF
		}
		dl := s.readDeadline
		rx, resumeTruncated := s.truncResumeLocked(time.Now())
		if s.rxTruncatedEnd > s.rxOffset && s.rxRingBytes == 0 {
			retryAt := s.lastTruncResumeAt.Add(s.truncRetryWaitLocked())
			if dl.IsZero() || retryAt.Before(dl) {
				dl = retryAt
			}
		}
		s.mu.Unlock()
		if resumeTruncated {
			s.enqueueResume(rx)
		}
		var sessionClosed bool
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				continue
			}
			timer := time.NewTimer(rem)
			select {
			case <-s.readNotify:
				timer.Stop()
			case <-timer.C:
			case <-s.sess.done:
				timer.Stop()
				sessionClosed = true
			}
		} else {
			select {
			case <-s.readNotify:
			case <-s.sess.done:
				sessionClosed = true
			}
		}
		if sessionClosed {
			s.mu.Lock()
			empty := s.rxFIFOSize == 0
			eof := s.peerEOF
			cleanEOF := s.peerHadCleanEOF
			reset := s.peerReset
			localReset := s.writeClosed && (s.closeReason == CloseReset || s.closeReason == CloseTarget)
			s.mu.Unlock()
			if localReset {
				return 0, ErrStreamClosed
			}
			if !empty {
				continue
			}
			if eof {
				if cleanEOF {
					return 0, io.EOF
				}
				if reset {
					return 0, ErrStreamReset
				}
				return 0, io.EOF
			}
			return 0, ErrSessionClosed
		}
	}
}

func (s *Stream) truncResumeLocked(now time.Time) (uint64, bool) {
	if s.rxTruncatedEnd <= s.rxOffset {
		s.rxTruncated = false
		s.rxTruncatedEnd = 0
		s.truncZeroProgCount = 0
		return 0, false
	}
	s.rxTruncated = true
	fifoCap := rxFIFOCap
	if s.sess != nil {
		fifoCap = s.sess.effectiveFIFOCap()
		if !s.sess.isClient && s.sess.uploadPacer != nil && s.rxBulk && fifoCap > uploadPacerBurstBytes {
			fifoCap = uploadPacerBurstBytes
		}
	}
	if s.rxRingBytes != 0 || s.rxFIFOSize > fifoCap/2 || s.peerEOF {
		return 0, false
	}
	if !s.lastTruncResumeAt.IsZero() && now.Sub(s.lastTruncResumeAt) < s.truncRetryWaitLocked() {
		return 0, false
	}
	if !s.lastTruncResumeAt.IsZero() && s.rxOffset <= s.lastTruncResumeOff {
		s.truncZeroProgCount++
		if s.truncZeroProgCount > 8 {
			s.rxTruncated = false
			s.rxTruncatedEnd = 0
			s.truncZeroProgCount = 0
			return 0, false
		}
	} else {
		s.truncZeroProgCount = 0
		s.lastTruncResumeOff = s.rxOffset
	}
	s.rxTruncated = false
	s.lastTruncResumeAt = now
	return s.rxOffset, true
}

func (s *Stream) truncRetryWaitLocked() time.Duration {
	if !s.lastTruncResumeAt.IsZero() && s.rxOffset <= s.lastTruncResumeOff {
		shift := min(s.truncZeroProgCount, 6)
		return min(20*time.Millisecond<<shift, 1280*time.Millisecond)
	}
	return 20 * time.Millisecond
}

// Close sends a clean CloseEOF half-close and closes the stream's write side.
func (s *Stream) Close() error {
	s.CloseWithReason(CloseEOF)
	return nil
}

// CloseWrite is an alias for Close to support net.Conn half-close semantics.
func (s *Stream) CloseWrite() error {
	return s.Close()
}

func (s *Stream) hasPendingCloseEOFLocked() bool {
	if s.closeEOFRetryNeeded || (s.closeRetryNeeded && s.closeReason == CloseEOF) {
		return true
	}
	for i := range s.pending {
		if s.pending[i].typ == frameCloseStream && s.pending[i].inlineLen > 0 && s.pending[i].inline[0] == CloseEOF {
			return true
		}
	}
	return false
}

// CloseLocal performs a full local close (both read and write sides), queuing
// CloseEOF once outbound data drains while discarding further incoming reads
// and arming bounded reap timers so uncooperative peers cannot leak streams.
func (s *Stream) CloseLocal() {
	s.mu.Lock()
	s.localReadClosed = true
	s.clearRXFIFOLocked()
	now := time.Now()
	if s.closeLocalAt.IsZero() {
		s.closeLocalAt = now
	}
	if s.closeLastAckAt.IsZero() {
		s.closeLastAck = s.ackedOffset
		s.closeLastAckAt = now
	}
	var sendNow bool
	if !s.writeClosed {
		s.writeClosed = true
		s.closeReason = CloseEOF
		sendNow = s.ackedOffset == s.txOffset || s.peerReset
		if sendNow {
			s.closeSent = true
			s.closeSentAt = now
		}
	}
	if !sendNow && s.writeClosed && s.closeSent && s.closeReason == CloseEOF &&
		s.ackedOffset == s.txOffset && !s.hasPendingCloseEOFLocked() && s.eofDoneAt.IsZero() {
		s.eofDoneAt = now
	}
	terminated := s.isTerminatedLocked()
	s.mu.Unlock()
	if sendNow {
		enqueued := s.enqueueClose(CloseEOF)
		s.mu.Lock()
		if !enqueued && s.closeReason == CloseEOF {
			s.closeSent = false
			s.closeEOFRetryNeeded = true
		}
		if s.localReadClosed && s.writeClosed && s.closeSent && s.closeReason == CloseEOF &&
			s.ackedOffset == s.txOffset && !s.hasPendingCloseEOFLocked() && s.eofDoneAt.IsZero() {
			s.eofDoneAt = time.Now()
		}
		terminated = s.isTerminatedLocked()
		s.mu.Unlock()
	}
	s.signalRead()
	s.signalWrite()
	if s.sess != nil {
		s.sess.wakeAck()
	}
	if terminated && s.sess != nil {
		s.sess.reapStream(s)
	}
}

// CloseWithReason terminates the outbound write side of the stream with reason.
func (s *Stream) CloseWithReason(reason byte) {
	s.mu.Lock()
	if s.writeClosed {
		if reason != CloseReset || s.closeReason == CloseReset {
			s.mu.Unlock()
			return
		}
	}
	s.writeClosed = true
	s.closeReason = reason
	sendNow := reason != CloseEOF || s.ackedOffset == s.txOffset || s.peerReset
	if sendNow {
		s.closeSent = true
		s.closeSentAt = time.Now()
	}
	if reason == CloseReset || reason == CloseTarget {
		s.closeEOFRetryNeeded = false
		s.releaseResourcesLocked()
		s.closeResetChLocked()
		if !s.peerEOF {
			s.resetReapAt = time.Now().Add(resetTombstoneTTL)
		}
	}
	terminated := s.isTerminatedLocked()
	s.mu.Unlock()
	if sendNow {
		if !s.enqueueClose(reason) {
			s.mu.Lock()
			if reason == CloseReset || reason == CloseTarget {
				if !s.peerEOF {
					s.closeRetryNeeded = true
				}
			} else if reason == CloseEOF && s.closeReason == CloseEOF {
				s.closeSent = false
				s.closeEOFRetryNeeded = true
			}
			terminated = s.isTerminatedLocked()
			s.mu.Unlock()
		}
	}
	s.signalWrite()
	if reason == CloseReset || reason == CloseTarget {
		s.signalRead()
		if !terminated && s.sess != nil {
			s.sess.wakeAck()
		}
	}
	if terminated {
		s.sess.reapStream(s)
	}
}

func (s *Stream) enqueueClose(reason byte) bool {
	if s.sess == nil {
		return false
	}
	var inline [16]byte
	inline[0] = reason
	return s.sess.enqueueStreamFrame(s, qframe{
		typ:       frameCloseStream,
		streamID:  s.id,
		inlineLen: 1,
		inline:    inline,
	})
}

func (s *Stream) isTerminatedLocked() bool {
	if s.closeRetryNeeded && (s.resetReapAt.IsZero() || time.Now().Before(s.resetReapAt)) {
		return false
	}
	if s.writeClosed && s.closeSent && (s.closeReason == CloseReset || s.closeReason == CloseTarget) {
		if s.peerEOF {
			return true
		}
		return !s.resetReapAt.IsZero() && !time.Now().Before(s.resetReapAt)
	}
	if !s.peerEOF || s.rxFIFOSize > 0 {
		return false
	}
	if s.peerReset {
		return true
	}
	if s.closeEOFRetryNeeded && s.closeReason == CloseEOF && !s.peerReset {
		return false
	}
	if !s.writeClosed || !s.closeSent {
		return false
	}
	if s.closeRetryNeeded {
		return false
	}
	if s.closeReason == CloseTarget {
		return true
	}
	if len(s.pending) > 0 {
		return false
	}
	return s.ackedOffset == s.txOffset
}

func (s *Stream) isTerminated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isTerminatedLocked()
}

// ---- sender-side frame events ----

func (s *Stream) onAck(acked uint64) bool {
	s.mu.Lock()
	if acked > s.txOffset {
		s.mu.Unlock()
		return false
	}
	s.established = true
	var sendClose bool
	var closeReason byte
	var advanced bool
	var contRetx bool
	var contRetxOff uint64
	prevAcked := s.ackedOffset
	if acked > s.ackedOffset {
		s.ackedOffset = acked
		now := time.Now()
		s.lastAckAdvance = now
		if s.localReadClosed && s.ackedOffset > prevAcked {
			s.closeLastAck = s.ackedOffset
			s.closeLastAckAt = now
		}
		advanced = true
		if s.stallRetxPending && s.ackedOffset >= s.stallRetxTarget {
			s.stallRetxPending = false
			s.stallRetxTarget = 0
			isLiveAsync := s.pinConn != nil && !s.pinConn.dead.Load() && s.pinConn.caps.AsyncStorage
			if s.ackedOffset < s.txOffset && !isLiveAsync {
				contRetx = true
				contRetxOff = s.ackedOffset
			}
		}
		if s.writeClosed && !s.closeSent && s.ackedOffset == s.txOffset {
			s.closeSent = true
			s.closeSentAt = now
			sendClose = true
			closeReason = s.closeReason
		}
	}
	if !sendClose && s.localReadClosed && s.writeClosed && s.closeSent && s.closeReason == CloseEOF &&
		s.ackedOffset == s.txOffset && !s.hasPendingCloseEOFLocked() && s.eofDoneAt.IsZero() {
		s.eofDoneAt = time.Now()
	}
	terminated := s.isTerminatedLocked()
	s.mu.Unlock()

	if contRetx {
		s.retransmitFrom(contRetxOff, 0, true)
	}
	if sendClose {
		enqueued := s.enqueueClose(closeReason)
		if closeReason == CloseEOF {
			s.mu.Lock()
			if !enqueued && s.closeReason == CloseEOF {
				s.closeSent = false
				s.closeEOFRetryNeeded = true
			}
			if s.localReadClosed && s.writeClosed && s.closeSent && s.closeReason == CloseEOF &&
				s.ackedOffset == s.txOffset && !s.hasPendingCloseEOFLocked() && s.eofDoneAt.IsZero() {
				s.eofDoneAt = time.Now()
			}
			terminated = s.isTerminatedLocked()
			s.mu.Unlock()
		}
	}
	if advanced {
		s.signalWrite()
	}
	if terminated {
		s.sess.reapStream(s)
	}
	return advanced
}

type retxResult uint8

const (
	retxNoWork retxResult = iota
	retxEnqueued
	retxDropped
)

func (s *Stream) retransmitFrom(lastReceived uint64, maxBytes int, isDeadMigration bool) retxResult {
	s.mu.Lock()
	if s.txRing == nil {
		s.mu.Unlock()
		return retxNoWork
	}
	start := lastReceived
	if start < s.ackedOffset {
		start = s.ackedOffset
	}
	end := s.txOffset
	if start >= end {
		s.mu.Unlock()
		return retxNoWork
	}
	totalAvail := end - start
	truncated := false
	if maxBytes > 0 && totalAvail > uint64(maxBytes) {
		totalAvail = uint64(maxBytes)
		truncated = true
	}
	if s.sess != nil && !s.sess.allowRetransmitBytes(int(totalAvail), isDeadMigration) { // #nosec G115 -- totalAvail <= StreamWindowSize
		s.mu.Unlock()
		return retxDropped
	}

	isBulkRetx := totalAvail >= realtimeDataLen
	// Push one range qframe (popInto splits cleanly at carrier maxBatchBytes)
	// so even 10 x 4 MiB dead-link migrations enqueue only 10 frames.
	f := qframe{
		typ:       frameStreamData,
		streamID:  s.id,
		stream:    s,
		offset:    start,
		length:    int(totalAvail), // #nosec G115 -- <= StreamWindowSize
		forceRT:   !isBulkRetx,
		forceBulk: isBulkRetx,
	}
	if s.sess == nil || s.sess.enqueueStreamFrameLockedResult(s, f) == enqDropped {
		if s.sess != nil {
			s.sess.refundRetransmitBytes(int(totalAvail), isDeadMigration) // #nosec G115 -- totalAvail <= StreamWindowSize
		}
		s.mu.Unlock()
		return retxDropped
	}
	s.sess.addRetxBytes(totalAvail)
	if truncated {
		s.stallRetxPending = true
		s.stallRetxTarget = start + totalAvail
	} else {
		s.stallRetxPending = false
		s.stallRetxTarget = 0
	}
	s.mu.Unlock()
	return retxEnqueued
}

func (s *Stream) onResume(lastReceived uint64) {
	s.onResumeOn(nil, lastReceived)
}

func (s *Stream) effectiveSRTTLocked(sc *linkConn) time.Duration {
	var srttNs int64
	if sc != nil {
		srttNs = sc.srttNs.Load()
	}
	if srttNs <= 0 && s.pinConn != nil {
		srttNs = s.pinConn.srttNs.Load()
	}
	if srttNs <= 0 && s.sess != nil {
		for _, cand := range *s.sess.snap.Load() {
			if !cand.dead.Load() {
				if v := cand.srttNs.Load(); v > srttNs {
					srttNs = v
				}
			}
		}
	}
	if srttNs <= 0 {
		return 0
	}
	return time.Duration(srttNs)
}

func (s *Stream) effectiveStallTimeoutLocked(sc *linkConn) time.Duration {
	if s.sess != nil && s.sess.stallAckTimeout > 0 {
		return s.sess.stallAckTimeout
	}
	async := (sc != nil && sc.caps.AsyncStorage) || (s.pinConn != nil && s.pinConn.caps.AsyncStorage)
	buffered := (sc != nil && sc.caps.BufferedDownlink) || (s.pinConn != nil && s.pinConn.caps.BufferedDownlink)
	return adaptiveStallTimeout(s.effectiveSRTTLocked(sc), async, buffered)
}

func hasRealAckProgress(acked, prevAcked, txOffset uint64) bool {
	if acked <= prevAcked {
		return false
	}
	delta := acked - prevAcked
	if delta >= realAckProgressMinBytes {
		return true
	}
	if txOffset > prevAcked {
		rem := txOffset - prevAcked
		if delta >= rem/4 && rem >= 4096 {
			return true
		}
		if acked == txOffset {
			return true
		}
	}
	return false
}

func (s *Stream) onResumeOn(sc *linkConn, lastReceived uint64) bool {
	s.mu.Lock()
	if lastReceived > s.txOffset {
		s.mu.Unlock()
		return false
	}
	s.established = true
	oldPin := s.pinConn
	oldPinAlive := oldPin != nil && !oldPin.dead.Load() && !oldPin.draining.Load()
	hadCloseSent := s.closeSent
	pinChanged := false
	if sc != nil && s.sess != nil && s.sess.linkEligible(sc) && sc.role == crypto.RoleBidirectional {
		if s.pinConn != sc {
			s.setPinLocked(sc)
			pinChanged = true
		}
	}
	// In split_mode, ONLY re-pin a server downlink if the current downlink is
	// actually dead, draining, or genuinely stalled (never simply because
	// txOffset > ackedOffset!).
	if sc != nil && s.sess != nil && !s.sess.isClient && sc.role == crypto.RoleUplinkOnly &&
		s.pinConn != nil && s.pinConn.role == crypto.RoleDownlinkOnly {
		downlinkStalled := false
		if first := s.pinConn.firstUnackedWriteNs.Load(); first != 0 {
			limit := s.sess.effectiveSilenceLimit(s.pinConn)
			if monoNowNs()-first >= int64(limit/2) {
				downlinkStalled = true
			}
		}
		if s.pinConn.dead.Load() || s.pinConn.draining.Load() || downlinkStalled {
			if alt := s.sess.pickLinkExcluding(s.sess.snap.Load(), s.pinConn); alt != nil && alt != s.pinConn {
				s.setPinLocked(alt)
				pinChanged = true
				oldPinAlive = false
			}
		}
	}
	isMigration := oldPin == nil || pinChanged || s.needMigrationRetx
	deadMigration := (!oldPinAlive || s.needMigrationRetx) && isMigration
	suspectOldPin := s.sess != nil && s.sess.isClient && pinChanged && oldPin != nil && oldPin != sc && oldPinAlive
	s.mu.Unlock()
	if suspectOldPin && oldPin.suspectFrozen.CompareAndSwap(false, true) {
		s.sess.wakeWatch()
	}

	advanced := s.onAck(lastReceived)

	now := time.Now()
	s.mu.Lock()
	if s.writeClosed && s.closeSent && (s.closeReason == CloseReset || s.closeReason == CloseTarget) {
		sendClose := hadCloseSent && (isMigration || s.lastCloseRetx.IsZero() || now.Sub(s.lastCloseRetx) >= resumeMinInterval)
		var reason byte
		if sendClose {
			s.lastCloseRetx = now
			reason = s.closeReason
		}
		s.mu.Unlock()
		if sendClose && s.sess != nil {
			s.sess.tryEnqueuePassiveClose(s.id, reason, sc)
		}
		return advanced
	}
	resendClose := hadCloseSent && s.closeSent && s.closeReason == CloseEOF && s.ackedOffset == s.txOffset &&
		(isMigration || s.lastCloseRetx.IsZero() || now.Sub(s.lastCloseRetx) >= resumeMinInterval)
	var closeReason byte
	if resendClose {
		s.lastCloseRetx = now
		closeReason = s.closeReason
	}
	if s.txRing == nil {
		s.mu.Unlock()
		if resendClose && s.sess != nil {
			s.sess.tryEnqueuePassiveClose(s.id, closeReason, sc)
		}
		return advanced
	}

	doMigRetx := false
	allowStallRetx := false
	migResetProg := false
	stallResetProg := false
	switch {
	case isMigration:
		if deadMigration {
			if s.lastMigRetx.IsZero() || pinChanged || s.needMigrationRetx || now.Sub(s.lastMigRetx) >= resumeMinInterval {
				doMigRetx = true
			}
		} else {
			// oldPin is still alive: cap retransmit at 128 KiB and enforce
			// exponential backoff unless ackedOffset made real progress (>= 64 KiB
			// or >= 25% of remaining window).
			realProg := hasRealAckProgress(s.ackedOffset, s.lastMigAcked, s.txOffset)
			switch {
			case s.lastMigRetx.IsZero():
				migResetProg = true
				allowStallRetx = true
			case realProg && now.Sub(s.lastMigRetx) >= resumeMinInterval:
				migResetProg = true
				allowStallRetx = true
			default:
				shift := min(s.migZeroProgCount, 5)
				wait := min(resumeMinInterval<<shift, 5*time.Second)
				if now.Sub(s.lastMigRetx) >= wait {
					allowStallRetx = true
				}
			}
		}
	case sc != nil && sc.caps.AsyncStorage && !sc.dead.Load() &&
		!s.lastAckAdvance.IsZero() && now.Sub(s.lastAckAdvance) < s.effectiveStallTimeoutLocked(sc):
		// On a live AsyncStorage link (same pin, no migration), segments are
		// reliably delivered in order by seq; while ackedOffset advances within
		// the stall timeout, suppress redundant stall retransmissions.
	default:
		realStallProg := hasRealAckProgress(s.ackedOffset, s.lastStallAcked, s.txOffset)
		if realStallProg && now.Sub(s.lastStallRetransmit) >= 10*time.Millisecond {
			stallResetProg = true
			allowStallRetx = true
		} else {
			shift := min(s.stallZeroProgCount, 5)
			wait := min(resumeMinInterval<<shift, 5*time.Second)
			if s.lastStallRetransmit.IsZero() || now.Sub(s.lastStallRetransmit) >= wait {
				if s.lastStallRetransmit.IsZero() {
					stallResetProg = true
				}
				allowStallRetx = true
			}
		}
	}
	if (isMigration && pinChanged && oldPin != nil && sc != nil && sc != oldPin ||
		(s.sess != nil && s.sess.isClient && sc != nil && sc.role == crypto.RoleDownlinkOnly)) &&
		!s.peerEOF && !s.peerReset && s.sess != nil &&
		(s.lastResumeAt.IsZero() || deadMigration || now.Sub(s.lastResumeAt) >= resumeMinInterval) {
		s.lastResumeAt = now
		var inline [16]byte
		binary.BigEndian.PutUint64(inline[:8], s.rxOffset)
		s.sess.enqueueStreamFramesLocked(s, []qframe{{
			typ:       frameResumeStream,
			streamID:  s.id,
			inlineLen: 8,
			inline:    inline,
		}})
	}
	s.mu.Unlock()

	if doMigRetx {
		res := s.retransmitFrom(lastReceived, 0, true)
		if res == retxEnqueued || res == retxNoWork {
			s.mu.Lock()
			if res == retxEnqueued {
				s.migZeroProgCount = 0
				s.lastMigAcked = s.ackedOffset
				s.lastMigRetx = time.Now()
			}
			s.needMigrationRetx = false
			s.mu.Unlock()
		}
	} else if allowStallRetx {
		if s.retransmitFrom(lastReceived, maxStallRetransmitBytes, false) == retxEnqueued {
			s.mu.Lock()
			if isMigration {
				if migResetProg {
					s.migZeroProgCount = 0
					s.lastMigAcked = s.ackedOffset
				} else {
					s.migZeroProgCount++
				}
				s.lastMigRetx = time.Now()
			} else {
				if stallResetProg {
					s.stallZeroProgCount = 0
					s.lastStallAcked = s.ackedOffset
				} else {
					s.stallZeroProgCount++
				}
				s.lastStallRetransmit = time.Now()
			}
			s.mu.Unlock()
		}
	}
	if resendClose {
		s.enqueueClose(closeReason)
	}

	s.mu.Lock()
	now = time.Now()
	suppress := resumeMinInterval
	if !isMigration {
		srtt := s.effectiveSRTTLocked(sc)
		suppress = max(3*srtt, time.Second)
		if suppress > 3*time.Second {
			suppress = 3 * time.Second
		}
	}
	if !isMigration && s.sess != nil && s.rxFIFOSize >= s.sess.effectiveFIFOCap() && s.rxRingBytes > 0 && s.rxBitTest(s.rxOffset) {
		s.mu.Unlock()
		return advanced
	}
	if now.Sub(s.lastResumeAt) < suppress {
		s.mu.Unlock()
		return advanced
	}
	s.lastResumeAt = now
	rx := s.rxOffset
	s.mu.Unlock()

	s.enqueueResume(rx)
	return advanced
}

func (s *Stream) enqueueResume(rx uint64) {
	var inline [16]byte
	binary.BigEndian.PutUint64(inline[:8], rx)
	s.sess.enqueueStreamFrame(s, qframe{
		typ:       frameResumeStream,
		streamID:  s.id,
		inlineLen: 8,
		inline:    inline,
	})
}

// ---- receiver-side frame events ----

func (s *Stream) markEstablished() {
	s.mu.Lock()
	s.established = true
	s.mu.Unlock()
}

func (s *Stream) onData(offset uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	// Overflow guard: reject frames whose end offset wraps uint64.
	if offset > ^uint64(0)-uint64(len(data)) {
		return
	}
	s.markEstablished()
	s.mu.Lock()
	if s.peerReset || (s.writeClosed && (s.closeReason == CloseReset || s.closeReason == CloseTarget)) || s.rxRing == nil {
		s.mu.Unlock()
		return
	}
	if s.localReadClosed {
		s.mu.Unlock()
		return
	}
	if len(data) >= realtimeDataLen || offset+uint64(len(data)) > rxBulkStreamThreshold {
		s.rxBulk = true
	}
	s.awaitingReplySince = 0
	if s.sess != nil && s.sess.isClient && !s.peerEOF {
		s.lastRXActivityNs = monoNowNs()
		if s.sess.watchSleeping.Load() {
			s.sess.wakeWatch()
		}
	}

	end := offset + uint64(len(data))
	if end <= s.rxOffset {
		s.markAckSentOrRetryLocked(s.rxOffset)
		s.mu.Unlock()
		return
	}
	if s.peerEOF {
		s.markAckSentOrRetryLocked(s.rxOffset)
		s.mu.Unlock()
		return
	}
	hadPartialDup := false
	if offset < s.rxOffset {
		trim := s.rxOffset - offset
		data = data[trim:]
		offset = s.rxOffset
		hadPartialDup = true
	}

	if offset-s.rxOffset >= rxWindowLen {
		if hadPartialDup || s.rxOffset > s.lastAckSent {
			s.markAckSentOrRetryLocked(s.rxOffset)
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		return
	}
	avail := rxWindowLen - (offset - s.rxOffset)
	if uint64(len(data)) > avail {
		data = data[:avail]
	}
	if len(data) == 0 {
		if hadPartialDup || s.rxOffset > s.lastAckSent {
			s.markAckSentOrRetryLocked(s.rxOffset)
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		return
	}

	need := int(offset + uint64(len(data)) - s.rxOffset) // #nosec G115 -- clamped <= rxWindowLen
	resizedTried := false
	if need > len(s.rxRing) && s.allowRXResizeLocked(need, len(data)) {
		resizedTried = true
		s.resizeRXLocked(need)
	}
	capRX := uint64(len(s.rxRing))
	memCapped := capRX < rxWindowLen &&
		(resizedTried || (s.sess != nil && s.sess.maxAllowedRingCap(len(s.rxRing)) < need))
	if offset-s.rxOffset >= capRX {
		if memCapped {
			s.rxTruncated = true
			s.rxTruncatedEnd = max(s.rxTruncatedEnd, offset+uint64(len(data)))
		}
		s.truncEarlyReturnLocked(hadPartialDup, memCapped)
		return
	}
	availRX := capRX - (offset - s.rxOffset)
	if uint64(len(data)) > availRX {
		if memCapped {
			s.rxTruncated = true
			s.rxTruncatedEnd = max(s.rxTruncatedEnd, offset+uint64(len(data)))
		}
		data = data[:availRX]
	}
	if len(data) == 0 {
		s.truncEarlyReturnLocked(hadPartialDup, memCapped)
		return
	}

	wasOOONonEmpty := s.rxRingBytes > 0
	ringWrite(s.rxRing, offset, data)
	s.rxRingBytes += s.rxBitSetAndCountNew(offset, uint64(len(data)))
	if !s.hasUnacked {
		s.hasUnacked = true
		s.firstUnacked = time.Now()
		if s.sess != nil {
			s.sess.wakeAck()
		}
	}

	delivered := s.pumpRXLocked()
	if delivered > 0 && wasOOONonEmpty && s.rxRingBytes == 0 && s.rxOffset > s.lastAckSent {
		s.markAckSentOrRetryLocked(s.rxOffset)
	}
	s.mu.Unlock()

	if delivered > 0 {
		s.signalRead()
	}
}

func (s *Stream) markAckSentOrRetryLocked(rx uint64) {
	if s.enqueueAckLocked(rx) {
		s.lastAckSent = rx
		s.hasUnacked = false
		return
	}
	if s.rxOffset > s.lastAckSent {
		s.hasUnacked = true
		s.firstUnacked = time.Now()
		if s.sess != nil {
			s.sess.wakeAck()
		}
	}
}

func (s *Stream) truncEarlyReturnLocked(hadPartialDup, memCapped bool) {
	wake := memCapped && s.rxTruncated && s.rxRingBytes == 0 && s.rxFIFOSize == 0
	if hadPartialDup || s.rxOffset > s.lastAckSent {
		s.markAckSentOrRetryLocked(s.rxOffset)
	}
	s.mu.Unlock()
	if wake {
		s.signalRead()
	}
}

func (s *Stream) pumpRXLocked() int {
	if (s.peerReset && s.peerCloseReason == CloseReset) || s.rxRing == nil {
		return 0
	}
	fifoCap := rxFIFOCap
	if s.sess != nil {
		fifoCap = s.sess.effectiveFIFOCap()
		if !s.sess.isClient && s.sess.uploadPacer != nil && s.rxBulk && fifoCap > uploadPacerBurstBytes {
			fifoCap = uploadPacerBurstBytes
		}
	}
	delivered := 0
	for s.rxFIFOSize < fifoCap && s.rxBitTest(s.rxOffset) {
		limit := uint64(fifoCap - s.rxFIFOSize) // #nosec G115 -- s.rxFIFOSize < fifoCap
		if limit > rxChunkSize {
			limit = rxChunkSize
		}
		curCap := uint64(len(s.rxRing))
		if limit > curCap {
			limit = curCap
		}
		run := s.measureContiguousRunLocked(limit)
		if run == 0 {
			break
		}
		if len(s.rxFIFO) > s.rxFIFOIdx {
			tail := &s.rxFIFO[len(s.rxFIFO)-1]
			if tail.backing != nil && len(tail.data)+int(run) <= rxChunkSize { // #nosec G115
				oldLen := len(tail.data)
				newLen := oldLen + int(run) // #nosec G115
				tail.data = tail.backing[:newLen]
				ringRead(s.rxRing, s.rxOffset, tail.data[oldLen:newLen])
				s.rxBitClearRange(s.rxOffset, run)
				s.rxRingBytes -= int(run) // #nosec G115
				if s.rxRingBytes < 0 {
					s.rxRingBytes = 0
				}
				s.rxFIFOSize += int(run) // #nosec G115
				s.rxOffset += run
				delivered += int(run) // #nosec G115
				continue
			}
		}
		if len(s.rxFIFO) == s.rxFIFOIdx && s.firstRXReserved {
			// Consume the stream's pre-reserved forward-progress chunk slot without
			// exceeding max_memory_mb.
			s.firstRXReserved = false
		} else if s.sess != nil && !s.sess.tryReserveResizeBytes(rxChunkSize) {
			break
		}
		backing := acquireRXChunk()
		chunk := backing[:run]
		ringRead(s.rxRing, s.rxOffset, chunk)
		s.rxBitClearRange(s.rxOffset, run)
		s.rxRingBytes -= int(run) // #nosec G115
		if s.rxRingBytes < 0 {
			s.rxRingBytes = 0
		}
		s.rxFIFO = append(s.rxFIFO, rxChunk{backing: backing, data: chunk})
		s.rxFIFOSize += int(run) // #nosec G115
		s.rxOffset += run
		delivered += int(run) // #nosec G115
	}
	if delivered > 0 {
		if s.rxOffset-s.lastAckSent >= s.ackThreshold() {
			rx := s.rxOffset
			if s.enqueueAckLocked(rx) {
				s.lastAckSent = rx
				s.hasUnacked = false
			} else if !s.hasUnacked {
				s.hasUnacked = true
				s.firstUnacked = time.Now()
				if s.sess != nil {
					s.sess.wakeAck()
				}
			}
		} else if !s.hasUnacked {
			s.hasUnacked = true
			s.firstUnacked = time.Now()
			if s.sess != nil {
				s.sess.wakeAck()
			}
		}
	}
	return delivered
}

func (s *Stream) measureContiguousRunLocked(limit uint64) uint64 {
	run := uint64(0)
	curCap := uint64(len(s.rxRing))
	for run < limit {
		off := s.rxOffset + run
		idx := ringIdx(off, int(curCap)) // #nosec G115
		if idx&7 == 0 && run+8 <= limit && s.rxBits[idx>>3] == 0xFF {
			run += 8
			continue
		}
		if s.rxBits[idx>>3]&(1<<(idx&7)) == 0 {
			break
		}
		run++
	}
	return run
}

func (s *Stream) delayedAckWindowLocked() time.Duration {
	if s.pinConn != nil {
		if s.pinConn.caps.AsyncStorage {
			return asyncDelayedAckMax
		}
		return delayedAckMax
	}
	if s.sess != nil {
		for _, sc := range *s.sess.snap.Load() {
			if !sc.dead.Load() && sc.caps.AsyncStorage {
				return asyncDelayedAckMax
			}
		}
	}
	return delayedAckMax
}

func (s *Stream) enqueueAck(rx uint64) {
	s.mu.Lock()
	_ = s.enqueueAckLocked(rx)
	s.mu.Unlock()
}

func (s *Stream) enqueueAckLocked(rx uint64) bool {
	if rx > s.pendingAckOffset {
		s.pendingAckOffset = rx
	}
	if s.ackQueued.Load() || s.sess == nil {
		return s.ackQueued.Load()
	}
	s.ackQueued.Store(true)
	var inline [16]byte
	binary.BigEndian.PutUint64(inline[:8], s.pendingAckOffset)
	if !s.sess.enqueueStreamFrameLocked(s, qframe{
		typ:       frameStreamAck,
		streamID:  s.id,
		stream:    s,
		inlineLen: 8,
		inline:    inline,
	}) {
		s.ackQueued.Store(false)
		return false
	}
	return true
}

func (s *Stream) ackScanTick(now time.Time) {
	s.mu.Lock()
	if !s.hasUnacked || s.rxOffset == s.lastAckSent {
		s.hasUnacked = false
		s.mu.Unlock()
		return
	}
	if now.Sub(s.firstUnacked) < s.delayedAckWindowLocked() {
		s.mu.Unlock()
		return
	}
	rx := s.rxOffset
	if s.enqueueAckLocked(rx) {
		s.lastAckSent = rx
		s.hasUnacked = false
	}
	s.mu.Unlock()
}

func (s *Stream) needsFastAckScan() bool {
	s.mu.Lock()
	need := s.hasUnacked
	s.mu.Unlock()
	return need
}

func (s *Stream) stallScanTick(now time.Time, timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	s.mu.Lock()
	if s.closeRetryNeeded {
		if s.peerEOF || (!s.resetReapAt.IsZero() && !now.Before(s.resetReapAt)) {
			s.closeRetryNeeded = false
		} else {
			reason := s.closeReason
			s.mu.Unlock()
			if s.enqueueClose(reason) {
				s.mu.Lock()
				s.closeRetryNeeded = false
				if reason == CloseEOF && s.localReadClosed && s.writeClosed && s.closeSent &&
					s.closeReason == CloseEOF && s.ackedOffset == s.txOffset &&
					!s.hasPendingCloseEOFLocked() && s.eofDoneAt.IsZero() {
					s.eofDoneAt = time.Now()
				}
				s.mu.Unlock()
			}
			return
		}
	}
	if s.closeEOFRetryNeeded {
		if s.peerReset || (s.writeClosed && s.closeReason != CloseEOF) {
			s.closeEOFRetryNeeded = false
		} else {
			s.mu.Unlock()
			if s.enqueueClose(CloseEOF) {
				s.mu.Lock()
				if s.closeReason == CloseEOF {
					s.closeEOFRetryNeeded = false
					s.closeSent = true
					s.closeSentAt = time.Now()
					if s.localReadClosed && s.writeClosed && s.ackedOffset == s.txOffset &&
						!s.hasPendingCloseEOFLocked() && s.eofDoneAt.IsZero() {
						s.eofDoneAt = s.closeSentAt
					}
				}
				s.mu.Unlock()
				return
			}
			s.mu.Lock()
		}
	}
	if s.peerReset || (s.writeClosed && s.closeReason == CloseReset) {
		s.mu.Unlock()
		return
	}
	if len(s.pending) > 0 && s.pinConn != nil && !s.pinConn.dead.Load() && s.sess != nil {
		s.sess.drainPendingLocked(s, s.pinConn)
	}
	if s.localReadClosed {
		if !s.closeLocalAt.IsZero() && now.Sub(s.closeLocalAt) >= closeAbsoluteMaxWait {
			s.mu.Unlock()
			s.CloseWithReason(CloseReset)
			return
		}
		if s.ackedOffset < s.txOffset {
			if !s.closeLastAckAt.IsZero() && now.Sub(s.closeLastAckAt) >= closeFlushMaxWait {
				s.mu.Unlock()
				s.CloseWithReason(CloseReset)
				return
			}
		} else {
			if s.eofDoneAt.IsZero() && s.writeClosed && s.closeSent && s.closeReason == CloseEOF && !s.hasPendingCloseEOFLocked() {
				s.eofDoneAt = now
			}
			if !s.eofDoneAt.IsZero() && now.Sub(s.eofDoneAt) >= eofHalfCloseReapTTL {
				s.mu.Unlock()
				s.CloseWithReason(CloseReset)
				return
			}
		}
	}
	needDataProbe := s.txOffset > s.ackedOffset
	needRXProbe := s.sess != nil && s.sess.isClient && !s.peerEOF && !s.peerReset && !s.localReadClosed &&
		s.rxFIFOSize < s.sess.effectiveFIFOCap() &&
		s.lastRXActivityNs > 0 && monoNowNs()-s.lastRXActivityNs >= int64(timeout)
	needCloseEOF := s.writeClosed && s.closeSent && s.closeReason == CloseEOF && !s.peerEOF
	if !needDataProbe && !needRXProbe && !needCloseEOF {
		s.mu.Unlock()
		return
	}

	sendData := (needDataProbe &&
		!s.lastAckAdvance.IsZero() && now.Sub(s.lastAckAdvance) >= timeout &&
		(s.lastStallProbe.IsZero() || now.Sub(s.lastStallProbe) >= timeout)) ||
		(needRXProbe && (s.lastStallProbe.IsZero() || now.Sub(s.lastStallProbe) >= timeout))
	sendEOF := needCloseEOF &&
		!s.closeSentAt.IsZero() && now.Sub(s.closeSentAt) >= timeout &&
		(s.lastCloseRetx.IsZero() || now.Sub(s.lastCloseRetx) >= timeout)

	pin := s.pinConn
	if pin != nil && !pin.dead.Load() && pin.queue.depth() > 0 {
		sendData = false
	}
	if !sendData && !sendEOF {
		s.mu.Unlock()
		return
	}

	var stackFrames [3]qframe
	frames := stackFrames[:0]
	if sendData {
		s.lastStallProbe = now
		s.lastResumeAt = now
		if !s.established && s.targetAddr != nil {
			frames = append(frames, s.buildOpenFrameLocked())
		}
		var inline [16]byte
		binary.BigEndian.PutUint64(inline[:8], s.rxOffset)
		frames = append(frames, qframe{
			typ:       frameResumeStream,
			streamID:  s.id,
			inlineLen: 8,
			inline:    inline,
		})
	}
	if sendEOF {
		s.lastCloseRetx = now
		var closeInline [16]byte
		closeInline[0] = CloseEOF
		frames = append(frames, qframe{
			typ:       frameCloseStream,
			streamID:  s.id,
			inlineLen: 1,
			inline:    closeInline,
		})
	}
	s.mu.Unlock()

	if len(frames) == 1 {
		s.sess.enqueueStreamFrame(s, frames[0])
		return
	}
	s.sess.enqueueStreamFrames(s, frames)
}

func (s *Stream) onClose(reason byte) {
	s.markEstablished()
	s.mu.Lock()
	s.awaitingReplySince = 0
	s.lastRXActivityNs = 0
	s.peerEOF = true
	s.peerCloseReason = reason
	if reason == CloseEOF {
		s.peerHadCleanEOF = true
	}
	if reason == CloseReset || reason == CloseTarget {
		s.peerReset = true
		s.closeResetChLocked()
	}
	if reason == CloseReset && !s.peerHadCleanEOF {
		s.clearRXFIFOLocked()
	}
	terminated := s.isTerminatedLocked()
	s.mu.Unlock()
	s.signalRead()
	s.signalWrite()
	if terminated {
		s.sess.reapStream(s)
	}
}

func (s *Stream) setPinLocked(sc *linkConn) {
	if s.pinConn == sc {
		if sc == nil {
			s.pinLink = 0
		} else {
			s.pinLink = sc.id
		}
		return
	}
	if s.pinConn != nil {
		s.pinConn.activeStreams.Add(-1)
	}
	if s.pinConn != nil && sc == nil {
		s.unpinnedNeedMig = true
	}
	s.pinConn = sc
	if sc != nil {
		s.pinLink = sc.id
		s.unpinnedNeedMig = false
		sc.activeStreams.Add(1)
	} else {
		s.pinLink = 0
	}
}

func (s *Stream) appendPendingLocked(f qframe) bool {
	if len(s.pending) >= maxPendingFramesPerStream {
		return false
	}
	mem := int64(unsafe.Sizeof(qframe{})) + f.extraMemBytes()
	isCtrl := f.laneClass() == 0
	if s.sess != nil {
		if isCtrl {
			if !s.sess.tryReserveControlBytes(mem) {
				return false
			}
		} else if !s.sess.tryReserveResizeBytes(mem) {
			return false
		}
	}
	s.pending = append(s.pending, f)
	if isCtrl {
		s.pendingCtrlBytes += mem
	} else {
		s.pendingDataBytes += mem
	}
	return true
}
