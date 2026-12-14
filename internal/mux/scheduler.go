package mux

import (
	randv2 "math/rand/v2"
	"sync"
	"time"
	"unsafe"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

// 3-lane QoS scheduler constants:
//   - Lane 0 (Control): STREAM_ACK, OPEN_STREAM, RESUME_STREAM, CLOSE_STREAM,
//     PING, PONG, UDP_CLOSE. Never coalesced, always preempts Lanes 1 and 2.
//   - Lane 1 (Realtime): Small TCP (< 512 B) and quota-bounded UDP_DATA.
//   - Lane 2 (Bulk): Bulk TCP (>= 512 B).
const (
	// bulkCoalesceMax is the default max coalescing delay for small bulk chunks
	// when the carrier specifies CoalesceWindow == 0.
	bulkCoalesceMax = 1 * time.Millisecond
	// bulkImmediateFlushBytes triggers immediate Lane 2 flush for >= 8 KiB reads.
	bulkImmediateFlushBytes = 8192
	// maxQueuedFrames caps total frames queued across all 3 lanes per link.
	maxQueuedFrames = 2048
	// maxQueuedLane0Frames caps Lane 0 control frames per link.
	maxQueuedLane0Frames = 1024
	// maxQueuedLane1Frames caps Lane 1 realtime frames per link.
	maxQueuedLane1Frames = 1024
	// lane0ReservedSlots reserves the top 128 slots strictly for Lane 0 control frames.
	lane0ReservedSlots = 128
	// lane01ReservedSlots reserves 512 slots for Lane 0 + Lane 1 so bulk Lane 2 cannot starve them.
	lane01ReservedSlots = 512
	// maxUDPFramesPerFairBatch caps UDP frames popped in a single Lane 1 batch
	// when small-TCP frames are also waiting in lane1TCP, preventing starvation.
	maxUDPFramesPerFairBatch = 8
	// nonFatalQueueHeadroom reserves headroom so passive replies drop cleanly
	// before hitting the hard queue overflow kill threshold.
	nonFatalQueueHeadroom = 64
	// qframeApproxBytes accounts per-slot backing slice memory in ServerRegistry.
	qframeApproxBytes = int64(unsafe.Sizeof(qframe{}))
)

// qframe is a queued frame awaiting transmission.
type qframe struct {
	typ      frameType
	streamID uint32

	inline    [16]byte
	inlineLen int

	stream *Stream
	link   *linkConn
	offset uint64
	length int

	openPayload []byte

	udpBuf   *[udpBufSize]byte
	udpLen   int
	queuedAt int64

	forceRT   bool
	forceBulk bool
}

func (f *qframe) encodedSize() int {
	return wire.FrameHeaderLen + f.payloadLen()
}

func (f *qframe) payloadLen() int {
	switch f.typ {
	case frameStreamData:
		return 8 + f.length
	case frameOpenStream:
		return len(f.openPayload)
	case frameUDPData:
		return f.udpLen
	case frameStreamAck, frameResumeStream, frameCloseStream, framePing, framePong, frameUDPClose:
		return f.inlineLen
	default:
		return f.inlineLen
	}
}

func (f *qframe) extraMemBytes() int64 {
	n := int64(len(f.openPayload))
	if f.udpBuf != nil {
		n += udpBufSize
	}
	return n
}

// laneClass returns 0 (Control), 1 (Realtime TCP + UDP), or 2 (Bulk TCP).
func (f *qframe) laneClass() int {
	switch f.typ {
	case frameStreamAck, frameOpenStream, frameResumeStream, frameCloseStream, framePing, framePong, frameUDPClose:
		return 0
	case frameUDPData:
		return 1
	case frameStreamData:
		if f.forceRT {
			return 0
		}
		if f.forceBulk || f.length >= realtimeDataLen {
			return 2
		}
		return 1
	default:
		return 0
	}
}

func (f *qframe) isRealtime() bool {
	return f.laneClass() < 2
}

// laneBuf is a power-of-two ring buffer of queued frames.
type laneBuf struct {
	buf       []qframe
	poolBuf   *[16]qframe
	head      int
	count     int
	isControl bool
}

var laneBasePool = sync.Pool{
	New: func() any {
		return new([16]qframe)
	},
}

func (l *laneBuf) push(f qframe, sess *Session) bool {
	if l.count == len(l.buf) {
		oldCap := len(l.buf)
		newCap := oldCap * 2
		if newCap == 0 {
			newCap = 16
		}
		if sess != nil {
			if l.isControl {
				delta := int64(newCap-oldCap) * qframeApproxBytes
				if !sess.tryReserveControlBytes(delta) {
					return false
				}
			} else if newCap > 16 {
				base := oldCap
				if base < 16 {
					base = 16
				}
				delta := int64(newCap-base) * qframeApproxBytes
				if delta > 0 && !sess.tryReserveResizeBytes(delta) {
					return false
				}
			}
		}
		var newPoolBuf *[16]qframe
		var nb []qframe
		if newCap == 16 {
			newPoolBuf = laneBasePool.Get().(*[16]qframe)
			nb = newPoolBuf[:]
		} else {
			nb = make([]qframe, newCap)
		}
		if l.count > 0 {
			first := oldCap - l.head
			if first > l.count {
				first = l.count
			}
			copy(nb, l.buf[l.head:l.head+first])
			if first < l.count {
				copy(nb[first:], l.buf[:l.count-first])
			}
		}
		if l.poolBuf != nil {
			*l.poolBuf = [16]qframe{}
			laneBasePool.Put(l.poolBuf)
			l.poolBuf = nil
		}
		l.buf = nb
		l.poolBuf = newPoolBuf
		l.head = 0
	}
	idx := (l.head + l.count) & (len(l.buf) - 1)
	l.buf[idx] = f
	l.count++
	return true
}

func (l *laneBuf) shrinkIfEmpty(sess *Session) {
	if l.count == 0 {
		l.head = 0
		if len(l.buf) > 0 {
			if sess != nil {
				if l.isControl {
					sess.addControlRingBytes(-int64(len(l.buf)) * qframeApproxBytes)
				} else if len(l.buf) > 16 {
					sess.addRingBytes(-int64(len(l.buf)-16) * qframeApproxBytes)
				}
			}
			if l.poolBuf != nil {
				*l.poolBuf = [16]qframe{}
				laneBasePool.Put(l.poolBuf)
				l.poolBuf = nil
			}
			l.buf = nil
		}
	}
}

// popInto moves up to maxBytes of frames (and up to maxFrames when > 0) into out,
// splitting oversized FrameStreamData ranges cleanly at maxBytes / MaxStreamDataPayload
// so 4 MiB retransmissions fit in a tiny number of qframes without overflowing queues.
// When maxUDPBytes > 0, UDP frames in this batch are bounded by maxUDPBytes
// (after the first UDP frame if no non-UDP frames precede it).
func (l *laneBuf) popInto(out []qframe, maxBytes, maxUDPBytes, maxFrames int, sess *Session) (res []qframe, poppedBytes, poppedUDP int) {
	out = out[:0]
	if l.count == 0 {
		return out, 0, 0
	}
	mask := len(l.buf) - 1
	wireTotal := 0
	poppedBytes = 0
	udpBytes := 0
	popped := 0
	asyncStorage := sess != nil && sess.isAsyncStorage()

	for l.count > 0 {
		if maxFrames > 0 && popped >= maxFrames {
			break
		}
		idx := l.head & mask
		cur := &l.buf[idx]
		sz := cur.encodedSize()
		isEarlyShaped := !asyncStorage && cur.typ == frameStreamData && cur.offset < perStreamShapeBytes
		if isEarlyShaped && popped > 0 {
			// Emit each shaped chunk (< 8 KiB) in its own individual Envelope
			// so outer padding randomizes every initial stream packet separately.
			break
		}

		if cur.typ == frameUDPData && maxUDPBytes > 0 && udpBytes > 0 && udpBytes+sz > maxUDPBytes {
			break
		}

		if wireTotal+sz <= maxBytes && (cur.typ != frameStreamData || (cur.length <= wire.MaxStreamDataPayload && (!isEarlyShaped || cur.length < realtimeDataLen))) {
			if cur.typ == frameUDPData {
				poppedUDP++
				udpBytes += sz
			}
			out = append(out, *cur)
			if sess != nil && len(cur.openPayload) > 0 {
				sess.addControlRingBytes(-int64(len(cur.openPayload)))
			}
			*cur = qframe{}
			l.head = (l.head + 1) & mask
			l.count--
			wireTotal += sz
			poppedBytes += sz
			popped++
			if isEarlyShaped {
				break
			}
			continue
		}

		// Split oversized FrameStreamData range if room remains in this batch.
		if cur.typ == frameStreamData {
			hdrOverhead := wire.FrameHeaderLen + 8
			avail := maxBytes - wireTotal - hdrOverhead
			if avail > wire.MaxStreamDataPayload {
				avail = wire.MaxStreamDataPayload
			}
			if avail > cur.length {
				avail = cur.length
			}
			if isEarlyShaped && cur.length >= realtimeDataLen {
				shapeLimit := 256 + randv2.IntN(255)
				if remShape := int(perStreamShapeBytes - cur.offset); shapeLimit > remShape { // #nosec G115 -- cur.offset < perStreamShapeBytes
					shapeLimit = remShape
				}
				if avail > shapeLimit {
					avail = shapeLimit
				}
			}
			if avail <= 0 {
				break
			}
			if avail == cur.length {
				out = append(out, *cur)
				*cur = qframe{}
				l.head = (l.head + 1) & mask
				l.count--
				wireTotal += hdrOverhead + avail
				poppedBytes += hdrOverhead + avail
				popped++
				if isEarlyShaped {
					break
				}
				continue
			}
			sliceFrame := *cur
			sliceFrame.length = avail
			out = append(out, sliceFrame)
			cur.offset += uint64(avail)
			cur.length -= avail
			// wireTotal includes this chunk's frame header so subsequent chunks
			// never exceed maxBytes; poppedBytes deducts only data bytes while
			// the header stays accounted on the tail frame in laneBuf.
			wireTotal += hdrOverhead + avail
			poppedBytes += avail
			popped++
			if isEarlyShaped || wireTotal >= maxBytes-hdrOverhead-1 {
				break
			}
			continue
		}

		if popped == 0 {
			// Single non-splittable frame (always <= maxBatchBytes for compliant frames).
			if cur.typ == frameUDPData {
				poppedUDP++
			}
			out = append(out, *cur)
			if sess != nil && len(cur.openPayload) > 0 {
				sess.addControlRingBytes(-int64(len(cur.openPayload)))
			}
			*cur = qframe{}
			l.head = (l.head + 1) & mask
			l.count--
			poppedBytes += sz
		}
		break
	}
	l.shrinkIfEmpty(sess)
	return out, poppedBytes, poppedUDP
}

func (l *laneBuf) discardAll(sess *Session) {
	if len(l.buf) > 0 {
		mask := len(l.buf) - 1
		var freedData int64
		var freedCtrl int64
		for i := 0; i < l.count; i++ {
			idx := (l.head + i) & mask
			extra := l.buf[idx].extraMemBytes()
			if l.buf[idx].laneClass() == 0 {
				freedCtrl += extra
			} else {
				freedData += extra
			}
			if l.buf[idx].udpBuf != nil {
				releaseUDPBuf(l.buf[idx].udpBuf)
			}
			if l.buf[idx].typ == framePong && l.buf[idx].link != nil {
				l.buf[idx].link.pongQueued.Store(false)
			}
			if l.buf[idx].typ == frameStreamAck && l.buf[idx].stream != nil {
				l.buf[idx].stream.ackQueued.Store(false)
			}
			l.buf[idx] = qframe{}
		}
		if sess != nil {
			if l.isControl {
				freedCtrl += int64(len(l.buf)) * qframeApproxBytes
			} else if len(l.buf) > 16 {
				freedData += int64(len(l.buf)-16) * qframeApproxBytes
			}
			if freedData > 0 {
				sess.addRingBytes(-freedData)
			}
			if freedCtrl > 0 {
				sess.addControlRingBytes(-freedCtrl)
			}
		}
	}
	if l.poolBuf != nil {
		*l.poolBuf = [16]qframe{}
		laneBasePool.Put(l.poolBuf)
		l.poolBuf = nil
	}
	l.head = 0
	l.count = 0
	l.buf = nil
}

func (l *laneBuf) salvageUDP(nowNs int64, sess *Session) []qframe {
	var salvaged []qframe
	if len(l.buf) > 0 {
		mask := len(l.buf) - 1
		var freedData int64
		maxAgeNs := int64(udpMaxQueueAge)
		for i := 0; i < l.count; i++ {
			idx := (l.head + i) & mask
			f := l.buf[idx]
			freedData += f.extraMemBytes()
			if f.typ == frameUDPData && f.udpBuf != nil && (f.queuedAt == 0 || nowNs-f.queuedAt < maxAgeNs) {
				salvaged = append(salvaged, f)
			} else if f.udpBuf != nil {
				releaseUDPBuf(f.udpBuf)
			}
			l.buf[idx] = qframe{}
		}
		if sess != nil {
			if len(l.buf) > 16 {
				freedData += int64(len(l.buf)-16) * qframeApproxBytes
			}
			if freedData > 0 {
				sess.addRingBytes(-freedData)
			}
		}
	}
	if l.poolBuf != nil {
		*l.poolBuf = [16]qframe{}
		laneBasePool.Put(l.poolBuf)
		l.poolBuf = nil
	}
	l.head = 0
	l.count = 0
	l.buf = nil
	return salvaged
}

// schedQueue is one physical carrier Link's strict 3-lane priority queue:
//   - Lane 0: Control (STREAM_ACK, OPEN, RESUME, CLOSE, PING, PONG, UDP_CLOSE)
//   - Lane 1: Realtime (small TCP < 512 B and quota-bounded UDP_DATA)
//   - Lane 2: Bulk (large TCP >= 512 B)
//
// Lock ordering: schedQueue.mu is a leaf lock (Stream.mu -> schedQueue.mu).
type schedQueue struct {
	mu             sync.Mutex
	link           carrier.Link
	sess           *Session
	maxBatchBytes  int
	coalesceWindow time.Duration

	lane0        laneBuf
	lane1UDP     laneBuf
	lane1TCP     laneBuf
	lane2        laneBuf
	bytes0       int
	bytes1UDP    int
	bytes1TCP    int
	bytes2       int
	udpCount     int
	lastL1WasUDP bool
	lane2At      time.Time
	notify       chan struct{}
	closed       bool
}

func newSchedQueue() *schedQueue {
	return newSchedQueueWithLink(nil, nil, maxDefaultBatchPayload, bulkCoalesceMax)
}

func newSchedQueueWithLink(link carrier.Link, sess *Session, maxFramesBytes int, coalesce time.Duration) *schedQueue {
	if maxFramesBytes <= 0 {
		maxFramesBytes = maxDefaultBatchPayload
	}
	if coalesce < 0 {
		coalesce = 0
	}
	return &schedQueue{
		link:           link,
		sess:           sess,
		maxBatchBytes:  maxFramesBytes,
		coalesceWindow: coalesce,
		lane0:          laneBuf{isControl: true},
		notify:         make(chan struct{}, 1),
	}
}

func (q *schedQueue) dropFrameResources(f qframe) {
	if f.udpBuf != nil {
		releaseUDPBuf(f.udpBuf)
		if q.sess != nil {
			q.sess.addRingBytes(-udpBufSize)
		}
	}
	if len(f.openPayload) > 0 && q.sess != nil {
		q.sess.addControlRingBytes(-int64(len(f.openPayload)))
	}
	if f.typ == framePong && f.link != nil {
		f.link.pongQueued.Store(false)
	}
	if f.typ == frameStreamAck && f.stream != nil {
		f.stream.ackQueued.Store(false)
	}
}

func (q *schedQueue) push(f qframe) bool {
	return q.pushInternal(f, false)
}

func (q *schedQueue) tryPushNonFatal(f qframe) bool {
	return q.pushInternal(f, true)
}

func (q *schedQueue) pushInternal(f qframe, nonFatal bool) bool {
	sz := f.encodedSize()
	lc := f.laneClass()

	// Account extra payload memory (UDP buffer / OPEN_STREAM payload) in the
	// global ServerRegistry budget before locking q.mu. Lane 0 control frames
	// use the dedicated control budget instead of the data ring budget.
	extraMem := f.extraMemBytes()
	if extraMem > 0 && q.sess != nil {
		var reserved bool
		if lc == 0 {
			reserved = q.sess.tryReserveControlBytes(extraMem)
		} else {
			reserved = q.sess.tryReserveRingBytes(extraMem)
		}
		if !reserved {
			if f.udpBuf != nil {
				releaseUDPBuf(f.udpBuf)
			}
			if f.typ == framePong && f.link != nil {
				f.link.pongQueued.Store(false)
			}
			if f.typ == frameStreamAck && f.stream != nil {
				f.stream.ackQueued.Store(false)
			}
			return false
		}
	}

	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		q.dropFrameResources(f)
		return false
	}
	if f.typ == frameUDPData && q.udpCount >= maxQueuedUDPFrames {
		q.mu.Unlock()
		q.dropFrameResources(f)
		return false
	}

	lane1Count := q.lane1UDP.count + q.lane1TCP.count
	totalCount := q.lane0.count + lane1Count + q.lane2.count
	limitTotal := maxQueuedFrames
	limitL0 := maxQueuedLane0Frames
	limitL1 := maxQueuedLane1Frames
	if nonFatal {
		limitTotal -= nonFatalQueueHeadroom
		limitL0 -= nonFatalQueueHeadroom
		limitL1 -= nonFatalQueueHeadroom
	}
	limitL1TCP := limitL1 - maxQueuedUDPFrames
	overflow := totalCount >= limitTotal ||
		(lc == 0 && q.lane0.count >= limitL0) ||
		(lc == 1 && (lane1Count >= limitL1 || (f.typ != frameUDPData && q.lane1TCP.count >= limitL1TCP) || totalCount >= limitTotal-lane0ReservedSlots)) ||
		(lc == 2 && totalCount >= limitTotal-lane01ReservedSlots)
	if overflow {
		q.mu.Unlock()
		q.dropFrameResources(f)
		select {
		case q.notify <- struct{}{}:
		default:
		}
		return false
	}

	var pushed bool
	switch lc {
	case 0:
		pushed = q.lane0.push(f, q.sess)
		if pushed {
			q.bytes0 += sz
		}
	case 1:
		if f.typ == frameUDPData {
			pushed = q.lane1UDP.push(f, q.sess)
			if pushed {
				q.udpCount++
				q.bytes1UDP += sz
			}
		} else {
			pushed = q.lane1TCP.push(f, q.sess)
			if pushed {
				q.bytes1TCP += sz
			}
		}
	default:
		wasEmpty := q.lane2.count == 0
		pushed = q.lane2.push(f, q.sess)
		if pushed {
			if wasEmpty {
				q.lane2At = time.Now()
			}
			q.bytes2 += sz
		}
	}
	if !pushed {
		q.mu.Unlock()
		q.dropFrameResources(f)
		return false
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

func (q *schedQueue) popBatch(out []qframe) (batch []qframe, wait time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.lane0.count > 0 {
		return q.popLaneLocked(&q.lane0, &q.bytes0, out, 0, 0), 0
	}
	if q.lane1UDP.count > 0 || q.lane1TCP.count > 0 {
		if q.lane1UDP.count > 0 && (q.lane1TCP.count == 0 || !q.lastL1WasUDP) {
			// Cap UDP bytes per batch to half of maxBatchBytes so UDP floods
			// never starve interactive TCP writes in Lane 1 or control acks.
			maxUDP := q.maxBatchBytes / 2
			if maxUDP < 1500 {
				maxUDP = 1500
			}
			maxFrames := 0
			if q.lane1TCP.count > 0 {
				maxFrames = maxUDPFramesPerFairBatch
				q.lastL1WasUDP = true
			} else {
				q.lastL1WasUDP = false
			}
			return q.popLaneLocked(&q.lane1UDP, &q.bytes1UDP, out, maxUDP, maxFrames), 0
		}
		q.lastL1WasUDP = false
		return q.popLaneLocked(&q.lane1TCP, &q.bytes1TCP, out, 0, 0), 0
	}
	if q.lane2.count == 0 {
		return out[:0], -1
	}
	if q.coalesceWindow == 0 || q.bytes2 >= bulkImmediateFlushBytes || q.lane2.count >= 2 {
		return q.popLaneLocked(&q.lane2, &q.bytes2, out, 0, 0), 0
	}
	elapsed := time.Since(q.lane2At)
	if elapsed >= q.coalesceWindow {
		return q.popLaneLocked(&q.lane2, &q.bytes2, out, 0, 0), 0
	}
	return out[:0], q.coalesceWindow - elapsed
}

func (q *schedQueue) popLaneLocked(lane *laneBuf, laneBytes *int, out []qframe, maxUDPBytes, maxFrames int) []qframe {
	var popped, poppedUDP int
	out, popped, poppedUDP = lane.popInto(out, q.maxBatchBytes, maxUDPBytes, maxFrames, q.sess)
	*laneBytes -= popped
	if *laneBytes < 0 {
		*laneBytes = 0
	}
	q.udpCount -= poppedUDP
	if q.udpCount < 0 {
		q.udpCount = 0
	}
	return out
}

func (q *schedQueue) discardAll() {
	q.mu.Lock()
	q.closed = true
	q.lane0.discardAll(q.sess)
	q.lane1UDP.discardAll(q.sess)
	q.lane1TCP.discardAll(q.sess)
	q.lane2.discardAll(q.sess)
	q.bytes0 = 0
	q.bytes1UDP = 0
	q.bytes1TCP = 0
	q.bytes2 = 0
	q.udpCount = 0
	q.lastL1WasUDP = false
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *schedQueue) closeAndSalvageUDP(nowNs int64) []qframe {
	q.mu.Lock()
	q.closed = true
	q.lane0.discardAll(q.sess)
	salvaged := q.lane1UDP.salvageUDP(nowNs, q.sess)
	q.lane1TCP.discardAll(q.sess)
	q.lane2.discardAll(q.sess)
	q.bytes0 = 0
	q.bytes1UDP = 0
	q.bytes1TCP = 0
	q.bytes2 = 0
	q.udpCount = 0
	q.lastL1WasUDP = false
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return salvaged
}

func (q *schedQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *schedQueue) isClosed() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closed
}

func (q *schedQueue) depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes0 + q.bytes1UDP + q.bytes1TCP + q.bytes2
}
