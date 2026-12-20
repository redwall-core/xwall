package mux

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/wire"
)

// UDP-over-mux tuning constants.
const (
	MaxUDPFlowsPerSession     = 128
	MaxGlobalUDPFlows         = 512
	MaxUDPFlowsPerUser        = 256
	defaultUDPFlowIdleTimeout = 90 * time.Second
	maxQueuedUDPFrames        = 256
	udpMaxQueueAge            = 250 * time.Millisecond
	udpBufSize                = wire.MaxUDPPayload + 280

	UDPCloseNormal byte = 0x00
	UDPCloseError  byte = 0x01
)

// UDP flow sentinel errors returned when a flow is closed or over quota.
var (
	ErrUDPFlowClosed   = errors.New("xwall mux: udp flow closed")
	ErrTooManyUDPFlows = errors.New("xwall mux: udp flow limit reached")
)

var udpBufPool = sync.Pool{
	New: func() any { return new([udpBufSize]byte) },
}

func acquireUDPBuf() *[udpBufSize]byte {
	return udpBufPool.Get().(*[udpBufSize]byte)
}

func releaseUDPBuf(b *[udpBufSize]byte) {
	if b != nil {
		udpBufPool.Put(b)
	}
}

// UDPPacket holds one received UDP datagram and its wire address prefix inside
// a pooled buffer. Callers MUST invoke Release once done reading its slices.
type UDPPacket struct {
	buf      *[udpBufSize]byte
	sess     *Session
	addrLen  int
	totalLen int
}

// Raw returns the complete FrameUDPData payload (`AddrType || Addr || Port || Payload`).
func (p *UDPPacket) Raw() []byte {
	if p.buf == nil {
		return nil
	}
	return p.buf[:p.totalLen]
}

// AddrPrefix returns the wire address prefix (`AddrType || Addr || Port`).
func (p *UDPPacket) AddrPrefix() []byte {
	if p.buf == nil {
		return nil
	}
	return p.buf[:p.addrLen]
}

// Payload returns the UDP datagram payload bytes.
func (p *UDPPacket) Payload() []byte {
	if p.buf == nil {
		return nil
	}
	return p.buf[p.addrLen:p.totalLen]
}

// DecodeTarget parses the packet's wire address prefix into a Target.
func (p *UDPPacket) DecodeTarget() (Target, error) {
	if p.buf == nil {
		return Target{}, errors.New("xwall mux: empty udp packet")
	}
	t, _, err := DecodeTarget(p.buf[:p.addrLen])
	return t, err
}

// Release returns the packet's pooled backing buffer and releases its memory
// budget reservation. Safe to call multiple times.
func (p *UDPPacket) Release() {
	if p.buf != nil {
		releaseUDPBuf(p.buf)
		p.buf = nil
		if p.sess != nil {
			p.sess.addRingBytes(-udpBufSize)
			p.sess = nil
		}
	}
}

// UDPFlow represents one FullCone NAT UDP flow multiplexed over the session's
// carrier links without retransmission rings or head-of-line blocking.
type UDPFlow struct {
	id                uint32
	sess              *Session
	countedInRegistry bool

	rxMu   sync.Mutex
	rxCh   chan UDPPacket
	done   chan struct{}
	closed atomic.Bool

	lastActivityNs atomic.Int64
	closeOnce      sync.Once
}

func newUDPFlow(sess *Session, id uint32) *UDPFlow {
	f := &UDPFlow{
		id:   id,
		sess: sess,
		rxCh: make(chan UDPPacket, maxQueuedUDPFrames),
		done: make(chan struct{}),
	}
	f.lastActivityNs.Store(monoNowNs())
	return f
}

// ID returns the FlowID carried in FrameUDPData / FrameUDPClose headers.
func (f *UDPFlow) ID() uint32 { return f.id }

// UserName returns the authenticated user name owning this flow's session.
func (f *UDPFlow) UserName() string {
	if f.sess == nil {
		return ""
	}
	return f.sess.userName
}

// Done returns a channel closed when the UDP flow terminates.
func (f *UDPFlow) Done() <-chan struct{} { return f.done }

// IsClosed reports whether the UDP flow has been closed.
func (f *UDPFlow) IsClosed() bool { return f.closed.Load() }

// Touch updates the flow's idle activity timestamp.
func (f *UDPFlow) Touch() {
	f.lastActivityNs.Store(monoNowNs())
}

// Recv waits for the next inbound datagram or returns false when ctx, the flow,
// or the owning session is closed. On ok == true, the caller owns pkt and MUST
// call pkt.Release().
func (f *UDPFlow) Recv(ctx context.Context) (UDPPacket, bool) {
	select {
	case pkt := <-f.rxCh:
		return pkt, true
	case <-f.done:
		return UDPPacket{}, false
	case <-f.sess.done:
		return UDPPacket{}, false
	case <-ctx.Done():
		return UDPPacket{}, false
	}
}

// SendRaw queues a UDP datagram encoded with its wire address prefix onto the
// best non-bulk carrier link.
func (f *UDPFlow) SendRaw(addrPrefix, payload []byte) error {
	if f.closed.Load() || f.sess.isClosed() {
		return ErrUDPFlowClosed
	}
	if len(payload) > wire.MaxUDPPayload {
		return nil
	}
	addrLen, ok := wire.AddrPrefixLen(addrPrefix)
	if !ok || addrLen != len(addrPrefix) {
		return nil
	}
	totalLen := addrLen + len(payload)
	if totalLen > udpBufSize {
		return nil
	}

	buf := acquireUDPBuf()
	copy(buf[:addrLen], addrPrefix)
	copy(buf[addrLen:totalLen], payload)

	nowNs := monoNowNs()
	f.lastActivityNs.Store(nowNs)
	f.sess.lastStreamActivityNs.Store(nowNs)
	f.sess.enqueueUDPData(f.id, buf, totalLen, nowNs)
	return nil
}

// SendTo queues a UDP datagram addressed to target onto the best non-bulk link.
func (f *UDPFlow) SendTo(target Target, payload []byte) error {
	if f.closed.Load() || f.sess.isClosed() {
		return ErrUDPFlowClosed
	}
	if len(payload) > wire.MaxUDPPayload {
		return nil
	}
	buf := acquireUDPBuf()
	addrLen, ok := encodeTargetInto(buf[:], target)
	if !ok || addrLen+len(payload) > udpBufSize {
		releaseUDPBuf(buf)
		return nil
	}
	totalLen := addrLen + len(payload)
	copy(buf[addrLen:totalLen], payload)

	nowNs := monoNowNs()
	f.lastActivityNs.Store(nowNs)
	f.sess.lastStreamActivityNs.Store(nowNs)
	f.sess.enqueueUDPData(f.id, buf, totalLen, nowNs)
	return nil
}

// SendFromAddrPort queues a UDP datagram with an unmapped IPv4/IPv6 address
// directly into a pooled buffer with zero heap allocations.
func (f *UDPFlow) SendFromAddrPort(addr netip.Addr, port uint16, payload []byte) error {
	if f.closed.Load() || f.sess.isClosed() {
		return ErrUDPFlowClosed
	}
	if len(payload) > wire.MaxUDPPayload {
		return nil
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return nil
	}
	buf := acquireUDPBuf()
	var addrLen int
	if addr.Is4() {
		a4 := addr.As4()
		buf[0] = 0x01
		copy(buf[1:5], a4[:])
		binary.BigEndian.PutUint16(buf[5:7], port)
		addrLen = 7
	} else {
		a16 := addr.As16()
		buf[0] = 0x04
		copy(buf[1:17], a16[:])
		binary.BigEndian.PutUint16(buf[17:19], port)
		addrLen = 19
	}
	totalLen := addrLen + len(payload)
	copy(buf[addrLen:totalLen], payload)

	nowNs := monoNowNs()
	f.lastActivityNs.Store(nowNs)
	f.sess.lastStreamActivityNs.Store(nowNs)
	f.sess.enqueueUDPData(f.id, buf, totalLen, nowNs)
	return nil
}

// Close closes the UDP flow normally and notifies the peer via FrameUDPClose.
func (f *UDPFlow) Close() error {
	f.CloseWithReason(UDPCloseNormal)
	return nil
}

// CloseWithReason closes the UDP flow and transmits FrameUDPClose with reason.
func (f *UDPFlow) CloseWithReason(reason byte) {
	f.closeLocal(true, reason)
}

func (f *UDPFlow) closeLocal(sendFrame bool, reason byte) {
	f.closeOnce.Do(func() {
		f.rxMu.Lock()
		f.closed.Store(true)
		close(f.done)
		for {
			select {
			case pkt := <-f.rxCh:
				pkt.Release()
			default:
				goto drained
			}
		}
	drained:
		f.rxMu.Unlock()

		f.sess.removeUDPFlow(f)
		if f.countedInRegistry && f.sess != nil && f.sess.registry != nil {
			f.sess.registry.releaseUDPFlowSlot(f.sess.userStats)
		}
		if sendFrame {
			var inline [16]byte
			inline[0] = reason
			f.sess.enqueueUDPControl(qframe{
				typ:       frameUDPClose,
				streamID:  f.id,
				inlineLen: 1,
				inline:    inline,
			})
		}
	})
}

func (f *UDPFlow) deliver(framePayload []byte, addrLen int, nowNs int64) {
	if len(framePayload) < addrLen || len(framePayload) > udpBufSize || len(framePayload)-addrLen > wire.MaxUDPPayload {
		return
	}
	f.lastActivityNs.Store(nowNs)

	if f.sess != nil && !f.sess.tryReserveRingBytes(udpBufSize) {
		return
	}

	f.rxMu.Lock()
	if f.closed.Load() {
		f.rxMu.Unlock()
		if f.sess != nil {
			f.sess.addRingBytes(-udpBufSize)
		}
		return
	}
	buf := acquireUDPBuf()
	copy(buf[:len(framePayload)], framePayload)
	pkt := UDPPacket{
		buf:      buf,
		sess:     f.sess,
		addrLen:  addrLen,
		totalLen: len(framePayload),
	}
	select {
	case f.rxCh <- pkt:
	default:
		// Drop-tail when the application reader falls behind.
		releaseUDPBuf(buf)
		if f.sess != nil {
			f.sess.addRingBytes(-udpBufSize)
		}
	}
	f.rxMu.Unlock()
}

func encodeTargetInto(dst []byte, t Target) (int, bool) {
	switch t.AddrType {
	case 0x01:
		ip := net.ParseIP(t.Host).To4()
		if ip == nil || len(dst) < 7 {
			return 0, false
		}
		dst[0] = 0x01
		copy(dst[1:5], ip)
		binary.BigEndian.PutUint16(dst[5:7], t.Port)
		return 7, true
	case 0x03:
		dlen := len(t.Host)
		if dlen == 0 || dlen > 255 || len(dst) < 2+dlen+2 {
			return 0, false
		}
		dst[0] = 0x03
		dst[1] = byte(dlen) // #nosec G115 -- dlen bounded in [1, 255]
		copy(dst[2:2+dlen], t.Host)
		binary.BigEndian.PutUint16(dst[2+dlen:2+dlen+2], t.Port)
		return 2 + dlen + 2, true
	case 0x04:
		ip := net.ParseIP(t.Host)
		if ip == nil || ip.To4() != nil || len(dst) < 19 {
			return 0, false
		}
		dst[0] = 0x04
		copy(dst[1:17], ip.To16())
		binary.BigEndian.PutUint16(dst[17:19], t.Port)
		return 19, true
	default:
		return 0, false
	}
}

// OpenUDPFlow creates a client-side FullCone UDP flow over the session.
func (s *Session) OpenUDPFlow() (*UDPFlow, error) {
	if !s.isClient {
		return nil, errors.New("xwall mux: OpenUDPFlow is client-only")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	if len(s.udpFlows) >= MaxUDPFlowsPerSession {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w (%d)", ErrTooManyUDPFlows, MaxUDPFlowsPerSession)
	}
	id := s.allocUDPFlowIDLocked()
	flow := newUDPFlow(s, id)
	s.udpFlows[id] = flow
	s.mu.Unlock()

	s.lastStreamActivityNs.Store(monoNowNs())
	s.refreshIdlePoolTimeout()
	s.wakeAck()
	if s.isPoolBelowTarget(s.poolSize) {
		s.signalReplenish()
	}
	return flow, nil
}

// UDPFlowCount reports the number of active UDP flows tracked by this session.
func (s *Session) UDPFlowCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.udpFlows)
}

func (s *Session) allocUDPFlowIDLocked() uint32 {
	for {
		s.nextUDPFlowID++
		if s.nextUDPFlowID == 0 {
			s.nextUDPFlowID = 1
		}
		if _, exists := s.udpFlows[s.nextUDPFlowID]; exists {
			continue
		}
		if _, tomb := s.closedUDPFlows[s.nextUDPFlowID]; tomb {
			continue
		}
		return s.nextUDPFlowID
	}
}

func (s *Session) recordClosedUDPFlowLocked(id uint32, nowNs int64) {
	if s.closedUDPFlows == nil {
		s.closedUDPFlows = make(map[uint32]int64)
	}
	if s.closedUDPRing == nil {
		s.closedUDPRing = make([]uint32, maxClosedUDPFlowEntries)
	}
	s.purgeExpiredClosedUDPFlowsLocked(nowNs)
	exp := nowNs + int64(closedUDPFlowTTL)
	if _, exists := s.closedUDPFlows[id]; exists {
		s.closedUDPFlows[id] = exp
		// Move existing ID to the tail so FIFO head remains the oldest expiration.
		for i := 0; i < s.closedUDPCount; i++ {
			idx := (s.closedUDPHead + i) % maxClosedUDPFlowEntries
			if s.closedUDPRing[idx] == id {
				for j := i; j < s.closedUDPCount-1; j++ {
					dst := (s.closedUDPHead + j) % maxClosedUDPFlowEntries
					src := (s.closedUDPHead + j + 1) % maxClosedUDPFlowEntries
					s.closedUDPRing[dst] = s.closedUDPRing[src]
				}
				tail := (s.closedUDPHead + s.closedUDPCount - 1) % maxClosedUDPFlowEntries
				s.closedUDPRing[tail] = id
				break
			}
		}
		return
	}
	if s.closedUDPCount == maxClosedUDPFlowEntries {
		oldID := s.closedUDPRing[s.closedUDPHead]
		delete(s.closedUDPFlows, oldID)
		s.closedUDPRing[s.closedUDPHead] = id
		s.closedUDPHead = (s.closedUDPHead + 1) % maxClosedUDPFlowEntries
	} else {
		tail := (s.closedUDPHead + s.closedUDPCount) % maxClosedUDPFlowEntries
		s.closedUDPRing[tail] = id
		s.closedUDPCount++
	}
	s.closedUDPFlows[id] = exp
}

func (s *Session) purgeExpiredClosedUDPFlowsLocked(nowNs int64) {
	for s.closedUDPCount > 0 {
		oldestID := s.closedUDPRing[s.closedUDPHead]
		exp, ok := s.closedUDPFlows[oldestID]
		if ok && nowNs < exp {
			break
		}
		if ok {
			delete(s.closedUDPFlows, oldestID)
		}
		s.closedUDPRing[s.closedUDPHead] = 0
		s.closedUDPHead = (s.closedUDPHead + 1) % maxClosedUDPFlowEntries
		s.closedUDPCount--
	}
}

func (s *Session) removeUDPFlow(flow *UDPFlow) {
	nowNs := monoNowNs()
	s.mu.Lock()
	if cur, ok := s.udpFlows[flow.id]; ok && cur == flow {
		delete(s.udpFlows, flow.id)
	}
	if !s.closed {
		s.recordClosedUDPFlowLocked(flow.id, nowNs)
	}
	s.mu.Unlock()
}

func (s *Session) fillUDPFlows(dst []*UDPFlow) []*UDPFlow {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.udpFlows {
		dst = append(dst, f)
	}
	return dst
}

func (s *Session) pickUDPSocket(snap *map[uint32]*linkConn) *linkConn {
	nowNs := monoNowNs()

	var bestNB *linkConn
	bestNBDepth := -1
	var bestNBAct int32
	var bestNBRecv int64

	var bestAny *linkConn
	bestAnyDepth := -1
	var bestAnyAct int32
	var bestAnyRecv int64

	for _, sc := range *snap {
		if !s.linkEligible(sc) {
			continue
		}
		d := sc.queue.depth()
		act := sc.activeStreams.Load()
		recv := sc.lastRecvNs.Load()

		if bestAny == nil || d < bestAnyDepth || (d == bestAnyDepth && (act < bestAnyAct || (act == bestAnyAct && (recv > bestAnyRecv || (recv == bestAnyRecv && sc.id < bestAny.id))))) {
			bestAny = sc
			bestAnyDepth = d
			bestAnyAct = act
			bestAnyRecv = recv
		}
		if bulkUntil := sc.bulkActiveUntilNs.Load(); d < bulkQueueDepthThreshold && (nowNs > bulkUntil || bulkUntil-nowNs > int64(maxValidRTTSample)) {
			if bestNB == nil || d < bestNBDepth || (d == bestNBDepth && (act < bestNBAct || (act == bestNBAct && (recv > bestNBRecv || (recv == bestNBRecv && sc.id < bestNB.id))))) {
				bestNB = sc
				bestNBDepth = d
				bestNBAct = act
				bestNBRecv = recv
			}
		}
	}
	if bestNB != nil {
		return bestNB
	}
	return bestAny
}

func (s *Session) enqueueUDPData(flowID uint32, buf *[udpBufSize]byte, totalLen int, nowNs int64) {
	sc := s.pickUDPSocket(s.snap.Load())
	if sc == nil {
		releaseUDPBuf(buf)
		return
	}
	sc.udpActiveUntilNs.Store(nowNs + int64(udpActivityHold))
	sc.queue.push(qframe{
		typ:      frameUDPData,
		streamID: flowID,
		udpBuf:   buf,
		udpLen:   totalLen,
		queuedAt: nowNs,
	})
}

func (s *Session) enqueueUDPControl(f qframe) {
	snap := s.snap.Load()
	sc := s.pickUDPSocket(snap)
	if sc != nil && sc.queue.push(f) {
		return
	}
	for _, alt := range *snap {
		if alt == sc || !s.linkEligible(alt) {
			continue
		}
		if alt.queue.push(f) {
			return
		}
	}
}

func (s *Session) allowUDPClose(nowNs int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if elapsed := nowNs - s.udpCloseLastNs; elapsed > 0 {
		if add := int(elapsed * 64 / int64(time.Second)); add > 0 {
			s.udpCloseTokens = min(MaxUDPFlowsPerSession, s.udpCloseTokens+add)
			s.udpCloseLastNs += int64(add) * int64(time.Second) / 64
			if s.udpCloseTokens == MaxUDPFlowsPerSession {
				s.udpCloseLastNs = nowNs
			}
		}
	}
	if s.udpCloseTokens <= 0 {
		return false
	}
	s.udpCloseTokens--
	return true
}

func (s *Session) handleUDPData(f *wire.Frame, nowNs int64) {
	addrLen, ok := wire.AddrPrefixLen(f.Payload)
	if !ok || len(f.Payload) < addrLen || len(f.Payload)-addrLen > wire.MaxUDPPayload {
		return
	}
	var flow *UDPFlow
	var spawned bool

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	flow = s.udpFlows[f.StreamID]
	if flow == nil {
		if s.isClient {
			s.mu.Unlock()
			return
		}
		s.purgeExpiredClosedUDPFlowsLocked(nowNs)
		if exp, tombstoned := s.closedUDPFlows[f.StreamID]; tombstoned && nowNs < exp {
			s.mu.Unlock()
			return
		}
		if len(s.udpFlows) >= MaxUDPFlowsPerSession || s.acceptUDP == nil ||
			(s.registry != nil && !s.registry.tryAcquireUDPFlowForUser(s.userStats)) {
			s.mu.Unlock()
			if s.allowUDPClose(nowNs) {
				var inline [16]byte
				inline[0] = UDPCloseError
				s.enqueueUDPControl(qframe{
					typ:       frameUDPClose,
					streamID:  f.StreamID,
					inlineLen: 1,
					inline:    inline,
				})
			}
			return
		}
		flow = newUDPFlow(s, f.StreamID)
		flow.countedInRegistry = s.registry != nil
		s.udpFlows[f.StreamID] = flow
		s.wg.Add(1)
		spawned = true
	}
	s.mu.Unlock()

	if spawned {
		s.wakeAck()
		go func() {
			defer s.wg.Done()
			s.acceptUDP(flow)
		}()
	}

	flow.deliver(f.Payload, addrLen, nowNs)
}

func (s *Session) handleUDPClose(f *wire.Frame) {
	nowNs := monoNowNs()
	s.mu.Lock()
	if !s.closed {
		s.recordClosedUDPFlowLocked(f.StreamID, nowNs)
	}
	flow := s.udpFlows[f.StreamID]
	s.mu.Unlock()
	if flow != nil {
		flow.closeLocal(false, UDPCloseNormal)
	}
}

func (s *Session) reapIdleUDPFlows(_ time.Time, buf []*UDPFlow) []*UDPFlow {
	nowNs := monoNowNs()
	s.mu.Lock()
	s.purgeExpiredClosedUDPFlowsLocked(nowNs)
	s.mu.Unlock()
	if s.udpIdleTimeout <= 0 {
		return buf[:0]
	}
	limitNs := int64(s.udpIdleTimeout)
	buf = s.fillUDPFlows(buf[:0])
	for _, flow := range buf {
		if nowNs-flow.lastActivityNs.Load() >= limitNs {
			flow.CloseWithReason(UDPCloseNormal)
		}
	}
	clear(buf)
	return buf[:0]
}
