package h2

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	// DefaultMaxEachPostBytes is the default maximum payload size per finite
	// packet-up POST request (256 KiB).
	DefaultMaxEachPostBytes = 256 << 10
	// MinMaxEachPostBytes is the minimum configurable max_each_post_bytes (64 KiB).
	MinMaxEachPostBytes = 64 << 10
	// MaxMaxEachPostBytes is the maximum configurable max_each_post_bytes (4 MiB).
	MaxMaxEachPostBytes = 4 << 20

	packetUpReorderWindow      = 32
	packetUpMaxReorderBytes    = 8 << 20
	packetUpMaxReorderBytesCap = 16 << 20
	defaultMaxPacketUpLinks    = 4096
)

type chunkDeliverResult uint8

const (
	chunkDelivered chunkDeliverResult = iota
	chunkDuplicate
	chunkClosed
	chunkOverflow
)

type packetUpInitHandoff struct {
	respPkt        []byte
	pending        *crypto.PendingServerHandshake
	lnk            *packetUpServerLink
	releaseConfirm func()
}

type serverChunk struct {
	buf  *packetUpBuf
	data []byte
}

// packetUpServerLink implements carrier.Link for server-side h2_mode="packet-up":
// a long-lived HTTP GET downlink paired with bounded finite POST uplink chunks
// authenticated by per-link HMAC-SHA384 tokens and reordered in strict sequence.
type packetUpServerLink struct {
	id       uint32
	caps     carrier.Capabilities
	srv      *Server
	uplinkID [crypto.PacketUpUplinkIDLen]byte

	w             http.ResponseWriter
	flusher       http.Flusher
	wmu           sync.Mutex
	handlerMu     sync.Mutex
	handlerExited bool
	writeActive   bool
	writeEpoch    atomic.Uint64

	rmu         sync.Mutex
	curChunkBuf *packetUpBuf
	curChunk    []byte

	mu              sync.Mutex
	macKey          [crypto.PacketUpMACKeyLen]byte
	nextSeq         uint64
	pending         map[uint64]serverChunk
	readyChunks     []serverChunk
	bufferedBytes   int
	maxReorderBytes int
	readyCh         chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newPacketUpServerLink(srv *Server, id uint32, maxBatch int, uplinkID [crypto.PacketUpUplinkIDLen]byte, macKey [crypto.PacketUpMACKeyLen]byte, initialNextSeq uint64) *packetUpServerLink {
	maxReorder := packetUpMaxReorderBytes
	if srv != nil {
		if dynamic := srv.maxPacketUpPostBytes() * 4; dynamic > maxReorder {
			maxReorder = dynamic
		}
		if maxReorder > packetUpMaxReorderBytesCap {
			maxReorder = packetUpMaxReorderBytesCap
		}
	}
	return &packetUpServerLink{
		id: id,
		caps: carrier.Capabilities{
			Direction:        carrier.DirectionBidirectional,
			MaxBatchBytes:    maxBatch,
			NativeKeepalive:  false,
			BufferedDownlink: true,
		},
		srv:             srv,
		uplinkID:        uplinkID,
		macKey:          macKey,
		nextSeq:         initialNextSeq,
		pending:         make(map[uint64]serverChunk),
		maxReorderBytes: maxReorder,
		readyCh:         make(chan struct{}, 1),
		doneCh:          make(chan struct{}),
	}
}

func (l *packetUpServerLink) ID() uint32                         { return l.id }
func (l *packetUpServerLink) Capabilities() carrier.Capabilities { return l.caps }

func (l *packetUpServerLink) attachDownlink(w http.ResponseWriter, flusher http.Flusher) {
	l.handlerMu.Lock()
	l.w = w
	l.flusher = flusher
	l.handlerMu.Unlock()
}

func (l *packetUpServerLink) verifyChunkMAC(seq uint64, tag [crypto.GateMACLen]byte) bool {
	l.mu.Lock()
	if l.closed.Load() {
		l.mu.Unlock()
		return false
	}
	ok := crypto.VerifyPacketUpToken(l.uplinkID, seq, tag, l.macKey[:])
	l.mu.Unlock()
	return ok
}

func (l *packetUpServerLink) deliverChunk(seq uint64, body []byte) chunkDeliverResult {
	return l.deliverChunkPooled(seq, serverChunk{data: body})
}

func (l *packetUpServerLink) deliverChunkPooled(seq uint64, chunk serverChunk) chunkDeliverResult {
	l.mu.Lock()
	if l.closed.Load() {
		l.mu.Unlock()
		return chunkClosed
	}
	if seq < l.nextSeq {
		l.mu.Unlock()
		return chunkDuplicate
	}
	if _, exists := l.pending[seq]; exists {
		l.mu.Unlock()
		return chunkDuplicate
	}
	if seq-l.nextSeq >= packetUpReorderWindow || l.bufferedBytes+len(chunk.data) > l.maxReorderBytes {
		l.mu.Unlock()
		_ = l.Close()
		return chunkOverflow
	}
	l.bufferedBytes += len(chunk.data)
	if seq == l.nextSeq {
		l.readyChunks = append(l.readyChunks, chunk)
		l.nextSeq++
		for {
			next, ok := l.pending[l.nextSeq]
			if !ok {
				break
			}
			delete(l.pending, l.nextSeq)
			l.readyChunks = append(l.readyChunks, next)
			l.nextSeq++
		}
		l.mu.Unlock()
		select {
		case l.readyCh <- struct{}{}:
		default:
		}
		return chunkDelivered
	}
	l.pending[seq] = chunk
	l.mu.Unlock()
	return chunkDelivered
}

func (l *packetUpServerLink) popReadyChunk(ctx context.Context) (serverChunk, error) {
	for {
		l.mu.Lock()
		if len(l.readyChunks) > 0 {
			chunk := l.readyChunks[0]
			l.readyChunks[0] = serverChunk{}
			l.readyChunks = l.readyChunks[1:]
			if len(l.readyChunks) == 0 {
				l.readyChunks = nil
			}
			l.bufferedBytes -= len(chunk.data)
			if l.bufferedBytes < 0 {
				l.bufferedBytes = 0
			}
			l.mu.Unlock()
			return chunk, nil
		}
		if l.closed.Load() {
			l.mu.Unlock()
			return serverChunk{}, carrier.ErrLinkClosed
		}
		l.mu.Unlock()

		select {
		case <-l.readyCh:
		case <-l.doneCh:
			return serverChunk{}, carrier.ErrLinkClosed
		case <-ctx.Done():
			return serverChunk{}, ctx.Err()
		}
	}
}

func (l *packetUpServerLink) releaseCurChunkLocked() {
	putPacketUpBuf(l.curChunkBuf)
	l.curChunkBuf = nil
	l.curChunk = nil
}

func (l *packetUpServerLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}
	l.rmu.Lock()
	defer l.rmu.Unlock()
	if l.closed.Load() {
		l.releaseCurChunkLocked()
		return 0, carrier.ErrLinkClosed
	}
	for len(l.curChunk) == 0 {
		l.releaseCurChunkLocked()
		chunk, err := l.popReadyChunk(ctx)
		if err != nil {
			return 0, err
		}
		l.curChunkBuf = chunk.buf
		l.curChunk = chunk.data
	}
	if len(l.curChunk) < 4 {
		l.releaseCurChunkLocked()
		_ = l.Close()
		return 0, io.ErrUnexpectedEOF
	}
	msgLen := binary.BigEndian.Uint32(l.curChunk[:4])
	if msgLen > maxCarrierMessageBytes {
		l.releaseCurChunkLocked()
		_ = l.Close()
		return 0, ErrMessageTooLarge
	}
	if int(msgLen) > len(l.curChunk)-4 {
		l.releaseCurChunkLocked()
		_ = l.Close()
		return 0, io.ErrUnexpectedEOF
	}
	if int(msgLen) > len(dst) {
		return 0, fmt.Errorf("%w: need %d, have %d", carrier.ErrShortBuffer, msgLen, len(dst))
	}
	payload := l.curChunk[4 : 4+msgLen]
	copy(dst[:msgLen], payload)
	l.curChunk = l.curChunk[4+msgLen:]
	if len(l.curChunk) == 0 {
		l.releaseCurChunkLocked()
	}
	return int(msgLen), nil
}

func (l *packetUpServerLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if maxBatch := l.caps.MaxBatchBytes; maxBatch > 0 && len(payload) > maxBatch {
		return carrier.ErrBatchTooLarge
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	dl, hasDL := ctx.Deadline()
	l.handlerMu.Lock()
	if l.closed.Load() || l.handlerExited || l.w == nil {
		l.handlerMu.Unlock()
		return carrier.ErrLinkClosed
	}
	l.writeActive = true
	epoch := l.writeEpoch.Add(1)
	if hasDL {
		_ = http.NewResponseController(l.w).SetWriteDeadline(dl)
	}
	l.handlerMu.Unlock()

	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			l.expireWriterIfEpoch(epoch)
		})
	}
	err := writeMessage(l.w, l.flusher, false, payload)
	if stopCancel != nil {
		stopCancel()
	}
	l.handlerMu.Lock()
	l.writeActive = false
	l.writeEpoch.Add(1)
	if l.w != nil && !l.closed.Load() && !l.handlerExited {
		_ = http.NewResponseController(l.w).SetWriteDeadline(time.Time{})
	}
	l.handlerMu.Unlock()
	if err != nil && l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	return err
}

func (l *packetUpServerLink) markHandlerExited() {
	l.handlerMu.Lock()
	l.handlerExited = true
	l.handlerMu.Unlock()
}

func (l *packetUpServerLink) expireWriterIfEpoch(epoch uint64) {
	l.handlerMu.Lock()
	if l.writeEpoch.Load() == epoch && !l.handlerExited && l.w != nil {
		_ = http.NewResponseController(l.w).SetWriteDeadline(time.Now())
	}
	l.handlerMu.Unlock()
}

func (l *packetUpServerLink) waitWriterIdle() {
	l.wmu.Lock()
	l.wmu.Unlock() //nolint:staticcheck // barrier until active SendBatch returns
}

func (l *packetUpServerLink) Close() error {
	l.closeOnce.Do(func() {
		l.handlerMu.Lock()
		l.closed.Store(true)
		if l.writeActive && !l.handlerExited && l.w != nil {
			_ = http.NewResponseController(l.w).SetWriteDeadline(time.Now())
		}
		l.handlerMu.Unlock()

		l.mu.Lock()
		clear(l.macKey[:])
		for _, ch := range l.pending {
			putPacketUpBuf(ch.buf)
		}
		for _, ch := range l.readyChunks {
			putPacketUpBuf(ch.buf)
		}
		l.pending = nil
		l.readyChunks = nil
		l.bufferedBytes = 0
		l.mu.Unlock()

		close(l.doneCh)
		if l.srv != nil {
			l.srv.unregisterPacketUpLink(l.uplinkID, l)
		}
	})
	return nil
}

func (s *Server) maxPacketUpPostBytes() int {
	if s.cfg.MaxPacketUpPostBytes > 0 {
		return s.cfg.MaxPacketUpPostBytes
	}
	return MaxMaxEachPostBytes
}

func (s *Server) maxPacketUpLinks() int {
	if s.cfg.MaxPacketUpLinks > 0 {
		return s.cfg.MaxPacketUpLinks
	}
	if n := s.cfg.MaxConcurrentHandshakes * 8; n > defaultMaxPacketUpLinks {
		return n
	}
	return defaultMaxPacketUpLinks
}

func (s *Server) registerPacketUpLink(id [crypto.PacketUpUplinkIDLen]byte, lnk *packetUpServerLink) bool {
	s.packetUpMu.Lock()
	defer s.packetUpMu.Unlock()
	if s.closed.Load() {
		return false
	}
	if _, exists := s.packetUpLinks[id]; exists {
		return false
	}
	if len(s.packetUpLinks) >= s.maxPacketUpLinks() {
		return false
	}
	s.packetUpLinks[id] = lnk
	return true
}

func (s *Server) unregisterPacketUpLink(id [crypto.PacketUpUplinkIDLen]byte, lnk *packetUpServerLink) {
	s.packetUpMu.Lock()
	if cur, ok := s.packetUpLinks[id]; ok && cur == lnk {
		delete(s.packetUpLinks, id)
	}
	s.packetUpMu.Unlock()
}

func (s *Server) lookupPacketUpLink(id [crypto.PacketUpUplinkIDLen]byte) *packetUpServerLink {
	s.packetUpMu.RLock()
	lnk := s.packetUpLinks[id]
	s.packetUpMu.RUnlock()
	return lnk
}

func (s *Server) closeAllPacketUpLinks() {
	s.packetUpMu.Lock()
	links := make([]*packetUpServerLink, 0, len(s.packetUpLinks))
	for id, lnk := range s.packetUpLinks {
		links = append(links, lnk)
		delete(s.packetUpLinks, id)
	}
	s.packetUpMu.Unlock()
	for _, lnk := range links {
		_ = lnk.Close()
	}
}

func (s *Server) serveRateLimitedDecoy(w http.ResponseWriter, r *http.Request, forceClose bool) {
	if !s.allowPreGate(r) {
		if forceClose && r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		writeDefault404(w, s.cfg.TLSCert == "")
		return
	}
	s.serveDecoyNoBodyDrain(w, r, forceClose)
}

func (s *Server) handlePacketUpChunkPOST(w http.ResponseWriter, r *http.Request, tok string) {
	uplinkID, seq, tag, ok := crypto.ParsePacketUpToken(tok)
	if !ok || seq == 0 {
		s.serveRateLimitedDecoy(w, r, true)
		return
	}
	lnk := s.lookupPacketUpLink(uplinkID)
	if lnk == nil || !lnk.verifyChunkMAC(seq, tag) {
		s.serveRateLimitedDecoy(w, r, true)
		return
	}

	maxPost := s.maxPacketUpPostBytes()
	if r.ContentLength == 0 || r.ContentLength > int64(maxPost) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	rc := http.NewResponseController(w)
	if s.cfg.ConfirmTimeout > 0 {
		_ = rc.SetReadDeadline(time.Now().Add(s.cfg.ConfirmTimeout))
	}
	chunk, err := readBoundedBodyPooled(r.Body, r.ContentLength, maxPost)
	if s.cfg.ConfirmTimeout > 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}
	if err != nil || len(chunk.data) == 0 || len(chunk.data) > maxPost {
		putPacketUpBuf(chunk.buf)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	switch lnk.deliverChunkPooled(seq, chunk) {
	case chunkDelivered:
		writePacketUpAck(w)
	case chunkDuplicate:
		putPacketUpBuf(chunk.buf)
		writePacketUpAck(w)
	case chunkClosed, chunkOverflow:
		putPacketUpBuf(chunk.buf)
		s.serveDecoyNoBodyDrain(w, r, true)
	}
}

func readBoundedBody(r io.Reader, contentLen int64, maxBytes int) ([]byte, error) {
	chunk, err := readBoundedBodyPooled(r, contentLen, maxBytes)
	if err != nil {
		putPacketUpBuf(chunk.buf)
		return nil, err
	}
	if chunk.buf != nil {
		out := make([]byte, len(chunk.data))
		copy(out, chunk.data)
		putPacketUpBuf(chunk.buf)
		return out, nil
	}
	return chunk.data, nil
}

// readBoundedBodyPooled reads up to maxBytes from r. When contentLen is known and
// within [1, maxBytes], it borrows a pooled buffer (for <= 256 KiB chunks) and
// reads in full chunks instead of growing from 512 B (which triggers extra
// HTTP/2 WINDOW_UPDATE frames and copies).
func readBoundedBodyPooled(r io.Reader, contentLen int64, maxBytes int) (serverChunk, error) {
	if contentLen > 0 && contentLen <= int64(maxBytes) {
		bp, buf := getPacketUpBuf(int(contentLen))
		if _, err := io.ReadFull(r, buf); err != nil {
			putPacketUpBuf(bp)
			return serverChunk{}, err
		}
		var extra [1]byte
		n, err := r.Read(extra[:])
		if n > 0 {
			over := make([]byte, len(buf)+1)
			copy(over, buf)
			over[len(buf)] = extra[0]
			putPacketUpBuf(bp)
			return serverChunk{data: over}, nil
		}
		if err != nil && err != io.EOF {
			putPacketUpBuf(bp)
			return serverChunk{}, err
		}
		return serverChunk{buf: bp, data: buf}, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	return serverChunk{data: data}, err
}

// writePacketUpAck sends an empty 204 No Content acknowledgement. Using 204
// (rather than 200 with Content-Length: 0) ensures HTTP/1.1->HTTP/2 reverse
// proxies with proxy_buffering off mark the response header-only and never
// emit a trailing 0-byte DATA frame after HEADERS(END_STREAM).
func writePacketUpAck(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePacketUpInitPOST(w http.ResponseWriter, r *http.Request, key splitWaitKey, gateUser string, uplinkID [crypto.PacketUpUplinkIDLen]byte, macKey [crypto.PacketUpMACKeyLen]byte) {
	defer clear(macKey[:])
	releaseAuth, ok := s.acquirePreAuthSlot(r)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	released := false
	releaseOnce := func() {
		if !released {
			released = true
			releaseAuth()
		}
	}
	defer releaseOnce()

	maxPost := s.maxPacketUpPostBytes()
	if r.ContentLength == 0 || r.ContentLength > int64(maxPost) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	rc := http.NewResponseController(w)
	if s.cfg.InitTimeout > 0 {
		if derr := rc.SetReadDeadline(time.Now().Add(s.cfg.InitTimeout)); derr != nil {
			s.serveDecoyNoBodyDrain(w, r, false)
			return
		}
	}
	chunk, err := readBoundedBodyPooled(r.Body, r.ContentLength, maxPost)
	defer putPacketUpBuf(chunk.buf)
	if s.cfg.InitTimeout > 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}
	body := chunk.data
	if err != nil || len(body) < 4 || len(body) > maxPost {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	initLen := binary.BigEndian.Uint32(body[:4])
	if initLen == 0 || initLen > crypto.ClientInitMaxLen || int(4+initLen) != len(body) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	respPkt, pending, err := s.cfg.SrvCtx.AcceptClientInit(body[4:4+initLen], time.Now())
	if err != nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseOnce()

	cleanupPending := func() {
		if pending != nil {
			s.cfg.SrvCtx.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
			pending.ClearKeys()
			pending = nil
		}
	}

	if pending.UserName != gateUser {
		cleanupPending()
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseConfirm, ok := s.acquireConfirmSlot(pending.UserName)
	if !ok {
		cleanupPending()
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	var confirmOnce sync.Once
	releaseConfirmOnce := func() {
		confirmOnce.Do(releaseConfirm)
	}

	ent := s.joinSplitPOST(key, true)
	if ent == nil {
		releaseConfirmOnce()
		cleanupPending()
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	defer func() {
		s.removeSplitFromMap(ent)
		ent.closePostDone()
	}()

	lnk := newPacketUpServerLink(s, s.allocLinkID(), s.splitMaxBatchBytes(), uplinkID, macKey, 1)
	if !s.registerPacketUpLink(uplinkID, lnk) {
		_ = lnk.Close()
		releaseConfirmOnce()
		cleanupPending()
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	handoff := &packetUpInitHandoff{
		respPkt:        respPkt,
		pending:        pending,
		lnk:            lnk,
		releaseConfirm: releaseConfirmOnce,
	}
	ent.packetUpReady <- handoff

	reclaimIfUnused := func() {
		select {
		case h := <-ent.packetUpReady:
			_ = h.lnk.Close()
			h.releaseConfirm()
			if h.pending != nil {
				s.cfg.SrvCtx.Replay.AbortPending(h.pending.EphPub, h.pending.Timestamp, h.pending.PendingGen)
				h.pending.ClearKeys()
			}
		default:
		}
	}

	pairTimer := time.NewTimer(s.cfg.ConfirmTimeout)
	defer pairTimer.Stop()
	select {
	case <-ent.respFlushed:
		if ent.respFailed.Load() {
			s.removeAndCloseSplitEntry(ent)
			s.serveDecoyNoBodyDrain(w, r, true)
			return
		}
	case <-ent.getDone:
		reclaimIfUnused()
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-pairTimer.C:
		s.removeAndCloseSplitEntry(ent)
		reclaimIfUnused()
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-r.Context().Done():
		s.removeAndCloseSplitEntry(ent)
		reclaimIfUnused()
		return
	}

	writePacketUpAck(w)
}

func (s *Server) finishPacketUpGET(w http.ResponseWriter, r *http.Request, flusher http.Flusher, ent *pendingSplitEntry, releaseOnce func()) {
	initWait := time.NewTimer(s.cfg.InitTimeout + s.cfg.ConfirmTimeout)
	defer initWait.Stop()

	var handoff *packetUpInitHandoff
	select {
	case handoff = <-ent.packetUpReady:
	case <-ent.postDone:
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-initWait.C:
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-r.Context().Done():
		s.removeAndCloseSplitEntry(ent)
		return
	}
	initWait.Stop()
	releaseOnce()

	lnk := handoff.lnk
	pending := handoff.pending
	confirmed := false
	defer func() {
		handoff.releaseConfirm()
		if !confirmed && pending != nil {
			s.cfg.SrvCtx.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
			pending.ClearKeys()
		}
	}()

	s.removeSplitFromMap(ent)
	lnk.attachDownlink(w, flusher)
	defer func() {
		_ = lnk.Close()
		lnk.waitWriterIdle()
		lnk.markHandlerExited()
	}()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if werr := writeMessage(w, flusher, false, handoff.respPkt); werr != nil {
		ent.respFailed.Store(true)
		close(ent.respFlushed)
		return
	}
	close(ent.respFlushed)

	confirmCtx := r.Context()
	var confirmCancel context.CancelFunc
	if s.cfg.ConfirmTimeout > 0 {
		confirmCtx, confirmCancel = context.WithTimeout(confirmCtx, s.cfg.ConfirmTimeout)
		defer confirmCancel()
	}

	var confirmBuf [crypto.ClientConfirmMaxLen + 32]byte
	cn, cerr := lnk.RecvBatch(confirmCtx, confirmBuf[:])
	if cerr != nil {
		return
	}

	confirmed = true
	peer, err := s.cfg.SrvCtx.CompleteClientConfirm(pending, confirmBuf[:cn], time.Now())
	handoff.releaseConfirm()
	if err != nil {
		return
	}
	defer peer.ClearKeys()
	if peer.Mode != crypto.CarrierH2Split || peer.Role != crypto.RoleBidirectional {
		return
	}

	sealer, opener, err := serverDataCiphers(peer)
	if err != nil {
		return
	}
	if aerr := s.cfg.OnLink(lnk, peer, sealer, opener); aerr != nil {
		sealer.ClearKeys()
		opener.ClearKeys()
		return
	}

	select {
	case <-lnk.doneCh:
	case <-r.Context().Done():
		_ = lnk.Close()
	}
}

var _ carrier.Link = (*packetUpServerLink)(nil)
