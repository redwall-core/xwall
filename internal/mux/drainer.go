package mux

import (
	"time"

	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const drainFractionPercent = 85

// shouldRotateLink reports whether sc has reached its proactive age, byte, or
// AES-128-GCM record-count rotation threshold (3/4 of MaxRecordsAES128GCM).
func shouldRotateLink(sc *linkConn, now time.Time) bool {
	if sc.dead.Load() || sc.draining.Load() || sc.rotating.Load() {
		return false
	}
	age := now.Sub(sc.createdAt)
	if age >= sc.maxAge*drainFractionPercent/100 {
		return true
	}
	if sc.bytesOut.Load()+sc.bytesIn.Load() >= sc.maxBytes*drainFractionPercent/100 {
		return true
	}
	if sc.sealer != nil && sc.sealer.Cipher() == crypto.CipherAES128GCM {
		if lim := sc.sealer.Limit(); lim > 0 && sc.sealer.Seq() >= lim*3/4 {
			return true
		}
	}
	return false
}

// drainScan inspects every live link against its jittered age/byte/record
// thresholds and rotates any exceeding them, while also enforcing idle pool
// scale-down.
func (s *Session) drainScan() {
	if !s.isClient {
		return
	}
	now := time.Now()
	s.scaleDownIdleLinks(monoNowNs())
	for _, sc := range *s.snap.Load() {
		if !shouldRotateLink(sc, now) {
			continue
		}
		sc.rotating.Store(true)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			sc.rotating.Store(false)
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(old *linkConn) {
			defer s.wg.Done()
			s.rotateLink(old)
		}(sc)
	}
}

func (s *Session) rotateLink(old *linkConn) {
	if s.closedFlag.Load() {
		old.rotating.Store(false)
		return
	}
	lnk, sealer, opener, rtt, err := s.dialLink(s.ctx, old.role)
	if err != nil {
		old.rotating.Store(false)
		return
	}
	if aerr := s.attachLinkWithRTT(lnk, lnk.ID(), old.role, sealer, opener, rtt); aerr != nil {
		old.rotating.Store(false)
		return
	}
	old.draining.Store(true)
	s.graceCloseLink(old, s.drainCfg.Grace)
}
