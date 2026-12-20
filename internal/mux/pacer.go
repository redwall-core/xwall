package mux

import (
	"sync"
	"sync/atomic"
	"time"
)

// uploadPacerBurstBytes is the 128 KiB per-session token-bucket burst allowance
// for server-side upload shaping (ServerConfig.MaxUploadMbps).
const uploadPacerBurstBytes = 128 << 10

const (
	// uploadInteractiveBurstBytes bounds the short interactive small-frame burst
	// allowed to bypass bulk debt on non-bulk streams (<= 4 KiB per stream,
	// frames < 512 B). Its bytes are still debited from the main session bucket
	// so total session upload never exceeds MaxUploadMbps.
	uploadInteractiveBurstBytes = 16 << 10
	uploadInteractiveMaxRateBPS = 8 << 10
	uploadPacerMinSleep         = time.Millisecond
	uploadPacerMaxSlice         = 100 * time.Millisecond
)

// uploadTokenBucket is a lock-safe per-session byte token bucket that paces
// server-side TCP stream delivery without blocking the carrier reader loop
// (so Lane-0 control/close and Lane-1 UDP bypass it, and genuine interactive
// small TCP bursts bypass bulk debt within a tight interactive allowance).
type uploadTokenBucket struct {
	mu               sync.Mutex
	ratePerSec       float64
	burst            float64
	tokens           float64
	interactiveRate  float64
	interactiveBurst float64
	interactiveToks  float64
	lastRefill       time.Time
}

func newUploadTokenBucket(mbps float64) *uploadTokenBucket {
	if mbps <= 0 {
		return nil
	}
	rate := mbps * 1_000_000.0 / 8.0
	burst := float64(uploadPacerBurstBytes)
	iRate := rate * 0.05
	if iRate > uploadInteractiveMaxRateBPS {
		iRate = uploadInteractiveMaxRateBPS
	}
	iBurst := float64(uploadInteractiveBurstBytes)
	if iBurst > burst {
		iBurst = burst
	}
	return &uploadTokenBucket{
		ratePerSec:       rate,
		burst:            burst,
		tokens:           burst,
		interactiveRate:  iRate,
		interactiveBurst: iBurst,
		interactiveToks:  iBurst,
		lastRefill:       time.Now(),
	}
}

func (b *uploadTokenBucket) refillLocked(now time.Time) {
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed <= 0 {
		return
	}
	b.tokens += elapsed * b.ratePerSec
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.interactiveToks += elapsed * b.interactiveRate
	if b.interactiveToks > b.interactiveBurst {
		b.interactiveToks = b.interactiveBurst
	}
	b.lastRefill = now
}

// tryInteractive attempts to serve a small (< 512 B) read on a non-bulk stream
// without blocking behind bulk debt. Bytes are always debited from both the
// interactive allowance and the main session bucket so total session upload
// stays bounded by MaxUploadMbps.
func (b *uploadTokenBucket) tryInteractive(n int) bool {
	if b == nil || n <= 0 {
		return true
	}
	need := float64(n)
	b.mu.Lock()
	b.refillLocked(time.Now())
	if b.interactiveToks < need {
		b.mu.Unlock()
		return false
	}
	b.interactiveToks -= need
	b.tokens -= need
	b.mu.Unlock()
	return true
}

// wait consumes n bytes from the per-session bucket upfront (recording any
// unpaid deficit as negative token debt even if deadline expires early) and
// sleeps in bounded slices until the reservation is paid, done is closed, or
// deadline expires. Sub-millisecond deficits return immediately while carrying
// the debt forward so high-rate buckets (e.g. 1000 Mbps) avoid timer
// quantization throughput loss.
func (b *uploadTokenBucket) wait(done <-chan struct{}, deadline time.Time, n int) {
	b.waitDynamic(done, nil, nil, deadline, n)
}

func (b *uploadTokenBucket) waitDynamic(done <-chan struct{}, wake <-chan struct{}, deadlineNs *atomic.Int64, initialDeadline time.Time, n int) {
	if b == nil || n <= 0 {
		return
	}
	select {
	case <-done:
		return
	default:
	}

	b.mu.Lock()
	now := time.Now()
	b.refillLocked(now)
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		b.mu.Unlock()
		return
	}
	waitSec := (-b.tokens) / b.ratePerSec
	waitDur := time.Duration(waitSec * float64(time.Second))
	b.mu.Unlock()

	if waitDur < uploadPacerMinSleep {
		return
	}

	target := now.Add(waitDur)
	for {
		select {
		case <-done:
			return
		default:
		}
		rem := time.Until(target)
		if rem <= 0 {
			return
		}
		dl := initialDeadline
		if deadlineNs != nil {
			if ns := deadlineNs.Load(); ns == 0 {
				dl = time.Time{}
			} else {
				dl = time.Unix(0, ns)
			}
		}
		if !dl.IsZero() {
			dlRem := time.Until(dl)
			if dlRem <= 0 {
				return
			}
			if dlRem < rem {
				rem = dlRem
			}
		}
		sleepDur := rem
		if sleepDur > uploadPacerMaxSlice {
			sleepDur = uploadPacerMaxSlice
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-done:
			timer.Stop()
			return
		case <-wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}
