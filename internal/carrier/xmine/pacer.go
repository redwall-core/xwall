package xmine

import (
	"context"
	"sync"
	"time"
)

const (
	// pacerBurstBytes is the 128 KiB token-bucket burst allowance for
	// max_upload_mbps shaping on both client and server sides.
	pacerBurstBytes = 128 << 10
	// pacerBypassSmallBytes exempts tiny control/ACK/ping envelopes from
	// upload bandwidth pacing so latency and SessionClose stay unaffected.
	pacerBypassSmallBytes = 256
)

// tokenPacer is a lock-safe byte-level token bucket for optional upload
// throughput capping (max_upload_mbps).
type tokenPacer struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	lastRefill time.Time
}

func newTokenPacer(mbps float64) *tokenPacer {
	if mbps <= 0 {
		return nil
	}
	rate := mbps * 1_000_000.0 / 8.0
	burst := float64(pacerBurstBytes)
	return &tokenPacer{
		ratePerSec: rate,
		burst:      burst,
		tokens:     burst,
		lastRefill: time.Now(),
	}
}

// Wait consumes n bytes from the bucket, sleeping if necessary until tokens
// accumulate, ctx is cancelled, or abortCh is closed.
func (p *tokenPacer) Wait(ctx context.Context, abortCh <-chan struct{}, n int) error {
	if p == nil || n <= 0 {
		return nil
	}
	need := float64(n)
	for {
		select {
		case <-abortCh:
			return nil
		default:
		}
		p.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(p.lastRefill).Seconds()
		if elapsed > 0 {
			p.tokens += elapsed * p.ratePerSec
			if p.tokens > p.burst {
				p.tokens = p.burst
			}
			p.lastRefill = now
		}
		if p.tokens >= need {
			p.tokens -= need
			p.mu.Unlock()
			return nil
		}
		deficit := need - p.tokens
		if p.tokens > 0 {
			// Consume currently available tokens immediately so large chunks
			// (e.g. > burst) still make forward progress without livelock.
			need -= p.tokens
			p.tokens = 0
		}
		waitSec := deficit / p.ratePerSec
		if waitSec > 0.25 {
			// Sleep in bounded slices so cancellation stays responsive and
			// refills remain smooth.
			waitSec = 0.25
		}
		waitDur := time.Duration(waitSec * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		p.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-abortCh:
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
