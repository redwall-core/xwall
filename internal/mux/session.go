package mux

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

type frameType = wire.FrameType

const (
	frameOpenStream   = wire.FrameOpenStream
	frameStreamData   = wire.FrameStreamData
	frameStreamAck    = wire.FrameStreamAck
	frameResumeStream = wire.FrameResumeStream
	frameCloseStream  = wire.FrameCloseStream
	framePing         = wire.FramePing
	framePong         = wire.FramePong
	frameUDPData      = wire.FrameUDPData
	frameUDPClose     = wire.FrameUDPClose
)

const (
	defaultPoolSize                = 1
	defaultStartTimeout            = 10 * time.Second
	defaultPingInterval            = 25 * time.Second
	defaultScanInterval            = 50 * time.Millisecond
	defaultMinFrozenSocketSilence  = 2500 * time.Millisecond
	defaultMaxFrozenSocketSilence  = 8000 * time.Millisecond
	defaultAsyncFrozenSilence      = 30 * time.Second
	defaultAsyncMaxFrozenSilence   = 120 * time.Second
	defaultReplyBlackholeSilence   = 3500 * time.Millisecond
	defaultReplyBlackholeProbe     = 3000 * time.Millisecond
	defaultBufferedReplySilence    = 12 * time.Second
	defaultBufferedE2EProbeTimeout = 4 * time.Second
	defaultBufferedMinStallTimeout = 10 * time.Second
	defaultBufferedMaxStallTimeout = 16 * time.Second
	bufferedDownlinkFlushBytes     = 4096
	bufferedDownlinkEscalateBytes  = 16384
	bufferedDownlinkMinFlushDelay  = 250 * time.Millisecond
	bufferedDownlinkMaxFlushDelay  = 400 * time.Millisecond
	bufferedDownlinkEscalateDelay  = 600 * time.Millisecond
	defaultPoolDialStagger         = 600 * time.Millisecond
	defaultSessionIdleTimeout      = 300 * time.Second
	defaultIdlePoolTimeout         = 120 * time.Second
	defaultMaxMemoryMB             = 256
	stallScanInterval              = 500 * time.Millisecond
	defaultMinStallAckTimeout      = 3 * time.Second
	defaultMaxStallAckTimeout      = 6 * time.Second
	defaultAsyncMinStallTimeout    = 15 * time.Second
	defaultAsyncMaxStallTimeout    = 45 * time.Second
	maxValidRTTSample              = 10 * time.Second
	bulkActivityHold               = 500 * time.Millisecond
	bulkWindowDuration             = 250 * time.Millisecond
	bulkWindowThreshold            = 64 * 1024
	bulkQueueDepthThreshold        = 16384
	udpActivityHold                = 2 * time.Second
	initialDialBackoff             = 1 * time.Second
	initialActiveOutageDialBackoff = 250 * time.Millisecond
	maxDialBackoff                 = 15 * time.Second
	// maxOpenInitialCap is 0 so initial payloads (e.g. SOCKS5 TLS ClientHello)
	// traverse Stream.Write and receive full per-stream fragmentation + padding.
	maxOpenInitialCap          = 0
	linkWriteTimeout           = 30 * time.Second
	asyncLinkWriteTimeout      = 60 * time.Second
	asymmetricSendStallTimeout = 5 * time.Second
	maxTxH2PingDeferrals       = 12
	maxPendingFramesPerStream  = 1024
	maxDefaultBatchPayload     = crypto.DefaultMaxFramesPerEnvelope

	migRetxBurstBytes   int64 = 64 << 20
	migRetxRatePerSec   int64 = 32 << 20
	stallRetxBurstBytes int64 = 16 << 20
	stallRetxRatePerSec int64 = 16 << 20
)

// Session, socket, stream, and closed-tombstone limits.
const (
	MaxStreamsPerSession    = 256
	MaxSessions             = 1024
	MaxSessionsPerUser      = 64
	MaxSocketsPerSession    = 40
	MaxGlobalSockets        = 4096
	MaxGlobalStreams        = 1024
	MaxSocketsPerUser       = 128
	MaxStreamsPerUser       = 512
	maxClosedStreamEntries  = 512
	closedStreamTTL         = 30 * time.Second
	maxClosedUDPFlowEntries = 4096
	closedUDPFlowTTL        = 30 * time.Second
)

type closedStreamEntry struct {
	reason      byte
	expiresNs   int64
	lastReplyNs int64
	attachRetry bool
}

// Registry and session quota sentinel errors.
var (
	ErrTooManySessions = errors.New("xwall mux: active server session limit reached")
	ErrTooManySockets  = errors.New("xwall mux: active link limit reached")
	ErrTooManyStreams  = errors.New("xwall mux: active stream limit reached")
	ErrUserRevoked     = errors.New("xwall mux: user credential revoked")
)

var procStart = time.Now()

func monoNowNs() int64 {
	return int64(time.Since(procStart) + time.Second)
}

// LinkDialer establishes one fully handshaked carrier Link for a client session,
// returning the Link, data-phase Sealer and Opener, and measured handshake RTT.
type LinkDialer func(ctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error)

// DrainConfig controls proactive link rotation.
type DrainConfig struct {
	MaxAge       time.Duration
	AgeJitter    time.Duration
	MaxBytes     int64
	BytesJitter  int64
	Grace        time.Duration
	ScanInterval time.Duration
}

func (d *DrainConfig) withDefaults() DrainConfig {
	out := *d
	if out.MaxAge == 0 {
		out.MaxAge = 20 * time.Minute
	}
	if out.AgeJitter == 0 && out.MaxAge == 20*time.Minute {
		out.AgeJitter = 5 * time.Minute
	}
	if out.MaxBytes == 0 {
		out.MaxBytes = 250 << 20
	}
	if out.BytesJitter == 0 && out.MaxBytes == 250<<20 {
		out.BytesJitter = 50 << 20
	}
	if out.Grace == 0 {
		out.Grace = 5 * time.Second
	}
	if out.ScanInterval == 0 {
		out.ScanInterval = time.Second
	}
	return out
}

// ClientConfig parameterizes a client-side mux Session.
type ClientConfig struct {
	Dial                  LinkDialer
	SessionID             [crypto.SessionIDLen]byte
	PoolSize              int
	StartTimeout          time.Duration
	Split                 bool
	Drain                 DrainConfig
	IdlePoolTimeout       time.Duration
	PingInterval          time.Duration
	ScanInterval          time.Duration
	FrozenSocketSilence   time.Duration
	ReplyBlackholeSilence time.Duration
	PoolDialStagger       time.Duration
	StallAckTimeout       time.Duration
	UDPIdleTimeout        time.Duration
}

// ServerConfig parameterizes server-side mux sessions.
type ServerConfig struct {
	Accept               func(s *Stream)
	AcceptUDP            func(f *UDPFlow)
	ScanInterval         time.Duration
	FrozenSocketSilence  time.Duration
	IdleTimeout          time.Duration
	ZeroGrace            time.Duration
	StallAckTimeout      time.Duration
	UDPIdleTimeout       time.Duration
	MaxMemoryMB          int
	MaxSessionsPerUser   int
	MaxSocketsPerSession int
	MaxGlobalSockets     int
	MaxGlobalUDPFlows    int
	MaxGlobalStreams     int
	PingInterval         time.Duration
	// MaxUploadMbps optionally caps server-side inbound Lane-2 bulk TCP upload
	// throughput per session (aggregate across all bulk streams in the session,
	// 128 KiB burst). Lane-0 control/close and Lane-1 UDP/interactive TCP bypass it.
	MaxUploadMbps float64
	UserAllowed   func(userName string, credGen uint64) bool
}

type linkConn struct {
	id                uint32
	role              crypto.SocketRole
	link              carrier.Link
	caps              carrier.Capabilities
	sealer            *crypto.Sealer
	opener            *crypto.Opener
	queue             *schedQueue
	sess              *Session
	writerDone        chan struct{}
	readerDone        chan struct{}
	countedInRegistry bool
	regReleaseOnce    sync.Once

	dead              atomic.Bool
	draining          atomic.Bool
	rotating          atomic.Bool
	rotTriggered      atomic.Bool
	srvDrainSent      atomic.Bool
	wantCloseNotify   atomic.Bool
	wantSessionClose  atomic.Bool
	peerSessionClosed atomic.Bool
	sealerBroken      atomic.Bool
	nativePinging     atomic.Bool
	txProbeInFlight   atomic.Bool
	suspectFrozen     atomic.Bool

	createdAt time.Time
	maxAge    time.Duration
	maxBytes  int64
	bytesOut  atomic.Int64
	bytesIn   atomic.Int64

	lastRecvNs           atomic.Int64
	lastWriteNs          atomic.Int64
	writeInFlightSinceNs atomic.Int64
	firstUnackedWriteNs  atomic.Int64
	probeSentNs          atomic.Int64
	replyProbeSentNs     atomic.Int64
	replyProbeOkUntilNs  atomic.Int64
	replyProbeBackoff    atomic.Int32
	h2PingOkStreak       atomic.Int32
	txH2PingOkCount      atomic.Int32
	pingPendingNs        atomic.Int64
	pingBaseActNs        atomic.Int64
	nextPingNs           atomic.Int64
	pongVal              atomic.Uint64
	pongQueued           atomic.Bool
	bulkActiveUntilNs    atomic.Int64
	udpActiveUntilNs     atomic.Int64
	srttNs               atomic.Int64
	activeStreams        atomic.Int32

	rxBulkWinStartNs int64
	rxBulkWinBytes   int64
	txBulkWinStartNs int64
	txBulkWinBytes   int64

	rttMu          sync.Mutex
	rttProbeActive bool
	rttProbeStream uint32
	rttProbeEndOff uint64
	rttProbeSentNs int64
}

func (sc *linkConn) releaseRegistrySlot() {
	if sc.countedInRegistry && sc.sess != nil && sc.sess.registry != nil {
		sc.regReleaseOnce.Do(func() {
			sc.sess.registry.releaseSocketSlot(sc.sess.userStats)
		})
	}
}

func (sc *linkConn) clearUnackedWrite() {
	sc.firstUnackedWriteNs.Store(0)
	sc.probeSentNs.Store(0)
}

func (sc *linkConn) noteBulkWindow(winStartNs, winBytes *int64, n, nowNs int64) {
	if n <= 0 {
		return
	}
	if *winStartNs == 0 || nowNs < *winStartNs || nowNs-*winStartNs > int64(bulkWindowDuration) {
		*winStartNs = nowNs
		*winBytes = 0
	}
	*winBytes += n
	if *winBytes >= bulkWindowThreshold {
		sc.bulkActiveUntilNs.Store(nowNs + int64(bulkActivityHold))
	}
}

func (sc *linkConn) armRTTProbe(streamID uint32, endOff uint64, nowNs int64) {
	if streamID == 0 {
		return
	}
	sc.rttMu.Lock()
	if !sc.rttProbeActive || nowNs < sc.rttProbeSentNs || nowNs-sc.rttProbeSentNs > int64(maxValidRTTSample) {
		sc.rttProbeActive = true
		sc.rttProbeStream = streamID
		sc.rttProbeEndOff = endOff
		sc.rttProbeSentNs = nowNs
	}
	sc.rttMu.Unlock()
}

func (sc *linkConn) maybeRecordAckRTT(streamID uint32, acked uint64, nowNs int64) {
	sc.rttMu.Lock()
	if !sc.rttProbeActive || sc.rttProbeStream != streamID || acked < sc.rttProbeEndOff {
		sc.rttMu.Unlock()
		return
	}
	sentNs := sc.rttProbeSentNs
	sc.rttProbeActive = false
	sc.rttMu.Unlock()
	if nowNs > sentNs {
		sc.recordRTT(time.Duration(nowNs - sentNs))
	}
}

func (sc *linkConn) recordRTT(sample time.Duration) {
	if sample <= 0 || sample > maxValidRTTSample {
		return
	}
	s := int64(sample)
	for {
		old := sc.srttNs.Load()
		var next int64
		if old <= 0 {
			next = s
		} else {
			next = (old*7 + s) / 8
		}
		if sc.srttNs.CompareAndSwap(old, next) {
			return
		}
	}
}

func adaptiveMidStreamBlackhole(srtt time.Duration) time.Duration {
	if srtt <= 0 {
		return 2500 * time.Millisecond
	}
	limit := 10 * srtt
	if limit < 2500*time.Millisecond {
		return 2500 * time.Millisecond
	}
	if limit > 5000*time.Millisecond {
		return 5000 * time.Millisecond
	}
	return limit
}

func adaptiveBlackholeProbeTimeout(srtt time.Duration) time.Duration {
	if srtt <= 0 {
		return 1200 * time.Millisecond
	}
	limit := 6 * srtt
	if limit < 1200*time.Millisecond {
		return 1200 * time.Millisecond
	}
	if limit > 3000*time.Millisecond {
		return 3000 * time.Millisecond
	}
	return limit
}

// adaptiveNativeProbeTimeout returns a tight hop-by-hop H2 PING timeout for
// BufferedDownlink carriers so frozen TCP downlinks are detected quickly
// without false-killing healthy links (which answer H2 PING in ~1 RTT).
func adaptiveNativeProbeTimeout(srtt time.Duration) time.Duration {
	if srtt <= 0 {
		return 750 * time.Millisecond
	}
	limit := 5 * srtt
	if limit < 750*time.Millisecond {
		return 750 * time.Millisecond
	}
	if limit > 2000*time.Millisecond {
		return 2000 * time.Millisecond
	}
	return limit
}

// adaptiveBufferedFlushDelay returns how long the server waits for any inbound
// peer traffic (ACK or next request) after a small (<4 KiB) downlink write on
// a BufferedDownlink carrier before emitting a FlushPad. Waiting >=3*SRTT
// (clamped to [250ms, 400ms]) avoids bloating normal streaming CDNs (like
// Cloudflare) while still flushing genuinely 4 KiB-buffered edges well under 1s.
func adaptiveBufferedFlushDelay(srtt time.Duration) time.Duration {
	if srtt <= 0 {
		return bufferedDownlinkMinFlushDelay
	}
	d := 3 * srtt
	if d < bufferedDownlinkMinFlushDelay {
		return bufferedDownlinkMinFlushDelay
	}
	if d > bufferedDownlinkMaxFlushDelay {
		return bufferedDownlinkMaxFlushDelay
	}
	return d
}

// adaptiveBufferedNativeSilence returns how long a BufferedDownlink carrier
// with carrier.Pinger stays silent before triggering a non-destructive H2 PING.
func adaptiveBufferedNativeSilence(srtt time.Duration, activeDownload bool) time.Duration {
	if activeDownload {
		if srtt <= 0 {
			return 800 * time.Millisecond
		}
		limit := 6 * srtt
		if limit < 800*time.Millisecond {
			return 800 * time.Millisecond
		}
		if limit > 1500*time.Millisecond {
			return 1500 * time.Millisecond
		}
		return limit
	}
	if srtt <= 0 {
		return 1000 * time.Millisecond
	}
	limit := 8 * srtt
	if limit < 1000*time.Millisecond {
		return 1000 * time.Millisecond
	}
	if limit > 2000*time.Millisecond {
		return 2000 * time.Millisecond
	}
	return limit
}

func adaptiveSilenceLimit(srtt time.Duration, asyncStorage bool) time.Duration {
	if asyncStorage {
		if srtt <= 0 {
			return defaultAsyncFrozenSilence
		}
		limit := 16 * srtt
		if limit < defaultAsyncFrozenSilence {
			return defaultAsyncFrozenSilence
		}
		if limit > defaultAsyncMaxFrozenSilence {
			return defaultAsyncMaxFrozenSilence
		}
		return limit
	}
	if srtt <= 0 {
		return defaultMinFrozenSocketSilence
	}
	limit := 12 * srtt
	if limit < defaultMinFrozenSocketSilence {
		return defaultMinFrozenSocketSilence
	}
	if limit > defaultMaxFrozenSocketSilence {
		return defaultMaxFrozenSocketSilence
	}
	return limit
}

func adaptiveStallTimeout(srtt time.Duration, asyncStorage, bufferedDownlink bool) time.Duration {
	if asyncStorage {
		if srtt <= 0 {
			return defaultAsyncMinStallTimeout
		}
		limit := 6 * srtt
		if limit < defaultAsyncMinStallTimeout {
			return defaultAsyncMinStallTimeout
		}
		if limit > defaultAsyncMaxStallTimeout {
			return defaultAsyncMaxStallTimeout
		}
		return limit
	}
	if bufferedDownlink {
		if srtt <= 0 {
			return defaultBufferedMinStallTimeout
		}
		limit := 12 * srtt
		if limit < defaultBufferedMinStallTimeout {
			return defaultBufferedMinStallTimeout
		}
		if limit > defaultBufferedMaxStallTimeout {
			return defaultBufferedMaxStallTimeout
		}
		return limit
	}
	if srtt <= 0 {
		return defaultMinStallAckTimeout
	}
	limit := 10 * srtt
	if limit < defaultMinStallAckTimeout {
		return defaultMinStallAckTimeout
	}
	if limit > defaultMaxStallAckTimeout {
		return defaultMaxStallAckTimeout
	}
	return limit
}

// Session is one logical mux session binding a set of carrier Links under a
// single 64-bit SessionID.
type Session struct {
	id       [crypto.SessionIDLen]byte
	isClient bool

	ctx    context.Context
	cancel context.CancelFunc
	done   <-chan struct{}

	mu                 sync.Mutex
	links              map[uint32]*linkConn
	streams            map[uint32]*Stream
	closedStreams      map[uint32]closedStreamEntry
	closedRing         [maxClosedStreamEntries]uint32
	closedHead         int
	closedCount        int
	unknownCloseTokens int
	unknownCloseLastNs int64
	udpCloseTokens     int
	udpCloseLastNs     int64
	udpFlows           map[uint32]*UDPFlow
	closedUDPFlows     map[uint32]int64
	closedUDPRing      []uint32
	closedUDPHead      int
	closedUDPCount     int
	started            bool
	closed             bool

	retxMu          sync.Mutex
	migRetxTokens   int64
	migRetxLastNs   int64
	stallRetxTokens int64
	stallRetxLastNs int64

	snap atomic.Pointer[map[uint32]*linkConn]

	nextStreamID  uint32
	nextUDPFlowID uint32

	dial                 LinkDialer
	poolSize             int
	startTimeout         time.Duration
	split                bool
	drainCfg             DrainConfig
	idlePoolTimeout      time.Duration
	pingEvery            time.Duration
	scanEvery            time.Duration
	frozenSilence        time.Duration
	replyBlackhole       time.Duration
	customReplyBlackhole bool
	poolDialStagger      time.Duration
	stallAckTimeout      time.Duration
	udpIdleTimeout       time.Duration
	uploadPacer          *uploadTokenBucket
	accept               func(s *Stream)
	acceptUDP            func(f *UDPFlow)
	registry             *ServerRegistry
	userName             string
	userStats            *userCounters

	replenishNow        chan struct{}
	drainNow            chan struct{}
	ackWake             chan struct{}
	watchWake           chan struct{}
	pingWake            chan struct{}
	ackSleeping         atomic.Bool
	watchSleeping       atomic.Bool
	asyncStorage        atomic.Bool
	closedFlag          atomic.Bool
	peerKickClose       atomic.Bool
	cleanIdleScaledDown atomic.Bool
	pingerStarted       bool

	dialErrMu    sync.Mutex // leaf lock: never acquire another lock while holding
	lastDialErr  error
	fatalDialErr error

	lastActivityNs         atomic.Int64
	lastStreamActivityNs   atomic.Int64
	idleTimeoutJitteredNs  atomic.Int64
	lastPongRecvNs         atomic.Int64
	splitUplinkSilentKills atomic.Int32
	totalRetxBytes         atomic.Uint64
	nonceExhaustedCount    atomic.Uint64
	maxSocketsCap          int

	wg sync.WaitGroup
}

func newSession(parent context.Context, id [crypto.SessionIDLen]byte, isClient bool) *Session {
	ctx, cancel := context.WithCancel(parent)
	nowNs := monoNowNs()
	s := &Session{
		id:                 id,
		isClient:           isClient,
		ctx:                ctx,
		cancel:             cancel,
		done:               ctx.Done(),
		links:              make(map[uint32]*linkConn),
		streams:            make(map[uint32]*Stream),
		closedStreams:      make(map[uint32]closedStreamEntry),
		unknownCloseTokens: MaxStreamsPerSession,
		unknownCloseLastNs: nowNs,
		udpCloseTokens:     MaxUDPFlowsPerSession,
		udpCloseLastNs:     nowNs,
		migRetxTokens:      migRetxBurstBytes,
		migRetxLastNs:      nowNs,
		stallRetxTokens:    stallRetxBurstBytes,
		stallRetxLastNs:    nowNs,
		udpFlows:           make(map[uint32]*UDPFlow),
		scanEvery:          defaultScanInterval,
		udpIdleTimeout:     defaultUDPFlowIdleTimeout,
		maxSocketsCap:      MaxSocketsPerSession,
		replenishNow:       make(chan struct{}, 1),
		drainNow:           make(chan struct{}, 1),
		ackWake:            make(chan struct{}, 1),
		watchWake:          make(chan struct{}, 1),
		pingWake:           make(chan struct{}, 1),
	}
	s.lastActivityNs.Store(nowNs)
	s.lastStreamActivityNs.Store(nowNs)
	empty := make(map[uint32]*linkConn)
	s.snap.Store(&empty)
	return s
}

// NewClientSession creates a client-side mux session. Start must be called to
// establish the initial link pool.
func NewClientSession(parent context.Context, cfg ClientConfig) (*Session, error) {
	if cfg.Dial == nil {
		return nil, errors.New("xwall mux: client config requires a LinkDialer")
	}
	sid := cfg.SessionID
	if sid == ([crypto.SessionIDLen]byte{}) {
		var err error
		sid, err = crypto.GenerateSessionID()
		if err != nil {
			return nil, err
		}
	}
	s := newSession(parent, sid, true)
	s.dial = cfg.Dial
	s.poolSize = cfg.PoolSize
	if s.poolSize <= 0 {
		s.poolSize = defaultPoolSize
	}
	s.startTimeout = cfg.StartTimeout
	if s.startTimeout <= 0 {
		s.startTimeout = defaultStartTimeout
	}
	s.split = cfg.Split
	s.drainCfg = cfg.Drain.withDefaults()
	if cfg.IdlePoolTimeout == 0 {
		s.idlePoolTimeout = defaultIdlePoolTimeout
	} else if cfg.IdlePoolTimeout > 0 {
		s.idlePoolTimeout = cfg.IdlePoolTimeout
	}
	s.refreshIdlePoolTimeout()
	s.pingEvery = cfg.PingInterval
	if s.pingEvery == 0 {
		s.pingEvery = defaultPingInterval
	}
	s.scanEvery = cfg.ScanInterval
	if s.scanEvery == 0 {
		s.scanEvery = defaultScanInterval
	}
	s.frozenSilence = cfg.FrozenSocketSilence
	if s.frozenSilence < 0 {
		s.frozenSilence = 0
	}
	s.replyBlackhole = cfg.ReplyBlackholeSilence
	switch {
	case s.replyBlackhole == 0:
		s.replyBlackhole = defaultReplyBlackholeSilence
	case s.replyBlackhole < 0:
		s.replyBlackhole = 0
	default:
		s.customReplyBlackhole = true
	}
	if cfg.PoolDialStagger == 0 {
		s.poolDialStagger = defaultPoolDialStagger
	} else if cfg.PoolDialStagger > 0 {
		s.poolDialStagger = cfg.PoolDialStagger
	}
	s.stallAckTimeout = cfg.StallAckTimeout
	if s.stallAckTimeout < 0 {
		s.stallAckTimeout = 0
	}
	if cfg.UDPIdleTimeout < 0 {
		s.udpIdleTimeout = 0
	} else if cfg.UDPIdleTimeout > 0 {
		s.udpIdleTimeout = cfg.UDPIdleTimeout
	}
	return s, nil
}

// Start launches background workers and establishes the initial carrier pool.
func (s *Session) Start() error {
	if !s.isClient {
		return errors.New("xwall mux: Start is client-only")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = true
	s.wg.Add(3)
	s.mu.Unlock()

	go s.ackScanner()
	go s.watchdog()
	go s.poolReplenisher()
	s.signalReplenish()

	deadline := time.Now().Add(s.startTimeout)
	for time.Now().Before(deadline) {
		if len(*s.snap.Load()) > 0 {
			return nil
		}
		if ferr := s.getFatalDialErr(); ferr != nil {
			_ = s.Close()
			return fmt.Errorf("xwall mux: initial link pool did not come up: %w", ferr)
		}
		select {
		case <-s.done:
			if ferr := s.getFatalDialErr(); ferr != nil {
				return fmt.Errorf("xwall mux: initial link pool did not come up: %w", ferr)
			}
			return ErrSessionClosed
		case <-time.After(10 * time.Millisecond):
		}
	}
	if ferr := s.getFatalDialErr(); ferr != nil {
		return fmt.Errorf("xwall mux: initial link pool did not come up: %w", ferr)
	}
	if lerr := s.getLastDialErr(); lerr != nil {
		return fmt.Errorf("xwall mux: initial link pool did not come up: %w", lerr)
	}
	return errors.New("xwall mux: initial link pool did not come up")
}

func (s *Session) setLastDialErr(err error, fatal bool) {
	s.dialErrMu.Lock()
	s.lastDialErr = err
	if fatal && s.fatalDialErr == nil {
		s.fatalDialErr = err
	}
	s.dialErrMu.Unlock()
}

func (s *Session) clearLastDialErr() {
	s.dialErrMu.Lock()
	s.lastDialErr = nil
	s.dialErrMu.Unlock()
}

func (s *Session) getLastDialErr() error {
	s.dialErrMu.Lock()
	err := s.lastDialErr
	s.dialErrMu.Unlock()
	return err
}

func (s *Session) getFatalDialErr() error {
	s.dialErrMu.Lock()
	err := s.fatalDialErr
	s.dialErrMu.Unlock()
	return err
}

func isPermanentDialErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, carrier.ErrPermanent) {
		return true
	}
	var (
		uaErr x509.UnknownAuthorityError
		ciErr x509.CertificateInvalidError
		hnErr x509.HostnameError
		srErr x509.SystemRootsError
	)
	return errors.As(err, &uaErr) || errors.As(err, &ciErr) || errors.As(err, &hnErr) || errors.As(err, &srErr)
}

func isAuthRejectedDialErr(err error) bool {
	return err != nil && errors.Is(err, carrier.ErrAuthRejected)
}

// SessionID returns the session's 64-bit random identifier.
func (s *Session) SessionID() [crypto.SessionIDLen]byte { return s.id }

// TotalRetxBytes returns cumulative retransmitted payload bytes queued on this session.
func (s *Session) TotalRetxBytes() uint64 { return s.totalRetxBytes.Load() }

// NonceExhaustedCount returns how many times SealEnvelope hit ErrNonceExhausted on this session.
func (s *Session) NonceExhaustedCount() uint64 { return s.nonceExhaustedCount.Load() }

func (s *Session) recordNonceExhausted() {
	s.nonceExhaustedCount.Add(1)
	if s.registry != nil {
		s.registry.nonceExhaustedCount.Add(1)
	}
}

func (s *Session) addRetxBytes(n uint64) {
	if n == 0 {
		return
	}
	s.totalRetxBytes.Add(n)
	if s.registry != nil {
		s.registry.totalRetxBytes.Add(n)
	}
}

func (s *Session) isClosed() bool {
	return s.closedFlag.Load()
}

// Close shuts down the session, sends best-effort encrypted close_notify
// envelopes, closes all links, waits for workers, and releases all buffers.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.closedFlag.Store(true)
	type closeWriter struct {
		sc   *linkConn
		done <-chan struct{}
	}
	links := make([]carrier.Link, 0, len(s.links))
	notifyLinks := make([]carrier.Link, 0, len(s.links))
	abortLinks := make([]carrier.Link, 0, len(s.links))
	writers := make([]closeWriter, 0, len(s.links))
	wantSessClose := s.isClient || s.peerKickClose.Load()
	hasAsyncWriter := false
	for _, sc := range s.links {
		if !sc.dead.Load() && !sc.peerSessionClosed.Load() {
			if wantSessClose {
				sc.wantSessionClose.Store(true)
			}
			sc.wantCloseNotify.Store(true)
			notifyLinks = append(notifyLinks, sc.link)
			if sc.caps.AsyncStorage {
				hasAsyncWriter = true
			}
		} else if !sc.dead.Load() && sc.peerSessionClosed.Load() {
			abortLinks = append(abortLinks, sc.link)
		}
		sc.queue.close()
		links = append(links, sc.link)
		writers = append(writers, closeWriter{sc: sc, done: sc.writerDone})
	}
	flows := make([]*UDPFlow, 0, len(s.udpFlows))
	for _, flow := range s.udpFlows {
		flows = append(flows, flow)
	}
	s.mu.Unlock()

	for _, l := range abortLinks {
		if ca, ok := l.(carrier.ClosingAborter); ok {
			ca.AbortClose()
		}
	}
	for _, l := range notifyLinks {
		if cn, ok := l.(carrier.ClosingNotifier); ok {
			cn.BeginClose()
		}
	}

	writerWait := 150 * time.Millisecond
	if hasAsyncWriter {
		writerWait = 3 * time.Second
	}
	deadline := time.NewTimer(writerWait)
	timedOut := false
	remIdx := 0
	for i, w := range writers {
		if timedOut {
			break
		}
		select {
		case <-w.done:
			remIdx = i + 1
		case <-deadline.C:
			timedOut = true
			remIdx = i
		}
	}
	deadline.Stop()

	// Under heavy CPU contention (e.g. -race), an unblocked writerLoop may be
	// preempted past 150ms before flushing EnvelopeFlagSessionClose. Give
	// unblocked writers (writeInFlightSinceNs == 0) an extra grace window while
	// still bounding blocked writers at 150ms.
	if timedOut {
		grace := time.NewTimer(500 * time.Millisecond)
		graceExpired := false
		for _, w := range writers[remIdx:] {
			if graceExpired {
				break
			}
			if w.sc.dead.Load() || !w.sc.wantCloseNotify.Load() || w.sc.writeInFlightSinceNs.Load() != 0 {
				continue
			}
			select {
			case <-w.done:
			case <-grace.C:
				graceExpired = true
			}
		}
		grace.Stop()
	}

	// If any writerLoop exited cleanly before Close() set wantCloseNotify (for
	// example, due to an external context race while idle), seal and enqueue
	// close_notify directly now that writerLoop has terminated.
	var fallbackEnvBuf [crypto.EnvelopeOverhead]byte
	for _, w := range writers {
		if w.sc.dead.Load() || !w.sc.wantCloseNotify.Load() || w.sc.sealerBroken.Load() {
			continue
		}
		select {
		case <-w.done:
			s.sendCloseNotify(w.sc, fallbackEnvBuf[:])
		default:
		}
	}

	s.cancel()
	for _, flow := range flows {
		flow.closeLocal(false, UDPCloseNormal)
	}
	s.mu.Lock()
	for _, sc := range s.links {
		sc.dead.Store(true)
		sc.releaseRegistrySlot()
	}
	s.mu.Unlock()
	for _, l := range links {
		if l != nil {
			_ = l.Close()
		}
	}
	s.wg.Wait()

	s.mu.Lock()
	for id, st := range s.streams {
		st.mu.Lock()
		st.setPinLocked(nil)
		st.releaseResourcesLocked()
		st.closeResetChLocked()
		st.releaseRegistrySlot()
		st.mu.Unlock()
		delete(s.streams, id)
	}
	clear(s.closedStreams)
	s.closedHead = 0
	s.closedCount = 0
	clear(s.closedUDPFlows)
	s.closedUDPRing = nil
	s.closedUDPHead = 0
	s.closedUDPCount = 0
	remFlows := make([]*UDPFlow, 0, len(s.udpFlows))
	for _, flow := range s.udpFlows {
		remFlows = append(remFlows, flow)
	}
	for _, w := range writers {
		w.sc.sealer.ClearKeys()
		w.sc.opener.ClearKeys()
	}
	for _, sc := range s.links {
		sc.sealer.ClearKeys()
		sc.opener.ClearKeys()
	}
	clear(s.links)
	s.mu.Unlock()
	for _, flow := range remFlows {
		flow.closeLocal(false, UDPCloseNormal)
	}
	return nil
}

func (s *Session) dialLink(ctx context.Context, role crypto.SocketRole) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
	return s.dial(ctx, role.Direction())
}

func (s *Session) wakeAck() {
	select {
	case s.ackWake <- struct{}{}:
	default:
	}
}

func (s *Session) wakeWatch() {
	select {
	case s.watchWake <- struct{}{}:
	default:
	}
}

func (s *Session) isAsyncStorage() bool {
	return s.asyncStorage.Load()
}

func (s *Session) addRingBytes(delta int64) {
	if s.registry != nil {
		s.registry.totalRingBytes.Add(delta)
		if s.userStats != nil {
			s.userStats.ringBytes.Add(delta)
		}
	}
}

func (s *Session) tryReserveRingBytes(n int64) bool {
	if s == nil || s.registry == nil {
		return true
	}
	return s.registry.TryReserveRingBytesForUser(s.userStats, n)
}

func (s *Session) tryReserveResizeBytes(n int64) bool {
	if s == nil || s.registry == nil {
		return true
	}
	return s.registry.tryReserveResizeBytesForUser(s.userStats, n)
}

func (s *Session) addControlRingBytes(delta int64) {
	if s.registry != nil {
		s.registry.addControlRingBytesForUser(s.userStats, delta)
	}
}

func (s *Session) tryReserveControlBytes(n int64) bool {
	if s == nil || s.registry == nil {
		return true
	}
	return s.registry.tryReserveControlBytesForUser(s.userStats, n)
}

const maxRetxBucketElapsed = int64(10 * time.Second)

func (s *Session) allowRetransmitBytes(n int, isDeadMigration bool) bool {
	return s.allowRetransmitBytesAt(n, isDeadMigration, monoNowNs())
}

func (s *Session) allowRetransmitBytesAt(n int, isDeadMigration bool, nowNs int64) bool {
	if n <= 0 {
		return true
	}
	s.retxMu.Lock()
	defer s.retxMu.Unlock()

	if isDeadMigration {
		if elapsed := nowNs - s.migRetxLastNs; elapsed > 0 {
			if elapsed > maxRetxBucketElapsed {
				elapsed = maxRetxBucketElapsed
			}
			add := elapsed * migRetxRatePerSec / int64(time.Second)
			if add > 0 {
				s.migRetxTokens = min(migRetxBurstBytes, s.migRetxTokens+add)
				s.migRetxLastNs = nowNs
			}
		}
		if s.migRetxTokens < int64(n) {
			return false
		}
		s.migRetxTokens -= int64(n)
		return true
	}

	if elapsed := nowNs - s.stallRetxLastNs; elapsed > 0 {
		if elapsed > maxRetxBucketElapsed {
			elapsed = maxRetxBucketElapsed
		}
		add := elapsed * stallRetxRatePerSec / int64(time.Second)
		if add > 0 {
			s.stallRetxTokens = min(stallRetxBurstBytes, s.stallRetxTokens+add)
			s.stallRetxLastNs = nowNs
		}
	}
	if s.stallRetxTokens < int64(n) {
		return false
	}
	s.stallRetxTokens -= int64(n)
	return true
}

func (s *Session) refundRetransmitBytes(n int, isDeadMigration bool) {
	if n <= 0 {
		return
	}
	s.retxMu.Lock()
	if isDeadMigration {
		s.migRetxTokens = min(migRetxBurstBytes, s.migRetxTokens+int64(n))
	} else {
		s.stallRetxTokens = min(stallRetxBurstBytes, s.stallRetxTokens+int64(n))
	}
	s.retxMu.Unlock()
}

func (s *Session) maxAllowedRingCap(curCap int) int {
	if s.registry == nil || s.registry.maxMemoryBytes <= 0 {
		return StreamWindowSize
	}
	used := s.registry.totalRingBytes.Load()
	limit := s.registry.maxMemoryBytes
	fairCap := int(min(max(limit/32, initialRingSize), StreamWindowSize))
	fairCap = 1 << (bits.Len(uint(fairCap)) - 1)
	if used >= limit {
		return curCap
	}
	if used >= limit*80/100 {
		return max(curCap, initialRingSize)
	}
	if used >= limit*50/100 {
		return max(curCap, min(131072, fairCap))
	}
	return max(curCap, fairCap)
}

func (s *Session) effectiveFIFOCap() int {
	if s.registry == nil || s.registry.maxMemoryBytes <= 0 {
		return rxFIFOCap
	}
	used := s.registry.totalRingBytes.Load()
	limit := s.registry.maxMemoryBytes
	fairCap := int(min(max(limit/32, initialRingSize), StreamWindowSize))
	if used >= limit*80/100 {
		return 16384
	}
	if used >= limit*50/100 {
		return min(131072, fairCap)
	}
	return min(rxFIFOCap, fairCap)
}

// ---- link table management ----

func (s *Session) publishSnapshotLocked() {
	cp := make(map[uint32]*linkConn, len(s.links))
	for id, sc := range s.links {
		cp[id] = sc
	}
	s.snap.Store(&cp)
}

func (s *Session) linkEligible(sc *linkConn) bool {
	if sc.dead.Load() || sc.draining.Load() || sc.queue.isClosed() {
		return false
	}
	if s.isClient {
		return sc.role != crypto.RoleDownlinkOnly
	}
	return sc.role != crypto.RoleUplinkOnly
}

func (s *Session) pickSocket(snap *map[uint32]*linkConn) *linkConn {
	return s.pickLinkExcluding(snap, nil)
}

func (s *Session) pickLinkExcluding(snap *map[uint32]*linkConn, exclude *linkConn) *linkConn {
	nowNs := monoNowNs()

	var bestFreeClean *linkConn
	bestFCDepth := -1
	var bestFCRecv int64

	var bestClean *linkConn
	var bestCleanAct int32
	bestCleanDepth := -1
	var bestCleanRecv int64

	var bestFreeNB *linkConn
	bestFNBDepth := -1
	var bestFNBRecv int64

	var bestNonBulk *linkConn
	var bestNBAct int32
	bestNBDepth := -1
	var bestNBRecv int64

	var bestAny *linkConn
	var bestAnyAct int32
	bestAnyDepth := -1
	var bestAnyRecv int64

	for _, sc := range *snap {
		if sc == exclude || !s.linkEligible(sc) {
			continue
		}
		act := sc.activeStreams.Load()
		d := sc.queue.depth()
		recv := sc.lastRecvNs.Load()

		if betterLinkByLoad(sc, act, d, recv, bestAny, bestAnyAct, bestAnyDepth, bestAnyRecv) {
			bestAny, bestAnyAct, bestAnyDepth, bestAnyRecv = sc, act, d, recv
		}

		bulkUntil := sc.bulkActiveUntilNs.Load()
		isNonBulk := (nowNs > bulkUntil || bulkUntil-nowNs > int64(maxValidRTTSample)) && d < bulkQueueDepthThreshold
		if !isNonBulk {
			continue
		}
		if act == 0 && betterLinkByWarmth(sc, d, recv, bestFreeNB, bestFNBDepth, bestFNBRecv) {
			bestFreeNB, bestFNBDepth, bestFNBRecv = sc, d, recv
		}
		if betterLinkByLoad(sc, act, d, recv, bestNonBulk, bestNBAct, bestNBDepth, bestNBRecv) {
			bestNonBulk, bestNBAct, bestNBDepth, bestNBRecv = sc, act, d, recv
		}

		udpUntil := sc.udpActiveUntilNs.Load()
		isNonUDP := nowNs > udpUntil || udpUntil-nowNs > int64(maxValidRTTSample)
		if !isNonUDP {
			continue
		}
		if act == 0 && betterLinkByWarmth(sc, d, recv, bestFreeClean, bestFCDepth, bestFCRecv) {
			bestFreeClean, bestFCDepth, bestFCRecv = sc, d, recv
		}
		if betterLinkByLoad(sc, act, d, recv, bestClean, bestCleanAct, bestCleanDepth, bestCleanRecv) {
			bestClean, bestCleanAct, bestCleanDepth, bestCleanRecv = sc, act, d, recv
		}
	}
	switch {
	case bestFreeClean != nil:
		return bestFreeClean
	case bestClean != nil:
		return bestClean
	case bestFreeNB != nil:
		return bestFreeNB
	case bestNonBulk != nil:
		return bestNonBulk
	default:
		return bestAny
	}
}

func betterLinkByWarmth(sc *linkConn, d int, recv int64, cur *linkConn, curDepth int, curRecv int64) bool {
	if cur == nil {
		return true
	}
	if recv != curRecv {
		return recv > curRecv
	}
	if d != curDepth {
		return d < curDepth
	}
	return sc.id < cur.id
}

func betterLinkByLoad(sc *linkConn, act int32, d int, recv int64, cur *linkConn, curAct int32, curDepth int, curRecv int64) bool {
	if cur == nil {
		return true
	}
	if act != curAct {
		return act < curAct
	}
	if d != curDepth {
		return d < curDepth
	}
	if recv != curRecv {
		return recv > curRecv
	}
	return sc.id < cur.id
}

func (s *Session) jitteredThresholds() (age time.Duration, bytes int64) {
	age = s.drainCfg.MaxAge
	if j := s.drainCfg.AgeJitter; j > 0 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		delta := int64(binary.BigEndian.Uint64(b[:]) % uint64(2*int64(j))) // #nosec G115
		age += time.Duration(delta - int64(j))
	}
	if age < time.Second {
		age = time.Second
	}
	bytes = s.drainCfg.MaxBytes
	if j := s.drainCfg.BytesJitter; j > 0 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		delta := int64(binary.BigEndian.Uint64(b[:]) % uint64(2*j)) // #nosec G115
		bytes += delta - j
	}
	if bytes < 1024 {
		bytes = 1024
	}
	return age, bytes
}

func (s *Session) attachLinkWithRTT(lnk carrier.Link, id uint32, role crypto.SocketRole, sealer *crypto.Sealer, opener *crypto.Opener, initialRTT time.Duration) error {
	caps := lnk.Capabilities()
	if id == 0 {
		id = lnk.ID()
	}
	maxBatch := caps.MaxBatchBytes
	if maxBatch <= crypto.EnvelopeOverhead {
		maxBatch = crypto.DefaultMaxBatchBytes
	}
	maxFramesBytes := maxBatch - crypto.EnvelopeOverhead
	coalesce := caps.CoalesceWindow
	if coalesce == 0 && !caps.AsyncStorage {
		coalesce = bulkCoalesceMax
	}

	age, maxBytes := s.jitteredThresholds()
	sc := &linkConn{
		id:         id,
		role:       role,
		link:       lnk,
		caps:       caps,
		sealer:     sealer,
		opener:     opener,
		queue:      newSchedQueueWithLink(lnk, s, maxFramesBytes, coalesce),
		sess:       s,
		writerDone: make(chan struct{}),
		readerDone: make(chan struct{}),
		createdAt:  time.Now(),
		maxAge:     age,
		maxBytes:   maxBytes,
	}
	nowNs := monoNowNs()
	sc.lastRecvNs.Store(nowNs)
	sc.lastWriteNs.Store(nowNs)
	sc.pingBaseActNs.Store(nowNs)
	if s.pingEvery > 0 && !caps.NativeKeepalive {
		sc.nextPingNs.Store(nowNs + int64(jitteredPingDelay(s.pingEvery)))
	}
	s.lastActivityNs.Store(nowNs)
	if initialRTT > 0 {
		sc.recordRTT(initialRTT)
	}

	s.mu.Lock()
	if s.closed {
		wantSessClose := s.isClient || s.peerKickClose.Load()
		s.mu.Unlock()
		if wantSessClose && sealer != nil && role != crypto.RoleDownlinkOnly {
			var closeBuf [crypto.EnvelopeOverhead]byte
			if env, serr := crypto.SealEnvelopeSessionClose(sealer, closeBuf[:]); serr == nil {
				if cn, ok := lnk.(carrier.ClosingNotifier); ok {
					cn.BeginClose()
				}
				timeout := 200 * time.Millisecond
				if caps.AsyncStorage {
					timeout = 5 * time.Second
				}
				cctx, cancel := context.WithTimeout(context.Background(), timeout)
				_ = lnk.SendBatch(cctx, env)
				cancel()
			}
		}
		if sealer != nil {
			sealer.ClearKeys()
		}
		if opener != nil {
			opener.ClearKeys()
		}
		_ = lnk.Close()
		return ErrSessionClosed
	}
	_, replacing := s.links[id]
	maxPerSess := s.maxSocketsCap
	if maxPerSess <= 0 {
		maxPerSess = MaxSocketsPerSession
	}
	if !replacing && len(s.links) >= maxPerSess {
		s.mu.Unlock()
		_ = lnk.Close()
		return ErrTooManySockets
	}
	if s.registry != nil {
		if !s.registry.tryAcquireSocketForUser(s.userStats) {
			s.mu.Unlock()
			_ = lnk.Close()
			return ErrTooManySockets
		}
		sc.countedInRegistry = true
	}
	var replaced *linkConn
	if old, ok := s.links[id]; ok {
		replaced = old
	}
	wasZeroDownlinks := false
	if s.isClient && s.split && role == crypto.RoleDownlinkOnly {
		wasZeroDownlinks = true
		for _, existing := range s.links {
			if existing.role == crypto.RoleDownlinkOnly && !existing.dead.Load() {
				wasZeroDownlinks = false
				break
			}
		}
	}
	s.links[id] = sc
	s.cleanIdleScaledDown.Store(false)
	s.recalcAsyncStorageLocked()
	s.publishSnapshotLocked()
	s.wg.Add(2)
	needPinger := s.pingEvery > 0 && !caps.NativeKeepalive && (s.isClient || role == crypto.RoleDownlinkOnly)
	startPingerNow := needPinger && !s.pingerStarted
	if startPingerNow {
		s.pingerStarted = true
		s.wg.Add(1)
	}
	s.mu.Unlock()

	if replaced != nil {
		s.killLink(replaced)
	}
	go s.readerLoop(sc)
	go s.writerLoop(sc)
	if startPingerNow {
		go s.pinger()
	} else if needPinger {
		select {
		case s.pingWake <- struct{}{}:
		default:
		}
	}

	s.redriveUnpinned()
	if s.linkEligible(sc) {
		s.redriveClosedStreamRetries(sc)
	}
	if wasZeroDownlinks {
		now := time.Now()
		for _, st := range s.streamList() {
			st.mu.Lock()
			if !st.established || st.peerEOF || (st.writeClosed && (st.closeReason == CloseReset || st.closeReason == CloseTarget)) {
				st.mu.Unlock()
				continue
			}
			st.lastResumeAt = now
			rx := st.rxOffset
			st.mu.Unlock()

			var inline [16]byte
			binary.BigEndian.PutUint64(inline[:8], rx)
			s.enqueueStreamFrame(st, qframe{
				typ:       frameResumeStream,
				streamID:  st.id,
				inlineLen: 8,
				inline:    inline,
			})
		}
	}
	return nil
}

func (s *Session) recalcAsyncStorageLocked() {
	hasAsync := false
	for _, l := range s.links {
		if !l.dead.Load() && l.caps.AsyncStorage {
			hasAsync = true
			break
		}
	}
	s.asyncStorage.Store(hasAsync)
}

func (s *Session) removeLink(sc *linkConn) {
	s.mu.Lock()
	if cur, ok := s.links[sc.id]; ok && cur == sc {
		delete(s.links, sc.id)
		s.publishSnapshotLocked()
	}
	s.recalcAsyncStorageLocked()
	s.mu.Unlock()
}

func (s *Session) liveLinkCount() int {
	n := 0
	for _, sc := range *s.snap.Load() {
		if !sc.dead.Load() {
			n++
		}
	}
	return n
}

func (s *Session) countRoles() (bidir, up, down int) {
	for _, sc := range *s.snap.Load() {
		if sc.dead.Load() || sc.draining.Load() {
			continue
		}
		switch sc.role {
		case crypto.RoleBidirectional:
			bidir++
		case crypto.RoleUplinkOnly:
			up++
		case crypto.RoleDownlinkOnly:
			down++
		}
	}
	return bidir, up, down
}

// ---- frame enqueueing ----

func (s *Session) enqueueStreamFrame(st *Stream, f qframe) bool {
	st.mu.Lock()
	ok := s.enqueueStreamFrameLocked(st, f)
	st.mu.Unlock()
	return ok
}

func (s *Session) drainPendingLocked(st *Stream, sc *linkConn) bool {
	if len(st.pending) == 0 {
		return true
	}
	for i, pf := range st.pending {
		if sc.queue.push(pf) {
			continue
		}
		// Retain unpushed tail in st.pending so frames are not silently discarded.
		s.retainPendingLocked(st, st.pending[i:])
		return false
	}
	st.pending = nil
	if st.pendingDataBytes > 0 {
		s.addRingBytes(-st.pendingDataBytes)
		st.pendingDataBytes = 0
	}
	if st.pendingCtrlBytes > 0 {
		s.addControlRingBytes(-st.pendingCtrlBytes)
		st.pendingCtrlBytes = 0
	}
	if st.localReadClosed && st.writeClosed && st.closeSent && st.closeReason == CloseEOF &&
		st.ackedOffset == st.txOffset && !st.closeRetryNeeded && !st.closeEOFRetryNeeded && st.eofDoneAt.IsZero() {
		st.eofDoneAt = time.Now()
	}
	return true
}

type enqueueResult uint8

const (
	enqSent enqueueResult = iota
	enqRetained
	enqDropped
)

func closePriority(reason byte) int {
	switch reason {
	case CloseReset:
		return 3
	case CloseTarget:
		return 2
	default:
		return 1
	}
}

func (s *Session) retainPendingLocked(st *Stream, remaining []qframe, extra ...qframe) {
	var kept []qframe
	var keptData, keptCtrl int64
	ackDropped := false
	hadOpenInput := false
	hadCloseInput := false
	openIdx := -1
	resumeIdx := -1
	closeIdx := -1
	appendItem := func(rem qframe) {
		if rem.typ == frameStreamAck {
			st.ackQueued.Store(false)
			st.hasUnacked = true
			ackDropped = true
			return
		}
		if rem.typ == frameUDPData {
			return
		}
		switch rem.typ {
		case frameOpenStream:
			hadOpenInput = true
			if openIdx >= 0 {
				return
			}
			openIdx = len(kept)
		case frameResumeStream:
			if resumeIdx >= 0 {
				newOff := binary.BigEndian.Uint64(rem.inline[:8])
				oldOff := binary.BigEndian.Uint64(kept[resumeIdx].inline[:8])
				if newOff > oldOff {
					kept[resumeIdx].inline = rem.inline
				}
				return
			}
			resumeIdx = len(kept)
		case frameCloseStream:
			hadCloseInput = true
			if closeIdx >= 0 {
				if closePriority(rem.inline[0]) > closePriority(kept[closeIdx].inline[0]) {
					kept[closeIdx].inline[0] = rem.inline[0]
				}
				return
			}
			closeIdx = len(kept)
		case wire.FrameStreamData, wire.FrameStreamAck, wire.FramePing, wire.FramePong, wire.FrameUDPData, wire.FrameUDPClose:
		}
		mem := qframeApproxBytes + rem.extraMemBytes()
		if rem.laneClass() == 0 {
			keptCtrl += mem
		} else {
			keptData += mem
		}
		kept = append(kept, rem)
	}
	for _, rem := range remaining {
		appendItem(rem)
	}
	for _, rem := range extra {
		appendItem(rem)
	}
	if len(kept) > maxPendingFramesPerStream {
		ctrlCount := 0
		for _, rem := range kept {
			if rem.laneClass() == 0 {
				ctrlCount++
			}
		}
		if ctrlCount > maxPendingFramesPerStream {
			ctrlCount = maxPendingFramesPerStream
		}
		maxData := maxPendingFramesPerStream - ctrlCount
		if maxData < 0 {
			maxData = 0
		}
		trimmed := kept[:0]
		keptData = 0
		keptCtrl = 0
		ctrlKept := 0
		dataCount := 0
		for _, rem := range kept {
			mem := qframeApproxBytes + rem.extraMemBytes()
			if rem.laneClass() == 0 {
				if ctrlKept < maxPendingFramesPerStream {
					keptCtrl += mem
					ctrlKept++
					trimmed = append(trimmed, rem)
				}
			} else if dataCount < maxData {
				keptData += mem
				dataCount++
				trimmed = append(trimmed, rem)
			}
		}
		kept = trimmed
	}
	if diff := keptData - st.pendingDataBytes; diff > 0 {
		if s.tryReserveResizeBytes(diff) {
			st.pendingDataBytes = keptData
		} else {
			// Budget exhausted: drop trailing DATA frames until within existing reservation.
			// Their bytes remain in txRing and will be retransmitted via RESUME_STREAM.
			filtered := kept[:0]
			newData := int64(0)
			for _, rem := range kept {
				if rem.laneClass() == 0 {
					filtered = append(filtered, rem)
					continue
				}
				mem := qframeApproxBytes + rem.extraMemBytes()
				if newData+mem <= st.pendingDataBytes {
					newData += mem
					filtered = append(filtered, rem)
				}
			}
			kept = filtered
			if d := newData - st.pendingDataBytes; d != 0 {
				s.addRingBytes(d)
				st.pendingDataBytes = newData
			}
		}
	} else if diff < 0 {
		s.addRingBytes(diff)
		st.pendingDataBytes = keptData
	}
	if diffCtrl := keptCtrl - st.pendingCtrlBytes; diffCtrl > 0 {
		if s.tryReserveControlBytes(diffCtrl) {
			st.pendingCtrlBytes = keptCtrl
		} else {
			// Control budget exhausted: drop regenerable RESUME_STREAM before OPEN/CLOSE.
			filtered := kept[:0]
			newCtrl := int64(0)
			for _, rem := range kept {
				if rem.laneClass() != 0 {
					filtered = append(filtered, rem)
					continue
				}
				if rem.typ == frameResumeStream {
					continue
				}
				mem := qframeApproxBytes + rem.extraMemBytes()
				filtered = append(filtered, rem)
				newCtrl += mem
			}
			kept = filtered
			if remDiff := newCtrl - st.pendingCtrlBytes; remDiff > 0 && !s.tryReserveControlBytes(remDiff) {
				// Still over existing control reservation: trim trailing control frames
				// that exceed st.pendingCtrlBytes while keeping data frames intact.
				capped := kept[:0]
				cappedCtrl := int64(0)
				for _, rem := range kept {
					if rem.laneClass() != 0 {
						capped = append(capped, rem)
						continue
					}
					mem := qframeApproxBytes + rem.extraMemBytes()
					if cappedCtrl+mem <= st.pendingCtrlBytes {
						cappedCtrl += mem
						capped = append(capped, rem)
					}
				}
				kept = capped
				newCtrl = cappedCtrl
				if d := newCtrl - st.pendingCtrlBytes; d != 0 {
					s.addControlRingBytes(d)
				}
			} else if remDiff < 0 {
				s.addControlRingBytes(remDiff)
			}
			st.pendingCtrlBytes = newCtrl
		}
	} else if diffCtrl < 0 {
		s.addControlRingBytes(diffCtrl)
		st.pendingCtrlBytes = keptCtrl
	}

	openDropped := hadOpenInput
	closeDropped := hadCloseInput
	for _, rem := range kept {
		if rem.typ == frameOpenStream {
			openDropped = false
		}
		if rem.typ == frameCloseStream {
			closeDropped = false
		}
	}
	if openDropped && !st.established && st.targetAddr != nil {
		filtered := kept[:0]
		var dropData, dropCtrl int64
		for _, rem := range kept {
			if rem.typ == frameStreamData {
				mem := qframeApproxBytes + rem.extraMemBytes()
				if rem.laneClass() == 0 {
					dropCtrl += mem
				} else {
					dropData += mem
				}
				continue
			}
			filtered = append(filtered, rem)
		}
		kept = filtered
		if dropData > 0 {
			s.addRingBytes(-dropData)
			st.pendingDataBytes -= dropData
		}
		if dropCtrl > 0 {
			s.addControlRingBytes(-dropCtrl)
			st.pendingCtrlBytes -= dropCtrl
		}
		st.setPinLocked(nil)
		st.unpinnedNeedMig = true
	}
	if closeDropped {
		st.closeRetryNeeded = true
	}
	st.pending = kept
	if ackDropped || closeDropped {
		s.wakeAck()
	}
}

func (s *Session) enqueueStreamFrameLocked(st *Stream, f qframe) bool {
	return s.enqueueStreamFrameLockedResult(st, f) != enqDropped
}

func frameInPending(pending []qframe, f qframe) bool {
	for i := len(pending) - 1; i >= 0; i-- {
		p := pending[i]
		if p.typ == f.typ && p.offset == f.offset && p.length == f.length {
			return true
		}
	}
	return false
}

func (s *Session) enqueueStreamFrameLockedResult(st *Stream, f qframe) enqueueResult {
	sc, migFrames := s.resolveStreamSocketLocked(st)
	if sc == nil {
		if f.typ == frameCloseStream && st.writeClosed && st.closeSent && (st.closeReason == CloseReset || st.closeReason == CloseTarget) {
			// Tombstone state already records CloseReset/CloseTarget; redriveUnpinned
			// synthesizes CLOSE_STREAM when a link attaches without retaining pending bytes.
			return enqDropped
		}
		if st.appendPendingLocked(f) {
			return enqRetained
		}
		return enqDropped
	}
	for i, mf := range migFrames {
		if !sc.queue.push(mf) {
			if sc.queue.isClosed() {
				st.setPinLocked(nil)
			}
			tail := make([]qframe, 0, len(migFrames)-i+len(st.pending)+1)
			tail = append(tail, migFrames[i:]...)
			tail = append(tail, st.pending...)
			s.retainPendingLocked(st, tail, f)
			if frameInPending(st.pending, f) {
				return enqRetained
			}
			return enqDropped
		}
	}
	if !s.drainPendingLocked(st, sc) {
		if sc.queue.isClosed() {
			st.setPinLocked(nil)
		}
		if f.typ == frameUDPData {
			return enqDropped
		}
		if f.typ == frameStreamAck {
			st.ackQueued.Store(false)
			st.hasUnacked = true
			return enqDropped
		}
		if st.appendPendingLocked(f) {
			return enqRetained
		}
		return enqDropped
	}
	if sc.queue.push(f) {
		return enqSent
	}
	if f.typ == frameUDPData {
		return enqDropped
	}
	if f.typ == frameStreamAck {
		st.hasUnacked = true
		return enqDropped
	}
	if sc.queue.isClosed() {
		if alt, altMig := s.resolveStreamSocketLocked(st); alt != nil && alt != sc && !alt.queue.isClosed() {
			for i, mf := range altMig {
				if !alt.queue.push(mf) {
					s.retainPendingLocked(st, altMig[i:], f)
					if frameInPending(st.pending, f) {
						return enqRetained
					}
					return enqDropped
				}
			}
			if s.drainPendingLocked(st, alt) && alt.queue.push(f) {
				return enqSent
			}
		}
	}
	if st.appendPendingLocked(f) {
		return enqRetained
	}
	return enqDropped
}

func (s *Session) resolveStreamSocketLocked(st *Stream) (*linkConn, []qframe) {
	snap := s.snap.Load()
	var sc *linkConn
	oldPin := st.pinConn
	needMig := st.unpinnedNeedMig
	if st.pinConn != nil {
		if c, ok := (*snap)[st.pinLink]; ok && c == st.pinConn && s.linkEligible(c) {
			sc = c
		} else {
			st.setPinLocked(nil)
		}
	} else if st.pinLink != 0 {
		st.setPinLocked(nil)
	}
	if sc == nil {
		if c := s.pickSocket(snap); c != nil {
			st.setPinLocked(c)
			sc = c
		}
	}
	if sc == nil || sc == oldPin {
		return sc, nil
	}
	if oldPin == nil && !needMig {
		return sc, nil
	}
	st.unpinnedNeedMig = false
	st.needMigrationRetx = true
	hasPendingAck := false
	for i := range st.pending {
		if st.pending[i].typ == frameStreamAck {
			hasPendingAck = true
			break
		}
	}
	if !hasPendingAck {
		st.ackQueued.Store(false)
	}
	if st.writeClosed && st.closeSent && (st.closeReason == CloseReset || st.closeReason == CloseTarget) {
		var closeInline [16]byte
		closeInline[0] = st.closeReason
		return sc, []qframe{{
			typ:       frameCloseStream,
			streamID:  st.id,
			inlineLen: 1,
			inline:    closeInline,
		}}
	}
	var migFrames []qframe
	if !st.established && st.targetAddr != nil {
		migFrames = append(migFrames, st.buildOpenFrameLocked())
	}
	st.lastResumeAt = time.Now()
	var inline [16]byte
	binary.BigEndian.PutUint64(inline[:8], st.rxOffset)
	migFrames = append(migFrames, qframe{
		typ:       frameResumeStream,
		streamID:  st.id,
		inlineLen: 8,
		inline:    inline,
	})
	if st.closeSent {
		// Preserve CloseEOF / closeSent across concurrent draining/dead re-pins.
		var closeInline [16]byte
		closeInline[0] = st.closeReason
		migFrames = append(migFrames, qframe{
			typ:       frameCloseStream,
			streamID:  st.id,
			inlineLen: 1,
			inline:    closeInline,
		})
	}
	return sc, migFrames
}

func (s *Session) enqueueStreamFrames(st *Stream, frames []qframe) {
	if len(frames) == 0 {
		return
	}
	st.mu.Lock()
	s.enqueueStreamFramesLocked(st, frames)
	st.mu.Unlock()
}

func (s *Session) enqueueStreamFramesLocked(st *Stream, frames []qframe) {
	if len(frames) == 0 {
		return
	}
	sc, migFrames := s.resolveStreamSocketLocked(st)
	if frames[0].typ == frameOpenStream {
		if sc == nil {
			s.retainPendingLocked(st, frames, st.pending...)
			return
		}
		for i, mf := range migFrames {
			if !sc.queue.push(mf) {
				if sc.queue.isClosed() {
					st.setPinLocked(nil)
				}
				tail := make([]qframe, 0, len(migFrames)-i+len(frames)+len(st.pending))
				tail = append(tail, migFrames[i:]...)
				tail = append(tail, frames...)
				tail = append(tail, st.pending...)
				s.retainPendingLocked(st, tail)
				return
			}
		}
		for i, f := range frames {
			if !sc.queue.push(f) {
				if sc.queue.isClosed() {
					st.setPinLocked(nil)
				}
				tail := make([]qframe, 0, len(frames)-i+len(st.pending))
				tail = append(tail, frames[i:]...)
				tail = append(tail, st.pending...)
				s.retainPendingLocked(st, tail)
				return
			}
		}
		if !s.drainPendingLocked(st, sc) {
			if sc.queue.isClosed() {
				st.setPinLocked(nil)
			}
		}
		return
	}
	if sc == nil {
		for _, f := range frames {
			if !st.appendPendingLocked(f) {
				return
			}
		}
		return
	}
	for i, mf := range migFrames {
		if !sc.queue.push(mf) {
			if sc.queue.isClosed() {
				st.setPinLocked(nil)
			}
			tail := make([]qframe, 0, len(migFrames)-i+len(st.pending)+len(frames))
			tail = append(tail, migFrames[i:]...)
			tail = append(tail, st.pending...)
			s.retainPendingLocked(st, tail, frames...)
			return
		}
	}
	if !s.drainPendingLocked(st, sc) {
		if sc.queue.isClosed() {
			st.setPinLocked(nil)
		}
		for _, f := range frames {
			if !st.appendPendingLocked(f) {
				return
			}
		}
		return
	}
	for i, f := range frames {
		if !sc.queue.push(f) {
			if sc.queue.isClosed() {
				st.setPinLocked(nil)
			}
			for _, rem := range frames[i:] {
				if !st.appendPendingLocked(rem) {
					return
				}
			}
			return
		}
	}
}

func (s *Session) enqueueSessionFrame(f qframe, prefer *linkConn) {
	snap := s.snap.Load()
	if prefer != nil && s.linkEligible(prefer) {
		if _, ok := (*snap)[prefer.id]; ok {
			prefer.queue.push(f)
			return
		}
	}
	if sc := s.pickSocket(snap); sc != nil {
		sc.queue.push(f)
		return
	}
	if f.typ == framePong && f.link != nil {
		f.link.pongQueued.Store(false)
	}
}

// ---- stream table ----

// OpenStream allocates a new logical stream and queues its OPEN_STREAM frame.
func (s *Session) OpenStream(target Target, initial []byte) (*Stream, error) {
	if !s.isClient {
		return nil, errors.New("xwall mux: OpenStream is client-only")
	}
	addr, err := EncodeTarget(target)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	if len(s.streams) >= MaxStreamsPerSession {
		s.mu.Unlock()
		return nil, fmt.Errorf("xwall mux: stream limit (%d) reached", MaxStreamsPerSession)
	}
	id := s.allocStreamIDLocked()
	st := newStream(s, id, target, addr)
	// Lock st before publishing it into s.streams so concurrent killLink /
	// redriveUnpinned calls wait until initial OPEN_STREAM framing is queued.
	st.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()

	s.lastStreamActivityNs.Store(monoNowNs())
	s.refreshIdlePoolTimeout()
	s.wakeAck()
	if s.isPoolBelowTarget(s.poolSize) {
		s.signalReplenish()
	}

	if s.closedFlag.Load() || s.ctx.Err() != nil {
		st.mu.Unlock()
		s.abortNewStream(st)
		return nil, ErrSessionClosed
	}
	if !s.enqueueStreamFrameLocked(st, qframe{
		typ:         frameOpenStream,
		streamID:    id,
		openPayload: append([]byte(nil), addr...),
	}) {
		st.mu.Unlock()
		s.abortNewStream(st)
		return nil, errors.New("xwall mux: open stream queue unavailable")
	}
	st.mu.Unlock()
	if len(initial) > 0 {
		if _, err := st.Write(initial); err != nil {
			st.CloseWithReason(CloseReset)
			return nil, err
		}
	}
	return st, nil
}

// StreamCount returns the number of currently tracked streams in the session.
func (s *Session) StreamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *Session) allocStreamIDLocked() uint32 {
	for {
		s.nextStreamID++
		if s.nextStreamID == 0 {
			s.nextStreamID = 1
		}
		if _, exists := s.streams[s.nextStreamID]; !exists {
			return s.nextStreamID
		}
	}
}

func (s *Session) abortNewStream(st *Stream) {
	st.mu.Lock()
	st.writeClosed = true
	st.closeSent = true
	st.closeReason = CloseReset
	st.setPinLocked(nil)
	st.releaseResourcesLocked()
	st.closeResetChLocked()
	st.releaseRegistrySlot()
	st.mu.Unlock()

	s.mu.Lock()
	if cur, ok := s.streams[st.id]; ok && cur == st {
		delete(s.streams, st.id)
	}
	s.mu.Unlock()
}

func (s *Session) reapStream(st *Stream) {
	if !st.isTerminated() {
		return
	}
	st.mu.Lock()
	var recordClose bool
	var closeReason byte
	if st.isTerminatedLocked() {
		recordClose = st.writeClosed && st.closeSent
		closeReason = st.closeReason
		st.setPinLocked(nil)
		st.releaseResourcesLocked()
		st.closeResetChLocked()
		st.releaseRegistrySlot()
	}
	st.mu.Unlock()

	s.mu.Lock()
	if cur, ok := s.streams[st.id]; ok && cur == st {
		delete(s.streams, st.id)
		if recordClose {
			s.recordClosedStreamLocked(st.id, closeReason, monoNowNs())
			if closeReason == CloseReset || closeReason == CloseTarget {
				ent := s.closedStreams[st.id]
				// Queueing a close is not proof of wire delivery: the frame can die
				// with its carrier link after the stream has been reaped. Keep the
				// tombstone armed until TTL so a replacement link can redrive it.
				ent.attachRetry = true
				s.closedStreams[st.id] = ent
			}
		}
	}
	s.mu.Unlock()
}

func (s *Session) recordClosedStreamLocked(id uint32, reason byte, nowNs int64) {
	if s.closedStreams == nil {
		s.closedStreams = make(map[uint32]closedStreamEntry)
	}
	if _, exists := s.closedStreams[id]; exists {
		s.closedStreams[id] = closedStreamEntry{
			reason:    reason,
			expiresNs: nowNs + int64(closedStreamTTL),
		}
		// Move existing ID to the tail so FIFO head remains the oldest expiration.
		for i := 0; i < s.closedCount; i++ {
			idx := (s.closedHead + i) % maxClosedStreamEntries
			if s.closedRing[idx] == id {
				for j := i; j < s.closedCount-1; j++ {
					dst := (s.closedHead + j) % maxClosedStreamEntries
					src := (s.closedHead + j + 1) % maxClosedStreamEntries
					s.closedRing[dst] = s.closedRing[src]
				}
				tail := (s.closedHead + s.closedCount - 1) % maxClosedStreamEntries
				s.closedRing[tail] = id
				break
			}
		}
		return
	}
	if s.closedCount == maxClosedStreamEntries {
		oldID := s.closedRing[s.closedHead]
		delete(s.closedStreams, oldID)
		s.closedRing[s.closedHead] = id
		s.closedHead = (s.closedHead + 1) % maxClosedStreamEntries
	} else {
		tail := (s.closedHead + s.closedCount) % maxClosedStreamEntries
		s.closedRing[tail] = id
		s.closedCount++
	}
	s.closedStreams[id] = closedStreamEntry{
		reason:    reason,
		expiresNs: nowNs + int64(closedStreamTTL),
	}
}

func (s *Session) purgeExpiredClosedStreamsLocked(nowNs int64) {
	for s.closedCount > 0 {
		oldestID := s.closedRing[s.closedHead]
		ent, ok := s.closedStreams[oldestID]
		if ok && nowNs < ent.expiresNs {
			break
		}
		if ok {
			delete(s.closedStreams, oldestID)
		}
		s.closedRing[s.closedHead] = 0
		s.closedHead = (s.closedHead + 1) % maxClosedStreamEntries
		s.closedCount--
	}
}

func (s *Session) lookupClosedStreamForReply(id uint32, nowNs int64) (reason byte, known bool, shouldReply bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredClosedStreamsLocked(nowNs)
	ent, ok := s.closedStreams[id]
	if !ok || nowNs >= ent.expiresNs {
		if ok {
			delete(s.closedStreams, id)
		}
		return 0, false, false
	}
	if ent.lastReplyNs == 0 || nowNs-ent.lastReplyNs >= int64(resumeMinInterval) {
		ent.lastReplyNs = nowNs
		s.closedStreams[id] = ent
		return ent.reason, true, true
	}
	return ent.reason, true, false
}

func (s *Session) allowUnknownStreamClose(nowNs int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if elapsed := nowNs - s.unknownCloseLastNs; elapsed > 0 {
		if add := int(elapsed * 64 / int64(time.Second)); add > 0 {
			s.unknownCloseTokens = min(MaxStreamsPerSession, s.unknownCloseTokens+add)
			s.unknownCloseLastNs += int64(add) * int64(time.Second) / 64
			if s.unknownCloseTokens == MaxStreamsPerSession {
				s.unknownCloseLastNs = nowNs
			}
		}
	}
	if s.unknownCloseTokens <= 0 {
		return false
	}
	s.unknownCloseTokens--
	return true
}

func (s *Session) tryEnqueuePassiveClose(streamID uint32, reason byte, prefer *linkConn) bool {
	var inline [16]byte
	inline[0] = reason
	f := qframe{
		typ:       frameCloseStream,
		streamID:  streamID,
		inlineLen: 1,
		inline:    inline,
	}
	snap := s.snap.Load()
	if prefer != nil && s.linkEligible(prefer) {
		if _, ok := (*snap)[prefer.id]; ok {
			return prefer.queue.tryPushNonFatal(f)
		}
	}
	if sc := s.pickSocket(snap); sc != nil {
		return sc.queue.tryPushNonFatal(f)
	}
	return false
}

func (s *Session) passiveResetUnknownStream(streamID uint32, nowNs int64, prefer *linkConn) {
	if !s.allowUnknownStreamClose(nowNs) {
		return
	}
	if s.tryEnqueuePassiveClose(streamID, CloseReset, prefer) {
		return
	}
	s.mu.Lock()
	s.recordClosedStreamLocked(streamID, CloseReset, nowNs)
	ent := s.closedStreams[streamID]
	ent.attachRetry = true
	s.closedStreams[streamID] = ent
	s.mu.Unlock()
}

func (s *Session) redriveClosedStreamRetries(prefer *linkConn) {
	type retry struct {
		id     uint32
		reason byte
	}
	nowNs := monoNowNs()
	var retries []retry
	s.mu.Lock()
	s.purgeExpiredClosedStreamsLocked(nowNs)
	for id, ent := range s.closedStreams {
		if ent.attachRetry && nowNs < ent.expiresNs {
			retries = append(retries, retry{id: id, reason: ent.reason})
		}
	}
	s.mu.Unlock()
	for _, item := range retries {
		// Enqueue is only a best-effort retry, not proof of wire delivery. Keep
		// attachRetry armed until the tombstone TTL expires; duplicate closes are
		// idempotent and prevent silent loss when the carrier link dies mid-batch.
		_ = s.tryEnqueuePassiveClose(item.id, item.reason, prefer)
	}
}

func (s *Session) lookupStream(id uint32) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *Session) fillStreams(dst []*Stream) []*Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.streams {
		dst = append(dst, st)
	}
	return dst
}

func (s *Session) streamList() []*Stream {
	return s.fillStreams(nil)
}

func (s *Session) handleOpen(sc *linkConn, f *wire.Frame) {
	if s.isClient {
		return
	}
	target, consumed, err := DecodeTarget(f.Payload)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if _, exists := s.streams[f.StreamID]; exists {
		s.mu.Unlock()
		return
	}
	nowNs := monoNowNs()
	s.purgeExpiredClosedStreamsLocked(nowNs)
	if ent, closed := s.closedStreams[f.StreamID]; closed && nowNs < ent.expiresNs {
		shouldReply := ent.lastReplyNs == 0 || nowNs-ent.lastReplyNs >= int64(resumeMinInterval)
		if shouldReply {
			ent.lastReplyNs = nowNs
			s.closedStreams[f.StreamID] = ent
		}
		reason := ent.reason
		s.mu.Unlock()
		if shouldReply {
			s.tryEnqueuePassiveClose(f.StreamID, reason, sc)
		}
		return
	}
	rejectOpen := len(s.streams) >= MaxStreamsPerSession
	acquiredStream := false
	if !rejectOpen && s.registry != nil {
		if !s.registry.tryAcquireStreamForUser(s.userStats) {
			rejectOpen = true
		} else {
			acquiredStream = true
			if !s.registry.TryReserveRingBytesForUser(s.userStats, initialStreamRingBytes) {
				s.registry.releaseStreamSlot(s.userStats)
				acquiredStream = false
				rejectOpen = true
			}
		}
	}
	if rejectOpen {
		s.mu.Unlock()
		var inline [16]byte
		inline[0] = CloseReset
		s.enqueueSessionFrame(qframe{
			typ:       frameCloseStream,
			streamID:  f.StreamID,
			inlineLen: 1,
			inline:    inline,
		}, sc)
		return
	}
	st := newStreamPreReserved(s, f.StreamID, target, f.Payload[:consumed], s.registry != nil)
	st.countedInRegistry = acquiredStream
	if sc != nil && s.linkEligible(sc) {
		st.setPinLocked(sc)
	}
	st.markEstablished()
	s.streams[f.StreamID] = st
	hasAccept := s.accept != nil
	if hasAccept {
		s.wg.Add(1)
	}
	s.mu.Unlock()

	s.lastStreamActivityNs.Store(monoNowNs())
	s.wakeAck()

	if initial := f.Payload[consumed:]; len(initial) > 0 {
		st.onData(0, initial)
	}
	if hasAccept {
		go func() {
			defer s.wg.Done()
			s.accept(st)
		}()
	}
}

// ---- migration ----

func (s *Session) killBrokenLink(sc *linkConn) {
	if sc == nil {
		return
	}
	if bm, ok := sc.link.(carrier.BrokenMarker); ok {
		bm.MarkBroken()
	}
	s.killLink(sc)
}

func (s *Session) killLink(sc *linkConn) {
	if !sc.dead.CompareAndSwap(false, true) {
		return
	}
	sc.releaseRegistrySlot()
	nowNs := monoNowNs()
	salvagedUDP := sc.queue.closeAndSalvageUDP(nowNs)
	if sc.link != nil {
		_ = sc.link.Close()
	}
	s.removeLink(sc)

	if len(salvagedUDP) > 0 {
		var target *linkConn
		if !s.isClosed() {
			target = s.pickUDPSocket(s.snap.Load())
		}
		if target != nil {
			target.udpActiveUntilNs.Store(nowNs + int64(udpActivityHold))
			for _, f := range salvagedUDP {
				target.queue.tryPushNonFatal(f)
			}
		} else {
			for _, f := range salvagedUDP {
				releaseUDPBuf(f.udpBuf)
			}
		}
	}

	streams := s.streamList()
	if s.isClient && sc.role == crypto.RoleDownlinkOnly {
		now := time.Now()
		for _, st := range streams {
			st.mu.Lock()
			if st.peerEOF || (st.writeClosed && (st.closeReason == CloseReset || st.closeReason == CloseTarget)) {
				st.mu.Unlock()
				continue
			}
			st.lastResumeAt = now
			rx := st.rxOffset
			var frames []qframe
			if !st.established && st.targetAddr != nil {
				frames = append(frames, st.buildOpenFrameLocked())
			}
			st.mu.Unlock()

			var inline [16]byte
			binary.BigEndian.PutUint64(inline[:8], rx)
			frames = append(frames, qframe{
				typ:       frameResumeStream,
				streamID:  st.id,
				inlineLen: 8,
				inline:    inline,
			})
			s.enqueueStreamFrames(st, frames)
		}
	} else {
		for _, st := range streams {
			s.migrateStream(st, sc.id)
		}
	}
	if s.isClient {
		s.signalReplenish()
	}
}

func (s *Session) migrateStream(st *Stream, deadID uint32) {
	st.mu.Lock()
	if st.isTerminatedLocked() {
		st.mu.Unlock()
		s.reapStream(st)
		return
	}
	if deadID != 0 {
		if st.pinLink != deadID {
			st.mu.Unlock()
			return
		}
		st.setPinLocked(nil)
	} else if st.pinLink != 0 {
		st.mu.Unlock()
		return
	}
	st.needMigrationRetx = true
	hasPendingAck := false
	for i := range st.pending {
		if st.pending[i].typ == frameStreamAck {
			hasPendingAck = true
			break
		}
	}
	if !hasPendingAck {
		st.ackQueued.Store(false)
	}
	established := st.established
	localReset := st.writeClosed && st.closeSent && (st.closeReason == CloseReset || st.closeReason == CloseTarget)
	closeReason := st.closeReason

	if localReset {
		var closeInline [16]byte
		closeInline[0] = closeReason
		s.enqueueStreamFrameLocked(st, qframe{
			typ:       frameCloseStream,
			streamID:  st.id,
			inlineLen: 1,
			inline:    closeInline,
		})
		st.mu.Unlock()
		return
	}

	var stackFrames [3]qframe
	frames := stackFrames[:0]
	if !established && st.targetAddr != nil {
		frames = append(frames, st.buildOpenFrameLocked())
	}
	st.lastResumeAt = time.Now()
	rx := st.rxOffset
	closeSent := st.closeSent
	var inline [16]byte
	binary.BigEndian.PutUint64(inline[:8], rx)
	frames = append(frames, qframe{
		typ:       frameResumeStream,
		streamID:  st.id,
		inlineLen: 8,
		inline:    inline,
	})
	if closeSent {
		var closeInline [16]byte
		closeInline[0] = closeReason
		frames = append(frames, qframe{
			typ:       frameCloseStream,
			streamID:  st.id,
			inlineLen: 1,
			inline:    closeInline,
		})
	}
	// Keep st.mu held across enqueueStreamFramesLocked so a concurrent Write
	// cannot observe the unpinned stream and emit DATA ahead of OPEN_STREAM.
	st.unpinnedNeedMig = false
	s.enqueueStreamFramesLocked(st, frames)
	st.mu.Unlock()
}

func (s *Stream) buildOpenFrameLocked() qframe {
	capHint := maxOpenInitialCap - len(s.targetAddr)
	if capHint < 0 {
		capHint = 0
	}
	initLen := int(s.txOffset) // #nosec G115
	if s.txOffset > uint64(capHint) {
		initLen = capHint
	}
	if s.txRing == nil {
		initLen = 0
	}
	payload := make([]byte, 0, len(s.targetAddr)+initLen)
	payload = append(payload, s.targetAddr...)
	if initLen > 0 {
		buf := make([]byte, initLen)
		ringRead(s.txRing, 0, buf)
		payload = append(payload, buf...)
	}
	return qframe{
		typ:         frameOpenStream,
		streamID:    s.id,
		openPayload: payload,
	}
}

func (s *Session) redriveUnpinned() {
	for _, st := range s.streamList() {
		st.mu.Lock()
		unpinned := st.pinConn == nil
		retryClose := st.closeRetryNeeded
		retryCloseEOF := st.closeEOFRetryNeeded && st.closeReason == CloseEOF
		closeReason := st.closeReason
		st.mu.Unlock()
		if unpinned {
			s.migrateStream(st, 0)
		}
		if retryClose {
			if st.enqueueClose(closeReason) {
				st.mu.Lock()
				st.closeRetryNeeded = false
				st.mu.Unlock()
			}
		}
		if retryCloseEOF {
			if st.enqueueClose(CloseEOF) {
				st.mu.Lock()
				if st.closeReason == CloseEOF {
					st.closeEOFRetryNeeded = false
					st.closeSent = true
					st.closeSentAt = time.Now()
					if st.localReadClosed && st.writeClosed && st.ackedOffset == st.txOffset &&
						!st.hasPendingCloseEOFLocked() && st.eofDoneAt.IsZero() {
						st.eofDoneAt = st.closeSentAt
					}
				}
				st.mu.Unlock()
				if st.isTerminated() {
					s.reapStream(st)
				}
			}
		}
	}
}

// ---- reader / writer loops ----

func acquireBatchBuffer(maxBatchBytes int) (slice []byte, release func()) {
	if maxBatchBytes <= crypto.DefaultMaxBatchBytes {
		b := crypto.AcquireEnvelopeBuf()
		return b[:], func() { crypto.ReleaseEnvelopeBuf(b) }
	}
	b := make([]byte, maxBatchBytes)
	return b, func() {}
}

func (s *Session) readerLoop(sc *linkConn) {
	defer s.wg.Done()
	defer close(sc.readerDone)
	defer sc.opener.ClearKeys()
	maxBatch := sc.caps.MaxBatchBytes
	if maxBatch <= crypto.EnvelopeOverhead {
		maxBatch = crypto.DefaultMaxBatchBytes
	}
	buf, release := acquireBatchBuffer(maxBatch)
	defer release()

	for {
		n, err := sc.link.RecvBatch(s.ctx, buf)
		if err != nil {
			s.killLink(sc)
			return
		}
		frames, closeNotify, err := crypto.OpenEnvelope(sc.opener, buf[:n], buf[:n])
		if err != nil {
			s.killLink(sc)
			return
		}
		sessionClose := closeNotify && crypto.IsSessionCloseEnvelope(buf[:n])
		nowNs := monoNowNs()
		sc.bytesIn.Add(int64(n))
		if s.userStats != nil {
			s.userStats.bytesIn.Add(int64(n))
		}
		sc.lastRecvNs.Store(nowNs)
		sc.replyProbeSentNs.Store(0)
		sc.replyProbeBackoff.Store(0)
		sc.h2PingOkStreak.Store(0)
		sc.txH2PingOkCount.Store(0)
		sc.suspectFrozen.Store(false)
		s.lastActivityNs.Store(nowNs)
		if s.isClient && sc.role == crypto.RoleDownlinkOnly {
			s.splitUplinkSilentKills.Store(0)
		}
		if !s.dispatchFrames(sc, frames, nowNs) {
			return
		}
		if closeNotify {
			if sessionClose {
				sc.peerSessionClosed.Store(true)
				if !s.isClient && s.registry != nil {
					s.registry.closeSessionByPeerAsync(s)
				} else {
					go func() { _ = s.Close() }()
				}
				return
			}
			s.killLink(sc)
			if !s.isClient && s.liveLinkCount() == 0 && s.StreamCount() == 0 && s.UDPFlowCount() == 0 {
				s.cleanIdleScaledDown.Store(true)
			}
			return
		}
	}
}

func (s *Session) dispatchFrames(sc *linkConn, frames []byte, nowNs int64) bool {
	hasStreamActivity := false
	for len(frames) > 0 {
		f, n, err := wire.DecodeFrame(frames)
		if err != nil {
			s.killLink(sc)
			return false
		}
		frames = frames[n:]
		switch f.Type {
		case frameStreamData:
			hasStreamActivity = true
			if len(f.Payload) < 8 {
				s.killLink(sc)
				return false
			}
			data := f.Payload[8:]
			sc.noteBulkWindow(&sc.rxBulkWinStartNs, &sc.rxBulkWinBytes, int64(len(data)), nowNs)
			off := binary.BigEndian.Uint64(f.Payload[:8])
			if st := s.lookupStream(f.StreamID); st != nil {
				if s.isClient && sc.role == crypto.RoleBidirectional {
					s.notePeerMigration(st, sc)
				}
				st.onData(off, data)
			} else if reason, known, shouldReply := s.lookupClosedStreamForReply(f.StreamID, nowNs); known {
				if shouldReply {
					s.tryEnqueuePassiveClose(f.StreamID, reason, sc)
				}
			} else {
				s.passiveResetUnknownStream(f.StreamID, nowNs, sc)
			}
		case frameStreamAck:
			hasStreamActivity = true
			sc.lastRecvNs.Store(nowNs)
			if st := s.lookupStream(f.StreamID); st != nil {
				acked := binary.BigEndian.Uint64(f.Payload[:8])
				st.mu.Lock()
				pin := st.pinConn
				st.mu.Unlock()
				if st.onAck(acked) {
					sc.clearUnackedWrite()
					sc.pingPendingNs.Store(0)
					sc.maybeRecordAckRTT(f.StreamID, acked, nowNs)
					if pin != nil && pin != sc && !pin.dead.Load() {
						pin.clearUnackedWrite()
						if s.split {
							pin.lastRecvNs.Store(nowNs)
						}
						pin.maybeRecordAckRTT(f.StreamID, acked, nowNs)
					}
				}
			}
		case frameResumeStream:
			hasStreamActivity = true
			if st := s.lookupStream(f.StreamID); st != nil {
				if st.onResumeOn(sc, binary.BigEndian.Uint64(f.Payload[:8])) {
					sc.clearUnackedWrite()
				}
			} else if reason, known, shouldReply := s.lookupClosedStreamForReply(f.StreamID, nowNs); known {
				if shouldReply {
					s.tryEnqueuePassiveClose(f.StreamID, reason, sc)
				}
			} else {
				s.passiveResetUnknownStream(f.StreamID, nowNs, sc)
			}
		case frameCloseStream:
			hasStreamActivity = true
			if st := s.lookupStream(f.StreamID); st != nil {
				st.onClose(f.Payload[0])
			}
		case frameOpenStream:
			hasStreamActivity = true
			s.handleOpen(sc, &f)
		case frameUDPData:
			hasStreamActivity = true
			sc.udpActiveUntilNs.Store(nowNs + int64(udpActivityHold))
			s.handleUDPData(&f, nowNs)
		case frameUDPClose:
			hasStreamActivity = true
			s.handleUDPClose(&f)
		case framePing:
			val := binary.BigEndian.Uint64(f.Payload[:8])
			sc.pongVal.Store(val)
			if sc.pongQueued.CompareAndSwap(false, true) {
				prefer := sc
				if !s.isClient && sc.role == crypto.RoleUplinkOnly {
					if dl := s.pickDownlinkForPong(s.snap.Load()); dl != nil {
						prefer = dl
					}
				}
				s.enqueueSessionFrame(qframe{
					typ:       framePong,
					streamID:  0,
					link:      sc,
					inlineLen: 8,
				}, prefer)
			}
		case framePong:
			pongMonoNs := monoNowNs()
			s.lastPongRecvNs.Store(pongMonoNs)
			sc.lastRecvNs.Store(pongMonoNs)
			sc.replyProbeSentNs.Store(0)
			if len(f.Payload) >= 8 {
				raw := binary.BigEndian.Uint64(f.Payload[:8])
				if sc.role == crypto.RoleBidirectional && !s.split {
					if sc.pingPendingNs.Load() != 0 || sc.probeSentNs.Load() != 0 {
						sc.clearUnackedWrite()
					}
					sc.pingPendingNs.Store(0)
					pongWallNs := time.Now().UnixNano()
					sentWallNs := int64(raw) // #nosec G115
					if sentWallNs > 0 && pongWallNs > sentWallNs {
						sc.recordRTT(time.Duration(pongWallNs - sentWallNs))
					}
				} else {
					targetID := uint32(raw >> 32) // #nosec G115
					if targetID != 0 {
						if targetSC, ok := (*s.snap.Load())[targetID]; ok && targetSC != nil && !targetSC.dead.Load() {
							targetSC.lastRecvNs.Store(pongMonoNs)
							targetSC.replyProbeSentNs.Store(0)
							if targetSC.pingPendingNs.Load() != 0 || targetSC.probeSentNs.Load() != 0 {
								targetSC.clearUnackedWrite()
							}
							targetSC.pingPendingNs.Store(0)
							sentMs := uint32(raw)                                 // #nosec G115
							nowMs := uint32(pongMonoNs / int64(time.Millisecond)) // #nosec G115
							deltaMs := nowMs - sentMs
							if deltaMs > 0 && time.Duration(deltaMs)*time.Millisecond <= maxValidRTTSample {
								targetSC.recordRTT(time.Duration(deltaMs) * time.Millisecond)
							}
						}
					} else if sc.role == crypto.RoleBidirectional {
						if sc.pingPendingNs.Load() != 0 || sc.probeSentNs.Load() != 0 {
							sc.clearUnackedWrite()
						}
						sc.pingPendingNs.Store(0)
					}
				}
			}
		default:
			s.killLink(sc)
			return false
		}
	}
	if hasStreamActivity {
		s.lastStreamActivityNs.Store(nowNs)
	}
	return true
}

func (s *Session) writerLoop(sc *linkConn) {
	defer s.wg.Done()
	defer close(sc.writerDone)
	defer func() {
		if sc.dead.Load() || sc.sealerBroken.Load() || !s.isClosed() {
			sc.sealer.ClearKeys()
		}
	}()
	defer sc.queue.discardAll()

	maxBatch := sc.caps.MaxBatchBytes
	if maxBatch <= crypto.EnvelopeOverhead {
		maxBatch = crypto.DefaultMaxBatchBytes
	}
	staging, relStaging := acquireBatchBuffer(maxBatch)
	defer relStaging()
	envBuf, relEnv := acquireBatchBuffer(maxBatch)
	defer relEnv()

	writeTimeout := linkWriteTimeout
	if sc.caps.AsyncStorage {
		writeTimeout = asyncLinkWriteTimeout
	}

	batch := make([]qframe, 0, 128)
	coalesceTimer := time.NewTimer(time.Hour)
	coalesceTimer.Stop()
	defer coalesceTimer.Stop()
	bufferedSmallBytes := 0
	lastSmallWriteNs := int64(0)
	flushPadStage := 0
	lastFlushPadNs := int64(0)
	flushPadUnackedNs := int64(0)
	needServerFlushPad := !s.isClient && sc.caps.BufferedDownlink

	resetFlushPad := func() {
		bufferedSmallBytes = 0
		lastSmallWriteNs = 0
		flushPadStage = 0
		lastFlushPadNs = 0
		flushPadUnackedNs = 0
	}

	sendFlushPadBytes := func(targetBytes int) (int, bool) {
		sent := 0
		for sent < targetBytes {
			padEnv, perr := crypto.SealEnvelopeFlushPad(sc.sealer, targetBytes-sent, maxBatch, envBuf)
			if perr != nil {
				if errors.Is(perr, crypto.ErrNonceExhausted) || errors.Is(perr, crypto.ErrRecordLimitReached) {
					s.recordNonceExhausted()
				}
				s.killLink(sc)
				return sent, false
			}
			sendCtx, cancelSend := context.WithTimeout(s.ctx, writeTimeout)
			sc.writeInFlightSinceNs.Store(monoNowNs())
			s.wakeWatch()
			serr := sc.link.SendBatch(sendCtx, padEnv)
			sc.writeInFlightSinceNs.Store(0)
			cancelSend()
			if serr != nil {
				sc.sealerBroken.Store(true)
				s.killLink(sc)
				return sent, false
			}
			sc.bytesOut.Add(int64(len(padEnv)))
			if s.userStats != nil {
				s.userStats.bytesOut.Add(int64(len(padEnv)))
			}
			sc.lastWriteNs.Store(monoNowNs())
			sent += len(padEnv)
		}
		return sent, true
	}

	for {
		if sc.dead.Load() {
			return
		}
		if sc.wantSessionClose.Load() && sc.wantCloseNotify.Load() {
			s.sendCloseNotify(sc, envBuf)
			return
		}
		var wait time.Duration
		batch, wait = sc.queue.popBatch(batch)
		if len(batch) == 0 {
			if sc.queue.isClosed() {
				if !sc.dead.Load() && sc.wantCloseNotify.Load() {
					s.sendCloseNotify(sc, envBuf)
				}
				return
			}
			select {
			case <-s.done:
				if !sc.dead.Load() && sc.wantCloseNotify.Load() {
					s.sendCloseNotify(sc, envBuf)
				}
				return
			default:
			}
			if wait < 0 && needServerFlushPad && (bufferedSmallBytes > 0 || flushPadStage == 1) &&
				(sc.sealer.Limit() == 0 || sc.sealer.Seq()+64 < sc.sealer.Limit()) {
				// If the peer has already acknowledged our downlink writes,
				// the downlink is flowing and not stuck in a size-based edge
				// buffer; skip FlushPad to avoid wire bloat.
				unackedNs := sc.firstUnackedWriteNs.Load()
				if unackedNs == 0 {
					resetFlushPad()
				} else {
					if flushPadStage == 1 && unackedNs != flushPadUnackedNs {
						flushPadStage = 0
					}
					if flushPadStage == 0 && bufferedSmallBytes > 0 {
						flushDelay := adaptiveBufferedFlushDelay(time.Duration(sc.srttNs.Load()))
						if elapsed := time.Duration(monoNowNs() - lastSmallWriteNs); elapsed < flushDelay {
							coalesceTimer.Reset(flushDelay - elapsed)
							select {
							case <-sc.queue.notify:
								coalesceTimer.Stop()
								continue
							case <-s.done:
								coalesceTimer.Stop()
								if !sc.dead.Load() && sc.wantCloseNotify.Load() {
									s.sendCloseNotify(sc, envBuf)
								}
								return
							case <-coalesceTimer.C:
							}
						}
						if sc.dead.Load() || sc.queue.isClosed() {
							continue
						}
						unackedNs = sc.firstUnackedWriteNs.Load()
						if unackedNs == 0 {
							resetFlushPad()
							continue
						}
						targetPad := bufferedDownlinkFlushBytes - bufferedSmallBytes
						if targetPad < 1 {
							targetPad = 1
						}
						sent, ok := sendFlushPadBytes(targetPad)
						if !ok {
							return
						}
						bufferedSmallBytes += sent
						flushPadStage = 1
						lastFlushPadNs = monoNowNs()
						flushPadUnackedNs = unackedNs
						continue
					}
					if flushPadStage == 1 {
						if elapsed := time.Duration(monoNowNs() - lastFlushPadNs); elapsed < bufferedDownlinkEscalateDelay {
							coalesceTimer.Reset(bufferedDownlinkEscalateDelay - elapsed)
							select {
							case <-sc.queue.notify:
								coalesceTimer.Stop()
								continue
							case <-s.done:
								coalesceTimer.Stop()
								if !sc.dead.Load() && sc.wantCloseNotify.Load() {
									s.sendCloseNotify(sc, envBuf)
								}
								return
							case <-coalesceTimer.C:
							}
						}
						if sc.dead.Load() || sc.queue.isClosed() {
							continue
						}
						unackedNs = sc.firstUnackedWriteNs.Load()
						if unackedNs == 0 || unackedNs != flushPadUnackedNs {
							resetFlushPad()
							continue
						}
						targetPad := bufferedDownlinkEscalateBytes - bufferedSmallBytes
						if targetPad < bufferedDownlinkFlushBytes {
							targetPad = bufferedDownlinkFlushBytes
						}
						if _, ok := sendFlushPadBytes(targetPad); !ok {
							return
						}
						flushPadStage = 2
						bufferedSmallBytes = 0
						lastSmallWriteNs = 0
						continue
					}
				}
			}
			if wait < 0 {
				select {
				case <-sc.queue.notify:
				case <-s.done:
					if !sc.dead.Load() && sc.wantCloseNotify.Load() {
						s.sendCloseNotify(sc, envBuf)
					}
					return
				}
			} else {
				coalesceTimer.Reset(wait)
				select {
				case <-sc.queue.notify:
					coalesceTimer.Stop()
				case <-coalesceTimer.C:
				case <-s.done:
					coalesceTimer.Stop()
					if !sc.dead.Load() && sc.wantCloseNotify.Load() {
						s.sendCloseNotify(sc, envBuf)
					}
					return
				}
			}
			continue
		}

		n, hasData, bulkBytes, hasStreamActivity, probeStreamID, probeEndOff, needsProgress, earlyStream := encodeBatch(batch, staging, s)
		if n == 0 {
			continue
		}
		envelope, err := crypto.SealEnvelope(sc.sealer, staging[:n], earlyStream, maxBatch, envBuf)
		if err != nil {
			if errors.Is(err, crypto.ErrNonceExhausted) || errors.Is(err, crypto.ErrRecordLimitReached) {
				s.recordNonceExhausted()
			}
			s.killLink(sc)
			return
		}
		tracksUnacked := sc.role == crypto.RoleBidirectional ||
			(s.isClient && sc.role == crypto.RoleUplinkOnly) || (!s.isClient && sc.role == crypto.RoleDownlinkOnly)
		if (hasData || needsProgress) && tracksUnacked {
			preNowNs := monoNowNs()
			if sc.firstUnackedWriteNs.CompareAndSwap(0, preNowNs) {
				s.wakeWatch()
			}
		}
		sendCtx, cancelSend := context.WithTimeout(s.ctx, writeTimeout)
		if !sc.caps.AsyncStorage {
			sc.writeInFlightSinceNs.Store(monoNowNs())
			s.wakeWatch()
		}
		err = sc.link.SendBatch(sendCtx, envelope)
		if !sc.caps.AsyncStorage {
			sc.writeInFlightSinceNs.Store(0)
		}
		cancelSend()
		if err != nil {
			sc.sealerBroken.Store(true)
			// On the server side, give readerLoop a brief window to drain any
			// already-buffered inbound EnvelopeFlagSessionClose before force-closing.
			// On clients (which never process SessionClose), kill immediately so
			// RST failover never stalls on a drain timer.
			if !s.isClient {
				sc.draining.Store(true)
				sc.queue.close()
				drainTimer := time.NewTimer(15 * time.Millisecond)
				select {
				case <-sc.readerDone:
					drainTimer.Stop()
				case <-s.done:
					drainTimer.Stop()
				case <-drainTimer.C:
				}
			}
			s.killLink(sc)
			return
		}
		sc.bytesOut.Add(int64(len(envelope)))
		if s.userStats != nil {
			s.userStats.bytesOut.Add(int64(len(envelope)))
		}
		nowNs := monoNowNs()
		if needServerFlushPad {
			if len(envelope) >= bufferedDownlinkEscalateBytes {
				resetFlushPad()
			} else if hasData {
				bufferedSmallBytes += len(envelope)
				lastSmallWriteNs = nowNs
				if bufferedSmallBytes >= bufferedDownlinkEscalateBytes {
					resetFlushPad()
				} else if bufferedSmallBytes >= bufferedDownlinkFlushBytes && flushPadStage == 0 {
					flushPadStage = 1
					lastFlushPadNs = nowNs
					flushPadUnackedNs = sc.firstUnackedWriteNs.Load()
				}
			}
		}
		sc.lastWriteNs.Store(nowNs)
		if s.isClient {
			s.lastActivityNs.Store(nowNs)
		}
		if hasStreamActivity {
			s.lastStreamActivityNs.Store(nowNs)
		}
		if bulkBytes > 0 {
			sc.noteBulkWindow(&sc.txBulkWinStartNs, &sc.txBulkWinBytes, int64(bulkBytes), nowNs)
		}
		if sc.queue.depth() >= bulkQueueDepthThreshold {
			sc.bulkActiveUntilNs.Store(nowNs + int64(bulkActivityHold))
		}
		if hasData {
			sc.armRTTProbe(probeStreamID, probeEndOff, nowNs)
		}
		if (hasData || needsProgress) && tracksUnacked && sc.firstUnackedWriteNs.CompareAndSwap(0, nowNs) {
			s.wakeWatch()
		}
		if sc.sealer.Cipher() == crypto.CipherAES128GCM {
			if lim := sc.sealer.Limit(); lim > 0 {
				seq := sc.sealer.Seq()
				if s.isClient {
					if seq >= lim*3/4 && sc.rotTriggered.CompareAndSwap(false, true) {
						s.triggerDrainScan()
					}
					softCap := lim - 32
					if lim <= 32 {
						softCap = lim * 7 / 8
					}
					if seq >= softCap {
						if sc.draining.CompareAndSwap(false, true) {
							s.signalReplenish()
						}
						if seq >= lim-1 {
							sc.wantCloseNotify.Store(true)
							s.sendCloseNotify(sc, envBuf)
							s.killLink(sc)
							return
						}
					}
				} else if seq >= lim*7/8 && sc.srvDrainSent.CompareAndSwap(false, true) {
					sc.draining.Store(true)
					sc.wantCloseNotify.Store(true)
					s.sendCloseNotify(sc, envBuf)
					s.killLink(sc)
					return
				}
			}
		}
	}
}

func (s *Session) sendCloseNotify(sc *linkConn, envBuf []byte) {
	if !sc.wantCloseNotify.CompareAndSwap(true, false) {
		return
	}
	var (
		envelope []byte
		err      error
	)
	if sc.wantSessionClose.Swap(false) {
		envelope, err = crypto.SealEnvelopeSessionClose(sc.sealer, envBuf)
	} else {
		envelope, err = crypto.SealEnvelopeCloseNotify(sc.sealer, envBuf)
	}
	if err != nil {
		return
	}
	timeout := 200 * time.Millisecond
	if sc.caps.AsyncStorage {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	_ = sc.link.SendBatch(ctx, envelope)
	cancel()
}

func encodeBatch(batch []qframe, staging []byte, sess *Session) (pos int, hasData bool, dataBytes int, hasStreamActivity bool, probeStreamID uint32, probeEndOff uint64, needsProgress bool, earlyStream bool) {
	nowNs := monoNowNs()
	for i := range batch {
		f := &batch[i]
		switch f.typ {
		case frameStreamData:
			st := f.stream
			st.mu.Lock()
			if st.txRing == nil {
				st.mu.Unlock()
				batch[i] = qframe{}
				continue
			}
			start := f.offset
			end := start + uint64(f.length) // #nosec G115
			if end <= st.ackedOffset {
				st.mu.Unlock()
				batch[i] = qframe{}
				continue
			}
			if start < st.ackedOffset {
				start = st.ackedOffset
			}
			dlen := int(end - start) // #nosec G115
			if start < perStreamShapeBytes {
				earlyStream = true
			}
			dst := staging[pos:]
			dst[0] = byte(frameStreamData)
			binary.BigEndian.PutUint32(dst[1:5], f.streamID)
			binary.BigEndian.PutUint16(dst[5:7], uint16(8+dlen)) // #nosec G115
			binary.BigEndian.PutUint64(dst[7:15], start)
			ringRead(st.txRing, start, dst[15:15+dlen])
			st.mu.Unlock()
			pos += wire.FrameHeaderLen + 8 + dlen
			hasData = true
			needsProgress = true
			hasStreamActivity = true
			dataBytes += dlen
			probeStreamID = f.streamID
			probeEndOff = end
		case frameOpenStream:
			hasStreamActivity = true
			needsProgress = true
			earlyStream = true
			plen := len(f.openPayload)
			dst := staging[pos:]
			dst[0] = byte(frameOpenStream)
			binary.BigEndian.PutUint32(dst[1:5], f.streamID)
			binary.BigEndian.PutUint16(dst[5:7], uint16(plen)) // #nosec G115
			copy(dst[7:], f.openPayload)
			pos += wire.FrameHeaderLen + plen
		case frameUDPData:
			if f.udpBuf == nil {
				batch[i] = qframe{}
				continue
			}
			dropped := f.queuedAt > 0 && nowNs-f.queuedAt > int64(udpMaxQueueAge)
			if dropped {
				releaseUDPBuf(f.udpBuf)
				if sess != nil {
					sess.addRingBytes(-udpBufSize)
				}
				f.udpBuf = nil
				batch[i] = qframe{}
				continue
			}
			hasStreamActivity = true
			dst := staging[pos:]
			dst[0] = byte(frameUDPData)
			binary.BigEndian.PutUint32(dst[1:5], f.streamID)
			binary.BigEndian.PutUint16(dst[5:7], uint16(f.udpLen)) // #nosec G115
			copy(dst[7:], f.udpBuf[:f.udpLen])
			releaseUDPBuf(f.udpBuf)
			if sess != nil {
				sess.addRingBytes(-udpBufSize)
			}
			f.udpBuf = nil
			pos += wire.FrameHeaderLen + f.udpLen
		case frameStreamAck:
			hasStreamActivity = true
			dst := staging[pos:]
			dst[0] = byte(frameStreamAck)
			binary.BigEndian.PutUint32(dst[1:5], f.streamID)
			binary.BigEndian.PutUint16(dst[5:7], 8)
			if st := f.stream; st != nil {
				st.mu.Lock()
				st.ackQueued.Store(false)
				ackOff := st.rxOffset
				if st.pendingAckOffset > ackOff {
					ackOff = st.pendingAckOffset
				}
				st.lastAckSent = ackOff
				st.hasUnacked = false
				st.mu.Unlock()
				binary.BigEndian.PutUint64(dst[7:15], ackOff)
			} else {
				copy(dst[7:15], f.inline[:8])
			}
			pos += wire.FrameHeaderLen + 8
		case framePing, frameResumeStream, frameCloseStream, frameUDPClose:
			hasStreamActivity = true
			if f.typ == frameResumeStream {
				needsProgress = true
			}
			dst := staging[pos:]
			dst[0] = byte(f.typ)
			binary.BigEndian.PutUint32(dst[1:5], f.streamID)
			binary.BigEndian.PutUint16(dst[5:7], uint16(f.inlineLen)) // #nosec G115
			copy(dst[7:], f.inline[:f.inlineLen])
			pos += wire.FrameHeaderLen + f.inlineLen
		case framePong:
			dst := staging[pos:]
			dst[0] = byte(framePong)
			binary.BigEndian.PutUint32(dst[1:5], 0)
			binary.BigEndian.PutUint16(dst[5:7], 8)
			if f.link != nil {
				f.link.pongQueued.Store(false)
				binary.BigEndian.PutUint64(dst[7:15], f.link.pongVal.Load())
			} else {
				copy(dst[7:15], f.inline[:8])
			}
			pos += wire.FrameHeaderLen + 8
		default:
			dst := staging[pos:]
			dst[0] = byte(f.typ)
			binary.BigEndian.PutUint32(dst[1:5], f.streamID)
			binary.BigEndian.PutUint16(dst[5:7], uint16(f.inlineLen)) // #nosec G115
			copy(dst[7:], f.inline[:f.inlineLen])
			pos += wire.FrameHeaderLen + f.inlineLen
		}
		batch[i] = qframe{}
	}
	return pos, hasData, dataBytes, hasStreamActivity, probeStreamID, probeEndOff, needsProgress, earlyStream
}

// ---- background workers ----

// ackScanner runs delayed-ACK flushing (5 ms) ONLY while streams actually hold
// unacknowledged RX bytes or pending reset tombstones (0 Hz idle spin when
// streams are idle!). When zero streams and zero UDP flows exist, all tickers
// stop completely.
func (s *Session) ackScanner() {
	defer s.wg.Done()
	ackEvery := delayedAckMax / 2
	if s.isAsyncStorage() {
		ackEvery = asyncDelayedAckMax / 2
	}
	stallEvery := stallScanInterval
	if s.stallAckTimeout > 0 && s.stallAckTimeout/2 < stallEvery {
		stallEvery = max(s.stallAckTimeout/2, 10*time.Millisecond)
	}
	if s.udpIdleTimeout > 0 && s.udpIdleTimeout/2 < stallEvery {
		stallEvery = max(s.udpIdleTimeout/2, 10*time.Millisecond)
	}
	ackTick := time.NewTicker(ackEvery)
	ackTick.Stop()
	defer ackTick.Stop()
	ackTickRunning := false

	stallTick := time.NewTicker(stallEvery)
	defer stallTick.Stop()

	var streamsBuf []*Stream
	var udpBuf []*UDPFlow
	for {
		streamsBuf = s.fillStreams(streamsBuf[:0])
		udpBuf = s.fillUDPFlows(udpBuf[:0])
		if len(streamsBuf) == 0 && len(udpBuf) == 0 {
			if ackTickRunning {
				ackTick.Stop()
				ackTickRunning = false
			}
			stallTick.Stop()
			s.ackSleeping.Store(true)
			select {
			case <-s.done:
				s.ackSleeping.Store(false)
				return
			case <-s.ackWake:
				s.ackSleeping.Store(false)
			}
			stallTick.Reset(stallEvery)
			continue
		}

		needFast := false
		for _, st := range streamsBuf {
			if st.needsFastAckScan() {
				needFast = true
				break
			}
		}
		if needFast && !ackTickRunning {
			wantEvery := delayedAckMax / 2
			if s.isAsyncStorage() {
				wantEvery = asyncDelayedAckMax / 2
			}
			ackTick.Reset(wantEvery)
			ackTickRunning = true
		} else if !needFast && ackTickRunning {
			ackTick.Stop()
			ackTickRunning = false
		}
		clear(streamsBuf)
		streamsBuf = streamsBuf[:0]
		clear(udpBuf)
		udpBuf = udpBuf[:0]

		select {
		case <-s.done:
			return
		case now := <-ackTick.C:
			streamsBuf = s.fillStreams(streamsBuf[:0])
			for _, st := range streamsBuf {
				st.ackScanTick(now)
				if st.isTerminated() {
					s.reapStream(st)
				}
			}
			clear(streamsBuf)
			streamsBuf = streamsBuf[:0]
		case now := <-stallTick.C:
			streamsBuf = s.fillStreams(streamsBuf[:0])
			for _, st := range streamsBuf {
				st.stallScanTick(now, s.effectiveStallTimeout(st))
				if st.isTerminated() {
					s.reapStream(st)
				}
			}
			clear(streamsBuf)
			streamsBuf = streamsBuf[:0]
			udpBuf = s.reapIdleUDPFlows(now, udpBuf)
			if s.isClient && s.hasAwaitingReplyStream(monoNowNs()) {
				s.wakeWatch()
			}
		case <-s.ackWake:
		}
	}
}

func (s *Session) notePeerMigration(st *Stream, sc *linkConn) {
	st.mu.Lock()
	oldPin := st.pinConn
	if oldPin == nil || oldPin == sc {
		st.mu.Unlock()
		return
	}
	if s.linkEligible(sc) {
		st.setPinLocked(sc)
		st.needMigrationRetx = true
	}
	st.mu.Unlock()
	if !oldPin.dead.Load() && !oldPin.draining.Load() {
		if oldPin.suspectFrozen.CompareAndSwap(false, true) {
			s.wakeWatch()
		}
	}
}

func (s *Session) hasAwaitingReplyStream(nowNs int64) bool {
	if s.replyBlackhole <= 0 {
		return false
	}
	thresh := int64(s.replyBlackhole)
	now := time.Now()
	for _, st := range s.streamList() {
		st.mu.Lock()
		aw := st.awaitingReplySince
		open := !st.peerEOF && !st.peerReset && !st.writeClosed
		stalledTX := st.txOffset == st.ackedOffset ||
			(!st.lastAckAdvance.IsZero() && now.Sub(st.lastAckAdvance) >= s.replyBlackhole)
		st.mu.Unlock()
		if open && stalledTX && aw > 0 && nowNs-aw >= thresh {
			return true
		}
	}
	return false
}

func (s *Session) hasActiveDownloadStream(nowNs int64) bool {
	for _, st := range s.streamList() {
		st.mu.Lock()
		rxAct := st.lastRXActivityNs
		open := !st.peerEOF && !st.peerReset && !st.localReadClosed
		st.mu.Unlock()
		if open && rxAct > 0 && nowNs-rxAct <= int64(10*time.Second) {
			return true
		}
	}
	return false
}

func (s *Session) linkProbeNeeds(sc *linkConn, nowNs int64) (awaitingReply, activeDownload bool) {
	if !s.isClient {
		return false, false
	}
	thresh := int64(s.replyBlackhole)
	now := time.Now()
	isDownlink := sc.role == crypto.RoleDownlinkOnly
	for _, st := range s.streamList() {
		st.mu.Lock()
		onLink := isDownlink || st.pinConn == sc
		if !onLink {
			st.mu.Unlock()
			continue
		}
		if !awaitingReply && thresh > 0 && !st.peerEOF && !st.peerReset && !st.writeClosed &&
			st.awaitingReplySince > 0 && nowNs-st.awaitingReplySince >= thresh &&
			(st.txOffset == st.ackedOffset || (!st.lastAckAdvance.IsZero() && now.Sub(st.lastAckAdvance) >= s.replyBlackhole)) {
			awaitingReply = true
		}
		if !activeDownload && !st.peerEOF && !st.peerReset && !st.localReadClosed &&
			st.lastRXActivityNs > 0 && nowNs-st.lastRXActivityNs <= int64(10*time.Second) {
			activeDownload = true
		}
		st.mu.Unlock()
		if awaitingReply && activeDownload {
			return true, true
		}
	}
	return awaitingReply, activeDownload
}

func (s *Session) effectiveStallTimeout(st *Stream) time.Duration {
	if s.stallAckTimeout > 0 {
		return s.stallAckTimeout
	}
	var srttNs int64
	async := false
	buffered := false
	st.mu.Lock()
	pin := st.pinConn
	st.mu.Unlock()
	if pin != nil {
		srttNs = pin.srttNs.Load()
		async = pin.caps.AsyncStorage
		buffered = pin.caps.BufferedDownlink
	}
	if srttNs <= 0 {
		for _, sc := range *s.snap.Load() {
			if !sc.dead.Load() {
				if v := sc.srttNs.Load(); v > srttNs {
					srttNs = v
				}
				if sc.caps.AsyncStorage {
					async = true
				}
				if sc.caps.BufferedDownlink {
					buffered = true
				}
			}
		}
	}
	return adaptiveStallTimeout(time.Duration(srttNs), async, buffered)
}

func (s *Session) effectiveSilenceLimit(sc *linkConn) time.Duration {
	if s.frozenSilence > 0 {
		return s.frozenSilence
	}
	if sc.caps.BufferedDownlink && !sc.caps.AsyncStorage {
		if _, hasPinger := sc.link.(carrier.Pinger); !hasPinger {
			return defaultBufferedReplySilence
		}
	}
	return adaptiveSilenceLimit(time.Duration(sc.srttNs.Load()), sc.caps.AsyncStorage)
}

// IsIdleSleeping reports whether ackScanner and watchdog workers are currently parked.
func (s *Session) IsIdleSleeping() (ack, watch bool) {
	return s.ackSleeping.Load(), s.watchSleeping.Load()
}

// LiveSocketCount returns the number of non-dead carrier links attached to the session.
func (s *Session) LiveSocketCount() int {
	return s.liveLinkCount()
}

func (s *Session) watchdogNeeded() bool {
	nowNs := monoNowNs()
	for _, sc := range *s.snap.Load() {
		if sc.dead.Load() {
			continue
		}
		if !sc.caps.AsyncStorage && sc.writeInFlightSinceNs.Load() != 0 {
			return true
		}
		if (sc.role == crypto.RoleBidirectional || (s.isClient && sc.role == crypto.RoleUplinkOnly) ||
			(!s.isClient && sc.role == crypto.RoleDownlinkOnly)) &&
			sc.firstUnackedWriteNs.Load() != 0 {
			return true
		}
		if (s.isClient || sc.role == crypto.RoleDownlinkOnly) && s.pingEvery > 0 && !sc.caps.NativeKeepalive && sc.pingPendingNs.Load() != 0 {
			return true
		}
		if s.isClient && (sc.replyProbeSentNs.Load() != 0 || sc.suspectFrozen.Load()) {
			return true
		}
	}
	return s.isClient && (s.hasAwaitingReplyStream(nowNs) || s.hasActiveDownloadStream(nowNs))
}

func buildPingPayload(sc *linkConn, nowMonoNs int64, split bool) [16]byte {
	var inline [16]byte
	if sc.role != crypto.RoleBidirectional || split {
		val := (uint64(sc.id) << 32) | uint64(uint32(nowMonoNs/int64(time.Millisecond))) // #nosec G115
		binary.BigEndian.PutUint64(inline[:8], val)
	} else {
		binary.BigEndian.PutUint64(inline[:8], uint64(time.Now().UnixNano())) // #nosec G115
	}
	return inline
}

func (s *Session) probeLinkNativeOrPing(sc *linkConn, nowNs int64) bool {
	bufferedWindow := defaultBufferedReplySilence
	if s.customReplyBlackhole && s.replyBlackhole > 0 {
		bufferedWindow = s.replyBlackhole
	}
	useNative := sc.h2PingOkStreak.Load() == 0 ||
		(sc.caps.BufferedDownlink && nowNs-sc.lastRecvNs.Load() < int64(bufferedWindow))
	if pinger, ok := sc.link.(carrier.Pinger); ok && useNative {
		if !sc.nativePinging.CompareAndSwap(false, true) {
			return false
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer sc.nativePinging.Store(false)
			probeTimeout := adaptiveBlackholeProbeTimeout(time.Duration(sc.srttNs.Load()))
			if sc.caps.BufferedDownlink && s.frozenSilence == 0 && !s.customReplyBlackhole {
				probeTimeout = adaptiveNativeProbeTimeout(time.Duration(sc.srttNs.Load()))
			}
			if s.frozenSilence > 0 && s.frozenSilence < probeTimeout {
				probeTimeout = max(s.frozenSilence, 200*time.Millisecond)
			}
			startRecvNs := sc.lastRecvNs.Load()
			pctx, cancel := context.WithTimeout(s.ctx, probeTimeout)
			err := pinger.Ping(pctx)
			cancel()
			if err != nil {
				if sc.lastRecvNs.Load() > startRecvNs {
					sc.suspectFrozen.Store(false)
					sc.nativePinging.Store(false)
					sc.replyProbeSentNs.Store(0)
					return
				}
				s.killBrokenLink(sc)
				return
			}
			// Hop-by-hop H2 PING only verifies client <-> edge (CDN/Nginx), not
			// edge <-> xwall. Never advance sc.lastRecvNs here; escalate to an
			// E2E mux FramePing once the native liveness window is exhausted.
			curNs := monoNowNs()
			sc.h2PingOkStreak.Add(1)
			sc.suspectFrozen.Store(false)
			cooldown := probeTimeout
			if sc.caps.BufferedDownlink && cooldown < 2500*time.Millisecond {
				cooldown = 2500 * time.Millisecond
			}
			if s.replyBlackhole > 0 && s.replyBlackhole < cooldown {
				cooldown = s.replyBlackhole
			}
			sc.replyProbeOkUntilNs.Store(curNs + int64(cooldown))
			sc.nativePinging.Store(false)
			sc.replyProbeSentNs.Store(0)
		}()
		return true
	}
	inline := buildPingPayload(sc, nowNs, s.split)
	return sc.queue.push(qframe{
		typ:       framePing,
		streamID:  0,
		inlineLen: 8,
		inline:    inline,
	})
}

// probeTxLink actively probes the underlying carrier via carrier.Pinger (e.g.
// HTTP/2 PING) to distinguish a live link under TCP/H2 backpressure from a
// frozen or blackholed connection. Returns true if an active H2 PING probe is
// running (or was just started) and the caller must wait for its result rather
// than immediately killing the link.
func (s *Session) probeTxLink(sc *linkConn, refFirst int64, isWriteInFlight bool) bool {
	pinger, ok := sc.link.(carrier.Pinger)
	if !ok {
		return false
	}
	maxDeferrals := int32(maxTxH2PingDeferrals)
	if sc.caps.BufferedDownlink {
		maxDeferrals = 16
	}
	if !isWriteInFlight && sc.writeInFlightSinceNs.Load() == 0 && sc.txH2PingOkCount.Load() >= maxDeferrals {
		return false
	}
	if !sc.txProbeInFlight.CompareAndSwap(false, true) {
		return true
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer sc.txProbeInFlight.Store(false)
		probeTimeout := adaptiveBlackholeProbeTimeout(time.Duration(sc.srttNs.Load()))
		if probeTimeout > 2*time.Second {
			probeTimeout = 2 * time.Second
		}
		if s.frozenSilence > 0 && s.frozenSilence < probeTimeout {
			probeTimeout = max(s.frozenSilence, 200*time.Millisecond)
		}
		pctx, cancel := context.WithTimeout(s.ctx, probeTimeout)
		err := pinger.Ping(pctx)
		cancel()
		if sc.dead.Load() || s.ctx.Err() != nil {
			return
		}
		if err != nil {
			s.killBrokenLink(sc)
			if refFirst != 0 {
				s.killSilentDownlinks(sc, refFirst)
			}
			return
		}
		// H2 PING ACK arrived on the same underlying TCP connection(s): the
		// transport is physically alive and experiencing normal backpressure.
		// Extend the active TX stall windows instead of killing the link.
		curNs := monoNowNs()
		if wStart := sc.writeInFlightSinceNs.Load(); wStart != 0 {
			sc.writeInFlightSinceNs.CompareAndSwap(wStart, curNs)
		}
		if curFirst := sc.firstUnackedWriteNs.Load(); curFirst != 0 {
			sc.firstUnackedWriteNs.CompareAndSwap(curFirst, curNs)
			sc.probeSentNs.Store(0)
		}
		sc.txH2PingOkCount.Add(1)
		s.wakeWatch()
	}()
	return true
}

func (s *Session) watchdog() {
	defer s.wg.Done()
	tick := time.NewTicker(s.scanEvery)
	defer tick.Stop()
	for {
		if !s.watchdogNeeded() {
			tick.Stop()
			s.watchSleeping.Store(true)
			select {
			case <-s.done:
				s.watchSleeping.Store(false)
				return
			case <-s.watchWake:
				s.watchSleeping.Store(false)
			}
			tick.Reset(s.scanEvery)
		}

		select {
		case <-s.done:
			return
		case <-tick.C:
		case <-s.watchWake:
		}
		now := monoNowNs()

		for _, sc := range *s.snap.Load() {
			if sc.dead.Load() {
				continue
			}
			if !sc.caps.AsyncStorage {
				if wStart := sc.writeInFlightSinceNs.Load(); wStart != 0 {
					if now < wStart {
						sc.writeInFlightSinceNs.CompareAndSwap(wStart, now)
					} else if time.Duration(now-wStart) >= asymmetricSendStallTimeout {
						if s.probeTxLink(sc, 0, true) {
							continue
						}
						s.killBrokenLink(sc)
						continue
					}
				}
			}
			if sc.role == crypto.RoleBidirectional || (s.isClient && sc.role == crypto.RoleUplinkOnly) ||
				(!s.isClient && sc.role == crypto.RoleDownlinkOnly) {
				first := sc.firstUnackedWriteNs.Load()
				if first != 0 {
					if now < first {
						sc.firstUnackedWriteNs.CompareAndSwap(first, now)
						sc.probeSentNs.Store(0)
					} else {
						limit := s.effectiveSilenceLimit(sc)
						elapsed := time.Duration(now - first)
						probeAt := sc.probeSentNs.Load()
						if probeAt == 0 {
							if elapsed >= limit/2 && sc.probeSentNs.CompareAndSwap(0, now) {
								if sc.firstUnackedWriteNs.Load() == first {
									if !sc.caps.BufferedDownlink || sc.txH2PingOkCount.Load() == 0 {
										inline := buildPingPayload(sc, now, s.split)
										sc.queue.push(qframe{
											typ:       framePing,
											streamID:  0,
											inlineLen: 8,
											inline:    inline,
										})
									}
									s.probeTxLink(sc, first, false)
								} else {
									sc.probeSentNs.CompareAndSwap(now, 0)
								}
							}
						} else if elapsed > limit && now >= probeAt && time.Duration(now-probeAt) >= limit/2 {
							if s.probeTxLink(sc, first, false) {
								continue
							}
							s.killBrokenLink(sc)
							s.killSilentDownlinks(sc, first)
							continue
						}
					}
				}
			}

			// Peer-migration suspect-frozen probe: when a client stream migrates
			// away from oldPin to another link, probe oldPin once if silent >= 1s
			// so a silently blackholed TCP is evicted and replaced promptly.
			if s.isClient && sc.suspectFrozen.Load() && !sc.caps.AsyncStorage {
				if now-sc.lastRecvNs.Load() < int64(time.Second) {
					sc.suspectFrozen.Store(false)
				} else {
					probeTimeout := adaptiveBlackholeProbeTimeout(time.Duration(sc.srttNs.Load()))
					if s.frozenSilence > 0 && s.frozenSilence < probeTimeout {
						probeTimeout = max(s.frozenSilence, 200*time.Millisecond)
					}
					rpSent := sc.replyProbeSentNs.Load()
					if rpSent != 0 {
						if sc.lastRecvNs.Load() > rpSent {
							sc.replyProbeSentNs.Store(0)
							sc.suspectFrozen.Store(false)
						} else if now > rpSent && time.Duration(now-rpSent) >= probeTimeout {
							s.killBrokenLink(sc)
							continue
						}
					} else if sc.replyProbeSentNs.CompareAndSwap(0, now) {
						if !s.probeLinkNativeOrPing(sc, now) {
							sc.replyProbeSentNs.CompareAndSwap(now, 0)
						}
					}
				}
			}

			// Fast single-link downlink blackhole recovery (< 8 s): when a
			// client stream pinned to sc sent data and awaits a reply without
			// downlink bytes for replyBlackhole (3.5s), or is actively downloading
			// and goes silent for clamp(10*srtt, 2.5s, 5s), send one lightweight
			// liveness check (H2 PING or framePing) with clamp(6*srtt, 1.5s, 3s)
			// timeout. Never kill a link that is actively receiving bytes.
			if s.isClient && !sc.caps.AsyncStorage &&
				(sc.role == crypto.RoleBidirectional || sc.role == crypto.RoleDownlinkOnly) {
				awaitingReply, activeDownload := s.linkProbeNeeds(sc, now)
				if awaitingReply || activeDownload {
					thresh := time.Duration(0)
					if awaitingReply && s.replyBlackhole > 0 {
						thresh = s.replyBlackhole
					}
					if activeDownload {
						dlThresh := adaptiveMidStreamBlackhole(time.Duration(sc.srttNs.Load()))
						if s.frozenSilence > 0 && s.frozenSilence < dlThresh {
							dlThresh = s.frozenSilence
						}
						if s.replyBlackhole > 0 && s.replyBlackhole < dlThresh {
							dlThresh = s.replyBlackhole
						}
						if thresh == 0 || dlThresh < thresh {
							thresh = dlThresh
						}
					}
					if sc.caps.BufferedDownlink && s.frozenSilence == 0 && !s.customReplyBlackhole {
						if _, hasPinger := sc.link.(carrier.Pinger); hasPinger {
							willUseNative := sc.h2PingOkStreak.Load() == 0 ||
								now-sc.lastRecvNs.Load() < int64(defaultBufferedReplySilence)
							if willUseNative {
								nativeThresh := adaptiveBufferedNativeSilence(time.Duration(sc.srttNs.Load()), activeDownload)
								if thresh == 0 || nativeThresh < thresh {
									thresh = nativeThresh
								}
							}
						}
					}
					if thresh > 0 {
						probeTimeout := adaptiveBlackholeProbeTimeout(time.Duration(sc.srttNs.Load()))
						if sc.caps.BufferedDownlink && !sc.nativePinging.Load() && s.frozenSilence == 0 && probeTimeout < defaultBufferedE2EProbeTimeout {
							probeTimeout = defaultBufferedE2EProbeTimeout
						}
						if s.frozenSilence > 0 && s.frozenSilence < probeTimeout {
							probeTimeout = max(s.frozenSilence, 200*time.Millisecond)
						}
						rpSent := sc.replyProbeSentNs.Load()
						if rpSent != 0 {
							if sc.lastRecvNs.Load() > rpSent {
								sc.replyProbeSentNs.Store(0)
							} else if now > rpSent && time.Duration(now-rpSent) >= probeTimeout {
								s.killBrokenLink(sc)
								continue
							}
						} else if now >= sc.replyProbeOkUntilNs.Load() && now-sc.lastRecvNs.Load() >= int64(thresh) {
							if sc.replyProbeSentNs.CompareAndSwap(0, now) {
								if !s.probeLinkNativeOrPing(sc, now) {
									sc.replyProbeSentNs.CompareAndSwap(now, 0)
								}
							}
						}
					}
				}
			}

			if (s.isClient || sc.role == crypto.RoleDownlinkOnly) && s.pingEvery > 0 && !sc.caps.NativeKeepalive {
				if p := sc.pingPendingNs.Load(); p != 0 {
					switch {
					case now < p:
						sc.pingPendingNs.CompareAndSwap(p, now)
					case time.Duration(now-p) > 2*s.pingEvery:
						s.killBrokenLink(sc)
						s.killSilentDownlinks(sc, p)
					}
				}
			}
		}
	}
}

func (s *Session) killSilentDownlinks(sc *linkConn, refStart int64) {
	if !s.isClient || !s.split || sc.role != crypto.RoleUplinkOnly {
		return
	}
	if s.lastPongRecvNs.Load() >= refStart {
		s.splitUplinkSilentKills.Store(0)
		return
	}
	var silent []*linkConn
	hasOtherUplink := false
	for _, elem := range *s.snap.Load() {
		if elem.dead.Load() {
			continue
		}
		if elem.role == crypto.RoleUplinkOnly && elem != sc {
			hasOtherUplink = true
			continue
		}
		if elem.role != crypto.RoleDownlinkOnly {
			continue
		}
		bytesIn := elem.bytesIn.Load()
		lastRecv := elem.lastRecvNs.Load()
		if bytesIn > 0 && lastRecv >= refStart {
			s.splitUplinkSilentKills.Store(0)
			return
		}
		if lastRecv < refStart || bytesIn == 0 {
			silent = append(silent, elem)
		}
	}
	if hasOtherUplink && s.splitUplinkSilentKills.Add(1) < 2 {
		return
	}
	s.splitUplinkSilentKills.Store(0)
	for _, dl := range silent {
		s.killLink(dl)
	}
}

func (s *Session) refreshIdlePoolTimeout() {
	if s.idlePoolTimeout > 0 {
		s.idleTimeoutJitteredNs.Store(int64(jitteredQuarter(s.idlePoolTimeout)))
	}
}

// effectivePoolTarget scales down to 0 links when the session has no active
// streams or UDP flows for idlePoolTimeout (zero idle traffic/connections).
func (s *Session) effectivePoolTarget(nowNs int64) int {
	if s.idlePoolTimeout > 0 && s.StreamCount() == 0 && s.UDPFlowCount() == 0 {
		thresh := s.idleTimeoutJitteredNs.Load()
		if thresh <= 0 {
			thresh = int64(s.idlePoolTimeout)
		}
		if nowNs-s.lastStreamActivityNs.Load() >= thresh {
			return 0
		}
	}
	return s.poolSize
}

func (s *Session) isPoolBelowTarget(target int) bool {
	bidir, up, down := s.countRoles()
	if s.split {
		return up < target || down < target
	}
	return bidir < target
}

func (s *Session) scaleDownIdleLinks(nowNs int64) {
	if !s.isClient || s.effectivePoolTarget(nowNs) != 0 {
		return
	}
	snap := *s.snap.Load()
	maxSpread := min(s.idlePoolTimeout/4, 3*time.Second)
	for _, sc := range snap {
		if sc.dead.Load() || sc.draining.Load() {
			continue
		}
		sc.draining.Store(true)
		var delay time.Duration
		if maxSpread > 0 {
			var b [8]byte
			_, _ = rand.Read(b[:])
			delay = time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(int64(maxSpread)+1)) // #nosec G115
		}
		s.graceCloseLink(sc, delay)
	}
}

func (s *Session) graceCloseLink(sc *linkConn, grace time.Duration) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.killLink(sc)
		return
	}
	done := s.done
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		if grace > 0 {
			timer := time.NewTimer(grace)
			select {
			case <-timer.C:
			case <-done:
			}
			timer.Stop()
		}
		sc.wantCloseNotify.Store(true)
		sc.queue.close()
		graceWait := time.NewTimer(50 * time.Millisecond)
		select {
		case <-sc.writerDone:
			graceWait.Stop()
		case <-graceWait.C:
		case <-done:
			graceWait.Stop()
		}
		s.killLink(sc)
	}()
}

func (s *Session) poolReplenisher() {
	defer s.wg.Done()
	drainEvery := s.drainCfg.ScanInterval
	if s.idlePoolTimeout > 0 && s.idlePoolTimeout/2 < drainEvery {
		drainEvery = max(s.idlePoolTimeout/2, 20*time.Millisecond)
	}
	drainTick := time.NewTicker(drainEvery)
	defer drainTick.Stop()
	hasDialedOnce := false
	hasConnectedOnce := false
	consecutiveFails := 0
	consecutiveAuthRejects := 0
	const maxConsecutiveAuthRejects = 3
	for {
		select {
		case <-s.done:
			return
		case <-s.replenishNow:
		case <-s.drainNow:
			s.drainScan()
			continue
		case <-drainTick.C:
			s.drainScan()
			continue
		}
		for {
			if s.closedFlag.Load() || s.ctx.Err() != nil {
				return
			}
			target := s.effectivePoolTarget(monoNowNs())
			bidir, up, down := s.countRoles()
			var needRole crypto.SocketRole
			need := false
			if s.split {
				if up < target && (up <= down || down >= target) {
					needRole, need = crypto.RoleUplinkOnly, true
				} else if down < target {
					needRole, need = crypto.RoleDownlinkOnly, true
				}
			} else if bidir < target {
				needRole, need = crypto.RoleBidirectional, true
			}
			if !need {
				break
			}
			if hasDialedOnce && consecutiveFails == 0 && s.poolDialStagger > 0 && s.liveLinkCount() > 0 {
				timer := time.NewTimer(jitteredStagger(s.poolDialStagger))
				select {
				case <-s.done:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			hasDialedOnce = true
			lnk, sealer, opener, rtt, err := s.dialLink(s.ctx, needRole)
			if err != nil {
				if s.closedFlag.Load() || s.ctx.Err() != nil {
					return
				}
				consecutiveFails++
				if isPermanentDialErr(err) && s.liveLinkCount() == 0 {
					s.setLastDialErr(err, true)
					go func() { _ = s.Close() }()
					return
				}
				isAuthRej := isAuthRejectedDialErr(err)
				if isAuthRej {
					consecutiveAuthRejects++
					if s.liveLinkCount() == 0 && consecutiveAuthRejects >= maxConsecutiveAuthRejects {
						s.setLastDialErr(err, !hasConnectedOnce)
						go func() { _ = s.Close() }()
						return
					}
				} else {
					consecutiveAuthRejects = 0
				}
				s.setLastDialErr(err, false)
				var wait time.Duration
				switch {
				case isAuthRej && s.liveLinkCount() == 0:
					wait = 150 * time.Millisecond
				case s.liveLinkCount() == 0 && (s.StreamCount() > 0 || s.UDPFlowCount() > 0):
					wait = activeOutageDialBackoff(consecutiveFails)
				default:
					wait = dialBackoff(consecutiveFails)
					if consecutiveFails == 1 && s.liveLinkCount() == 0 {
						wait = 100 * time.Millisecond
					}
				}
				timer := time.NewTimer(wait)
				select {
				case <-s.done:
					timer.Stop()
					return
				case <-timer.C:
				}
				s.signalReplenish()
				break
			}
			consecutiveFails = 0
			consecutiveAuthRejects = 0
			s.clearLastDialErr()
			if aerr := s.attachLinkWithRTT(lnk, lnk.ID(), needRole, sealer, opener, rtt); aerr != nil {
				break
			}
			hasConnectedOnce = true
		}
		s.drainScan()
	}
}

func dialBackoff(fails int) time.Duration {
	if fails <= 1 {
		return jitteredQuarter(initialDialBackoff)
	}
	shift := min(fails-1, 4)
	base := min(initialDialBackoff<<shift, maxDialBackoff)
	return jitteredQuarter(base)
}

func activeOutageDialBackoff(fails int) time.Duration {
	if fails <= 1 {
		return jitteredQuarter(initialActiveOutageDialBackoff)
	}
	shift := min(fails-1, 6)
	base := min(initialActiveOutageDialBackoff<<shift, maxDialBackoff)
	return jitteredQuarter(base)
}

func jitteredQuarter(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	deltaMax := int64(base) / 4
	if deltaMax <= 0 {
		return base
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	delta := int64(binary.BigEndian.Uint64(b[:]) % uint64(2*deltaMax+1)) // #nosec G115
	return base - time.Duration(deltaMax) + time.Duration(delta)
}

func jitteredStagger(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	half := int64(base / 2)
	if half <= 0 {
		return base
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	delta := int64(binary.BigEndian.Uint64(b[:]) % uint64(2*half+1)) // #nosec G115
	return base - time.Duration(half) + time.Duration(delta)
}

func (s *Session) signalReplenish() {
	if !s.isClient {
		return
	}
	select {
	case s.replenishNow <- struct{}{}:
	default:
	}
}

func (s *Session) triggerDrainScan() {
	if !s.isClient {
		return
	}
	select {
	case s.drainNow <- struct{}{}:
	default:
	}
}

func jitteredPingDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	deltaMax := int64(base) * 40 / 100
	if deltaMax <= 0 {
		return base
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	delta := int64(binary.BigEndian.Uint64(b[:]) % uint64(2*deltaMax+1)) // #nosec G115
	return base - time.Duration(deltaMax) + time.Duration(delta)
}

func (s *Session) pinger() {
	defer s.wg.Done()
	if s.pingEvery <= 0 {
		return
	}
	timer := time.NewTimer(jitteredPingDelay(s.pingEvery))
	defer timer.Stop()

	for {
		nowNs := monoNowNs()
		var earliestNext int64
		for _, sc := range *s.snap.Load() {
			if !s.linkEligible(sc) || sc.caps.NativeKeepalive {
				continue
			}
			if !s.isClient && sc.role != crypto.RoleDownlinkOnly {
				continue
			}
			if sc.caps.AsyncStorage && s.StreamCount() == 0 && s.UDPFlowCount() == 0 {
				continue
			}
			pingPeriod := s.pingEvery
			if sc.caps.AsyncStorage && pingPeriod < 120*time.Second {
				pingPeriod = 120 * time.Second
			}
			lastAct := sc.lastRecvNs.Load()
			baseAct := sc.pingBaseActNs.Load()
			next := sc.nextPingNs.Load()
			if next == 0 || lastAct > baseAct {
				sc.pingBaseActNs.Store(lastAct)
				next = lastAct + int64(jitteredPingDelay(pingPeriod))
				if next <= nowNs {
					next = nowNs + int64(jitteredPingDelay(pingPeriod))
				}
				sc.nextPingNs.Store(next)
			} else if nowNs >= next {
				next = nowNs + int64(jitteredPingDelay(pingPeriod))
				sc.nextPingNs.Store(next)
				inline := buildPingPayload(sc, nowNs, s.split)
				setPending := sc.pingPendingNs.CompareAndSwap(0, nowNs)
				if setPending {
					s.wakeWatch()
				}
				if !sc.queue.push(qframe{
					typ:       framePing,
					streamID:  0,
					inlineLen: 8,
					inline:    inline,
				}) {
					if setPending {
						sc.pingPendingNs.CompareAndSwap(nowNs, 0)
					}
				}
			}
			if earliestNext == 0 || next < earliestNext {
				earliestNext = next
			}
		}

		if earliestNext > 0 {
			nowAfter := monoNowNs()
			var sleepDur time.Duration
			if earliestNext > nowAfter {
				sleepDur = time.Duration(earliestNext - nowAfter)
			} else {
				sleepDur = time.Millisecond
			}
			if sleepDur <= 0 {
				sleepDur = time.Millisecond
			}
			timer.Reset(sleepDur)
			select {
			case <-s.done:
				return
			case <-s.pingWake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
			}
			continue
		}
		// All links use NativeKeepalive or no links are attached: sleep until
		// attachLinkWithRTT wakes pinger instead of spinning at 2 Hz.
		select {
		case <-s.done:
			return
		case <-s.pingWake:
		}
	}
}

func (s *Session) pickDownlinkForPong(snap *map[uint32]*linkConn) *linkConn {
	var best *linkConn
	var bestWriteNs int64
	for _, sc := range *snap {
		if sc.role != crypto.RoleDownlinkOnly || !s.linkEligible(sc) {
			continue
		}
		lw := sc.lastWriteNs.Load()
		if best == nil || lw < bestWriteNs || (lw == bestWriteNs && sc.id < best.id) {
			best = sc
			bestWriteNs = lw
		}
	}
	return best
}

func (s *Session) startPinger() {
	s.wg.Add(1)
	go s.pinger()
}

// ---- server-side session registry ----

type userCounters struct {
	bytesIn          atomic.Int64
	bytesOut         atomic.Int64
	totalConnections atomic.Int64
	activeSockets    atomic.Int64
	activeStreams    atomic.Int64
	activeUDPFlows   atomic.Int64
	ringBytes        atomic.Int64
	controlBytes     atomic.Int64
}

// UserStatsSnapshot summarizes per-user traffic and resource counts.
type UserStatsSnapshot struct {
	Name             string `json:"name"`
	BytesIn          int64  `json:"bytes_in"`
	BytesOut         int64  `json:"bytes_out"`
	ActiveSessions   int    `json:"active_sessions"`
	ActiveTCPStreams int    `json:"active_tcp_streams"`
	ActiveUDPFlows   int    `json:"active_udp_flows"`
	TotalConnections int64  `json:"total_connections"`
}

// StatsSnapshot summarizes server-wide active sessions, streams, ring memory, and users.
type StatsSnapshot struct {
	ActiveSessions   int                 `json:"active_sessions"`
	ActiveTCPStreams int                 `json:"active_tcp_streams"`
	ActiveUDPFlows   int                 `json:"active_udp_flows"`
	TotalRingBytes   int64               `json:"total_ring_bytes"`
	TotalRetxBytes   uint64              `json:"total_retx_bytes"`
	Users            []UserStatsSnapshot `json:"users"`
}

type sessionKey struct {
	user string
	id   [crypto.SessionIDLen]byte
}

const (
	maxClosedSessionTombstones = 4096
	closedSessionTombstoneTTL  = 30 * time.Second
)

// ServerRegistry tracks active client sessions, global/per-user quotas, and idle reaping.
type ServerRegistry struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu                   sync.Mutex
	sessions             map[sessionKey]*Session
	closedSessions       map[sessionKey]int64
	closedSessRing       [maxClosedSessionTombstones]sessionKey
	closedSessHead       int
	closedSessCount      int
	userSessions         map[string]int
	userStats            map[string]*userCounters
	cfg                  ServerConfig
	idleTimeout          time.Duration
	zeroGrace            time.Duration
	maxMemoryBytes       int64
	maxControlBytes      int64
	maxSessionsPerUser   int
	maxSocketsPerSession int
	maxGlobalSockets     int64
	maxGlobalUDPFlows    int64
	maxGlobalStreams     int64
	totalRingBytes       atomic.Int64
	controlRingBytes     atomic.Int64
	totalRetxBytes       atomic.Uint64
	nonceExhaustedCount  atomic.Uint64
	activeSockets        atomic.Int64
	activeUDPFlows       atomic.Int64
	activeStreams        atomic.Int64
	activeUsers          atomic.Int64
	multiUser            atomic.Bool
	closed               bool
	wg                   sync.WaitGroup
}

// NewServerRegistry constructs a registry and starts its background idle reaper.
func NewServerRegistry(parent context.Context, cfg ServerConfig) *ServerRegistry {
	ctx, cancel := context.WithCancel(parent)
	idle := cfg.IdleTimeout
	if idle <= 0 {
		idle = defaultSessionIdleTimeout
	}
	zeroGrace := min(idle, 30*time.Second)
	if cfg.ZeroGrace > 0 && cfg.ZeroGrace < zeroGrace {
		zeroGrace = cfg.ZeroGrace
	}
	var maxMem int64
	switch {
	case cfg.MaxMemoryMB == 0:
		maxMem = int64(defaultMaxMemoryMB) << 20
	case cfg.MaxMemoryMB > 0:
		maxMem = int64(cfg.MaxMemoryMB) << 20
	default:
		maxMem = 0
	}
	maxSessUser := cfg.MaxSessionsPerUser
	if maxSessUser <= 0 {
		maxSessUser = MaxSessionsPerUser
	}
	maxSockSess := cfg.MaxSocketsPerSession
	if maxSockSess <= 0 {
		maxSockSess = MaxSocketsPerSession
	}
	maxGlobSock := int64(cfg.MaxGlobalSockets)
	if maxGlobSock <= 0 {
		maxGlobSock = MaxGlobalSockets
	}
	maxGlobUDP := int64(cfg.MaxGlobalUDPFlows)
	if maxGlobUDP <= 0 {
		maxGlobUDP = MaxGlobalUDPFlows
	}
	maxGlobStreams := int64(cfg.MaxGlobalStreams)
	if maxGlobStreams <= 0 {
		maxGlobStreams = MaxGlobalStreams
	}
	var maxCtrl int64
	if maxMem > 0 {
		maxCtrl = max(int64(4<<20), maxMem/4)
	}
	r := &ServerRegistry{
		ctx:                  ctx,
		cancel:               cancel,
		sessions:             make(map[sessionKey]*Session),
		closedSessions:       make(map[sessionKey]int64),
		userSessions:         make(map[string]int),
		userStats:            make(map[string]*userCounters),
		cfg:                  cfg,
		idleTimeout:          idle,
		zeroGrace:            zeroGrace,
		maxMemoryBytes:       maxMem,
		maxControlBytes:      maxCtrl,
		maxSessionsPerUser:   maxSessUser,
		maxSocketsPerSession: maxSockSess,
		maxGlobalSockets:     maxGlobSock,
		maxGlobalUDPFlows:    maxGlobUDP,
		maxGlobalStreams:     maxGlobStreams,
	}
	r.wg.Add(1)
	go r.reaper()
	return r
}

// RegisterUser pre-creates zeroed stats counters for a configured user name.
func (r *ServerRegistry) RegisterUser(name string) {
	if name == "" {
		return
	}
	r.mu.Lock()
	if _, ok := r.userStats[name]; !ok {
		r.userStats[name] = &userCounters{}
	}
	r.multiUser.Store(len(r.userStats) > 1)
	r.mu.Unlock()
}

// RegisterUsers pre-creates zeroed stats counters for a set of configured users.
func (r *ServerRegistry) RegisterUsers(names []string) {
	r.mu.Lock()
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, ok := r.userStats[name]; !ok {
			r.userStats[name] = &userCounters{}
		}
	}
	r.multiUser.Store(len(r.userStats) > 1)
	r.mu.Unlock()
}

// KickUser closes all active sessions belonging to name while retaining user stats.
func (r *ServerRegistry) KickUser(name string) int {
	return r.kickUser(name, false)
}

// RemoveUser closes all active sessions belonging to name and deletes user stats.
func (r *ServerRegistry) RemoveUser(name string) int {
	return r.kickUser(name, true)
}

// DetachUserSessions removes all active sessions belonging to name from the
// registry, records closed-session tombstones, and optionally deletes user
// stats without closing the returned sessions. Callers MUST close each
// returned session outside any higher-level lock (such as adminMu).
func (r *ServerRegistry) DetachUserSessions(name string, removeStats bool) []*Session {
	nowNs := monoNowNs()
	r.mu.Lock()
	r.purgeExpiredClosedSessionsLocked(nowNs)
	var kicked []*Session
	for key, sess := range r.sessions {
		if key.user == name {
			sess.peerKickClose.Store(true)
			r.recordClosedSessionLocked(key, nowNs)
			delete(r.sessions, key)
			kicked = append(kicked, sess)
		}
	}
	delete(r.userSessions, name)
	r.activeUsers.Store(int64(len(r.userSessions)))
	if removeStats {
		delete(r.userStats, name)
		r.multiUser.Store(len(r.userStats) > 1)
	}
	r.mu.Unlock()
	return kicked
}

func (r *ServerRegistry) kickUser(name string, removeStats bool) int {
	kicked := r.DetachUserSessions(name, removeStats)
	for _, sess := range kicked {
		_ = sess.Close()
	}
	return len(kicked)
}

func (r *ServerRegistry) getOrCreateUserCountersLocked(name string) *userCounters {
	if name == "" {
		name = "default"
	}
	uc, ok := r.userStats[name]
	if !ok {
		uc = &userCounters{}
		r.userStats[name] = uc
		if len(r.userStats) > 1 {
			r.multiUser.Store(true)
		}
	}
	return uc
}

// Stats returns a point-in-time snapshot of server and per-user counters.
func (r *ServerRegistry) Stats() StatsSnapshot {
	snap, _ := r.snapshotStats(false, "")
	return snap
}

// StatsAndReset returns a snapshot of counters and resets cumulative byte counters.
func (r *ServerRegistry) StatsAndReset(userName string) (StatsSnapshot, bool) {
	return r.snapshotStats(true, userName)
}

func (r *ServerRegistry) snapshotStats(reset bool, targetUser string) (StatsSnapshot, bool) {
	r.mu.Lock()
	if reset && targetUser != "" {
		if _, ok := r.userStats[targetUser]; !ok {
			r.mu.Unlock()
			return StatsSnapshot{}, false
		}
	}
	out := StatsSnapshot{
		TotalRingBytes: r.totalRingBytes.Load(),
		TotalRetxBytes: r.totalRetxBytes.Load(),
		Users:          make([]UserStatsSnapshot, 0, len(r.userStats)),
	}
	byName := make(map[string]*UserStatsSnapshot, len(r.userStats))
	for name, uc := range r.userStats {
		var bin, bout int64
		if reset && (targetUser == "" || targetUser == name) {
			bin = uc.bytesIn.Swap(0)
			bout = uc.bytesOut.Swap(0)
		} else {
			bin = uc.bytesIn.Load()
			bout = uc.bytesOut.Load()
		}
		byName[name] = &UserStatsSnapshot{
			Name:             name,
			BytesIn:          bin,
			BytesOut:         bout,
			TotalConnections: uc.totalConnections.Load(),
		}
	}
	for _, sess := range r.sessions {
		streams := sess.StreamCount()
		flows := sess.UDPFlowCount()
		out.ActiveSessions++
		out.ActiveTCPStreams += streams
		out.ActiveUDPFlows += flows

		uname := sess.userName
		if uname == "" {
			uname = "default"
		}
		us, ok := byName[uname]
		if !ok {
			us = &UserStatsSnapshot{Name: uname}
			byName[uname] = us
		}
		us.ActiveSessions++
		us.ActiveTCPStreams += streams
		us.ActiveUDPFlows += flows
	}
	r.mu.Unlock()

	for _, us := range byName {
		out.Users = append(out.Users, *us)
	}
	sort.Slice(out.Users, func(i, j int) bool {
		return out.Users[i].Name < out.Users[j].Name
	})
	return out, true
}

// TotalRingBytes returns total stream/queue buffer bytes currently reserved.
func (r *ServerRegistry) TotalRingBytes() int64 { return r.totalRingBytes.Load() }

// TotalRetxBytes returns cumulative retransmitted payload bytes across all sessions.
func (r *ServerRegistry) TotalRetxBytes() uint64 { return r.totalRetxBytes.Load() }

// NonceExhaustedCount returns how many times SealEnvelope hit ErrNonceExhausted across all sessions.
func (r *ServerRegistry) NonceExhaustedCount() uint64 { return r.nonceExhaustedCount.Load() }

// ActiveSockets returns the count of active carrier links across all sessions.
func (r *ServerRegistry) ActiveSockets() int64 { return r.activeSockets.Load() }

// ActiveUDPFlows returns the count of open FullCone UDP flows across all sessions.
func (r *ServerRegistry) ActiveUDPFlows() int64 { return r.activeUDPFlows.Load() }

// ActiveStreams returns the count of open TCP streams across all sessions.
func (r *ServerRegistry) ActiveStreams() int64 { return r.activeStreams.Load() }

// TryReserveRingBytes reserves n bytes against the global ring memory budget.
func (r *ServerRegistry) TryReserveRingBytes(n int64) bool {
	return r.TryReserveRingBytesForUser(nil, n)
}

func (r *ServerRegistry) perUserRingLimit() int64 {
	if r.maxMemoryBytes <= 0 {
		return 0
	}
	half := r.maxMemoryBytes / 2
	users := r.activeUsers.Load()
	if users < 2 {
		users = 2
	}
	lim := r.maxMemoryBytes / users
	const minPerUserRing = int64(2 << 20) // 2 MiB
	if lim < minPerUserRing {
		lim = minPerUserRing
	}
	if lim > half {
		lim = half
	}
	return lim
}

// TryReserveRingBytesForUser reserves n bytes against global and per-user ring budgets.
func (r *ServerRegistry) TryReserveRingBytesForUser(uc *userCounters, n int64) bool {
	if r == nil || n <= 0 {
		return true
	}
	if r.maxMemoryBytes <= 0 {
		r.totalRingBytes.Add(n)
		if uc != nil {
			uc.ringBytes.Add(n)
		}
		return true
	}
	for {
		cur := r.totalRingBytes.Load()
		if cur+n > r.maxMemoryBytes {
			return false
		}
		if r.totalRingBytes.CompareAndSwap(cur, cur+n) {
			break
		}
	}
	if uc != nil {
		if r.multiUser.Load() {
			lim := r.perUserRingLimit()
			for {
				ucur := uc.ringBytes.Load()
				if ucur+n > lim {
					r.totalRingBytes.Add(-n)
					return false
				}
				if uc.ringBytes.CompareAndSwap(ucur, ucur+n) {
					break
				}
			}
		} else {
			uc.ringBytes.Add(n)
		}
	}
	return true
}

func (r *ServerRegistry) tryReserveResizeBytesForUser(uc *userCounters, n int64) bool {
	if r == nil || n <= 0 || r.maxMemoryBytes <= 0 {
		return r.TryReserveRingBytesForUser(uc, n)
	}
	// Reserve 1/4 of the global budget (up to 4 MiB) as headroom for new
	// incoming OPEN_STREAM initial rings so existing streams cannot starve new opens.
	headroom := min(r.maxMemoryBytes/4, int64(4<<20))
	capGlobal := r.maxMemoryBytes - headroom
	for {
		cur := r.totalRingBytes.Load()
		if cur+n > capGlobal {
			return false
		}
		if r.totalRingBytes.CompareAndSwap(cur, cur+n) {
			break
		}
	}
	if uc != nil {
		if r.multiUser.Load() {
			lim := r.perUserRingLimit()
			userHeadroom := min(lim/8, int64(1<<20))
			capUser := lim - userHeadroom
			for {
				ucur := uc.ringBytes.Load()
				if ucur+n > capUser {
					r.totalRingBytes.Add(-n)
					return false
				}
				if uc.ringBytes.CompareAndSwap(ucur, ucur+n) {
					break
				}
			}
		} else {
			uc.ringBytes.Add(n)
		}
	}
	return true
}

func (r *ServerRegistry) addControlRingBytesForUser(uc *userCounters, delta int64) {
	if r == nil {
		return
	}
	r.controlRingBytes.Add(delta)
	if uc != nil {
		uc.controlBytes.Add(delta)
	}
}

func (r *ServerRegistry) tryReserveControlBytesForUser(uc *userCounters, n int64) bool {
	if r == nil || n <= 0 {
		return true
	}
	if r.maxMemoryBytes <= 0 || r.maxControlBytes <= 0 {
		r.addControlRingBytesForUser(uc, n)
		return true
	}
	for {
		cur := r.controlRingBytes.Load()
		if cur+n > r.maxControlBytes {
			return false
		}
		if r.controlRingBytes.CompareAndSwap(cur, cur+n) {
			break
		}
	}
	if uc != nil {
		if r.multiUser.Load() {
			lim := max(int64(1<<20), r.perUserRingLimit()/4)
			for {
				ucur := uc.controlBytes.Load()
				if ucur+n > lim {
					r.controlRingBytes.Add(-n)
					return false
				}
				if uc.controlBytes.CompareAndSwap(ucur, ucur+n) {
					break
				}
			}
		} else {
			uc.controlBytes.Add(n)
		}
	}
	return true
}

func tryAcquireCounter(c *atomic.Int64, limit int64) bool {
	if limit <= 0 {
		c.Add(1)
		return true
	}
	for {
		cur := c.Load()
		if cur >= limit {
			return false
		}
		if c.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (r *ServerRegistry) tryAcquireSocketForUser(uc *userCounters) bool {
	if !tryAcquireCounter(&r.activeSockets, r.maxGlobalSockets) {
		return false
	}
	if uc != nil {
		var perUserCap int64
		if r.multiUser.Load() {
			perUserCap = MaxSocketsPerUser
		}
		if !tryAcquireCounter(&uc.activeSockets, perUserCap) {
			r.activeSockets.Add(-1)
			return false
		}
	}
	return true
}

func (r *ServerRegistry) releaseSocketSlot(uc *userCounters) {
	r.activeSockets.Add(-1)
	if uc != nil {
		uc.activeSockets.Add(-1)
	}
}

func (r *ServerRegistry) tryAcquireUDPFlowForUser(uc *userCounters) bool {
	if !tryAcquireCounter(&r.activeUDPFlows, r.maxGlobalUDPFlows) {
		return false
	}
	if uc != nil {
		var perUserCap int64
		if r.multiUser.Load() {
			perUserCap = MaxUDPFlowsPerUser
		}
		if !tryAcquireCounter(&uc.activeUDPFlows, perUserCap) {
			r.activeUDPFlows.Add(-1)
			return false
		}
	}
	return true
}

func (r *ServerRegistry) releaseUDPFlowSlot(uc *userCounters) {
	r.activeUDPFlows.Add(-1)
	if uc != nil {
		uc.activeUDPFlows.Add(-1)
	}
}

func (r *ServerRegistry) tryAcquireStreamForUser(uc *userCounters) bool {
	if !tryAcquireCounter(&r.activeStreams, r.maxGlobalStreams) {
		return false
	}
	if uc != nil {
		var perUserCap int64
		if r.multiUser.Load() {
			perUserCap = MaxStreamsPerUser
		}
		if !tryAcquireCounter(&uc.activeStreams, perUserCap) {
			r.activeStreams.Add(-1)
			return false
		}
	}
	return true
}

func (r *ServerRegistry) releaseStreamSlot(uc *userCounters) {
	r.activeStreams.Add(-1)
	if uc != nil {
		uc.activeStreams.Add(-1)
	}
}

// CheckSessionQuota performs a lightweight pre-KEM session quota check for
// userName and sessionID. Existing sessions are allowed so link rotation and
// pool replenishment continue even at the per-user session cap.
func (r *ServerRegistry) CheckSessionQuota(userName string, sessionID [crypto.SessionIDLen]byte) error {
	if userName == "" {
		userName = "default"
	}
	key := sessionKey{user: userName, id: sessionID}
	nowNs := monoNowNs()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrSessionClosed
	}
	r.purgeExpiredClosedSessionsLocked(nowNs)
	if exp, tombstoned := r.closedSessions[key]; tombstoned && nowNs < exp {
		return ErrSessionClosed
	}
	if _, exists := r.sessions[key]; exists {
		return nil
	}
	if len(r.sessions) >= MaxSessions || r.userSessions[userName] >= r.maxSessionsPerUser {
		return ErrTooManySessions
	}
	return nil
}

// AttachLink joins one authenticated carrier.Link (with pre-keyed Sealer and
// Opener) to its Session. If this link creates a new Session and attachment
// fails, the empty Session is cleaned up immediately without leaking.
func (r *ServerRegistry) AttachLink(lnk carrier.Link, sealer *crypto.Sealer, opener *crypto.Opener, peer *crypto.PeerInfo) error {
	userName := peer.UserName
	if userName == "" {
		userName = "default"
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		sealer.ClearKeys()
		opener.ClearKeys()
		_ = lnk.Close()
		return ErrSessionClosed
	}
	if r.cfg.UserAllowed != nil && !r.cfg.UserAllowed(userName, peer.CredGen) {
		r.mu.Unlock()
		sealer.ClearKeys()
		opener.ClearKeys()
		_ = lnk.Close()
		return ErrUserRevoked
	}

	key := sessionKey{user: userName, id: peer.SessionID}
	nowNs := monoNowNs()
	r.purgeExpiredClosedSessionsLocked(nowNs)
	if exp, tombstoned := r.closedSessions[key]; tombstoned && nowNs < exp {
		r.mu.Unlock()
		sealer.ClearKeys()
		opener.ClearKeys()
		_ = lnk.Close()
		return ErrSessionClosed
	}
	sess, ok := r.sessions[key]
	created := !ok
	if created {
		if len(r.sessions) >= MaxSessions || r.userSessions[userName] >= r.maxSessionsPerUser {
			r.mu.Unlock()
			sealer.ClearKeys()
			opener.ClearKeys()
			_ = lnk.Close()
			return ErrTooManySessions
		}
		uc := r.getOrCreateUserCountersLocked(userName)
		sess = newSession(r.ctx, peer.SessionID, false)
		sess.registry = r
		sess.userName = userName
		sess.userStats = uc
		sess.maxSocketsCap = r.maxSocketsPerSession
		sess.accept = r.cfg.Accept
		sess.acceptUDP = r.cfg.AcceptUDP
		sess.scanEvery = r.cfg.ScanInterval
		if sess.scanEvery == 0 {
			sess.scanEvery = defaultScanInterval
		}
		sess.pingEvery = r.cfg.PingInterval
		if sess.pingEvery == 0 {
			sess.pingEvery = defaultPingInterval
		} else if sess.pingEvery < 0 {
			sess.pingEvery = 0
		}
		sess.frozenSilence = r.cfg.FrozenSocketSilence
		if sess.frozenSilence < 0 {
			sess.frozenSilence = 0
		}
		sess.stallAckTimeout = r.cfg.StallAckTimeout
		if sess.stallAckTimeout < 0 {
			sess.stallAckTimeout = 0
		}
		if r.cfg.UDPIdleTimeout < 0 {
			sess.udpIdleTimeout = 0
		} else if r.cfg.UDPIdleTimeout > 0 {
			sess.udpIdleTimeout = r.cfg.UDPIdleTimeout
		}
		if r.cfg.MaxUploadMbps > 0 {
			sess.uploadPacer = newUploadTokenBucket(r.cfg.MaxUploadMbps)
		}
		r.sessions[key] = sess
		r.userSessions[userName]++
		r.activeUsers.Store(int64(len(r.userSessions)))
		sess.wg.Add(2)
		go sess.ackScanner()
		go sess.watchdog()
	}
	uc := r.getOrCreateUserCountersLocked(userName)
	sess.lastActivityNs.Store(monoNowNs())
	r.mu.Unlock()

	err := sess.attachLinkWithRTT(lnk, peer.LinkID, peer.Role, sealer, opener, peer.InitialRTT)
	if err != nil {
		sealer.ClearKeys()
		opener.ClearKeys()
		if created {
			shouldClose := false
			r.mu.Lock()
			if cur, exists := r.sessions[key]; exists && cur == sess && sess.LiveSocketCount() == 0 {
				delete(r.sessions, key)
				if cnt := r.userSessions[userName] - 1; cnt > 0 {
					r.userSessions[userName] = cnt
				} else {
					delete(r.userSessions, userName)
				}
				r.activeUsers.Store(int64(len(r.userSessions)))
				shouldClose = true
			}
			r.mu.Unlock()
			if shouldClose {
				_ = sess.Close()
			}
		}
		return err
	}
	uc.totalConnections.Add(1)
	return nil
}

func (r *ServerRegistry) recordClosedSessionLocked(key sessionKey, nowNs int64) {
	if r.closedSessions == nil {
		r.closedSessions = make(map[sessionKey]int64)
	}
	exp := nowNs + int64(closedSessionTombstoneTTL)
	if _, exists := r.closedSessions[key]; exists {
		r.closedSessions[key] = exp
		// Move existing key to the tail so FIFO head remains the oldest expiration.
		for i := 0; i < r.closedSessCount; i++ {
			idx := (r.closedSessHead + i) % maxClosedSessionTombstones
			if r.closedSessRing[idx] == key {
				for j := i; j < r.closedSessCount-1; j++ {
					dst := (r.closedSessHead + j) % maxClosedSessionTombstones
					src := (r.closedSessHead + j + 1) % maxClosedSessionTombstones
					r.closedSessRing[dst] = r.closedSessRing[src]
				}
				tail := (r.closedSessHead + r.closedSessCount - 1) % maxClosedSessionTombstones
				r.closedSessRing[tail] = key
				break
			}
		}
		return
	}
	if r.closedSessCount == maxClosedSessionTombstones {
		oldKey := r.closedSessRing[r.closedSessHead]
		delete(r.closedSessions, oldKey)
		r.closedSessRing[r.closedSessHead] = key
		r.closedSessHead = (r.closedSessHead + 1) % maxClosedSessionTombstones
	} else {
		tail := (r.closedSessHead + r.closedSessCount) % maxClosedSessionTombstones
		r.closedSessRing[tail] = key
		r.closedSessCount++
	}
	r.closedSessions[key] = exp
}

func (r *ServerRegistry) purgeExpiredClosedSessionsLocked(nowNs int64) {
	for r.closedSessCount > 0 {
		oldest := r.closedSessRing[r.closedSessHead]
		exp, ok := r.closedSessions[oldest]
		if ok && nowNs < exp {
			break
		}
		if ok {
			delete(r.closedSessions, oldest)
		}
		r.closedSessRing[r.closedSessHead] = sessionKey{}
		r.closedSessHead = (r.closedSessHead + 1) % maxClosedSessionTombstones
		r.closedSessCount--
	}
}

func (r *ServerRegistry) closeSessionByPeerAsync(sess *Session) {
	if sess == nil {
		return
	}
	nowNs := monoNowNs()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	key := sessionKey{user: sess.userName, id: sess.id}
	r.purgeExpiredClosedSessionsLocked(nowNs)
	r.recordClosedSessionLocked(key, nowNs)
	if cur, exists := r.sessions[key]; exists && cur == sess {
		delete(r.sessions, key)
		if cnt := r.userSessions[sess.userName] - 1; cnt > 0 {
			r.userSessions[sess.userName] = cnt
		} else {
			delete(r.userSessions, sess.userName)
		}
		r.activeUsers.Store(int64(len(r.userSessions)))
	}
	r.wg.Add(1)
	r.mu.Unlock()
	go func() {
		defer r.wg.Done()
		_ = sess.Close()
	}()
}

// SessionCount returns the number of currently active sessions in the registry.
func (r *ServerRegistry) SessionCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// StreamCount returns the total number of active streams across all sessions.
func (r *ServerRegistry) StreamCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, sess := range r.sessions {
		total += sess.StreamCount()
	}
	return total
}

func (r *ServerRegistry) reaper() {
	defer r.wg.Done()
	interval := r.idleTimeout / 4
	if r.zeroGrace > 0 && r.zeroGrace/4 < interval {
		interval = r.zeroGrace / 4
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-tick.C:
			r.reapOnce(monoNowNs())
		}
	}
}

func (r *ServerRegistry) reapOnce(nowNs int64) {
	zeroGrace := r.zeroGrace
	if zeroGrace <= 0 {
		zeroGrace = min(r.idleTimeout, 30*time.Second)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.purgeExpiredClosedSessionsLocked(nowNs)
	var expired []*Session
	for id, sess := range r.sessions {
		idle := time.Duration(nowNs - sess.lastActivityNs.Load())
		if idle >= r.idleTimeout || (sess.liveLinkCount() == 0 && idle >= zeroGrace) {
			if idle >= r.idleTimeout || !sess.cleanIdleScaledDown.Load() {
				r.recordClosedSessionLocked(id, nowNs)
			}
			delete(r.sessions, id)
			if cnt := r.userSessions[id.user] - 1; cnt > 0 {
				r.userSessions[id.user] = cnt
			} else {
				delete(r.userSessions, id.user)
			}
			r.activeUsers.Store(int64(len(r.userSessions)))
			expired = append(expired, sess)
		}
	}
	r.mu.Unlock()

	for _, sess := range expired {
		_ = sess.Close()
	}
}

// Close cancels the registry context, closes all sessions, and waits for workers to exit.
func (r *ServerRegistry) Close() error {
	r.cancel()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.wg.Wait()
		return nil
	}
	r.closed = true
	all := make([]*Session, 0, len(r.sessions))
	for _, sess := range r.sessions {
		all = append(all, sess)
	}
	r.sessions = make(map[sessionKey]*Session)
	clear(r.userSessions)
	r.activeUsers.Store(0)
	r.mu.Unlock()
	for _, sess := range all {
		_ = sess.Close()
	}
	r.wg.Wait()
	return nil
}
