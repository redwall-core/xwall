package xdrop

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"golang.org/x/crypto/hkdf"
)

// Backend names supported by XDrop.
const (
	BackendS3     = "s3"
	BackendGDrive = "gdrive"
)

// Preset names supported by XDrop.
const (
	PresetEco      = "eco"
	PresetBalanced = "balanced"
	PresetFast     = "fast"
)

// Discovery modes supported by XDrop server.
const (
	DiscoveryAuto = "auto"
	DiscoveryGet  = "get"
	DiscoveryList = "list"

	// AutoDiscoveryGetMaxUsers is the inclusive user count threshold below
	// which discovery_mode="auto" uses zero-LIST direct GET polling.
	AutoDiscoveryGetMaxUsers = 10
)

// Configuration bounds and defaults.
const (
	MinSegmentBytes = 64 << 10 // 64 KiB
	MaxSegmentBytes = 4 << 20  // 4 MiB

	MinConcurrency = 1
	MaxConcurrency = 4

	MinPollJitterPct     = 0
	MaxPollJitterPct     = 50
	DefaultPollJitterPct = 25

	MinNightUTCOffset = -12
	MaxNightUTCOffset = 14

	MinNightScale     = 1
	MaxNightScale     = 6
	DefaultNightScale = 1

	MinMaxRateMbps = 0
	MaxMaxRateMbps = 1000

	DefaultMissingSegmentTimeout = 30 * time.Second
	DefaultSessionTTL            = 120 * time.Second
	DefaultPrefix                = "xdrop"

	hkdfInfoUserTag = "xwall-xdrop-uid"
	userTagBytes    = 8 // 16 lowercase hex characters
)

// Sentinel errors returned by XDrop components.
var (
	// ErrObjectTooLarge is returned by StorageBackend.Get when an object's
	// Content-Length or streamed body exceeds maxBytes.
	ErrObjectTooLarge = errors.New("xwall xdrop: object exceeds maxBytes")
	// ErrInvalidConfig is returned when XDrop or S3 configuration fails validation.
	ErrInvalidConfig = errors.New("xwall xdrop: invalid configuration")
	// ErrInvalidFraming is returned when a downloaded object has malformed batch framing.
	ErrInvalidFraming = errors.New("xwall xdrop: invalid segment framing")
	// ErrMissingSegment is returned when the next in-order sequence object does
	// not appear within MissingSegmentTimeout.
	ErrMissingSegment = errors.New("xwall xdrop: missing segment timeout")
	// ErrPermanentStorage is wrapped on non-retryable storage errors such as
	// invalid credentials, forbidden access, revoked tokens, or missing buckets.
	ErrPermanentStorage = fmt.Errorf("%w: xwall xdrop: permanent storage error", carrier.ErrPermanent)
)

func isPermanentStorageErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, carrier.ErrPermanent) {
		return true
	}
	if errors.Is(err, ErrPermanentStorage) {
		return true
	}
	msg := err.Error()
	if strings.Contains(msg, "rateLimitExceeded") || strings.Contains(msg, "userRateLimitExceeded") {
		return false
	}
	for _, needle := range []string{
		"NoSuchBucket",
		"invalid_grant",
		"InvalidAccessKeyId",
		"SignatureDoesNotMatch",
		"AccountProblem",
		"status 401",
		"status 403",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// ObjectMeta describes a single object returned by StorageBackend.List.
type ObjectMeta struct {
	Key     string
	Size    int64
	ModTime time.Time
}

// StorageBackend abstracts an S3-compatible object storage service.
type StorageBackend interface {
	Put(ctx context.Context, key string, body []byte) error
	// Get returns (body, size, found, err). If Content-Length > maxBytes,
	// it MUST NOT download the body and returns (nil, size, true, ErrObjectTooLarge).
	Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error)
	List(ctx context.Context, prefix string, maxKeys int) ([]ObjectMeta, error)
	DeleteBatch(ctx context.Context, keys []string) error
	Close() error
}

// BackendConfig selects and parameterizes a StorageBackend ("s3" or "gdrive").
type BackendConfig struct {
	Backend string
	S3      S3Config
	GDrive  GDriveConfig
}

// NewBackend constructs a StorageBackend for cfg.Backend ("s3" default, or "gdrive").
func NewBackend(cfg BackendConfig) (StorageBackend, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "", BackendS3:
		return NewS3Backend(cfg.S3)
	case BackendGDrive:
		return NewGDriveBackend(cfg.GDrive)
	default:
		return nil, fmt.Errorf("%w: unsupported backend %q (want s3 or gdrive)", ErrInvalidConfig, cfg.Backend)
	}
}

// Config configures XDrop timing, polling, discovery, night mode, and limits.
// It is shared between ClientTransport and ServerListener.
type Config struct {
	Preset string
	Prefix string

	SegmentBytes          int
	SendInterval          time.Duration
	ActivePoll            time.Duration
	WakeMaxPoll           time.Duration
	SleepPoll             time.Duration
	SleepAfter            time.Duration
	Concurrency           int
	MissingSegmentTimeout time.Duration
	SessionTTL            time.Duration

	NightHours     string
	NightUTCOffset int
	NightScale     int

	PollJitterPct int
	NoPollJitter  bool

	DiscoveryMode string

	// MaxRateMbps optionally caps outgoing Put throughput in megabits per second
	// (0..1000; 0 = unlimited).
	MaxRateMbps int

	// Clock optionally overrides time.Now for deterministic tests.
	Clock func() time.Time
}

type presetParams struct {
	segmentBytes int
	sendInterval time.Duration
	activePoll   time.Duration
	wakeMaxPoll  time.Duration
	sleepPoll    time.Duration
	sleepAfter   time.Duration
	concurrency  int
}

func presetFor(name string) (presetParams, bool) {
	switch name {
	case PresetEco:
		return presetParams{
			segmentBytes: 1 << 20, // 1 MiB
			sendInterval: 300 * time.Millisecond,
			activePoll:   300 * time.Millisecond,
			wakeMaxPoll:  3500 * time.Millisecond,
			sleepPoll:    15 * time.Second,
			sleepAfter:   30 * time.Second,
			concurrency:  1,
		}, true
	case "", PresetBalanced:
		return presetParams{
			segmentBytes: 512 << 10, // 512 KiB
			sendInterval: 150 * time.Millisecond,
			activePoll:   200 * time.Millisecond,
			wakeMaxPoll:  2500 * time.Millisecond,
			sleepPoll:    10 * time.Second,
			sleepAfter:   45 * time.Second,
			concurrency:  2,
		}, true
	case PresetFast:
		return presetParams{
			segmentBytes: 256 << 10, // 256 KiB
			sendInterval: 80 * time.Millisecond,
			activePoll:   100 * time.Millisecond,
			wakeMaxPoll:  1500 * time.Millisecond,
			sleepPoll:    5 * time.Second,
			sleepAfter:   60 * time.Second,
			concurrency:  2,
		}, true
	default:
		return presetParams{}, false
	}
}

// normalizedConfig holds validated, defaulted Config values plus parsed night window.
type normalizedConfig struct {
	Config
	nightEnabled  bool
	nightStartMin int
	nightEndMin   int
}

// NormalizeAndValidate applies preset defaults and validates all Config fields.
func (c Config) NormalizeAndValidate() (Config, error) {
	nc, err := c.normalize()
	if err != nil {
		return Config{}, err
	}
	return nc.Config, nil
}

func isValidPrefixByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '/' || b == '-'
}

func (c Config) normalize() (normalizedConfig, error) {
	p, ok := presetFor(c.Preset)
	if !ok {
		return normalizedConfig{}, fmt.Errorf("%w: unknown preset %q (want eco, balanced, or fast)", ErrInvalidConfig, c.Preset)
	}
	if c.Preset == "" {
		c.Preset = PresetBalanced
	}

	c.Prefix = strings.Trim(strings.TrimSpace(c.Prefix), "/")
	if c.Prefix == "" {
		c.Prefix = DefaultPrefix
	}
	if strings.Contains(c.Prefix, "..") || strings.Contains(c.Prefix, "//") {
		return normalizedConfig{}, fmt.Errorf("%w: invalid prefix %q", ErrInvalidConfig, c.Prefix)
	}
	for i := 0; i < len(c.Prefix); i++ {
		if !isValidPrefixByte(c.Prefix[i]) {
			return normalizedConfig{}, fmt.Errorf("%w: invalid prefix %q", ErrInvalidConfig, c.Prefix)
		}
	}

	if c.SegmentBytes == 0 {
		c.SegmentBytes = p.segmentBytes
	}
	if c.SegmentBytes < MinSegmentBytes || c.SegmentBytes > MaxSegmentBytes {
		return normalizedConfig{}, fmt.Errorf("%w: segment_bytes %d out of range [%d, %d]", ErrInvalidConfig, c.SegmentBytes, MinSegmentBytes, MaxSegmentBytes)
	}

	if c.SendInterval == 0 {
		c.SendInterval = p.sendInterval
	}
	if c.SendInterval < 0 {
		return normalizedConfig{}, fmt.Errorf("%w: send_interval must be positive", ErrInvalidConfig)
	}

	if c.ActivePoll == 0 {
		c.ActivePoll = p.activePoll
	}
	if c.ActivePoll < 0 {
		return normalizedConfig{}, fmt.Errorf("%w: active_poll must be positive", ErrInvalidConfig)
	}

	if c.WakeMaxPoll == 0 {
		c.WakeMaxPoll = p.wakeMaxPoll
	}
	if c.WakeMaxPoll < c.ActivePoll {
		return normalizedConfig{}, fmt.Errorf("%w: wake_max_poll (%s) must be >= active_poll (%s)", ErrInvalidConfig, c.WakeMaxPoll, c.ActivePoll)
	}

	if c.SleepPoll == 0 {
		c.SleepPoll = p.sleepPoll
	}
	if c.SleepPoll < c.ActivePoll {
		return normalizedConfig{}, fmt.Errorf("%w: sleep_poll (%s) must be >= active_poll (%s)", ErrInvalidConfig, c.SleepPoll, c.ActivePoll)
	}

	if c.SleepAfter == 0 {
		c.SleepAfter = p.sleepAfter
	}
	if c.SleepAfter < 0 {
		return normalizedConfig{}, fmt.Errorf("%w: sleep_after must be positive", ErrInvalidConfig)
	}

	if c.Concurrency == 0 {
		c.Concurrency = p.concurrency
	}
	if c.Concurrency < MinConcurrency || c.Concurrency > MaxConcurrency {
		return normalizedConfig{}, fmt.Errorf("%w: concurrency %d out of range [%d, %d]", ErrInvalidConfig, c.Concurrency, MinConcurrency, MaxConcurrency)
	}

	if c.MissingSegmentTimeout == 0 {
		c.MissingSegmentTimeout = DefaultMissingSegmentTimeout
	}
	if c.MissingSegmentTimeout < 0 {
		return normalizedConfig{}, fmt.Errorf("%w: missing_segment_timeout must be positive", ErrInvalidConfig)
	}

	if c.SessionTTL == 0 {
		c.SessionTTL = DefaultSessionTTL
	}
	if c.SessionTTL < 0 {
		return normalizedConfig{}, fmt.Errorf("%w: session_ttl must be positive", ErrInvalidConfig)
	}

	if c.NightUTCOffset < MinNightUTCOffset || c.NightUTCOffset > MaxNightUTCOffset {
		return normalizedConfig{}, fmt.Errorf("%w: night_utc_offset %d out of range [%d, %d]", ErrInvalidConfig, c.NightUTCOffset, MinNightUTCOffset, MaxNightUTCOffset)
	}
	if c.NightScale == 0 {
		c.NightScale = DefaultNightScale
	}
	if c.NightScale < MinNightScale || c.NightScale > MaxNightScale {
		return normalizedConfig{}, fmt.Errorf("%w: night_scale %d out of range [%d, %d]", ErrInvalidConfig, c.NightScale, MinNightScale, MaxNightScale)
	}

	nightStart, nightEnd, nightEnabled, err := parseNightHours(c.NightHours)
	if err != nil {
		return normalizedConfig{}, err
	}

	if c.NoPollJitter {
		c.PollJitterPct = 0
	} else if c.PollJitterPct == 0 {
		c.PollJitterPct = DefaultPollJitterPct
	}
	if c.PollJitterPct < MinPollJitterPct || c.PollJitterPct > MaxPollJitterPct {
		return normalizedConfig{}, fmt.Errorf("%w: poll_jitter_pct %d out of range [%d, %d]", ErrInvalidConfig, c.PollJitterPct, MinPollJitterPct, MaxPollJitterPct)
	}

	if c.DiscoveryMode == "" {
		c.DiscoveryMode = DiscoveryAuto
	}
	switch c.DiscoveryMode {
	case DiscoveryAuto, DiscoveryGet, DiscoveryList:
	default:
		return normalizedConfig{}, fmt.Errorf("%w: unknown discovery_mode %q (want auto, get, or list)", ErrInvalidConfig, c.DiscoveryMode)
	}

	if c.MaxRateMbps < MinMaxRateMbps || c.MaxRateMbps > MaxMaxRateMbps {
		return normalizedConfig{}, fmt.Errorf("%w: max_rate_mbps %d out of range [%d, %d]", ErrInvalidConfig, c.MaxRateMbps, MinMaxRateMbps, MaxMaxRateMbps)
	}

	if c.Clock == nil {
		c.Clock = time.Now
	}

	return normalizedConfig{
		Config:        c,
		nightEnabled:  nightEnabled && c.NightScale > 1,
		nightStartMin: nightStart,
		nightEndMin:   nightEnd,
	}, nil
}

// ResolveDiscoveryMode returns DiscoveryGet or DiscoveryList for the given
// configured mode and active server user count.
func ResolveDiscoveryMode(mode string, userCount int) string {
	switch mode {
	case DiscoveryGet:
		return DiscoveryGet
	case DiscoveryList:
		return DiscoveryList
	default:
		if userCount <= AutoDiscoveryGetMaxUsers {
			return DiscoveryGet
		}
		return DiscoveryList
	}
}

// DeriveUserTag deterministically derives a 16-character lowercase hex
// anonymous user tag from a user's PSK using HKDF-SHA384(psk, info="xwall-xdrop-uid")[:8].
func DeriveUserTag(psk []byte) string {
	r := hkdf.New(sha512.New384, psk, nil, []byte(hkdfInfoUserTag))
	var tag [userTagBytes]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		// HKDF-SHA384 over 8 bytes cannot fail unless the hash is broken.
		panic(fmt.Sprintf("xdrop DeriveUserTag: %v", err))
	}
	return hex.EncodeToString(tag[:])
}

// parseNightHours parses "HH:MM-HH:MM" into start and end minutes since midnight.
// Empty string disables night mode.
func parseNightHours(spec string) (startMin, endMin int, enabled bool, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, false, nil
	}
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return 0, 0, false, fmt.Errorf("%w: night_hours %q must be HH:MM-HH:MM", ErrInvalidConfig, spec)
	}
	startMin, err = parseHHMM(parts[0])
	if err != nil {
		return 0, 0, false, fmt.Errorf("%w: night_hours start %q: %w", ErrInvalidConfig, parts[0], err)
	}
	endMin, err = parseHHMM(parts[1])
	if err != nil {
		return 0, 0, false, fmt.Errorf("%w: night_hours end %q: %w", ErrInvalidConfig, parts[1], err)
	}
	if startMin == endMin {
		return 0, 0, false, fmt.Errorf("%w: night_hours %q start and end must differ", ErrInvalidConfig, spec)
	}
	return startMin, endMin, true, nil
}

func parseHHMM(s string) (int, error) {
	s = strings.TrimSpace(s)
	if len(s) != 5 || s[2] != ':' {
		return 0, errors.New("expected HH:MM")
	}
	h, err := strconv.Atoi(s[:2])
	if err != nil || h < 0 || h > 23 {
		return 0, errors.New("hour out of range 00..23")
	}
	m, err := strconv.Atoi(s[3:])
	if err != nil || m < 0 || m > 59 {
		return 0, errors.New("minute out of range 00..59")
	}
	return h*60 + m, nil
}

// isNightTime reports whether now (shifted by utcOffset hours) falls inside the
// half-open [startMin, endMin) interval, supporting midnight wrap when startMin > endMin.
func isNightTime(now time.Time, startMin, endMin, utcOffset int) bool {
	if startMin == endMin {
		return false
	}
	local := now.UTC().Add(time.Duration(utcOffset) * time.Hour)
	curMin := local.Hour()*60 + local.Minute()
	if startMin < endMin {
		return curMin >= startMin && curMin < endMin
	}
	return curMin >= startMin || curMin < endMin
}

// sleepBaseInterval returns the unjittered Sleep-phase poll interval, applying
// night_scale when night mode is active at now.
func (nc *normalizedConfig) sleepBaseInterval(now time.Time) time.Duration {
	base := nc.SleepPoll
	if nc.nightEnabled && isNightTime(now, nc.nightStartMin, nc.nightEndMin, nc.NightUTCOffset) {
		base *= time.Duration(nc.NightScale)
	}
	return base
}

// applyPollJitter returns a uniformly distributed duration in
// [base*(1-pct/100), base*(1+pct/100)] using crypto/rand, clamped to >= minFloor.
func applyPollJitter(base time.Duration, pct int, minFloor time.Duration) time.Duration {
	if base <= 0 {
		if minFloor > 0 {
			return minFloor
		}
		return 0
	}
	if pct <= 0 {
		if base < minFloor {
			return minFloor
		}
		return base
	}
	if pct > MaxPollJitterPct {
		pct = MaxPollJitterPct
	}

	delta := (base * time.Duration(pct)) / 100
	if delta <= 0 {
		if base < minFloor {
			return minFloor
		}
		return base
	}

	// Uniform integer in [0, 2*delta] using 64-bit crypto/rand.
	span := uint64(delta)*2 + 1 // #nosec G115 -- delta > 0
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		if base < minFloor {
			return minFloor
		}
		return base
	}
	offset := int64(binary.BigEndian.Uint64(b[:]) % span) // #nosec G115 -- span fits in int64
	out := base - delta + time.Duration(offset)
	if out < minFloor {
		return minFloor
	}
	return out
}

func randomDurationUpTo(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return time.Duration(binary.BigEndian.Uint64(b[:]) % (uint64(maxDur) + 1)) // #nosec G115 -- maxDur > 0
}
