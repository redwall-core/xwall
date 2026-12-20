package config

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/carrier/xmine"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

// Default configuration values applied when optional fields are omitted.
const (
	// DefaultPoolSize is the default logical carrier link pool size per direction.
	DefaultPoolSize = 2
	// DefaultXMinePoolSize is the default link pool size for XMINE (1 gaming socket).
	DefaultXMinePoolSize = 1
	// DefaultXMineProtocolVersion is the default Minecraft Java Edition protocol version (26.3).
	DefaultXMineProtocolVersion = 777
	// MinXMineProtocolVersion is the minimum supported Minecraft Java protocol version (1.20.5).
	MinXMineProtocolVersion = 766
	// MaxXMineProtocolVersion is the upper bound for Minecraft Java protocol version values.
	MaxXMineProtocolVersion = 100000
	// MinXMineUploadMbps is the minimum non-zero upload rate cap in Mbps.
	MinXMineUploadMbps = 0.5
	// MaxXMineUploadMbps is the maximum upload rate cap in Mbps.
	MaxXMineUploadMbps = 1000.0
	// MaxPoolSize is the maximum allowed physical carrier link pool size per direction.
	MaxPoolSize = 16
	// DefaultH2Streams is the default number of concurrent HTTP/2 streams on one TLS connection.
	DefaultH2Streams = 1
	// MaxH2Streams is the maximum number of concurrent HTTP/2 streams on one TLS connection.
	MaxH2Streams = 4
	// DefaultH2Mode is the default HTTP/2 carrier framing mode.
	DefaultH2Mode = "stream"
	// DefaultMaxEachPostBytes is the default max_each_post_bytes for packet-up mode (256 KiB).
	DefaultMaxEachPostBytes = 256 << 10
	// MinMaxEachPostBytes is the minimum allowed max_each_post_bytes (64 KiB).
	MinMaxEachPostBytes = 64 << 10
	// MaxMaxEachPostBytes is the maximum allowed max_each_post_bytes (4 MiB).
	MaxMaxEachPostBytes = 4 << 20
	// DefaultPacketUpConcurrency is the default concurrent POST count for packet-up mode.
	DefaultPacketUpConcurrency = 2
	// MaxPacketUpConcurrency is the maximum concurrent POST count for packet-up mode.
	MaxPacketUpConcurrency = 4
	// DefaultFingerprint is the default uTLS client fingerprint profile.
	DefaultFingerprint = "chrome"
	// DefaultCipher is the default E2E data-phase AEAD cipher suite name.
	DefaultCipher = "aes-256-gcm"
	// DefaultServerTransport is the default server-side carrier transport mode.
	DefaultServerTransport = "h2c"
	// DefaultClientTransport is the default client-side carrier transport mode.
	DefaultClientTransport = "h2"
	// DefaultSessionIdleTimeoutSec is the default server session idle timeout.
	DefaultSessionIdleTimeoutSec = 300
	// DefaultMaxMemoryMB is the default global server ring-buffer memory budget (MB).
	DefaultMaxMemoryMB = 256
	// DefaultIdlePoolTimeout is the default client idle pool scale-down threshold.
	DefaultIdlePoolTimeout = 120 * time.Second
	// DefaultSocks5Listen is the default local client proxy bind address.
	DefaultSocks5Listen = "127.0.0.1:10808"
	// MaxUsers is the maximum number of named users permitted in server config
	// and via the Control API.
	MaxUsers = crypto.MaxUsers
	// MinAPITokenLen is the minimum length of api_token in ASCII characters.
	MinAPITokenLen = 32
	// MaxAPITokenLen is the maximum length of api_token in ASCII characters.
	MaxAPITokenLen = 256
	// minPathLen is the minimum allowed length of a secret carrier HTTP path.
	minPathLen = 2
	// maxPathLen is the maximum allowed length of a secret carrier HTTP path.
	maxPathLen = 128
)

// ErrInvalidConfig indicates a malformed or incomplete server/client config.
var ErrInvalidConfig = errors.New("xwall config: invalid configuration")

// XDropConfig defines the JSON configuration for the XDrop cloud object-storage
// carrier (pure-Go S3 SigV4 backend, 3-phase adaptive polling, night mode).
type XDropConfig struct {
	// Backend selects the cloud storage backend ("s3" default, or "gdrive").
	Backend string `json:"backend,omitempty"`
	// Endpoint is the S3 HTTPS endpoint URL (e.g. "https://storage.yandexcloud.net").
	Endpoint string `json:"endpoint,omitempty"`
	// Region is the S3 signing region (e.g. "ru-central1").
	Region string `json:"region,omitempty"`
	// Bucket is the target S3 bucket name.
	Bucket string `json:"bucket,omitempty"`
	// Prefix is the object key namespace prefix (e.g. "sync"; default "xdrop").
	Prefix string `json:"prefix,omitempty"`
	// AccessKey is the S3 access key ID.
	AccessKey string `json:"access_key,omitempty"`
	// SecretKey is the S3 secret access key.
	SecretKey string `json:"secret_key,omitempty"`
	// SessionToken is an optional temporary STS session token.
	SessionToken string `json:"session_token,omitempty"`
	// PathStyle forces path-style URLs (https://endpoint/bucket/key) instead of
	// virtual-hosted URLs (https://bucket.endpoint/key).
	PathStyle bool `json:"path_style,omitempty"`

	// FolderID is the target Google Drive folder ID when Backend == "gdrive".
	FolderID string `json:"folder_id,omitempty"`
	// ClientID is the Google OAuth2 client ID when Backend == "gdrive".
	ClientID string `json:"client_id,omitempty"`
	// ClientSecret is the Google OAuth2 client secret when Backend == "gdrive".
	ClientSecret string `json:"client_secret,omitempty"`
	// RefreshToken is the Google OAuth2 refresh token when Backend == "gdrive".
	RefreshToken string `json:"refresh_token,omitempty"`
	// TokenURL optionally overrides the OAuth2 token endpoint (default Google OAuth2).
	TokenURL string `json:"token_url,omitempty"`
	// APIBaseURL optionally overrides the Google Drive API v3 base URL.
	APIBaseURL string `json:"api_base_url,omitempty"`
	// FrontingAddr optionally overrides the TCP dial IP/host for domain fronting
	// while keeping TLS SNI and HTTP Host set to the endpoint/bucket host.
	FrontingAddr string `json:"fronting_addr,omitempty"`
	// FrontingPort optionally overrides the TCP dial port for domain fronting (0..65535).
	FrontingPort int `json:"fronting_port,omitempty"`
	// Fingerprint selects the uTLS browser fingerprint ("chrome", "firefox",
	// "safari", or "randomized"; default "chrome").
	Fingerprint string `json:"fingerprint,omitempty"`
	// TLSCertSHA256 optionally pins the S3 or Google Drive API endpoint leaf or SPKI SHA-256 (64 hex chars).
	TLSCertSHA256 string `json:"tls_cert_sha256,omitempty"`
	// TokenTLSCertSHA256 optionally pins the Google Drive OAuth2 token_url endpoint leaf or SPKI SHA-256
	// (64 hex chars, valid only when Backend == "gdrive"; omitted inherits TLSCertSHA256).
	TokenTLSCertSHA256 string `json:"token_tls_cert_sha256,omitempty"`
	// BindAddr optionally binds outbound S3 sockets to a local IP address.
	BindAddr string `json:"bind_addr,omitempty"`

	// Preset selects timing defaults: "eco", "balanced" (default), or "fast".
	Preset string `json:"preset,omitempty"`
	// SegmentBytes overrides max object segment size (65536..4194304).
	SegmentBytes int `json:"segment_bytes,omitempty"`
	// SendIntervalMs overrides the outbound batch coalescing interval in ms.
	SendIntervalMs int `json:"send_interval_ms,omitempty"`
	// ActivePollMs overrides the Active-phase GET poll interval in ms.
	ActivePollMs int `json:"active_poll_ms,omitempty"`
	// WakeMaxPollMs overrides the Wake-phase maximum backoff poll interval in ms.
	WakeMaxPollMs int `json:"wake_max_poll_ms,omitempty"`
	// SleepPollMs overrides the Sleep-phase discovery poll interval in ms.
	SleepPollMs int `json:"sleep_poll_ms,omitempty"`
	// SleepAfterSec overrides the idle threshold in seconds before sleeping.
	SleepAfterSec int `json:"sleep_after_sec,omitempty"`
	// Concurrency overrides parallel in-order prefetch workers (1..4).
	Concurrency int `json:"concurrency,omitempty"`
	// MissingSegmentTimeoutMs overrides gap timeout in ms (default 30000).
	MissingSegmentTimeoutMs int `json:"missing_segment_timeout_ms,omitempty"`
	// SessionTTLSec overrides server-side idle link TTL in seconds (default 120).
	SessionTTLSec int `json:"session_ttl_sec,omitempty"`

	// NightHours sets the Sleep-phase night window in "HH:MM-HH:MM" format
	// (e.g. "23:00-07:00"; supports midnight wrap).
	NightHours string `json:"night_hours,omitempty"`
	// NightUTCOffset sets the UTC hour offset for NightHours (-12..+14; default 0).
	NightUTCOffset int `json:"night_utc_offset,omitempty"`
	// NightScale multiplies SleepPoll during NightHours (1..6; default 1 = off).
	NightScale int `json:"night_scale,omitempty"`

	// PollJitterPct sets symmetric percentage poll jitter (0..50; omitted = 25).
	PollJitterPct *int `json:"poll_jitter_pct,omitempty"`
	// DiscoveryMode selects "auto" (default), "get", or "list".
	DiscoveryMode string `json:"discovery_mode,omitempty"`
	// MaxRateMbps optionally caps outgoing Put throughput in Mbps (0..1000; 0 = unlimited).
	MaxRateMbps int `json:"max_rate_mbps,omitempty"`
}

// ToXDropConfig converts XDropConfig timing/polling fields into xdrop.Config.
func (x *XDropConfig) ToXDropConfig() xdrop.Config {
	cfg := xdrop.Config{
		Preset:                x.Preset,
		Prefix:                x.Prefix,
		SegmentBytes:          x.SegmentBytes,
		SendInterval:          time.Duration(x.SendIntervalMs) * time.Millisecond,
		ActivePoll:            time.Duration(x.ActivePollMs) * time.Millisecond,
		WakeMaxPoll:           time.Duration(x.WakeMaxPollMs) * time.Millisecond,
		SleepPoll:             time.Duration(x.SleepPollMs) * time.Millisecond,
		SleepAfter:            time.Duration(x.SleepAfterSec) * time.Second,
		Concurrency:           x.Concurrency,
		MissingSegmentTimeout: time.Duration(x.MissingSegmentTimeoutMs) * time.Millisecond,
		SessionTTL:            time.Duration(x.SessionTTLSec) * time.Second,
		NightHours:            x.NightHours,
		NightUTCOffset:        x.NightUTCOffset,
		NightScale:            x.NightScale,
		DiscoveryMode:         x.DiscoveryMode,
		MaxRateMbps:           x.MaxRateMbps,
	}
	if x.PollJitterPct != nil {
		cfg.PollJitterPct = *x.PollJitterPct
		if *x.PollJitterPct == 0 {
			cfg.NoPollJitter = true
		}
	}
	return cfg
}

// ToS3Config converts XDropConfig storage/TLS fields into xdrop.S3Config.
func (x *XDropConfig) ToS3Config() xdrop.S3Config {
	return xdrop.S3Config{
		Endpoint:      x.Endpoint,
		Region:        x.Region,
		Bucket:        x.Bucket,
		Prefix:        x.Prefix,
		AccessKey:     x.AccessKey,
		SecretKey:     x.SecretKey,
		SessionToken:  x.SessionToken,
		PathStyle:     x.PathStyle,
		FrontingAddr:  x.FrontingAddr,
		FrontingPort:  x.FrontingPort,
		Fingerprint:   x.Fingerprint,
		TLSCertSHA256: x.TLSCertSHA256,
		BindAddr:      x.BindAddr,
	}
}

// ToGDriveConfig converts XDropConfig Google Drive/TLS fields into xdrop.GDriveConfig.
func (x *XDropConfig) ToGDriveConfig() xdrop.GDriveConfig {
	return xdrop.GDriveConfig{
		FolderID:           x.FolderID,
		ClientID:           x.ClientID,
		ClientSecret:       x.ClientSecret,
		RefreshToken:       x.RefreshToken,
		TokenURL:           x.TokenURL,
		APIBaseURL:         x.APIBaseURL,
		FrontingAddr:       x.FrontingAddr,
		FrontingPort:       x.FrontingPort,
		Fingerprint:        x.Fingerprint,
		TLSCertSHA256:      x.TLSCertSHA256,
		TokenTLSCertSHA256: x.TokenTLSCertSHA256,
		BindAddr:           x.BindAddr,
	}
}

// ToBackendConfig converts XDropConfig into a backend-agnostic xdrop.BackendConfig.
func (x *XDropConfig) ToBackendConfig() xdrop.BackendConfig {
	return xdrop.BackendConfig{
		Backend: x.Backend,
		S3:      x.ToS3Config(),
		GDrive:  x.ToGDriveConfig(),
	}
}

// Validate validates and normalizes all fields of XDropConfig.
func (x *XDropConfig) Validate() error {
	if x == nil {
		return fmt.Errorf("%w: xdrop block is required when transport is \"xdrop\"", ErrInvalidConfig)
	}
	if x.Backend == "" {
		x.Backend = xdrop.BackendS3
	}
	switch x.Backend {
	case xdrop.BackendS3:
		ep := strings.TrimSpace(x.Endpoint)
		if ep == "" {
			return fmt.Errorf("%w: xdrop.endpoint is required", ErrInvalidConfig)
		}
		u, err := url.Parse(ep)
		if err != nil || strings.ToLower(u.Scheme) != "https" || u.Host == "" {
			return fmt.Errorf("%w: xdrop.endpoint %q must be a valid https:// URL", ErrInvalidConfig, x.Endpoint)
		}
		x.Endpoint = ep
		if strings.TrimSpace(x.Region) == "" {
			return fmt.Errorf("%w: xdrop.region is required", ErrInvalidConfig)
		}
		if strings.TrimSpace(x.Bucket) == "" || strings.ContainsAny(x.Bucket, "/\\ \t\r\n") {
			return fmt.Errorf("%w: invalid xdrop.bucket %q", ErrInvalidConfig, x.Bucket)
		}
		if strings.TrimSpace(x.AccessKey) == "" || strings.TrimSpace(x.SecretKey) == "" {
			return fmt.Errorf("%w: xdrop.access_key and xdrop.secret_key are required", ErrInvalidConfig)
		}
	case xdrop.BackendGDrive:
		if strings.TrimSpace(x.FolderID) == "" {
			return fmt.Errorf("%w: xdrop.folder_id is required when backend is \"gdrive\"", ErrInvalidConfig)
		}
		if strings.TrimSpace(x.ClientID) == "" || strings.TrimSpace(x.ClientSecret) == "" || strings.TrimSpace(x.RefreshToken) == "" {
			return fmt.Errorf("%w: xdrop.client_id, xdrop.client_secret, and xdrop.refresh_token are required when backend is \"gdrive\"", ErrInvalidConfig)
		}
		for _, pair := range []struct {
			name string
			val  *string
		}{
			{"token_url", &x.TokenURL},
			{"api_base_url", &x.APIBaseURL},
		} {
			if raw := strings.TrimSpace(*pair.val); raw != "" {
				u, err := url.Parse(raw)
				if err != nil || strings.ToLower(u.Scheme) != "https" || u.Host == "" {
					return fmt.Errorf("%w: xdrop.%s %q must be a valid https:// URL", ErrInvalidConfig, pair.name, raw)
				}
				*pair.val = raw
			}
		}
	default:
		return fmt.Errorf("%w: unsupported xdrop.backend %q (want \"s3\" or \"gdrive\")", ErrInvalidConfig, x.Backend)
	}
	if x.FrontingPort < 0 || x.FrontingPort > 65535 {
		return fmt.Errorf("%w: xdrop.fronting_port %d out of range [0, 65535]", ErrInvalidConfig, x.FrontingPort)
	}
	if x.Fingerprint == "" {
		x.Fingerprint = DefaultFingerprint
	}
	switch x.Fingerprint {
	case "chrome", "firefox", "safari", "randomized":
	default:
		return fmt.Errorf("%w: invalid xdrop.fingerprint %q, want chrome, firefox, safari, or randomized", ErrInvalidConfig, x.Fingerprint)
	}
	if x.TLSCertSHA256 != "" {
		pin := strings.ToLower(strings.TrimSpace(x.TLSCertSHA256))
		decoded, herr := hex.DecodeString(pin)
		if herr != nil || len(decoded) != 32 {
			return fmt.Errorf("%w: xdrop.tls_cert_sha256 must be 64 hex characters", ErrInvalidConfig)
		}
		x.TLSCertSHA256 = pin
	}
	if x.TokenTLSCertSHA256 != "" {
		if x.Backend != xdrop.BackendGDrive {
			return fmt.Errorf("%w: xdrop.token_tls_cert_sha256 requires backend \"gdrive\"", ErrInvalidConfig)
		}
		pin := strings.ToLower(strings.TrimSpace(x.TokenTLSCertSHA256))
		decoded, herr := hex.DecodeString(pin)
		if herr != nil || len(decoded) != 32 {
			return fmt.Errorf("%w: xdrop.token_tls_cert_sha256 must be 64 hex characters", ErrInvalidConfig)
		}
		x.TokenTLSCertSHA256 = pin
	}
	if x.BindAddr != "" {
		if net.ParseIP(x.BindAddr) == nil {
			return fmt.Errorf("%w: invalid xdrop.bind_addr %q", ErrInvalidConfig, x.BindAddr)
		}
	}
	if x.SendIntervalMs < 0 || x.ActivePollMs < 0 || x.WakeMaxPollMs < 0 || x.SleepPollMs < 0 ||
		x.SleepAfterSec < 0 || x.MissingSegmentTimeoutMs < 0 || x.SessionTTLSec < 0 {
		return fmt.Errorf("%w: xdrop timing parameters must be non-negative", ErrInvalidConfig)
	}
	if _, verr := x.ToXDropConfig().NormalizeAndValidate(); verr != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, verr)
	}
	return nil
}

// XMineServerConfig defines the JSON configuration for the XMINE Minecraft Java
// Edition TCP masquerade server carrier (transport: "xmine").
type XMineServerConfig struct {
	ProtocolVersion    int     `json:"protocol_version,omitempty"`
	VersionName        string  `json:"version_name,omitempty"`
	MOTD               string  `json:"motd,omitempty"`
	MaxPlayers         *int    `json:"max_players,omitempty"`
	FakeOnlinePlayers  bool    `json:"fake_online_players,omitempty"`
	EnforcesSecureChat *bool   `json:"enforces_secure_chat,omitempty"`
	FaviconPath        string  `json:"favicon_path,omitempty"`
	KickMessage        string  `json:"kick_message,omitempty"`
	FallbackAddr       string  `json:"fallback_addr,omitempty"`
	MaxUploadMbps      float64 `json:"max_upload_mbps,omitempty"`
	ProxyProtocol      bool    `json:"proxy_protocol,omitempty"`

	explicitZeroProtocol bool
}

// EffectiveMaxPlayers returns the configured max_players value, or
// xmine.DefaultMaxPlayers (20) when omitted. An explicit 0 is preserved.
func (x *XMineServerConfig) EffectiveMaxPlayers() int {
	if x == nil || x.MaxPlayers == nil {
		return xmine.DefaultMaxPlayers
	}
	return *x.MaxPlayers
}

// EffectiveEnforcesSecureChat returns the configured enforces_secure_chat
// value, or true when omitted (matching vanilla online-mode servers).
func (x *XMineServerConfig) EffectiveEnforcesSecureChat() bool {
	if x == nil || x.EnforcesSecureChat == nil {
		return true
	}
	return *x.EnforcesSecureChat
}

// UnmarshalJSON decodes XMineServerConfig while recording whether
// protocol_version was explicitly set to 0 so Validate rejects it.
func (x *XMineServerConfig) UnmarshalJSON(data []byte) error {
	type alias XMineServerConfig
	var raw struct {
		*alias
		RawProto *int `json:"protocol_version"`
	}
	raw.alias = (*alias)(x)
	if err := decodeStrictJSON(data, &raw); err != nil {
		return err
	}
	if raw.RawProto != nil {
		if *raw.RawProto == 0 {
			x.explicitZeroProtocol = true
		}
		x.ProtocolVersion = *raw.RawProto
	}
	return nil
}

// Validate applies defaults and validates all fields of XMineServerConfig.
func (x *XMineServerConfig) Validate() error {
	if x.explicitZeroProtocol {
		return fmt.Errorf("%w: xmine.protocol_version 0 must be in [%d, %d]", ErrInvalidConfig, MinXMineProtocolVersion, MaxXMineProtocolVersion)
	}
	if x.ProtocolVersion == 0 {
		x.ProtocolVersion = DefaultXMineProtocolVersion
	} else if x.ProtocolVersion < MinXMineProtocolVersion || x.ProtocolVersion > MaxXMineProtocolVersion {
		return fmt.Errorf("%w: xmine.protocol_version %d must be in [%d, %d]", ErrInvalidConfig, x.ProtocolVersion, MinXMineProtocolVersion, MaxXMineProtocolVersion)
	}
	if x.VersionName == "" {
		x.VersionName = xmine.DefaultVersionName
	} else if len(x.VersionName) > 64 || !utf8.ValidString(x.VersionName) || containsControlChars(x.VersionName) {
		return fmt.Errorf("%w: invalid xmine.version_name %q", ErrInvalidConfig, x.VersionName)
	}
	if x.MOTD == "" {
		x.MOTD = xmine.DefaultMOTD
	} else if len(x.MOTD) > 512 || !utf8.ValidString(x.MOTD) || containsControlCharsExceptLF(x.MOTD) {
		return fmt.Errorf("%w: invalid xmine.motd", ErrInvalidConfig)
	}
	if x.MaxPlayers == nil {
		def := xmine.DefaultMaxPlayers
		x.MaxPlayers = &def
	} else if *x.MaxPlayers < 0 || *x.MaxPlayers > 100000 {
		return fmt.Errorf("%w: xmine.max_players %d must be in [0, 100000]", ErrInvalidConfig, *x.MaxPlayers)
	}
	if x.KickMessage == "" {
		x.KickMessage = xmine.DefaultKickMessage
	} else if !utf8.ValidString(x.KickMessage) || !json.Valid([]byte(x.KickMessage)) {
		return fmt.Errorf("%w: xmine.kick_message must be valid UTF-8 JSON", ErrInvalidConfig)
	}
	if x.FallbackAddr != "" {
		if err := validateHostPort("xmine.fallback_addr", x.FallbackAddr, true); err != nil {
			return err
		}
	}
	if err := validateXMineUploadMbps("xmine.max_upload_mbps", x.MaxUploadMbps); err != nil {
		return err
	}
	return nil
}

// XMineClientConfig defines the JSON configuration for the XMINE Minecraft Java
// Edition TCP masquerade client carrier (transport: "xmine").
type XMineClientConfig struct {
	ProtocolVersion int     `json:"protocol_version,omitempty"`
	ServerAddress   string  `json:"server_address,omitempty"`
	Username        string  `json:"username,omitempty"`
	MaxUploadMbps   float64 `json:"max_upload_mbps,omitempty"`

	explicitZeroProtocol bool
}

// UnmarshalJSON decodes XMineClientConfig while recording whether
// protocol_version was explicitly set to 0 so Validate rejects it.
func (x *XMineClientConfig) UnmarshalJSON(data []byte) error {
	type alias XMineClientConfig
	var raw struct {
		*alias
		RawProto *int `json:"protocol_version"`
	}
	raw.alias = (*alias)(x)
	if err := decodeStrictJSON(data, &raw); err != nil {
		return err
	}
	if raw.RawProto != nil {
		if *raw.RawProto == 0 {
			x.explicitZeroProtocol = true
		}
		x.ProtocolVersion = *raw.RawProto
	}
	return nil
}

// Validate applies defaults and validates all fields of XMineClientConfig.
func (x *XMineClientConfig) Validate() error {
	if x.explicitZeroProtocol {
		return fmt.Errorf("%w: xmine.protocol_version 0 must be in [%d, %d]", ErrInvalidConfig, MinXMineProtocolVersion, MaxXMineProtocolVersion)
	}
	if x.ProtocolVersion == 0 {
		x.ProtocolVersion = DefaultXMineProtocolVersion
	} else if x.ProtocolVersion < MinXMineProtocolVersion || x.ProtocolVersion > MaxXMineProtocolVersion {
		return fmt.Errorf("%w: xmine.protocol_version %d must be in [%d, %d]", ErrInvalidConfig, x.ProtocolVersion, MinXMineProtocolVersion, MaxXMineProtocolVersion)
	}
	if x.ServerAddress != "" {
		if err := ValidateXMineServerAddress(x.ServerAddress); err != nil {
			return err
		}
	}
	if x.Username != "" {
		if err := ValidateXMineUsername(x.Username); err != nil {
			return err
		}
	}
	if err := validateXMineUploadMbps("xmine.max_upload_mbps", x.MaxUploadMbps); err != nil {
		return err
	}
	return nil
}

// ValidateXMineUsername validates a Minecraft Java player name: 3..16 ASCII [A-Za-z0-9_].
func ValidateXMineUsername(name string) error {
	if len(name) < 3 || len(name) > 16 {
		return fmt.Errorf("%w: xmine username length %d must be in [3, 16]", ErrInvalidConfig, len(name))
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !ok {
			return fmt.Errorf("%w: invalid character %q in xmine username", ErrInvalidConfig, c)
		}
	}
	return nil
}

// ValidateXMineServerAddress validates the hostname placed in the Minecraft Handshake packet.
func ValidateXMineServerAddress(host string) error {
	if len(host) == 0 || len(host) > 255 || !utf8.ValidString(host) || strings.TrimSpace(host) != host || strings.ContainsAny(host, " \t\r\n/\\") || containsControlChars(host) {
		return fmt.Errorf("%w: invalid xmine server_address %q", ErrInvalidConfig, host)
	}
	return nil
}

func validateXMineUploadMbps(field string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%w: %s must be finite", ErrInvalidConfig, field)
	}
	if v == 0 {
		return nil
	}
	if v < MinXMineUploadMbps || v > MaxXMineUploadMbps {
		return fmt.Errorf("%w: %s %v must be 0 or in [%v, %v]", ErrInvalidConfig, field, v, MinXMineUploadMbps, MaxXMineUploadMbps)
	}
	return nil
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

func containsControlCharsExceptLF(s string) bool {
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n') || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// UserConfig defines a named user credential in ServerConfig.
type UserConfig struct {
	// Name is the unique human-readable identifier for this user.
	Name string `json:"name"`
	// PSK is the 32-byte pre-shared key in raw base64url.
	PSK string `json:"psk"`
}

// ServerConfig defines the JSON configuration for an xwall v2 server endpoint.
type ServerConfig struct {
	// Listen is the server bind target: either "unix:/path/to.sock" for h2c
	// behind a reverse proxy or "host:port" for h2c/tls.
	Listen string `json:"listen"`
	// Transport selects the server carrier mode: "h2c" (default, behind
	// Nginx/Caddy/reverse proxy), "tls" (standalone TLS 1.3 + HTTP/2 server),
	// "xdrop" (asynchronous cloud object-storage carrier), or "xmine"
	// (Minecraft Java Edition TCP masquerade carrier).
	Transport string `json:"transport,omitempty"`
	// XDrop configures the XDrop cloud storage carrier when Transport == "xdrop".
	XDrop *XDropConfig `json:"xdrop,omitempty"`
	// XMine configures the XMINE Minecraft masquerade carrier when Transport == "xmine".
	XMine *XMineServerConfig `json:"xmine,omitempty"`
	// Path is the required secret HTTP/2 path (e.g. "/a9f3k2_tun").
	Path string `json:"path"`
	// SplitPath optionally overrides Path for split-mode GET/POST uplink separation.
	SplitPath string `json:"split_path,omitempty"`
	// TLSCert is the PEM certificate file path when Transport == "tls".
	TLSCert string `json:"tls_cert,omitempty"`
	// TLSKey is the PEM private key file path when Transport == "tls".
	TLSKey string `json:"tls_key,omitempty"`
	// DecoyRoot serves static files on unauthorized probes in standalone tls/h2c mode.
	DecoyRoot string `json:"decoy_root,omitempty"`
	// DecoyURL reverse-proxies unauthorized probes to an upstream HTTP URL
	// (mutually exclusive with DecoyRoot).
	DecoyURL string `json:"decoy_url,omitempty"`
	// PrivateKey is the server static X25519 private key in raw base64url.
	PrivateKey string `json:"private_key"`
	// PSK is the 32-byte pre-shared key in raw base64url (single-user mode,
	// mapped to user "default" when Users is empty).
	PSK string `json:"psk,omitempty"`
	// Users defines per-user PSK credentials for O(1) multi-user auth.
	Users []UserConfig `json:"users,omitempty"`
	// StatsListen is an optional loopback-only HTTP address (e.g.
	// "127.0.0.1:9090") serving GET /stats JSON metrics.
	StatsListen string `json:"stats_listen,omitempty"`
	// APIListen is an optional loopback-only HTTP address (e.g.
	// "127.0.0.1:9091") serving the authenticated Control API (/api/v1/*).
	APIListen string `json:"api_listen,omitempty"`
	// APIToken is the secret Bearer token required by APIListen (>= 32
	// printable ASCII characters without whitespace).
	APIToken string `json:"api_token,omitempty"`
	// AllowPrivateTargets permits outbound connections to loopback, private,
	// and link-local IP ranges. Keep false in production to prevent SSRF.
	AllowPrivateTargets bool `json:"allow_private_targets,omitempty"`
	// SplitH1EarlyResponse opts in to sending an immediate HTTP 200 OK with
	// EnableFullDuplex on HTTP/1.1 split POST requests. Keep false behind
	// Nginx HTTP/1.1 proxy_pass to avoid half-duplex body deadlocks.
	SplitH1EarlyResponse bool `json:"split_h1_early_response,omitempty"`
	// TrustProxyHeaders trusts X-Real-IP on TCP listeners (unix: listeners
	// always trust X-Real-IP). Keep false when exposed directly to untrusted
	// peers or shared loopback hosts.
	TrustProxyHeaders bool `json:"trust_proxy_headers,omitempty"`
	// SessionIdleTimeoutSec bounds how long an idle session lives on the
	// server before being reaped; zero selects DefaultSessionIdleTimeoutSec.
	SessionIdleTimeoutSec int `json:"session_idle_timeout_sec"`
	// MaxMemoryMB bounds total stream ring memory on the server in megabytes;
	// omitted selects DefaultMaxMemoryMB (256), explicit 0 disables the limit.
	MaxMemoryMB *int `json:"max_memory_mb,omitempty"`

	// PrivateKeyBytes holds the decoded 32-byte server private key.
	PrivateKeyBytes [crypto.KeyLen]byte `json:"-"`
	// PSKBytes holds the decoded 32-byte pre-shared key in single-user mode.
	PSKBytes [crypto.PSKLen]byte `json:"-"`
	// UserCredentials holds the validated multi-user credentials.
	UserCredentials []crypto.UserCredential `json:"-"`
}

// UserNames returns the configured user names in declaration order.
func (c *ServerConfig) UserNames() []string {
	names := make([]string, 0, len(c.UserCredentials))
	for _, u := range c.UserCredentials {
		names = append(names, u.Name)
	}
	return names
}

// EffectiveMaxMemoryMB returns the validated ring memory budget in megabytes
// (0 means unlimited).
func (c *ServerConfig) EffectiveMaxMemoryMB() int {
	if c.MaxMemoryMB == nil {
		return DefaultMaxMemoryMB
	}
	return *c.MaxMemoryMB
}

// ClientConfig defines the JSON configuration for an xwall v2 client endpoint.
type ClientConfig struct {
	// Socks5Listen is the local TCP bind address serving SOCKS5 and HTTP CONNECT.
	Socks5Listen string `json:"socks5_listen"`
	// AllowInsecureBind permits binding Socks5Listen to a non-loopback address
	// without SOCKS5/HTTP authentication (disabled by default).
	AllowInsecureBind bool `json:"allow_insecure_bind,omitempty"`
	// Transport selects the client carrier mode: "h2" (default), "xdrop", or "xmine".
	Transport string `json:"transport,omitempty"`
	// XDrop configures the XDrop cloud storage carrier when Transport == "xdrop".
	XDrop *XDropConfig `json:"xdrop,omitempty"`
	// XMine configures the XMINE Minecraft masquerade carrier when Transport == "xmine".
	XMine *XMineClientConfig `json:"xmine,omitempty"`
	// ServerAddr is the primary server host:port endpoint.
	ServerAddr string `json:"server_addr"`
	// DownlinkAddr is the optional separate server host:port for downlink
	// links when H2Mode == "split".
	DownlinkAddr string `json:"downlink_addr,omitempty"`
	// DownlinkSNI optionally overrides SNI for DownlinkAddr connections when
	// H2Mode == "split"; omitted inherits SNI.
	DownlinkSNI string `json:"downlink_sni,omitempty"`
	// ServerPubKey is the server static X25519 public key in raw base64url.
	ServerPubKey string `json:"server_pub_key"`
	// PSK is the 32-byte pre-shared key in raw base64url.
	PSK string `json:"psk"`
	// SNI sets the TLS ClientHello Server Name Indication; omitted derives it
	// from ServerAddr if ServerAddr uses a domain name (required for IP literals).
	SNI string `json:"sni,omitempty"`
	// Path is the secret HTTP/2 carrier path matching the server's Path.
	Path string `json:"path"`
	// SplitPath is the optional separate POST uplink path when H2Mode == "split".
	SplitPath string `json:"split_path,omitempty"`
	// H2Mode selects the HTTP/2 transport mode: "stream" (default, single
	// full-duplex POST), "split" (CDN-safe GET downlink + streaming POST uplink),
	// or "packet-up" (buffering-CDN-safe GET downlink + finite chunked POSTs).
	H2Mode string `json:"h2_mode,omitempty"`
	// MaxEachPostBytes caps the payload size of each finite POST request when
	// H2Mode == "packet-up" (65536..4194304; default 262144 = 256 KiB).
	MaxEachPostBytes int `json:"max_each_post_bytes,omitempty"`
	// PacketUpConcurrency controls concurrent in-flight POST requests per link
	// when H2Mode == "packet-up" (1..4; default 2).
	PacketUpConcurrency int `json:"packet_up_concurrency,omitempty"`
	// Fingerprint selects the uTLS browser fingerprint ("chrome", "firefox",
	// "safari", or "randomized"; default "chrome").
	Fingerprint string `json:"fingerprint,omitempty"`
	// H2Streams configures how many concurrent HTTP/2 streams share a pooled
	// TLS connection (1..4; zero selects DefaultH2Streams).
	H2Streams int `json:"h2_streams,omitempty"`
	// Cipher selects the E2E AEAD cipher suite ("aes-256-gcm",
	// "chacha20-poly1305", or "aes-128-gcm"; default "aes-256-gcm").
	Cipher string `json:"cipher,omitempty"`
	// PoolSize is the number of pooled links per direction; zero selects
	// DefaultPoolSize (2) for h2, or DefaultXMinePoolSize (1) for xdrop and xmine.
	PoolSize int `json:"pool_size,omitempty"`
	// BindAddr optionally binds client outbound sockets to a local IP address.
	BindAddr string `json:"bind_addr,omitempty"`
	// TLSCertSHA256 optionally pins the server leaf certificate or SPKI
	// SHA-256 digest (64 lowercase/uppercase hex characters), enabling safe
	// verification of self-signed certificates without InsecureSkipVerify.
	TLSCertSHA256 string `json:"tls_cert_sha256,omitempty"`
	// DownlinkTLSCertSHA256 optionally pins the DownlinkAddr leaf certificate
	// or SPKI SHA-256 digest (64 hex characters); omitted inherits TLSCertSHA256.
	DownlinkTLSCertSHA256 string `json:"downlink_tls_cert_sha256,omitempty"`
	// IdlePoolTimeout sets how long the client waits without active streams or
	// data transfer before scaling the pool down to 0-link idle standby (Go
	// duration string; omitted uses "120s" for h2 or xdrop.sleep_after_sec
	// ("30s"/"45s"/"60s") for xdrop to enter zero-request Sleep standby; "0s" disables).
	IdlePoolTimeout string `json:"idle_pool_timeout,omitempty"`

	// IdlePoolTimeoutDuration holds the parsed IdlePoolTimeout duration.
	IdlePoolTimeoutDuration time.Duration `json:"-"`
	// CipherSuite holds the validated TLS/v2 cipher suite code for Cipher.
	CipherSuite uint16 `json:"-"`
	// ServerPubKeyBytes holds the decoded 32-byte server public key.
	ServerPubKeyBytes [crypto.KeyLen]byte `json:"-"`
	// PSKBytes holds the decoded 32-byte pre-shared key.
	PSKBytes [crypto.PSKLen]byte `json:"-"`
}

// IsSplitMode reports whether the client uses streaming split uplink/downlink HTTP/2 streams.
func (c *ClientConfig) IsSplitMode() bool {
	return c.H2Mode == "split"
}

// IsPacketUpMode reports whether the client uses buffering-CDN-safe packet-up mode.
func (c *ClientConfig) IsPacketUpMode() bool {
	return c.H2Mode == "packet-up"
}

// IsXDrop reports whether the client uses the XDrop cloud storage carrier.
func (c *ClientConfig) IsXDrop() bool {
	return c.Transport == "xdrop"
}

// IsXMine reports whether the client uses the XMINE Minecraft masquerade carrier.
func (c *ClientConfig) IsXMine() bool {
	return c.Transport == "xmine"
}

// CarrierMode returns the normative v2 wire CarrierMode matching Transport/H2Mode.
func (c *ClientConfig) CarrierMode() crypto.CarrierMode {
	if c.IsXDrop() {
		return crypto.CarrierBlobAsync
	}
	if c.IsXMine() {
		return crypto.CarrierXMine
	}
	if c.IsSplitMode() || c.IsPacketUpMode() {
		return crypto.CarrierH2Split
	}
	return crypto.CarrierH2Stream
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

// LoadServerConfig reads, parses, applies defaults to, and validates a JSON
// server configuration file.
func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is explicitly supplied by operator
	if err != nil {
		return nil, fmt.Errorf("read server config: %w", err)
	}
	var cfg ServerConfig
	if err := decodeStrictJSON(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadClientConfig reads, parses, applies defaults to, and validates a JSON
// client configuration file.
func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is explicitly supplied by operator
	if err != nil {
		return nil, fmt.Errorf("read client config: %w", err)
	}
	var cfg ClientConfig
	if err := decodeStrictJSON(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate applies defaults and strictly validates every field of ServerConfig,
// populating PrivateKeyBytes and PSKBytes/UserCredentials on success.
func (c *ServerConfig) Validate() error {
	if c.Transport == "" {
		c.Transport = DefaultServerTransport
	}
	switch c.Transport {
	case "h2c":
		if err := validateServerListen(c.Listen); err != nil {
			return err
		}
		if c.TLSCert != "" || c.TLSKey != "" {
			return fmt.Errorf("%w: tls_cert and tls_key require transport \"tls\"", ErrInvalidConfig)
		}
		if c.XDrop != nil {
			return fmt.Errorf("%w: xdrop block requires transport \"xdrop\"", ErrInvalidConfig)
		}
		if c.XMine != nil {
			return fmt.Errorf("%w: xmine block requires transport \"xmine\"", ErrInvalidConfig)
		}
	case "tls":
		if err := validateServerListen(c.Listen); err != nil {
			return err
		}
		if strings.HasPrefix(c.Listen, "unix:") {
			return fmt.Errorf("%w: transport \"tls\" cannot listen on unix socket %q", ErrInvalidConfig, c.Listen)
		}
		if c.TLSCert == "" || c.TLSKey == "" {
			return fmt.Errorf("%w: tls_cert and tls_key are required when transport is \"tls\"", ErrInvalidConfig)
		}
		if c.XDrop != nil {
			return fmt.Errorf("%w: xdrop block requires transport \"xdrop\"", ErrInvalidConfig)
		}
		if c.XMine != nil {
			return fmt.Errorf("%w: xmine block requires transport \"xmine\"", ErrInvalidConfig)
		}
	case "xdrop":
		if c.XMine != nil {
			return fmt.Errorf("%w: xmine block requires transport \"xmine\"", ErrInvalidConfig)
		}
		if c.Path != "" || c.SplitPath != "" || c.TLSCert != "" || c.TLSKey != "" || c.DecoyURL != "" || c.DecoyRoot != "" {
			return fmt.Errorf("%w: HTTP/2 fields (path, split_path, tls_cert, tls_key, decoy_url, decoy_root) are not allowed with transport \"xdrop\"", ErrInvalidConfig)
		}
		if err := c.XDrop.Validate(); err != nil {
			return err
		}
	case "xmine":
		if err := validateServerListen(c.Listen); err != nil {
			return err
		}
		if strings.HasPrefix(c.Listen, "unix:") {
			return fmt.Errorf("%w: transport \"xmine\" cannot listen on unix socket %q", ErrInvalidConfig, c.Listen)
		}
		if c.TLSCert != "" || c.TLSKey != "" {
			return fmt.Errorf("%w: tls_cert and tls_key are not used with transport \"xmine\"", ErrInvalidConfig)
		}
		if c.Path != "" || c.SplitPath != "" {
			return fmt.Errorf("%w: path and split_path are not used with transport \"xmine\"", ErrInvalidConfig)
		}
		if c.DecoyURL != "" || c.DecoyRoot != "" {
			return fmt.Errorf("%w: decoy_url and decoy_root are not used with transport \"xmine\"", ErrInvalidConfig)
		}
		if c.XDrop != nil {
			return fmt.Errorf("%w: xdrop block requires transport \"xdrop\"", ErrInvalidConfig)
		}
		if c.XMine == nil {
			c.XMine = &XMineServerConfig{}
		}
		if err := c.XMine.Validate(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: invalid transport %q, want h2c, tls, xdrop, or xmine", ErrInvalidConfig, c.Transport)
	}

	if c.Transport == "h2c" || c.Transport == "tls" {
		if err := validateHTTPPath("path", c.Path); err != nil {
			return err
		}
		if c.SplitPath != "" {
			if err := validateHTTPPath("split_path", c.SplitPath); err != nil {
				return err
			}
		}
	}
	if c.DecoyRoot != "" && c.DecoyURL != "" {
		return fmt.Errorf("%w: decoy_root and decoy_url are mutually exclusive", ErrInvalidConfig)
	}
	if c.DecoyURL != "" {
		u, uerr := url.Parse(c.DecoyURL)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: invalid decoy_url %q, must be valid http:// or https:// URL", ErrInvalidConfig, c.DecoyURL)
		}
	}

	if c.StatsListen != "" {
		if err := validateLoopbackHostPort("stats_listen", c.StatsListen); err != nil {
			return err
		}
	}
	if (c.APIListen == "") != (c.APIToken == "") {
		return fmt.Errorf("%w: api_listen and api_token must be set together", ErrInvalidConfig)
	}
	if c.APIListen != "" {
		if err := validateLoopbackHostPort("api_listen", c.APIListen); err != nil {
			return err
		}
		if err := validateAPIToken(c.APIToken); err != nil {
			return err
		}
		if c.StatsListen != "" && normalizedAddrPort(c.StatsListen) == normalizedAddrPort(c.APIListen) {
			return fmt.Errorf("%w: stats_listen and api_listen must not share the same address/port", ErrInvalidConfig)
		}
	}
	switch {
	case c.SessionIdleTimeoutSec == 0:
		c.SessionIdleTimeoutSec = DefaultSessionIdleTimeoutSec
	case c.SessionIdleTimeoutSec < 0:
		return fmt.Errorf("%w: session_idle_timeout_sec must be positive, got %d", ErrInvalidConfig, c.SessionIdleTimeoutSec)
	case c.SessionIdleTimeoutSec > 86400*30:
		return fmt.Errorf("%w: session_idle_timeout_sec must be <= %d, got %d", ErrInvalidConfig, 86400*30, c.SessionIdleTimeoutSec)
	}
	switch {
	case c.MaxMemoryMB == nil:
		def := DefaultMaxMemoryMB
		c.MaxMemoryMB = &def
	case *c.MaxMemoryMB < 0:
		return fmt.Errorf("%w: max_memory_mb must be non-negative, got %d", ErrInvalidConfig, *c.MaxMemoryMB)
	case *c.MaxMemoryMB > 1<<20:
		return fmt.Errorf("%w: max_memory_mb must be <= %d, got %d", ErrInvalidConfig, 1<<20, *c.MaxMemoryMB)
	}

	priv, err := decodeExactKey("private_key", c.PrivateKey)
	if err != nil {
		return err
	}
	defer clear(priv)
	if kerr := validateKeyEntropy("private_key", priv); kerr != nil {
		return kerr
	}
	privKey, kerr := ecdh.X25519().NewPrivateKey(priv)
	if kerr != nil {
		return fmt.Errorf("%w: private_key is not a valid X25519 key: %w", ErrInvalidConfig, kerr)
	}
	if kerr := validateContributoryX25519PublicKey(privKey.PublicKey().Bytes()); kerr != nil {
		return fmt.Errorf("%w: private_key produces invalid X25519 public key: %w", ErrInvalidConfig, kerr)
	}
	copy(c.PrivateKeyBytes[:], priv)

	if len(c.Users) > 0 {
		if c.PSK != "" {
			return fmt.Errorf("%w: psk and users cannot both be set; move all credentials into users", ErrInvalidConfig)
		}
		if len(c.Users) > MaxUsers {
			return fmt.Errorf("%w: users count %d exceeds MaxUsers (%d)", ErrInvalidConfig, len(c.Users), MaxUsers)
		}
		seenNames := make(map[string]struct{}, len(c.Users))
		seenPSKs := make(map[[crypto.PSKLen]byte]struct{}, len(c.Users))
		defer clear(seenPSKs)
		creds := make([]crypto.UserCredential, 0, len(c.Users))
		for i, u := range c.Users {
			if uerr := ValidateUserName(u.Name); uerr != nil {
				return fmt.Errorf("users[%d].name: %w", i, uerr)
			}
			if _, dup := seenNames[u.Name]; dup {
				return fmt.Errorf("%w: duplicate user name %q", ErrInvalidConfig, u.Name)
			}
			seenNames[u.Name] = struct{}{}

			rawPSK, perr := decodePSKField(fmt.Sprintf("users[%d].psk", i), u.PSK)
			if perr != nil {
				return perr
			}
			var pskArr [crypto.PSKLen]byte
			copy(pskArr[:], rawPSK)
			clear(rawPSK)
			if _, dup := seenPSKs[pskArr]; dup {
				clear(pskArr[:])
				return fmt.Errorf("%w: duplicate psk for user %q", ErrInvalidConfig, u.Name)
			}
			seenPSKs[pskArr] = struct{}{}
			creds = append(creds, crypto.UserCredential{
				Name:   u.Name,
				PSK:    pskArr,
				UserID: crypto.DeriveUserID(pskArr[:]),
			})
			clear(pskArr[:])
		}
		c.UserCredentials = creds
		return nil
	}

	if c.PSK == "" && c.APIListen != "" {
		c.UserCredentials = nil
		return nil
	}

	psk, err := decodePSKField("psk", c.PSK)
	if err != nil {
		return err
	}
	defer clear(psk)
	copy(c.PSKBytes[:], psk)
	c.UserCredentials = []crypto.UserCredential{{
		Name:   "default",
		PSK:    c.PSKBytes,
		UserID: crypto.DeriveUserID(c.PSKBytes[:]),
	}}
	return nil
}

// x25519ValidationPrivateKey is a fixed, non-secret scalar used only to reject
// low-order peer public keys during configuration validation.
var x25519ValidationPrivateKey = [crypto.KeyLen]byte{
	0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
	0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
	0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
	0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
}

// Validate applies defaults and strictly validates every field of ClientConfig,
// populating ServerPubKeyBytes, PSKBytes, and CipherSuite on success.
func (c *ClientConfig) Validate() error {
	if c.Socks5Listen == "" {
		c.Socks5Listen = DefaultSocks5Listen
	}
	if err := validateHostPort("socks5_listen", c.Socks5Listen, false); err != nil {
		return err
	}
	if !c.AllowInsecureBind {
		if err := validateLoopbackHostPort("socks5_listen", c.Socks5Listen); err != nil {
			return fmt.Errorf("%w (set allow_insecure_bind: true to expose unauthenticated local proxy)", err)
		}
	}
	if c.Transport == "" {
		c.Transport = DefaultClientTransport
	}
	switch c.Transport {
	case "h2":
		if c.XDrop != nil {
			return fmt.Errorf("%w: xdrop block requires transport \"xdrop\"", ErrInvalidConfig)
		}
		if c.XMine != nil {
			return fmt.Errorf("%w: xmine block requires transport \"xmine\"", ErrInvalidConfig)
		}
	case "xdrop":
		if c.XMine != nil {
			return fmt.Errorf("%w: xmine block requires transport \"xmine\"", ErrInvalidConfig)
		}
		if c.Path != "" || c.SplitPath != "" || c.SNI != "" || c.ServerAddr != "" || c.H2Mode != "" ||
			c.DownlinkAddr != "" || c.DownlinkSNI != "" || c.TLSCertSHA256 != "" || c.DownlinkTLSCertSHA256 != "" ||
			c.H2Streams != 0 || c.MaxEachPostBytes != 0 || c.PacketUpConcurrency != 0 {
			return fmt.Errorf("%w: HTTP/2 fields (path, split_path, sni, server_addr, h2_mode, downlink_addr, tls_cert_sha256, h2_streams, max_each_post_bytes, packet_up_concurrency) are not allowed with transport \"xdrop\"", ErrInvalidConfig)
		}
		if err := c.XDrop.Validate(); err != nil {
			return err
		}
	case "xmine":
		if c.XDrop != nil {
			return fmt.Errorf("%w: xdrop block requires transport \"xdrop\"", ErrInvalidConfig)
		}
		if c.XMine == nil {
			c.XMine = &XMineClientConfig{}
		}
		if err := c.XMine.Validate(); err != nil {
			return err
		}
		if err := validateXMineServerAddr(c.ServerAddr); err != nil {
			return err
		}
		if c.Path != "" || c.SplitPath != "" || c.SNI != "" || c.Fingerprint != "" || c.DownlinkAddr != "" || c.DownlinkSNI != "" || c.TLSCertSHA256 != "" || c.DownlinkTLSCertSHA256 != "" ||
			c.H2Mode != "" || c.H2Streams != 0 || c.MaxEachPostBytes != 0 || c.PacketUpConcurrency != 0 {
			return fmt.Errorf("%w: HTTP/2 fields (path, split_path, sni, fp, h2_mode, h2_streams, max_each_post_bytes, packet_up_concurrency, downlink_addr, tls_cert_sha256) are not allowed with transport \"xmine\"", ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("%w: invalid transport %q, want h2, xdrop, or xmine", ErrInvalidConfig, c.Transport)
	}

	if c.BindAddr != "" {
		if net.ParseIP(c.BindAddr) == nil {
			return fmt.Errorf("%w: invalid bind_addr %q", ErrInvalidConfig, c.BindAddr)
		}
	}

	if c.Transport == "h2" {
		if err := validateHostPort("server_addr", c.ServerAddr, true); err != nil {
			return err
		}
		if c.DownlinkAddr != "" {
			if err := validateHostPort("downlink_addr", c.DownlinkAddr, true); err != nil {
				return err
			}
		}
		if c.TLSCertSHA256 != "" {
			pin := strings.ToLower(strings.TrimSpace(c.TLSCertSHA256))
			decoded, herr := hex.DecodeString(pin)
			if herr != nil || len(decoded) != 32 {
				return fmt.Errorf("%w: tls_cert_sha256 must be 64 hex characters (32-byte SHA-256)", ErrInvalidConfig)
			}
			c.TLSCertSHA256 = pin
		}
		if c.DownlinkTLSCertSHA256 != "" {
			if c.DownlinkAddr == "" {
				return fmt.Errorf("%w: downlink_tls_cert_sha256 requires downlink_addr", ErrInvalidConfig)
			}
			pin := strings.ToLower(strings.TrimSpace(c.DownlinkTLSCertSHA256))
			decoded, herr := hex.DecodeString(pin)
			if herr != nil || len(decoded) != 32 {
				return fmt.Errorf("%w: downlink_tls_cert_sha256 must be 64 hex characters (32-byte SHA-256)", ErrInvalidConfig)
			}
			c.DownlinkTLSCertSHA256 = pin
		}

		// Never fall back to a hardcoded fake SNI. Derive from ServerAddr when it
		// specifies a domain host; require explicit SNI when ServerAddr is an IP.
		if c.SNI == "" {
			host, _, _ := net.SplitHostPort(c.ServerAddr)
			if _, err := netip.ParseAddr(host); err == nil {
				return fmt.Errorf("%w: sni is required when server_addr %q uses an IP literal", ErrInvalidConfig, c.ServerAddr)
			}
			c.SNI = strings.ToLower(strings.TrimSuffix(host, "."))
		}
		if err := validateSNI(c.SNI); err != nil {
			return err
		}
		if c.DownlinkSNI != "" {
			if c.DownlinkAddr == "" {
				return fmt.Errorf("%w: downlink_sni requires downlink_addr", ErrInvalidConfig)
			}
			if err := validateSNI(c.DownlinkSNI); err != nil {
				return err
			}
		}

		if err := validateHTTPPath("path", c.Path); err != nil {
			return err
		}
		if c.SplitPath != "" {
			if err := validateHTTPPath("split_path", c.SplitPath); err != nil {
				return err
			}
		}

		if c.H2Mode == "" {
			c.H2Mode = DefaultH2Mode
		}
		switch c.H2Mode {
		case "stream", "split", "packet-up":
		default:
			return fmt.Errorf("%w: invalid h2_mode %q, want stream, split, or packet-up", ErrInvalidConfig, c.H2Mode)
		}
		isSplitFamily := c.H2Mode == "split" || c.H2Mode == "packet-up"
		if c.DownlinkAddr != "" && !isSplitFamily {
			return fmt.Errorf("%w: downlink_addr requires h2_mode \"split\" or \"packet-up\"", ErrInvalidConfig)
		}
		if c.SplitPath != "" && !isSplitFamily {
			return fmt.Errorf("%w: split_path requires h2_mode \"split\" or \"packet-up\"", ErrInvalidConfig)
		}
		if c.MaxEachPostBytes != 0 {
			if c.H2Mode != "packet-up" {
				return fmt.Errorf("%w: max_each_post_bytes requires h2_mode \"packet-up\"", ErrInvalidConfig)
			}
			if c.MaxEachPostBytes < MinMaxEachPostBytes || c.MaxEachPostBytes > MaxMaxEachPostBytes {
				return fmt.Errorf("%w: max_each_post_bytes %d must be in [%d, %d]", ErrInvalidConfig, c.MaxEachPostBytes, MinMaxEachPostBytes, MaxMaxEachPostBytes)
			}
		} else if c.H2Mode == "packet-up" {
			c.MaxEachPostBytes = DefaultMaxEachPostBytes
		}
		if c.PacketUpConcurrency != 0 {
			if c.H2Mode != "packet-up" {
				return fmt.Errorf("%w: packet_up_concurrency requires h2_mode \"packet-up\"", ErrInvalidConfig)
			}
			if c.PacketUpConcurrency < 1 || c.PacketUpConcurrency > MaxPacketUpConcurrency {
				return fmt.Errorf("%w: packet_up_concurrency %d must be in [1, %d]", ErrInvalidConfig, c.PacketUpConcurrency, MaxPacketUpConcurrency)
			}
		} else if c.H2Mode == "packet-up" {
			c.PacketUpConcurrency = DefaultPacketUpConcurrency
		}

		if c.Fingerprint == "" {
			c.Fingerprint = DefaultFingerprint
		}
		switch c.Fingerprint {
		case "chrome", "firefox", "safari", "randomized":
		default:
			return fmt.Errorf("%w: invalid fingerprint %q, want chrome, firefox, safari, or randomized", ErrInvalidConfig, c.Fingerprint)
		}

		if c.H2Streams == 0 {
			c.H2Streams = DefaultH2Streams
		} else if c.H2Streams < 1 || c.H2Streams > MaxH2Streams {
			return fmt.Errorf("%w: h2_streams %d must be in [1, %d]", ErrInvalidConfig, c.H2Streams, MaxH2Streams)
		}
	}

	if c.Cipher == "" {
		c.Cipher = DefaultCipher
	}
	suite, err := ParseCipherName(c.Cipher)
	if err != nil {
		return err
	}
	c.CipherSuite = suite

	if c.PoolSize == 0 {
		if c.IsXDrop() || c.IsXMine() {
			c.PoolSize = DefaultXMinePoolSize
		} else {
			c.PoolSize = DefaultPoolSize
		}
	} else if c.PoolSize < 0 || c.PoolSize > MaxPoolSize {
		return fmt.Errorf("%w: pool_size %d must be in [1, %d]", ErrInvalidConfig, c.PoolSize, MaxPoolSize)
	}
	if c.IdlePoolTimeout == "" {
		if c.IsXDrop() {
			xc, _ := c.XDrop.ToXDropConfig().NormalizeAndValidate()
			c.IdlePoolTimeout = xc.SleepAfter.String()
			c.IdlePoolTimeoutDuration = xc.SleepAfter
		} else {
			c.IdlePoolTimeout = DefaultIdlePoolTimeout.String()
			c.IdlePoolTimeoutDuration = DefaultIdlePoolTimeout
		}
	} else {
		d, perr := time.ParseDuration(c.IdlePoolTimeout)
		if perr != nil || d < 0 {
			return fmt.Errorf("%w: invalid idle_pool_timeout %q", ErrInvalidConfig, c.IdlePoolTimeout)
		}
		c.IdlePoolTimeoutDuration = d
	}

	pub, err := decodeExactKey("server_pub_key", c.ServerPubKey)
	if err != nil {
		return err
	}
	if kerr := validateContributoryX25519PublicKey(pub); kerr != nil {
		return fmt.Errorf("%w: server_pub_key is not a contributory X25519 key: %w", ErrInvalidConfig, kerr)
	}
	copy(c.ServerPubKeyBytes[:], pub)

	psk, err := decodePSKField("psk", c.PSK)
	if err != nil {
		return err
	}
	copy(c.PSKBytes[:], psk)
	return nil
}

// ParseCipherName converts a human cipher name ("chacha20-poly1305",
// "aes-256-gcm", "aes-128-gcm") into its v2 wire cipher suite ID.
func ParseCipherName(name string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "chacha20-poly1305":
		return crypto.CipherChaCha20Poly1305, nil
	case "aes-256-gcm":
		return crypto.CipherAES256GCM, nil
	case "aes-128-gcm":
		return crypto.CipherAES128GCM, nil
	default:
		return 0, fmt.Errorf("%w: invalid cipher %q, want chacha20-poly1305, aes-256-gcm, or aes-128-gcm", ErrInvalidConfig, name)
	}
}

// ValidateUserName enforces strict character and length constraints on user
// names across ServerConfig and the Control API.
func ValidateUserName(name string) error {
	if len(name) == 0 || len(name) > 64 {
		return fmt.Errorf("%w: user name length %d out of range [1, 64]", ErrInvalidConfig, len(name))
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: user name %q is not allowed", ErrInvalidConfig, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isValid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '@' || c == '-'
		if !isValid {
			return fmt.Errorf("%w: invalid character %q in user name", ErrInvalidConfig, c)
		}
	}
	return nil
}

// DecodePSK decodes and validates a raw base64url 32-byte PSK string.
func DecodePSK(raw string) ([crypto.PSKLen]byte, error) {
	var psk [crypto.PSKLen]byte
	b, err := decodePSKField("psk", raw)
	if err != nil {
		return psk, err
	}
	copy(psk[:], b)
	return psk, nil
}

func decodePSKField(field, raw string) ([]byte, error) {
	b, err := decodeExactKey(field, raw)
	if err != nil {
		return nil, err
	}
	if err := validateKeyEntropy(field, b); err != nil {
		return nil, err
	}
	return b, nil
}

func validateKeyEntropy(field string, key []byte) error {
	var seen [256]bool
	distinct := 0
	zeroRun := 0
	for _, v := range key {
		if !seen[v] {
			seen[v] = true
			distinct++
		}
		if v == 0 {
			zeroRun++
			if zeroRun >= 8 {
				return fmt.Errorf("%w: %s has insufficient entropy (zero run >= 8 bytes)", ErrInvalidConfig, field)
			}
		} else {
			zeroRun = 0
		}
	}
	if distinct < 16 {
		return fmt.Errorf("%w: %s has insufficient entropy (%d distinct bytes, want >= 16)", ErrInvalidConfig, field, distinct)
	}
	if len(key) >= 3 {
		step := key[1] - key[0]
		constStep := true
		for i := 2; i < len(key); i++ {
			if key[i]-key[i-1] != step {
				constStep = false
				break
			}
		}
		if constStep {
			return fmt.Errorf("%w: %s has insufficient entropy (constant arithmetic progression)", ErrInvalidConfig, field)
		}
	}
	return nil
}

func validateServerListen(listen string) error {
	if listen == "" {
		return fmt.Errorf("%w: listen is required", ErrInvalidConfig)
	}
	if sockPath, ok := strings.CutPrefix(listen, "unix:"); ok {
		if sockPath == "" || strings.ContainsAny(sockPath, "\x00\r\n") {
			return fmt.Errorf("%w: invalid unix socket listen %q", ErrInvalidConfig, listen)
		}
		return nil
	}
	return validateHostPort("listen", listen, false)
}

func validateHTTPPath(field, p string) error {
	if p == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidConfig, field)
	}
	if len(p) < minPathLen || len(p) > maxPathLen {
		return fmt.Errorf("%w: %s length %d out of range [%d, %d]", ErrInvalidConfig, field, len(p), minPathLen, maxPathLen)
	}
	if p[0] != '/' {
		return fmt.Errorf("%w: %s %q must start with '/'", ErrInvalidConfig, field, p)
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return fmt.Errorf("%w: %s %q contains invalid path sequence", ErrInvalidConfig, field, p)
	}
	for i := 1; i < len(p); i++ {
		c := p[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '/' || c == '-' || c == '_' || c == '.' || c == '~'
		if !ok {
			return fmt.Errorf("%w: %s %q contains invalid character %q", ErrInvalidConfig, field, p, c)
		}
	}
	return nil
}

func validateAPIToken(token string) error {
	if len(token) < MinAPITokenLen || len(token) > MaxAPITokenLen {
		return fmt.Errorf("%w: api_token length %d out of range [%d, %d]", ErrInvalidConfig, len(token), MinAPITokenLen, MaxAPITokenLen)
	}
	var seen [128]bool
	distinct := 0
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c < 0x21 || c > 0x7e {
			return fmt.Errorf("%w: api_token must contain only printable non-whitespace ASCII", ErrInvalidConfig)
		}
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	if distinct < 10 {
		return fmt.Errorf("%w: api_token has insufficient entropy (%d distinct characters, want >= 10)", ErrInvalidConfig, distinct)
	}
	return nil
}

func normalizedAddrPort(addr string) netip.AddrPort {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port))
}

// validateXMineServerAddr accepts either "host:port" (with port in [1, 65535])
// or a bare hostname/IP (for DNS SRV _minecraft._tcp.<host> lookup / default :25565).
func validateXMineServerAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Errorf("%w: server_addr is required", ErrInvalidConfig)
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return validateHostPort("server_addr", addr, true)
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		inner := addr[1 : len(addr)-1]
		if ip, err := netip.ParseAddr(inner); err == nil && ip.Is6() {
			return nil
		}
		return fmt.Errorf("%w: invalid server_addr %q", ErrInvalidConfig, addr)
	}
	if strings.Contains(addr, ":") {
		if ip, err := netip.ParseAddr(addr); err == nil && ip.Is6() {
			return nil
		}
		return fmt.Errorf("%w: invalid server_addr %q", ErrInvalidConfig, addr)
	}
	return ValidateXMineServerAddress(addr)
}

// validateHostPort verifies that addr splits cleanly into host and numeric
// TCP port in [1, 65535], requiring a non-empty host when requireHost is set.
func validateHostPort(field, addr string, requireHost bool) error {
	if addr == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidConfig, field)
	}
	if !utf8.ValidString(addr) || containsControlChars(addr) {
		return fmt.Errorf("%w: invalid %s %q: contains invalid UTF-8 or control characters", ErrInvalidConfig, field, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: invalid %s %q: %w", ErrInvalidConfig, field, addr, err)
	}
	if requireHost && host == "" {
		return fmt.Errorf("%w: %s %q must include a host", ErrInvalidConfig, field, addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: %s %q has invalid port %q", ErrInvalidConfig, field, addr, portStr)
	}
	return nil
}

// validateLoopbackHostPort verifies that addr is a valid host:port whose host
// is strictly a loopback IP (127.0.0.1 / ::1, checked via netip.Addr.Unmap().IsLoopback()).
func validateLoopbackHostPort(field, addr string) error {
	if err := validateHostPort(field, addr, true); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: invalid %s %q: %w", ErrInvalidConfig, field, addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("%w: %s %q must bind a loopback IP (127.0.0.1 or ::1)", ErrInvalidConfig, field, addr)
	}
	return nil
}

func validateContributoryX25519PublicKey(pub []byte) error {
	curve := ecdh.X25519()
	remote, err := curve.NewPublicKey(pub)
	if err != nil {
		return err
	}
	validationKey, err := curve.NewPrivateKey(x25519ValidationPrivateKey[:])
	if err != nil {
		return err
	}
	shared, err := validationKey.ECDH(remote)
	if err != nil {
		return err
	}
	allZero := true
	for _, b := range shared {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return errors.New("low-order X25519 public key")
	}
	return nil
}

// decodeExactKey decodes a raw base64url string and verifies its exact 32-byte
// key length. Returns a fresh slice owned by the caller.
func decodeExactKey(field, raw string) ([]byte, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: %s is required", ErrInvalidConfig, field)
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decode %s: %w", ErrInvalidConfig, field, err)
	}
	if len(b) != crypto.KeyLen {
		return nil, fmt.Errorf("%w: %s length %d, want %d bytes", ErrInvalidConfig, field, len(b), crypto.KeyLen)
	}
	return b, nil
}

// validateSNI checks that sni is a strict lowercase LDH DNS hostname suitable
// for a TLS ClientHello server_name extension (no underscores, uppercase, empty
// labels, leading/trailing hyphens, or IP literals).
func validateSNI(sni string) error {
	if len(sni) == 0 || len(sni) > 253 {
		return fmt.Errorf("%w: sni length %d out of range [1, 253]", ErrInvalidConfig, len(sni))
	}
	if sni[0] == '.' || sni[len(sni)-1] == '.' {
		return fmt.Errorf("%w: invalid sni %q", ErrInvalidConfig, sni)
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return fmt.Errorf("%w: sni %q must be a hostname, not an IP address", ErrInvalidConfig, sni)
	}
	labels := strings.Split(sni, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("%w: invalid label length in sni %q", ErrInvalidConfig, sni)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%w: label %q in sni cannot start or end with '-'", ErrInvalidConfig, lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			isLowerAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if !isLowerAlnum && c != '-' {
				return fmt.Errorf("%w: invalid character %q in sni %q", ErrInvalidConfig, c, sni)
			}
		}
	}
	return nil
}
