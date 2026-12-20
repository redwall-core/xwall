package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/redwall-core/xwall/v2/internal/crypto"
)

// maxURIFragmentRunes is the maximum allowed length (in Unicode runes) of an
// xwall:// URI #fragment node name.
const maxURIFragmentRunes = 128

// ErrInvalidURI indicates a malformed or incomplete xwall:// share URI.
var ErrInvalidURI = errors.New("xwall config: invalid URI")

// ParseURI parses an xwall:// share URI into a validated ClientConfig and the
// optional fragment node name. Expected v2 format:
//
//	xwall://<base64url_raw_psk>@<host>:<port>?pbk=<base64url_raw_spub>&sni=<domain>&path=<secret_path>[&split_path=<path>][&mode=stream|split|packet-up][&fp=chrome|firefox|safari|randomized][&pool=2][&idle=120s][&h2_streams=1][&dl=host:port][&cipher=aes-256-gcm]#<NodeName>
func ParseURI(raw string) (*ClientConfig, string, error) {
	if raw == "" {
		return nil, "", fmt.Errorf("%w: empty URI", ErrInvalidURI)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	if u.Scheme != "xwall" {
		return nil, "", fmt.Errorf("%w: unexpected scheme %q, want xwall", ErrInvalidURI, u.Scheme)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, "", fmt.Errorf("%w: missing PSK in userinfo", ErrInvalidURI)
	}
	if _, hasPass := u.User.Password(); hasPass {
		return nil, "", fmt.Errorf("%w: unexpected password in userinfo", ErrInvalidURI)
	}
	if u.Host == "" {
		return nil, "", fmt.Errorf("%w: missing server host:port", ErrInvalidURI)
	}
	if strings.Count(u.Host, ":") > 1 && !strings.HasPrefix(u.Host, "[") {
		return nil, "", fmt.Errorf("%w: IPv6 address in URI authority must be enclosed in square brackets: %q", ErrInvalidURI, u.Host)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, "", fmt.Errorf("%w: unexpected path %q (pass HTTP path in ?path=)", ErrInvalidURI, u.Path)
	}
	if err := validateURIFragment(u.Fragment); err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}

	q, qerr := url.ParseQuery(u.RawQuery)
	if qerr != nil {
		return nil, "", fmt.Errorf("%w: invalid query string: %w", ErrInvalidURI, qerr)
	}
	for k, vals := range q {
		switch k {
		case "pbk", "sni", "path", "split_path", "mode", "fp", "pool", "idle", "h2_streams", "dl", "cipher", "pcs", "dl_sni", "dl_pcs",
			"mc_ver", "mc_host", "mc_user", "ul_mbps":
		default:
			return nil, "", fmt.Errorf("%w: unknown query parameter %q", ErrInvalidURI, k)
		}
		if len(vals) > 1 {
			return nil, "", fmt.Errorf("%w: duplicate query parameter %q", ErrInvalidURI, k)
		}
	}
	pbk := q.Get("pbk")
	if pbk == "" {
		return nil, "", fmt.Errorf("%w: missing pbk query parameter", ErrInvalidURI)
	}

	mode := q.Get("mode")
	if mode == "xmine" {
		for _, forbidden := range []string{"path", "split_path", "sni", "fp", "h2_streams", "dl", "dl_sni", "pcs", "dl_pcs"} {
			if q.Has(forbidden) {
				return nil, "", fmt.Errorf("%w: parameter %q is not allowed in mode=xmine", ErrInvalidURI, forbidden)
			}
		}
		pool := DefaultXMinePoolSize
		if poolStr := q.Get("pool"); poolStr != "" {
			p, perr := strconv.Atoi(poolStr)
			if perr != nil || p <= 0 || p > MaxPoolSize {
				return nil, "", fmt.Errorf("%w: invalid pool parameter %q", ErrInvalidURI, poolStr)
			}
			pool = p
		}
		xmCfg := &XMineClientConfig{
			ServerAddress: q.Get("mc_host"),
			Username:      q.Get("mc_user"),
		}
		if q.Has("mc_ver") {
			verStr := q.Get("mc_ver")
			v, verr := strconv.Atoi(verStr)
			if verr != nil || v < MinXMineProtocolVersion || v > MaxXMineProtocolVersion {
				return nil, "", fmt.Errorf("%w: invalid mc_ver parameter %q", ErrInvalidURI, verStr)
			}
			xmCfg.ProtocolVersion = v
		}
		if ulStr := q.Get("ul_mbps"); ulStr != "" {
			ul, uerr := strconv.ParseFloat(ulStr, 64)
			if uerr != nil {
				return nil, "", fmt.Errorf("%w: invalid ul_mbps parameter %q", ErrInvalidURI, ulStr)
			}
			xmCfg.MaxUploadMbps = ul
		}
		cfg := &ClientConfig{
			Socks5Listen:    DefaultSocks5Listen,
			Transport:       "xmine",
			XMine:           xmCfg,
			ServerAddr:      u.Host,
			ServerPubKey:    pbk,
			PSK:             u.User.Username(),
			Cipher:          q.Get("cipher"),
			PoolSize:        pool,
			IdlePoolTimeout: q.Get("idle"),
		}
		if err := cfg.Validate(); err != nil {
			return nil, "", fmt.Errorf("%w: %w", ErrInvalidURI, err)
		}
		return cfg, u.Fragment, nil
	}

	for _, xmOnly := range []string{"mc_ver", "mc_host", "mc_user", "ul_mbps"} {
		if q.Has(xmOnly) {
			return nil, "", fmt.Errorf("%w: parameter %q requires mode=xmine", ErrInvalidURI, xmOnly)
		}
	}

	pool := DefaultPoolSize
	if poolStr := q.Get("pool"); poolStr != "" {
		p, perr := strconv.Atoi(poolStr)
		if perr != nil || p <= 0 || p > MaxPoolSize {
			return nil, "", fmt.Errorf("%w: invalid pool parameter %q", ErrInvalidURI, poolStr)
		}
		pool = p
	}

	h2Streams := DefaultH2Streams
	if stStr := q.Get("h2_streams"); stStr != "" {
		n, nerr := strconv.Atoi(stStr)
		if nerr != nil || n < 1 || n > MaxH2Streams {
			return nil, "", fmt.Errorf("%w: invalid h2_streams parameter %q", ErrInvalidURI, stStr)
		}
		h2Streams = n
	}

	pcs := q.Get("pcs")
	if strings.TrimSpace(pcs) != pcs {
		return nil, "", fmt.Errorf("%w: invalid pcs parameter %q (leading/trailing whitespace)", ErrInvalidURI, pcs)
	}
	dlPCS := q.Get("dl_pcs")
	if strings.TrimSpace(dlPCS) != dlPCS {
		return nil, "", fmt.Errorf("%w: invalid dl_pcs parameter %q (leading/trailing whitespace)", ErrInvalidURI, dlPCS)
	}

	cfg := &ClientConfig{
		Socks5Listen:          DefaultSocks5Listen,
		ServerAddr:            u.Host,
		DownlinkAddr:          q.Get("dl"),
		DownlinkSNI:           q.Get("dl_sni"),
		ServerPubKey:          pbk,
		PSK:                   u.User.Username(),
		SNI:                   q.Get("sni"),
		Path:                  q.Get("path"),
		SplitPath:             q.Get("split_path"),
		H2Mode:                q.Get("mode"),
		Fingerprint:           q.Get("fp"),
		H2Streams:             h2Streams,
		Cipher:                q.Get("cipher"),
		PoolSize:              pool,
		TLSCertSHA256:         pcs,
		DownlinkTLSCertSHA256: dlPCS,
		IdlePoolTimeout:       q.Get("idle"),
	}
	if err := cfg.Validate(); err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	return cfg, u.Fragment, nil
}

// FormatURI serializes cfg and an optional node name into the canonical v2
// xwall:// share URI format.
func FormatURI(cfg *ClientConfig, nodeName string) string {
	psk := cfg.PSK
	if psk == "" && cfg.PSKBytes != ([crypto.PSKLen]byte{}) {
		psk = base64.RawURLEncoding.EncodeToString(cfg.PSKBytes[:])
	}
	pbk := cfg.ServerPubKey
	if pbk == "" && cfg.ServerPubKeyBytes != ([crypto.KeyLen]byte{}) {
		pbk = base64.RawURLEncoding.EncodeToString(cfg.ServerPubKeyBytes[:])
	}
	if cfg.IsXMine() {
		pool := cfg.PoolSize
		if pool <= 0 {
			pool = DefaultXMinePoolSize
		}
		var b strings.Builder
		b.WriteString("xwall://")
		b.WriteString(psk)
		b.WriteByte('@')
		b.WriteString(formatURIHostPort(cfg.ServerAddr))
		b.WriteString("?mode=xmine&pbk=")
		b.WriteString(url.QueryEscape(pbk))
		if cfg.XMine != nil {
			if cfg.XMine.ProtocolVersion > 0 && cfg.XMine.ProtocolVersion != DefaultXMineProtocolVersion {
				b.WriteString("&mc_ver=")
				b.WriteString(strconv.Itoa(cfg.XMine.ProtocolVersion))
			}
			if cfg.XMine.ServerAddress != "" {
				b.WriteString("&mc_host=")
				b.WriteString(url.QueryEscape(cfg.XMine.ServerAddress))
			}
			if cfg.XMine.Username != "" {
				b.WriteString("&mc_user=")
				b.WriteString(url.QueryEscape(cfg.XMine.Username))
			}
			if cfg.XMine.MaxUploadMbps > 0 {
				b.WriteString("&ul_mbps=")
				b.WriteString(strconv.FormatFloat(cfg.XMine.MaxUploadMbps, 'f', -1, 64))
			}
		}
		if pool != DefaultXMinePoolSize {
			b.WriteString("&pool=")
			b.WriteString(strconv.Itoa(pool))
		}
		if cfg.IdlePoolTimeout != "" && cfg.IdlePoolTimeout != DefaultIdlePoolTimeout.String() {
			b.WriteString("&idle=")
			b.WriteString(url.QueryEscape(cfg.IdlePoolTimeout))
		}
		if cfg.Cipher != "" && cfg.Cipher != DefaultCipher {
			b.WriteString("&cipher=")
			b.WriteString(url.QueryEscape(cfg.Cipher))
		}
		if nodeName != "" {
			b.WriteByte('#')
			u := url.URL{Fragment: nodeName}
			b.WriteString(strings.TrimPrefix(u.String(), "#"))
		}
		return b.String()
	}

	pool := cfg.PoolSize
	if pool <= 0 {
		pool = DefaultPoolSize
	}

	var b strings.Builder
	b.WriteString("xwall://")
	b.WriteString(psk)
	b.WriteByte('@')
	b.WriteString(formatURIHostPort(cfg.ServerAddr))
	b.WriteString("?pbk=")
	b.WriteString(url.QueryEscape(pbk))
	if cfg.SNI != "" {
		b.WriteString("&sni=")
		b.WriteString(url.QueryEscape(cfg.SNI))
	}
	if cfg.Path != "" {
		b.WriteString("&path=")
		b.WriteString(url.QueryEscape(cfg.Path))
	}
	if cfg.SplitPath != "" && cfg.SplitPath != cfg.Path {
		b.WriteString("&split_path=")
		b.WriteString(url.QueryEscape(cfg.SplitPath))
	}
	if cfg.H2Mode != "" && cfg.H2Mode != DefaultH2Mode {
		b.WriteString("&mode=")
		b.WriteString(url.QueryEscape(cfg.H2Mode))
	}
	if cfg.Fingerprint != "" && cfg.Fingerprint != DefaultFingerprint {
		b.WriteString("&fp=")
		b.WriteString(url.QueryEscape(cfg.Fingerprint))
	}
	if pool != DefaultPoolSize {
		b.WriteString("&pool=")
		b.WriteString(strconv.Itoa(pool))
	}
	if cfg.IdlePoolTimeout != "" && cfg.IdlePoolTimeout != DefaultIdlePoolTimeout.String() {
		b.WriteString("&idle=")
		b.WriteString(url.QueryEscape(cfg.IdlePoolTimeout))
	}
	if cfg.H2Streams > 0 && cfg.H2Streams != DefaultH2Streams {
		b.WriteString("&h2_streams=")
		b.WriteString(strconv.Itoa(cfg.H2Streams))
	}
	if cfg.Cipher != "" && cfg.Cipher != DefaultCipher {
		b.WriteString("&cipher=")
		b.WriteString(url.QueryEscape(cfg.Cipher))
	}
	if cfg.TLSCertSHA256 != "" {
		b.WriteString("&pcs=")
		b.WriteString(url.QueryEscape(strings.ToLower(strings.TrimSpace(cfg.TLSCertSHA256))))
	}
	if cfg.DownlinkAddr != "" {
		b.WriteString("&dl=")
		b.WriteString(url.QueryEscape(cfg.DownlinkAddr))
		if cfg.DownlinkSNI != "" {
			b.WriteString("&dl_sni=")
			b.WriteString(url.QueryEscape(cfg.DownlinkSNI))
		}
		if cfg.DownlinkTLSCertSHA256 != "" {
			b.WriteString("&dl_pcs=")
			b.WriteString(url.QueryEscape(strings.ToLower(strings.TrimSpace(cfg.DownlinkTLSCertSHA256))))
		}
	}
	if nodeName != "" {
		b.WriteByte('#')
		u := url.URL{Fragment: nodeName}
		b.WriteString(strings.TrimPrefix(u.String(), "#"))
	}
	return b.String()
}

func formatURIHostPort(addr string) string {
	addr = strings.TrimSpace(addr)
	if !strings.HasPrefix(addr, "[") && strings.Count(addr, ":") >= 2 {
		if ip, err := netip.ParseAddr(addr); err == nil && ip.Is6() {
			addr = "[" + addr + "]"
		}
	}
	if !strings.Contains(addr, "%") {
		return addr
	}
	u := url.URL{Host: addr}
	return strings.TrimPrefix(u.String(), "//")
}

func validateURIFragment(frag string) error {
	if frag == "" {
		return nil
	}
	if !utf8.ValidString(frag) {
		return fmt.Errorf("fragment contains invalid UTF-8")
	}
	if utf8.RuneCountInString(frag) > maxURIFragmentRunes {
		return fmt.Errorf("fragment exceeds %d characters", maxURIFragmentRunes)
	}
	for _, r := range frag {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("fragment contains control or format character U+%04X", r)
		}
	}
	return nil
}
