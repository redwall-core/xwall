package config

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func genTestKeys(t *testing.T) (privB64, pubB64, pskB64 string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(priv.Bytes()), enc.EncodeToString(priv.PublicKey().Bytes()), enc.EncodeToString(psk)
}

func TestServerConfigValidation(t *testing.T) {
	privB64, _, pskB64 := genTestKeys(t)

	// Default h2c on unix socket succeeds.
	cfg := &ServerConfig{
		Listen:     "unix:/dev/shm/xwall-test.sock",
		Path:       "/secret-tun",
		PrivateKey: privB64,
		PSK:        pskB64,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid h2c unix config rejected: %v", err)
	}
	if cfg.Transport != "h2c" {
		t.Fatalf("Transport = %q, want h2c", cfg.Transport)
	}

	// Missing path fails.
	bad := &ServerConfig{Listen: "127.0.0.1:8443", PrivateKey: privB64, PSK: pskB64}
	if err := bad.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for missing path, got %v", err)
	}

	// Path without leading slash fails.
	bad.Path = "secret"
	if err := bad.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for relative path, got %v", err)
	}

	// Standalone tls requires cert & key and rejects unix:.
	tlsUnix := &ServerConfig{
		Listen:     "unix:/tmp/a.sock",
		Transport:  "tls",
		Path:       "/secret",
		TLSCert:    "cert.pem",
		TLSKey:     "key.pem",
		PrivateKey: privB64,
		PSK:        pskB64,
	}
	if err := tlsUnix.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for tls+unix, got %v", err)
	}

	// Mutually exclusive decoy_root & decoy_url.
	bothDecoy := &ServerConfig{
		Listen:     "127.0.0.1:8443",
		Transport:  "h2c",
		Path:       "/secret",
		DecoyRoot:  "/var/www/html",
		DecoyURL:   "http://127.0.0.1:8080",
		PrivateKey: privB64,
		PSK:        pskB64,
	}
	if err := bothDecoy.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for decoy_root+decoy_url, got %v", err)
	}
}

func TestClientConfigDefaultsAndSNI(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)

	// Domain ServerAddr automatically sets SNI when omitted and applies v2 defaults.
	cfg := &ClientConfig{
		ServerAddr:   "edge.example.com:443",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		Path:         "/secret-path",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.PoolSize != 2 {
		t.Fatalf("Default PoolSize = %d, want 2", cfg.PoolSize)
	}
	if cfg.SNI != "edge.example.com" {
		t.Fatalf("SNI = %q, want edge.example.com", cfg.SNI)
	}
	if cfg.H2Mode != "stream" || cfg.Fingerprint != "chrome" || cfg.H2Streams != 1 || cfg.Cipher != "aes-256-gcm" {
		t.Fatalf("unexpected defaults: mode=%q fp=%q streams=%d cipher=%q", cfg.H2Mode, cfg.Fingerprint, cfg.H2Streams, cfg.Cipher)
	}

	// IP ServerAddr without SNI MUST fail (no hardcoded fake SNI).
	ipNoSNI := &ClientConfig{
		ServerAddr:   "203.0.113.10:443",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		Path:         "/secret-path",
	}
	if err := ipNoSNI.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for IP without SNI, got %v", err)
	}

	// Strict lowercase LDH SNI validation.
	for _, invalid := range []string{"_bad.example.com", "Bad.Example.com", "-lead.example.com", "trail-.example.com", "a..b.com", "127.0.0.1"} {
		if err := validateSNI(invalid); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("validateSNI(%q) = %v, want ErrInvalidConfig", invalid, err)
		}
	}
}

func TestURIRoundTrip(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	cfg := &ClientConfig{
		ServerAddr:      "198.51.100.10:443",
		DownlinkAddr:    "cdn.example.com:443",
		ServerPubKey:    pubB64,
		PSK:             pskB64,
		SNI:             "edge.example.com",
		Path:            "/v2_secret/h2",
		H2Mode:          "split",
		Fingerprint:     "firefox",
		H2Streams:       2,
		Cipher:          "aes-256-gcm",
		PoolSize:        2,
		IdlePoolTimeout: "90s",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	raw := FormatURI(cfg, "Node 1")
	if strings.Contains(raw, "cloudflare") {
		t.Fatalf("unexpected default SNI in URI: %s", raw)
	}
	parsed, name, err := ParseURI(raw)
	if err != nil {
		t.Fatalf("ParseURI(%q) error: %v", raw, err)
	}
	if name != "Node 1" {
		t.Fatalf("name = %q, want Node 1", name)
	}
	if parsed.SNI != cfg.SNI || parsed.Path != cfg.Path || parsed.H2Mode != "split" ||
		parsed.Fingerprint != "firefox" || parsed.H2Streams != 2 ||
		parsed.Cipher != "aes-256-gcm" || parsed.PoolSize != 2 ||
		parsed.DownlinkAddr != cfg.DownlinkAddr || parsed.IdlePoolTimeout != "90s" {
		t.Fatalf("parsed URI mismatch: %+v vs %+v", parsed, cfg)
	}
}

func TestURIFormatParseZonedIPv6RoundTrip(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	cfg := &ClientConfig{
		ServerAddr:   "[fe80::1%eth0]:443",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		SNI:          "edge.example.com",
		Path:         "/v2/zoned",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	raw := FormatURI(cfg, "zoned")
	if !strings.Contains(raw, "%25eth0") {
		t.Fatalf("zoned IPv6 host was not percent-escaped in URI: %q", raw)
	}
	parsed, name, err := ParseURI(raw)
	if err != nil {
		t.Fatalf("ParseURI(FormatURI(zoned IPv6)) error: %v (uri=%q)", err, raw)
	}
	if name != "zoned" {
		t.Fatalf("name = %q, want zoned", name)
	}
	if parsed.ServerAddr != cfg.ServerAddr {
		t.Fatalf("ServerAddr round trip = %q, want %q (uri=%q)", parsed.ServerAddr, cfg.ServerAddr, raw)
	}
}

func TestClientConfigRejectsNonContributoryServerPublicKey(t *testing.T) {
	_, _, pskB64 := genTestKeys(t)
	zeroPub := base64.RawURLEncoding.EncodeToString(make([]byte, crypto.KeyLen))
	cfg := &ClientConfig{
		ServerAddr:   "198.51.100.10:443",
		ServerPubKey: zeroPub,
		PSK:          pskB64,
		SNI:          "edge.example.com",
		Path:         "/v2/secret",
	}
	if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Validate accepted all-zero low-order server_pub_key: %v", err)
	}

	rawURI := "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + zeroPub + "&sni=edge.example.com&path=/v2/secret"
	if _, _, err := ParseURI(rawURI); !errors.Is(err, ErrInvalidURI) {
		t.Fatalf("ParseURI accepted all-zero low-order pbk: %v", err)
	}
}

func TestConfigRejectsWeakPSK(t *testing.T) {
	privB64, pubB64, _ := genTestKeys(t)
	enc := base64.RawURLEncoding

	allZero := enc.EncodeToString(make([]byte, crypto.PSKLen))
	singleRepeat := enc.EncodeToString(bytes.Repeat([]byte{0x42}, crypto.PSKLen))
	lowDistinct := make([]byte, crypto.PSKLen)
	for i := range lowDistinct {
		lowDistinct[i] = byte(i % 11) // only 11 distinct bytes (< 12)
	}
	lowDistinctB64 := enc.EncodeToString(lowDistinct)

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"all-zero", allZero},
		{"single-byte", singleRepeat},
		{"11-distinct", lowDistinctB64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodePSK(tc.raw); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("DecodePSK accepted weak PSK %s: %v", tc.name, err)
			}
			srv := &ServerConfig{
				Listen:     "127.0.0.1:8443",
				PrivateKey: privB64,
				PSK:        tc.raw,
				Path:       "/v2/test-secret",
			}
			if err := srv.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("ServerConfig.Validate accepted weak PSK %s: %v", tc.name, err)
			}
			multiSrv := &ServerConfig{
				Listen:     "127.0.0.1:8443",
				PrivateKey: privB64,
				Users:      []UserConfig{{Name: "alice", PSK: tc.raw}},
				Path:       "/v2/test-secret",
			}
			if err := multiSrv.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("multi-user ServerConfig.Validate accepted weak PSK %s: %v", tc.name, err)
			}
			cli := &ClientConfig{
				ServerAddr:   "198.51.100.10:443",
				ServerPubKey: pubB64,
				PSK:          tc.raw,
				SNI:          "edge.example.com",
				Path:         "/v2/test-secret",
			}
			if err := cli.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("ClientConfig.Validate accepted weak PSK %s: %v", tc.name, err)
			}
		})
	}

	// Weak patterns that must be rejected:
	// 1. 12 distinct bytes (< 16)
	weak12 := make([]byte, crypto.PSKLen)
	for i := range weak12 {
		weak12[i] = byte(i % 12)
	}
	if _, err := DecodePSK(enc.EncodeToString(weak12)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("DecodePSK accepted 12-distinct-byte PSK: %v", err)
	}
	// 2. Long zero run (21x 0x00 || 0x01..0x0b)
	zeroRun := make([]byte, crypto.PSKLen)
	for i := 21; i < crypto.PSKLen; i++ {
		zeroRun[i] = byte(i - 20)
	}
	if _, err := DecodePSK(enc.EncodeToString(zeroRun)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("DecodePSK accepted zero-run PSK: %v", err)
	}
	// 3. Constant arithmetic progression (0x00..0x1f)
	seqKey := make([]byte, crypto.PSKLen)
	for i := range seqKey {
		seqKey[i] = byte(i)
	}
	if _, err := DecodePSK(enc.EncodeToString(seqKey)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("DecodePSK accepted sequential PSK: %v", err)
	}

	// Boundary: 16 distinct non-sequential bytes without long zero run succeeds DecodePSK.
	okBytes := make([]byte, crypto.PSKLen)
	for i := range okBytes {
		okBytes[i] = byte(1 + (i % 16))
	}
	if _, err := DecodePSK(enc.EncodeToString(okBytes)); err != nil {
		t.Fatalf("DecodePSK rejected 16-distinct-byte boundary PSK: %v", err)
	}
}

func TestSOCKS5NonLoopbackRequiresAllowInsecureBind(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	for _, addr := range []string{"0.0.0.0:10808", "[::]:10808", "192.168.1.10:10808"} {
		cfg := &ClientConfig{
			Socks5Listen: addr,
			ServerAddr:   "198.51.100.10:443",
			ServerPubKey: pubB64,
			PSK:          pskB64,
			SNI:          "edge.example.com",
			Path:         "/v2/test-secret",
		}
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for non-loopback socks5_listen %q without AllowInsecureBind, got %v", addr, err)
		}
		cfg.AllowInsecureBind = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected AllowInsecureBind=true to permit %q, got %v", addr, err)
		}
	}
}

func TestURIRejectsDuplicateKeys(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	dupURI := "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 + "&sni=a.example.com&sni=b.example.com&path=/v2/test-secret"
	if _, _, err := ParseURI(dupURI); !errors.Is(err, ErrInvalidURI) {
		t.Fatalf("expected ErrInvalidURI on duplicate query parameter, got %v", err)
	}
}

func TestExampleConfigsAreValidJSON(t *testing.T) {
	files := []struct {
		name string
		dst  any
	}{
		{name: "client.example.json", dst: &ClientConfig{}},
		{name: "server.example.json", dst: &ServerConfig{}},
	}
	for _, tc := range files {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", tc.name))
		if err != nil {
			t.Fatalf("read %s: %v", tc.name, err)
		}
		if err := json.Unmarshal(raw, tc.dst); err != nil {
			t.Fatalf("invalid JSON in %s: %v", tc.name, err)
		}
	}
}

func TestServerConfigRejectsLowEntropyPrivateKey(t *testing.T) {
	_, _, pskB64 := genTestKeys(t)
	enc := base64.RawURLEncoding

	weakPrivs := []struct {
		name string
		raw  string
	}{
		{"all-zero", enc.EncodeToString(make([]byte, crypto.KeyLen))},
		{"all-0xff", enc.EncodeToString(bytes.Repeat([]byte{0xff}, crypto.KeyLen))},
		{"repeat-0x01", enc.EncodeToString(bytes.Repeat([]byte{0x01}, crypto.KeyLen))},
	}

	for _, tc := range weakPrivs {
		t.Run(tc.name, func(t *testing.T) {
			srv := &ServerConfig{
				Listen:     "127.0.0.1:8443",
				PrivateKey: tc.raw,
				PSK:        pskB64,
				Path:       "/v2/test-secret",
			}
			if err := srv.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("ServerConfig.Validate accepted weak private_key %s: %v", tc.name, err)
			}
		})
	}
}

func TestClientConfigTLSCertSHA256Validation(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	newCfg := func(pin string) *ClientConfig {
		return &ClientConfig{
			ServerAddr:    "198.51.100.10:443",
			ServerPubKey:  pubB64,
			PSK:           pskB64,
			SNI:           "edge.example.com",
			Path:          "/v2/test-secret",
			TLSCertSHA256: pin,
		}
	}

	validUpper := strings.Repeat("AB", 32)
	cfg := newCfg(validUpper)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid 64-hex tls_cert_sha256 rejected: %v", err)
	}
	if cfg.TLSCertSHA256 != strings.ToLower(validUpper) {
		t.Fatalf("tls_cert_sha256 not normalized to lowercase: %q", cfg.TLSCertSHA256)
	}

	for _, bad := range []string{"abcd", strings.Repeat("z", 64), strings.Repeat("ab", 33)} {
		if err := newCfg(bad).Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for bad tls_cert_sha256 %q, got %v", bad, err)
		}
	}
}

func TestURIPCSAndDownlinkParams(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	upPin := strings.Repeat("a1", 32)
	dlPin := strings.Repeat("b2", 32)

	rawURI := "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 +
		"&sni=up.example.com&path=/v2/down&split_path=/v2/up&mode=split" +
		"&dl=198.51.100.20:443&pcs=" + upPin + "&dl_sni=dl.example.com&dl_pcs=" + dlPin + "#DualNode"

	cfg, name, err := ParseURI(rawURI)
	if err != nil {
		t.Fatalf("ParseURI with pcs/dl_sni/dl_pcs failed: %v", err)
	}
	if name != "DualNode" {
		t.Fatalf("node name = %q, want DualNode", name)
	}
	if cfg.TLSCertSHA256 != upPin {
		t.Fatalf("TLSCertSHA256 = %q, want %q", cfg.TLSCertSHA256, upPin)
	}
	if cfg.DownlinkSNI != "dl.example.com" {
		t.Fatalf("DownlinkSNI = %q, want dl.example.com", cfg.DownlinkSNI)
	}
	if cfg.DownlinkTLSCertSHA256 != dlPin {
		t.Fatalf("DownlinkTLSCertSHA256 = %q, want %q", cfg.DownlinkTLSCertSHA256, dlPin)
	}

	formatted := FormatURI(cfg, name)
	cfg2, name2, err := ParseURI(formatted)
	if err != nil {
		t.Fatalf("ParseURI(FormatURI) failed: %v (uri=%q)", err, formatted)
	}
	if name2 != name || cfg2.TLSCertSHA256 != upPin || cfg2.DownlinkSNI != "dl.example.com" || cfg2.DownlinkTLSCertSHA256 != dlPin {
		t.Fatalf("FormatURI/ParseURI round-trip mismatch: got name=%q pcs=%q dl_sni=%q dl_pcs=%q",
			name2, cfg2.TLSCertSHA256, cfg2.DownlinkSNI, cfg2.DownlinkTLSCertSHA256)
	}

	// Reject dl_sni and dl_pcs when dl is omitted.
	noDLWithSNI := "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 +
		"&sni=up.example.com&path=/v2/down&mode=split&dl_sni=dl.example.com"
	if _, _, err := ParseURI(noDLWithSNI); !errors.Is(err, ErrInvalidURI) {
		t.Fatalf("expected ErrInvalidURI for dl_sni without dl, got %v", err)
	}
	noDLWithPCS := "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 +
		"&sni=up.example.com&path=/v2/down&mode=split&dl_pcs=" + dlPin
	if _, _, err := ParseURI(noDLWithPCS); !errors.Is(err, ErrInvalidURI) {
		t.Fatalf("expected ErrInvalidURI for dl_pcs without dl, got %v", err)
	}

	// Reject leading/trailing whitespace in pcs and dl_pcs (canonical URI strictness).
	for _, tc := range []struct {
		name string
		uri  string
	}{
		{
			name: "pcs_leading_space",
			uri:  "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 + "&sni=up.example.com&path=/v2/down&pcs=%20" + upPin,
		},
		{
			name: "pcs_trailing_space",
			uri:  "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 + "&sni=up.example.com&path=/v2/down&pcs=" + upPin + "%20",
		},
		{
			name: "dl_pcs_leading_space",
			uri:  "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 + "&sni=up.example.com&path=/v2/down&mode=split&dl=198.51.100.20:443&dl_pcs=%20" + dlPin,
		},
		{
			name: "dl_pcs_trailing_space",
			uri:  "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 + "&sni=up.example.com&path=/v2/down&mode=split&dl=198.51.100.20:443&dl_pcs=" + dlPin + "%09",
		},
	} {
		if _, _, err := ParseURI(tc.uri); !errors.Is(err, ErrInvalidURI) {
			t.Fatalf("%s: expected ErrInvalidURI for whitespace in pcs/dl_pcs, got %v", tc.name, err)
		}
	}
}

func TestPacketUpConfigValidationAndURIRoundTrip(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	upPin := strings.Repeat("c3", 32)
	dlPin := strings.Repeat("d4", 32)

	cfg := &ClientConfig{
		ServerAddr:            "198.51.100.10:443",
		DownlinkAddr:          "198.51.100.20:443",
		SNI:                   "up.example.com",
		DownlinkSNI:           "dl.example.com",
		TLSCertSHA256:         upPin,
		DownlinkTLSCertSHA256: dlPin,
		ServerPubKey:          pubB64,
		PSK:                   pskB64,
		Path:                  "/v2/down",
		SplitPath:             "/v2/up",
		H2Mode:                "packet-up",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid packet-up config rejected: %v", err)
	}
	if !cfg.IsPacketUpMode() || cfg.IsSplitMode() {
		t.Fatalf("mode helpers: IsPacketUpMode=%v IsSplitMode=%v", cfg.IsPacketUpMode(), cfg.IsSplitMode())
	}
	if cfg.CarrierMode() != crypto.CarrierH2Split {
		t.Fatalf("CarrierMode = %v, want CarrierH2Split", cfg.CarrierMode())
	}
	if cfg.MaxEachPostBytes != DefaultMaxEachPostBytes || cfg.PacketUpConcurrency != DefaultPacketUpConcurrency {
		t.Fatalf("defaults: MaxEachPostBytes=%d PacketUpConcurrency=%d", cfg.MaxEachPostBytes, cfg.PacketUpConcurrency)
	}

	raw := FormatURI(cfg, "PacketUpNode")
	parsed, name, err := ParseURI(raw)
	if err != nil {
		t.Fatalf("ParseURI(packet-up) failed: %v (uri=%q)", err, raw)
	}
	if name != "PacketUpNode" || parsed.H2Mode != "packet-up" || parsed.SplitPath != "/v2/up" || parsed.DownlinkAddr != "198.51.100.20:443" {
		t.Fatalf("packet-up URI round-trip mismatch: name=%q cfg=%+v", name, parsed)
	}

	// Out-of-range and wrong-mode checks.
	for _, bad := range []*ClientConfig{
		{ServerAddr: "edge.example.com:443", ServerPubKey: pubB64, PSK: pskB64, Path: "/p", H2Mode: "stream", MaxEachPostBytes: 131072},
		{ServerAddr: "edge.example.com:443", ServerPubKey: pubB64, PSK: pskB64, Path: "/p", H2Mode: "stream", PacketUpConcurrency: 2},
		{ServerAddr: "edge.example.com:443", ServerPubKey: pubB64, PSK: pskB64, Path: "/p", H2Mode: "packet-up", MaxEachPostBytes: 1024},
		{ServerAddr: "edge.example.com:443", ServerPubKey: pubB64, PSK: pskB64, Path: "/p", H2Mode: "packet-up", MaxEachPostBytes: 8 << 20},
		{ServerAddr: "edge.example.com:443", ServerPubKey: pubB64, PSK: pskB64, Path: "/p", H2Mode: "packet-up", PacketUpConcurrency: 5},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for %+v, got %v", bad, err)
		}
	}
}

func TestXDropConfigValidation(t *testing.T) {
	privB64, pubB64, pskB64 := genTestKeys(t)

	validXDrop := func() *XDropConfig {
		jitter := 25
		return &XDropConfig{
			Backend:        "s3",
			Endpoint:       "https://storage.yandexcloud.net",
			Region:         "ru-central1",
			Bucket:         "example-bucket",
			Prefix:         "sync",
			AccessKey:      "YOUR_ACCESS_KEY",
			SecretKey:      "YOUR_SECRET_KEY",
			Preset:         "balanced",
			NightHours:     "23:00-07:00",
			NightUTCOffset: 3,
			NightScale:     3,
			PollJitterPct:  &jitter,
			DiscoveryMode:  "auto",
		}
	}

	srv := &ServerConfig{
		Transport:  "xdrop",
		PrivateKey: privB64,
		PSK:        pskB64,
		XDrop:      validXDrop(),
	}
	if err := srv.Validate(); err != nil {
		t.Fatalf("valid xdrop server config rejected: %v", err)
	}

	cli := &ClientConfig{
		Transport:    "xdrop",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		XDrop:        validXDrop(),
	}
	if err := cli.Validate(); err != nil {
		t.Fatalf("valid xdrop client config rejected: %v", err)
	}
	if cli.CarrierMode() != crypto.CarrierBlobAsync {
		t.Fatalf("CarrierMode() = %v, want CarrierBlobAsync", cli.CarrierMode())
	}
	if cli.PoolSize != 1 {
		t.Fatalf("default xdrop PoolSize = %d, want 1", cli.PoolSize)
	}

	// Verify example files parse cleanly as valid JSON.
	for _, tc := range []struct {
		name string
		dst  any
	}{
		{"xdrop-server.example.json", &ServerConfig{}},
		{"xdrop-client.example.json", &ClientConfig{}},
		{"xdrop-gdrive.example.json", &ClientConfig{}},
		{"xdrop-s3-iam-policy.example.json", &map[string]any{}},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", tc.name))
		if err != nil {
			t.Fatalf("read %s: %v", tc.name, err)
		}
		if err := json.Unmarshal(raw, tc.dst); err != nil {
			t.Fatalf("invalid JSON in %s: %v", tc.name, err)
		}
	}

	// Out-of-range checks.
	badJitter := 51
	badCases := []*XDropConfig{
		func() *XDropConfig { x := validXDrop(); x.NightUTCOffset = 15; return x }(),
		func() *XDropConfig { x := validXDrop(); x.NightUTCOffset = -13; return x }(),
		func() *XDropConfig { x := validXDrop(); x.NightScale = 7; return x }(),
		func() *XDropConfig { x := validXDrop(); x.PollJitterPct = &badJitter; return x }(),
		func() *XDropConfig { x := validXDrop(); x.SegmentBytes = 1024; return x }(),
		func() *XDropConfig { x := validXDrop(); x.Preset = "turbo"; return x }(),
		func() *XDropConfig { x := validXDrop(); x.Endpoint = "http://insecure.example.com"; return x }(),
		func() *XDropConfig {
			x := validXDrop()
			x.TokenTLSCertSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			return x
		}(),
	}
	for i, bx := range badCases {
		c := &ClientConfig{Transport: "xdrop", ServerPubKey: pubB64, PSK: pskB64, XDrop: bx}
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d: expected ErrInvalidConfig, got %v", i, err)
		}
	}
}

func TestXMineServerConfigMultilineMOTD(t *testing.T) {
	maxP := 40
	okCfg := &XMineServerConfig{
		ProtocolVersion: 774,
		VersionName:     "1.21.11",
		MOTD:            "§aNordic SMP §8| §fVanilla 1.21+\n§7Survival & Redstone §8• §eEU-North",
		MaxPlayers:      &maxP,
	}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("expected two-line MOTD with LF to be valid, got: %v", err)
	}
	for _, bad := range []string{"Line1\r\nLine2", "Null\x00Byte", "Bell\x07Char", "NEL\u0085Char", "BadUTF8\xc0\xaf"} {
		badCfg := &XMineServerConfig{MOTD: bad}
		if err := badCfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected MOTD %q to fail validation, got: %v", bad, err)
		}
	}
}

func TestXMineConfigJSONUnmarshalAndValidate(t *testing.T) {
	t.Run("server_protocol_version_774_preserved", func(t *testing.T) {
		var cfg XMineServerConfig
		if err := json.Unmarshal([]byte(`{"protocol_version":774,"version_name":"1.21.11"}`), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if cfg.ProtocolVersion != 774 {
			t.Fatalf("after unmarshal: got protocol_version=%d, want 774", cfg.ProtocolVersion)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if cfg.ProtocolVersion != 774 {
			t.Fatalf("after validate: got protocol_version=%d, want 774", cfg.ProtocolVersion)
		}
	})

	t.Run("server_protocol_version_zero_rejected", func(t *testing.T) {
		var cfg XMineServerConfig
		if err := json.Unmarshal([]byte(`{"protocol_version":0}`), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for protocol_version=0, got %v", err)
		}
	})

	t.Run("server_protocol_version_omitted_defaults_to_777", func(t *testing.T) {
		var cfg XMineServerConfig
		if err := json.Unmarshal([]byte(`{}`), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if cfg.ProtocolVersion != DefaultXMineProtocolVersion {
			t.Fatalf("got protocol_version=%d, want %d", cfg.ProtocolVersion, DefaultXMineProtocolVersion)
		}
	})

	t.Run("server_max_players_zero_and_67", func(t *testing.T) {
		var cfg0 XMineServerConfig
		if err := json.Unmarshal([]byte(`{"max_players":0}`), &cfg0); err != nil {
			t.Fatalf("unmarshal 0: %v", err)
		}
		if err := cfg0.Validate(); err != nil {
			t.Fatalf("validate 0: %v", err)
		}
		if cfg0.MaxPlayers == nil || *cfg0.MaxPlayers != 0 || cfg0.EffectiveMaxPlayers() != 0 {
			t.Fatalf("expected max_players=0, got %v", cfg0.MaxPlayers)
		}

		var cfg67 XMineServerConfig
		if err := json.Unmarshal([]byte(`{"max_players":67}`), &cfg67); err != nil {
			t.Fatalf("unmarshal 67: %v", err)
		}
		if err := cfg67.Validate(); err != nil {
			t.Fatalf("validate 67: %v", err)
		}
		if cfg67.MaxPlayers == nil || *cfg67.MaxPlayers != 67 || cfg67.EffectiveMaxPlayers() != 67 {
			t.Fatalf("expected max_players=67, got %v", cfg67.MaxPlayers)
		}
	})

	t.Run("server_enforces_secure_chat_optional", func(t *testing.T) {
		var cfgDefault XMineServerConfig
		if err := json.Unmarshal([]byte(`{}`), &cfgDefault); err != nil {
			t.Fatalf("unmarshal default: %v", err)
		}
		if err := cfgDefault.Validate(); err != nil {
			t.Fatalf("validate default: %v", err)
		}
		if cfgDefault.EnforcesSecureChat != nil || !cfgDefault.EffectiveEnforcesSecureChat() {
			t.Fatalf("expected default enforces_secure_chat=true, got ptr=%v eff=%v", cfgDefault.EnforcesSecureChat, cfgDefault.EffectiveEnforcesSecureChat())
		}

		var cfgFalse XMineServerConfig
		if err := json.Unmarshal([]byte(`{"enforces_secure_chat":false}`), &cfgFalse); err != nil {
			t.Fatalf("unmarshal false: %v", err)
		}
		if err := cfgFalse.Validate(); err != nil {
			t.Fatalf("validate false: %v", err)
		}
		if cfgFalse.EnforcesSecureChat == nil || cfgFalse.EffectiveEnforcesSecureChat() {
			t.Fatalf("expected enforces_secure_chat=false, got ptr=%v eff=%v", cfgFalse.EnforcesSecureChat, cfgFalse.EffectiveEnforcesSecureChat())
		}

		var cfgTrue XMineServerConfig
		if err := json.Unmarshal([]byte(`{"enforces_secure_chat":true}`), &cfgTrue); err != nil {
			t.Fatalf("unmarshal true: %v", err)
		}
		if err := cfgTrue.Validate(); err != nil {
			t.Fatalf("validate true: %v", err)
		}
		if cfgTrue.EnforcesSecureChat == nil || !cfgTrue.EffectiveEnforcesSecureChat() {
			t.Fatalf("expected enforces_secure_chat=true, got ptr=%v eff=%v", cfgTrue.EnforcesSecureChat, cfgTrue.EffectiveEnforcesSecureChat())
		}
	})

	t.Run("client_protocol_version_774_preserved", func(t *testing.T) {
		var cfg XMineClientConfig
		if err := json.Unmarshal([]byte(`{"protocol_version":774}`), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if cfg.ProtocolVersion != 774 {
			t.Fatalf("after unmarshal: got protocol_version=%d, want 774", cfg.ProtocolVersion)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if cfg.ProtocolVersion != 774 {
			t.Fatalf("after validate: got protocol_version=%d, want 774", cfg.ProtocolVersion)
		}
	})

	t.Run("client_protocol_version_zero_rejected", func(t *testing.T) {
		var cfg XMineClientConfig
		if err := json.Unmarshal([]byte(`{"protocol_version":0}`), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for protocol_version=0, got %v", err)
		}
	})

	t.Run("client_protocol_version_omitted_defaults_to_777", func(t *testing.T) {
		var cfg XMineClientConfig
		if err := json.Unmarshal([]byte(`{}`), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if cfg.ProtocolVersion != DefaultXMineProtocolVersion {
			t.Fatalf("got protocol_version=%d, want %d", cfg.ProtocolVersion, DefaultXMineProtocolVersion)
		}
	})
}
