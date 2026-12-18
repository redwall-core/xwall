package config

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestXMineConfigAndURIRoundTrip(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	pskB64 := base64.RawURLEncoding.EncodeToString(psk[:])

	// 1. ServerConfig defaults and validation for transport: "xmine".
	srvCfg := &ServerConfig{
		Listen:     "0.0.0.0:25565",
		Transport:  "xmine",
		PrivateKey: privB64,
		PSK:        pskB64,
	}
	if verr := srvCfg.Validate(); verr != nil {
		t.Fatalf("ServerConfig.Validate: %v", verr)
	}
	if srvCfg.XMine == nil || srvCfg.XMine.ProtocolVersion != DefaultXMineProtocolVersion || srvCfg.XMine.EffectiveMaxPlayers() != 20 {
		t.Fatalf("unexpected xmine server defaults: %+v", srvCfg.XMine)
	}

	// 2. ClientConfig defaults (pool_size=1, bare host for SRV).
	cliCfg := &ClientConfig{
		Transport:    "xmine",
		ServerAddr:   "play.example.com",
		ServerPubKey: pubB64,
		PSK:          pskB64,
	}
	if verr := cliCfg.Validate(); verr != nil {
		t.Fatalf("ClientConfig.Validate bare host: %v", verr)
	}
	if cliCfg.PoolSize != 1 || cliCfg.CarrierMode() != crypto.CarrierXMine {
		t.Fatalf("unexpected xmine client defaults: pool=%d mode=%v", cliCfg.PoolSize, cliCfg.CarrierMode())
	}

	// 3. xwall://...?mode=xmine URI round-trip.
	rawURI := "xwall://" + pskB64 + "@play.example.com:25565?mode=xmine&pbk=" + pubB64 +
		"&mc_ver=778&mc_host=mc.example.org&mc_user=Steve_99&ul_mbps=4.5&pool=2&cipher=chacha20-poly1305#MC-Node-1"
	parsed, nodeName, err := ParseURI(rawURI)
	if err != nil {
		t.Fatalf("ParseURI(xmine): %v", err)
	}
	if nodeName != "MC-Node-1" {
		t.Fatalf("nodeName=%q, want MC-Node-1", nodeName)
	}
	if !parsed.IsXMine() || parsed.PoolSize != 2 || parsed.Cipher != "chacha20-poly1305" {
		t.Fatalf("unexpected parsed xmine cfg: %+v", parsed)
	}
	if parsed.XMine.ProtocolVersion != 778 || parsed.XMine.ServerAddress != "mc.example.org" ||
		parsed.XMine.Username != "Steve_99" || parsed.XMine.MaxUploadMbps != 4.5 {
		t.Fatalf("unexpected parsed xmine block: %+v", parsed.XMine)
	}

	formatted := FormatURI(parsed, nodeName)
	reparsed, nodeName2, err := ParseURI(formatted)
	if err != nil {
		t.Fatalf("re-ParseURI(%q): %v", formatted, err)
	}
	if nodeName2 != nodeName || reparsed.ServerAddr != parsed.ServerAddr ||
		reparsed.XMine.ProtocolVersion != parsed.XMine.ProtocolVersion ||
		reparsed.XMine.ServerAddress != parsed.XMine.ServerAddress ||
		reparsed.XMine.Username != parsed.XMine.Username ||
		reparsed.XMine.MaxUploadMbps != parsed.XMine.MaxUploadMbps ||
		reparsed.PoolSize != parsed.PoolSize || reparsed.Cipher != parsed.Cipher {
		t.Fatalf("URI round-trip mismatch:\n got: %+v (%+v)\nwant: %+v (%+v)", reparsed, reparsed.XMine, parsed, parsed.XMine)
	}

	// 4. Negative validator tests.
	base := "xwall://" + pskB64 + "@play.example.com:25565?mode=xmine&pbk=" + pubB64
	badURIs := []struct {
		name string
		uri  string
	}{
		{"forbid_path", base + "&path=/secret"},
		{"forbid_split_path", base + "&split_path=/up"},
		{"forbid_sni", base + "&sni=example.com"},
		{"forbid_fp", base + "&fp=chrome"},
		{"forbid_h2_streams", base + "&h2_streams=2"},
		{"bad_mc_ver_low", base + "&mc_ver=765"},
		{"bad_mc_ver_zero", base + "&mc_ver=0"},
		{"bad_mc_ver_empty", base + "&mc_ver="},
		{"bad_mc_ver_nonnum", base + "&mc_ver=abc"},
		{"bad_mc_host_c1", base + "&mc_host=play.example.com%C2%85"},
		{"bad_mc_host_utf8", base + "&mc_host=play.%C0%AFexample.com"},
		{"bad_mc_user_short", base + "&mc_user=ab"},
		{"bad_mc_user_long", base + "&mc_user=abcdefghijklmnopq"},
		{"bad_mc_user_chars", base + "&mc_user=Steve-1"},
		{"bad_ul_mbps_low", base + "&ul_mbps=0.1"},
		{"bad_ul_mbps_high", base + "&ul_mbps=1001"},
		{"bad_ul_mbps_neg", base + "&ul_mbps=-4"},
		{"bad_ul_mbps_nan", base + "&ul_mbps=NaN"},
		{"bad_fragment_ctrl", base + "#Bad%0ANode"},
		{"bad_fragment_long", base + "#" + strings.Repeat("a", 129)},
		{"xmine_param_in_h2", "xwall://" + pskB64 + "@play.example.com:443?pbk=" + pubB64 + "&sni=play.example.com&path=/tun&mc_ver=777"},
	}
	for _, tc := range badURIs {
		if _, _, err := ParseURI(tc.uri); err == nil {
			t.Errorf("case %s: expected error for URI %q, got nil", tc.name, tc.uri)
		}
	}

	// 5. JSON validation edge cases: explicit max_players=0, explicit protocol_version=0,
	// NUL in fallback_addr, H2 path conflicts on xmine server, invalid UTF-8 / C1 controls.
	var xmZeroMax XMineServerConfig
	if err := json.Unmarshal([]byte(`{"max_players":0}`), &xmZeroMax); err != nil {
		t.Fatalf("unmarshal max_players=0: %v", err)
	}
	if err := xmZeroMax.Validate(); err != nil {
		t.Fatalf("max_players=0 should be valid, got: %v", err)
	}
	if xmZeroMax.EffectiveMaxPlayers() != 0 {
		t.Fatalf("max_players=0 was overwritten to %d", xmZeroMax.EffectiveMaxPlayers())
	}

	var xmZeroProtoSrv XMineServerConfig
	if err := json.Unmarshal([]byte(`{"protocol_version":0}`), &xmZeroProtoSrv); err != nil {
		t.Fatalf("unmarshal protocol_version=0: %v", err)
	}
	if err := xmZeroProtoSrv.Validate(); err == nil {
		t.Fatal("expected explicit server protocol_version=0 to be rejected")
	}

	var xmZeroProtoCli XMineClientConfig
	if err := json.Unmarshal([]byte(`{"protocol_version":0}`), &xmZeroProtoCli); err != nil {
		t.Fatalf("unmarshal client protocol_version=0: %v", err)
	}
	if err := xmZeroProtoCli.Validate(); err == nil {
		t.Fatal("expected explicit client protocol_version=0 to be rejected")
	}

	badFallback := &XMineServerConfig{FallbackAddr: "127.0.0.1\x00:25565"}
	if err := badFallback.Validate(); err == nil {
		t.Fatal("expected NUL in fallback_addr to be rejected")
	}

	h2ConflictSrv := &ServerConfig{
		Listen:     "0.0.0.0:25565",
		Transport:  "xmine",
		Path:       "/secret",
		PrivateKey: privB64,
		PSK:        pskB64,
	}
	if err := h2ConflictSrv.Validate(); err == nil {
		t.Fatal("expected H2 path with transport=xmine to be rejected")
	}
	h2SplitConflictSrv := &ServerConfig{
		Listen:     "0.0.0.0:25565",
		Transport:  "xmine",
		SplitPath:  "/up",
		PrivateKey: privB64,
		PSK:        pskB64,
	}
	if err := h2SplitConflictSrv.Validate(); err == nil {
		t.Fatal("expected H2 split_path with transport=xmine to be rejected")
	}
}
