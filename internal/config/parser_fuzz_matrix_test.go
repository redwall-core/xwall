package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParserHostileURICorpus(t *testing.T) {
	_, pbkB64, pskB64 := genTestKeys(t)
	validBase := "xwall://" + pskB64 + "@edge.example.com:443?pbk=" + pbkB64 + "&path=%2Ftun"

	rejectCases := []struct {
		name string
		uri  string
	}{
		{name: "nul_in_fragment", uri: validBase + "#node%00tail"},
		{name: "crlf_in_fragment", uri: validBase + "#node%0d%0aX-Injected:%201"},
		{name: "ansi_esc_in_fragment", uri: validBase + "#node%1b%5b31m"},
		{name: "c1_nel_u0085_in_fragment", uri: validBase + "#node%c2%85name"},
		{name: "invalid_utf8_in_fragment", uri: validBase + "#node%ff%fe"},
		{name: "fragment_over_128_ascii", uri: validBase + "#" + strings.Repeat("a", 129)},
		{name: "fragment_over_128_multibyte", uri: validBase + "#" + strings.Repeat("Ж", 129)},
		{name: "nul_in_path", uri: "xwall://" + pskB64 + "@edge.example.com:443?pbk=" + pbkB64 + "&path=%2Ftun%00evil"},
		{name: "crlf_in_path", uri: "xwall://" + pskB64 + "@edge.example.com:443?pbk=" + pbkB64 + "&path=%2Ftun%0d%0a"},
		{name: "nul_in_sni", uri: "xwall://" + pskB64 + "@edge.example.com:443?pbk=" + pbkB64 + "&path=%2Ftun&sni=edge%00.example.com"},
		{name: "crlf_in_sni", uri: "xwall://" + pskB64 + "@edge.example.com:443?pbk=" + pbkB64 + "&path=%2Ftun&sni=edge%0d%0a.example.com"},
		{name: "invalid_utf8_in_query", uri: validBase + "&sni=%ff%fe.example.com"},
		{name: "xmine_conflicting_path", uri: "xwall://" + pskB64 + "@mc.example.com:25565?mode=xmine&pbk=" + pbkB64 + "&path=%2Ftun"},
		{name: "xmine_conflicting_h2_streams", uri: "xwall://" + pskB64 + "@mc.example.com:25565?mode=xmine&pbk=" + pbkB64 + "&h2_streams=2"},
		{name: "xmine_conflicting_downlink", uri: "xwall://" + pskB64 + "@mc.example.com:25565?mode=xmine&pbk=" + pbkB64 + "&dl=dl.example.com:443"},
		{name: "h2_conflicting_xmine_ver", uri: validBase + "&mc_ver=774"},
		{name: "h2_conflicting_xmine_server_host", uri: validBase + "&mc_host=play.example.com"},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := ParseURI(tc.uri)
			if err == nil {
				t.Fatalf("ParseURI(%s) unexpectedly succeeded with cfg=%+v", tc.name, cfg)
			}
			if !errors.Is(err, ErrInvalidURI) && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("ParseURI(%s) error = %v, want ErrInvalidURI or ErrInvalidConfig", tc.name, err)
			}
		})
	}
}

func TestParserHostileJSONMatrix(t *testing.T) {
	privB64, pbkB64, pskB64 := genTestKeys(t)

	t.Run("server_xmine_protocol_version_0_rejected", func(t *testing.T) {
		raw := `{
			"listen": "127.0.0.1:25565",
			"transport": "xmine",
			"private_key": "` + privB64 + `",
			"psk": "` + pskB64 + `",
			"xmine": {
				"protocol_version": 0
			}
		}`
		var cfg ServerConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Validate(protocol_version=0) = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("server_xmine_protocol_version_774_preserved_without_shadowing", func(t *testing.T) {
		raw := `{
			"listen": "127.0.0.1:25565",
			"transport": "xmine",
			"private_key": "` + privB64 + `",
			"psk": "` + pskB64 + `",
			"xmine": {
				"protocol_version": 774,
				"max_players": 0
			}
		}`
		var cfg ServerConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(protocol_version=774, max_players=0): %v", err)
		}
		if cfg.XMine == nil || cfg.XMine.ProtocolVersion != 774 {
			t.Fatalf("ProtocolVersion = %+v, want 774", cfg.XMine)
		}
		if got := cfg.XMine.EffectiveMaxPlayers(); got != 0 {
			t.Fatalf("EffectiveMaxPlayers() = %d, want explicit 0 preserved", got)
		}
	})

	t.Run("server_xmine_nul_in_fallback_addr_rejected", func(t *testing.T) {
		raw := `{
			"listen": "127.0.0.1:25565",
			"transport": "xmine",
			"private_key": "` + privB64 + `",
			"psk": "` + pskB64 + `",
			"xmine": {
				"fallback_addr": "127.0.0.1\u0000:25566"
			}
		}`
		var cfg ServerConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Validate(nul fallback_addr) = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("server_xmine_crlf_and_c1_in_version_name_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{name: "nul", val: `1.21.11\u0000`},
			{name: "crlf", val: `1.21.11\r\n`},
			{name: "esc", val: `1.21.11\u001b[31m`},
			{name: "c1_nel", val: `1.21.11\u0085`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := `{
					"listen": "127.0.0.1:25565",
					"transport": "xmine",
					"private_key": "` + privB64 + `",
					"psk": "` + pskB64 + `",
					"xmine": {
						"version_name": "` + tc.val + `"
					}
				}`
				var cfg ServerConfig
				if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
					t.Fatalf("json.Unmarshal: %v", err)
				}
				if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("Validate(%s) = %v, want ErrInvalidConfig", tc.name, err)
				}
			})
		}
	})

	t.Run("client_conflicting_h2_and_xmine_fields_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "xmine_with_h2_packet_up",
				raw: `{
					"server_addr": "mc.example.com:25565",
					"transport": "xmine",
					"server_pub_key": "` + pbkB64 + `",
					"psk": "` + pskB64 + `",
					"h2_mode": "packet-up"
				}`,
			},
			{
				name: "xmine_with_downlink_addr",
				raw: `{
					"server_addr": "mc.example.com:25565",
					"transport": "xmine",
					"server_pub_key": "` + pbkB64 + `",
					"psk": "` + pskB64 + `",
					"downlink_addr": "dl.example.com:443"
				}`,
			},
			{
				name: "xmine_with_h2_streams",
				raw: `{
					"server_addr": "mc.example.com:25565",
					"transport": "xmine",
					"server_pub_key": "` + pbkB64 + `",
					"psk": "` + pskB64 + `",
					"h2_streams": 2
				}`,
			},
			{
				name: "xmine_with_path",
				raw: `{
					"server_addr": "mc.example.com:25565",
					"transport": "xmine",
					"server_pub_key": "` + pbkB64 + `",
					"psk": "` + pskB64 + `",
					"path": "/tun"
				}`,
			},
			{
				name: "h2_with_xmine_block",
				raw: `{
					"server_addr": "edge.example.com:443",
					"transport": "h2",
					"path": "/tun",
					"server_pub_key": "` + pbkB64 + `",
					"psk": "` + pskB64 + `",
					"xmine": {"protocol_version": 774}
				}`,
			},
			{
				name: "client_xmine_protocol_version_0",
				raw: `{
					"server_addr": "mc.example.com:25565",
					"transport": "xmine",
					"server_pub_key": "` + pbkB64 + `",
					"psk": "` + pskB64 + `",
					"xmine": {"protocol_version": 0}
				}`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var cfg ClientConfig
				if err := json.Unmarshal([]byte(tc.raw), &cfg); err != nil {
					t.Fatalf("json.Unmarshal: %v", err)
				}
				if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("Validate(%s) = %v, want ErrInvalidConfig", tc.name, err)
				}
			})
		}
	})

	t.Run("client_xmine_protocol_version_774_preserved", func(t *testing.T) {
		raw := `{
			"server_addr": "mc.example.com:25565",
			"transport": "xmine",
			"server_pub_key": "` + pbkB64 + `",
			"psk": "` + pskB64 + `",
			"xmine": {"protocol_version": 774}
		}`
		var cfg ClientConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if cfg.XMine == nil || cfg.XMine.ProtocolVersion != 774 {
			t.Fatalf("client XMine.ProtocolVersion = %+v, want 774", cfg.XMine)
		}
	})
}
