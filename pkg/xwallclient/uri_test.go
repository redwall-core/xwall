package xwallclient

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestValidateURICanonicalDelegation(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	if _, err := rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}
	pbkStr := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	pskStr := base64.RawURLEncoding.EncodeToString(psk[:])

	validCases := []struct {
		name     string
		uri      string
		wantName string
	}{
		{
			name:     "ValidH2",
			uri:      "xwall://" + pskStr + "@example.com:443?pbk=" + pbkStr + "&sni=example.com&path=/api/v2/sync#EU-H2",
			wantName: "EU-H2",
		},
		{
			name:     "ValidXMineDomain",
			uri:      "xwall://" + pskStr + "@mc.example.com:25565?mode=xmine&pbk=" + pbkStr + "#MC-Node",
			wantName: "MC-Node",
		},
		{
			name:     "ValidXMineBracketedIPv6NoPort",
			uri:      "xwall://" + pskStr + "@[2001:db8::1]?mode=xmine&pbk=" + pbkStr + "#IPv6-NoPort",
			wantName: "IPv6-NoPort",
		},
		{
			name:     "ValidXMineBracketedIPv6WithPort",
			uri:      "xwall://" + pskStr + "@[2001:db8::1]:25565?mode=xmine&pbk=" + pbkStr + "#IPv6-Port",
			wantName: "IPv6-Port",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			gotName, err := ValidateURI(tc.uri)
			if err != nil {
				t.Fatalf("ValidateURI(%q) unexpected error: %v", tc.uri, err)
			}
			if gotName != tc.wantName {
				t.Fatalf("ValidateURI(%q) name = %q, want %q", tc.uri, gotName, tc.wantName)
			}
		})
	}

	invalidCases := []struct {
		name string
		uri  string
	}{
		{"Empty", ""},
		{"WrongScheme", "https://" + pskStr + "@example.com:443?pbk=" + pbkStr},
		{"MissingPBK", "xwall://" + pskStr + "@example.com:443?sni=example.com&path=/api"},
		{"UnknownParam", "xwall://" + pskStr + "@example.com:443?pbk=" + pbkStr + "&bogus=1"},
		{"BareIPv6WithoutBracketsXMine", "xwall://" + pskStr + "@2001:db8::1?mode=xmine&pbk=" + pbkStr},
		{"BareIPv6WithoutBracketsH2", "xwall://" + pskStr + "@2001:db8::1?pbk=" + pbkStr + "&sni=example.com&path=/api"},
		{"UnclosedBracketIPv6", "xwall://" + pskStr + "@[2001:db8::1?mode=xmine&pbk=" + pbkStr},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateURI(tc.uri); err == nil {
				t.Fatalf("ValidateURI(%q) unexpectedly succeeded", tc.uri)
			}
		})
	}

	t.Run("FormatURIBracketsBareIPv6", func(t *testing.T) {
		cfg := &config.ClientConfig{
			Transport:    "xmine",
			ServerAddr:   "2001:db8::1",
			ServerPubKey: pbkStr,
			PSK:          pskStr,
		}
		formatted := config.FormatURI(cfg, "V6")
		gotName, err := ValidateURI(formatted)
		if err != nil {
			t.Fatalf("ValidateURI(FormatURI(bare IPv6)) = %v (uri=%q)", err, formatted)
		}
		if gotName != "V6" {
			t.Fatalf("name = %q, want V6", gotName)
		}
	})
}
