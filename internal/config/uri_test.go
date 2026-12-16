package config

import (
	"errors"
	"strings"
	"testing"
)

func testValidURIBase(t *testing.T) string {
	t.Helper()
	_, pbkB64, pskB64 := genTestKeys(t)
	return "xwall://" + pskB64 + "@edge.example.com:443?pbk=" + pbkB64 + "&path=%2Ftun"
}

func TestParseURIFragmentValidation(t *testing.T) {
	base := testValidURIBase(t)

	rejectCases := []struct {
		name string
		frag string
	}{
		{name: "crlf", frag: "node%0d%0aSet-Proxied:%20x"},
		{name: "cr_only", frag: "node%0dx"},
		{name: "lf_only", frag: "node%0ax"},
		{name: "nul", frag: "node%00x"},
		{name: "ansi_esc", frag: "node%1b%5b31mred"},
		{name: "tab_c0", frag: "node%09name"},
		{name: "del_7f", frag: "node%7fname"},
		{name: "unicode_c1_nel", frag: "node%c2%85name"},
		{name: "unicode_c1_csi", frag: "node%c2%9b31m"},
		{name: "too_long_129_ascii", frag: strings.Repeat("a", 129)},
		{name: "too_long_129_utf8", frag: strings.Repeat("Ж", 129)},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, _, err := ParseURI(base + "#" + tc.frag)
			if !errors.Is(err, ErrInvalidURI) {
				t.Fatalf("ParseURI(%s) error = %v, want ErrInvalidURI", tc.name, err)
			}
		})
	}

	acceptCases := []struct {
		name     string
		frag     string
		wantName string
	}{
		{name: "empty", frag: "", wantName: ""},
		{name: "ascii", frag: "Edge-EU-01", wantName: "Edge-EU-01"},
		{name: "utf8_cyrillic_and_emoji", frag: "Сервер%20Москва%20🚀", wantName: "Сервер Москва 🚀"},
		{name: "exact_128_runes", frag: strings.Repeat("Ж", 128), wantName: strings.Repeat("Ж", 128)},
	}

	for _, tc := range acceptCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			raw := base
			if tc.frag != "" {
				raw += "#" + tc.frag
			}
			cfg, name, err := ParseURI(raw)
			if err != nil {
				t.Fatalf("ParseURI(%s) unexpected error: %v", tc.name, err)
			}
			if cfg == nil {
				t.Fatalf("ParseURI(%s) returned nil config", tc.name)
			}
			if name != tc.wantName {
				t.Fatalf("ParseURI(%s) name = %q, want %q", tc.name, name, tc.wantName)
			}
		})
	}
}
