package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAPITokenEntropy(t *testing.T) {
	if err := validateAPIToken("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateAPIToken accepted low-entropy repeated token: %v", err)
	}
	if err := validateAPIToken("abababababababababababababababab"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateAPIToken accepted 2-char token: %v", err)
	}
	if err := validateAPIToken("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"); err != nil {
		t.Fatalf("validateAPIToken rejected high-entropy token: %v", err)
	}
}

func TestStrictJSONAndConflictingTransportFields(t *testing.T) {
	privB64, pubB64, pskB64 := genTestKeys(t)
	dir := t.TempDir()

	// 1. Unknown field in ClientConfig ("tls_cert_sha265" typo) must be rejected.
	cliPath := filepath.Join(dir, "client_unknown.json")
	cliJSON := `{"server_addr":"198.51.100.10:443","server_pub_key":"` + pubB64 + `","psk":"` + pskB64 + `","sni":"edge.example.com","path":"/v2/secret","tls_cert_sha265":"deadbeef"}`
	if err := os.WriteFile(cliPath, []byte(cliJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(cliPath); err == nil {
		t.Fatal("LoadClientConfig accepted unknown field tls_cert_sha265")
	}

	// 2. Unknown field in ServerConfig ("allow_private_target" typo) must be rejected.
	srvPath := filepath.Join(dir, "server_unknown.json")
	srvJSON := `{"listen":"127.0.0.1:8443","private_key":"` + privB64 + `","psk":"` + pskB64 + `","path":"/v2/secret","allow_private_target":true}`
	if err := os.WriteFile(srvPath, []byte(srvJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServerConfig(srvPath); err == nil {
		t.Fatal("LoadServerConfig accepted unknown field allow_private_target")
	}

	// 2b. Unknown field inside xmine block must be rejected for both server and client.
	xmineSrvUnknownPath := filepath.Join(dir, "server_xmine_unknown.json")
	xmineSrvUnknownJSON := `{"transport":"xmine","listen":"127.0.0.1:25565","private_key":"` + privB64 + `","psk":"` + pskB64 + `","xmine":{"protocol_version":777,"unknown_xmine_flag":true}}`
	if err := os.WriteFile(xmineSrvUnknownPath, []byte(xmineSrvUnknownJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServerConfig(xmineSrvUnknownPath); err == nil {
		t.Fatal("LoadServerConfig accepted unknown field inside xmine block")
	}

	xmineCliUnknownPath := filepath.Join(dir, "client_xmine_unknown.json")
	xmineCliUnknownJSON := `{"transport":"xmine","server_addr":"198.51.100.10:25565","server_pub_key":"` + pubB64 + `","psk":"` + pskB64 + `","xmine":{"protocol_version":777,"unknown_xmine_flag":true}}`
	if err := os.WriteFile(xmineCliUnknownPath, []byte(xmineCliUnknownJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(xmineCliUnknownPath); err == nil {
		t.Fatal("LoadClientConfig accepted unknown field inside xmine block")
	}

	// 3. Trailing JSON token must be rejected.
	trailPath := filepath.Join(dir, "client_trailing.json")
	if err := os.WriteFile(trailPath, []byte(`{"server_addr":"198.51.100.10:443","server_pub_key":"`+pubB64+`","psk":"`+pskB64+`","sni":"edge.example.com","path":"/v2/secret"} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(trailPath); err == nil {
		t.Fatal("LoadClientConfig accepted trailing JSON object")
	}

	// 4. Conflicting H2 fields on xdrop server/client and decoy_* on xmine server.
	xdropSrv := &ServerConfig{
		Transport:  "xdrop",
		PrivateKey: privB64,
		PSK:        pskB64,
		Path:       "/v2/conflict",
		XDrop: &XDropConfig{
			Backend:   "s3",
			Endpoint:  "https://s3.example.com",
			Bucket:    "bkt",
			AccessKey: "ak",
			SecretKey: "sk",
		},
	}
	if err := xdropSrv.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("xdrop ServerConfig with path accepted: %v", err)
	}
	xdropSrv.Path = ""
	xdropSrv.DecoyURL = "https://decoy.example.com"
	if err := xdropSrv.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("xdrop ServerConfig with decoy_url accepted: %v", err)
	}

	xdropCli := &ClientConfig{
		Transport:    "xdrop",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		SNI:          "conflict.example.com",
		XDrop: &XDropConfig{
			Backend:   "s3",
			Endpoint:  "https://s3.example.com",
			Bucket:    "bkt",
			AccessKey: "ak",
			SecretKey: "sk",
		},
	}
	if err := xdropCli.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("xdrop ClientConfig with sni accepted: %v", err)
	}

	xmineSrv := &ServerConfig{
		Transport:  "xmine",
		Listen:     "127.0.0.1:25565",
		PrivateKey: privB64,
		PSK:        pskB64,
		DecoyRoot:  "/tmp/decoy",
	}
	if err := xmineSrv.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("xmine ServerConfig with decoy_root accepted: %v", err)
	}

	// Ensure unused import guard doesn't trip if json is used.
	_ = json.Valid([]byte(cliJSON))
}

func TestBidiAndZeroWidthFormatCharsRejected(t *testing.T) {
	_, pubB64, pskB64 := genTestKeys(t)
	badRunes := []string{
		"node\u202ename", // RLO
		"node\u2066name", // LRI
		"node\u200bname", // ZWSP
		"node\u200fname", // RLM
	}
	for _, bad := range badRunes {
		if err := validateURIFragment(bad); err == nil {
			t.Fatalf("validateURIFragment accepted format char in %q", bad)
		}
		if err := ValidateXMineServerAddress(bad); err == nil {
			t.Fatalf("ValidateXMineServerAddress accepted format char in %q", bad)
		}
		xs := &XMineServerConfig{MOTD: bad}
		if err := xs.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("XMineServerConfig.Validate accepted format char in MOTD %q: %v", bad, err)
		}
		xs2 := &XMineServerConfig{VersionName: bad}
		if err := xs2.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("XMineServerConfig.Validate accepted format char in VersionName %q: %v", bad, err)
		}
		// Full URI with bidi in fragment.
		rawURI := "xwall://" + pskB64 + "@198.51.100.10:443?pbk=" + pubB64 + "&sni=edge.example.com&path=/v2/secret#" + bad
		if _, _, err := ParseURI(rawURI); err == nil {
			t.Fatalf("ParseURI accepted format char in fragment %q", bad)
		}
	}
}
