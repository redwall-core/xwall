package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestCLIKeygenAndGenToken(t *testing.T) {
	out, err := captureStdout(t, func() error { return runKeygen(nil) })
	if err != nil {
		t.Fatalf("runKeygen: %v", err)
	}
	if !strings.Contains(out, "private_key:") || !strings.Contains(out, "public_key:") || !strings.Contains(out, "psk:") {
		t.Fatalf("unexpected keygen output:\n%s", out)
	}
	if rerr := runKeygen([]string{"unexpected-arg"}); rerr == nil {
		t.Fatal("runKeygen with extra arg should fail")
	}

	tokOut, err := captureStdout(t, func() error { return runGenToken(nil) })
	if err != nil {
		t.Fatalf("runGenToken: %v", err)
	}
	rawTok, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(tokOut))
	if err != nil || len(rawTok) != 32 {
		t.Fatalf("unexpected gentoken output %q (len=%d, err=%v)", tokOut, len(rawTok), err)
	}
	if err := runGenToken([]string{"extra"}); err == nil {
		t.Fatal("runGenToken with extra arg should fail")
	}
}

func TestCLIAddUserMatrixAndURIRoundTrip(t *testing.T) {
	// LOW-2: explicit empty name "" must fail validation instead of silently defaulting to user1.
	if err := runAddUser([]string{""}); err == nil {
		t.Fatal(`runAddUser("") must return validation error`)
	}
	if err := runAddUser([]string{"-transport=invalid", "alice"}); err == nil {
		t.Fatal("invalid -transport must fail")
	}
	if err := runAddUser([]string{"a", "b"}); err == nil {
		t.Fatal("extra positional args must fail")
	}

	// Default name when omitted.
	defOut, err := captureStdout(t, func() error { return runAddUser(nil) })
	if err != nil {
		t.Fatalf("runAddUser default: %v", err)
	}
	if !strings.Contains(defOut, `"name": "user1"`) {
		t.Fatalf("default adduser should use user1:\n%s", defOut)
	}

	_, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	for _, tr := range []string{"all", "h2", "xmine"} {
		t.Run("transport_"+tr, func(t *testing.T) {
			out, err := captureStdout(t, func() error {
				return runAddUser([]string{"-transport=" + tr, "tester"})
			})
			if err != nil {
				t.Fatalf("runAddUser(%s): %v", tr, err)
			}
			// Extract every xwall:// URI line, substitute a valid server pubkey, and round-trip via config.ParseURI.
			var uriCount int
			for _, line := range strings.Split(out, "\n") {
				line = strings.TrimSpace(line)
				idx := strings.Index(line, "xwall://")
				if idx < 0 {
					continue
				}
				uri := line[idx:]
				uri = strings.ReplaceAll(uri, "<host>", "192.0.2.10")
				uri = strings.ReplaceAll(uri, "<server_pub_key>", pubB64)
				uri = strings.ReplaceAll(uri, "<domain>", "example.com")
				uri = strings.ReplaceAll(uri, "<secret_path>", "/tun-secret")
				uri = strings.ReplaceAll(uri, "<mc_user>", "Steve01")
				parsed, _, perr := config.ParseURI(uri)
				if perr != nil {
					t.Fatalf("ParseURI(%q) failed: %v", uri, perr)
				}
				if parsed == nil || len(parsed.PSKBytes) != crypto.PSKLen {
					t.Fatalf("parsed URI missing PSKBytes")
				}
				uriCount++
			}
			if uriCount == 0 {
				t.Fatalf("no xwall:// URI printed for transport=%s:\n%s", tr, out)
			}
		})
	}
}

func TestCLICheckConfigMatrix(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	pskB64 := base64.RawURLEncoding.EncodeToString(psk[:])

	writeJSON := func(name string, v any) string {
		p := filepath.Join(t.TempDir(), name)
		b, merr := json.Marshal(v)
		if merr != nil {
			t.Fatal(merr)
		}
		if werr := os.WriteFile(p, b, 0o600); werr != nil {
			t.Fatal(werr)
		}
		return p
	}

	// Valid h2 server & client configs.
	h2Srv := writeJSON("h2_server.json", map[string]any{
		"listen":      "127.0.0.1:8443",
		"path":        "/secret-tun",
		"private_key": privB64,
		"psk":         pskB64,
	})
	h2Cli := writeJSON("h2_client.json", map[string]any{
		"server_addr":    "127.0.0.1:8443",
		"sni":            "example.com",
		"path":           "/secret-tun",
		"server_pub_key": pubB64,
		"psk":            pskB64,
	})
	// Valid xmine server & client configs.
	xmSrv := writeJSON("xmine_server.json", map[string]any{
		"listen":      "127.0.0.1:25565",
		"transport":   "xmine",
		"private_key": privB64,
		"psk":         pskB64,
	})
	xmCli := writeJSON("xmine_client.json", map[string]any{
		"server_addr":    "127.0.0.1:25565",
		"transport":      "xmine",
		"server_pub_key": pubB64,
		"psk":            pskB64,
	})
	// Valid xdrop client config.
	xdCli := writeJSON("xdrop_client.json", map[string]any{
		"transport":      "xdrop",
		"server_pub_key": pubB64,
		"psk":            pskB64,
		"xdrop": map[string]any{
			"backend":    "s3",
			"endpoint":   "https://s3.example.invalid",
			"region":     "us-east-1",
			"bucket":     "xdrop-test",
			"access_key": "AKIAEXAMPLE",
			"secret_key": "SECRETEXAMPLE",
		},
	})
	// Broken config (missing psk).
	badCli := writeJSON("bad_client.json", map[string]any{
		"server_addr":    "127.0.0.1:8443",
		"sni":            "example.com",
		"server_pub_key": pubB64,
	})

	for _, args := range [][]string{
		{"-c", h2Srv},
		{"-c", h2Cli},
		{"-c", xmSrv},
		{"-c", xmCli},
		{"-c", xdCli},
	} {
		if _, err := captureStdout(t, func() error { return runCheck(args) }); err != nil {
			t.Fatalf("runCheck(%v) unexpected error: %v", args, err)
		}
	}

	if err := runCheck([]string{"-c", badCli}); err == nil {
		t.Fatal("runCheck on broken config should fail")
	}
	if err := runCheck(nil); err == nil {
		t.Fatal("runCheck with no -c should fail")
	}
}

func TestCLIRunDispatchAndHelpers(t *testing.T) {
	if usageText() == "" {
		t.Fatal("usageText is empty")
	}
	ver, commit, buildTime := resolvedBuildInfo()
	if ver == "" || commit == "" || buildTime == "" {
		t.Fatalf("resolvedBuildInfo returned empty fields: %q %q %q", ver, commit, buildTime)
	}
	if !isLoopbackListenAddr("127.0.0.1:1080") || !isLoopbackListenAddr("[::1]:1080") || !isLoopbackListenAddr("localhost:1080") {
		t.Fatal("loopback addresses should be detected")
	}
	if isLoopbackListenAddr("0.0.0.0:1080") || isLoopbackListenAddr("invalid-addr") {
		t.Fatal("non-loopback/invalid addresses should return false")
	}

	for _, args := range [][]string{
		{"version"},
		{"--version"},
		{"keygen"},
		{"gentoken"},
		{"adduser", "cliuser"},
	} {
		var rc int
		_, _ = captureStdout(t, func() error {
			rc = run(args)
			return nil
		})
		if rc != 0 {
			t.Fatalf("run(%v) rc = %d, want 0", args, rc)
		}
	}
	for _, bad := range [][]string{
		{},
		{"help"},
		{"-h"},
		{"unknown-subcmd"},
		{"client"},
		{"client", "-c", filepath.Join(t.TempDir(), "missing.json")},
		{"server"},
		{"server", "-c", filepath.Join(t.TempDir(), "missing.json")},
		{"ctl"},
	} {
		if rc := run(bad); rc == 0 {
			t.Fatalf("run(%v) rc = 0, want non-zero", bad)
		}
	}
}
