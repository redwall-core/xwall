package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	fnErr := fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), fnErr
}

func TestAddUserCheckAndCtlCLI(t *testing.T) {
	// 1. xwall adduser -transport=xmine outputs canonical XMINE URI.
	out, err := captureStdout(t, func() error {
		return runAddUser([]string{"-transport=xmine", "player1"})
	})
	if err != nil {
		t.Fatalf("runAddUser xmine: %v", err)
	}
	if !strings.Contains(out, "mode=xmine") || !strings.Contains(out, "mc_ver=") || !strings.Contains(out, "pool=1#player1") {
		t.Fatalf("unexpected adduser -transport=xmine output:\n%s", out)
	}

	// 2. Start an in-process Control API server and write a matching server.json.
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{
		{Name: "alice", PSK: psk},
	})
	if err != nil {
		t.Fatalf("NewServerContextWithUsers: %v", err)
	}
	defer srvCtx.ClearKeys()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		IdleTimeout: 60 * time.Second,
		UserAllowed: srvCtx.IsCredentialActive,
	})
	defer func() { _ = registry.Close() }()
	registry.RegisterUsers([]string{"alice"})

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen api: %v", err)
	}
	token := "test-control-api-token-0123456789abcdef"
	apiSrv := newControlAPIHTTPServer(srvCtx, registry, token, &sync.Mutex{})
	go func() { _ = apiSrv.Serve(ln) }()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = apiSrv.Shutdown(shutCtx)
		shutCancel()
	}()

	cfgPath := filepath.Join(t.TempDir(), "server.json")
	srvJSON := map[string]any{
		"listen":      "0.0.0.0:25565",
		"transport":   "xmine",
		"private_key": base64.RawURLEncoding.EncodeToString(priv),
		"users": []map[string]string{
			{"name": "alice", "psk": base64.RawURLEncoding.EncodeToString(psk[:])},
		},
		"api_listen": ln.Addr().String(),
		"api_token":  token,
	}
	rawCfg, _ := json.MarshalIndent(srvJSON, "", "  ")
	if werr := os.WriteFile(cfgPath, rawCfg, 0o600); werr != nil {
		t.Fatalf("write server.json: %v", werr)
	}

	// 3. xwall check -c server.json
	checkOut, err := captureStdout(t, func() error {
		return runCheck([]string{"-c", cfgPath})
	})
	if err != nil {
		t.Fatalf("runCheck: %v", err)
	}
	if !strings.Contains(checkOut, "OK (server, transport=xmine") {
		t.Fatalf("unexpected check output: %q", checkOut)
	}

	// 4. xwall ctl status / users / useradd / kick / userdel
	statusOut, err := captureStdout(t, func() error {
		return runCtl(ctx, []string{"-c", cfgPath, "status"})
	})
	if err != nil || !strings.Contains(statusOut, "active_sessions") {
		t.Fatalf("ctl status: err=%v out=%s", err, statusOut)
	}

	addOut, err := captureStdout(t, func() error {
		return runCtl(ctx, []string{"-c", cfgPath, "useradd", "bob"})
	})
	if err != nil {
		t.Fatalf("ctl useradd bob: %v (out=%s)", err, addOut)
	}
	if !strings.Contains(addOut, `"persistent": false`) || !strings.Contains(addOut, "generated_psk:") {
		t.Fatalf("expected persistent:false and generated_psk in useradd output:\n%s", addOut)
	}

	usersOut, err := captureStdout(t, func() error {
		return runCtl(ctx, []string{"-c", cfgPath, "users"})
	})
	if err != nil || !strings.Contains(usersOut, `"bob"`) {
		t.Fatalf("ctl users: err=%v out=%s", err, usersOut)
	}

	kickOut, err := captureStdout(t, func() error {
		return runCtl(ctx, []string{"-c", cfgPath, "kick", "bob"})
	})
	if err != nil || !strings.Contains(kickOut, `"kicked_sessions"`) {
		t.Fatalf("ctl kick: err=%v out=%s", err, kickOut)
	}

	delOut, err := captureStdout(t, func() error {
		return runCtl(ctx, []string{"-c", cfgPath, "userdel", "bob"})
	})
	if err != nil || !strings.Contains(delOut, `"persistent": false`) {
		t.Fatalf("ctl userdel bob: err=%v out=%s", err, delOut)
	}

	// Silence unused http import if needed.
	_ = http.StatusOK
}
