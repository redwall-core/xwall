package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestAPIDuplicateJSONKeysRejected(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pskInit, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{{Name: "init", PSK: pskInit}})
	if err != nil {
		t.Fatal(err)
	}
	defer srvCtx.ClearKeys()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{})
	defer func() { _ = reg.Close() }()
	srv := newControlAPIHTTPServer(srvCtx, reg, testAPIToken, &sync.Mutex{})

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	pskB64 := base64.RawURLEncoding.EncodeToString(psk[:])

	body := `{"name":"alice","name":"bob_dup","psk":"` + pskB64 + `"}`
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:25712/api/v1/users", strings.NewReader(body))
	req.Host = "127.0.0.1:25712"
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate JSON key status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "duplicate json key") {
		t.Fatalf("unexpected error body: %s", rec.Body.String())
	}

	// Case-insensitive duplicate JSON keys must also be rejected because
	// encoding/json matches struct fields case-insensitively.
	caseBody := `{"name":"alice","Name":"bob_case","psk":"` + pskB64 + `"}`
	caseReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:25712/api/v1/users", strings.NewReader(caseBody))
	caseReq.Host = "127.0.0.1:25712"
	caseReq.Header.Set("Authorization", "Bearer "+testAPIToken)
	caseReq.Header.Set("Content-Type", "application/json")
	caseRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(caseRec, caseReq)
	if caseRec.Code != http.StatusBadRequest {
		t.Fatalf("case-insensitive duplicate JSON key status = %d, want 400 (body=%s)", caseRec.Code, caseRec.Body.String())
	}
	if !strings.Contains(caseRec.Body.String(), "duplicate json key") {
		t.Fatalf("unexpected error body for case-insensitive duplicate: %s", caseRec.Body.String())
	}

	// Verify rejectDuplicateJSONKeys also catches nested object duplicates.
	if err := rejectDuplicateJSONKeys([]byte(`{"a":{"x":1,"x":2}}`)); err == nil {
		t.Fatal("rejectDuplicateJSONKeys missed nested duplicate key")
	}
	if err := rejectDuplicateJSONKeys([]byte(`{"a":{"x":1,"X":2}}`)); err == nil {
		t.Fatal("rejectDuplicateJSONKeys missed nested case-insensitive duplicate key")
	}
	if err := rejectDuplicateJSONKeys([]byte(`{"a":[{"x":1,"y":2},{"x":3}]}`)); err != nil {
		t.Fatalf("rejectDuplicateJSONKeys rejected valid JSON: %v", err)
	}
}

func TestInitialServerSnapshotStoresOnlyHashes(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	tok := "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
	cfg := &config.ServerConfig{
		Listen:     "127.0.0.1:8443",
		Transport:  "h2c",
		PrivateKey: privB64,
		APIToken:   tok,
	}
	snap := snapshotInitialServerConfig(cfg)
	if snap == nil {
		t.Fatal("snapshotInitialServerConfig returned nil")
	}
	var zeroHash [32]byte
	if bytes.Equal(snap.PrivateKeySHA256[:], zeroHash[:]) || bytes.Equal(snap.APITokenSHA256[:], zeroHash[:]) {
		t.Fatal("expected non-zero SHA-256 hashes in snapshot")
	}
}
