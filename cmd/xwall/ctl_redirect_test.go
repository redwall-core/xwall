package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestCtlRejectsHTTPRedirectsWithoutLeakingToken(t *testing.T) {
	var captureHits atomic.Int32
	var leakedAuth atomic.Bool

	// Separate loopback capture server: must NEVER receive any request or Authorization header.
	captureSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captureHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			leakedAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer captureSrv.Close()

	const secretToken = "super-secret-ctl-bearer-token-9876543210abcdef"
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	codes := []int{
		http.StatusMovedPermanently,  // 301
		http.StatusFound,             // 302
		http.StatusSeeOther,          // 303
		http.StatusTemporaryRedirect, // 307
		http.StatusPermanentRedirect, // 308
	}

	for _, code := range codes {
		t.Run(http.StatusText(code), func(t *testing.T) {
			redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, captureSrv.URL+"/steal", code)
			}))
			defer redirectSrv.Close()

			cfgPath := filepath.Join(t.TempDir(), "server.json")
			cfgJSON, err := json.Marshal(map[string]any{
				"listen":      "127.0.0.1:8443",
				"private_key": base64.RawURLEncoding.EncodeToString(priv),
				"psk":         base64.RawURLEncoding.EncodeToString(psk[:]),
				"api_listen":  strings.TrimPrefix(redirectSrv.URL, "http://"),
				"api_token":   secretToken,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
				t.Fatal(err)
			}

			out, runErr := captureStdout(t, func() error {
				return runCtl(context.Background(), []string{"-c", cfgPath, "status"})
			})
			if runErr == nil {
				t.Fatalf("HTTP %d redirect must fail runCtl", code)
			}
			if strings.Contains(runErr.Error(), secretToken) || strings.Contains(out, secretToken) {
				t.Fatalf("API token leaked in error/output: err=%q out=%q", runErr.Error(), out)
			}
			if captureHits.Load() != 0 || leakedAuth.Load() {
				t.Fatalf("ctl followed redirect to capture server: hits=%d leakedAuth=%v",
					captureHits.Load(), leakedAuth.Load())
			}
		})
	}

	t.Run("RelativeRedirect", func(t *testing.T) {
		var relativeTargetHits atomic.Int32
		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/stats" {
				relativeTargetHits.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Location", "/api/v1/stats")
			w.WriteHeader(http.StatusFound)
		}))
		defer redirectSrv.Close()

		cfgPath := filepath.Join(t.TempDir(), "server.json")
		cfgJSON, err := json.Marshal(map[string]any{
			"listen":      "127.0.0.1:8443",
			"private_key": base64.RawURLEncoding.EncodeToString(priv),
			"psk":         base64.RawURLEncoding.EncodeToString(psk[:]),
			"api_listen":  strings.TrimPrefix(redirectSrv.URL, "http://"),
			"api_token":   secretToken,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
			t.Fatal(err)
		}

		out, runErr := captureStdout(t, func() error {
			return runCtl(context.Background(), []string{"-c", cfgPath, "status"})
		})
		if runErr == nil {
			t.Fatal("relative HTTP redirect must fail runCtl")
		}
		if strings.Contains(runErr.Error(), secretToken) || strings.Contains(out, secretToken) {
			t.Fatalf("API token leaked in relative redirect error/output: err=%q out=%q", runErr.Error(), out)
		}
		if relativeTargetHits.Load() != 0 {
			t.Fatalf("ctl followed relative redirect to /api/v1/stats (%d hits)", relativeTargetHits.Load())
		}
	})
}
