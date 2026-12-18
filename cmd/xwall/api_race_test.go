package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestControlAPIConcurrent100WayRace(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	basePSK, _ := mustGenPSK(t)
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{
		{Name: "base", PSK: basePSK},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvCtx.ClearKeys()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		IdleTimeout: 30 * time.Second,
		UserAllowed: srvCtx.IsCredentialActive,
	})
	defer func() { _ = registry.Close() }()
	registry.RegisterUsers([]string{"base"})

	var adminMu sync.Mutex
	apiSrv := newControlAPIHTTPServer(srvCtx, registry, testAPIToken, &adminMu)
	ts := httptest.NewServer(apiSrv.Handler)
	defer ts.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	doReq := func(method, path string, body []byte) int {
		var rdr *bytes.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, rerr := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
		if rerr != nil {
			return 0
		}
		req.Header.Set("Authorization", "Bearer "+testAPIToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, derr := client.Do(req)
		if derr != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	const workers = 100
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			name := fmt.Sprintf("user-%03d", id)
			_, pskB64 := mustGenPSK(t)
			addBody, _ := json.Marshal(apiAddUserRequest{Name: name, PSK: pskB64})

			switch id % 4 {
			case 0:
				_ = doReq(http.MethodPost, "/api/v1/users", addBody)
				_ = doReq(http.MethodPost, "/api/v1/users/"+name+"/kick", nil)
				_ = doReq(http.MethodDelete, "/api/v1/users/"+name, nil)
			case 1:
				_ = doReq(http.MethodGet, "/api/v1/stats", nil)
				_ = doReq(http.MethodGet, "/api/v1/users", nil)
			case 2:
				_ = doReq(http.MethodPost, "/api/v1/users", addBody)
				_ = doReq(http.MethodGet, "/api/v1/stats", nil)
				_ = doReq(http.MethodDelete, "/api/v1/users/"+name, nil)
			default:
				_ = doReq(http.MethodPost, "/api/v1/users/base/kick", nil)
				_ = doReq(http.MethodGet, "/api/v1/users", nil)
			}
		}(i)
	}
	wg.Wait()

	// Verify Control API remains responsive and un-deadlocked after 100-way burst.
	if code := doReq(http.MethodGet, "/api/v1/stats", nil); code != http.StatusOK {
		t.Fatalf("post-stress GET /api/v1/stats = %d, want 200", code)
	}
}
