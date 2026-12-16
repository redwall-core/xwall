package tests

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

func TestActiveProbingUniform404AllUserAgentsAndTruncatedPOST(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	decoyDir := t.TempDir()
	if werr := os.WriteFile(filepath.Join(decoyDir, "index.html"), []byte("<html><body>welcome</body></html>\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}

	userAgents := []string{
		"curl/8.5.0",
		"Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	}

	t.Run("h2c_behind_proxy", func(t *testing.T) {
		srv, serr := h2.NewServer(h2.ServerConfig{
			Listen:    "127.0.0.1:0",
			Transport: "h2c",
			Path:      "/api/secret-main",
			SplitPath: "/cdn/secret-up",
			DecoyRoot: decoyDir,
			SrvCtx:    srvCtx,
			OnLink: func(link carrier.Link, _ *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
				s.ClearKeys()
				o.ClearKeys()
				_ = link.Close()
				return nil
			},
		})
		if serr != nil {
			t.Fatal(serr)
		}
		var lc net.ListenConfig
		ln, lerr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		go func() { _ = srv.ServeListener(ctx, ln) }()
		defer func() { _ = srv.Close() }()

		hc := &http.Client{Timeout: 5 * time.Second}
		baseURL := "http://" + ln.Addr().String()

		type probeCase struct {
			method string
			path   string
			ct     string
			cookie string
			body   string
		}
		probes := []probeCase{
			{http.MethodGet, "/api/secret-main", "", "", ""},
			{http.MethodPost, "/api/secret-main", "application/grpc", "", "invalid-grpc"},
			{http.MethodPost, "/api/secret-main", "application/octet-stream", "", "invalid-post"},
			{http.MethodPatch, "/api/secret-main", "text/plain", "", "patch-body"},
			{http.MethodGet, "/cdn/secret-up", "", "", ""},
			{http.MethodPost, "/cdn/secret-up", "application/octet-stream", "_sid=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "bad-chunk"},
			{http.MethodPatch, "/random-nonexistent", "text/plain", "", "patch-random"},
		}

		for _, ua := range userAgents {
			baseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/random-404", nil)
			baseReq.Header.Set("User-Agent", ua)
			baseResp, berr := hc.Do(baseReq)
			if berr != nil {
				t.Fatalf("baseline GET failed (ua=%q): %v", ua, berr)
			}
			baseBody, _ := io.ReadAll(baseResp.Body)
			_ = baseResp.Body.Close()
			if baseResp.StatusCode != http.StatusNotFound || len(baseBody) != 146 {
				t.Fatalf("baseline (ua=%q) status=%d len=%d, want 404 and 146", ua, baseResp.StatusCode, len(baseBody))
			}

			for _, p := range probes {
				req, _ := http.NewRequestWithContext(ctx, p.method, baseURL+p.path, strings.NewReader(p.body))
				req.Header.Set("User-Agent", ua)
				if p.ct != "" {
					req.Header.Set("Content-Type", p.ct)
				}
				if p.cookie != "" {
					req.Header.Set("Cookie", p.cookie)
				}
				resp, rerr := hc.Do(req)
				if rerr != nil {
					t.Fatalf("probe %s %s (ua=%q) failed: %v", p.method, p.path, ua, rerr)
				}
				gotBody, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				if resp.StatusCode != baseResp.StatusCode {
					t.Fatalf("probe %s %s (ua=%q) status=%d, want %d", p.method, p.path, ua, resp.StatusCode, baseResp.StatusCode)
				}
				if resp.Header.Get("Content-Type") != baseResp.Header.Get("Content-Type") {
					t.Fatalf("probe %s %s (ua=%q) Content-Type=%q, want %q", p.method, p.path, ua, resp.Header.Get("Content-Type"), baseResp.Header.Get("Content-Type"))
				}
				if resp.Header.Get("Content-Length") != baseResp.Header.Get("Content-Length") {
					t.Fatalf("probe %s %s (ua=%q) Content-Length=%q, want %q", p.method, p.path, ua, resp.Header.Get("Content-Length"), baseResp.Header.Get("Content-Length"))
				}
				if !bytes.Equal(gotBody, baseBody) {
					t.Fatalf("probe %s %s (ua=%q) body mismatch: len=%d want=%d", p.method, p.path, ua, len(gotBody), len(baseBody))
				}
			}

			// Truncated POST with large Content-Length must return fast 404 without a 4s timing oracle.
			measureTruncated := func(targetPath string) (time.Duration, int, string) {
				start := time.Now()
				d := &net.Dialer{Timeout: 2 * time.Second}
				c, derr := d.DialContext(ctx, "tcp", ln.Addr().String())
				if derr != nil {
					t.Fatalf("dial raw tcp: %v", derr)
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				rawReq := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: edge.example.invalid\r\nUser-Agent: %s\r\nContent-Type: application/grpc\r\nContent-Length: 200000\r\n\r\nhello", targetPath, ua)
				if _, werr := c.Write([]byte(rawReq)); werr != nil {
					t.Fatalf("write raw req: %v", werr)
				}
				rawResp, _ := io.ReadAll(c)
				elapsed := time.Since(start)
				parts := strings.SplitN(string(rawResp), "\r\n\r\n", 2)
				body := ""
				if len(parts) == 2 {
					body = parts[1]
				}
				return elapsed, len(body), body
			}

			dtRand, lenRand, bodyRand := measureTruncated("/random-404")
			dtMain, lenMain, bodyMain := measureTruncated("/api/secret-main")
			dtUp, lenUp, bodyUp := measureTruncated("/cdn/secret-up")

			if lenRand != 146 || bodyRand != string(baseBody) || bodyMain != bodyRand || bodyUp != bodyRand {
				t.Fatalf("truncated POST body mismatch: rand=%d main=%d up=%d", lenRand, lenMain, lenUp)
			}
			if dtRand > 500*time.Millisecond || dtMain > 500*time.Millisecond || dtUp > 500*time.Millisecond {
				t.Fatalf("truncated POST too slow: rand=%v main=%v up=%v", dtRand, dtMain, dtUp)
			}
		}
	})

	t.Run("standalone_tls_decoy_root", func(t *testing.T) {
		sni := "decoy.example.invalid"
		certPath, keyPath, rootCAs := benchSelfSignedCertFiles(t, sni)
		srv, serr := h2.NewServer(h2.ServerConfig{
			Listen:    "127.0.0.1:0",
			Transport: "tls",
			TLSCert:   certPath,
			TLSKey:    keyPath,
			Path:      "/v2/secret-tun",
			SplitPath: "/v2/secret-up",
			DecoyRoot: decoyDir,
			SrvCtx:    srvCtx,
			OnLink: func(link carrier.Link, _ *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
				s.ClearKeys()
				o.ClearKeys()
				_ = link.Close()
				return nil
			},
		})
		if serr != nil {
			t.Fatal(serr)
		}
		var lc net.ListenConfig
		ln, lerr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		go func() { _ = srv.ServeListener(ctx, ln) }()
		defer func() { _ = srv.Close() }()

		hc := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					ServerName: sni,
					RootCAs:    rootCAs,
					MinVersion: tls.VersionTLS13,
				},
			},
		}
		defer hc.CloseIdleConnections()

		for _, ua := range userAgents {
			r1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ln.Addr().String()+"/random-missing", nil)
			r1.Header.Set("User-Agent", ua)
			resp1, err1 := hc.Do(r1)
			if err1 != nil {
				t.Fatal(err1)
			}
			b1, _ := io.ReadAll(resp1.Body)
			_ = resp1.Body.Close()

			r2, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/v2/secret-tun", strings.NewReader("probe"))
			r2.Header.Set("User-Agent", ua)
			r2.Header.Set("Content-Type", "application/grpc")
			resp2, err2 := hc.Do(r2)
			if err2 != nil {
				t.Fatal(err2)
			}
			b2, _ := io.ReadAll(resp2.Body)
			_ = resp2.Body.Close()

			if resp1.StatusCode != http.StatusNotFound || resp2.StatusCode != http.StatusNotFound || !bytes.Equal(b1, b2) || len(b1) != 112 {
				t.Fatalf("TLS decoy mismatch (ua=%q): s1=%d s2=%d len1=%d len2=%d", ua, resp1.StatusCode, resp2.StatusCode, len(b1), len(b2))
			}
		}
	})
}

func TestTLSCertPinMismatchFailsFastWithRootCause(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sni := "pin.example.invalid"
	certPath, keyPath, rootCAs := benchSelfSignedCertFiles(t, sni)
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		TLSCert:   certPath,
		TLSKey:    keyPath,
		Path:      "/pin-test",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, s *crypto.Sealer, o *crypto.Opener) error {
			s.ClearKeys()
			o.ClearKeys()
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	wrongPin := strings.Repeat("ab", 32)
	cli, err := xwallclient.NewClient(xwallclient.Config{
		ServerAddr:    ln.Addr().String(),
		ServerPubKey:  base64.RawURLEncoding.EncodeToString(pub),
		PSK:           base64.RawURLEncoding.EncodeToString(psk[:]),
		SNI:           sni,
		Path:          "/pin-test",
		TLSCertSHA256: wrongPin,
		RootCAs:       rootCAs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	start := time.Now()
	serr := cli.Start(ctx)
	elapsed := time.Since(start)
	if serr == nil {
		t.Fatal("expected Start with wrong TLSCertSHA256 to fail")
	}
	if !errors.Is(serr, carrier.ErrPermanent) {
		t.Fatalf("Start error = %v, want errors.Is(..., carrier.ErrPermanent)", serr)
	}
	if !strings.Contains(serr.Error(), "tls_cert_sha256 pin mismatch") {
		t.Fatalf("Start error = %q, want wrapped 'tls_cert_sha256 pin mismatch' root cause", serr.Error())
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("Start with TLS pin mismatch took %v, want fail-fast < 1.5s (not 15s timeout)", elapsed)
	}
}
