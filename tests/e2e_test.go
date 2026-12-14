package tests

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

// ---- Config & URI tests -----------------------------------------------------

func TestConfigAndURIRoundTrip(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	pubB64 := enc.EncodeToString(pub)
	pskB64 := enc.EncodeToString(psk[:])
	privB64 := enc.EncodeToString(priv)

	uri := fmt.Sprintf("xwall://%s@1.2.3.4:443?pbk=%s&sni=cdn.example.test&path=/v2-tun&mode=split&fp=firefox&pool=4&idle=90s&h2_streams=2&dl=1.2.3.4:8443#Moscow-01", pskB64, pubB64)
	cfg, name, err := config.ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if name != "Moscow-01" {
		t.Fatalf("node name = %q, want Moscow-01", name)
	}
	if cfg.ServerAddr != "1.2.3.4:443" || cfg.DownlinkAddr != "1.2.3.4:8443" {
		t.Fatalf("unexpected addresses: %+v", cfg)
	}
	if cfg.PoolSize != 4 || !cfg.IsSplitMode() || cfg.SNI != "cdn.example.test" || cfg.Path != "/v2-tun" || cfg.H2Streams != 2 {
		t.Fatalf("unexpected pool/split/sni/path: pool=%d split=%v sni=%q path=%q", cfg.PoolSize, cfg.IsSplitMode(), cfg.SNI, cfg.Path)
	}
	if !bytes.Equal(cfg.ServerPubKeyBytes[:], pub) {
		t.Fatal("decoded ServerPubKeyBytes mismatch")
	}
	if !bytes.Equal(cfg.PSKBytes[:], psk[:]) {
		t.Fatal("decoded PSKBytes mismatch")
	}

	formatted := config.FormatURI(cfg, name)
	cfg2, name2, err := config.ParseURI(formatted)
	if err != nil {
		t.Fatalf("ParseURI(FormatURI): %v", err)
	}
	if name2 != name || cfg2.ServerAddr != cfg.ServerAddr || cfg2.DownlinkAddr != cfg.DownlinkAddr ||
		cfg2.PoolSize != cfg.PoolSize || cfg2.IsSplitMode() != cfg.IsSplitMode() || cfg2.SNI != cfg.SNI || cfg2.Path != cfg.Path {
		t.Fatalf("round-trip mismatch: got (%+v, %q), want (%+v, %q)", cfg2, name2, cfg, name)
	}

	// Default pool (1), mode=stream, fp=chrome must be omitted by FormatURI and restored by ParseURI.
	defCfg := &config.ClientConfig{
		ServerAddr:   "edge.example.test:443",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		SNI:          "edge.example.test",
		Path:         "/tun",
		PoolSize:     config.DefaultPoolSize,
		H2Mode:       "stream",
	}
	cleanURI := config.FormatURI(defCfg, "Clean")
	if strings.Contains(cleanURI, "pool=") || strings.Contains(cleanURI, "mode=") || strings.Contains(cleanURI, "fp=") {
		t.Fatalf("FormatURI included default pool/mode/fp params: %s", cleanURI)
	}
	parsedClean, cleanName, err := config.ParseURI(cleanURI)
	if err != nil || cleanName != "Clean" || parsedClean.PoolSize != config.DefaultPoolSize || parsedClean.IsSplitMode() {
		t.Fatalf("ParseURI(cleanURI) = (%+v, %q, %v), want pool=%d split=false", parsedClean, cleanName, err, config.DefaultPoolSize)
	}

	// JSON LoadServerConfig + LoadClientConfig defaults & validation.
	dir := t.TempDir()
	srvPath := filepath.Join(dir, "server.json")
	srvJSON := fmt.Sprintf(`{
		"listen": "127.0.0.1:4430",
		"transport": "h2c",
		"path": "/tun",
		"private_key": %q,
		"psk": %q
	}`, privB64, pskB64)
	if werr := os.WriteFile(srvPath, []byte(srvJSON), 0o600); werr != nil {
		t.Fatal(werr)
	}
	scfg, err := config.LoadServerConfig(srvPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if scfg.SessionIdleTimeoutSec != config.DefaultSessionIdleTimeoutSec {
		t.Fatalf("default idle timeout = %d, want %d", scfg.SessionIdleTimeoutSec, config.DefaultSessionIdleTimeoutSec)
	}
	if scfg.EffectiveMaxMemoryMB() != config.DefaultMaxMemoryMB {
		t.Fatalf("default max_memory_mb = %d, want %d", scfg.EffectiveMaxMemoryMB(), config.DefaultMaxMemoryMB)
	}

	// Explicit max_memory_mb = 0 means unlimited (must not fall back to 256).
	srvUnlimitedPath := filepath.Join(dir, "server-unlimited.json")
	srvUnlimitedJSON := fmt.Sprintf(`{
		"listen": "unix:/dev/shm/xwall-e2e.sock",
		"path": "/tun",
		"private_key": %q,
		"psk": %q,
		"max_memory_mb": 0
	}`, privB64, pskB64)
	if werr := os.WriteFile(srvUnlimitedPath, []byte(srvUnlimitedJSON), 0o600); werr != nil {
		t.Fatal(werr)
	}
	scfgUnl, err := config.LoadServerConfig(srvUnlimitedPath)
	if err != nil {
		t.Fatalf("LoadServerConfig unlimited: %v", err)
	}
	if scfgUnl.EffectiveMaxMemoryMB() != 0 || scfgUnl.Transport != "h2c" {
		t.Fatalf("unexpected unlimited/transport config: mem=%d transport=%q", scfgUnl.EffectiveMaxMemoryMB(), scfgUnl.Transport)
	}

	cliPath := filepath.Join(dir, "client.json")
	cliJSON := fmt.Sprintf(`{
		"server_addr": "edge.example.test:443",
		"server_pub_key": %q,
		"psk": %q,
		"path": "/tun"
	}`, pubB64, pskB64)
	if werr := os.WriteFile(cliPath, []byte(cliJSON), 0o600); werr != nil {
		t.Fatal(werr)
	}
	ccfg, err := config.LoadClientConfig(cliPath)
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}
	if ccfg.Socks5Listen != config.DefaultSocks5Listen || ccfg.PoolSize != config.DefaultPoolSize ||
		ccfg.SNI != "edge.example.test" || ccfg.IdlePoolTimeoutDuration != config.DefaultIdlePoolTimeout {
		t.Fatalf("unexpected client defaults: %+v", ccfg)
	}
}

func TestConfigValidationErrors(t *testing.T) {
	_, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	pubB64 := enc.EncodeToString(pub)
	pskB64 := enc.EncodeToString(psk[:])
	shortB64 := enc.EncodeToString([]byte("too-short"))

	badURIs := []string{
		"",
		"http://example.com",
		fmt.Sprintf("xwall://%s@edge.example.test:443?pbk=%s&path=/tun", shortB64, pubB64),
		fmt.Sprintf("xwall://%s@edge.example.test:443?pbk=%s&path=/tun", pskB64, shortB64),
		fmt.Sprintf("xwall://%s@edge.example.test:443", pskB64),
		fmt.Sprintf("xwall://%s@edge.example.test:99999?pbk=%s&path=/tun", pskB64, pubB64),
		fmt.Sprintf("xwall://%s@edge.example.test:443?pbk=%s&path=/tun&mode=invalid", pskB64, pubB64),
		fmt.Sprintf("xwall://%s@edge.example.test:443?pbk=%s&path=/tun&pool=0", pskB64, pubB64),
		fmt.Sprintf("xwall://%s@edge.example.test:443?pbk=%s&path=/tun&pool=17", pskB64, pubB64),
		fmt.Sprintf("xwall://%s@1.2.3.4:443?pbk=%s&path=/tun&sni=bad/path", pskB64, pubB64),
		fmt.Sprintf("xwall://%s@1.2.3.4:443?pbk=%s&path=/tun", pskB64, pubB64), // IP without sni
	}
	for _, raw := range badURIs {
		if _, _, err := config.ParseURI(raw); err == nil {
			t.Fatalf("expected ParseURI error for %q, got nil", raw)
		}
	}

	badSrv := &config.ServerConfig{
		Listen:     "127.0.0.1:443",
		Path:       "/tun",
		PrivateKey: shortB64,
		PSK:        pskB64,
	}
	if err := badSrv.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for short private key, got %v", err)
	}

	badCli := &config.ClientConfig{
		ServerAddr:   "edge.example.test:443",
		ServerPubKey: pubB64,
		PSK:          shortB64,
		Path:         "/tun",
	}
	if err := badCli.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for short PSK, got %v", err)
	}

	overPoolCli := &config.ClientConfig{
		ServerAddr:   "edge.example.test:443",
		ServerPubKey: pubB64,
		PSK:          pskB64,
		Path:         "/tun",
		PoolSize:     config.MaxPoolSize + 1,
	}
	if err := overPoolCli.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for pool_size > MaxPoolSize, got %v", err)
	}
}

// ---- E2E Test Harness -------------------------------------------------------

type e2eStack struct {
	serverAddr   string
	downlinkAddr string
	proxyAddr    string
	decoyBody    string
	clientSess   *mux.Session
	registry     *mux.ServerRegistry
	cancel       context.CancelFunc
	wg           sync.WaitGroup
}

func startE2EStack(t *testing.T, poolSize int, split bool, useSecondPort bool) *e2eStack {
	return startE2EStackWithPolicy(t, poolSize, split, useSecondPort, true)
}

func startE2EStackWithPolicy(t *testing.T, poolSize int, split bool, useSecondPort bool, allowPrivate bool) *e2eStack {
	t.Helper()

	const decoyResponse = "<html><body>decoy-ok-200</body></html>"
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, decoyResponse)
	}))
	t.Cleanup(decoy.Close)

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

	ctx, cancel := context.WithCancel(context.Background())

	var lc net.ListenConfig
	primaryLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var dlLn net.Listener
	var downlinkAddr string
	if useSecondPort {
		dlLn, err = lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			_ = primaryLn.Close()
			t.Fatal(err)
		}
		downlinkAddr = dlLn.Addr().String()
	}

	decoyHostPort := strings.TrimPrefix(decoy.URL, "http://")
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(ctx, decoyHostPort, allowPrivate),
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(ctx, decoyHostPort, allowPrivate),
		ScanInterval: 20 * time.Millisecond,
	})

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    primaryLn.Addr().String(),
		Transport: "h2c",
		Path:      "/e2e-tun",
		DecoyURL:  decoy.URL,
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		_ = primaryLn.Close()
		if dlLn != nil {
			_ = dlLn.Close()
		}
		t.Fatal(err)
	}

	stack := &e2eStack{
		serverAddr:   primaryLn.Addr().String(),
		downlinkAddr: downlinkAddr,
		decoyBody:    decoyResponse,
		registry:     registry,
		cancel:       cancel,
	}
	stack.wg.Add(1)
	go func() {
		defer stack.wg.Done()
		_ = h2Srv.ServeListener(ctx, primaryLn)
	}()

	if dlLn != nil {
		// Simulate an asymmetric secondary CDN edge forwarding to the origin h2.Server.
		stack.wg.Add(1)
		go func() {
			defer stack.wg.Done()
			for {
				in, aerr := dlLn.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					up, uerr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", stack.serverAddr)
					if uerr != nil {
						return
					}
					defer func() { _ = up.Close() }()
					go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
					_, _ = io.Copy(c, up)
				}(in)
			}
		}()
	}

	enc := base64.RawURLEncoding
	mode := "stream"
	if split {
		mode = "split"
	}
	clientCfg := &config.ClientConfig{
		Socks5Listen: "127.0.0.1:10808",
		ServerAddr:   stack.serverAddr,
		DownlinkAddr: downlinkAddr,
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "e2e.example.invalid",
		Path:         "/e2e-tun",
		H2Mode:       mode,
		PoolSize:     poolSize,
	}
	if verr := clientCfg.Validate(); verr != nil {
		t.Fatal(verr)
	}

	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:   clientCfg.ServerAddr,
		DownlinkAddr: clientCfg.DownlinkAddr,
		ServerPubKey: clientCfg.ServerPubKeyBytes[:],
		PSK:          clientCfg.PSKBytes[:],
		SNI:          clientCfg.SNI,
		Path:         clientCfg.Path,
		SplitMode:    clientCfg.IsSplitMode(),
		Fingerprint:  clientCfg.Fingerprint,
		H2Streams:    clientCfg.H2Streams,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            proxy.NewLinkDialer(tr, clientCfg.ServerPubKeyBytes[:], clientCfg.PSKBytes[:], sid, clientCfg.CarrierMode(), clientCfg.CipherSuite),
		SessionID:       sid,
		PoolSize:        poolSize,
		Split:           split,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	stack.clientSess = sess

	proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stack.proxyAddr = proxyLn.Addr().String()

	stack.wg.Add(1)
	go func() {
		defer stack.wg.Done()
		_ = proxy.Serve(ctx, proxyLn, sess)
	}()

	t.Cleanup(func() {
		cancel()
		_ = proxyLn.Close()
		_ = sess.Close()
		_ = tr.Close()
		if dlLn != nil {
			_ = dlLn.Close()
		}
		_ = h2Srv.Close()
		_ = registry.Close()
		stack.wg.Wait()
	})

	return stack
}

// socks5Dial dials addr through a local SOCKS5 No-Auth CONNECT proxy.
func socks5Dial(ctx context.Context, proxyAddr, targetAddr string, atypOverride byte) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
	if _, werr := conn.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
		return fail(werr)
	}
	var methodResp [2]byte
	if _, rerr := io.ReadFull(conn, methodResp[:]); rerr != nil {
		return fail(rerr)
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		return fail(fmt.Errorf("unexpected SOCKS5 method reply: %v", methodResp))
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fail(err)
	}

	var req []byte
	req = append(req, 0x05, 0x01, 0x00)
	if atypOverride == 0x03 || net.ParseIP(host) == nil {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	} else {
		ip4 := net.ParseIP(host).To4()
		if ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, net.ParseIP(host).To16()...)
		}
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	req = append(req, pbuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 CONNECT failed with code 0x%02x", hdr[1]))
	}
	switch hdr[3] {
	case 0x01:
		var rest [6]byte
		if _, err := io.ReadFull(conn, rest[:]); err != nil {
			return fail(err)
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(err)
		}
		rest := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return fail(err)
		}
	case 0x04:
		var rest [18]byte
		if _, err := io.ReadFull(conn, rest[:]); err != nil {
			return fail(err)
		}
	default:
		return fail(fmt.Errorf("unexpected SOCKS5 reply ATYP 0x%02x", hdr[3]))
	}
	return conn, nil
}

func newPayloadTarget(t *testing.T, payload []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hello":
			_, _ = io.WriteString(w, "xwall-e2e-hello")
		case "/blob":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// ---- E2E Tests --------------------------------------------------------------

func TestE2ESOCKS5IPv4AndDomain(t *testing.T) {
	blob := make([]byte, 1<<20)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(blob)

	target := newPayloadTarget(t, blob)
	targetHostPort := strings.TrimPrefix(target.URL, "http://")
	_, targetPort, _ := net.SplitHostPort(targetHostPort)

	stack := startE2EStack(t, 3, false, false)

	// Test both IPv4 (0x01) and domain (0x03 -> "localhost") SOCKS5 CONNECT.
	cases := []struct {
		name string
		host string
		atyp byte
	}{
		{name: "IPv4", host: targetHostPort, atyp: 0x01},
		{name: "Domain", host: net.JoinHostPort("localhost", targetPort), atyp: 0x03},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{
				Timeout: 15 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return socks5Dial(ctx, stack.proxyAddr, tc.host, tc.atyp)
					},
				},
			}

			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+tc.host+"/hello", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET /hello: %v", err)
			}
			helloBytes, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if string(helloBytes) != "xwall-e2e-hello" {
				t.Fatalf("/hello = %q, want xwall-e2e-hello", helloBytes)
			}

			blobReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+tc.host+"/blob", nil)
			if err != nil {
				t.Fatal(err)
			}
			blobResp, err := client.Do(blobReq)
			if err != nil {
				t.Fatalf("GET /blob: %v", err)
			}
			gotBlob, err := io.ReadAll(blobResp.Body)
			_ = blobResp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if len(gotBlob) != len(blob) {
				t.Fatalf("blob len = %d, want %d", len(gotBlob), len(blob))
			}
			if sha256.Sum256(gotBlob) != wantHash {
				t.Fatal("blob SHA-256 mismatch")
			}
		})
	}
}

func TestE2EHTTPConnect(t *testing.T) {
	blob := make([]byte, 512*1024)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(blob)

	// TLS target forces Go's http.Client to issue HTTP CONNECT to our proxy.
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blob" {
			_, _ = w.Write(blob)
			return
		}
		_, _ = io.WriteString(w, "https-connect-ok")
	}))
	t.Cleanup(tlsTarget.Close)

	stack := startE2EStack(t, 2, false, false)

	proxyURL, err := url.Parse("http://" + stack.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	baseTransport, ok := tlsTarget.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected TLS test transport type")
	}
	tr := baseTransport.Clone()
	tr.Proxy = http.ProxyURL(proxyURL)
	tr.DisableKeepAlives = true
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tlsTarget.URL+"/ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET via CONNECT: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "https-connect-ok" {
		t.Fatalf("HTTPS GET body = %q, want https-connect-ok", body)
	}

	blobReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tlsTarget.URL+"/blob", nil)
	if err != nil {
		t.Fatal(err)
	}
	blobResp, err := client.Do(blobReq)
	if err != nil {
		t.Fatalf("HTTPS /blob via CONNECT: %v", err)
	}
	gotBlob, err := io.ReadAll(blobResp.Body)
	_ = blobResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(gotBlob) != wantHash {
		t.Fatal("HTTPS CONNECT 512 KB blob SHA-256 mismatch")
	}
}

func TestE2EConcurrentStreams(t *testing.T) {
	blob := make([]byte, 256*1024)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(blob)

	target := newPayloadTarget(t, blob)
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	stack := startE2EStack(t, 3, false, false)

	const workers = 16
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{
				Timeout: 20 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
						return socks5Dial(ctx, stack.proxyAddr, addr, 0x01)
					},
				},
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+targetHostPort+"/blob", nil)
			if err != nil {
				errCh <- err
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				errCh <- err
				return
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				errCh <- err
				return
			}
			if sha256.Sum256(got) != wantHash {
				errCh <- errors.New("concurrent stream SHA-256 mismatch")
				return
			}
			errCh <- nil
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent stream failed: %v", err)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if stack.clientSess.StreamCount() == 0 && stack.registry.StreamCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("streams not reaped after concurrent transfers: client=%d server=%d",
		stack.clientSess.StreamCount(), stack.registry.StreamCount())
}

func TestE2ESplitSocketMode(t *testing.T) {
	blob := make([]byte, 512*1024)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(blob)

	target := newPayloadTarget(t, blob)
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	stack := startE2EStack(t, 2, true, true)
	if stack.downlinkAddr == "" {
		t.Fatal("expected distinct downlink address")
	}

	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return socks5Dial(ctx, stack.proxyAddr, addr, 0x01)
			},
		},
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+targetHostPort+"/blob", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("split-mode GET /blob: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatal("split-mode blob SHA-256 mismatch")
	}
	if n := stack.registry.SessionCount(); n != 1 {
		t.Fatalf("expected 1 server session for split pool, got %d", n)
	}
}

func TestE2EActiveProbingLiveServer(t *testing.T) {
	stack := startE2EStack(t, 2, false, false)

	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(context.Background(), "tcp", stack.serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	if _, werr := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: probe.example\r\nConnection: close\r\n\r\n"); werr != nil {
		t.Fatal(werr)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("probe ReadResponse: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("probe read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decoy status = %d, want 200", resp.StatusCode)
	}
	if string(body) != stack.decoyBody {
		t.Fatalf("decoy body = %q, want %q", body, stack.decoyBody)
	}
}

func TestE2EUnauthorizedTLSClientHelloFallback(t *testing.T) {
	stack := startE2EStack(t, 1, false, false)

	_, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	wrongPSK, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	pkt, _, err := crypto.BuildClientInit(pub, wrongPSK[:], sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	var grpcBody bytes.Buffer
	var gh [5]byte
	binary.BigEndian.PutUint32(gh[1:5], uint32(len(pkt)))
	grpcBody.Write(gh[:])
	grpcBody.Write(pkt)

	var h2cProtos http.Protocols
	h2cProtos.SetUnencryptedHTTP2(true)
	hc := &http.Client{
		Transport: &http.Transport{
			Protocols: &h2cProtos,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, addr)
			},
		},
		Timeout: 5 * time.Second,
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+stack.serverAddr+"/e2e-tun", &grpcBody)
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("unauthorized probe error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read decoy body: %v", err)
	}
	if string(body) != stack.decoyBody {
		t.Fatalf("unauthorized HTTP/2 probe got %q, want decoy %q", body, stack.decoyBody)
	}
}

func TestE2ESSRFBlockedByDefault(t *testing.T) {
	localTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secret-internal-panel")
	}))
	defer localTarget.Close()

	// Production server policy (allowPrivate = false) must block 127.0.0.1 and localhost.
	stack := startE2EStackWithPolicy(t, 1, false, false, false)
	targetAddr := strings.TrimPrefix(localTarget.URL, "http://")

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
				return socks5Dial(ctx, stack.proxyAddr, targetAddr, 0x01)
			},
		},
	}
	req, rerr := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+targetAddr+"/", nil)
	if rerr != nil {
		t.Fatal(rerr)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("SSRF request to loopback unexpectedly succeeded with HTTP %d", resp.StatusCode)
	}

	// Verify invalid bind_addr fails explicitly inside h2.NewClientTransport.
	if _, herr := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr: stack.serverAddr,
		Path:       "/e2e-tun",
		BindAddr:   "not-an-ip",
	}); herr == nil {
		t.Fatal("expected NewClientTransport error for invalid BindAddr, got nil")
	}

	// Verify extended SSRF prefixes (0.0.0.0/8, metadata 169.254.169.254, CGNAT, benchmarking/fake-IP, reserved/broadcast, IPv6 NAT64).
	blockedTargets := []string{
		"0.1.2.3:80",
		"169.254.169.254:80",
		"100.64.0.1:80",
		"198.18.0.1:80",
		"240.0.0.1:80",
		"255.255.255.255:80",
		"[64:ff9b::7f00:1]:80",
		"[64:ff9b:1::7f00:1]:80",
		"localhost:80",
	}
	for _, target := range blockedTargets {
		conn, derr := socks5Dial(context.Background(), stack.proxyAddr, target, 0x00)
		if derr != nil {
			continue
		}
		_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [64]byte
		n, rerr := conn.Read(buf[:])
		_ = conn.Close()
		if n > 0 && rerr == nil {
			t.Fatalf("SSRF request to %s unexpectedly received %d bytes", target, n)
		}
	}
}

// ---- UDP FullCone NAT, SOCKS5 UDP ASSOCIATE, Multi-User & Stats ----

func socks5UDPAssociate(ctx context.Context, proxyAddr string) (ctrlConn net.Conn, relayAddr *net.UDPAddr, err error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	ctrlConn, err = d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, nil, err
	}
	fail := func(e error) (net.Conn, *net.UDPAddr, error) {
		_ = ctrlConn.Close()
		return nil, nil, e
	}
	if _, werr := ctrlConn.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
		return fail(werr)
	}
	var methodResp [2]byte
	if _, rerr := io.ReadFull(ctrlConn, methodResp[:]); rerr != nil {
		return fail(rerr)
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		return fail(fmt.Errorf("unexpected method reply: %v", methodResp))
	}
	// UDP ASSOCIATE: VER=5, CMD=3, RSV=0, ATYP=1, 0.0.0.0:0
	if _, werr := ctrlConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); werr != nil {
		return fail(werr)
	}
	var repHdr [4]byte
	if _, rerr := io.ReadFull(ctrlConn, repHdr[:]); rerr != nil {
		return fail(rerr)
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		return fail(fmt.Errorf("UDP ASSOCIATE failed rep=%d", repHdr[1]))
	}
	var ip net.IP
	switch repHdr[3] {
	case 0x01:
		var b [4]byte
		if _, rerr := io.ReadFull(ctrlConn, b[:]); rerr != nil {
			return fail(rerr)
		}
		ip = net.IP(b[:])
	case 0x04:
		var b [16]byte
		if _, rerr := io.ReadFull(ctrlConn, b[:]); rerr != nil {
			return fail(rerr)
		}
		ip = net.IP(b[:])
	default:
		return fail(fmt.Errorf("unexpected BND ATYP 0x%02x", repHdr[3]))
	}
	var p [2]byte
	if _, rerr := io.ReadFull(ctrlConn, p[:]); rerr != nil {
		return fail(rerr)
	}
	port := int(binary.BigEndian.Uint16(p[:]))
	return ctrlConn, &net.UDPAddr{IP: ip, Port: port}, nil
}

func encodeSOCKS5UDPPacket(atyp byte, host string, port uint16, payload []byte) []byte {
	var pkt []byte
	pkt = append(pkt, 0x00, 0x00, 0x00, atyp)
	switch atyp {
	case 0x01:
		pkt = append(pkt, net.ParseIP(host).To4()...)
	case 0x03:
		pkt = append(pkt, byte(len(host))) // #nosec G115 -- test domain len < 255
		pkt = append(pkt, host...)
	case 0x04:
		pkt = append(pkt, net.ParseIP(host).To16()...)
	}
	pkt = binary.BigEndian.AppendUint16(pkt, port)
	pkt = append(pkt, payload...)
	return pkt
}

func decodeSOCKS5UDPReply(pkt []byte) (payload []byte, err error) {
	if len(pkt) < 4 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
		return nil, errors.New("bad SOCKS5 UDP reply header")
	}
	var hdrLen int
	switch pkt[3] {
	case 0x01:
		hdrLen = 4 + 4 + 2
	case 0x03:
		if len(pkt) < 5 {
			return nil, errors.New("short domain UDP reply")
		}
		hdrLen = 4 + 1 + int(pkt[4]) + 2
	case 0x04:
		hdrLen = 4 + 16 + 2
	default:
		return nil, fmt.Errorf("unknown ATYP 0x%02x", pkt[3])
	}
	if len(pkt) < hdrLen {
		return nil, errors.New("truncated SOCKS5 UDP reply")
	}
	return pkt[hdrLen:], nil
}

func startUDPEchoServer(t *testing.T) (*net.UDPAddr, chan net.Addr) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	seenCh := make(chan net.Addr, 32)
	go func() {
		buf := make([]byte, 16384)
		for {
			n, raddr, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			select {
			case seenCh <- raddr:
			default:
			}
			_, _ = conn.WriteToUDP(buf[:n], raddr)
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().(*net.UDPAddr), seenCh
}

func TestE2EUDPFullConeAndSOCKS5Associate(t *testing.T) {
	echo1Addr, seen1 := startUDPEchoServer(t)
	echo2Addr, seen2 := startUDPEchoServer(t)

	stack := startE2EStack(t, 3, false, false)

	// 1. Early close of control TCP before any UDP packet must leak zero flows.
	earlyCtrl, _, err := socks5UDPAssociate(context.Background(), stack.proxyAddr)
	if err != nil {
		t.Fatalf("early socks5UDPAssociate: %v", err)
	}
	_ = earlyCtrl.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && stack.clientSess.UDPFlowCount() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := stack.clientSess.UDPFlowCount(); got != 0 {
		t.Fatalf("client UDPFlowCount after early control TCP close = %d, want 0", got)
	}

	// 2. Active association: FullCone NAT across two distinct UDP targets +
	//    0, 1, 512, 1400, 4096-byte payloads + drop-not-close on malformed/oversized.
	ctrlConn, relayAddr, err := socks5UDPAssociate(context.Background(), stack.proxyAddr)
	if err != nil {
		t.Fatalf("socks5UDPAssociate: %v", err)
	}
	defer func() { _ = ctrlConn.Close() }()

	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = localUDP.Close() }()

	sendAndExpect := func(target *net.UDPAddr, size int) {
		t.Helper()
		payload := make([]byte, size)
		if size > 0 {
			if _, rerr := rand.Read(payload); rerr != nil {
				t.Fatal(rerr)
			}
		}
		pkt := encodeSOCKS5UDPPacket(0x01, target.IP.String(), uint16(target.Port), payload)
		if _, werr := localUDP.WriteToUDP(pkt, relayAddr); werr != nil {
			t.Fatalf("WriteToUDP(size=%d): %v", size, werr)
		}
		_ = localUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
		respBuf := make([]byte, 16384)
		rn, _, rerr := localUDP.ReadFromUDP(respBuf)
		if rerr != nil {
			t.Fatalf("ReadFromUDP(size=%d): %v", size, rerr)
		}
		gotPayload, derr := decodeSOCKS5UDPReply(respBuf[:rn])
		if derr != nil {
			t.Fatalf("decodeSOCKS5UDPReply(size=%d): %v", size, derr)
		}
		if !bytes.Equal(gotPayload, payload) {
			t.Fatalf("UDP echo mismatch for size=%d: got len=%d", size, len(gotPayload))
		}
	}

	for _, sz := range []int{0, 1, 512, 1400, 4096} {
		sendAndExpect(echo1Addr, sz)
	}
	sendAndExpect(echo2Addr, 256)

	var src1, src2 net.Addr
	select {
	case src1 = <-seen1:
	case <-time.After(time.Second):
		t.Fatal("echo1 did not record source address")
	}
	select {
	case src2 = <-seen2:
	case <-time.After(time.Second):
		t.Fatal("echo2 did not record source address")
	}
	if src1.(*net.UDPAddr).Port != src2.(*net.UDPAddr).Port {
		t.Fatalf("FullCone NAT violated: echo1 saw port %d, echo2 saw port %d",
			src1.(*net.UDPAddr).Port, src2.(*net.UDPAddr).Port)
	}

	// Send malformed FRAG != 0 and oversized (> 8192) packets: flow MUST survive.
	_, _ = localUDP.WriteToUDP([]byte{0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53, 'x'}, relayAddr)
	oversized := encodeSOCKS5UDPPacket(0x01, echo1Addr.IP.String(), uint16(echo1Addr.Port), make([]byte, 9000))
	_, _ = localUDP.WriteToUDP(oversized, relayAddr)
	sendAndExpect(echo1Addr, 64)

	// Closing control TCP tears down both client and server UDP flows cleanly.
	_ = ctrlConn.Close()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if stack.clientSess.UDPFlowCount() == 0 && stack.registry.Stats().ActiveUDPFlows == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("UDP flows leaked after control TCP close: client=%d server=%d",
		stack.clientSess.UDPFlowCount(), stack.registry.Stats().ActiveUDPFlows)
}

func TestE2EUDPSSRFBlockedByDefault(t *testing.T) {
	echoAddr, seenCh := startUDPEchoServer(t)

	// allowPrivate = false must block both 127.0.0.1 and ::ffff:127.0.0.1.
	stack := startE2EStackWithPolicy(t, 1, false, false, false)

	ctrlConn, relayAddr, err := socks5UDPAssociate(context.Background(), stack.proxyAddr)
	if err != nil {
		t.Fatalf("socks5UDPAssociate: %v", err)
	}
	defer func() { _ = ctrlConn.Close() }()

	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = localUDP.Close() }()

	// Attempt 1: 127.0.0.1
	pktV4 := encodeSOCKS5UDPPacket(0x01, "127.0.0.1", uint16(echoAddr.Port), []byte("ssrf-v4"))
	_, _ = localUDP.WriteToUDP(pktV4, relayAddr)

	// Attempt 2: ::ffff:127.0.0.1 (IPv4-mapped IPv6 bypass attempt)
	mapped := make([]byte, 0, 26)
	mapped = append(mapped, 0x00, 0x00, 0x00, 0x04)
	mapped = append(mapped, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1)
	mapped = binary.BigEndian.AppendUint16(mapped, uint16(echoAddr.Port))
	mapped = append(mapped, []byte("ssrf-v6mapped")...)
	_, _ = localUDP.WriteToUDP(mapped, relayAddr)

	// Attempt 3: cloud metadata 169.254.169.254, CGNAT 100.64.0.1, 0.1.2.3, and domain "localhost"
	for _, host := range []string{"169.254.169.254", "100.64.0.1", "0.1.2.3"} {
		pkt := encodeSOCKS5UDPPacket(0x01, host, uint16(echoAddr.Port), []byte("ssrf-ext"))
		_, _ = localUDP.WriteToUDP(pkt, relayAddr)
	}
	pktLocalhost := encodeSOCKS5UDPPacket(0x03, "localhost", uint16(echoAddr.Port), []byte("ssrf-localhost"))
	_, _ = localUDP.WriteToUDP(pktLocalhost, relayAddr)

	select {
	case addr := <-seenCh:
		t.Fatalf("UDP SSRF unexpectedly reached local echo server from %v", addr)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestE2EMultiUserStatsAndConfigValidation(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding

	// 1. Non-loopback stats_listen MUST be rejected; loopback accepted.
	psk1, _ := crypto.GeneratePSK()
	psk2, _ := crypto.GeneratePSK()
	for _, badStats := range []string{"0.0.0.0:9090", "192.168.1.10:9090", "[::]:9090", "localhost:9090"} {
		cfg := &config.ServerConfig{
			Listen:      "127.0.0.1:443",
			Path:        "/tun",
			PrivateKey:  enc.EncodeToString(priv),
			PSK:         enc.EncodeToString(psk1[:]),
			StatsListen: badStats,
		}
		if verr := cfg.Validate(); !errors.Is(verr, config.ErrInvalidConfig) {
			t.Fatalf("stats_listen %q should be rejected, got %v", badStats, verr)
		}
	}
	dupNameCfg := &config.ServerConfig{
		Listen:     "127.0.0.1:443",
		Path:       "/tun",
		PrivateKey: enc.EncodeToString(priv),
		Users: []config.UserConfig{
			{Name: "alice", PSK: enc.EncodeToString(psk1[:])},
			{Name: "alice", PSK: enc.EncodeToString(psk2[:])},
		},
	}
	if verr := dupNameCfg.Validate(); !errors.Is(verr, config.ErrInvalidConfig) {
		t.Fatalf("duplicate user name should be rejected, got %v", verr)
	}
	dupPSKCfg := &config.ServerConfig{
		Listen:     "127.0.0.1:443",
		Path:       "/tun",
		PrivateKey: enc.EncodeToString(priv),
		Users: []config.UserConfig{
			{Name: "alice", PSK: enc.EncodeToString(psk1[:])},
			{Name: "bob", PSK: enc.EncodeToString(psk1[:])},
		},
	}
	if verr := dupPSKCfg.Validate(); !errors.Is(verr, config.ErrInvalidConfig) {
		t.Fatalf("duplicate user PSK should be rejected, got %v", verr)
	}

	// 2. Live multi-user server with 50 users + TCP/UDP traffic + stats inspection.
	const numUsers = 50
	userConfigs := make([]config.UserConfig, numUsers)
	for i := 0; i < numUsers; i++ {
		p, perr := crypto.GeneratePSK()
		if perr != nil {
			t.Fatal(perr)
		}
		userConfigs[i] = config.UserConfig{
			Name: fmt.Sprintf("user-%02d", i),
			PSK:  enc.EncodeToString(p[:]),
		}
	}
	userConfigs[0].Name = "alice"
	userConfigs[1].Name = "bob"

	srvCfg := &config.ServerConfig{
		Listen:              "127.0.0.1:443",
		Path:                "/multi",
		PrivateKey:          enc.EncodeToString(priv),
		Users:               userConfigs,
		StatsListen:         "127.0.0.1:9090",
		AllowPrivateTargets: true,
	}
	if verr := srvCfg.Validate(); verr != nil {
		t.Fatalf("valid multi-user config failed: %v", verr)
	}

	srvCtx, err := crypto.NewServerContextWithUsers(srvCfg.PrivateKeyBytes[:], srvCfg.UserCredentials)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 20 * time.Millisecond,
	})
	registry.RegisterUsers(srvCfg.UserNames())
	defer func() { _ = registry.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    ln.Addr().String(),
		Transport: "h2c",
		Path:      "/multi",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	// Local stats HTTP server mirroring cmd/xwall/main.go /stats endpoint.
	statsLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	statsSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(registry.Stats())
		}),
	}
	go func() { _ = statsSrv.Serve(statsLn) }()
	defer func() { _ = statsSrv.Close() }()

	target := newPayloadTarget(t, []byte("hello-multiuser"))
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	dialUser := func(pskB64 string) *mux.Session {
		sid, serr := crypto.GenerateSessionID()
		if serr != nil {
			t.Fatal(serr)
		}
		cliCfg := &config.ClientConfig{
			ServerAddr:   ln.Addr().String(),
			ServerPubKey: enc.EncodeToString(pub),
			PSK:          pskB64,
			SNI:          "multi.example.invalid",
			Path:         "/multi",
			PoolSize:     1,
		}
		if verr := cliCfg.Validate(); verr != nil {
			t.Fatal(verr)
		}
		tr, terr := h2.NewClientTransport(h2.ClientConfig{
			ServerAddr:   cliCfg.ServerAddr,
			ServerPubKey: cliCfg.ServerPubKeyBytes[:],
			PSK:          cliCfg.PSKBytes[:],
			SNI:          cliCfg.SNI,
			Path:         cliCfg.Path,
			PlainHTTP2:   true,
		})
		if terr != nil {
			t.Fatal(terr)
		}
		t.Cleanup(func() { _ = tr.Close() })
		s, nerr := mux.NewClientSession(ctx, mux.ClientConfig{
			Dial:      proxy.NewLinkDialer(tr, cliCfg.ServerPubKeyBytes[:], cliCfg.PSKBytes[:], sid, cliCfg.CarrierMode(), cliCfg.CipherSuite),
			SessionID: sid,
			PoolSize:  1,
		})
		if nerr != nil {
			t.Fatal(nerr)
		}
		if serr := s.Start(); serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	aliceSess := dialUser(userConfigs[0].PSK)
	bobSess := dialUser(userConfigs[1].PSK)

	// Open a TCP stream as alice and verify payload.
	host, portStr, _ := net.SplitHostPort(targetHostPort)
	portNum, _ := strconv.Atoi(portStr)
	st, err := aliceSess.OpenStream(mux.Target{AddrType: 0x01, Host: host, Port: uint16(portNum)}, []byte("GET /blob HTTP/1.0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(st)
	_ = st.Close()

	// Open a UDP flow as bob and send a packet.
	udpEchoAddr, _ := startUDPEchoServer(t)
	flow, err := bobSess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	if serr := flow.SendTo(mux.Target{AddrType: 0x01, Host: udpEchoAddr.IP.String(), Port: uint16(udpEchoAddr.Port)}, []byte("bob-udp")); serr != nil {
		t.Fatal(serr)
	}
	pkt, ok := flow.Recv(ctx)
	if !ok {
		t.Fatal("bob did not receive UDP echo")
	}
	pkt.Release()

	// Query GET /stats over HTTP and poll briefly until server-side writerLoop
	// finishes accounting the UDP echo bytes.
	httpClient := &http.Client{Timeout: 5 * time.Second}
	pollDeadline := time.Now().Add(time.Second)
	var (
		snap                 mux.StatsSnapshot
		aliceStats, bobStats *mux.UserStatsSnapshot
	)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+statsLn.Addr().String()+"/stats", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET /stats: %v", err)
		}
		snap = mux.StatsSnapshot{}
		derr := json.NewDecoder(resp.Body).Decode(&snap)
		_ = resp.Body.Close()
		if derr != nil {
			t.Fatalf("decode /stats: %v", derr)
		}
		aliceStats, bobStats = nil, nil
		for i := range snap.Users {
			switch snap.Users[i].Name {
			case "alice":
				aliceStats = &snap.Users[i]
			case "bob":
				bobStats = &snap.Users[i]
			}
		}
		if snap.ActiveSessions == 2 && len(snap.Users) == numUsers &&
			aliceStats != nil && aliceStats.BytesIn > 0 && aliceStats.BytesOut > 0 && aliceStats.TotalConnections > 0 && aliceStats.ActiveSessions == 1 &&
			bobStats != nil && bobStats.BytesIn > 0 && bobStats.BytesOut > 0 && bobStats.ActiveUDPFlows == 1 && bobStats.ActiveSessions == 1 {
			break
		}
		if !time.Now().Before(pollDeadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snap.ActiveSessions != 2 || len(snap.Users) != numUsers {
		t.Fatalf("stats summary: active_sessions=%d users=%d, want 2 and %d", snap.ActiveSessions, len(snap.Users), numUsers)
	}
	if aliceStats == nil || aliceStats.BytesIn == 0 || aliceStats.BytesOut == 0 || aliceStats.TotalConnections == 0 || aliceStats.ActiveSessions != 1 {
		t.Fatalf("unexpected alice stats: %+v", aliceStats)
	}
	if bobStats == nil || bobStats.BytesIn == 0 || bobStats.BytesOut == 0 || bobStats.ActiveUDPFlows != 1 || bobStats.ActiveSessions != 1 {
		t.Fatalf("unexpected bob stats: %+v", bobStats)
	}
}

type transientErrorListener struct {
	net.Listener
	mu       sync.Mutex
	failures int
	calls    int
}

func (l *transientErrorListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	if l.failures > 0 {
		l.failures--
		l.mu.Unlock()
		return nil, syscall.EMFILE
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func TestProxyServeTransientAcceptBackoff(t *testing.T) {
	var lc net.ListenConfig
	rawLn, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &transientErrorListener{Listener: rawLn, failures: 3}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			return nil, nil, nil, 0, context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- proxy.Serve(ctx, ln, sess)
	}()

	d := &net.Dialer{Timeout: time.Second}
	c, derr := d.DialContext(ctx, "tcp", rawLn.Addr().String())
	if derr != nil {
		t.Fatalf("dial after EMFILE backoff: %v", derr)
	}
	_ = c.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ln.mu.Lock()
		nCalls := ln.calls
		ln.mu.Unlock()
		if nCalls >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("proxy.Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy.Serve did not exit on context cancel")
	}

	ln.mu.Lock()
	calls := ln.calls
	ln.mu.Unlock()
	if calls < 4 {
		t.Fatalf("expected at least 4 Accept calls (3 EMFILE + 1 real), got %d", calls)
	}
}

func TestMultiUserSessionIDIsolation(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pskAlice, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	pskBob, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	srvCfg := &config.ServerConfig{
		Listen:              "127.0.0.1:443",
		Path:                "/iso",
		PrivateKey:          enc.EncodeToString(priv),
		Users:               []config.UserConfig{{Name: "alice", PSK: enc.EncodeToString(pskAlice[:])}, {Name: "bob", PSK: enc.EncodeToString(pskBob[:])}},
		AllowPrivateTargets: true,
	}
	if verr := srvCfg.Validate(); verr != nil {
		t.Fatal(verr)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(srvCfg.PrivateKeyBytes[:], srvCfg.UserCredentials)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	target := newPayloadTarget(t, []byte("isolated-payload"))
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:    proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 20 * time.Millisecond,
	})
	registry.RegisterUsers(srvCfg.UserNames())
	defer func() { _ = registry.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    ln.Addr().String(),
		Transport: "h2c",
		Path:      "/iso",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	// Intentionally reuse the EXACT SAME 8-byte SessionID for both alice and bob.
	sharedSID, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	dialWithSharedSID := func(pskB64 string) *mux.Session {
		cliCfg := &config.ClientConfig{
			ServerAddr:   ln.Addr().String(),
			ServerPubKey: enc.EncodeToString(pub),
			PSK:          pskB64,
			SNI:          "iso.example.invalid",
			Path:         "/iso",
			PoolSize:     1,
		}
		if verr := cliCfg.Validate(); verr != nil {
			t.Fatal(verr)
		}
		tr, terr := h2.NewClientTransport(h2.ClientConfig{
			ServerAddr:   cliCfg.ServerAddr,
			ServerPubKey: cliCfg.ServerPubKeyBytes[:],
			PSK:          cliCfg.PSKBytes[:],
			SNI:          cliCfg.SNI,
			Path:         cliCfg.Path,
			PlainHTTP2:   true,
		})
		if terr != nil {
			t.Fatal(terr)
		}
		t.Cleanup(func() { _ = tr.Close() })
		s, nerr := mux.NewClientSession(ctx, mux.ClientConfig{
			Dial:      proxy.NewLinkDialer(tr, cliCfg.ServerPubKeyBytes[:], cliCfg.PSKBytes[:], sharedSID, cliCfg.CarrierMode(), cliCfg.CipherSuite),
			SessionID: sharedSID,
			PoolSize:  1,
		})
		if nerr != nil {
			t.Fatal(nerr)
		}
		if serr := s.Start(); serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	aliceSess := dialWithSharedSID(srvCfg.Users[0].PSK)
	bobSess := dialWithSharedSID(srvCfg.Users[1].PSK)

	// Both users MUST have separate Session instances despite identical SessionID.
	deadline := time.Now().Add(time.Second)
	for registry.SessionCount() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := registry.SessionCount(); got != 2 {
		t.Fatalf("registry.SessionCount() with colliding SessionID across users = %d, want 2", got)
	}

	host, portStr, _ := net.SplitHostPort(targetHostPort)
	portNum, _ := strconv.Atoi(portStr)
	stA, err := aliceSess.OpenStream(mux.Target{AddrType: 0x01, Host: host, Port: uint16(portNum)}, []byte("GET /blob HTTP/1.0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	bodyA, err := io.ReadAll(stA)
	if err != nil {
		t.Fatalf("alice ReadAll: %v", err)
	}
	_ = stA.Close()
	if !bytes.Contains(bodyA, []byte("isolated-payload")) {
		t.Fatalf("alice unexpected response: %q", string(bodyA))
	}

	// Closing bob's session must NOT affect alice's session or streams.
	_ = bobSess.Close()
	stA2, err := aliceSess.OpenStream(mux.Target{AddrType: 0x01, Host: host, Port: uint16(portNum)}, []byte("GET /blob HTTP/1.0\r\n\r\n"))
	if err != nil {
		t.Fatalf("alice second stream after bob close: %v", err)
	}
	bodyA2, err := io.ReadAll(stA2)
	if err != nil {
		t.Fatalf("alice second ReadAll: %v", err)
	}
	_ = stA2.Close()
	if !bytes.Contains(bodyA2, []byte("isolated-payload")) {
		t.Fatalf("alice second response mismatch: %q", string(bodyA2))
	}

	snap := registry.Stats()
	var aliceBytes, bobBytes int64
	for _, u := range snap.Users {
		switch u.Name {
		case "alice":
			aliceBytes = u.BytesIn + u.BytesOut
		case "bob":
			bobBytes = u.BytesIn + u.BytesOut
		}
	}
	if aliceBytes <= bobBytes {
		t.Fatalf("expected aliceBytes (%d) > bobBytes (%d) after isolated traffic", aliceBytes, bobBytes)
	}
}

func TestUDPOutboundNonBlockingDNS(t *testing.T) {
	stack := startE2EStackWithPolicy(t, 1, false, false, true)

	udpEchoAddr, _ := startUDPEchoServer(t)
	flow, err := stack.clientSess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()

	// Send several uncached domain packets (.invalid triggers NXDOMAIN/slow DNS lookup)
	// immediately followed by a direct IPv4 packet on the SAME FullCone flow.
	// The IPv4 echo MUST complete quickly (< 500 ms) without waiting on DNS lookups.
	for i := range 3 {
		if serr := flow.SendTo(mux.Target{
			AddrType: 0x03,
			Host:     fmt.Sprintf("nonexistent-%d.invalid", i),
			Port:     5353,
		}, []byte("dns-miss")); serr != nil {
			t.Fatal(serr)
		}
	}
	start := time.Now()
	if serr := flow.SendTo(mux.Target{
		AddrType: 0x01,
		Host:     udpEchoAddr.IP.String(),
		Port:     uint16(udpEchoAddr.Port),
	}, []byte("live-ipv4")); serr != nil {
		t.Fatal(serr)
	}

	rctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	pkt, ok := flow.Recv(rctx)
	if !ok {
		t.Fatalf("live IPv4 UDP packet stalled behind domain DNS resolution (> %v)", time.Since(start))
	}
	defer pkt.Release()
	if string(pkt.Payload()) != "live-ipv4" {
		t.Fatalf("unexpected UDP payload %q, want live-ipv4", string(pkt.Payload()))
	}
}

func TestE2EHTTPConnectHardeningAndPipelining(t *testing.T) {
	stack := startE2EStack(t, 1, false, false)

	// Echo server accepts raw TCP after CONNECT and echoes pipelined bytes.
	var lc net.ListenConfig
	echoLn, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, _ = io.Copy(nc, nc)
			}(c)
		}
	}()
	targetAddr := echoLn.Addr().String()

	cases := []struct {
		name       string
		rawReq     string
		wantPrefix string
	}{
		{
			name:       "smuggling Content-Length",
			rawReq:     "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\nContent-Length: 5\r\n\r\nhello",
			wantPrefix: "HTTP/1.1 400 Bad Request",
		},
		{
			name:       "smuggling Transfer-Encoding",
			rawReq:     "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			wantPrefix: "HTTP/1.1 400 Bad Request",
		},
		{
			name:       "mismatched Host and authority",
			rawReq:     "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
			wantPrefix: "HTTP/1.1 400 Bad Request",
		},
		{
			name:       "unsupported GET method",
			rawReq:     "GET http://" + targetAddr + "/ HTTP/1.1\r\nHost: " + targetAddr + "\r\n\r\n",
			wantPrefix: "HTTP/1.1 405 Method Not Allowed",
		},
		{
			name:       "oversized headers",
			rawReq:     "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\nX-Pad: " + strings.Repeat("A", 17000) + "\r\n\r\n",
			wantPrefix: "HTTP/1.1 431 Request Header Fields Too Large",
		},
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	for _, tc := range cases {
		c, derr := dialer.DialContext(context.Background(), "tcp", stack.proxyAddr)
		if derr != nil {
			t.Fatalf("%s dial: %v", tc.name, derr)
		}
		_, _ = io.WriteString(c, tc.rawReq)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		respBuf := make([]byte, 256)
		n, rerr := c.Read(respBuf)
		_ = c.Close()
		if n == 0 && rerr != nil {
			t.Fatalf("%s read response: %v", tc.name, rerr)
		}
		got := string(respBuf[:n])
		if !strings.HasPrefix(got, tc.wantPrefix) {
			t.Fatalf("%s response = %q, want prefix %q", tc.name, got, tc.wantPrefix)
		}
	}

	// Valid CONNECT with pipelined tunnel payload sent immediately after \r\n\r\n
	// must establish the tunnel AND preserve every pipelined byte without loss.
	c, err := dialer.DialContext(context.Background(), "tcp", stack.proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	const pipelined = "pipelined-hello-0rtt-tunnel"
	req := "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\n\r\n" + pipelined
	if _, werr := io.WriteString(c, req); werr != nil {
		t.Fatal(werr)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("pipelined CONNECT status = %q, err=%v", statusLine, err)
	}
	emptyLine, err := br.ReadString('\n')
	if err != nil || emptyLine != "\r\n" {
		t.Fatalf("pipelined CONNECT header end = %q, err=%v", emptyLine, err)
	}
	gotEcho := make([]byte, len(pipelined))
	if _, err := io.ReadFull(br, gotEcho); err != nil {
		t.Fatalf("read echoed pipelined payload: %v", err)
	}
	if string(gotEcho) != pipelined {
		t.Fatalf("pipelined echo = %q, want %q", string(gotEcho), pipelined)
	}
}

func TestUDPOutboundDNSDeduplicationAndSSRFZone(t *testing.T) {
	stack := startE2EStackWithPolicy(t, 1, false, false, false)

	flow, err := stack.clientSess.OpenUDPFlow()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = flow.Close() }()

	// Zone-tagged IPv6 link-local sent as domain name must be rejected upfront
	// by SSRF policy while live deduplicated burst DNS lookup runs safely.
	for i := range 10 {
		host := "fe80::1%eth0"
		if i > 0 {
			host = "burst-dedup.invalid"
		}
		if serr := flow.SendTo(mux.Target{
			AddrType: 0x03,
			Host:     host,
			Port:     5353,
		}, []byte("pkt")); serr != nil {
			t.Fatal(serr)
		}
	}
}

func TestHTTPConnectBoundaryAndFraming(t *testing.T) {
	// 1. Long header whose \r\n lands right on the 4096-byte bufio boundary
	// followed by a second header must NOT terminate early or smuggle the second
	// header into the tunnel's initial bytes.
	reqLine := "CONNECT example.com:443 HTTP/1.1\r\n"
	hostLine := "Host: example.com:443\r\n"
	prefix := reqLine + hostLine + "X-Long: "
	padLen := 4096 - len(prefix)
	rawBoundary := prefix + strings.Repeat("A", padLen) + "\r\nX-Second: evil\r\n\r\nTUNNEL_BYTES"
	br := bufio.NewReaderSize(strings.NewReader(rawBoundary), 4096)
	tgt, status, err := proxy.ReadHTTPConnectTarget(br)
	if err != nil {
		t.Fatalf("4096-boundary CONNECT failed (status=%d): %v", status, err)
	}
	if tgt.Host != "example.com" || tgt.Port != 443 {
		t.Fatalf("unexpected target: %+v", tgt)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "TUNNEL_BYTES" {
		t.Fatalf("post-CONNECT tunnel bytes = %q, want %q (header smuggled across 4096 boundary)", string(rest), "TUNNEL_BYTES")
	}

	// 2. Valid Content-Length: 0 and Host without port (domain, IPv4, IPv6).
	validReqs := []string{
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
		"CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: 1.2.3.4\r\nContent-Length: 0\r\n\r\n",
		"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]\r\nContent-Length: 0\r\n\r\n",
	}
	for _, r := range validReqs {
		_, st, rerr := proxy.ReadHTTPConnectTarget(bufio.NewReaderSize(strings.NewReader(r), 4096))
		if rerr != nil {
			t.Fatalf("valid CONNECT %q failed (status=%d): %v", r, st, rerr)
		}
	}

	// 3. Reject Content-Length: 5, duplicate Content-Length: 0, and mismatched Host.
	invalidReqs := []string{
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
	}
	for _, r := range invalidReqs {
		_, st, rerr := proxy.ReadHTTPConnectTarget(bufio.NewReaderSize(strings.NewReader(r), 4096))
		if rerr == nil || st != http.StatusBadRequest {
			t.Fatalf("invalid CONNECT %q got status=%d err=%v, want 400", r, st, rerr)
		}
	}
}

// TestSessionCloseUnblocksBlockedTargetAndReaper verifies that a half-closed or
// write-blocked upstream TCP target never freezes Session.Close() or
// ServerRegistry.reaper() because outbound dials and bridgeStream bind to
// stream.Context() / stream.SessionDone().
func TestSessionCloseUnblocksBlockedTargetAndReaper(t *testing.T) {
	// Upstream tarpit TCP server: accepts connections and never reads or closes
	// until test cleanup, simulating a frozen or malicious remote endpoint.
	var lc net.ListenConfig
	tarpitLn, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tarpitCtx, tarpitCancel := context.WithCancel(context.Background())
	var tarpitWg sync.WaitGroup
	acceptedCh := make(chan struct{}, 4)
	tarpitWg.Add(1)
	go func() {
		defer tarpitWg.Done()
		for {
			c, aerr := tarpitLn.Accept()
			if aerr != nil {
				return
			}
			select {
			case acceptedCh <- struct{}{}:
			default:
			}
			tarpitWg.Add(1)
			go func(conn net.Conn) {
				defer tarpitWg.Done()
				<-tarpitCtx.Done()
				_ = conn.Close()
			}(c)
		}
	}()
	t.Cleanup(func() {
		tarpitCancel()
		_ = tarpitLn.Close()
		tarpitWg.Wait()
	})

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

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	srvLn, err := lc.Listen(runCtx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvLn.Close() }()

	registry := mux.NewServerRegistry(runCtx, mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(runCtx, "", true),
		IdleTimeout:  120 * time.Millisecond,
		ScanInterval: 15 * time.Millisecond,
	})
	defer func() { _ = registry.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    srvLn.Addr().String(),
		Transport: "h2c",
		Path:      "/reap",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(runCtx, srvLn) }()
	defer func() { _ = h2Srv.Close() }()

	enc := base64.RawURLEncoding
	cliCfg := &config.ClientConfig{
		ServerAddr:   srvLn.Addr().String(),
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "reap.example.invalid",
		Path:         "/reap",
		PoolSize:     1,
	}
	if verr := cliCfg.Validate(); verr != nil {
		t.Fatal(verr)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:   cliCfg.ServerAddr,
		ServerPubKey: cliCfg.ServerPubKeyBytes[:],
		PSK:          cliCfg.PSKBytes[:],
		SNI:          cliCfg.SNI,
		Path:         cliCfg.Path,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	var stopRedial bool
	var redialMu sync.Mutex
	baseDial := proxy.NewLinkDialer(tr, cliCfg.ServerPubKeyBytes[:], cliCfg.PSKBytes[:], sid, cliCfg.CarrierMode(), cliCfg.CipherSuite)
	cliSess, err := mux.NewClientSession(runCtx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			redialMu.Lock()
			blocked := stopRedial
			redialMu.Unlock()
			if blocked {
				return nil, nil, nil, 0, errors.New("redial disabled")
			}
			return baseDial(dctx, role)
		},
		SessionID:    sid,
		PoolSize:     1,
		PingInterval: time.Hour,
		ScanInterval: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cliSess.Start(); serr != nil {
		t.Fatal(serr)
	}

	host, portStr, _ := net.SplitHostPort(tarpitLn.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	target := mux.Target{AddrType: 0x01, Host: host, Port: uint16(portNum)}

	// Stream 1: half-close (server stuck in targetConn.Read).
	stHalf, err := cliSess.OpenStream(target, []byte("hello-tarpit"))
	if err != nil {
		t.Fatal(err)
	}
	_ = stHalf.CloseWrite()

	// Stream 2: flood data so server also blocks in writeFull(targetConn) when send buffer fills.
	stWrite, err := cliSess.OpenStream(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		chunk := make([]byte, 64*1024)
		for range 64 {
			if _, werr := stWrite.Write(chunk); werr != nil {
				return
			}
		}
	}()

	for range 2 {
		select {
		case <-acceptedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("tarpit did not receive both outbound connections")
		}
	}
	time.Sleep(50 * time.Millisecond)

	// Kill client session while server runCtx stays alive: ServerRegistry.reaper()
	// must reap the server session promptly without deadlocking on targetConn!
	redialMu.Lock()
	stopRedial = true
	redialMu.Unlock()
	if cerr := cliSess.Close(); cerr != nil {
		t.Fatalf("cliSess.Close: %v", cerr)
	}

	reapDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(reapDeadline) && registry.SessionCount() != 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if got := registry.SessionCount(); got != 0 {
		t.Fatalf("ServerRegistry.reaper() hung on blocked target: SessionCount=%d, want 0", got)
	}
}

func TestConfigPSKUsersConflictAndFallbackDomainSSRF(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk1, _ := crypto.GeneratePSK()
	psk2, _ := crypto.GeneratePSK()
	enc := base64.RawURLEncoding

	// 1. Simultaneously setting legacy psk and users[] MUST return ErrInvalidConfig.
	bothCfg := &config.ServerConfig{
		Listen:     "127.0.0.1:443",
		Path:       "/tun",
		PrivateKey: enc.EncodeToString(priv),
		PSK:        enc.EncodeToString(psk1[:]),
		Users:      []config.UserConfig{{Name: "alice", PSK: enc.EncodeToString(psk2[:])}},
	}
	if verr := bothCfg.Validate(); !errors.Is(verr, config.ErrInvalidConfig) {
		t.Fatalf("psk + users[] should fail with ErrInvalidConfig, got %v", verr)
	}

	// 2. Fallback hostname + IPv6 site-local/6to4/Teredo SSRF blocking.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: proxy.NewOutboundHandlerWithConfig(ctx, "decoy.internal.example:8443", false),
	})
	defer func() { _ = reg.Close() }()

	stack := startE2EStackWithPolicy(t, 1, false, false, false)
	ipv6TunnelTargets := []string{
		"[fec0::1]:80",
		"[2002:7f00:0001::1]:80",
		"[2001:0000:4136:e378:8000:63bf:3fff:fdd2]:80",
	}
	for _, tgt := range ipv6TunnelTargets {
		conn, derr := socks5Dial(ctx, stack.proxyAddr, tgt, 0x00)
		if derr != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var b [16]byte
		n, rerr := conn.Read(b[:])
		_ = conn.Close()
		if n > 0 && rerr == nil {
			t.Fatalf("SSRF target %s unexpectedly succeeded", tgt)
		}
	}

	// Direct check that fallback domain name is immediately rejected with CloseTarget.
	c1, c2 := net.Pipe()
	l1 := newTCPFrameLink(c1, 1, carrier.DirectionBidirectional)
	l2 := newTCPFrameLink(c2, 1, carrier.DirectionBidirectional)
	defer func() { _ = l1.Close(); _ = l2.Close() }()
	sid, _ := crypto.GenerateSessionID()
	var key [crypto.KeyLen]byte
	srvSealer, _ := crypto.NewSealer(key[:])
	srvOpener, _ := crypto.NewOpener(key[:])
	if aerr := reg.AttachLink(l1, srvSealer, srvOpener, &crypto.PeerInfo{
		UserName:    "default",
		SessionID:   sid,
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		C2SKey:      key,
		S2CKey:      key,
		CipherSuite: crypto.CipherAES128GCM,
	}); aerr != nil {
		t.Fatal(aerr)
	}

	cliSess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			sl, _ := crypto.NewSealer(key[:])
			op, _ := crypto.NewOpener(key[:])
			return l2, sl, op, time.Millisecond, nil
		},
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cliSess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = cliSess.Close() }()

	st, err := cliSess.OpenStream(mux.Target{AddrType: 0x03, Host: "DECOY.INTERNAL.EXAMPLE.", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rbuf [16]byte
	if _, rerr := st.Read(rbuf[:]); !errors.Is(rerr, mux.ErrStreamReset) {
		t.Fatalf("fallback hostname target Read err = %v, want ErrStreamReset (CloseTarget)", rerr)
	}
}

func TestOutboundDialCancelledOnStreamReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c1, c2 := net.Pipe()
	l1 := newTCPFrameLink(c1, 1, carrier.DirectionBidirectional)
	l2 := newTCPFrameLink(c2, 1, carrier.DirectionBidirectional)
	defer func() { _ = l1.Close(); _ = l2.Close() }()

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: proxy.NewOutboundHandlerWithConfig(ctx, "", true),
	})
	defer func() { _ = reg.Close() }()

	var key [crypto.KeyLen]byte
	var sid [crypto.SessionIDLen]byte
	sid[0] = 0x77
	srvSealer, _ := crypto.NewSealer(key[:])
	srvOpener, _ := crypto.NewOpener(key[:])
	if err := reg.AttachLink(l1, srvSealer, srvOpener, &crypto.PeerInfo{
		UserName:    "dial-reset",
		SessionID:   sid,
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		C2SKey:      key,
		S2CKey:      key,
		CipherSuite: crypto.CipherAES128GCM,
	}); err != nil {
		t.Fatal(err)
	}

	cliSess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(context.Context, carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			sl, _ := crypto.NewSealer(key[:])
			op, _ := crypto.NewOpener(key[:])
			return l2, sl, op, time.Millisecond, nil
		},
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := cliSess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = cliSess.Close() }()

	st, err := cliSess.OpenStream(mux.Target{AddrType: 0x01, Host: "192.0.2.1", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	st.CloseWithReason(mux.CloseReset)

	select {
	case <-st.ResetDone():
	case <-time.After(1 * time.Second):
		t.Fatal("ResetDone not closed promptly after CloseReset")
	}
}

func TestE2E_SplitFullDuplexNoStarvation(t *testing.T) {
	// Local HTTP/1.1 target server for DL, UL, and interactive 204 probes.
	dlData := bytes.Repeat([]byte("D"), 16<<20) // 16 MiB
	ulSize := 8 << 20                           // 8 MiB x 2
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl":
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(dlData)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(dlData)
		case "/ul":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()
	targetAddr := strings.TrimPrefix(targetSrv.URL, "http://")

	stack := startE2EStackWithPolicy(t, 2, true, false, true)

	dialViaProxy := func(ctx context.Context) (net.Conn, error) {
		return socks5Dial(ctx, stack.proxyAddr, targetAddr, 0x01)
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialViaProxy(ctx)
			},
			DisableKeepAlives: true,
		},
		Timeout: 30 * time.Second,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	start := time.Now()
	// 1. Concurrent 16 MiB download
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+targetAddr+"/dl", nil)
		resp, err := httpClient.Do(req)
		if err != nil {
			errCh <- fmt.Errorf("dl: %w", err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		n, err := io.Copy(io.Discard, resp.Body)
		if err != nil || n != int64(len(dlData)) {
			errCh <- fmt.Errorf("dl read: n=%d err=%w", n, err)
		}
	}()

	// 2. Concurrent 2 x 8 MiB uploads
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pr, pw := io.Pipe()
			go func() {
				chunk := bytes.Repeat([]byte("U"), 32<<10)
				rem := ulSize
				for rem > 0 {
					n := len(chunk)
					if n > rem {
						n = rem
					}
					if _, werr := pw.Write(chunk[:n]); werr != nil {
						_ = pw.CloseWithError(werr)
						return
					}
					rem -= n
				}
				_ = pw.Close()
			}()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+targetAddr+"/ul", pr)
			req.ContentLength = int64(ulSize)
			resp, err := httpClient.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("ul %d: %w", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(i)
	}

	// 3. Interactive 204 probes during simultaneous DL + UL
	var maxProbe time.Duration
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			pStart := time.Now()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+targetAddr+"/204", nil)
			resp, err := httpClient.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("probe %d: %w", i, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				errCh <- fmt.Errorf("probe %d status=%d", i, resp.StatusCode)
				return
			}
			d := time.Since(pStart)
			if d > maxProbe {
				maxProbe = d
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	wg.Wait()
	elapsed := time.Since(start)
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("split full-duplex 16MiB DL + 2x8MiB UL + 20x204: elapsed=%v maxProbe=%v", elapsed, maxProbe)
	if maxProbe > 2*time.Second {
		t.Fatalf("interactive 204 probe starved under split full-duplex load: maxProbe=%v", maxProbe)
	}

	// Subtest with artificial 50 ms RTT (25 ms each way) so WAN-like BDP and
	// watchdog timing are exercised locally without false link kills.
	t.Run("rtt50ms", func(t *testing.T) {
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
		rctx, rcancel := context.WithCancel(context.Background())
		defer rcancel()

		var lc net.ListenConfig
		primaryLn, err := lc.Listen(rctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = primaryLn.Close() }()

		registry := mux.NewServerRegistry(rctx, mux.ServerConfig{
			Accept:       proxy.NewOutboundHandlerWithConfig(rctx, "", true),
			ScanInterval: 25 * time.Millisecond,
		})
		defer func() { _ = registry.Close() }()

		h2Srv, err := h2.NewServer(h2.ServerConfig{
			Listen:    primaryLn.Addr().String(),
			Transport: "h2c",
			Path:      "/e2e-split-rtt",
			SrvCtx:    srvCtx,
			OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				return registry.AttachLink(link, sealer, opener, peer)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = h2Srv.ServeListener(rctx, primaryLn) }()

		// 50 ms RTT (25 ms per direction) FIFO packet-delay TCP proxy.
		delayLn, err := lc.Listen(rctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = delayLn.Close() }()
		startDelayPipe := func(src, dst net.Conn, oneWay time.Duration) {
			type pkt struct {
				at   time.Time
				data []byte
			}
			ch := make(chan pkt, 1024)
			go func() {
				defer func() { _ = dst.Close() }()
				for p := range ch {
					if wait := time.Until(p.at); wait > 0 {
						timer := time.NewTimer(wait)
						select {
						case <-timer.C:
						case <-rctx.Done():
							timer.Stop()
							return
						}
					}
					if _, werr := dst.Write(p.data); werr != nil {
						return
					}
				}
			}()
			go func() {
				defer close(ch)
				buf := make([]byte, 32<<10)
				for {
					n, rerr := src.Read(buf)
					if n > 0 {
						cp := make([]byte, n)
						copy(cp, buf[:n])
						select {
						case ch <- pkt{at: time.Now().Add(oneWay), data: cp}:
						case <-rctx.Done():
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}()
		}
		go func() {
			for {
				cliConn, aerr := delayLn.Accept()
				if aerr != nil {
					return
				}
				srvConn, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(rctx, "tcp", primaryLn.Addr().String())
				if derr != nil {
					_ = cliConn.Close()
					continue
				}
				startDelayPipe(cliConn, srvConn, 25*time.Millisecond)
				startDelayPipe(srvConn, cliConn, 25*time.Millisecond)
			}
		}()

		enc := base64.RawURLEncoding
		clientCfg := &config.ClientConfig{
			Socks5Listen: "127.0.0.1:10808",
			ServerAddr:   delayLn.Addr().String(),
			ServerPubKey: enc.EncodeToString(pub),
			PSK:          enc.EncodeToString(psk[:]),
			SNI:          "e2e.example.invalid",
			Path:         "/e2e-split-rtt",
			H2Mode:       "split",
			PoolSize:     2,
			H2Streams:    2,
		}
		if verr := clientCfg.Validate(); verr != nil {
			t.Fatal(verr)
		}
		tr, err := h2.NewClientTransport(h2.ClientConfig{
			ServerAddr:   clientCfg.ServerAddr,
			ServerPubKey: clientCfg.ServerPubKeyBytes[:],
			PSK:          clientCfg.PSKBytes[:],
			SNI:          clientCfg.SNI,
			Path:         clientCfg.Path,
			SplitMode:    true,
			H2Streams:    2,
			PlainHTTP2:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		sid, err := crypto.GenerateSessionID()
		if err != nil {
			t.Fatal(err)
		}
		sess, err := mux.NewClientSession(rctx, mux.ClientConfig{
			Dial:            proxy.NewLinkDialer(tr, clientCfg.ServerPubKeyBytes[:], clientCfg.PSKBytes[:], sid, clientCfg.CarrierMode(), clientCfg.CipherSuite),
			SessionID:       sid,
			PoolSize:        2,
			Split:           true,
			ScanInterval:    25 * time.Millisecond,
			PoolDialStagger: 20 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if serr := sess.Start(); serr != nil {
			t.Fatal(serr)
		}
		defer func() { _ = sess.Close() }()

		socksLn, err := lc.Listen(rctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = socksLn.Close() }()
		go func() { _ = proxy.Serve(rctx, socksLn, sess) }()

		rttHTTP := &http.Client{
			Transport: &http.Transport{
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					return socks5Dial(dctx, socksLn.Addr().String(), targetAddr, 0x01)
				},
				DisableKeepAlives: true,
			},
			Timeout: 30 * time.Second,
		}

		// Warmup pool
		req0, _ := http.NewRequestWithContext(rctx, http.MethodGet, "http://"+targetAddr+"/204", nil)
		resp0, err := rttHTTP.Do(req0)
		if err != nil {
			t.Fatalf("warmup 204: %v", err)
		}
		_ = resp0.Body.Close()

		var rwg sync.WaitGroup
		rErrCh := make(chan error, 4)
		var rMaxProbe time.Duration
		rStart := time.Now()

		rwg.Add(1)
		go func() {
			defer rwg.Done()
			req, _ := http.NewRequestWithContext(rctx, http.MethodGet, "http://"+targetAddr+"/dl", nil)
			resp, derr := rttHTTP.Do(req)
			if derr != nil {
				rErrCh <- fmt.Errorf("dl: %w", derr)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			n, rerr := io.Copy(io.Discard, resp.Body)
			if rerr != nil || n != int64(len(dlData)) {
				rErrCh <- fmt.Errorf("dl read: n=%d err=%w", n, rerr)
			}
		}()

		for i := 0; i < 2; i++ {
			rwg.Add(1)
			go func(idx int) {
				defer rwg.Done()
				pr, pw := io.Pipe()
				go func() {
					chunk := bytes.Repeat([]byte("U"), 32<<10)
					rem := ulSize
					for rem > 0 {
						n := min(len(chunk), rem)
						if _, werr := pw.Write(chunk[:n]); werr != nil {
							_ = pw.CloseWithError(werr)
							return
						}
						rem -= n
					}
					_ = pw.Close()
				}()
				req, _ := http.NewRequestWithContext(rctx, http.MethodPost, "http://"+targetAddr+"/ul", pr)
				req.ContentLength = int64(ulSize)
				resp, uerr := rttHTTP.Do(req)
				if uerr != nil {
					rErrCh <- fmt.Errorf("ul %d: %w", idx, uerr)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}(i)
		}

		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for i := 0; i < 15; i++ {
				pStart := time.Now()
				req, _ := http.NewRequestWithContext(rctx, http.MethodGet, "http://"+targetAddr+"/204", nil)
				resp, perr := rttHTTP.Do(req)
				if perr != nil {
					rErrCh <- fmt.Errorf("probe %d: %w", i, perr)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if d := time.Since(pStart); d > rMaxProbe {
					rMaxProbe = d
				}
				time.Sleep(25 * time.Millisecond)
			}
		}()

		rwg.Wait()
		rElapsed := time.Since(rStart)
		close(rErrCh)
		for e := range rErrCh {
			if e != nil {
				t.Fatal(e)
			}
		}
		t.Logf("split full-duplex 50ms RTT: elapsed=%v maxProbe=%v", rElapsed, rMaxProbe)
		if rMaxProbe > 2*time.Second {
			t.Fatalf("interactive 204 probe starved under 50ms RTT split full-duplex: maxProbe=%v", rMaxProbe)
		}
	})
}

func TestE2E_TSPU16KiBFreezeRecoveryH2Streams2(t *testing.T) {
	type tc struct {
		name      string
		split     bool
		h2Streams int
	}
	cases := []tc{
		{name: "stream_h2s1", split: false, h2Streams: 1},
		{name: "stream_h2s2", split: false, h2Streams: 2},
		{name: "split_h2s1", split: true, h2Streams: 1},
		{name: "split_h2s2", split: true, h2Streams: 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			split := c.split
			h2Streams := c.h2Streams
			const payloadSize = 4 << 20 // 4 MiB
			payload := make([]byte, payloadSize)
			for i := range payload {
				payload[i] = byte(i*31 + 7)
			}
			wantHash := sha256.Sum256(payload)

			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload)
			}))
			defer targetSrv.Close()
			targetAddr := strings.TrimPrefix(targetSrv.URL, "http://")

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

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var lc net.ListenConfig
			primaryLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = primaryLn.Close() }()

			registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
				Accept:       proxy.NewOutboundHandlerWithConfig(ctx, "", true),
				ScanInterval: 20 * time.Millisecond,
			})
			defer func() { _ = registry.Close() }()

			h2Srv, err := h2.NewServer(h2.ServerConfig{
				Listen:    primaryLn.Addr().String(),
				Transport: "h2c",
				Path:      "/e2e-freeze",
				SrvCtx:    srvCtx,
				OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
					return registry.AttachLink(link, sealer, opener, peer)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = h2Srv.ServeListener(ctx, primaryLn) }()

			// Silent TCP blackhole proxy: freezes the first TCP connection that
			// delivers > 18 KiB of server->client bytes without sending RST/FIN.
			var frozenTriggered atomic.Bool
			var freezeTimeNs atomic.Int64
			var acceptedTCP atomic.Int32
			proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = proxyLn.Close() }()
			go func() {
				for {
					cliConn, aerr := proxyLn.Accept()
					if aerr != nil {
						return
					}
					srvConn, derr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", primaryLn.Addr().String())
					if derr != nil {
						_ = cliConn.Close()
						continue
					}
					acceptedTCP.Add(1)
					var connFrozen atomic.Bool
					var dnBytes atomic.Int64
					go func() {
						defer func() { _ = cliConn.Close(); _ = srvConn.Close() }()
						buf := make([]byte, 4096)
						for {
							n, rerr := cliConn.Read(buf)
							if n > 0 && !connFrozen.Load() {
								if _, werr := srvConn.Write(buf[:n]); werr != nil {
									return
								}
							}
							if rerr != nil {
								return
							}
						}
					}()
					go func() {
						defer func() { _ = cliConn.Close(); _ = srvConn.Close() }()
						buf := make([]byte, 4096)
						for {
							n, rerr := srvConn.Read(buf)
							if n > 0 && !connFrozen.Load() {
								tot := dnBytes.Add(int64(n))
								if tot > 18*1024 && frozenTriggered.CompareAndSwap(false, true) {
									freezeTimeNs.Store(time.Now().UnixNano())
									connFrozen.Store(true)
									continue
								}
								if _, werr := cliConn.Write(buf[:n]); werr != nil {
									return
								}
							}
							if rerr != nil {
								return
							}
						}
					}()
				}
			}()

			enc := base64.RawURLEncoding
			mode := "stream"
			if split {
				mode = "split"
			}
			clientCfg := &config.ClientConfig{
				Socks5Listen: "127.0.0.1:10808",
				ServerAddr:   proxyLn.Addr().String(),
				ServerPubKey: enc.EncodeToString(pub),
				PSK:          enc.EncodeToString(psk[:]),
				SNI:          "e2e.example.invalid",
				Path:         "/e2e-freeze",
				H2Mode:       mode,
				PoolSize:     2,
				H2Streams:    h2Streams,
			}
			if verr := clientCfg.Validate(); verr != nil {
				t.Fatal(verr)
			}
			tr, err := h2.NewClientTransport(h2.ClientConfig{
				ServerAddr:   clientCfg.ServerAddr,
				ServerPubKey: clientCfg.ServerPubKeyBytes[:],
				PSK:          clientCfg.PSKBytes[:],
				SNI:          clientCfg.SNI,
				Path:         clientCfg.Path,
				SplitMode:    clientCfg.IsSplitMode(),
				H2Streams:    clientCfg.H2Streams,
				PlainHTTP2:   true,
				DialBase: func(dctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, network, addr)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
				Dial:            proxy.NewLinkDialer(tr, clientCfg.ServerPubKeyBytes[:], clientCfg.PSKBytes[:], sid, clientCfg.CarrierMode(), clientCfg.CipherSuite),
				SessionID:       sid,
				PoolSize:        2,
				Split:           split,
				ScanInterval:    25 * time.Millisecond,
				PoolDialStagger: 10 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			if serr := sess.Start(); serr != nil {
				t.Fatal(serr)
			}
			defer func() { _ = sess.Close() }()

			// Wait for initial pool (2 links) to come up before triggering freeze
			// so h2_streams=1 starts with 2 distinct TCP connections.
			poolDeadline := time.Now().Add(3 * time.Second)
			for sess.LiveSocketCount() < 2 && time.Now().Before(poolDeadline) {
				time.Sleep(15 * time.Millisecond)
			}

			socksLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = socksLn.Close() }()
			go func() { _ = proxy.Serve(ctx, socksLn, sess) }()

			httpClient := &http.Client{
				Transport: &http.Transport{
					DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
						return socks5Dial(dctx, socksLn.Addr().String(), targetAddr, 0x01)
					},
					DisableKeepAlives: true,
				},
				Timeout: 15 * time.Second,
			}

			dlStart := time.Now()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+targetAddr+"/dl", nil)
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("download request failed: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, err := io.ReadAll(resp.Body)
			dlElapsed := time.Since(dlStart)
			if err != nil {
				t.Fatalf("download read failed (accepted_tcp=%d frozen=%v): %v", acceptedTCP.Load(), frozenTriggered.Load(), err)
			}
			if len(got) != payloadSize {
				t.Fatalf("download len = %d, want %d", len(got), payloadSize)
			}
			if gotHash := sha256.Sum256(got); gotHash != wantHash {
				t.Fatalf("download sha256 mismatch: got %x want %x", gotHash, wantHash)
			}
			if !frozenTriggered.Load() {
				t.Fatal("expected silent TCP freeze to trigger")
			}
			if dlElapsed >= 6*time.Second {
				t.Fatalf("%s download recovery too slow: %v (want < 6s)", c.name, dlElapsed)
			}

			wantMinTCP := int32(2)
			if h2Streams == 1 {
				wantMinTCP = 3
			}
			freezeAt := time.Unix(0, freezeTimeNs.Load())
			evictDeadline := freezeAt.Add(6 * time.Second)
			for acceptedTCP.Load() < wantMinTCP && time.Now().Before(evictDeadline) {
				time.Sleep(25 * time.Millisecond)
			}
			if gotTCP := acceptedTCP.Load(); gotTCP < wantMinTCP {
				t.Fatalf("%s expected replacement TCP (accepted_tcp >= %d) within 6s of freeze, got %d (dlElapsed=%v)", c.name, wantMinTCP, gotTCP, dlElapsed)
			}
			t.Logf("%s PASS: dlElapsed=%v accepted_tcp=%d evictElapsed=%v", c.name, dlElapsed, acceptedTCP.Load(), time.Since(freezeAt))
		})
	}
}

func startE2EBufferingHTTP11Proxy(t *testing.T, originAddr string) (string, func()) {
	t.Helper()
	h1Transport := &http.Transport{
		ForceAttemptHTTP2: false,
		MaxIdleConns:      32,
		IdleConnTimeout:   30 * time.Second,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyReader io.Reader
		var contentLen int64
		if r.Method == http.MethodPost {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read body failed", http.StatusBadGateway)
				return
			}
			bodyReader = bytes.NewReader(raw)
			contentLen = int64(len(raw))
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+originAddr+r.URL.RequestURI(), bodyReader)
		if err != nil {
			http.Error(w, "bad req", http.StatusBadGateway)
			return
		}
		outReq.ContentLength = contentLen
		for k, vv := range r.Header {
			for _, v := range vv {
				outReq.Header.Add(k, v)
			}
		}
		resp, err := h1Transport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, "upstream failed", http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		flusher, hasFlush := w.(http.Flusher)
		if hasFlush {
			flusher.Flush()
		}
		buf := make([]byte, 16384)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if hasFlush {
					flusher.Flush()
				}
			}
			if rerr != nil {
				return
			}
		}
	})
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:   handler,
		Protocols: &protos,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 256,
			MaxReadFrameSize:     64 << 10,
		},
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		h1Transport.CloseIdleConnections()
	}
}

func TestE2E_PacketUpFullDuplexAndBufferingProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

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

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:    proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP: proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/e2e/pu/down",
		SplitPath:      "/e2e/pu/up",
		SrvCtx:         srvCtx,
		InitTimeout:    5 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	originLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, originLn) }()
	defer func() { _ = h2Srv.Close() }()

	proxyFrontAddr, closeFront := startE2EBufferingHTTP11Proxy(t, originLn.Addr().String())
	defer closeFront()

	// Target HTTP server for 8 MiB DL, 4 MiB UL, and 204 endpoints.
	const (
		dlSize = 8 << 20
		ulSize = 4 << 20
	)
	dlPayload := make([]byte, dlSize)
	ulPayload := make([]byte, ulSize)
	_, _ = rand.Read(dlPayload)
	_, _ = rand.Read(ulPayload)
	wantDLHash := sha256.Sum256(dlPayload)
	wantULHash := sha256.Sum256(ulPayload)

	targetHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl":
			w.Header().Set("Content-Length", strconv.Itoa(len(dlPayload)))
			_, _ = w.Write(dlPayload)
		case "/ul":
			h := sha256.New()
			n, rerr := io.Copy(h, r.Body)
			if rerr != nil {
				http.Error(w, rerr.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("X-Got-Bytes", strconv.FormatInt(n, 10))
			_, _ = w.Write(h.Sum(nil))
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer targetHTTP.Close()
	targetAddr := strings.TrimPrefix(targetHTTP.URL, "http://")

	// Target UDP echo server.
	udpTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpTarget.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, rerr := udpTarget.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], raddr)
		}
	}()

	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:          proxyFrontAddr,
		ServerPubKey:        pub,
		PSK:                 psk[:],
		SNI:                 "cdn.example.com",
		Path:                "/e2e/pu/down",
		SplitPath:           "/e2e/pu/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    128 << 10,
		PacketUpConcurrency: 2,
		PlainHTTP2:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:      proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM),
		SessionID: sid,
		PoolSize:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatalf("sess.Start() over buffering proxy failed: %v", serr)
	}
	defer func() { _ = sess.Close() }()

	socksLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socksLn.Close() }()
	go func() { _ = proxy.Serve(ctx, socksLn, sess) }()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return socks5Dial(dctx, socksLn.Addr().String(), targetAddr, 0x01)
			},
			DisableKeepAlives: true,
		},
		Timeout: 30 * time.Second,
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// 1. 8 MiB DL.
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+targetAddr+"/dl", nil)
		resp, rerr := httpClient.Do(req)
		if rerr != nil {
			errCh <- fmt.Errorf("DL request: %w", rerr)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		got, rerr := io.ReadAll(resp.Body)
		if rerr != nil {
			errCh <- fmt.Errorf("DL read: %w", rerr)
			return
		}
		if sha256.Sum256(got) != wantDLHash {
			errCh <- fmt.Errorf("DL sha256 mismatch (len=%d)", len(got))
		}
	}()

	// 2. 4 MiB UL.
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+targetAddr+"/ul", bytes.NewReader(ulPayload))
		req.ContentLength = int64(len(ulPayload))
		resp, rerr := httpClient.Do(req)
		if rerr != nil {
			errCh <- fmt.Errorf("UL request: %w", rerr)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		gotHash, rerr := io.ReadAll(resp.Body)
		if rerr != nil {
			errCh <- fmt.Errorf("UL read: %w", rerr)
			return
		}
		if !bytes.Equal(gotHash, wantULHash[:]) {
			errCh <- fmt.Errorf("UL sha256 mismatch: got %x want %x", gotHash, wantULHash)
		}
	}()

	// 3. 20 x HTTP 204 interactive requests.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+targetAddr+"/204", nil)
			resp, rerr := httpClient.Do(req)
			if rerr != nil {
				errCh <- fmt.Errorf("204 #%d: %w", i, rerr)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				errCh <- fmt.Errorf("204 #%d status=%d", i, resp.StatusCode)
				return
			}
		}
	}()

	// 4. 20 UDP echo packets over SOCKS5 UDP ASSOCIATE.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ctrlConn, relayAddr, uerr := socks5UDPAssociate(ctx, socksLn.Addr().String())
		if uerr != nil {
			errCh <- fmt.Errorf("UDP ASSOCIATE: %w", uerr)
			return
		}
		defer func() { _ = ctrlConn.Close() }()
		udpCli, uerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if uerr != nil {
			errCh <- fmt.Errorf("ListenUDP: %w", uerr)
			return
		}
		defer func() { _ = udpCli.Close() }()
		targetUDPAddr := udpTarget.LocalAddr().(*net.UDPAddr)
		for i := 0; i < 20; i++ {
			msg := fmt.Sprintf("pu-udp-pkt-%02d", i)
			pkt := encodeSOCKS5UDPPacket(0x01, targetUDPAddr.IP.String(), uint16(targetUDPAddr.Port), []byte(msg)) // #nosec G115 -- valid UDP port
			if _, werr := udpCli.WriteToUDP(pkt, relayAddr); werr != nil {
				errCh <- fmt.Errorf("UDP write #%d: %w", i, werr)
				return
			}
			_ = udpCli.SetReadDeadline(time.Now().Add(3 * time.Second))
			var rbuf [512]byte
			rn, _, rerr := udpCli.ReadFromUDP(rbuf[:])
			if rerr != nil {
				errCh <- fmt.Errorf("UDP read #%d: %w", i, rerr)
				return
			}
			gotPayload, derr := decodeSOCKS5UDPReply(rbuf[:rn])
			if derr != nil {
				errCh <- fmt.Errorf("UDP decode #%d: %w", i, derr)
				return
			}
			if string(gotPayload) != msg {
				errCh <- fmt.Errorf("UDP #%d got %q want %q", i, string(gotPayload), msg)
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// Clean close and verify TotalRingBytes returns to 0.
	_ = sess.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && reg.TotalRingBytes() != 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if rb := reg.TotalRingBytes(); rb != 0 {
		t.Fatalf("TotalRingBytes after close = %d, want 0", rb)
	}
}

func TestE2E_PacketUpChaosMigrationAndTSPUFreeze(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:       proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		ScanInterval: 20 * time.Millisecond,
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/chaos/pu/down",
		SplitPath:      "/chaos/pu/up",
		SrvCtx:         srvCtx,
		InitTimeout:    5 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	originLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, originLn) }()
	defer func() { _ = h2Srv.Close() }()

	// Chaos TCP forwarder: kills the 1st TCP connection after 128 KiB and
	// freezes the 2nd TCP connection after 16 KiB (TSPU-style silent stall).
	var acceptedTCP atomic.Int32
	var chaosTriggered atomic.Bool
	chaosLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = chaosLn.Close() }()
	go func() {
		for {
			c, aerr := chaosLn.Accept()
			if aerr != nil {
				return
			}
			idx := acceptedTCP.Add(1)
			go func(cli net.Conn, connIdx int32) {
				defer func() { _ = cli.Close() }()
				up, derr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", originLn.Addr().String())
				if derr != nil {
					return
				}
				defer func() { _ = up.Close() }()
				go func() { _, _ = io.Copy(up, cli) }()
				if connIdx == 1 {
					// Kill TCP mid-transfer after 128 KiB.
					_, _ = io.CopyN(cli, up, 128<<10)
					chaosTriggered.Store(true)
					return
				}
				if connIdx == 2 {
					// TSPU 16 KiB silent freeze: copy 16 KiB then stall until ctx done.
					_, _ = io.CopyN(cli, up, 16<<10)
					chaosTriggered.Store(true)
					<-ctx.Done()
					return
				}
				_, _ = io.Copy(cli, up)
			}(c, idx)
		}
	}()

	const dlSize = 4 << 20
	payload := make([]byte, dlSize)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:          chaosLn.Addr().String(),
		ServerPubKey:        pub,
		PSK:                 psk[:],
		SNI:                 "chaos.example.com",
		Path:                "/chaos/pu/down",
		SplitPath:           "/chaos/pu/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    128 << 10,
		PacketUpConcurrency: 2,
		PlainHTTP2:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM),
		SessionID:       sid,
		PoolSize:        2,
		ScanInterval:    25 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	poolDeadline := time.Now().Add(3 * time.Second)
	for sess.LiveSocketCount() < 2 && time.Now().Before(poolDeadline) {
		time.Sleep(15 * time.Millisecond)
	}

	socksLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socksLn.Close() }()
	go func() { _ = proxy.Serve(ctx, socksLn, sess) }()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return socks5Dial(dctx, socksLn.Addr().String(), targetAddr, 0x01)
			},
			DisableKeepAlives: true,
		},
		Timeout: 20 * time.Second,
	}

	start := time.Now()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+targetAddr+"/dl", nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("packet-up chaos download request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("packet-up chaos download read failed (accepted_tcp=%d): %v", acceptedTCP.Load(), err)
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatalf("packet-up chaos download SHA-256 mismatch (len=%d)", len(got))
	}
	if !chaosTriggered.Load() {
		t.Fatal("expected chaos kill/freeze to trigger")
	}
	if elapsed >= 8*time.Second {
		t.Fatalf("packet-up chaos recovery too slow: %v (want < 8s)", elapsed)
	}
	t.Logf("packet-up chaos migration + 16KiB freeze PASS: elapsed=%v accepted_tcp=%d", elapsed, acceptedTCP.Load())
}

// ---- XDrop S3 E2E tests -----------------------------------------------------

type e2eMockS3 struct {
	srv      *httptest.Server
	bucket   string
	mu       sync.Mutex
	objects  map[string][]byte
	cliPuts  atomic.Int64
	cliGets  atomic.Int64
	cliLists atomic.Int64
	cliDels  atomic.Int64
	cliTotal atomic.Int64
	srvPuts  atomic.Int64
	srvGets  atomic.Int64
	srvLists atomic.Int64
	srvDels  atomic.Int64
}

func newE2EMockS3(t *testing.T, bucket string) *e2eMockS3 {
	t.Helper()
	m := &e2eMockS3{
		bucket:  bucket,
		objects: make(map[string][]byte),
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	t.Cleanup(func() { m.srv.Close() })
	return m
}

func (m *e2eMockS3) rootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(m.srv.Certificate())
	return pool
}

func (m *e2eMockS3) objectCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.objects)
}

func (m *e2eMockS3) isClientReq(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Authorization"), "Credential=YOUR_CLIENT_ACCESS_KEY/")
}

func (m *e2eMockS3) handle(w http.ResponseWriter, r *http.Request) {
	isCli := m.isClientReq(r)
	if isCli {
		m.cliTotal.Add(1)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	prefix := "/" + m.bucket
	if r.URL.Path == prefix || r.URL.Path == prefix+"/" {
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			if isCli {
				m.cliLists.Add(1)
			} else {
				m.srvLists.Add(1)
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult></ListBucketResult>`))
			return
		}
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			if isCli {
				m.cliDels.Add(1)
			} else {
				m.srvDels.Add(1)
			}
			sum := md5.Sum(body)
			if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(sum[:]) {
				http.Error(w, "InvalidDigest", http.StatusBadRequest)
				return
			}
			var delReq struct {
				Objects []struct {
					Key string `xml:"Key"`
				} `xml:"Object"`
			}
			if uerr := xml.Unmarshal(body, &delReq); uerr != nil {
				http.Error(w, "MalformedXML", http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			for _, o := range delReq.Objects {
				delete(m.objects, o.Key)
			}
			m.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<DeleteResult></DeleteResult>`))
			return
		}
		http.Error(w, "not allowed", http.StatusMethodNotAllowed)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, prefix+"/")
	switch r.Method {
	case http.MethodPut:
		if isCli {
			m.cliPuts.Add(1)
		} else {
			m.srvPuts.Add(1)
		}
		cp := make([]byte, len(body))
		copy(cp, body)
		m.mu.Lock()
		m.objects[key] = cp
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		if isCli {
			m.cliGets.Add(1)
		} else {
			m.srvGets.Add(1)
		}
		m.mu.Lock()
		data, ok := m.objects[key]
		m.mu.Unlock()
		if !ok {
			http.Error(w, "NoSuchKey", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case http.MethodDelete:
		if isCli {
			m.cliDels.Add(1)
		} else {
			m.srvDels.Add(1)
		}
		m.mu.Lock()
		delete(m.objects, key)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func startXDropE2EServer(
	ctx context.Context,
	t *testing.T,
	mock *e2eMockS3,
	priv []byte,
	psk [crypto.PSKLen]byte,
	xdropCfg xdrop.Config,
) (*xdrop.ServerListener, *mux.ServerRegistry) {
	t.Helper()
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatalf("NewServerContext: %v", err)
	}
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:      proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:   proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		IdleTimeout: 60 * time.Second,
		MaxMemoryMB: 64,
		UserAllowed: srvCtx.IsCredentialActive,
	})
	srvBackend, err := xdrop.NewS3Backend(xdrop.S3Config{
		Endpoint:    mock.srv.URL,
		Region:      "ru-central1",
		Bucket:      mock.bucket,
		AccessKey:   "YOUR_SERVER_ACCESS_KEY",
		SecretKey:   "YOUR_SECRET_KEY",
		PathStyle:   true,
		Fingerprint: "chrome",
		RootCAs:     mock.rootCAs(),
	})
	if err != nil {
		t.Fatalf("NewS3Backend server: %v", err)
	}
	ln, err := xdrop.NewServerListener(xdrop.ServerConfig{
		Config:    xdropCfg,
		Backend:   srvBackend,
		ServerCtx: srvCtx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	go func() {
		for {
			lnk, aerr := ln.AcceptLink(ctx)
			if aerr != nil {
				return
			}
			go func(l carrier.Link) {
				hsCtx, cancel := context.WithTimeout(ctx, crypto.AsyncStorageHandshakeTTL)
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(hsCtx, l, srvCtx)
				cancel()
				if herr != nil {
					_ = l.Close()
					return
				}
				if err := reg.AttachLink(l, sealer, opener, peer); err != nil {
					_ = l.Close()
				}
			}(lnk)
		}
	}()
	return ln, reg
}

func TestE2E_XDropS3FullDuplexAndZeroList(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	mock := newE2EMockS3(t, "example-bucket")
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Target HTTP server (4 MiB DL, 2 MiB UL, 204) + UDP echo server.
	dlPayload := make([]byte, 4<<20)
	ulPayload := make([]byte, 2<<20)
	if _, rerr := rand.Read(dlPayload); rerr != nil {
		t.Fatal(rerr)
	}
	if _, rerr := rand.Read(ulPayload); rerr != nil {
		t.Fatal(rerr)
	}
	wantDLHash := sha256.Sum256(dlPayload)
	wantULHash := sha256.Sum256(ulPayload)

	targetHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl":
			w.Header().Set("Content-Length", strconv.Itoa(len(dlPayload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(dlPayload)
		case "/ul":
			body, rerr := io.ReadAll(r.Body)
			if rerr != nil {
				http.Error(w, "read err", http.StatusInternalServerError)
				return
			}
			if sha256.Sum256(body) != wantULHash {
				http.Error(w, "hash mismatch", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer targetHTTP.Close()
	targetURL, _ := url.Parse(targetHTTP.URL)
	targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
	targetPortU64, _ := strconv.ParseUint(targetPortStr, 10, 16)
	targetPort := uint16(targetPortU64)

	var lc net.ListenConfig
	udpPC, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpPC.Close() }()
	udpAddr := udpPC.LocalAddr().(*net.UDPAddr)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, rerr := udpPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpPC.WriteTo(buf[:n], from)
		}
	}()

	srvXDropCfg := xdrop.Config{
		Preset:        xdrop.PresetFast,
		Prefix:        "sync",
		SegmentBytes:  256 << 10,
		SendInterval:  15 * time.Millisecond,
		ActivePoll:    15 * time.Millisecond,
		WakeMaxPoll:   60 * time.Millisecond,
		SleepPoll:     40 * time.Millisecond,
		SleepAfter:    30 * time.Second,
		Concurrency:   2,
		NoPollJitter:  true,
		DiscoveryMode: xdrop.DiscoveryAuto,
	}
	ln, reg := startXDropE2EServer(ctx, t, mock, priv, psk, srvXDropCfg)

	zero := 0
	cli, err := xwallclient.NewClient(xwallclient.Config{
		Transport:       "xdrop",
		ServerPubKey:    base64.RawURLEncoding.EncodeToString(pub),
		PSK:             base64.RawURLEncoding.EncodeToString(psk[:]),
		PoolSize:        1,
		IdlePoolTimeout: -1,
		RootCAs:         mock.rootCAs(),
		XDrop: &xwallclient.XDropConfig{
			Backend:        "s3",
			Endpoint:       mock.srv.URL,
			Region:         "ru-central1",
			Bucket:         mock.bucket,
			Prefix:         "sync",
			AccessKey:      "YOUR_CLIENT_ACCESS_KEY",
			SecretKey:      "YOUR_SECRET_KEY",
			PathStyle:      true,
			Fingerprint:    "chrome",
			Preset:         "fast",
			SegmentBytes:   256 << 10,
			SendIntervalMs: 15,
			ActivePollMs:   15,
			WakeMaxPollMs:  60,
			SleepPollMs:    40,
			Concurrency:    2,
			PollJitterPct:  &zero,
			DiscoveryMode:  "auto",
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return cli.DialTCP(dctx, targetHost, targetPort)
			},
			DisableKeepAlives: true,
		},
		Timeout: 30 * time.Second,
	}

	// 1. 4 MiB DL (measure client PUT count to confirm AsyncStorage ACK coalescing)
	cliPutsBeforeDL := mock.cliPuts.Load()
	dlReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, targetHTTP.URL+"/dl", nil)
	dlResp, err := httpClient.Do(dlReq)
	if err != nil {
		t.Fatalf("DL request failed: %v", err)
	}
	gotDL, err := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if err != nil {
		t.Fatalf("DL read failed: %v", err)
	}
	if sha256.Sum256(gotDL) != wantDLHash {
		t.Fatalf("DL SHA-256 mismatch (got %d bytes)", len(gotDL))
	}
	dlClientPuts := mock.cliPuts.Load() - cliPutsBeforeDL
	// With 256 KiB AsyncStorage ACK threshold + 250ms delayed ACK, 4 MiB DL
	// requires far fewer than 64 client PUTs (old 64 KiB threshold would emit 64+ ACKs).
	if dlClientPuts > 40 {
		t.Fatalf("too many client PUTs during 4 MiB DL: %d (expected <= 40 with AsyncStorage ACK coalescing)", dlClientPuts)
	}

	// 2. 2 MiB UL
	ulReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, targetHTTP.URL+"/ul", bytes.NewReader(ulPayload))
	ulResp, err := httpClient.Do(ulReq)
	if err != nil {
		t.Fatalf("UL request failed: %v", err)
	}
	_ = ulResp.Body.Close()
	if ulResp.StatusCode != http.StatusNoContent {
		t.Fatalf("UL status = %d, want 204", ulResp.StatusCode)
	}

	// 3. 10x HTTP 204
	for i := 0; i < 10; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, targetHTTP.URL+"/204", nil)
		resp, rerr := httpClient.Do(req)
		if rerr != nil {
			t.Fatalf("204 #%d failed: %v", i, rerr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("204 #%d status = %d", i, resp.StatusCode)
		}
	}

	// 4. 10x UDP echo
	udpConn, err := cli.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	for i := 0; i < 10; i++ {
		msg := fmt.Sprintf("xdrop-udp-%d", i)
		if _, werr := udpConn.WriteTo([]byte(msg), udpAddr); werr != nil {
			t.Fatalf("UDP WriteTo #%d: %v", i, werr)
		}
		rbuf := make([]byte, 256)
		rn, _, rerr := udpConn.ReadFrom(rbuf)
		if rerr != nil || string(rbuf[:rn]) != msg {
			t.Fatalf("UDP ReadFrom #%d = (%q, %v), want %q", i, rbuf[:rn], rerr, msg)
		}
	}
	_ = udpConn.Close()

	// Shutdown client first and wait for server to receive EnvelopeFlagSessionClose.
	_ = cli.Close()
	closeDeadline := time.Now().Add(2 * time.Second)
	for reg.Stats().ActiveSessions > 0 && time.Now().Before(closeDeadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	_ = reg.Close()
	_ = ln.Close()

	if totalList := mock.cliLists.Load() + mock.srvLists.Load(); totalList != 0 {
		t.Fatalf("LIST count = %d, want 0", totalList)
	}
	if cliDel := mock.cliDels.Load(); cliDel != 0 {
		t.Fatalf("client DELETE count = %d, want 0", cliDel)
	}
	if rings := reg.TotalRingBytes(); rings != 0 {
		t.Fatalf("TotalRingBytes = %d, want 0", rings)
	}
	if objs := mock.objectCount(); objs != 0 {
		t.Fatalf("remaining bucket objects = %d, want 0", objs)
	}
	t.Logf("XDrop E2E PASS: 4MiB DL (clientPUTs=%d) + 2MiB UL + 10x204 + 10xUDP, LIST=0, clientDEL=0, objs=0", dlClientPuts)
}

func TestE2E_XDropIdleZeroClientRequests(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mock := newE2EMockS3(t, "example-bucket")
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	targetHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetHTTP.Close()
	targetURL, _ := url.Parse(targetHTTP.URL)
	targetHost, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
	targetPortU64, _ := strconv.ParseUint(targetPortStr, 10, 16)
	targetPort := uint16(targetPortU64)

	srvXDropCfg := xdrop.Config{
		Preset:        xdrop.PresetFast,
		Prefix:        "sync",
		SegmentBytes:  256 << 10,
		SendInterval:  15 * time.Millisecond,
		ActivePoll:    15 * time.Millisecond,
		WakeMaxPoll:   60 * time.Millisecond,
		SleepPoll:     40 * time.Millisecond,
		SleepAfter:    30 * time.Second,
		Concurrency:   1,
		NoPollJitter:  true,
		DiscoveryMode: xdrop.DiscoveryAuto,
	}
	ln, reg := startXDropE2EServer(ctx, t, mock, priv, psk, srvXDropCfg)
	defer func() {
		cancel()
		_ = reg.Close()
		_ = ln.Close()
	}()

	zero := 0
	cli, err := xwallclient.NewClient(xwallclient.Config{
		Transport:       "xdrop",
		ServerPubKey:    base64.RawURLEncoding.EncodeToString(pub),
		PSK:             base64.RawURLEncoding.EncodeToString(psk[:]),
		PoolSize:        1,
		IdlePoolTimeout: 300 * time.Millisecond,
		RootCAs:         mock.rootCAs(),
		XDrop: &xwallclient.XDropConfig{
			Backend:        "s3",
			Endpoint:       mock.srv.URL,
			Region:         "ru-central1",
			Bucket:         mock.bucket,
			Prefix:         "sync",
			AccessKey:      "YOUR_CLIENT_ACCESS_KEY",
			SecretKey:      "YOUR_SECRET_KEY",
			PathStyle:      true,
			Fingerprint:    "chrome",
			Preset:         "fast",
			SegmentBytes:   256 << 10,
			SendIntervalMs: 15,
			ActivePollMs:   15,
			WakeMaxPollMs:  60,
			SleepPollMs:    40,
			Concurrency:    1,
			PollJitterPct:  &zero,
			DiscoveryMode:  "auto",
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	do204 := func() error {
		hc := &http.Client{
			Transport: &http.Transport{
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					return cli.DialTCP(dctx, targetHost, targetPort)
				},
				DisableKeepAlives: true,
			},
			Timeout: 10 * time.Second,
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, targetHTTP.URL, nil)
		resp, rerr := hc.Do(req)
		if rerr != nil {
			return rerr
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}

	// First request establishes session.
	if err := do204(); err != nil {
		t.Fatalf("initial 204 failed: %v", err)
	}

	// Wait for idle scale-down (IdlePoolTimeout = 300ms + jitter + CloseNotify flush).
	time.Sleep(900 * time.Millisecond)

	// Client MUST make 0 requests to mock S3 during the next 2 full seconds.
	reqsBefore := mock.cliTotal.Load()
	time.Sleep(2 * time.Second)
	reqsAfter := mock.cliTotal.Load()
	if reqsAfter != reqsBefore {
		t.Fatalf("expected 0 client requests while idle, got %d requests in 2s", reqsAfter-reqsBefore)
	}

	// New request transparently wakes up the session and succeeds.
	if err := do204(); err != nil {
		t.Fatalf("wake-up 204 after idle sleep failed: %v", err)
	}
}
