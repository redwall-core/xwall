package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

const testAPIToken = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
const testAPIPath = "/control-test-tun"
const testAPISNI = "control.example.invalid"

type dummyMemLink struct {
	id uint32
}

func (d dummyMemLink) ID() uint32 { return d.id }
func (d dummyMemLink) Capabilities() carrier.Capabilities {
	return carrier.Capabilities{MaxBatchBytes: crypto.DefaultMaxBatchBytes}
}
func (d dummyMemLink) SendBatch(context.Context, []byte) error        { return nil }
func (d dummyMemLink) RecvBatch(context.Context, []byte) (int, error) { return 0, io.EOF }
func (d dummyMemLink) Close() error                                   { return nil }

func mustGenPSK(t *testing.T) (raw [crypto.PSKLen]byte, b64 string) {
	t.Helper()
	p, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	return p, base64.RawURLEncoding.EncodeToString(p[:])
}

func startTestEchoTCPServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startTestEchoUDPServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, ra, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], ra)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		wg.Wait()
	}
}

type testServerHarness struct {
	addr     string
	pubB64   string
	srvCtx   *crypto.ServerContext
	registry *mux.ServerRegistry
	apiSrv   *http.Server
	apiBase  string
	closeFn  func()
}

func startTestControlServer(t *testing.T, initialUsers []crypto.UserCredential) *testServerHarness {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	srvCtx, err := crypto.NewServerContextWithUsers(priv, initialUsers)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:      proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:   proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		IdleTimeout: 30 * time.Second,
		MaxMemoryMB: 64,
		UserAllowed: srvCtx.IsCredentialActive,
	})
	names := make([]string, 0, len(initialUsers))
	for _, u := range initialUsers {
		names = append(names, u.Name)
	}
	registry.RegisterUsers(names)

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = registry.Close()
		t.Fatal(err)
	}
	apiLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		cancel()
		_ = registry.Close()
		t.Fatal(err)
	}

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    ln.Addr().String(),
		Transport: "h2c",
		Path:      testAPIPath,
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		_ = ln.Close()
		_ = apiLn.Close()
		cancel()
		_ = registry.Close()
		t.Fatal(err)
	}

	apiSrv := newControlAPIHTTPServer(srvCtx, registry, testAPIToken, &sync.Mutex{})
	go func() { _ = apiSrv.Serve(apiLn) }()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = h2Srv.ServeListener(ctx, ln)
	}()

	return &testServerHarness{
		addr:     ln.Addr().String(),
		pubB64:   pubB64,
		srvCtx:   srvCtx,
		registry: registry,
		apiSrv:   apiSrv,
		apiBase:  "http://" + apiLn.Addr().String(),
		closeFn: func() {
			cancel()
			_ = h2Srv.Close()
			_ = apiSrv.Close()
			_ = registry.Close()
			wg.Wait()
		},
	}
}

func doAPIReq(t *testing.T, method, url, body string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func mustDialClient(t *testing.T, srvAddr, pubB64, pskB64 string) *xwallclient.Client {
	t.Helper()
	cl, err := xwallclient.NewClient(xwallclient.Config{
		ServerAddr:   srvAddr,
		ServerPubKey: pubB64,
		PSK:          pskB64,
		SNI:          testAPISNI,
		Path:         testAPIPath,
		PoolSize:     1,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Start(context.Background()); err != nil {
		_ = cl.Close()
		t.Fatal(err)
	}
	return cl
}

func netAddrFromHostPort(t *testing.T, addr string) net.Addr {
	t.Helper()
	h, p := splitHostPortNum(t, addr)
	return &net.UDPAddr{IP: net.ParseIP(h), Port: int(p)}
}

func splitHostPortNum(t *testing.T, addr string) (string, uint16) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	pn, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return h, uint16(pn)
}

func TestControlAPILifecycleAndZeroDisruption(t *testing.T) {
	pskAlice, pskAliceB64 := mustGenPSK(t)
	pskBob, pskBobB64 := mustGenPSK(t)
	_, pskCharlieB64 := mustGenPSK(t)

	echoTCP, stopEchoTCP := startTestEchoTCPServer(t)
	defer stopEchoTCP()
	echoHost, echoPort := splitHostPortNum(t, echoTCP)
	echoUDP, stopEchoUDP := startTestEchoUDPServer(t)
	defer stopEchoUDP()

	h := startTestControlServer(t, []crypto.UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "bob", PSK: pskBob},
	})
	defer h.closeFn()

	clAlice := mustDialClient(t, h.addr, h.pubB64, pskAliceB64)
	defer func() { _ = clAlice.Close() }()
	clBob := mustDialClient(t, h.addr, h.pubB64, pskBobB64)
	defer func() { _ = clBob.Close() }()

	// Open active TCP streams and UDP flows for alice and bob.
	aliceTCP, err := clAlice.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatalf("alice DialTCP: %v", err)
	}
	defer func() { _ = aliceTCP.Close() }()
	aliceUDP, err := clAlice.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("alice OpenUDP: %v", err)
	}
	defer func() { _ = aliceUDP.Close() }()

	bobTCP, err := clBob.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatalf("bob DialTCP: %v", err)
	}
	defer func() { _ = bobTCP.Close() }()

	// Verify initial echo works for both.
	if _, err = aliceTCP.Write([]byte("alice-1")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := aliceTCP.Read(buf)
	if err != nil || string(buf[:n]) != "alice-1" {
		t.Fatalf("alice echo 1 failed: n=%d err=%v", n, err)
	}
	if _, err = aliceUDP.WriteTo([]byte("alice-udp-1"), netAddrFromHostPort(t, echoUDP)); err != nil {
		t.Fatal(err)
	}
	n, _, err = aliceUDP.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "alice-udp-1" {
		t.Fatalf("alice UDP echo 1 failed: n=%d err=%v", n, err)
	}
	if _, err = bobTCP.Write([]byte("bob-1")); err != nil {
		t.Fatal(err)
	}
	n, err = bobTCP.Read(buf)
	if err != nil || string(buf[:n]) != "bob-1" {
		t.Fatalf("bob echo 1 failed: n=%d err=%v", n, err)
	}

	// Add charlie via API.
	resp := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/users", `{"name":"charlie","psk":"`+pskCharlieB64+`"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("add charlie status=%d, want 201", resp.StatusCode)
	}

	clCharlie := mustDialClient(t, h.addr, h.pubB64, pskCharlieB64)
	defer func() { _ = clCharlie.Close() }()
	charlieTCP, err := clCharlie.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatalf("charlie DialTCP: %v", err)
	}
	defer func() { _ = charlieTCP.Close() }()
	if _, err = charlieTCP.Write([]byte("charlie-1")); err != nil {
		t.Fatal(err)
	}
	n, err = charlieTCP.Read(buf)
	if err != nil || string(buf[:n]) != "charlie-1" {
		t.Fatalf("charlie echo failed: n=%d err=%v", n, err)
	}

	// Alice and bob streams must remain uninterrupted.
	if _, err = aliceTCP.Write([]byte("alice-2")); err != nil {
		t.Fatal(err)
	}
	n, err = aliceTCP.Read(buf)
	if err != nil || string(buf[:n]) != "alice-2" {
		t.Fatalf("alice echo 2 failed: n=%d err=%v", n, err)
	}

	// Delete bob via API -> bob's stream drops immediately.
	delResp := doAPIReq(t, http.MethodDelete, h.apiBase+"/api/v1/users/bob", "")
	var delBody struct {
		Name           string `json:"name"`
		KickedSessions int    `json:"kicked_sessions"`
	}
	if err = json.NewDecoder(delResp.Body).Decode(&delBody); err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK || delBody.KickedSessions != 1 {
		t.Fatalf("delete bob status=%d body=%+v", delResp.StatusCode, delBody)
	}

	_ = bobTCP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := bobTCP.Read(buf); rerr == nil {
		t.Fatal("expected bobTCP to fail after DELETE /users/bob")
	}

	// Subsequent handshake from deleted bob must return decoy 404 over h2c.
	var sid [crypto.SessionIDLen]byte
	pktBob, _, err := crypto.BuildClientInit(mustDecodeB64(t, h.pubB64), pskBob[:], sid, crypto.RoleBidirectional, 99, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	var grpcBuf bytes.Buffer
	var ghdr [5]byte
	ghdr[0] = 0x00
	binary.BigEndian.PutUint32(ghdr[1:5], uint32(len(pktBob)))
	grpcBuf.Write(ghdr[:])
	grpcBuf.Write(pktBob)

	var h2cProtos http.Protocols
	h2cProtos.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{
			Protocols: &h2cProtos,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, network, addr)
			},
		},
		Timeout: 3 * time.Second,
	}
	reqBob, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+h.addr+testAPIPath, &grpcBuf)
	reqBob.Header.Set("Content-Type", "application/grpc")
	respBob, rerr := h2cClient.Do(reqBob)
	if rerr != nil {
		t.Fatalf("bob decoy probe failed: %v", rerr)
	}
	_ = respBob.Body.Close()
	if respBob.StatusCode != http.StatusNotFound {
		t.Fatalf("expected deleted bob to hit 404 decoy, got %d", respBob.StatusCode)
	}

	// Alice and charlie continue working.
	if _, err = aliceTCP.Write([]byte("alice-3")); err != nil {
		t.Fatal(err)
	}
	n, err = aliceTCP.Read(buf)
	if err != nil || string(buf[:n]) != "alice-3" {
		t.Fatalf("alice echo 3 failed: n=%d err=%v", n, err)
	}
	if _, err = charlieTCP.Write([]byte("charlie-2")); err != nil {
		t.Fatal(err)
	}
	n, err = charlieTCP.Read(buf)
	if err != nil || string(buf[:n]) != "charlie-2" {
		t.Fatalf("charlie echo 2 failed: n=%d err=%v", n, err)
	}

	// Close all remaining clients and verify server counters return to 0.
	_ = aliceTCP.Close()
	_ = aliceUDP.Close()
	_ = charlieTCP.Close()
	_ = clAlice.Close()
	_ = clBob.Close()
	_ = clCharlie.Close()

	// Kick remaining sessions to ensure immediate deterministic cleanup.
	kickAlice := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/users/alice/kick", "")
	_ = kickAlice.Body.Close()
	kickCharlie := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/users/charlie/kick", "")
	_ = kickCharlie.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.registry.TotalRingBytes() == 0 &&
			h.registry.ActiveSockets() == 0 &&
			h.registry.ActiveStreams() == 0 &&
			h.registry.ActiveUDPFlows() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("counters did not return to 0: ring=%d sock=%d streams=%d udp=%d",
		h.registry.TotalRingBytes(), h.registry.ActiveSockets(), h.registry.ActiveStreams(), h.registry.ActiveUDPFlows())
}

func TestControlAPITOCTOUDeleteAndRotate(t *testing.T) {
	pskBob, _ := mustGenPSK(t)
	_, pskBobNewB64 := mustGenPSK(t)

	h := startTestControlServer(t, []crypto.UserCredential{
		{Name: "bob", PSK: pskBob},
	})
	defer h.closeFn()

	pub := mustDecodeB64(t, h.pubB64)
	var sid [crypto.SessionIDLen]byte

	// Case 1: Client handshake succeeds, then DELETE /users/bob before AttachLink.
	pkt1, st1, err := crypto.BuildClientInit(pub, pskBob[:], sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	resp1, pending1, err := h.srvCtx.AcceptClientInit(pkt1, time.Now())
	if err != nil {
		t.Fatalf("AcceptClientInit: %v", err)
	}
	if err = st1.AcceptServerResp(resp1); err != nil {
		t.Fatal(err)
	}
	conf1, err := st1.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	peer1, err := h.srvCtx.CompleteClientConfirm(pending1, conf1, time.Now())
	if err != nil {
		t.Fatalf("CompleteClientConfirm: %v", err)
	}
	sealer1, err := crypto.NewSealerWithCipher(peer1.S2CKey[:], peer1.CipherSuite)
	if err != nil {
		t.Fatal(err)
	}
	opener1, err := crypto.NewOpenerWithCipher(peer1.C2SKey[:], peer1.CipherSuite)
	if err != nil {
		t.Fatal(err)
	}
	delResp := doAPIReq(t, http.MethodDelete, h.apiBase+"/api/v1/users/bob", "")
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete bob status=%d", delResp.StatusCode)
	}
	if err = h.registry.AttachLink(dummyMemLink{id: 1}, sealer1, opener1, peer1); !errors.Is(err, mux.ErrUserRevoked) {
		t.Fatalf("expected ErrUserRevoked after delete, got %v", err)
	}
	if h.registry.SessionCount() != 0 {
		t.Fatalf("expected 0 sessions after revoked attach, got %d", h.registry.SessionCount())
	}

	// Case 2: Re-add bob, handshake succeeds, then delete + re-add bob with new PSK before AttachLink.
	addResp := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/users", `{"name":"bob","psk":"`+base64.RawURLEncoding.EncodeToString(pskBob[:])+`"}`)
	_ = addResp.Body.Close()
	if addResp.StatusCode != http.StatusCreated {
		t.Fatalf("re-add bob status=%d", addResp.StatusCode)
	}
	pkt2, st2, err := crypto.BuildClientInit(pub, pskBob[:], sid, crypto.RoleBidirectional, 2, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	resp2, pending2, err := h.srvCtx.AcceptClientInit(pkt2, time.Now())
	if err != nil {
		t.Fatalf("AcceptClientInit 2: %v", err)
	}
	if err = st2.AcceptServerResp(resp2); err != nil {
		t.Fatal(err)
	}
	conf2, err := st2.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	peer2, err := h.srvCtx.CompleteClientConfirm(pending2, conf2, time.Now())
	if err != nil {
		t.Fatalf("CompleteClientConfirm 2: %v", err)
	}
	sealer2, err := crypto.NewSealerWithCipher(peer2.S2CKey[:], peer2.CipherSuite)
	if err != nil {
		t.Fatal(err)
	}
	opener2, err := crypto.NewOpenerWithCipher(peer2.C2SKey[:], peer2.CipherSuite)
	if err != nil {
		t.Fatal(err)
	}

	delResp2 := doAPIReq(t, http.MethodDelete, h.apiBase+"/api/v1/users/bob", "")
	_ = delResp2.Body.Close()
	addResp2 := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/users", `{"name":"bob","psk":"`+pskBobNewB64+`"}`)
	_ = addResp2.Body.Close()

	if err := h.registry.AttachLink(dummyMemLink{id: 2}, sealer2, opener2, peer2); !errors.Is(err, mux.ErrUserRevoked) {
		t.Fatalf("expected ErrUserRevoked after PSK rotation, got %v", err)
	}
	if h.registry.SessionCount() != 0 {
		t.Fatalf("expected 0 sessions after rotated attach, got %d", h.registry.SessionCount())
	}
}

func TestControlAPIStatsReset(t *testing.T) {
	pskAlice, pskAliceB64 := mustGenPSK(t)
	pskBob, pskBobB64 := mustGenPSK(t)

	echoTCP, stopEchoTCP := startTestEchoTCPServer(t)
	defer stopEchoTCP()
	echoHost, echoPort := splitHostPortNum(t, echoTCP)

	h := startTestControlServer(t, []crypto.UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "bob", PSK: pskBob},
	})
	defer h.closeFn()

	clAlice := mustDialClient(t, h.addr, h.pubB64, pskAliceB64)
	defer func() { _ = clAlice.Close() }()
	clBob := mustDialClient(t, h.addr, h.pubB64, pskBobB64)
	defer func() { _ = clBob.Close() }()

	sAlice, err := clAlice.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sAlice.Close() }()
	sBob, err := clBob.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sBob.Close() }()

	buf := make([]byte, 64)
	if _, err := sAlice.Write([]byte("hello-alice")); err != nil {
		t.Fatal(err)
	}
	if _, err := sAlice.Read(buf); err != nil {
		t.Fatal(err)
	}
	if _, err := sBob.Write([]byte("hello-bob")); err != nil {
		t.Fatal(err)
	}
	if _, err := sBob.Read(buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	// Reset only alice; live active_* must remain > 0.
	resp := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/stats/reset", `{"user":"alice"}`)
	var snap mux.StatsSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset alice status=%d", resp.StatusCode)
	}
	if snap.ActiveSessions < 2 || snap.ActiveTCPStreams < 2 {
		t.Fatalf("expected active sessions/streams preserved, got %+v", snap)
	}

	// GET /api/v1/stats: alice should be 0, bob should be > 0, active_* still >= 2.
	getResp := doAPIReq(t, http.MethodGet, h.apiBase+"/api/v1/stats", "")
	var after mux.StatsSnapshot
	if err := json.NewDecoder(getResp.Body).Decode(&after); err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if after.ActiveSessions < 2 || after.ActiveTCPStreams < 2 {
		t.Fatalf("expected active sessions/streams preserved after reset, got %+v", after)
	}
	for _, u := range after.Users {
		switch u.Name {
		case "alice":
			if u.BytesIn != 0 || u.BytesOut != 0 {
				t.Fatalf("expected alice bytes 0 after reset, got %+v", u)
			}
		case "bob":
			if u.BytesIn == 0 || u.BytesOut == 0 {
				t.Fatalf("expected bob bytes > 0, got %+v", u)
			}
		}
	}

	// Global reset with empty body.
	respAll := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/stats/reset", "")
	_ = respAll.Body.Close()
	if respAll.StatusCode != http.StatusOK {
		t.Fatalf("global reset status=%d", respAll.StatusCode)
	}
	getResp2 := doAPIReq(t, http.MethodGet, h.apiBase+"/api/v1/stats", "")
	var afterAll mux.StatsSnapshot
	if err := json.NewDecoder(getResp2.Body).Decode(&afterAll); err != nil {
		t.Fatal(err)
	}
	_ = getResp2.Body.Close()
	for _, u := range afterAll.Users {
		if u.BytesIn != 0 || u.BytesOut != 0 {
			t.Fatalf("expected user %s bytes 0 after global reset, got %+v", u.Name, u)
		}
	}
}

func TestControlAPISecurityMatrix(t *testing.T) {
	pskAlice, pskAliceB64 := mustGenPSK(t)
	_, pskBobB64 := mustGenPSK(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{
		{Name: "alice", PSK: pskAlice},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{})
	defer func() { _ = reg.Close() }()
	reg.RegisterUsers(srvCtx.UserNames())

	srv := newControlAPIHTTPServer(srvCtx, reg, testAPIToken, &sync.Mutex{})

	send := func(method, path, host, origin, auth, body string) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequestWithContext(ctx, method, "http://127.0.0.1:9091"+path, r)
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Missing token -> 401.
	if rec := send(http.MethodGet, "/api/v1/health", "127.0.0.1:9091", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d, want 401", rec.Code)
	}
	// 2. Wrong token -> 401.
	if rec := send(http.MethodGet, "/api/v1/health", "127.0.0.1:9091", "", "Bearer wrong-token", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d, want 401", rec.Code)
	}
	// 3. Wrong Host -> 403.
	if rec := send(http.MethodGet, "/api/v1/health", "evil.com:9091", "", "Bearer "+testAPIToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong host status=%d, want 403", rec.Code)
	}
	// 4. Origin header present -> 403.
	if rec := send(http.MethodGet, "/api/v1/health", "127.0.0.1:9091", "https://evil.com", "Bearer "+testAPIToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("origin header status=%d, want 403", rec.Code)
	}
	// 5. Body > 16 KiB -> 413.
	bigBody := `{"name":"bob","psk":"` + strings.Repeat("A", 17000) + `"}`
	if rec := send(http.MethodPost, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, bigBody); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d, want 413", rec.Code)
	}
	// 6. Unknown JSON field -> 400.
	if rec := send(http.MethodPost, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, `{"name":"bob","psk":"`+pskBobB64+`","extra":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d, want 400", rec.Code)
	}
	// 7. Trailing JSON -> 400.
	if rec := send(http.MethodPost, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, `{"name":"bob","psk":"`+pskBobB64+`"}{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing json status=%d, want 400", rec.Code)
	}
	// 8. Invalid user names -> 400.
	badNames := []string{"../etc", "a/b", "bad name", ".", "..", strings.Repeat("a", 65)}
	for _, bn := range badNames {
		if rec := send(http.MethodPost, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, `{"name":"`+bn+`","psk":"`+pskBobB64+`"}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad name %q status=%d, want 400", bn, rec.Code)
		}
	}
	// 9. Duplicate name / duplicate PSK -> 409.
	if rec := send(http.MethodPost, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, `{"name":"alice","psk":"`+pskBobB64+`"}`); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name status=%d, want 409", rec.Code)
	}
	if rec := send(http.MethodPost, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, `{"name":"bob","psk":"`+pskAliceB64+`"}`); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate psk status=%d, want 409", rec.Code)
	}
	// 10. GET /api/v1/users never leaks PSK.
	rec := send(http.MethodGet, "/api/v1/users", "127.0.0.1:9091", "", "Bearer "+testAPIToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /users status=%d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(pskAliceB64)) || strings.Contains(rec.Body.String(), "psk") {
		t.Fatalf("GET /users leaked PSK: %s", rec.Body.String())
	}
}

func TestZeroUserStartupAndDynamicProvisioning(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)

	// Without api_listen, zero users must fail validation.
	cfgNoAPI := config.ServerConfig{
		Listen:     "127.0.0.1:18443",
		Transport:  "h2c",
		Path:       testAPIPath,
		PrivateKey: privB64,
	}
	if err := cfgNoAPI.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for zero users without api_listen, got %v", err)
	}

	// With api_listen + api_token, zero users is accepted.
	cfgWithAPI := config.ServerConfig{
		Listen:     "127.0.0.1:18443",
		Transport:  "h2c",
		Path:       testAPIPath,
		PrivateKey: privB64,
		APIListen:  "127.0.0.1:9091",
		APIToken:   testAPIToken,
	}
	if err := cfgWithAPI.Validate(); err != nil {
		t.Fatalf("expected zero users with api_listen to validate, got %v", err)
	}

	// Start empty server, add alice via API, then connect as alice.
	h := startTestControlServer(t, nil)
	defer h.closeFn()

	_, pskAliceB64 := mustGenPSK(t)
	resp := doAPIReq(t, http.MethodPost, h.apiBase+"/api/v1/users", `{"name":"alice","psk":"`+pskAliceB64+`"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("add alice status=%d", resp.StatusCode)
	}

	cl := mustDialClient(t, h.addr, h.pubB64, pskAliceB64)
	_ = cl.Close()
}

func TestSIGHUPReloadUsers(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	pskAlice, pskAliceB64 := mustGenPSK(t)
	pskBob, pskBobB64 := mustGenPSK(t)
	_, pskBobNewB64 := mustGenPSK(t)
	_, pskCharlieB64 := mustGenPSK(t)

	echoTCP, stopEchoTCP := startTestEchoTCPServer(t)
	defer stopEchoTCP()
	echoHost, echoPort := splitHostPortNum(t, echoTCP)

	h := startTestControlServer(t, []crypto.UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "bob", PSK: pskBob},
	})
	defer h.closeFn()

	clAlice := mustDialClient(t, h.addr, h.pubB64, pskAliceB64)
	defer func() { _ = clAlice.Close() }()
	clBob := mustDialClient(t, h.addr, h.pubB64, pskBobB64)
	defer func() { _ = clBob.Close() }()

	aliceTCP, err := clAlice.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aliceTCP.Close() }()
	bobTCP, err := clBob.DialTCP(context.Background(), echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bobTCP.Close() }()

	cfgFile := filepath.Join(t.TempDir(), "server.json")

	// 1. Malformed JSON must not break existing users.
	if err = os.WriteFile(cfgFile, []byte(`{invalid-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = reloadServerUsers(cfgFile, nil, h.srvCtx, h.registry, nil, &sync.Mutex{}); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if !h.srvCtx.HasUser("alice") || !h.srvCtx.HasUser("bob") {
		t.Fatal("existing users were lost on failed reload")
	}

	// 2. Valid reload: keep alice, rotate bob's PSK, add charlie.
	newCfgJSON := `{
  "listen": "127.0.0.1:18443",
  "transport": "h2c",
  "path": "` + testAPIPath + `",
  "private_key": "` + privB64 + `",
  "users": [
    {"name": "alice", "psk": "` + pskAliceB64 + `"},
    {"name": "bob", "psk": "` + pskBobNewB64 + `"},
    {"name": "charlie", "psk": "` + pskCharlieB64 + `"}
  ]
}`
	if err = os.WriteFile(cfgFile, []byte(newCfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = reloadServerUsers(cfgFile, nil, h.srvCtx, h.registry, nil, &sync.Mutex{}); err != nil {
		t.Fatalf("valid reloadServerUsers failed: %v", err)
	}

	// Alice's stream must stay alive.
	if _, err = aliceTCP.Write([]byte("alice-survives")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := aliceTCP.Read(buf)
	if err != nil || string(buf[:n]) != "alice-survives" {
		t.Fatalf("alice stream broken after reload: n=%d err=%v", n, err)
	}

	// Bob's old session must be kicked.
	_ = bobTCP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := bobTCP.Read(buf); rerr == nil {
		t.Fatal("expected bob's old session to be kicked after PSK rotation")
	}

	// Charlie can connect immediately.
	clCharlie := mustDialClient(t, h.addr, h.pubB64, pskCharlieB64)
	_ = clCharlie.Close()
}

func TestSIGHUPReloadWarnsRestartOnlyFields(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	pskAlice, pskAliceB64 := mustGenPSK(t)
	newToken := "B1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R7s8T9u0"
	maxMemoryOld := 256
	maxMemoryNew := 512

	initialCfg := &config.ServerConfig{
		Listen:                "127.0.0.1:18443",
		Transport:             "h2c",
		Path:                  testAPIPath,
		PrivateKey:            privB64,
		Users:                 []config.UserConfig{{Name: "alice", PSK: pskAliceB64}},
		APIListen:             "127.0.0.1:9091",
		APIToken:              testAPIToken,
		AllowPrivateTargets:   false,
		SessionIdleTimeoutSec: 300,
		MaxMemoryMB:           &maxMemoryOld,
	}
	if err = initialCfg.Validate(); err != nil {
		t.Fatal(err)
	}
	newCfg := *initialCfg
	newCfg.APIToken = newToken
	newCfg.AllowPrivateTargets = true
	newCfg.SessionIdleTimeoutSec = 301
	newCfg.MaxMemoryMB = &maxMemoryNew
	raw, err := json.Marshal(&newCfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(t.TempDir(), "server.json")
	if err = os.WriteFile(cfgFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{{Name: "alice", PSK: pskAlice}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{})
	defer func() { _ = registry.Close() }()
	registry.RegisterUsers([]string{"alice"})

	var logBuf bytes.Buffer
	oldLogWriter := log.Writer()
	log.SetOutput(&logBuf)
	reloadErr := reloadServerUsers(cfgFile, snapshotInitialServerConfig(initialCfg), srvCtx, registry, nil, &sync.Mutex{})
	log.SetOutput(oldLogWriter)
	if reloadErr != nil {
		t.Fatalf("reloadServerUsers failed: %v", reloadErr)
	}

	out := logBuf.String()
	for _, field := range []string{"api_token", "allow_private_targets", "session_idle_timeout_sec", "max_memory_mb"} {
		if !strings.Contains(out, field+" changed on SIGHUP reload") {
			t.Fatalf("reload log missing restart warning for %s: %q", field, out)
		}
	}
	if strings.Contains(out, testAPIToken) || strings.Contains(out, newToken) {
		t.Fatalf("reload log leaked api_token value: %q", out)
	}
}

func TestReloadServerUsersWarnsOnXDropChange(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pskAlice, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	pskAliceB64 := base64.RawURLEncoding.EncodeToString(pskAlice[:])

	initialCfg := &config.ServerConfig{
		Transport:  "xdrop",
		PrivateKey: privB64,
		Users:      []config.UserConfig{{Name: "alice", PSK: pskAliceB64}},
		XDrop: &config.XDropConfig{
			Backend:   "s3",
			Endpoint:  "https://storage.yandexcloud.net",
			Region:    "ru-central1",
			Bucket:    "example-bucket-old",
			Prefix:    "sync",
			AccessKey: "YOUR_ACCESS_KEY",
			SecretKey: "YOUR_SECRET_KEY",
		},
	}
	if err = initialCfg.Validate(); err != nil {
		t.Fatal(err)
	}
	newXD := *initialCfg.XDrop
	newXD.Bucket = "example-bucket-new"
	newCfg := *initialCfg
	newCfg.XDrop = &newXD

	raw, err := json.Marshal(&newCfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(t.TempDir(), "server-xdrop.json")
	if err = os.WriteFile(cfgFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{{Name: "alice", PSK: pskAlice}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{})
	defer func() { _ = registry.Close() }()
	registry.RegisterUsers([]string{"alice"})

	var logBuf bytes.Buffer
	oldLogWriter := log.Writer()
	log.SetOutput(&logBuf)
	reloadErr := reloadServerUsers(cfgFile, snapshotInitialServerConfig(initialCfg), srvCtx, registry, nil, &sync.Mutex{})
	log.SetOutput(oldLogWriter)
	if reloadErr != nil {
		t.Fatalf("reloadServerUsers failed: %v", reloadErr)
	}

	out := logBuf.String()
	if !strings.Contains(out, "xdrop changed on SIGHUP reload") {
		t.Fatalf("reload log missing restart warning for xdrop: %q", out)
	}
}

func mustDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type slowCloseLink struct {
	id           uint32
	closeEntered chan struct{}
	allowClose   chan struct{}
	closeOnce    sync.Once
}

func (l *slowCloseLink) ID() uint32 { return l.id }
func (l *slowCloseLink) Capabilities() carrier.Capabilities {
	return carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: crypto.DefaultMaxBatchBytes}
}
func (l *slowCloseLink) SendBatch(context.Context, []byte) error { return nil }
func (l *slowCloseLink) RecvBatch(ctx context.Context, _ []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-l.allowClose:
		return 0, io.EOF
	}
}
func (l *slowCloseLink) Close() error {
	l.closeOnce.Do(func() {
		close(l.closeEntered)
		<-l.allowClose
	})
	return nil
}

func TestAPIDeleteAndKickDoNotHoldAdminMuDuringClose(t *testing.T) {
	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pskOld, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	pskNew, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{
		{Name: "alice", PSK: pskOld},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		UserAllowed: srvCtx.IsCredentialActive,
	})
	defer func() { _ = registry.Close() }()
	registry.RegisterUser("alice")

	var adminMu sync.Mutex
	apiHandler := newControlAPIHTTPServer(srvCtx, registry, testAPIToken, &adminMu).Handler
	ts := httptest.NewServer(apiHandler)
	defer ts.Close()

	// Attach a session for alice whose link Close() blocks until allowClose is closed.
	var sidOld [crypto.SessionIDLen]byte
	sidOld[0] = 0x11
	key := make([]byte, crypto.KeyLen)
	sealer1, err := crypto.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	opener1, err := crypto.NewOpener(key)
	if err != nil {
		t.Fatal(err)
	}
	slowLnk := &slowCloseLink{
		id:           1,
		closeEntered: make(chan struct{}),
		allowClose:   make(chan struct{}),
	}
	if err = registry.AttachLink(slowLnk, sealer1, opener1, &crypto.PeerInfo{
		SessionID: sidOld,
		LinkID:    1,
		UserName:  "alice",
		CredGen:   1,
	}); err != nil {
		t.Fatalf("AttachLink old alice: %v", err)
	}

	// Start DELETE /api/v1/users/alice asynchronously; it will block in slowLnk.Close().
	delDone := make(chan int, 1)
	go func() {
		resp := doAPIReq(t, http.MethodDelete, ts.URL+"/api/v1/users/alice", "")
		_ = resp.Body.Close()
		delDone <- resp.StatusCode
	}()

	select {
	case <-slowLnk.closeEntered:
	case <-time.After(3 * time.Second):
		close(slowLnk.allowClose)
		t.Fatal("timed out waiting for DELETE to enter sess.Close()")
	}

	// While DELETE is blocked in sess.Close(), adminMu MUST already be released:
	// GET /api/v1/health, GET /api/v1/users, and immediate POST /api/v1/users (re-adding alice)
	// must all complete without blocking.
	healthResp := doAPIReq(t, http.MethodGet, ts.URL+"/api/v1/health", "")
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		close(slowLnk.allowClose)
		t.Fatalf("GET /api/v1/health status=%d, want 200", healthResp.StatusCode)
	}

	usersResp := doAPIReq(t, http.MethodGet, ts.URL+"/api/v1/users", "")
	_ = usersResp.Body.Close()
	if usersResp.StatusCode != http.StatusOK {
		close(slowLnk.allowClose)
		t.Fatalf("GET /api/v1/users status=%d, want 200", usersResp.StatusCode)
	}

	pskNewB64 := base64.RawURLEncoding.EncodeToString(pskNew[:])
	addResp := doAPIReq(t, http.MethodPost, ts.URL+"/api/v1/users", `{"name":"alice","psk":"`+pskNewB64+`"}`)
	_ = addResp.Body.Close()
	if addResp.StatusCode != http.StatusCreated {
		close(slowLnk.allowClose)
		t.Fatalf("immediate POST /api/v1/users status=%d, want 201", addResp.StatusCode)
	}

	// Attach a brand-new session for the re-added alice while the old DELETE is still closing.
	var sidNew [crypto.SessionIDLen]byte
	sidNew[0] = 0x22
	sealer2, err := crypto.NewSealer(key)
	if err != nil {
		close(slowLnk.allowClose)
		t.Fatal(err)
	}
	opener2, err := crypto.NewOpener(key)
	if err != nil {
		close(slowLnk.allowClose)
		t.Fatal(err)
	}
	newLnk := &slowCloseLink{
		id:           2,
		closeEntered: make(chan struct{}),
		allowClose:   make(chan struct{}),
	}
	defer close(newLnk.allowClose)
	if err = registry.AttachLink(newLnk, sealer2, opener2, &crypto.PeerInfo{
		SessionID: sidNew,
		LinkID:    2,
		UserName:  "alice",
		CredGen:   2,
	}); err != nil {
		close(slowLnk.allowClose)
		t.Fatalf("AttachLink new alice: %v", err)
	}

	// Unblock the old DELETE and verify it finishes cleanly without kicking the new alice session.
	close(slowLnk.allowClose)
	select {
	case code := <-delDone:
		if code != http.StatusOK {
			t.Fatalf("DELETE /api/v1/users/alice status=%d, want 200", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DELETE to finish")
	}

	if snap := registry.Stats(); snap.ActiveSessions != 1 {
		t.Fatalf("expected new alice session to remain active after old DELETE finished, got active_sessions=%d", snap.ActiveSessions)
	}
}
