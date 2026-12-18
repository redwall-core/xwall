package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/xmine"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
	"github.com/redwall-core/xwall/v2/pkg/xwallclient"
)

type xmineHarness struct {
	srv      *xmine.Server
	srvCtx   *crypto.ServerContext
	registry *mux.ServerRegistry
	addr     string
	pub      []byte
	pubB64   string
	psk      [crypto.PSKLen]byte
	pskB64   string
}

func startXMineHarness(t *testing.T, srvUploadMbps float64) *xmineHarness {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{{
		Name:   "alice",
		PSK:    psk,
		UserID: crypto.DeriveUserID(psk[:]),
	}})
	if err != nil {
		t.Fatalf("NewServerContextWithUsers: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:        proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:     proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		IdleTimeout:   60 * time.Second,
		MaxUploadMbps: srvUploadMbps,
		UserAllowed:   srvCtx.IsCredentialActive,
	})
	registry.RegisterUsers([]string{"alice"})
	srvCtx.SetUserQuotaChecker(registry.CheckSessionQuota)

	srv, err := xmine.NewServer(xmine.ServerConfig{
		SrvCtx: srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		cancel()
		_ = registry.Close()
		srvCtx.ClearKeys()
		t.Fatalf("xmine.NewServer: %v", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = srv.Close()
		_ = registry.Close()
		srvCtx.ClearKeys()
		t.Fatalf("net.Listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()

	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		_ = registry.Close()
		srvCtx.ClearKeys()
		<-done
	})

	return &xmineHarness{
		srv:      srv,
		srvCtx:   srvCtx,
		registry: registry,
		addr:     ln.Addr().String(),
		pub:      pub,
		pubB64:   base64.RawURLEncoding.EncodeToString(pub),
		psk:      psk,
		pskB64:   base64.RawURLEncoding.EncodeToString(psk[:]),
	}
}

func TestXMineE2EDataPlaneTCPHalfCloseUDPAndQoS(t *testing.T) {
	h := startXMineHarness(t, 0)

	// Start local TCP bulk/echo target.
	const dlBytes = 10 << 20 // 10 MiB
	const ulBytes = 5 << 20  // 5 MiB

	dlPayload := make([]byte, dlBytes)
	_, _ = rand.Read(dlPayload)
	wantDLHash := sha256.Sum256(dlPayload)

	ulPayload := make([]byte, ulBytes)
	_, _ = rand.Read(ulPayload)
	wantULHash := sha256.Sum256(ulPayload)

	bulkLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen bulk target: %v", err)
	}
	defer func() { _ = bulkLn.Close() }()

	ulHashCh := make(chan [32]byte, 1)
	go func() {
		c, aerr := bulkLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(c, bytes.NewReader(dlPayload))
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			hasher := sha256.New()
			_, _ = io.Copy(hasher, c)
			var sum [32]byte
			hasher.Sum(sum[:0])
			ulHashCh <- sum
		}()
		wg.Wait()
	}()

	// Start local TCP half-close echo server.
	halfLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen half-close: %v", err)
	}
	defer func() { _ = halfLn.Close() }()
	go func() {
		for {
			c, aerr := halfLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("FIN-ACK:"), data...))
			}(c)
		}
	}()

	// Start local TCP interactive echo server (for 3-lane QoS test).
	pingLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ping: %v", err)
	}
	defer func() { _ = pingLn.Close() }()
	go func() {
		for {
			c, aerr := pingLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 256)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	// Start local UDP echo server.
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = udpConn.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rerr := udpConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(buf[:n], raddr)
		}
	}()

	cli, err := xwallclient.NewClient(xwallclient.Config{
		Transport:    "xmine",
		ServerAddr:   h.addr,
		ServerPubKey: h.pubB64,
		PSK:          h.pskB64,
		PoolSize:     1,
	})
	if err != nil {
		t.Fatalf("xwallclient.NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if serr := cli.Start(ctx); serr != nil {
		t.Fatalf("cli.Start: %v", serr)
	}

	// 1. Bidirectional 10 MiB DL + 5 MiB UL + concurrent 3-lane QoS small TCP pings!
	bulkAddr := bulkLn.Addr().(*net.TCPAddr)
	pingAddr := pingLn.Addr().(*net.TCPAddr)

	bulkConn, err := cli.DialTCP(ctx, "127.0.0.1", uint16(bulkAddr.Port))
	if err != nil {
		t.Fatalf("DialTCP bulk: %v", err)
	}
	pingConn, err := cli.DialTCP(ctx, "127.0.0.1", uint16(pingAddr.Port))
	if err != nil {
		t.Fatalf("DialTCP ping: %v", err)
	}
	defer func() { _ = pingConn.Close() }()

	t0 := time.Now()
	var wg sync.WaitGroup
	var dlHash [32]byte
	var maxPingRTT time.Duration
	errCh := make(chan error, 3)

	wg.Add(3)
	go func() {
		defer wg.Done()
		if _, werr := io.Copy(bulkConn, bytes.NewReader(ulPayload)); werr != nil {
			errCh <- werr
			return
		}
		if cw, ok := bulkConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		hasher := sha256.New()
		if _, rerr := io.Copy(hasher, bulkConn); rerr != nil {
			errCh <- rerr
			return
		}
		hasher.Sum(dlHash[:0])
	}()
	go func() {
		defer wg.Done()
		var req [32]byte
		var resp [32]byte
		for i := 0; i < 10; i++ {
			binary.BigEndian.PutUint64(req[:8], uint64(i))
			pStart := time.Now()
			if _, werr := pingConn.Write(req[:]); werr != nil {
				errCh <- werr
				return
			}
			if _, rerr := io.ReadFull(pingConn, resp[:]); rerr != nil {
				errCh <- rerr
				return
			}
			rtt := time.Since(pStart)
			if rtt > maxPingRTT {
				maxPingRTT = rtt
			}
		}
	}()
	wg.Wait()
	elapsed := time.Since(t0)
	_ = bulkConn.Close()
	close(errCh)
	for e := range errCh {
		t.Fatalf("data plane error: %v", e)
	}

	gotULHash := <-ulHashCh
	if dlHash != wantDLHash {
		t.Fatal("10 MiB DL SHA-256 mismatch")
	}
	if gotULHash != wantULHash {
		t.Fatal("5 MiB UL SHA-256 mismatch")
	}
	totalMbps := float64(dlBytes+ulBytes) * 8.0 / elapsed.Seconds() / 1_000_000.0
	t.Logf("XMINE loopback bidirectional (10 MiB DL + 5 MiB UL): elapsed=%s combined=%.1f Mbps max_qos_ping_rtt=%s",
		elapsed.Round(time.Millisecond), totalMbps, maxPingRTT.Round(time.Millisecond))

	// 2. TCP half-close (FIN).
	halfAddr := halfLn.Addr().(*net.TCPAddr)
	hcConn, err := cli.DialTCP(ctx, "127.0.0.1", uint16(halfAddr.Port))
	if err != nil {
		t.Fatalf("DialTCP half-close: %v", err)
	}
	defer func() { _ = hcConn.Close() }()
	_, _ = hcConn.Write([]byte("hello-fin"))
	if cw, ok := hcConn.(interface{ CloseWrite() error }); ok {
		if cerr := cw.CloseWrite(); cerr != nil {
			t.Fatalf("CloseWrite: %v", cerr)
		}
	}
	hcResp, err := io.ReadAll(hcConn)
	if err != nil || string(hcResp) != "FIN-ACK:hello-fin" {
		t.Fatalf("half-close resp=%q err=%v", string(hcResp), err)
	}

	// 3. FullCone UDP (20/20 datagrams).
	udpFlow, err := cli.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer func() { _ = udpFlow.Close() }()
	targetUDP := udpConn.LocalAddr().(*net.UDPAddr)
	recvBuf := make([]byte, 256)
	for i := 0; i < 20; i++ {
		msg := []byte{byte(i), 'x', 'm', 'i', 'n', 'e', '-', 'u', 'd', 'p'}
		if _, err := udpFlow.WriteTo(msg, targetUDP); err != nil {
			t.Fatalf("udp WriteTo %d: %v", i, err)
		}
		_ = udpFlow.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := udpFlow.ReadFrom(recvBuf)
		if err != nil {
			t.Fatalf("udp ReadFrom %d: %v", i, err)
		}
		if !bytes.Equal(recvBuf[:n], msg) {
			t.Fatalf("udp echo %d mismatch", i)
		}
	}
}

func TestXMineMaxUploadMbpsClientAndServerCap(t *testing.T) {
	runCapTest := func(t *testing.T, name string, cliMbps, srvMbps float64) {
		t.Helper()
		h := startXMineHarness(t, srvMbps)

		sinkLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen sink: %v", err)
		}
		defer func() { _ = sinkLn.Close() }()
		doneSink := make(chan int64, 1)
		go func() {
			c, aerr := sinkLn.Accept()
			if aerr != nil {
				return
			}
			defer func() { _ = c.Close() }()
			n, _ := io.Copy(io.Discard, c)
			doneSink <- n
		}()

		cli, err := xwallclient.NewClient(xwallclient.Config{
			Transport:    "xmine",
			ServerAddr:   h.addr,
			ServerPubKey: h.pubB64,
			PSK:          h.pskB64,
			PoolSize:     1,
			XMine: &xwallclient.XMineConfig{
				MaxUploadMbps: cliMbps,
			},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if serr := cli.Start(ctx); serr != nil {
			t.Fatalf("Start: %v", serr)
		}

		sinkAddr := sinkLn.Addr().(*net.TCPAddr)
		conn, err := cli.DialTCP(ctx, "127.0.0.1", uint16(sinkAddr.Port))
		if err != nil {
			t.Fatalf("DialTCP: %v", err)
		}

		const uploadBytes = 1536 << 10 // 1.5 MiB (~3.1 s at 4 Mbps minus 128 KiB burst => ~2.8 s)
		data := make([]byte, uploadBytes)
		_, _ = rand.Read(data)

		t0 := time.Now()
		if _, err := io.Copy(conn, bytes.NewReader(data)); err != nil {
			t.Fatalf("upload: %v", err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		gotN := <-doneSink
		elapsed := time.Since(t0)
		_ = conn.Close()

		if gotN != uploadBytes {
			t.Fatalf("sink received %d bytes, want %d", gotN, uploadBytes)
		}
		mbps := float64(uploadBytes) * 8.0 / elapsed.Seconds() / 1_000_000.0
		t.Logf("%s: uploaded 1.5 MiB in %s -> %.2f Mbps (cap=4.00 Mbps)", name, elapsed.Round(time.Millisecond), mbps)
		// Accounting for 128 KiB initial burst over 1.5 MiB, effective rate is ~4.36 Mbps.
		if mbps < 2.2 || mbps > 5.8 {
			t.Fatalf("%s: achieved %.2f Mbps outside expected [2.2, 5.8] Mbps window", name, mbps)
		}

		// SessionClose must not be delayed by the upload pacer.
		closeStart := time.Now()
		_ = cli.Close()
		if d := time.Since(closeStart); d > 500*time.Millisecond {
			t.Fatalf("%s: SessionClose delayed by pacer: %s", name, d)
		}
	}

	t.Run("ClientCap4Mbps", func(t *testing.T) {
		runCapTest(t, "client_cap", 4.0, 0)
	})
	t.Run("ServerEnforcedCap4Mbps", func(t *testing.T) {
		runCapTest(t, "server_cap", 0, 4.0)
	})
}

func TestXMineControlAPIKickAndDeleteSessionClose(t *testing.T) {
	runAction := func(t *testing.T, deleteUser bool) {
		t.Helper()
		h := startXMineHarness(t, 0)

		// Idle backend target that keeps the TCP socket open until client closes.
		idleLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen idle: %v", err)
		}
		defer func() { _ = idleLn.Close() }()
		go func() {
			c, aerr := idleLn.Accept()
			if aerr != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = c.Write([]byte("READY"))
			_, _ = io.Copy(io.Discard, c)
		}()

		cli, err := xwallclient.NewClient(xwallclient.Config{
			Transport:    "xmine",
			ServerAddr:   h.addr,
			ServerPubKey: h.pubB64,
			PSK:          h.pskB64,
			PoolSize:     1,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer func() { _ = cli.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		idleAddr := idleLn.Addr().(*net.TCPAddr)
		conn, err := cli.DialTCP(ctx, "127.0.0.1", uint16(idleAddr.Port))
		if err != nil {
			t.Fatalf("DialTCP: %v", err)
		}
		defer func() { _ = conn.Close() }()

		ready := make([]byte, 5)
		if _, rerr := io.ReadFull(conn, ready); rerr != nil || string(ready) != "READY" {
			t.Fatalf("read READY: %q err=%v", string(ready), rerr)
		}

		// Simulate Control API kick / DELETE via an authenticated HTTP handler matching cmd/xwall/api.go.
		muxHTTP := http.NewServeMux()
		muxHTTP.HandleFunc("POST /api/v1/users/{name}/kick", func(w http.ResponseWriter, r *http.Request) {
			name := r.PathValue("name")
			detached := h.registry.DetachUserSessions(name, false)
			for _, sess := range detached {
				_ = sess.Close()
			}
			w.WriteHeader(http.StatusOK)
		})
		muxHTTP.HandleFunc("DELETE /api/v1/users/{name}", func(w http.ResponseWriter, r *http.Request) {
			name := r.PathValue("name")
			h.srvCtx.DeleteUser(name)
			detached := h.registry.DetachUserSessions(name, true)
			for _, sess := range detached {
				_ = sess.Close()
			}
			w.WriteHeader(http.StatusOK)
		})
		apiLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen api: %v", err)
		}
		apiSrv := &http.Server{Handler: muxHTTP, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = apiSrv.Serve(apiLn) }()
		defer func() { _ = apiSrv.Close() }()

		t0 := time.Now()
		method := http.MethodPost
		endpoint := "http://" + apiLn.Addr().String() + "/api/v1/users/alice/kick"
		if deleteUser {
			method = http.MethodDelete
			endpoint = "http://" + apiLn.Addr().String() + "/api/v1/users/alice"
		}
		req, _ := http.NewRequestWithContext(ctx, method, endpoint, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("api %s: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("api status=%d", resp.StatusCode)
		}

		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 16)
		_, rerr := conn.Read(buf)
		eofElapsed := time.Since(t0)
		if rerr == nil {
			t.Fatal("expected idle TCP socket to receive EOF/close after kick/delete")
		}
		var ne net.Error
		if errors.As(rerr, &ne) && ne.Timeout() {
			t.Fatalf("idle TCP socket timed out instead of receiving EOF within 1s")
		}
		if eofElapsed > time.Second {
			t.Fatalf("EOF took %s (> 1s)", eofElapsed)
		}
		t.Logf("delete=%v -> local idle TCP EOF in %s", deleteUser, eofElapsed.Round(time.Millisecond))
	}

	t.Run("Kick", func(t *testing.T) { runAction(t, false) })
	t.Run("Delete", func(t *testing.T) { runAction(t, true) })
}

func TestXMineServerUploadCapQoSAndFastClose(t *testing.T) {
	// Uncapped client + server Lane-2 cap 2 Mbps (pool_size=1):
	// Verify UL throughput ~2 Mbps, 30/30 Lane-1 TCP and 30/30 UDP with low RTT
	// (no head-of-line starvation), and server /stats -> 0 in <1s after Close.
	h := startXMineHarness(t, 2.0)

	// 1. Bulk upload sink target (counts received bytes during steady-state window).
	sinkLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sink: %v", err)
	}
	defer func() { _ = sinkLn.Close() }()

	var sinkBytesMu sync.Mutex
	var sinkBytes int64
	go func() {
		for {
			c, aerr := sinkLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 32768)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						sinkBytesMu.Lock()
						sinkBytes += int64(n)
						sinkBytesMu.Unlock()
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	// 2. Lane-1 interactive TCP echo target.
	echoLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 3. Lane-1 UDP echo target.
	udpTarget, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = udpTarget.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rerr := udpTarget.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpTarget.WriteTo(buf[:n], raddr)
		}
	}()

	// Uncapped XMINE client (pool_size=1, MaxUploadMbps=0).
	cli, err := xwallclient.NewClient(xwallclient.Config{
		Transport:    "xmine",
		ServerAddr:   h.addr,
		ServerPubKey: h.pubB64,
		PSK:          h.pskB64,
		PoolSize:     1,
		XMine:        &xwallclient.XMineConfig{MaxUploadMbps: 0},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if serr := cli.Start(ctx); serr != nil {
		t.Fatalf("cli.Start: %v", serr)
	}

	sinkPort := uint16(sinkLn.Addr().(*net.TCPAddr).Port)
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)
	udpAddr := udpTarget.LocalAddr().(*net.UDPAddr)

	// Start uncapped bulk uploader blasting 32 KiB chunks continuously.
	bulkConn, err := cli.DialTCP(ctx, "127.0.0.1", sinkPort)
	if err != nil {
		t.Fatalf("DialTCP sink: %v", err)
	}
	stopBulk := make(chan struct{})
	bulkDone := make(chan struct{})
	go func() {
		defer close(bulkDone)
		chunk := make([]byte, 32768)
		for {
			select {
			case <-stopBulk:
				return
			default:
			}
			if _, werr := bulkConn.Write(chunk); werr != nil {
				return
			}
		}
	}()

	// Let bulk saturate the 128 KiB burst first.
	time.Sleep(800 * time.Millisecond)
	sinkBytesMu.Lock()
	b0 := sinkBytes
	sinkBytesMu.Unlock()
	tMeasure := time.Now()

	// Run 30 Lane-1 TCP echo roundtrips and 30 Lane-1 UDP echo roundtrips concurrently with bulk UL.
	echoConn, err := cli.DialTCP(ctx, "127.0.0.1", echoPort)
	if err != nil {
		t.Fatalf("DialTCP echo: %v", err)
	}
	udpFlow, err := cli.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}

	var tcpMaxRTT, udpMaxRTT time.Duration
	var tcpSumRTT, udpSumRTT time.Duration
	var probeWG sync.WaitGroup
	probeErrCh := make(chan error, 2)

	probeWG.Add(1)
	go func() {
		defer probeWG.Done()
		msg := make([]byte, 64)
		reply := make([]byte, 64)
		for i := 0; i < 30; i++ {
			binary.BigEndian.PutUint64(msg[:8], uint64(i))
			p0 := time.Now()
			_ = echoConn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := echoConn.Write(msg); werr != nil {
				probeErrCh <- werr
				return
			}
			if _, rerr := io.ReadFull(echoConn, reply); rerr != nil {
				probeErrCh <- rerr
				return
			}
			rtt := time.Since(p0)
			tcpSumRTT += rtt
			if rtt > tcpMaxRTT {
				tcpMaxRTT = rtt
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	probeWG.Add(1)
	go func() {
		defer probeWG.Done()
		msg := make([]byte, 64)
		reply := make([]byte, 256)
		for i := 0; i < 30; i++ {
			binary.BigEndian.PutUint64(msg[:8], uint64(i))
			p0 := time.Now()
			_ = udpFlow.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := udpFlow.WriteTo(msg, udpAddr); werr != nil {
				probeErrCh <- werr
				return
			}
			n, _, rerr := udpFlow.ReadFrom(reply)
			if rerr != nil || n != 64 {
				probeErrCh <- rerr
				return
			}
			rtt := time.Since(p0)
			udpSumRTT += rtt
			if rtt > udpMaxRTT {
				udpMaxRTT = rtt
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	probeWG.Wait()
	close(probeErrCh)
	for perr := range probeErrCh {
		if perr != nil {
			t.Fatalf("Lane-1 probe failed under server 2 Mbps cap: %v", perr)
		}
	}

	// Ensure at least 3s of steady-state measurement.
	if rem := 3*time.Second - time.Since(tMeasure); rem > 0 {
		time.Sleep(rem)
	}
	sinkBytesMu.Lock()
	b1 := sinkBytes
	sinkBytesMu.Unlock()
	dur := time.Since(tMeasure).Seconds()
	ulMbps := float64(b1-b0) * 8.0 / (dur * 1_000_000.0)

	t.Logf("Server 2 Mbps cap (uncapped client, pool=1): UL=%.2f Mbps | TCP 30/30 mean=%v max=%v | UDP 30/30 mean=%v max=%v",
		ulMbps, tcpSumRTT/30, tcpMaxRTT, udpSumRTT/30, udpMaxRTT)

	if ulMbps < 1.2 || ulMbps > 2.8 {
		t.Fatalf("measured server-capped UL throughput %.2f Mbps outside [1.2, 2.8] Mbps", ulMbps)
	}
	if tcpMaxRTT > 250*time.Millisecond {
		t.Fatalf("Lane-1 TCP max RTT %v too high (> 250ms, head-of-line starvation!)", tcpMaxRTT)
	}
	if udpMaxRTT > 250*time.Millisecond {
		t.Fatalf("Lane-1 UDP max RTT %v too high (> 250ms, head-of-line starvation!)", udpMaxRTT)
	}

	// Close client while bulk is active and verify server /stats -> 0 in < 1s!
	closeStart := time.Now()
	close(stopBulk)
	_ = echoConn.Close()
	_ = udpFlow.Close()
	_ = bulkConn.Close()
	_ = cli.Close()
	<-bulkDone

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		st := h.registry.Stats()
		if st.ActiveSessions == 0 && st.ActiveTCPStreams == 0 && st.ActiveUDPFlows == 0 {
			t.Logf("Server /stats settled to 0/0/0 in %v after client Close", time.Since(closeStart).Round(time.Millisecond))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := h.registry.Stats()
	t.Fatalf("server /stats did not reach 0 within 1s after Close: sessions=%d tcp=%d udp=%d",
		st.ActiveSessions, st.ActiveTCPStreams, st.ActiveUDPFlows)
}

func TestXMineFailFastWrongPSKAndDeletedUser(t *testing.T) {
	h := startXMineHarness(t, 0)

	// 1. Wrong PSK must fail fast (< 500 ms) with IsPermanentError == true.
	wrongPSK, _ := crypto.GeneratePSK()
	badCli, err := xwallclient.NewClient(xwallclient.Config{
		Transport:    "xmine",
		ServerAddr:   h.addr,
		ServerPubKey: h.pubB64,
		PSK:          base64.RawURLEncoding.EncodeToString(wrongPSK[:]),
		PoolSize:     1,
	})
	if err != nil {
		t.Fatalf("NewClient wrong PSK: %v", err)
	}
	defer func() { _ = badCli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t0 := time.Now()
	err = badCli.Start(ctx)
	dWrong := time.Since(t0)
	if err == nil {
		t.Fatal("expected Start with wrong PSK to fail")
	}
	if !xwallclient.IsPermanentError(err) {
		t.Fatalf("expected IsPermanentError(err)==true, got: %v", err)
	}
	if dWrong > 500*time.Millisecond {
		t.Fatalf("wrong PSK took %v, want < 500ms", dWrong)
	}

	// 2. Valid user deleted on server -> subsequent DialTCP/Start fails fast (< 500 ms).
	goodCli, err := xwallclient.NewClient(xwallclient.Config{
		Transport:    "xmine",
		ServerAddr:   h.addr,
		ServerPubKey: h.pubB64,
		PSK:          h.pskB64,
		PoolSize:     1,
	})
	if err != nil {
		t.Fatalf("NewClient good: %v", err)
	}
	defer func() { _ = goodCli.Close() }()
	if serr := goodCli.Start(ctx); serr != nil {
		t.Fatalf("goodCli.Start: %v", serr)
	}

	h.srvCtx.DeleteUser("alice")
	for _, s := range h.registry.DetachUserSessions("alice", true) {
		_ = s.Close()
	}
	_ = goodCli.CloseSession()

	t1 := time.Now()
	err = goodCli.Start(ctx)
	dDeleted := time.Since(t1)
	if err == nil {
		t.Fatal("expected Start after user deletion to fail")
	}
	if !xwallclient.IsPermanentError(err) {
		t.Fatalf("expected IsPermanentError(err)==true after user deletion, got: %v", err)
	}
	if dDeleted > 500*time.Millisecond {
		t.Fatalf("deleted user reconnect took %v, want < 500ms", dDeleted)
	}
	t.Logf("Fail-fast verified: wrongPSK=%v deletedUser=%v", dWrong.Round(time.Millisecond), dDeleted.Round(time.Millisecond))
}
