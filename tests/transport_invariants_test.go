package tests

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/carrier/xmine"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

type invariantStack struct {
	mode       string
	proxyAddr  string
	clientSess *mux.Session
	registry   *mux.ServerRegistry
}

func startTransportInvariantStack(t *testing.T, mode string) *invariantStack {
	t.Helper()

	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatalf("NewServerContext: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept:      proxy.NewOutboundHandlerWithConfig(ctx, "", true),
		AcceptUDP:   proxy.NewUDPOutboundHandlerWithConfig(ctx, "", true),
		IdleTimeout: 60 * time.Second,
		MaxMemoryMB: 64,
	})

	var (
		tr          carrier.Transport
		carrierMode crypto.CarrierMode
		split       bool
		poolSize    = 1
		cleanupSrv  func()
		wg          sync.WaitGroup
	)

	var lc net.ListenConfig

	switch mode {
	case "stream", "split", "packet-up":
		h2Srv, herr := h2.NewServer(h2.ServerConfig{
			Listen:    "127.0.0.1:0",
			Transport: "h2c",
			SrvCtx:    srvCtx,
			Path:      "/invariants",
			OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				return registry.AttachLink(link, sealer, opener, peer)
			},
		})
		if herr != nil {
			cancel()
			_ = registry.Close()
			t.Fatalf("h2.NewServer: %v", herr)
		}
		ln, lerr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			cancel()
			_ = h2Srv.Close()
			_ = registry.Close()
			t.Fatalf("listen h2: %v", lerr)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h2Srv.ServeListener(ctx, ln)
		}()

		switch mode {
		case "stream":
			carrierMode = crypto.CarrierH2Stream
		case "split":
			carrierMode = crypto.CarrierH2Split
			split = true
			poolSize = 2
		case "packet-up":
			carrierMode = crypto.CarrierH2Split
			split = false
			poolSize = 1
		}

		h2Tr, terr := h2.NewClientTransport(h2.ClientConfig{
			ServerAddr:   ln.Addr().String(),
			ServerPubKey: pub,
			PSK:          psk[:],
			SNI:          "invariants.example.com",
			Path:         "/invariants",
			SplitMode:    split,
			PacketUpMode: mode == "packet-up",
			Fingerprint:  "chrome",
			PlainHTTP2:   true,
		})
		if terr != nil {
			cancel()
			_ = ln.Close()
			_ = h2Srv.Close()
			_ = registry.Close()
			t.Fatalf("h2.NewClientTransport(%s): %v", mode, terr)
		}
		tr = h2Tr
		cleanupSrv = func() {
			_ = ln.Close()
			_ = h2Srv.Close()
		}

	case "xmine":
		xmSrv, xerr := xmine.NewServer(xmine.ServerConfig{
			SrvCtx: srvCtx,
			OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				return registry.AttachLink(link, sealer, opener, peer)
			},
		})
		if xerr != nil {
			cancel()
			_ = registry.Close()
			t.Fatalf("xmine.NewServer: %v", xerr)
		}
		ln, lerr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			cancel()
			_ = xmSrv.Close()
			_ = registry.Close()
			t.Fatalf("listen xmine: %v", lerr)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = xmSrv.Serve(ctx, ln)
		}()

		xmTr, terr := xmine.NewClientTransport(xmine.ClientConfig{
			ServerAddr:   ln.Addr().String(),
			ServerPubKey: pub,
			PSK:          psk[:],
		})
		if terr != nil {
			cancel()
			_ = ln.Close()
			_ = xmSrv.Close()
			_ = registry.Close()
			t.Fatalf("xmine.NewClientTransport: %v", terr)
		}
		tr = xmTr
		carrierMode = crypto.CarrierXMine
		cleanupSrv = func() {
			_ = ln.Close()
			_ = xmSrv.Close()
		}

	default:
		cancel()
		_ = registry.Close()
		t.Fatalf("unknown mode %q", mode)
	}

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID: %v", err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial:            proxy.NewLinkDialer(tr, pub, psk[:], sid, carrierMode, crypto.CipherAES256GCM),
		SessionID:       sid,
		PoolSize:        poolSize,
		Split:           split,
		ScanInterval:    20 * time.Millisecond,
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClientSession(%s): %v", mode, err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatalf("sess.Start(%s): %v", mode, serr)
	}

	proxyLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = proxy.Serve(ctx, proxyLn, sess)
	}()

	t.Cleanup(func() {
		cancel()
		_ = proxyLn.Close()
		_ = sess.Close()
		_ = tr.Close()
		cleanupSrv()
		_ = registry.Close()
		srvCtx.ClearKeys()
		wg.Wait()
	})

	return &invariantStack{
		mode:       mode,
		proxyAddr:  proxyLn.Addr().String(),
		clientSess: sess,
		registry:   registry,
	}
}

func waitZero(t *testing.T, fn func() int64, label string) {
	t.Helper()
	const timeout = 3 * time.Second
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := fn(); got != 0 {
		t.Fatalf("%s = %d after %v, want 0", label, got, timeout)
	}
}

func listenLocalTCP(t *testing.T, network, addr string) (net.Listener, error) {
	t.Helper()
	var lc net.ListenConfig
	return lc.Listen(context.Background(), network, addr)
}

func dialLocalTCP(addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext(context.Background(), "tcp", addr)
}

func openInvariantSOCKS5UDP(t *testing.T, proxyAddr string) (ctrl net.Conn, relay *net.UDPConn, relayAddr *net.UDPAddr) {
	t.Helper()
	ctrl, err := dialLocalTCP(proxyAddr)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	_ = ctrl.SetDeadline(time.Now().Add(10 * time.Second))

	if _, werr := ctrl.Write([]byte{0x05, 0x01, 0x00}); werr != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 greeting: %v", werr)
	}
	var mrep [2]byte
	if _, rerr := io.ReadFull(ctrl, mrep[:]); rerr != nil || mrep != [2]byte{0x05, 0x00} {
		_ = ctrl.Close()
		t.Fatalf("socks5 method reply: %v %v", mrep, rerr)
	}
	// CMD=0x03 (UDP ASSOCIATE), ATYP=0x01, 0.0.0.0:0
	if _, werr := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); werr != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 udp associate write: %v", werr)
	}
	var hdr [4]byte
	if _, rerr := io.ReadFull(ctrl, hdr[:]); rerr != nil {
		_ = ctrl.Close()
		t.Fatalf("socks5 udp associate reply hdr: %v", rerr)
	}
	if hdr[1] != 0x00 {
		_ = ctrl.Close()
		t.Fatalf("socks5 udp associate failed: code=0x%02x", hdr[1])
	}
	var ip net.IP
	switch hdr[3] {
	case 0x01:
		var b [6]byte
		if _, rerr := io.ReadFull(ctrl, b[:]); rerr != nil {
			_ = ctrl.Close()
			t.Fatalf("read v4 bind: %v", rerr)
		}
		ip = net.IP(b[:4])
		relayAddr = &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(b[4:6]))}
	case 0x04:
		var b [18]byte
		if _, rerr := io.ReadFull(ctrl, b[:]); rerr != nil {
			_ = ctrl.Close()
			t.Fatalf("read v6 bind: %v", rerr)
		}
		ip = net.IP(b[:16])
		relayAddr = &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(b[16:18]))}
	default:
		_ = ctrl.Close()
		t.Fatalf("unexpected udp associate atyp 0x%02x", hdr[3])
	}
	_ = ctrl.SetDeadline(time.Time{})

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = ctrl.Close()
		t.Fatalf("listen client udp: %v", err)
	}
	return ctrl, udpConn, relayAddr
}

func encodeSOCKS5UDP(dstIP net.IP, dstPort int, payload []byte, forceV6 bool) []byte {
	var pkt []byte
	pkt = append(pkt, 0x00, 0x00, 0x00) // RSV, FRAG=0
	if !forceV6 && dstIP.To4() != nil {
		pkt = append(pkt, 0x01)
		pkt = append(pkt, dstIP.To4()...)
	} else {
		pkt = append(pkt, 0x04)
		pkt = append(pkt, dstIP.To16()...)
	}
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(dstPort)) // #nosec G115 -- valid UDP port
	pkt = append(pkt, payload...)
	return pkt
}

func decodeSOCKS5UDP(pkt []byte) (net.IP, int, []byte, error) {
	if len(pkt) < 10 || pkt[2] != 0 {
		return nil, 0, nil, fmt.Errorf("malformed socks5 udp packet len=%d", len(pkt))
	}
	switch pkt[3] {
	case 0x01:
		if len(pkt) < 10 {
			return nil, 0, nil, fmt.Errorf("short ipv4 socks5 udp")
		}
		ip := net.IP(append([]byte(nil), pkt[4:8]...))
		port := int(binary.BigEndian.Uint16(pkt[8:10]))
		return ip, port, pkt[10:], nil
	case 0x04:
		if len(pkt) < 22 {
			return nil, 0, nil, fmt.Errorf("short ipv6 socks5 udp")
		}
		ip := net.IP(append([]byte(nil), pkt[4:20]...))
		port := int(binary.BigEndian.Uint16(pkt[20:22]))
		return ip, port, pkt[22:], nil
	default:
		return nil, 0, nil, fmt.Errorf("unsupported atyp 0x%02x", pkt[3])
	}
}

func TestTransportInvariantsMatrix(t *testing.T) {
	modes := []string{"stream", "split", "packet-up", "xmine"}

	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			stack := startTransportInvariantStack(t, mode)

			t.Run("TCPHalfClose", func(t *testing.T) {
				// 1. Client-FIN -> server replies 256 KiB.
				const replyBytes = 256 << 10
				replyData := make([]byte, replyBytes)
				_, _ = rand.Read(replyData)
				wantReplyHash := sha256.Sum256(replyData)

				replyLn, err := listenLocalTCP(t, "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen reply target: %v", err)
				}
				defer func() { _ = replyLn.Close() }()
				go func() {
					c, aerr := replyLn.Accept()
					if aerr != nil {
						return
					}
					defer func() { _ = c.Close() }()
					_, _ = io.Copy(io.Discard, c) // wait for client FIN
					_, _ = c.Write(replyData)
				}()

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				c1, err := socks5Dial(ctx, stack.proxyAddr, replyLn.Addr().String(), 0)
				if err != nil {
					t.Fatalf("socks5Dial client-FIN: %v", err)
				}
				if _, werr := c1.Write([]byte("half-close-req")); werr != nil {
					_ = c1.Close()
					t.Fatalf("write client-FIN req: %v", werr)
				}
				if tc, ok := c1.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				gotReply, err := io.ReadAll(c1)
				_ = c1.Close()
				if err != nil {
					t.Fatalf("read client-FIN reply: %v", err)
				}
				if len(gotReply) != replyBytes || sha256.Sum256(gotReply) != wantReplyHash {
					t.Fatalf("client-FIN reply mismatch: len=%d want=%d", len(gotReply), replyBytes)
				}

				// 2. Server-FIN -> client uploads 128 KiB.
				const uploadBytes = 128 << 10
				uploadData := make([]byte, uploadBytes)
				_, _ = rand.Read(uploadData)
				wantUploadHash := sha256.Sum256(uploadData)

				uploadLn, err := listenLocalTCP(t, "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen upload target: %v", err)
				}
				defer func() { _ = uploadLn.Close() }()
				srvHashCh := make(chan [32]byte, 1)
				srvErrCh := make(chan error, 1)
				go func() {
					c, aerr := uploadLn.Accept()
					if aerr != nil {
						srvErrCh <- aerr
						return
					}
					defer func() { _ = c.Close() }()
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite() // immediate server FIN
					}
					got, rerr := io.ReadAll(c)
					if rerr != nil {
						srvErrCh <- rerr
						return
					}
					if len(got) != uploadBytes {
						srvErrCh <- fmt.Errorf("server read %d bytes, want %d", len(got), uploadBytes)
						return
					}
					srvHashCh <- sha256.Sum256(got)
				}()

				c2, err := socks5Dial(ctx, stack.proxyAddr, uploadLn.Addr().String(), 0)
				if err != nil {
					t.Fatalf("socks5Dial server-FIN: %v", err)
				}
				// Observe server FIN first.
				var b [1]byte
				if n, rerr := c2.Read(b[:]); n != 0 || !errors.Is(rerr, io.EOF) {
					_ = c2.Close()
					t.Fatalf("expected immediate server EOF, got n=%d err=%v", n, rerr)
				}
				if _, werr := c2.Write(uploadData); werr != nil {
					_ = c2.Close()
					t.Fatalf("upload after server FIN: %v", werr)
				}
				if tc, ok := c2.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				_ = c2.Close()

				select {
				case serr := <-srvErrCh:
					t.Fatalf("server-FIN upload error: %v", serr)
				case gotHash := <-srvHashCh:
					if gotHash != wantUploadHash {
						t.Fatal("server-FIN upload SHA-256 mismatch")
					}
				case <-time.After(10 * time.Second):
					t.Fatal("timed out waiting for server-FIN upload hash")
				}

				waitZero(t, stack.registry.ActiveStreams, "active_tcp_streams")
			})

			t.Run("UDPFullConeAndBoundaries", func(t *testing.T) {
				// Target A receives client packet; Target B (different port) sends the reply back
				// to the server's NAT socket to verify true FullCone behavior.
				targetA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatalf("listen targetA: %v", err)
				}
				defer func() { _ = targetA.Close() }()
				targetB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatalf("listen targetB: %v", err)
				}
				defer func() { _ = targetB.Close() }()

				echoTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatalf("listen echoTarget: %v", err)
				}
				defer func() { _ = echoTarget.Close() }()

				go func() {
					buf := make([]byte, 16<<10)
					for {
						n, raddr, rerr := targetA.ReadFromUDP(buf)
						if rerr != nil {
							return
						}
						_, _ = targetB.WriteToUDP(buf[:n], raddr)
					}
				}()
				go func() {
					buf := make([]byte, 16<<10)
					for {
						n, raddr, rerr := echoTarget.ReadFromUDP(buf)
						if rerr != nil {
							return
						}
						_, _ = echoTarget.WriteToUDP(buf[:n], raddr)
					}
				}()

				ctrl, udpConn, relayAddr := openInvariantSOCKS5UDP(t, stack.proxyAddr)
				defer func() {
					_ = udpConn.Close()
					_ = ctrl.Close()
				}()

				// 1. True FullCone check.
				fcPayload := []byte("fullcone-probe")
				pkt := encodeSOCKS5UDP(net.IPv4(127, 0, 0, 1), targetA.LocalAddr().(*net.UDPAddr).Port, fcPayload, false)
				if _, werr := udpConn.WriteToUDP(pkt, relayAddr); werr != nil {
					t.Fatalf("send fullcone probe: %v", werr)
				}
				_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
				rbuf := make([]byte, 16<<10)
				n, _, err := udpConn.ReadFromUDP(rbuf)
				if err != nil {
					t.Fatalf("recv fullcone reply: %v", err)
				}
				srcIP, srcPort, gotPay, err := decodeSOCKS5UDP(rbuf[:n])
				if err != nil {
					t.Fatalf("decode fullcone reply: %v", err)
				}
				if !srcIP.Equal(net.IPv4(127, 0, 0, 1)) || srcPort != targetB.LocalAddr().(*net.UDPAddr).Port {
					t.Fatalf("fullcone reply src = %s:%d, want 127.0.0.1:%d", srcIP, srcPort, targetB.LocalAddr().(*net.UDPAddr).Port)
				}
				if !bytes.Equal(gotPay, fcPayload) {
					t.Fatalf("fullcone payload = %q, want %q", gotPay, fcPayload)
				}

				// 2. Datagram size boundaries: 0 B, 1 B, 1452 B, 8192 B pass; 8193 B dropped cleanly.
				const maxUDPPayload = 8192
				echoPort := echoTarget.LocalAddr().(*net.UDPAddr).Port
				for _, sz := range []int{0, 1, 1452, maxUDPPayload} {
					want := make([]byte, sz)
					if sz > 0 {
						_, _ = rand.Read(want)
					}
					reqPkt := encodeSOCKS5UDP(net.IPv4(127, 0, 0, 1), echoPort, want, false)
					if _, werr := udpConn.WriteToUDP(reqPkt, relayAddr); werr != nil {
						t.Fatalf("send udp len=%d: %v", sz, werr)
					}
					_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
					rn, _, rerr := udpConn.ReadFromUDP(rbuf)
					if rerr != nil {
						t.Fatalf("recv udp len=%d: %v", sz, rerr)
					}
					_, _, got, derr := decodeSOCKS5UDP(rbuf[:rn])
					if derr != nil || !bytes.Equal(got, want) {
						t.Fatalf("udp boundary len=%d mismatch: derr=%v gotLen=%d", sz, derr, len(got))
					}
				}

				// Oversized 8193 B datagram must be dropped without panic or tearing down relay.
				oversized := bytes.Repeat([]byte{0xEE}, maxUDPPayload+1)
				_, _ = udpConn.WriteToUDP(encodeSOCKS5UDP(net.IPv4(127, 0, 0, 1), echoPort, oversized, false), relayAddr)

				probeAfter := []byte("still-alive-after-8193")
				if _, werr := udpConn.WriteToUDP(encodeSOCKS5UDP(net.IPv4(127, 0, 0, 1), echoPort, probeAfter, false), relayAddr); werr != nil {
					t.Fatalf("send post-8193 probe: %v", werr)
				}
				_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
				rn, _, err := udpConn.ReadFromUDP(rbuf)
				if err != nil {
					t.Fatalf("recv post-8193 probe: %v", err)
				}
				_, _, got, err := decodeSOCKS5UDP(rbuf[:rn])
				if err != nil || !bytes.Equal(got, probeAfter) {
					t.Fatalf("post-8193 probe mismatch: err=%v got=%q", err, got)
				}

				// Close SOCKS5 UDP relay before testing exact 128-flow cap.
				_ = udpConn.Close()
				_ = ctrl.Close()
				waitZero(t, stack.registry.ActiveUDPFlows, "active_udp_flows_pre_cap")

				// 3. Enforced cap of 128 simultaneous UDP flows + clean zeroing.
				const capFlows = 128
				flows := make([]*mux.UDPFlow, 0, capFlows)
				for i := 0; i < capFlows; i++ {
					f, ferr := stack.clientSess.OpenUDPFlow()
					if ferr != nil {
						t.Fatalf("OpenUDPFlow(%d) failed: %v", i, ferr)
					}
					flows = append(flows, f)
				}
				if extra, ferr := stack.clientSess.OpenUDPFlow(); ferr == nil {
					_ = extra.Close()
					t.Fatal("129th OpenUDPFlow succeeded, want cap error")
				}
				for _, f := range flows {
					_ = f.Close()
				}
				waitZero(t, stack.registry.ActiveUDPFlows, "active_udp_flows")
			})

			t.Run("SlowReaderBackpressureNoHOL", func(t *testing.T) {
				const slowBytes = 4 << 20
				const fastBytes = 1 << 20
				const pauseDur = 1500 * time.Millisecond

				slowData := make([]byte, slowBytes)
				_, _ = rand.Read(slowData)
				wantSlowHash := sha256.Sum256(slowData)

				fastData := make([]byte, fastBytes)
				_, _ = rand.Read(fastData)
				wantFastHash := sha256.Sum256(fastData)

				slowLn, err := listenLocalTCP(t, "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen slow target: %v", err)
				}
				defer func() { _ = slowLn.Close() }()
				go func() {
					c, aerr := slowLn.Accept()
					if aerr != nil {
						return
					}
					defer func() { _ = c.Close() }()
					_, _ = c.Write(slowData)
				}()

				fastLn, err := listenLocalTCP(t, "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen fast target: %v", err)
				}
				defer func() { _ = fastLn.Close() }()
				go func() {
					c, aerr := fastLn.Accept()
					if aerr != nil {
						return
					}
					defer func() { _ = c.Close() }()
					_, _ = c.Write(fastData)
				}()

				pingLn, err := listenLocalTCP(t, "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen ping target: %v", err)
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
							_, _ = io.Copy(conn, conn)
						}(c)
					}
				}()

				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()

				slowConn, err := socks5Dial(ctx, stack.proxyAddr, slowLn.Addr().String(), 0)
				if err != nil {
					t.Fatalf("dial slow stream: %v", err)
				}
				defer func() { _ = slowConn.Close() }()

				// Read initial 16 KiB, then pause reading for 1.5s while server fills backpressure window.
				slowHash := sha256.New()
				initial := make([]byte, 16<<10)
				if _, rerr := io.ReadFull(slowConn, initial); rerr != nil {
					t.Fatalf("read initial 16 KiB: %v", rerr)
				}
				_, _ = slowHash.Write(initial)

				pauseStart := time.Now()
				// Run parallel fast 1 MiB stream + 10 interactive pings during the slow-reader pause.
				fastConn, err := socks5Dial(ctx, stack.proxyAddr, fastLn.Addr().String(), 0)
				if err != nil {
					t.Fatalf("dial fast stream: %v", err)
				}
				gotFast, err := io.ReadAll(fastConn)
				_ = fastConn.Close()
				if err != nil {
					t.Fatalf("read fast stream: %v", err)
				}
				if len(gotFast) != fastBytes || sha256.Sum256(gotFast) != wantFastHash {
					t.Fatalf("fast stream mismatch: len=%d want=%d", len(gotFast), fastBytes)
				}

				pingConn, err := socks5Dial(ctx, stack.proxyAddr, pingLn.Addr().String(), 0)
				if err != nil {
					t.Fatalf("dial ping stream: %v", err)
				}
				msg := bytes.Repeat([]byte("P"), 32)
				rep := make([]byte, 32)
				for i := 0; i < 10; i++ {
					if _, werr := pingConn.Write(msg); werr != nil {
						_ = pingConn.Close()
						t.Fatalf("ping %d write: %v", i, werr)
					}
					if _, rerr := io.ReadFull(pingConn, rep); rerr != nil {
						_ = pingConn.Close()
						t.Fatalf("ping %d read: %v", i, rerr)
					}
					if !bytes.Equal(rep, msg) {
						_ = pingConn.Close()
						t.Fatalf("ping %d echo mismatch", i)
					}
				}
				_ = pingConn.Close()

				// Check ring memory remains strictly bounded during pause.
				if ringBytes := stack.registry.TotalRingBytes(); ringBytes > 16<<20 {
					t.Fatalf("TotalRingBytes = %d (> 16 MiB) during slow-reader pause", ringBytes)
				}

				// Finish remaining pause if fast+pings finished early, then drain slow stream.
				if rem := pauseDur - time.Since(pauseStart); rem > 0 {
					time.Sleep(rem)
				}
				nRem, err := io.Copy(slowHash, slowConn)
				_ = slowConn.Close()
				if err != nil {
					t.Fatalf("drain slow stream: %v", err)
				}
				if int64(len(initial))+nRem != slowBytes {
					t.Fatalf("slow stream bytes = %d, want %d", int64(len(initial))+nRem, slowBytes)
				}
				if !bytes.Equal(slowHash.Sum(nil), wantSlowHash[:]) {
					t.Fatal("slow stream SHA-256 mismatch")
				}

				waitZero(t, stack.registry.ActiveStreams, "active_tcp_streams_after_slow")
			})

			t.Run("IPv6AndIPv4MappedPolicy", func(t *testing.T) {
				// 1. [::1] TCP + UDP pass if host loopback IPv6 is available.
				if v6Ln, err := listenLocalTCP(t, "tcp6", "[::1]:0"); err == nil {
					defer func() { _ = v6Ln.Close() }()
					go func() {
						c, aerr := v6Ln.Accept()
						if aerr != nil {
							return
						}
						defer func() { _ = c.Close() }()
						_, _ = io.Copy(c, c)
					}()

					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					c6, derr := socks5Dial(ctx, stack.proxyAddr, v6Ln.Addr().String(), 0)
					if derr != nil {
						t.Fatalf("socks5Dial [::1] TCP: %v", derr)
					}
					want := []byte("ipv6-tcp-ok")
					_, _ = c6.Write(want)
					got := make([]byte, len(want))
					if _, rerr := io.ReadFull(c6, got); rerr != nil || !bytes.Equal(got, want) {
						_ = c6.Close()
						t.Fatalf("[::1] TCP echo failed: err=%v got=%q", rerr, got)
					}
					_ = c6.Close()
				}

				if v6UDP, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0}); err == nil {
					defer func() { _ = v6UDP.Close() }()
					go func() {
						buf := make([]byte, 4096)
						for {
							n, raddr, rerr := v6UDP.ReadFromUDP(buf)
							if rerr != nil {
								return
							}
							_, _ = v6UDP.WriteToUDP(buf[:n], raddr)
						}
					}()

					ctrl, udpConn, relayAddr := openInvariantSOCKS5UDP(t, stack.proxyAddr)
					want := []byte("ipv6-udp-ok")
					pkt := encodeSOCKS5UDP(net.IPv6loopback, v6UDP.LocalAddr().(*net.UDPAddr).Port, want, true)
					if _, werr := udpConn.WriteToUDP(pkt, relayAddr); werr != nil {
						_ = udpConn.Close()
						_ = ctrl.Close()
						t.Fatalf("[::1] UDP write: %v", werr)
					}
					_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
					rbuf := make([]byte, 4096)
					rn, _, rerr := udpConn.ReadFromUDP(rbuf)
					_ = udpConn.Close()
					_ = ctrl.Close()
					if rerr != nil {
						t.Fatalf("[::1] UDP read: %v", rerr)
					}
					_, _, got, derr := decodeSOCKS5UDP(rbuf[:rn])
					if derr != nil || !bytes.Equal(got, want) {
						t.Fatalf("[::1] UDP echo mismatch: err=%v got=%q", derr, got)
					}
				}

				// 2. Uniform rejection of ::ffff:127.0.0.1 across SOCKS5 TCP (0x08),
				//    SOCKS5 UDP (dropped), and HTTP CONNECT (400).
				v4EchoLn, err := listenLocalTCP(t, "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen v4 echo: %v", err)
				}
				defer func() { _ = v4EchoLn.Close() }()
				v4Port := v4EchoLn.Addr().(*net.TCPAddr).Port

				// 2a. SOCKS5 TCP ATYP=0x04 ::ffff:127.0.0.1 -> 0x08.
				rawS5, err := dialLocalTCP(stack.proxyAddr)
				if err != nil {
					t.Fatalf("dial socks5 for v4in6: %v", err)
				}
				_ = rawS5.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = rawS5.Write([]byte{0x05, 0x01, 0x00})
				var mrep [2]byte
				if _, rerr := io.ReadFull(rawS5, mrep[:]); rerr != nil {
					_ = rawS5.Close()
					t.Fatalf("socks5 method reply: %v", rerr)
				}
				mappedIP := net.ParseIP("::ffff:127.0.0.1").To16()
				req := []byte{0x05, 0x01, 0x00, 0x04}
				req = append(req, mappedIP...)
				req = binary.BigEndian.AppendUint16(req, uint16(v4Port)) // #nosec G115 -- valid TCP port
				_, _ = rawS5.Write(req)
				var s5Rep [4]byte
				if _, rerr := io.ReadFull(rawS5, s5Rep[:]); rerr != nil {
					_ = rawS5.Close()
					t.Fatalf("socks5 v4in6 reply: %v", rerr)
				}
				_ = rawS5.Close()
				if s5Rep[1] != 0x08 {
					t.Fatalf("SOCKS5 TCP ::ffff:127.0.0.1 reply = 0x%02x, want 0x08", s5Rep[1])
				}

				// 2b. SOCKS5 UDP ::ffff:127.0.0.1 -> dropped, normal 127.0.0.1 still works.
				v4UDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatalf("listen v4 udp: %v", err)
				}
				defer func() { _ = v4UDP.Close() }()
				go func() {
					buf := make([]byte, 4096)
					for {
						n, raddr, rerr := v4UDP.ReadFromUDP(buf)
						if rerr != nil {
							return
						}
						_, _ = v4UDP.WriteToUDP(buf[:n], raddr)
					}
				}()
				v4UDPPort := v4UDP.LocalAddr().(*net.UDPAddr).Port

				ctrl, udpConn, relayAddr := openInvariantSOCKS5UDP(t, stack.proxyAddr)
				_, _ = udpConn.WriteToUDP(encodeSOCKS5UDP(mappedIP, v4UDPPort, []byte("v4in6-must-drop"), true), relayAddr)
				// Immediately follow with normal IPv4 packet; the first reply MUST be the IPv4 packet.
				okPay := []byte("v4-normal-ok")
				if _, werr := udpConn.WriteToUDP(encodeSOCKS5UDP(net.IPv4(127, 0, 0, 1), v4UDPPort, okPay, false), relayAddr); werr != nil {
					_ = udpConn.Close()
					_ = ctrl.Close()
					t.Fatalf("send normal v4 udp: %v", werr)
				}
				_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
				rbuf := make([]byte, 4096)
				rn, _, err := udpConn.ReadFromUDP(rbuf)
				_ = udpConn.Close()
				_ = ctrl.Close()
				if err != nil {
					t.Fatalf("recv normal v4 udp: %v", err)
				}
				_, _, gotPay, err := decodeSOCKS5UDP(rbuf[:rn])
				if err != nil || !bytes.Equal(gotPay, okPay) {
					t.Fatalf("SOCKS5 UDP v4in6 was not dropped or corrupted relay: err=%v got=%q", err, gotPay)
				}

				// 2c. HTTP CONNECT [::ffff:127.0.0.1]:port -> 400 Bad Request.
				rawHTTP, err := dialLocalTCP(stack.proxyAddr)
				if err != nil {
					t.Fatalf("dial http connect for v4in6: %v", err)
				}
				_ = rawHTTP.SetDeadline(time.Now().Add(5 * time.Second))
				hostPort := net.JoinHostPort("::ffff:127.0.0.1", strconv.Itoa(v4Port))
				_, _ = fmt.Fprintf(rawHTTP, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort)
				resp, err := http.ReadResponse(bufio.NewReader(rawHTTP), &http.Request{Method: http.MethodConnect})
				if err != nil {
					_ = rawHTTP.Close()
					t.Fatalf("HTTP CONNECT v4in6 read response: %v", err)
				}
				_ = resp.Body.Close()
				_ = rawHTTP.Close()
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("HTTP CONNECT ::ffff:127.0.0.1 status = %d, want 400", resp.StatusCode)
				}
				if !strings.HasPrefix(resp.Status, "400") {
					t.Fatalf("HTTP CONNECT status line = %q, want 400", resp.Status)
				}

				waitZero(t, stack.registry.ActiveStreams, "active_tcp_streams_final")
				waitZero(t, stack.registry.ActiveUDPFlows, "active_udp_flows_final")
			})
		})
	}
}
