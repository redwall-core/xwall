package xwallclient

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestUDPAddrAndConversions(t *testing.T) {
	a := &UDPAddr{Host: "dns.example.com", Port: 53}
	if a.Network() != "udp" || a.String() != "dns.example.com:53" {
		t.Fatalf("UDPAddr = (%q, %q)", a.Network(), a.String())
	}
	a6 := &UDPAddr{Host: "2001:db8::1", Port: 443}
	if a6.String() != "[2001:db8::1]:443" {
		t.Fatalf("IPv6 UDPAddr.String = %q", a6.String())
	}

	// targetFromUDPAddr for *net.UDPAddr (IPv4, IPv6), *UDPAddr (domain), generic net.Addr, nil/invalid.
	if tgt, err := targetFromUDPAddr(&net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}); err != nil || tgt.AddrType != 0x01 || tgt.Port != 53 {
		t.Fatalf("IPv4 targetFromUDPAddr = (%+v, %v)", tgt, err)
	}
	if tgt, err := targetFromUDPAddr(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}); err != nil || tgt.AddrType != 0x04 || tgt.Port != 53 {
		t.Fatalf("IPv6 targetFromUDPAddr = (%+v, %v)", tgt, err)
	}
	if tgt, err := targetFromUDPAddr(&UDPAddr{Host: "example.com", Port: 8080}); err != nil || tgt.AddrType != 0x03 || tgt.Port != 8080 {
		t.Fatalf("domain targetFromUDPAddr = (%+v, %v)", tgt, err)
	}
	if tgt, err := targetFromUDPAddr(endpointAddr{network: "udp", address: "1.1.1.1:53"}); err != nil || tgt.AddrType != 0x01 || tgt.Port != 53 {
		t.Fatalf("generic net.Addr targetFromUDPAddr = (%+v, %v)", tgt, err)
	}
	if _, err := targetFromUDPAddr(nil); err == nil {
		t.Fatal("nil addr should fail")
	}
	if _, err := targetFromUDPAddr(&UDPAddr{Host: "", Port: 53}); err == nil {
		t.Fatal("empty host should fail")
	}

	// udpAddrFromTarget for IPv4, IPv6, and domain.
	if na := udpAddrFromTarget(mux.Target{AddrType: 0x01, Host: "1.1.1.1", Port: 53}); na.String() != "1.1.1.1:53" {
		t.Fatalf("udpAddrFromTarget IPv4 = %q", na.String())
	}
	if na := udpAddrFromTarget(mux.Target{AddrType: 0x04, Host: "2001:db8::1", Port: 53}); na.String() != "[2001:db8::1]:53" {
		t.Fatalf("udpAddrFromTarget IPv6 = %q", na.String())
	}
	if na := udpAddrFromTarget(mux.Target{AddrType: 0x03, Host: "example.com", Port: 53}); na.String() != "example.com:53" {
		t.Fatalf("udpAddrFromTarget domain = %q", na.String())
	}
}

func TestUDPConnEndToEndAndDeadlines(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		AcceptUDP: func(flow *mux.UDPFlow) {
			go func() {
				defer func() { _ = flow.Close() }()
				for {
					pkt, ok := flow.Recv(ctx)
					if !ok {
						return
					}
					tgt, terr := pkt.DecodeTarget()
					payload := append([]byte(nil), pkt.Payload()...)
					pkt.Release()
					if terr != nil {
						return
					}
					_ = flow.SendTo(tgt, payload)
				}
			}()
		},
		IdleTimeout: 30 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/udp-test",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, ln) }()
	defer func() { _ = h2Srv.Close() }()

	enc := base64.RawURLEncoding
	cli, err := NewClient(Config{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: enc.EncodeToString(pub),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "udp.example.invalid",
		Path:         "/udp-test",
		PoolSize:     1,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	pc, err := cli.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	if pc.LocalAddr() == nil {
		t.Fatal("LocalAddr is nil")
	}

	// WriteTo and ReadFrom round-trip.
	dst := &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}
	if n, werr := pc.WriteTo([]byte("ping-udp"), dst); werr != nil || n != 8 {
		t.Fatalf("WriteTo = (%d, %v)", n, werr)
	}
	buf := make([]byte, 256)
	if serr := pc.SetReadDeadline(time.Now().Add(3 * time.Second)); serr != nil {
		t.Fatal(serr)
	}
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ping-udp" || from.String() != "8.8.8.8:53" {
		t.Fatalf("ReadFrom = (%q, %v, %v)", string(buf[:n]), from, err)
	}

	// Expired read deadline returns os.ErrDeadlineExceeded.
	if serr := pc.SetReadDeadline(time.Now().Add(-time.Second)); serr != nil {
		t.Fatal(serr)
	}
	if _, _, rerr := pc.ReadFrom(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("expired ReadFrom err = %v, want ErrDeadlineExceeded", rerr)
	}

	// Expired write deadline returns os.ErrDeadlineExceeded.
	if serr := pc.SetDeadline(time.Now().Add(-time.Second)); serr != nil {
		t.Fatal(serr)
	}
	if _, werr := pc.WriteTo([]byte("x"), dst); !errors.Is(werr, os.ErrDeadlineExceeded) {
		t.Fatalf("expired WriteTo err = %v, want ErrDeadlineExceeded", werr)
	}

	// Close makes subsequent operations return net.ErrClosed.
	if cerr := pc.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if _, _, rerr := pc.ReadFrom(buf); !errors.Is(rerr, net.ErrClosed) {
		t.Fatalf("closed ReadFrom err = %v, want net.ErrClosed", rerr)
	}
	if _, werr := pc.WriteTo([]byte("x"), dst); !errors.Is(werr, net.ErrClosed) {
		t.Fatalf("closed WriteTo err = %v, want net.ErrClosed", werr)
	}
	if serr := pc.SetReadDeadline(time.Now()); !errors.Is(serr, net.ErrClosed) {
		t.Fatalf("closed SetReadDeadline err = %v, want net.ErrClosed", serr)
	}
	if serr := pc.SetWriteDeadline(time.Now()); !errors.Is(serr, net.ErrClosed) {
		t.Fatalf("closed SetWriteDeadline err = %v, want net.ErrClosed", serr)
	}

	// Exercise TCPConn methods (LocalAddr, RemoteAddr, deadlines, CloseWrite).
	tc, err := cli.DialTCP(ctx, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	if tc.LocalAddr() == nil || tc.RemoteAddr() == nil || tc.RemoteAddr().Network() != "tcp" {
		t.Fatalf("unexpected TCPConn addrs: local=%v remote=%v", tc.LocalAddr(), tc.RemoteAddr())
	}
	_ = tc.SetDeadline(time.Now().Add(time.Second))
	_ = tc.SetReadDeadline(time.Now().Add(time.Second))
	_ = tc.SetWriteDeadline(time.Now().Add(time.Second))
	if cw, ok := tc.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = tc.Close()

	// Exercise replaceSession directly on live session.
	cli.mu.Lock()
	curSess := cli.sess
	cli.mu.Unlock()
	if curSess != nil {
		cli.replaceSession(curSess)
		cli.mu.Lock()
		if cli.sess != nil {
			cli.mu.Unlock()
			t.Fatal("replaceSession did not clear current session")
		}
		cli.mu.Unlock()
	}
}

func TestDialAndStartSessionErrorPaths(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	enc := base64.RawURLEncoding

	cli, err := NewClient(Config{
		ServerAddr:   "127.0.0.1:1",
		ServerPubKey: enc.EncodeToString(priv.PublicKey().Bytes()),
		PSK:          enc.EncodeToString(psk[:]),
		SNI:          "unreachable.example.invalid",
		Path:         "/unreachable",
		PoolSize:     1,
		PlainHTTP2:   true,
		BaseDialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("dial refused in test")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, _, err := cli.dialAndStartSession(ctx); err == nil {
		t.Fatal("expected dialAndStartSession to fail on refused dial")
	}

	if IsPermanentError(nil) || IsPermanentError(errors.New("transient")) {
		t.Fatal("IsPermanentError false positive")
	}
	if !IsPermanentError(carrier.ErrPermanent) || !IsPermanentError(carrier.ErrAuthRejected) {
		t.Fatal("IsPermanentError should detect ErrPermanent and ErrAuthRejected")
	}
	ea := endpointAddr{network: "tcp", address: "example.com:443"}
	if ea.Network() != "tcp" || ea.String() != "example.com:443" {
		t.Fatalf("endpointAddr = (%q, %q)", ea.Network(), ea.String())
	}
}
