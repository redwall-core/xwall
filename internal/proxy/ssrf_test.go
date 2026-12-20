package proxy

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestSSRFExpandedIANARangesAndDNSRebinding(t *testing.T) {
	blockedAddrs := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"0.0.0.1",
		"100.64.0.1",
		"168.63.129.16",
		"192.0.0.1",
		"192.0.2.10",
		"192.88.99.1",
		"198.18.0.1",
		"198.51.100.20",
		"203.0.113.30",
		"240.0.0.1",
		"100::1",
		"64:ff9b::1",
		"64:ff9b:1::1",
		"fec0::1",
		"2001::1",
		"2001:2::1",
		"2001:db8::1",
		"2002::1",
		"::2",
		"3fff:0abc::1",
		"5f00::1",
		"100:0:0:1::1",
		"::ffff:127.0.0.1",
		"::ffff:192.0.2.1",
		"::ffff:0:127.0.0.1",
		"fe80::1%eth0",
	}
	for _, raw := range blockedAddrs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if !isBlockedTargetAddr(addr, nil) {
			t.Fatalf("isBlockedTargetAddr(%q) = false, want true", raw)
		}
	}

	allowedAddrs := []string{
		"8.8.8.8",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	if !isBlockedTargetAddr(netip.MustParseAddr("::ffff:8.8.8.8"), nil) {
		t.Fatal("isBlockedTargetAddr(\"::ffff:8.8.8.8\") = false, want true")
	}
	for _, raw := range allowedAddrs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if isBlockedTargetAddr(addr, nil) {
			t.Fatalf("isBlockedTargetAddr(%q) = true, want false", raw)
		}
	}

	// Verify UDP address prefix resolution blocks expanded ranges and normalizes
	// domain casing and trailing dots inside the cache.
	var dnsMu sync.Mutex
	cache := map[string]udpDNSCacheEntry{
		"ok.example": {
			addr:      netip.MustParseAddr("1.1.1.1"),
			expiresAt: time.Now().Add(time.Minute),
		},
	}
	ap := make([]byte, 0, 20)
	ap = append(ap, 0x03, byte(len("OK.Example.")))
	ap = append(ap, []byte("OK.Example.")...)
	ap = append(ap, 0x00, 0x35)
	dst, _, _, state := resolveUDPPacketFast(ap, false, blockedTargets{}, &dnsMu, cache)
	if state != udpDestReady || dst.Addr() != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("normalized cache lookup failed: state=%v dst=%v", state, dst)
	}

	// Blocked IP literal masquerading as domain name must return udpDestInvalid.
	for _, host := range []string{"192.0.2.5", "168.63.129.16", "2001:db8::5", "localhost", "sub.localhost."} {
		badAP := make([]byte, 0, 2+len(host)+2)
		badAP = append(badAP, 0x03, byte(len(host)))
		badAP = append(badAP, []byte(host)...)
		badAP = append(badAP, 0x01, 0xbb)
		if _, _, _, st := resolveUDPPacketFast(badAP, false, blockedTargets{}, &dnsMu, cache); st != udpDestInvalid {
			t.Fatalf("resolveUDPPacketFast(%q) = %v, want udpDestInvalid", host, st)
		}
	}

	// Verify TCP Control check rejects expanded SSRF IP post-resolution (DNS rebinding simulation).
	d := &net.Dialer{Timeout: time.Second}
	blockedExtra := map[netip.Addr]struct{}{netip.MustParseAddr("136.0.0.1"): {}}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(address)
		addr, err := netip.ParseAddr(host)
		if err != nil || isBlockedTargetAddr(addr, blockedExtra) {
			return ErrBlockedTarget
		}
		return nil
	}
	for _, rebind := range []string{"127.0.0.1:80", "192.0.2.1:80", "168.63.129.16:80", "198.51.100.1:80", "203.0.113.1:80", "[2001:db8::1]:80", "136.0.0.1:80"} {
		if _, err := d.Dial("tcp", rebind); err == nil {
			t.Fatalf("expected SSRF Control rejection for %s", rebind)
		}
	}

	// Also test outbound handler E2E rejects SSRF IP over mux with allowPrivate=false.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srvAddr, pubB64, psks, stopSrv := startTestMuxServer(ctx, t, []string{"ssrf"}, NewOutboundHandlerWithConfig(ctx, "", false))
	defer stopSrv()
	sess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["ssrf"])
	defer func() { _ = sess.Close() }()

	for _, target := range []mux.Target{
		{AddrType: 0x01, Host: "192.0.2.1", Port: 80},
		{AddrType: 0x01, Host: "168.63.129.16", Port: 80},
		{AddrType: 0x04, Host: "2001:db8::1", Port: 80},
		{AddrType: 0x03, Host: "LocalHost.", Port: 80},
	} {
		st, err := sess.OpenStream(target, nil)
		if err != nil {
			t.Fatalf("OpenStream(%v): %v", target, err)
		}
		buf := make([]byte, 16)
		_, rerr := st.Read(buf)
		_ = st.Close()
		if rerr == nil {
			t.Fatalf("expected SSRF stream closure for %v", target)
		}
	}
}

func TestSSRFBlocksDecoyHostAndCustomDialer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Test domain fallback/decoy host blocking AND customDial SSRF enforcement.
	var customCalls atomic.Int32
	accept := NewOutboundHandlerWithDialer(ctx, "decoy-internal.example.invalid:8443", false, func(dctx context.Context, network, address string) (net.Conn, error) {
		customCalls.Add(1)
		return (&net.Dialer{}).DialContext(dctx, network, address)
	})

	srvAddr, pubB64, psks, stopSrv := startTestMuxServer(ctx, t, []string{"ssrf"}, accept)
	defer stopSrv()
	sess := dialTestMuxUser(ctx, t, srvAddr, pubB64, psks["ssrf"])
	defer func() { _ = sess.Close() }()

	for _, target := range []mux.Target{
		{AddrType: 0x03, Host: "decoy-internal.example.invalid", Port: 443},
		{AddrType: 0x01, Host: "127.0.0.1", Port: 8080},
		{AddrType: 0x03, Host: "localhost", Port: 80},
		{AddrType: 0x01, Host: "169.254.169.254", Port: 80},
	} {
		st, oerr := sess.OpenStream(target, nil)
		if oerr != nil {
			continue
		}
		buf := make([]byte, 16)
		_, rerr := st.Read(buf)
		_ = st.Close()
		if rerr == nil {
			t.Fatalf("expected SSRF rejection for target %v", target)
		}
	}
	if customCalls.Load() != 0 {
		t.Fatalf("customDial invoked %d times for SSRF-blocked targets, want 0", customCalls.Load())
	}

	// Verify wrapSafeCustomDial rejects a custom dialer returning a loopback RemoteAddr.
	safeDial := wrapSafeCustomDial(func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, _ := net.Pipe()
		return &fakeRemoteConn{Conn: c1, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}}, nil
	}, blockedTargets{})
	if _, derr := safeDial(ctx, "tcp", "93.184.216.34:80"); derr == nil {
		t.Fatal("expected wrapSafeCustomDial to reject connection whose RemoteAddr is loopback")
	}
}

type fakeRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (f *fakeRemoteConn) RemoteAddr() net.Addr { return f.remote }

func TestParseBlockedTargetsPortlessBracketedIPv6(t *testing.T) {
	blocked := parseBlockedTargets(context.Background(), "[2606:4700:4700::1111]")
	if !isDisallowedTargetHost("2606:4700:4700::1111", blocked) {
		t.Fatal("portless bracketed IPv6 fallback address was not normalized into the SSRF blocklist")
	}
}

func TestWrapSafeCustomDialRejectsNilConnNilError(t *testing.T) {
	safeDial := wrapSafeCustomDial(func(context.Context, string, string) (net.Conn, error) {
		return nil, nil
	}, blockedTargets{})
	conn, err := safeDial(context.Background(), "tcp", "93.184.216.34:80")
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("custom dialer returning (nil, nil) was propagated as a successful dial")
	}
	if conn != nil {
		_ = conn.Close()
		t.Fatal("safe dial returned a connection together with an error")
	}
}

func TestResolveUDPPacketFastRejectsIPv4MappedIPv6(t *testing.T) {
	var dnsMu sync.Mutex
	cache := make(map[string]udpDNSCacheEntry)

	// ATYP 0x04 with ::ffff:93.184.216.34:443
	v6Mapped := make([]byte, 19)
	v6Mapped[0] = 0x04
	v6Mapped[11] = 0xff
	v6Mapped[12] = 0xff
	v6Mapped[13] = 93
	v6Mapped[14] = 184
	v6Mapped[15] = 216
	v6Mapped[16] = 34
	v6Mapped[17] = 0x01
	v6Mapped[18] = 0xbb

	for _, allowPrivate := range []bool{false, true} {
		if _, _, _, state := resolveUDPPacketFast(v6Mapped, allowPrivate, blockedTargets{}, &dnsMu, cache); state != udpDestInvalid {
			t.Fatalf("ATYP 0x04 ::ffff:93.184.216.34 (allowPrivate=%v) state = %v, want udpDestInvalid", allowPrivate, state)
		}
	}

	// ATYP 0x03 with literal "::ffff:93.184.216.34"
	host := "::ffff:93.184.216.34"
	domMapped := make([]byte, 2+len(host)+2)
	domMapped[0] = 0x03
	domMapped[1] = byte(len(host))
	copy(domMapped[2:], host)
	domMapped[2+len(host)] = 0x01
	domMapped[2+len(host)+1] = 0xbb

	for _, allowPrivate := range []bool{false, true} {
		if _, _, _, state := resolveUDPPacketFast(domMapped, allowPrivate, blockedTargets{}, &dnsMu, cache); state != udpDestInvalid {
			t.Fatalf("ATYP 0x03 ::ffff:93.184.216.34 (allowPrivate=%v) state = %v, want udpDestInvalid", allowPrivate, state)
		}
	}
}
