package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestProxyIPv4MappedAndTrailingDot(t *testing.T) {
	// M1: ::ffff:8.8.8.8 must be rejected everywhere (direct, wrapSafeCustomDial, UDP).
	if !isBlockedTargetAddr(netip.MustParseAddr("::ffff:8.8.8.8"), nil) {
		t.Fatal("isBlockedTargetAddr(::ffff:8.8.8.8) = false, want true")
	}
	if !isDisallowedTargetHost("::ffff:8.8.8.8", blockedTargets{}) {
		t.Fatal("isDisallowedTargetHost(::ffff:8.8.8.8) = false, want true")
	}
	dialCalled := false
	safeDial := wrapSafeCustomDial(func(_ context.Context, _, _ string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("should not be called")
	}, blockedTargets{})
	if _, err := safeDial(context.Background(), "tcp", "[::ffff:8.8.8.8]:80"); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("wrapSafeCustomDial([::ffff:8.8.8.8]:80) = %v, want ErrBlockedTarget", err)
	}
	if dialCalled {
		t.Fatal("wrapSafeCustomDial invoked customDial for ::ffff:8.8.8.8")
	}
	if _, err := resolveAndCheckUDPHost(context.Background(), "::ffff:8.8.8.8", true, true, false, nil); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("resolveAndCheckUDPHost(::ffff:8.8.8.8) = %v, want ErrBlockedTarget", err)
	}

	// L3: trailing dot on loopback IP literal must be rejected before DNS.
	if !isDisallowedTargetHost("127.0.0.1.", blockedTargets{}) {
		t.Fatal("isDisallowedTargetHost(127.0.0.1.) = false, want true")
	}
	if !isDisallowedTargetHost("::1.", blockedTargets{}) {
		t.Fatal("isDisallowedTargetHost(::1.) = false, want true")
	}
}

func TestSOCKS5DomainRejectsControlAndWhitespace(t *testing.T) {
	badDomains := []string{
		"evil.com\x00.ok",
		"evil.com\r\nX-Inject: 1",
		"evil com",
		"evil\tcom",
		"evil\x7f.com",
	}
	for _, dom := range badDomains {
		// TCP readSOCKS5Target
		var tcpBuf bytes.Buffer
		tcpBuf.WriteByte(byte(len(dom)))
		tcpBuf.WriteString(dom)
		tcpBuf.Write([]byte{0x00, 0x50}) // port 80
		if _, ok := readSOCKS5Target(bufio.NewReader(&tcpBuf), addrDomain); ok {
			t.Fatalf("readSOCKS5Target accepted invalid domain %q", dom)
		}

		// UDP ParseSOCKS5UDPHeader: RSV(2) + FRAG(1) + ATYP(1) + LEN(1) + DOM + PORT(2) + PAYLOAD
		var udpBuf bytes.Buffer
		udpBuf.Write([]byte{0x00, 0x00, 0x00, addrDomain, byte(len(dom))})
		udpBuf.WriteString(dom)
		udpBuf.Write([]byte{0x00, 0x35}) // port 53
		udpBuf.WriteString("hi")
		if _, _, ok := ParseSOCKS5UDPHeader(udpBuf.Bytes()); ok {
			t.Fatalf("ParseSOCKS5UDPHeader accepted invalid domain %q", dom)
		}
	}
}
