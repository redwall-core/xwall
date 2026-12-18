package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/mux"
)

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

var _ net.Error = timeoutNetErr{}

func TestUserSlotLimiterAcquireAndRelease(t *testing.T) {
	lim := newUserSlotLimiter(2)

	if !lim.tryAcquire("alice") {
		t.Fatal("1st acquire for alice failed")
	}
	if !lim.tryAcquire("alice") {
		t.Fatal("2nd acquire for alice failed")
	}
	if lim.tryAcquire("alice") {
		t.Fatal("3rd acquire for alice should be rejected")
	}
	// Empty username maps to "default".
	if !lim.tryAcquire("") || !lim.tryAcquire("default") {
		t.Fatal("empty/default acquire failed")
	}
	if lim.tryAcquire("") {
		t.Fatal("3rd default acquire should be rejected")
	}

	lim.release("alice")
	if !lim.tryAcquire("alice") {
		t.Fatal("acquire after release should succeed")
	}
	lim.release("alice")
	lim.release("alice")
	lim.release("alice") // extra release is a safe no-op
	lim.release("")
	lim.release("default")
}

func TestResolveAndCheckUDPHostSSRF(t *testing.T) {
	ctx := context.Background()

	blockedCases := []struct {
		name string
		host string
	}{
		{name: "loopback_v4", host: "127.0.0.1"},
		{name: "loopback_v6", host: "::1"},
		{name: "rfc1918_10", host: "10.0.0.1"},
		{name: "rfc1918_172", host: "172.16.5.4"},
		{name: "rfc1918_192", host: "192.168.1.1"},
		{name: "link_local", host: "169.254.1.1"},
		{name: "cloud_metadata", host: "169.254.169.254"},
		{name: "ipv4_mapped_loopback", host: "::ffff:127.0.0.1"},
		{name: "ipv4_mapped_metadata", host: "::ffff:169.254.169.254"},
		{name: "ipv4_mapped_rfc1918", host: "::ffff:10.1.2.3"},
	}
	for _, tc := range blockedCases {
		t.Run("block_"+tc.name, func(t *testing.T) {
			if addr, err := resolveAndCheckUDPHost(ctx, tc.host, true, true, false, nil); err == nil {
				t.Fatalf("resolveAndCheckUDPHost(%q) allowed %v, want SSRF block", tc.host, addr)
			}
		})
	}

	// Explicit blockedAddrs map blocks even a public IP when allowPrivate=false.
	blocked := map[netip.Addr]struct{}{netip.MustParseAddr("1.1.1.1"): {}}
	if _, err := resolveAndCheckUDPHost(ctx, "1.1.1.1", true, true, false, blocked); err == nil {
		t.Fatal("explicitly blocked public IP should be rejected")
	}

	// Public IPv4 succeeds when not blocked.
	got, err := resolveAndCheckUDPHost(ctx, "1.1.1.1", true, false, false, nil)
	if err != nil || got != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("resolveAndCheckUDPHost(1.1.1.1) = (%v, %v)", got, err)
	}

	// Public IPv6 succeeds when hasV6=true.
	got6, err := resolveAndCheckUDPHost(ctx, "2606:4700:4700::1111", false, true, false, nil)
	if err != nil || got6 != netip.MustParseAddr("2606:4700:4700::1111") {
		t.Fatalf("resolveAndCheckUDPHost(v6) = (%v, %v)", got6, err)
	}

	// Private loopback succeeds when allowPrivate=true.
	gotPriv, err := resolveAndCheckUDPHost(ctx, "127.0.0.1", true, true, true, nil)
	if err != nil || gotPriv != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("resolveAndCheckUDPHost(127.0.0.1, allowPrivate=true) = (%v, %v)", gotPriv, err)
	}
}

func TestIsUDPRecoverableErr(t *testing.T) {
	recoverable := []error{
		timeoutNetErr{},
		syscall.EMSGSIZE,
		syscall.ECONNRESET,
		syscall.ECONNREFUSED,
		syscall.ENETUNREACH,
		syscall.EHOSTUNREACH,
	}
	for _, err := range recoverable {
		if !isUDPRecoverableErr(err) {
			t.Fatalf("expected %v to be recoverable", err)
		}
	}
	if isUDPRecoverableErr(errors.New("fatal non-network error")) {
		t.Fatal("plain error should not be recoverable")
	}
}

func TestHTTPConnectAndListenAndServeLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Exercise ListenAndServeProvider with clean shutdown on context cancel.
	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServeProvider(ctx, "127.0.0.1:0", func(_ context.Context, _ *mux.Session) (*mux.Session, error) {
			return nil, errors.New("no session")
		})
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("ListenAndServeProvider shutdown error: %v", err)
	}

	// Exercise HTTP CONNECT request parsing error paths through ServeProvider.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ln, err := (&net.ListenConfig{}).Listen(ctx2, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = ServeProvider(ctx2, ln, func(_ context.Context, _ *mux.Session) (*mux.Session, error) {
			return nil, errors.New("session unavailable")
		})
	}()

	dialer := &net.Dialer{Timeout: 2 * time.Second}

	// 1. Non-CONNECT HTTP method returns 405 Method Not Allowed.
	c1, err := dialer.DialContext(ctx2, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c1, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	line1, _ := bufio.NewReader(c1).ReadString('\n')
	_ = c1.Close()
	if !strings.Contains(line1, "405") {
		t.Fatalf("GET response = %q, want 405", line1)
	}

	// 2. CONNECT with malformed authority returns 400 Bad Request.
	c2, err := dialer.DialContext(ctx2, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c2, "CONNECT badhost-no-port HTTP/1.1\r\nHost: badhost\r\n\r\n")
	line2, _ := bufio.NewReader(c2).ReadString('\n')
	_ = c2.Close()
	if !strings.Contains(line2, "400") {
		t.Fatalf("malformed CONNECT response = %q, want 400", line2)
	}

	// 3. Valid CONNECT when session provider fails returns 502 Bad Gateway.
	c3, err := dialer.DialContext(ctx2, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c3, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	line3, _ := bufio.NewReader(c3).ReadString('\n')
	_ = c3.Close()
	if !strings.Contains(line3, "502") {
		t.Fatalf("CONNECT session failure response = %q, want 502", line3)
	}
	if !isBlockedTargetIP(net.ParseIP("127.0.0.1"), nil) || !isBlockedTargetIP(net.ParseIP("10.0.0.1"), nil) || isBlockedTargetIP(net.ParseIP("1.1.1.1"), nil) {
		t.Fatal("isBlockedTargetIP mismatch")
	}
	if NewOutboundHandler(context.Background()) == nil {
		t.Fatal("NewOutboundHandler returned nil")
	}
	if NewUDPOutboundHandler(context.Background()) == nil {
		t.Fatal("NewUDPOutboundHandler returned nil")
	}
	if err := ListenAndServe(ctx2, "127.0.0.1:99999", nil); err == nil {
		t.Fatal("ListenAndServe invalid port should fail")
	}
}
