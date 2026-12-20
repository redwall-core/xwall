package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

const (
	// outboundDialTimeout bounds server-side target TCP dials.
	outboundDialTimeout = 10 * time.Second
	// udpResolveTimeout bounds server-side DNS resolution for domain UDP targets.
	udpResolveTimeout = 3 * time.Second
	// udpDNSCacheTTL bounds per-flow resolved IP caching for domain UDP targets.
	udpDNSCacheTTL = 30 * time.Second
	// udpDNSCacheMax caps per-flow DNS cache entries to bound memory.
	udpDNSCacheMax = 64
	// targetTCPKeepAlivePeriod is the standard keep-alive cadence on server-side
	// outbound connections to destination servers.
	targetTCPKeepAlivePeriod = 60 * time.Second
	// maxServerConcurrentUDPDNS caps parallel asynchronous DNS resolutions
	// across all active UDP flows on a server instance.
	maxServerConcurrentUDPDNS = 64
	// maxUDPDNSPerUser caps parallel asynchronous UDP DNS resolutions per user.
	maxUDPDNSPerUser = 16
	// maxServerConcurrentOutboundDials caps parallel in-flight TCP outbound
	// DialContext calls on a server instance so SYN_SENT floods cannot exhaust FDs.
	maxServerConcurrentOutboundDials = 256
	// maxOutboundDialsPerUser caps parallel in-flight TCP outbound dials per user.
	maxOutboundDialsPerUser = 32
	// maxPendingUDPDNSPerHost caps buffered burst packets waiting on one
	// in-flight asynchronous domain lookup so burst UDP starts are not dropped.
	maxPendingUDPDNSPerHost = 8
	// bridgeChunkSize aligns TCP proxy reads/writes to 2 x maxDataChunk (32734 B,
	// matching rxChunkSize) to halve peak bridge buffer RAM across 1024 streams.
	bridgeChunkSize = 2 * 16367
	// udpSockBufSize bounds per-flow kernel UDP socket buffers (256 KB).
	udpSockBufSize = 256 << 10
)

type userSemEntry struct {
	ch   chan struct{}
	refs int
}

type userSlotLimiter struct {
	mu      sync.Mutex
	limit   int
	counts  map[string]int
	entries map[string]*userSemEntry
}

func newUserSlotLimiter(limit int) *userSlotLimiter {
	return &userSlotLimiter{
		limit:   limit,
		counts:  make(map[string]int),
		entries: make(map[string]*userSemEntry),
	}
}

func (u *userSlotLimiter) acquire(ctx context.Context, user string) (func(), bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	if user == "" {
		user = "default"
	}
	u.mu.Lock()
	ent := u.entries[user]
	if ent == nil {
		ent = &userSemEntry{ch: make(chan struct{}, u.limit)}
		u.entries[user] = ent
	}
	ent.refs++
	u.mu.Unlock()

	select {
	case ent.ch <- struct{}{}:
	case <-ctx.Done():
		u.decRef(user, ent)
		return nil, false
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			<-ent.ch
			u.decRef(user, ent)
		})
	}, true
}

func (u *userSlotLimiter) decRef(user string, ent *userSemEntry) {
	u.mu.Lock()
	ent.refs--
	if ent.refs == 0 && u.entries[user] == ent {
		delete(u.entries, user)
	}
	u.mu.Unlock()
}

func (u *userSlotLimiter) tryAcquire(user string) bool {
	if user == "" {
		user = "default"
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.counts[user] >= u.limit {
		return false
	}
	u.counts[user]++
	return true
}

func (u *userSlotLimiter) release(user string) {
	if user == "" {
		user = "default"
	}
	u.mu.Lock()
	if cur := u.counts[user]; cur > 1 {
		u.counts[user] = cur - 1
	} else {
		delete(u.counts, user)
	}
	u.mu.Unlock()
}

// ErrBlockedTarget is returned when an outbound connection attempts to reach a
// loopback, private, link-local, metadata, or fallback address.
var ErrBlockedTarget = errors.New("xwall proxy: outbound target IP is blocked by SSRF policy")

var errNilCustomDialConn = errors.New("xwall proxy: custom dialer returned nil connection without error")

var blockedTargetPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "This" network (RFC 1122 / Linux loopback routing)
	netip.MustParsePrefix("100.64.0.0/10"),    // CGNAT (RFC 6598)
	netip.MustParsePrefix("168.63.129.16/32"), // Cloud platform virtual DNS/metadata VIP
	netip.MustParsePrefix("192.0.0.0/24"),     // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),     // TEST-NET-1 documentation (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),   // Deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),    // Benchmarking / TUN fake-IP (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"),  // TEST-NET-2 documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),   // TEST-NET-3 documentation (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),      // Reserved / broadcast (RFC 1112 / RFC 919)
	netip.MustParsePrefix("::/96"),            // IPv4-compatible IPv6 prefix (deprecated, RFC 4291)
	netip.MustParsePrefix("100::/64"),         // IPv6 Discard-Only (RFC 6666)
	netip.MustParsePrefix("100:0:0:1::/64"),   // Dummy IPv6 prefix (RFC 9780)
	netip.MustParsePrefix("3fff::/20"),        // IPv6 documentation prefix (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),        // SRv6 segment routing block (RFC 9602)
	netip.MustParsePrefix("64:ff9b::/96"),     // IPv6 NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),   // IPv6 NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("fec0::/10"),        // IPv6 deprecated site-local (RFC 3879)
	netip.MustParsePrefix("2001::/32"),        // IPv6 Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),      // IPv6 BMWG benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:db8::/32"),    // IPv6 documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),        // IPv6 6to4 tunneling (RFC 3056)
	netip.MustParsePrefix("::ffff:0:0:0/96"),  // IPv4-mapped / IPv4-translated prefix
}

type blockedTargets struct {
	addrs map[netip.Addr]struct{}
	host  string
}

// NewOutboundHandler returns the server-side mux stream acceptor with strict
// SSRF protection enabled (blocking loopback, private, link-local, metadata,
// and unspecified target IPs).
func NewOutboundHandler(ctx context.Context) func(s *mux.Stream) {
	return NewOutboundHandlerWithConfig(ctx, "", false)
}

// NewOutboundHandlerWithConfig returns the server-side mux stream acceptor.
// Unless allowPrivate is true, outbound dials to loopback, private,
// link-local, CGNAT, unspecified, and fallbackAddr hosts/IPs are rejected
// before connect(2) via net.Dialer.Control (preventing DNS-rebinding SSRF).
func NewOutboundHandlerWithConfig(ctx context.Context, fallbackAddr string, allowPrivate bool) func(s *mux.Stream) {
	return newOutboundHandler(ctx, fallbackAddr, allowPrivate, newUserSlotLimiter(maxOutboundDialsPerUser), nil)
}

// NewOutboundHandlerWithDialer returns the server-side mux stream acceptor
// using dial instead of the default net.Dialer for target connections while
// preserving the shared global and per-user in-flight dial queues. It is
// intended for embedding tests and controlled local network middleware; a nil
// dialer is equivalent to NewOutboundHandlerWithConfig.
func NewOutboundHandlerWithDialer(ctx context.Context, fallbackAddr string, allowPrivate bool, dial func(ctx context.Context, network, address string) (net.Conn, error)) func(s *mux.Stream) {
	return newOutboundHandler(ctx, fallbackAddr, allowPrivate, newUserSlotLimiter(maxOutboundDialsPerUser), dial)
}

type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

func newOutboundHandler(
	ctx context.Context,
	fallbackAddr string,
	allowPrivate bool,
	userDials *userSlotLimiter,
	customDial dialContextFunc,
) func(s *mux.Stream) {
	blocked := parseBlockedTargets(ctx, fallbackAddr)
	outboundDialSem := make(chan struct{}, maxServerConcurrentOutboundDials)
	if userDials == nil {
		userDials = newUserSlotLimiter(maxOutboundDialsPerUser)
	}
	return func(stream *mux.Stream) {
		if stream.Target.Port == 0 {
			stream.CloseWithReason(mux.CloseTarget)
			return
		}
		if !allowPrivate && isDisallowedTargetHost(stream.Target.Host, blocked) {
			stream.CloseWithReason(mux.CloseTarget)
			return
		}
		dialer := &net.Dialer{Timeout: outboundDialTimeout}
		dialer.SetMultipathTCP(false)
		if !allowPrivate {
			dialer.Control = func(_, address string, _ syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return ErrBlockedTarget
				}
				addr, err := netip.ParseAddr(host)
				if err != nil || isBlockedTargetAddr(addr, blocked.addrs) {
					return ErrBlockedTarget
				}
				return nil
			}
		}

		dialCtx, cancelDial := context.WithTimeout(stream.Context(), outboundDialTimeout)
		stopParent := context.AfterFunc(ctx, cancelDial)
		dialDone := make(chan struct{})
		go func() {
			select {
			case <-stream.ResetDone():
				cancelDial()
			case <-dialDone:
			}
		}()
		cleanupDialCtx := func() {
			close(dialDone)
			stopParent()
			cancelDial()
		}

		userName := stream.UserName()
		releaseUserDial, ok := userDials.acquire(dialCtx, userName)
		if !ok {
			cleanupDialCtx()
			stream.CloseWithReason(mux.CloseTarget)
			return
		}
		select {
		case outboundDialSem <- struct{}{}:
		case <-dialCtx.Done():
			releaseUserDial()
			cleanupDialCtx()
			stream.CloseWithReason(mux.CloseTarget)
			return
		}
		dialFn := customDial
		if dialFn == nil {
			dialFn = dialer.DialContext
		} else if !allowPrivate {
			dialFn = wrapSafeCustomDial(customDial, blocked)
		}
		targetConn, err := dialFn(dialCtx, "tcp", stream.Target.String())
		cleanupDialCtx()
		releaseUserDial()
		<-outboundDialSem
		if err != nil {
			stream.CloseWithReason(mux.CloseTarget)
			return
		}
		defer func() { _ = targetConn.Close() }()

		if tcp, ok := targetConn.(*net.TCPConn); ok {
			_ = applyTargetTCPKeepAlive(tcp)
		}

		stopBridgeParent := context.AfterFunc(ctx, func() { _ = targetConn.Close() })
		defer stopBridgeParent()

		bridgeStream(stream.Context(), targetConn, targetConn, stream)
	}
}

func wrapSafeCustomDial(customDial dialContextFunc, blocked blockedTargets) dialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrBlockedTarget
		}
		if isDisallowedTargetHost(host, blocked) {
			return nil, ErrBlockedTarget
		}
		var targetAddrs []string
		if ip, perr := netip.ParseAddr(host); perr == nil {
			if isBlockedTargetAddr(ip, blocked.addrs) {
				return nil, ErrBlockedTarget
			}
			targetAddrs = []string{address}
		} else {
			ips, lerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lerr != nil || len(ips) == 0 {
				return nil, ErrBlockedTarget
			}
			for _, ip := range ips {
				if isBlockedTargetAddr(ip, blocked.addrs) {
					return nil, ErrBlockedTarget
				}
			}
			targetAddrs = make([]string, 0, len(ips))
			for _, ip := range ips {
				targetAddrs = append(targetAddrs, net.JoinHostPort(ip.Unmap().String(), port))
			}
		}
		var conn net.Conn
		var lastErr error
		for _, targetAddr := range targetAddrs {
			c, derr := customDial(ctx, network, targetAddr)
			if derr == nil && c != nil {
				conn = c
				break
			}
			if c != nil {
				_ = c.Close()
			}
			if derr == nil {
				lastErr = errNilCustomDialConn
			} else {
				lastErr = derr
			}
		}
		if conn == nil {
			if lastErr == nil {
				lastErr = errNilCustomDialConn
			}
			return nil, lastErr
		}
		if conn.RemoteAddr() == nil {
			_ = conn.Close()
			return nil, ErrBlockedTarget
		}
		rhost, _, rerr := net.SplitHostPort(conn.RemoteAddr().String())
		if rerr != nil {
			_ = conn.Close()
			return nil, ErrBlockedTarget
		}
		rip, perr := netip.ParseAddr(rhost)
		if perr != nil || isBlockedTargetAddr(rip, blocked.addrs) {
			_ = conn.Close()
			return nil, ErrBlockedTarget
		}
		return conn, nil
	}
}

func parseBlockedTargets(ctx context.Context, addr string) blockedTargets {
	if addr == "" {
		return blockedTargets{}
	}
	if strings.Contains(addr, "://") {
		if u, uerr := url.Parse(addr); uerr == nil && u.Host != "" {
			addr = u.Host
		}
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(host)
	if err != nil && strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && strings.Contains(host, ":") {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return blockedTargets{}
	}
	if parsed, perr := netip.ParseAddr(host); perr == nil {
		return blockedTargets{
			addrs: map[netip.Addr]struct{}{parsed.Unmap(): {}},
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if a, ok := netip.AddrFromSlice(ip); ok {
			return blockedTargets{
				addrs: map[netip.Addr]struct{}{a.Unmap(): {}},
			}
		}
	}
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	bt := blockedTargets{host: norm}
	rctx, cancel := context.WithTimeout(ctx, udpResolveTimeout)
	resolved, rerr := net.DefaultResolver.LookupNetIP(rctx, "ip", norm)
	cancel()
	if rerr == nil && len(resolved) > 0 {
		bt.addrs = make(map[netip.Addr]struct{}, len(resolved))
		for _, a := range resolved {
			if u := a.Unmap(); u.IsValid() {
				bt.addrs[u] = struct{}{}
			}
		}
	}
	return bt
}

func isDisallowedTargetHost(host string, blocked blockedTargets) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if blocked.host != "" && lower == blocked.host {
		return true
	}
	if addr, err := netip.ParseAddr(lower); err == nil {
		return isBlockedTargetAddr(addr, blocked.addrs)
	}
	if ip := net.ParseIP(lower); ip != nil {
		return isBlockedTargetIP(ip, blocked.addrs)
	}
	return false
}

func isBlockedTargetIP(ip net.IP, extraBlocked map[netip.Addr]struct{}) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return isBlockedTargetAddr(addr, extraBlocked)
}

func isBlockedTargetAddr(addr netip.Addr, extraBlocked map[netip.Addr]struct{}) bool {
	if addr.Zone() != "" || addr.Is4In6() {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range blockedTargetPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	if _, blocked := extraBlocked[addr]; blocked {
		return true
	}
	return false
}

type udpDNSCacheEntry struct {
	addr      netip.Addr
	expiresAt time.Time
}

// NewUDPOutboundHandler returns the server-side mux FullCone UDP flow acceptor
// with strict SSRF protection enabled.
func NewUDPOutboundHandler(ctx context.Context) func(f *mux.UDPFlow) {
	return NewUDPOutboundHandlerWithConfig(ctx, "", false)
}

type pendingUDPPacket struct {
	pkt  mux.UDPPacket
	port uint16
}

// NewUDPOutboundHandlerWithConfig returns the server-side mux FullCone UDP
// flow acceptor. Each flow allocates one unconnected UDP socket (FullCone /
// Endpoint-Independent NAT) and enforces netip.Addr.Unmap() + SSRF filtering
// on both outbound targets (including all DNS A/AAAA results) and inbound
// remote replies unless allowPrivate is true.
func NewUDPOutboundHandlerWithConfig(ctx context.Context, fallbackAddr string, allowPrivate bool) func(f *mux.UDPFlow) {
	blocked := parseBlockedTargets(ctx, fallbackAddr)
	dnsSem := make(chan struct{}, maxServerConcurrentUDPDNS)
	userDNS := newUserSlotLimiter(maxUDPDNSPerUser)
	return func(flow *mux.UDPFlow) {
		udp4Conn, err4 := net.ListenUDP("udp4", nil)
		if err4 == nil {
			_ = udp4Conn.SetReadBuffer(udpSockBufSize)
			_ = udp4Conn.SetWriteBuffer(udpSockBufSize)
		} else {
			udp4Conn = nil
		}
		var udp6Mu sync.Mutex
		var udp6Conn *net.UDPConn
		var udp6Tried bool
		var udp6Closed bool
		hasV4 := udp4Conn != nil
		hasV6 := true
		if udp4Conn == nil {
			c6, err6 := net.ListenUDP("udp6", nil)
			if err6 != nil {
				flow.CloseWithReason(mux.UDPCloseError)
				return
			}
			_ = c6.SetReadBuffer(udpSockBufSize)
			_ = c6.SetWriteBuffer(udpSockBufSize)
			udp6Conn = c6
			udp6Tried = true
		}
		closeConns := func() {
			if udp4Conn != nil {
				_ = udp4Conn.Close()
			}
			udp6Mu.Lock()
			udp6Closed = true
			if udp6Conn != nil {
				_ = udp6Conn.Close()
			}
			udp6Mu.Unlock()
		}

		flowCtx, cancelFlow := context.WithCancel(ctx)
		defer cancelFlow()

		stopWatch := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
			case <-flow.Done():
			case <-stopWatch:
			}
			cancelFlow()
			closeConns()
		}()

		startReader := func(conn *net.UDPConn) {
			if conn == nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				readBuf := make([]byte, wire.MaxUDPPayload+1)
				for {
					n, raddr, rerr := conn.ReadFromUDPAddrPort(readBuf)
					if rerr != nil {
						if ctx.Err() != nil || flow.IsClosed() || errors.Is(rerr, net.ErrClosed) {
							return
						}
						if isUDPRecoverableErr(rerr) {
							continue
						}
						return
					}
					if n > wire.MaxUDPPayload || !raddr.IsValid() {
						continue
					}
					ip := raddr.Addr().Unmap()
					if !allowPrivate && isBlockedTargetAddr(ip, blocked.addrs) {
						continue
					}
					if serr := flow.SendFromAddrPort(ip, raddr.Port(), readBuf[:n]); serr != nil {
						return
					}
				}
			}()
		}
		startReader(udp4Conn)
		if udp6Conn != nil {
			startReader(udp6Conn)
		}

		ensureUDP6Conn := func() *net.UDPConn {
			udp6Mu.Lock()
			defer udp6Mu.Unlock()
			if udp6Closed {
				return nil
			}
			if udp6Conn != nil {
				return udp6Conn
			}
			if udp6Tried {
				return nil
			}
			udp6Tried = true
			c6, err6 := net.ListenUDP("udp6", nil)
			if err6 != nil {
				return nil
			}
			_ = c6.SetReadBuffer(udpSockBufSize)
			_ = c6.SetWriteBuffer(udpSockBufSize)
			udp6Conn = c6
			startReader(c6)
			return c6
		}

		var dnsMu sync.Mutex
		dnsCache := make(map[string]udpDNSCacheEntry)
		pendingDNS := make(map[string][]pendingUDPPacket)
		for {
			pkt, ok := flow.Recv(ctx)
			if !ok {
				break
			}
			dstAP, hostMiss, missPort, state := resolveUDPPacketFast(pkt.AddrPrefix(), allowPrivate, blocked, &dnsMu, dnsCache)
			switch state {
			case udpDestReady:
				var c6 *net.UDPConn
				if !dstAP.Addr().Unmap().Is4() {
					c6 = ensureUDP6Conn()
				}
				if werr := writeUDPByFamily(udp4Conn, c6, pkt.Payload(), dstAP); werr != nil && errors.Is(werr, net.ErrClosed) {
					pkt.Release()
					goto done
				}
				pkt.Release()
			case udpDestDNSMiss:
				dnsMu.Lock()
				if queued, inFlight := pendingDNS[hostMiss]; inFlight {
					if len(queued) < maxPendingUDPDNSPerHost {
						pendingDNS[hostMiss] = append(queued, pendingUDPPacket{pkt: pkt, port: missPort})
						dnsMu.Unlock()
					} else {
						dnsMu.Unlock()
						pkt.Release()
					}
					continue
				}
				select {
				case dnsSem <- struct{}{}:
					userName := flow.UserName()
					if !userDNS.tryAcquire(userName) {
						<-dnsSem
						dnsMu.Unlock()
						pkt.Release()
						continue
					}
					pendingDNS[hostMiss] = []pendingUDPPacket{{pkt: pkt, port: missPort}}
					dnsMu.Unlock()
					wg.Add(1)
					go func(h, uname string) {
						defer wg.Done()
						defer func() {
							userDNS.release(uname)
							<-dnsSem
						}()

						resolved, rerr := resolveAndCheckUDPHost(flowCtx, h, hasV4, hasV6, allowPrivate, blocked.addrs)

						dnsMu.Lock()
						waiters := pendingDNS[h]
						delete(pendingDNS, h)
						if rerr == nil && resolved.IsValid() && (allowPrivate || !isBlockedTargetAddr(resolved, blocked.addrs)) {
							if len(dnsCache) >= udpDNSCacheMax {
								clear(dnsCache)
							}
							dnsCache[h] = udpDNSCacheEntry{
								addr:      resolved,
								expiresAt: time.Now().Add(udpDNSCacheTTL),
							}
							dnsMu.Unlock()
							var c6 *net.UDPConn
							if !resolved.Unmap().Is4() {
								c6 = ensureUDP6Conn()
							}
							for i := range waiters {
								if flowCtx.Err() == nil {
									_ = writeUDPByFamily(udp4Conn, c6, waiters[i].pkt.Payload(), netip.AddrPortFrom(resolved, waiters[i].port))
								}
								waiters[i].pkt.Release()
							}
							return
						}
						dnsMu.Unlock()
						for i := range waiters {
							waiters[i].pkt.Release()
						}
					}(hostMiss, userName)
				default:
					dnsMu.Unlock()
					pkt.Release()
				}
			case udpDestInvalid:
				// Malformed or SSRF-rejected destinations are terminal policy
				// failures for the flow, not silent packet loss. Closing with
				// UDPCloseError gives the client an explicit error signal instead
				// of making applications wait for a NAT timeout.
				pkt.Release()
				flow.CloseWithReason(mux.UDPCloseError)
			default:
				pkt.Release()
			}
		}

	done:
		close(stopWatch)
		cancelFlow()
		closeConns()
		wg.Wait()
		dnsMu.Lock()
		for h, waiters := range pendingDNS {
			for i := range waiters {
				waiters[i].pkt.Release()
			}
			delete(pendingDNS, h)
		}
		dnsMu.Unlock()
		_ = flow.Close()
	}
}

func writeUDPByFamily(udp4Conn, udp6Conn *net.UDPConn, payload []byte, dst netip.AddrPort) error {
	addr := dst.Addr().Unmap()
	var conn *net.UDPConn
	if addr.Is4() {
		conn = udp4Conn
	} else {
		conn = udp6Conn
	}
	if conn == nil {
		return nil
	}
	_, err := conn.WriteToUDPAddrPort(payload, netip.AddrPortFrom(addr, dst.Port()))
	return err
}

type udpDestState uint8

const (
	udpDestInvalid udpDestState = iota
	udpDestReady
	udpDestDNSMiss
)

func resolveUDPPacketFast(
	ap []byte,
	allowPrivate bool,
	blocked blockedTargets,
	dnsMu *sync.Mutex,
	cache map[string]udpDNSCacheEntry,
) (netip.AddrPort, string, uint16, udpDestState) {
	if len(ap) < 5 {
		return netip.AddrPort{}, "", 0, udpDestInvalid
	}
	var dstAddr netip.Addr
	var port uint16

	switch ap[0] {
	case 0x01:
		if len(ap) != 7 {
			return netip.AddrPort{}, "", 0, udpDestInvalid
		}
		var a4 [4]byte
		copy(a4[:], ap[1:5])
		dstAddr = netip.AddrFrom4(a4).Unmap()
		port = uint16(ap[5])<<8 | uint16(ap[6])
	case 0x04:
		if len(ap) != 19 {
			return netip.AddrPort{}, "", 0, udpDestInvalid
		}
		var a16 [16]byte
		copy(a16[:], ap[1:17])
		rawAddr := netip.AddrFrom16(a16)
		if rawAddr.Is4In6() {
			return netip.AddrPort{}, "", 0, udpDestInvalid
		}
		dstAddr = rawAddr
		port = uint16(ap[17])<<8 | uint16(ap[18])
	case 0x03:
		dlen := int(ap[1])
		if dlen < 1 || len(ap) != 2+dlen+2 {
			return netip.AddrPort{}, "", 0, udpDestInvalid
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(string(ap[2:2+dlen])), "."))
		port = uint16(ap[2+dlen])<<8 | uint16(ap[2+dlen+1])
		if port == 0 || host == "" {
			return netip.AddrPort{}, "", 0, udpDestInvalid
		}
		if !allowPrivate && isDisallowedTargetHost(host, blocked) {
			return netip.AddrPort{}, "", 0, udpDestInvalid
		}
		if literal, err := netip.ParseAddr(host); err == nil {
			if literal.Is4In6() {
				return netip.AddrPort{}, "", 0, udpDestInvalid
			}
			dstAddr = literal
		} else {
			now := time.Now()
			dnsMu.Lock()
			ent, ok := cache[host]
			dnsMu.Unlock()
			if ok && now.Before(ent.expiresAt) {
				dstAddr = ent.addr
			} else {
				return netip.AddrPort{}, host, port, udpDestDNSMiss
			}
		}
	default:
		return netip.AddrPort{}, "", 0, udpDestInvalid
	}

	if port == 0 || !dstAddr.IsValid() {
		return netip.AddrPort{}, "", 0, udpDestInvalid
	}
	if !allowPrivate && isBlockedTargetAddr(dstAddr, blocked.addrs) {
		return netip.AddrPort{}, "", 0, udpDestInvalid
	}
	return netip.AddrPortFrom(dstAddr, port), "", 0, udpDestReady
}

func resolveAndCheckUDPHost(ctx context.Context, host string, hasV4, hasV6, allowPrivate bool, blockedAddrs map[netip.Addr]struct{}) (netip.Addr, error) {
	if lit, perr := netip.ParseAddr(strings.TrimSuffix(strings.TrimSpace(host), ".")); perr == nil {
		if !allowPrivate && isBlockedTargetAddr(lit, blockedAddrs) {
			return netip.Addr{}, ErrBlockedTarget
		}
		u := lit.Unmap()
		if u.Is4() && hasV4 {
			return u, nil
		}
		if u.Is6() && hasV6 {
			return u, nil
		}
		return netip.Addr{}, ErrBlockedTarget
	}
	rctx, cancel := context.WithTimeout(ctx, udpResolveTimeout)
	defer cancel()
	network := "ip"
	if hasV4 && !hasV6 {
		network = "ip4"
	} else if !hasV4 && hasV6 {
		network = "ip6"
	}
	addrs, err := net.DefaultResolver.LookupNetIP(rctx, network, host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, ErrBlockedTarget
	}
	var chosenV4, chosenV6 netip.Addr
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if !allowPrivate && isBlockedTargetAddr(a, blockedAddrs) {
			return netip.Addr{}, ErrBlockedTarget
		}
		u := a.Unmap()
		if u.Is4() {
			if hasV4 && !chosenV4.IsValid() {
				chosenV4 = u
			}
		} else if hasV6 && !chosenV6.IsValid() {
			chosenV6 = u
		}
	}
	if chosenV4.IsValid() {
		return chosenV4, nil
	}
	if chosenV6.IsValid() {
		return chosenV6, nil
	}
	return netip.Addr{}, ErrBlockedTarget
}

const (
	wsaEMSGSIZE     syscall.Errno = 10040
	wsaENETUNREACH  syscall.Errno = 10051
	wsaECONNRESET   syscall.Errno = 10054
	wsaECONNREFUSED syscall.Errno = 10061
	wsaEHOSTUNREACH syscall.Errno = 10065
)

func isUDPRecoverableErr(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, wsaEMSGSIZE) ||
		errors.Is(err, wsaECONNRESET) ||
		errors.Is(err, wsaECONNREFUSED) ||
		errors.Is(err, wsaENETUNREACH) ||
		errors.Is(err, wsaEHOSTUNREACH)
}

// NewLinkDialer returns a mux.LinkDialer that establishes one carrier Link via
// tr for the requested role and runs the v2 E2E post-quantum handshake over it.
func NewLinkDialer(
	tr carrier.Transport,
	serverPub []byte,
	psk []byte,
	sessionID [crypto.SessionIDLen]byte,
	mode crypto.CarrierMode,
	cipherSuite uint16,
) mux.LinkDialer {
	pubCopy := append([]byte(nil), serverPub...)
	pskCopy := append([]byte(nil), psk...)
	return func(ctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
		if tr == nil {
			return nil, nil, nil, 0, errors.New("xwall proxy: carrier transport is nil")
		}
		link, err := tr.DialLink(ctx, role)
		if err != nil {
			return nil, nil, nil, 0, fmt.Errorf("dial link: %w", err)
		}
		sealer, opener, rtt, err := crypto.ClientHandshakeLink(ctx, link, pubCopy, pskCopy, sessionID, mode, cipherSuite)
		if err != nil {
			_ = link.Close()
			return nil, nil, nil, 0, err
		}
		return link, sealer, opener, rtt, nil
	}
}

var bridgeBufPool = sync.Pool{
	New: func() any { return new([bridgeChunkSize]byte) },
}

// bridgeStream pumps bytes bidirectionally between a TCP connection (reading
// from r, writing/half-closing on conn) and a mux.Stream until both directions
// terminate, ctx is cancelled, or the owning mux.Session closes.
func bridgeStream(ctx context.Context, r io.Reader, conn net.Conn, stream *mux.Stream) {
	pumpDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
			stream.CloseWithReason(mux.CloseReset)
		case <-stream.SessionDone():
			_ = conn.Close()
		case <-pumpDone:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// TCP -> mux.Stream
	go func() {
		defer wg.Done()
		pooled := bridgeBufPool.Get().(*[bridgeChunkSize]byte)
		defer bridgeBufPool.Put(pooled)
		buf := pooled[:]
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if _, werr := stream.Write(buf[:n]); werr != nil {
					_ = conn.Close()
					break
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = stream.Close()
				} else {
					stream.CloseWithReason(mux.CloseReset)
				}
				break
			}
		}
	}()

	// mux.Stream -> TCP
	go func() {
		defer wg.Done()
		pooled := bridgeBufPool.Get().(*[bridgeChunkSize]byte)
		defer bridgeBufPool.Put(pooled)
		buf := pooled[:]
		for {
			n, err := stream.Read(buf)
			if n > 0 {
				if werr := writeFull(conn, buf[:n]); werr != nil {
					stream.CloseWithReason(mux.CloseReset)
					_ = conn.Close()
					break
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					closeWrite(conn)
				} else {
					_ = conn.Close()
				}
				break
			}
		}
	}()

	wg.Wait()
	close(pumpDone)
	_ = conn.Close()
	_ = stream.Close()
}

// applyTargetTCPKeepAlive enforces TCP_NODELAY and standard 60-second OS
// TCP keep-alive on server-side outbound connections to target destinations.
func applyTargetTCPKeepAlive(tcp *net.TCPConn) error {
	if err := tcp.SetNoDelay(true); err != nil {
		return fmt.Errorf("set nodelay: %w", err)
	}
	if err := tcp.SetKeepAlive(true); err != nil {
		return fmt.Errorf("set keepalive: %w", err)
	}
	if err := tcp.SetKeepAlivePeriod(targetTCPKeepAlivePeriod); err != nil {
		return fmt.Errorf("set keepalive period: %w", err)
	}
	return nil
}

// closeWrite propagates a TCP half-close when supported so the peer observes
// EOF while still being able to send remaining response data.
func closeWrite(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
		return
	}
	_ = conn.Close()
}

// writeFull writes all of b, looping over short writes.
func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
