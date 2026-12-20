package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

const (
	// localHandshakeTimeout bounds local SOCKS5 / HTTP CONNECT negotiation.
	localHandshakeTimeout = 5 * time.Second
	// maxHTTPConnectHeaderBytes bounds HTTP CONNECT request header blocks to
	// prevent unbounded memory allocation before entering tunnel framing.
	maxHTTPConnectHeaderBytes = 16384

	socks5Version         = 0x05
	socks5AuthNone        = 0x00
	socks5AuthNoAccept    = 0xFF
	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5RepSuccess          = 0x00
	socks5RepGeneralFailure   = 0x01
	socks5RepCmdNotSupported  = 0x07
	socks5RepAddrNotSupported = 0x08

	addrIPv4   = 0x01
	addrDomain = 0x03
	addrIPv6   = 0x04
)

// SessionProvider returns an active client mux.Session for inbound proxy
// requests. When prev is non-nil, the caller observed mux.ErrSessionClosed on
// prev and requests a freshly established replacement session (for example,
// after an admin kick closed the previous SessionID).
type SessionProvider func(ctx context.Context, prev *mux.Session) (*mux.Session, error)

// ListenAndServe binds a local TCP listener on listenAddr and serves both
// SOCKS5 (RFC 1928, No-Auth CONNECT) and HTTP CONNECT requests over sess until
// ctx is cancelled.
func ListenAndServe(ctx context.Context, listenAddr string, sess *mux.Session) error {
	return ListenAndServeProvider(ctx, listenAddr, staticSessionProvider(sess))
}

// ListenAndServeProvider binds a local TCP listener on listenAddr and serves
// SOCKS5 and HTTP CONNECT requests using getSess to obtain or refresh the
// underlying mux.Session.
func ListenAndServeProvider(ctx context.Context, listenAddr string, getSess SessionProvider) error {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("xwall proxy: listen %s: %w", listenAddr, err)
	}
	return ServeProvider(ctx, ln, getSess)
}

func staticSessionProvider(sess *mux.Session) SessionProvider {
	return func(_ context.Context, prev *mux.Session) (*mux.Session, error) {
		if prev != nil || sess == nil {
			return nil, mux.ErrSessionClosed
		}
		return sess, nil
	}
}

// Serve accepts local TCP connections from ln and proxies SOCKS5 and HTTP
// CONNECT tunnels over sess until ctx is cancelled or ln fails. All active
// connection goroutines drain before Serve returns.
func Serve(ctx context.Context, ln net.Listener, sess *mux.Session) error {
	return ServeProvider(ctx, ln, staticSessionProvider(sess))
}

// ServeProvider accepts local TCP connections from ln and proxies SOCKS5 and
// HTTP CONNECT tunnels using getSess until ctx is cancelled or ln fails.
func ServeProvider(ctx context.Context, ln net.Listener, getSess SessionProvider) error {
	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	var tempDelay time.Duration
	for {
		conn, ok := acceptWithBackoff(ctx, ln, &tempDelay)
		if !ok {
			break
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			handleLocalConn(ctx, c, getSess)
		}(conn)
	}

	close(stopDone)
	wg.Wait()
	return nil
}

func acceptWithBackoff(ctx context.Context, ln net.Listener, tempDelay *time.Duration) (net.Conn, bool) {
	for {
		conn, err := ln.Accept()
		if err == nil {
			*tempDelay = 0
			return conn, true
		}
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return nil, false
		}
		if *tempDelay == 0 {
			*tempDelay = 5 * time.Millisecond
		} else {
			*tempDelay *= 2
		}
		if *tempDelay > time.Second {
			*tempDelay = time.Second
		}
		timer := time.NewTimer(*tempDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false
		case <-timer.C:
		}
	}
}

// handleLocalConn inspects the first byte on an accepted local connection to
// dispatch between SOCKS5 (0x05) and HTTP CONNECT.
func handleLocalConn(ctx context.Context, conn net.Conn, getSess SessionProvider) {
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(localHandshakeTimeout)); err != nil {
		return
	}
	br := bufio.NewReaderSize(conn, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	switch {
	case first[0] == socks5Version:
		handleSOCKS5(ctx, br, conn, getSess)
	case isASCIIAlpha(first[0]):
		handleHTTPConnect(ctx, br, conn, getSess)
	default:
		return
	}
}

// handleSOCKS5 negotiates RFC 1928 No-Auth CONNECT and bridges the resulting
// mux stream with the local connection.
func handleSOCKS5(ctx context.Context, br *bufio.Reader, conn net.Conn, getSess SessionProvider) {
	var greeting [2]byte
	if _, err := io.ReadFull(br, greeting[:]); err != nil {
		return
	}
	if greeting[0] != socks5Version || greeting[1] == 0 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_ = writeFull(conn, []byte{socks5Version, socks5AuthNoAccept})
		return
	}
	if err := writeFull(conn, []byte{socks5Version, socks5AuthNone}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socks5Version || reqHdr[2] != 0 {
		return
	}
	switch reqHdr[1] {
	case socks5CmdConnect:
		target, ok := readSOCKS5Target(br, reqHdr[3])
		if !ok || target.Port == 0 {
			_ = writeFull(conn, socks5Reply(socks5RepAddrNotSupported))
			return
		}
		initial := readBuffered(br)
		sess, err := getSess(ctx, nil)
		if err != nil {
			_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
			return
		}
		stream, err := sess.OpenStream(target, initial)
		if errors.Is(err, mux.ErrSessionClosed) && ctx.Err() == nil {
			if sess2, serr := getSess(ctx, sess); serr == nil && sess2 != nil {
				stream, err = sess2.OpenStream(target, initial)
			}
		}
		if err != nil {
			_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
			return
		}
		if err := writeFull(conn, socks5Reply(socks5RepSuccess)); err != nil {
			stream.CloseWithReason(mux.CloseReset)
			return
		}
		if derr := conn.SetDeadline(time.Time{}); derr != nil {
			stream.CloseWithReason(mux.CloseReset)
			return
		}

		bridgeStream(ctx, br, conn, stream)
	case socks5CmdUDPAssociate:
		handleSOCKS5UDPAssociate(ctx, br, conn, reqHdr[3], getSess)
	default:
		_ = writeFull(conn, socks5Reply(socks5RepCmdNotSupported))
		return
	}
}

// handleSOCKS5UDPAssociate negotiates RFC 1928 UDP ASSOCIATE on the same local
// host IP as the SOCKS5 TCP listener, bridges datagrams over a FullCone
// mux.UDPFlow, and closes the local UDP socket + flow immediately when the
// control TCP connection closes.
func handleSOCKS5UDPAssociate(ctx context.Context, br *bufio.Reader, conn net.Conn, atyp byte, getSess SessionProvider) {
	requestedTarget, ok := readSOCKS5Target(br, atyp)
	if !ok {
		_ = writeFull(conn, socks5Reply(socks5RepAddrNotSupported))
		return
	}

	var expectedClientIP netip.Addr
	if tcpPeer, peerOK := conn.RemoteAddr().(*net.TCPAddr); peerOK && tcpPeer.IP != nil {
		if ap, aok := netip.AddrFromSlice(tcpPeer.IP); aok {
			expectedClientIP = ap.Unmap()
		}
	}
	if !expectedClientIP.IsValid() {
		_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
		return
	}

	bindIP := net.IPv4(127, 0, 0, 1)
	if tcpLocal, localOK := conn.LocalAddr().(*net.TCPAddr); localOK && tcpLocal.IP != nil {
		if ap, aok := netip.AddrFromSlice(tcpLocal.IP); aok {
			u := ap.Unmap()
			if u.IsValid() && !u.IsUnspecified() {
				bindIP = u.AsSlice()
			}
		}
	}

	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
		return
	}
	_ = localUDP.SetReadBuffer(2 << 20)
	_ = localUDP.SetWriteBuffer(2 << 20)

	bndAddr, ok := localUDP.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = localUDP.Close()
		_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
		return
	}
	rep, repOK := socks5ReplyAddr(socks5RepSuccess, bndAddr)
	if !repOK {
		_ = localUDP.Close()
		_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
		return
	}

	sess, err := getSess(ctx, nil)
	if err != nil {
		_ = localUDP.Close()
		_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
		return
	}
	flow, err := sess.OpenUDPFlow()
	if errors.Is(err, mux.ErrSessionClosed) && ctx.Err() == nil {
		if sess2, serr := getSess(ctx, sess); serr == nil && sess2 != nil {
			flow, err = sess2.OpenUDPFlow()
		}
	}
	if err != nil {
		_ = localUDP.Close()
		_ = writeFull(conn, socks5Reply(socks5RepGeneralFailure))
		return
	}

	if err := writeFull(conn, rep); err != nil {
		_ = localUDP.Close()
		_ = flow.Close()
		return
	}
	if derr := conn.SetDeadline(time.Time{}); derr != nil {
		_ = localUDP.Close()
		_ = flow.Close()
		return
	}

	assocCtx, cancelAssoc := context.WithCancel(ctx)
	defer cancelAssoc()

	var pinnedClientUDPAddr netip.AddrPort
	if requestedTarget.Port != 0 {
		if requestedIP, perr := netip.ParseAddr(requestedTarget.Host); perr == nil {
			if ip := requestedIP.Unmap(); ip.IsValid() && !ip.IsUnspecified() {
				pinnedClientUDPAddr = netip.AddrPortFrom(ip, requestedTarget.Port)
			}
		}
	}

	var clientAddrMu sync.Mutex
	clientUDPAddr := pinnedClientUDPAddr

	var wg sync.WaitGroup
	wg.Add(3)

	// Watcher: close control TCP & local UDP when parent ctx or flow terminates.
	go func() {
		defer wg.Done()
		select {
		case <-assocCtx.Done():
		case <-flow.Done():
		}
		cancelAssoc()
		_ = conn.Close()
		_ = localUDP.Close()
	}()

	// Uplink: local SOCKS5 UDP socket -> mux.UDPFlow.
	go func() {
		defer wg.Done()
		pktBuf := make([]byte, 4+1+255+2+wire.MaxUDPPayload+1)
		for {
			n, raddr, rerr := localUDP.ReadFromUDPAddrPort(pktBuf)
			if rerr != nil {
				if assocCtx.Err() != nil || flow.IsClosed() || errors.Is(rerr, net.ErrClosed) {
					return
				}
				if isUDPRecoverableErr(rerr) {
					continue
				}
				return
			}
			if !raddr.IsValid() || raddr.Addr().Unmap() != expectedClientIP {
				continue
			}
			addrPrefix, payload, pok := ParseSOCKS5UDPHeader(pktBuf[:n])
			if !pok {
				continue // malformed RSV, unsupported FRAG != 0x00, bad address, or oversized datagram
			}

			clientAddrMu.Lock()
			if !clientUDPAddr.IsValid() {
				clientUDPAddr = raddr
			} else if clientUDPAddr != raddr {
				clientAddrMu.Unlock()
				continue
			}
			clientAddrMu.Unlock()

			if serr := flow.SendRaw(addrPrefix, payload); serr != nil {
				return
			}
		}
	}()

	// Downlink: mux.UDPFlow -> local SOCKS5 UDP socket.
	go func() {
		defer wg.Done()
		outBuf := make([]byte, 3+wire.MaxUDPPayload+280)
		for {
			pkt, recvOK := flow.Recv(assocCtx)
			if !recvOK {
				return
			}
			clientAddrMu.Lock()
			dst := clientUDPAddr
			clientAddrMu.Unlock()
			if dst.IsValid() {
				raw := pkt.Raw()
				if 3+len(raw) <= len(outBuf) {
					outBuf[0] = 0x00
					outBuf[1] = 0x00
					outBuf[2] = 0x00
					copy(outBuf[3:], raw)
					_, _ = localUDP.WriteToUDPAddrPort(outBuf[:3+len(raw)], dst)
				}
			}
			pkt.Release()
		}
	}()

	// Control TCP lifecycle: closing control TCP immediately tears down the
	// local UDP socket and FullCone flow even if zero datagrams were sent.
	var drain [64]byte
	for {
		if _, rerr := br.Read(drain[:]); rerr != nil {
			break
		}
	}
	cancelAssoc()
	_ = localUDP.Close()
	_ = flow.Close()
	wg.Wait()
}

// ParseSOCKS5UDPHeader validates an RFC 1928 UDP request datagram
// (`RSV(2)=0x0000 || FRAG(1)=0x00 || ATYP || DST.ADDR || DST.PORT || DATA`)
// and returns borrowed subslices for the wire address prefix and payload.
func ParseSOCKS5UDPHeader(pkt []byte) (addrPrefix, payload []byte, ok bool) {
	if len(pkt) < 4 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
		return nil, nil, false
	}
	addrLen, aok := wire.AddrPrefixLen(pkt[3:])
	if !aok || 3+addrLen > len(pkt) {
		return nil, nil, false
	}
	addrPrefix = pkt[3 : 3+addrLen]
	if len(addrPrefix) < 2 || binary.BigEndian.Uint16(addrPrefix[len(addrPrefix)-2:]) == 0 {
		return nil, nil, false
	}
	switch addrPrefix[0] {
	case addrIPv6:
		var a16 [16]byte
		copy(a16[:], addrPrefix[1:17])
		if netip.AddrFrom16(a16).Is4In6() {
			return nil, nil, false
		}
	case addrDomain:
		rawDomain := addrPrefix[2 : 2+int(addrPrefix[1])]
		if hasInvalidSOCKS5DomainBytes(rawDomain) {
			return nil, nil, false
		}
		host := string(rawDomain)
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is4In6() {
			return nil, nil, false
		}
	}
	payload = pkt[3+addrLen:]
	if len(payload) > wire.MaxUDPPayload {
		return nil, nil, false
	}
	return addrPrefix, payload, true
}

func hasInvalidSOCKS5DomainBytes(b []byte) bool {
	for _, c := range b {
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// readSOCKS5Target reads the address and port for the given ATYP byte.
func readSOCKS5Target(br *bufio.Reader, atyp byte) (mux.Target, bool) {
	switch atyp {
	case addrIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(br, buf[:]); err != nil {
			return mux.Target{}, false
		}
		return mux.Target{
			AddrType: addrIPv4,
			Host:     net.IP(buf[:4]).String(),
			Port:     binary.BigEndian.Uint16(buf[4:6]),
		}, true
	case addrDomain:
		dlen, err := br.ReadByte()
		if err != nil || dlen == 0 {
			return mux.Target{}, false
		}
		buf := make([]byte, int(dlen)+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return mux.Target{}, false
		}
		if hasInvalidSOCKS5DomainBytes(buf[:dlen]) {
			return mux.Target{}, false
		}
		host := string(buf[:dlen])
		if addr, perr := netip.ParseAddr(host); perr == nil && addr.Is4In6() {
			return mux.Target{}, false
		}
		return mux.Target{
			AddrType: addrDomain,
			Host:     host,
			Port:     binary.BigEndian.Uint16(buf[dlen : int(dlen)+2]),
		}, true
	case addrIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(br, buf[:]); err != nil {
			return mux.Target{}, false
		}
		var a16 [16]byte
		copy(a16[:], buf[:16])
		addr := netip.AddrFrom16(a16)
		if addr.Is4In6() {
			return mux.Target{}, false
		}
		return mux.Target{
			AddrType: addrIPv6,
			Host:     addr.String(),
			Port:     binary.BigEndian.Uint16(buf[16:18]),
		}, true
	default:
		return mux.Target{}, false
	}
}

// handleHTTPConnect parses an HTTP CONNECT request and bridges the tunnel.
func handleHTTPConnect(ctx context.Context, br *bufio.Reader, conn net.Conn, getSess SessionProvider) {
	target, status, err := ReadHTTPConnectTarget(br)
	if err != nil {
		switch status {
		case http.StatusMethodNotAllowed:
			_ = writeFull(conn, []byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
		case http.StatusRequestHeaderFieldsTooLarge:
			_ = writeFull(conn, []byte("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n"))
		case http.StatusBadRequest:
			_ = writeFull(conn, []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
		}
		return
	}
	initial := readBuffered(br)
	sess, err := getSess(ctx, nil)
	if err != nil {
		_ = writeFull(conn, []byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	stream, err := sess.OpenStream(target, initial)
	if errors.Is(err, mux.ErrSessionClosed) && ctx.Err() == nil {
		if sess2, serr := getSess(ctx, sess); serr == nil && sess2 != nil {
			stream, err = sess2.OpenStream(target, initial)
		}
	}
	if err != nil {
		_ = writeFull(conn, []byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	if err := writeFull(conn, []byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		stream.CloseWithReason(mux.CloseReset)
		return
	}
	if derr := conn.SetDeadline(time.Time{}); derr != nil {
		stream.CloseWithReason(mux.CloseReset)
		return
	}

	bridgeStream(ctx, br, conn, stream)
}

// ReadHTTPConnectTarget reads a bounded HTTP CONNECT request header block from
// br (preserving any pipelined tunnel bytes immediately following the empty
// line inside br) and validates it against request smuggling vectors per
// RFC 9110 section 9.3.6. On error, status is 400, 405, 431, or 0 for EOF.
func ReadHTTPConnectTarget(br *bufio.Reader) (mux.Target, int, error) {
	head, status, err := readHTTPHeaderBlock(br, maxHTTPConnectHeaderBytes)
	if err != nil {
		return mux.Target{}, status, err
	}
	// Validate raw Host and Content-Length header lines before http.ReadRequest,
	// which discards the raw Host header on CONNECT and collapses identical
	// Content-Length headers.
	rawHostVal, hostCount, rawCLVal, clCount, hasObsoleteFold := inspectRawHTTPHeaders(head)
	if hasObsoleteFold || hostCount > 1 || clCount > 1 || (clCount == 1 && rawCLVal != "0") {
		return mux.Target{}, http.StatusBadRequest, errors.New("invalid or duplicate HTTP Host or Content-Length header")
	}

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return mux.Target{}, http.StatusBadRequest, err
	}
	defer func() { _ = req.Body.Close() }()

	if req.Method != http.MethodConnect {
		return mux.Target{}, http.StatusMethodNotAllowed, fmt.Errorf("unsupported method %q", req.Method)
	}
	// Reject HTTP/0.9, non-zero framing lengths, duplicate Content-Length,
	// Transfer-Encoding, and non-authority-form request targets on CONNECT to
	// prevent HTTP request smuggling across proxy boundaries.
	clVals := req.Header.Values("Content-Length")
	if len(clVals) > 1 || (len(clVals) == 1 && clVals[0] != "0") {
		return mux.Target{}, http.StatusBadRequest, errors.New("invalid HTTP CONNECT framing")
	}
	if req.ProtoMajor != 1 || req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		return mux.Target{}, http.StatusBadRequest, errors.New("invalid HTTP CONNECT framing")
	}
	authority := req.RequestURI
	if authority == "" && req.URL != nil {
		authority = req.URL.Host
	}
	if authority == "" || strings.ContainsAny(authority, "/?\\") {
		return mux.Target{}, http.StatusBadRequest, errors.New("invalid CONNECT authority-form target")
	}

	target, err := parseTargetHostPort(authority)
	if err != nil {
		return mux.Target{}, http.StatusBadRequest, err
	}
	if hostCount == 1 && !httpConnectHostMatches(rawHostVal, authority, target) {
		return mux.Target{}, http.StatusBadRequest, errors.New("conflicting Host and request-target authority")
	}
	return target, 0, nil
}

func httpConnectHostMatches(rawHostVal, authority string, target mux.Target) bool {
	if strings.EqualFold(rawHostVal, authority) {
		return true
	}
	if _, _, err := net.SplitHostPort(rawHostVal); err == nil {
		return false
	}
	if target.AddrType == addrIPv6 {
		return strings.EqualFold(rawHostVal, "["+target.Host+"]")
	}
	return strings.EqualFold(rawHostVal, target.Host)
}

func inspectRawHTTPHeaders(head []byte) (hostVal string, hostCount int, clVal string, clCount int, obsoleteFold bool) {
	lines := bytes.Split(head, []byte{'\n'})
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSuffix(string(lines[i]), "\r")
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", 0, "", 0, true
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		if strings.EqualFold(name, "Host") {
			hostCount++
			hostVal = val
		} else if strings.EqualFold(name, "Content-Length") {
			clCount++
			clVal = val
		}
	}
	return hostVal, hostCount, clVal, clCount, false
}

func readHTTPHeaderBlock(br *bufio.Reader, maxBytes int) ([]byte, int, error) {
	var buf bytes.Buffer
	buf.Grow(512)
	continued := false
	for {
		frag, err := br.ReadSlice('\n')
		if buf.Len()+len(frag) > maxBytes {
			return nil, http.StatusRequestHeaderFieldsTooLarge, errors.New("http connect header exceeds limit")
		}
		buf.Write(frag)
		if errors.Is(err, bufio.ErrBufferFull) {
			continued = true
			continue
		}
		if err != nil {
			if buf.Len() == 0 {
				return nil, 0, err
			}
			return nil, http.StatusBadRequest, err
		}
		if !continued && (len(frag) == 1 && frag[0] == '\n' || len(frag) == 2 && frag[0] == '\r' && frag[1] == '\n') {
			return buf.Bytes(), 0, nil
		}
		continued = false
	}
}

// parseTargetHostPort parses a host:port string into a mux.Target.
func parseTargetHostPort(addr string) (mux.Target, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return mux.Target{}, fmt.Errorf("invalid CONNECT target %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return mux.Target{}, fmt.Errorf("invalid CONNECT port %q", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		if ip.Is4In6() {
			return mux.Target{}, fmt.Errorf("ipv4-mapped ipv6 target %q rejected", host)
		}
		if ip.Is4() {
			return mux.Target{AddrType: addrIPv4, Host: ip.String(), Port: uint16(port)}, nil
		}
		return mux.Target{AddrType: addrIPv6, Host: ip.String(), Port: uint16(port)}, nil
	}
	if len(host) > 255 {
		return mux.Target{}, fmt.Errorf("domain name too long: %d", len(host))
	}
	return mux.Target{AddrType: addrDomain, Host: host, Port: uint16(port)}, nil
}

// readBuffered drains any already-buffered bytes from br without blocking.
func readBuffered(br *bufio.Reader) []byte {
	n := br.Buffered()
	if n <= 0 {
		return nil
	}
	out := make([]byte, n)
	_, _ = io.ReadFull(br, out)
	return out
}

func socks5Reply(rep byte) []byte {
	return []byte{socks5Version, rep, 0x00, addrIPv4, 0, 0, 0, 0, 0, 0}
}

func socks5ReplyAddr(rep byte, addr *net.UDPAddr) ([]byte, bool) {
	if addr == nil || addr.IP == nil {
		return nil, false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return nil, false
	}
	ip = ip.Unmap()
	port := uint16(addr.Port) // #nosec G115 -- OS-assigned UDP port is in [1, 65535]
	if ip.Is4() {
		a4 := ip.As4()
		out := make([]byte, 10)
		out[0] = socks5Version
		out[1] = rep
		out[2] = 0x00
		out[3] = addrIPv4
		copy(out[4:8], a4[:])
		binary.BigEndian.PutUint16(out[8:10], port)
		return out, true
	}
	a16 := ip.As16()
	out := make([]byte, 22)
	out[0] = socks5Version
	out[1] = rep
	out[2] = 0x00
	out[3] = addrIPv6
	copy(out[4:20], a16[:])
	binary.BigEndian.PutUint16(out[20:22], port)
	return out, true
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}
