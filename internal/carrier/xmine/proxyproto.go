package xmine

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

	// ErrInvalidProxyProtocol is returned when a connection configured for
	// PROXY protocol sends a malformed v1/v2 header.
	ErrInvalidProxyProtocol = errors.New("xwall xmine: invalid PROXY protocol header")
)

const (
	maxProxyV1LineLen = 107
	maxProxyV2AddrLen = 512
)

// isTrustedProxyPeer reports whether peerAddr is a loopback peer or
// trustProxyHeaders is explicitly enabled.
func isTrustedProxyPeer(peerAddr net.Addr, trustProxyHeaders bool) bool {
	if trustProxyHeaders {
		return true
	}
	if peerAddr == nil {
		return false
	}
	host, _, err := net.SplitHostPort(peerAddr.String())
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// readProxyProtocolIP parses a HAProxy PROXY protocol v1 or v2 header from br
// and returns the extracted client source IP (or fallbackIP for LOCAL/UNKNOWN).
func readProxyProtocolIP(br *bufio.Reader, fallbackIP string) (string, error) {
	peek, err := br.Peek(6)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidProxyProtocol, err)
	}
	if bytes.Equal(peek, proxyV1Prefix) {
		return parseProxyV1(br, fallbackIP)
	}
	peek12, err := br.Peek(12)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidProxyProtocol, err)
	}
	if bytes.Equal(peek12, proxyV2Sig) {
		return parseProxyV2(br, fallbackIP)
	}
	return "", fmt.Errorf("%w: unrecognized signature", ErrInvalidProxyProtocol)
}

func parseProxyV1(br *bufio.Reader, fallbackIP string) (string, error) {
	line := make([]byte, 0, maxProxyV1LineLen)
	for len(line) < maxProxyV1LineLen {
		b, err := br.ReadByte()
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidProxyProtocol, err)
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return "", fmt.Errorf("%w: v1 missing CRLF", ErrInvalidProxyProtocol)
	}
	raw := line[:len(line)-2]
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", fmt.Errorf("%w: v1 contains NUL byte", ErrInvalidProxyProtocol)
	}
	fields := strings.Split(string(raw), " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return "", fmt.Errorf("%w: malformed v1 header", ErrInvalidProxyProtocol)
	}
	if fields[1] == "UNKNOWN" {
		return fallbackIP, nil
	}
	if len(fields) != 6 || (fields[1] != "TCP4" && fields[1] != "TCP6") {
		return "", fmt.Errorf("%w: unsupported v1 proto", ErrInvalidProxyProtocol)
	}
	srcIP, err := netip.ParseAddr(fields[2])
	if err != nil || srcIP.Is4In6() || srcIP.Zone() != "" {
		return "", fmt.Errorf("%w: invalid v1 src ip", ErrInvalidProxyProtocol)
	}
	dstIP, err := netip.ParseAddr(fields[3])
	if err != nil || dstIP.Is4In6() || dstIP.Zone() != "" {
		return "", fmt.Errorf("%w: invalid v1 dst ip", ErrInvalidProxyProtocol)
	}
	if fields[1] == "TCP4" && (!srcIP.Is4() || !dstIP.Is4()) {
		return "", fmt.Errorf("%w: v1 TCP4 family mismatch", ErrInvalidProxyProtocol)
	}
	if fields[1] == "TCP6" && (!srcIP.Is6() || !dstIP.Is6()) {
		return "", fmt.Errorf("%w: v1 TCP6 family mismatch", ErrInvalidProxyProtocol)
	}
	if !isValidProxyV1Port(fields[4]) || !isValidProxyV1Port(fields[5]) {
		return "", fmt.Errorf("%w: invalid v1 port", ErrInvalidProxyProtocol)
	}
	return srcIP.String(), nil
}

func isValidProxyV1Port(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	p, err := strconv.Atoi(s)
	return err == nil && p >= 0 && p <= 65535
}

func parseProxyV2(br *bufio.Reader, fallbackIP string) (string, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidProxyProtocol, err)
	}
	if !bytes.Equal(hdr[:12], proxyV2Sig) {
		return "", fmt.Errorf("%w: bad v2 signature", ErrInvalidProxyProtocol)
	}
	verCmd := hdr[12]
	if (verCmd & 0xF0) != 0x20 {
		return "", fmt.Errorf("%w: unsupported v2 version", ErrInvalidProxyProtocol)
	}
	cmd := verCmd & 0x0F
	famProto := hdr[13]
	addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if addrLen > maxProxyV2AddrLen {
		return "", fmt.Errorf("%w: v2 payload too large (%d)", ErrInvalidProxyProtocol, addrLen)
	}
	payload := make([]byte, addrLen)
	if _, err := io.ReadFull(br, payload); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidProxyProtocol, err)
	}
	if cmd == 0x00 {
		// LOCAL health check.
		return fallbackIP, nil
	}
	if cmd != 0x01 {
		return "", fmt.Errorf("%w: unsupported v2 command %d", ErrInvalidProxyProtocol, cmd)
	}
	switch famProto & 0xF0 {
	case 0x10: // AF_INET
		if addrLen < 12 {
			return "", fmt.Errorf("%w: short v2 ipv4 addr", ErrInvalidProxyProtocol)
		}
		var b [4]byte
		copy(b[:], payload[:4])
		return netip.AddrFrom4(b).String(), nil
	case 0x20: // AF_INET6
		if addrLen < 36 {
			return "", fmt.Errorf("%w: short v2 ipv6 addr", ErrInvalidProxyProtocol)
		}
		var b [16]byte
		copy(b[:], payload[:16])
		return netip.AddrFrom16(b).Unmap().String(), nil
	default:
		return fallbackIP, nil
	}
}
