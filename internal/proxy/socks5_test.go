package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/mux"
)

func TestIPv4MappedIPv6RejectedOnAllIngressInterfaces(t *testing.T) {
	mappedBytes := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}

	t.Run("SOCKS5_TCP_ATYP_IPv6", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()
		defer func() { _ = serverConn.Close() }()

		done := make(chan struct{})
		go func() {
			defer close(done)
			handleLocalConn(context.Background(), serverConn, func(context.Context, *mux.Session) (*mux.Session, error) {
				t.Error("getSess must not be called for IPv4-mapped IPv6 SOCKS5 TCP target")
				return nil, io.EOF
			})
		}()

		if _, err := clientConn.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var methodRep [2]byte
		if _, err := io.ReadFull(clientConn, methodRep[:]); err != nil {
			t.Fatalf("read method reply: %v", err)
		}
		if methodRep != [2]byte{socks5Version, socks5AuthNone} {
			t.Fatalf("method reply = %x, want 0500", methodRep)
		}

		req := make([]byte, 4+16+2)
		req[0] = socks5Version
		req[1] = socks5CmdConnect
		req[2] = 0x00
		req[3] = addrIPv6
		copy(req[4:20], mappedBytes[:])
		binary.BigEndian.PutUint16(req[20:22], 8080)
		if _, err := clientConn.Write(req); err != nil {
			t.Fatalf("write connect req: %v", err)
		}

		var rep [10]byte
		if _, err := io.ReadFull(clientConn, rep[:]); err != nil {
			t.Fatalf("read connect reply: %v", err)
		}
		if rep[0] != socks5Version || rep[1] != socks5RepAddrNotSupported {
			t.Fatalf("SOCKS5 TCP reply = %x, want REP=0x%02x", rep[:2], socks5RepAddrNotSupported)
		}
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("handleLocalConn did not exit")
		}
	})

	t.Run("SOCKS5_TCP_Domain_Literal", func(t *testing.T) {
		var buf bytes.Buffer
		host := "::ffff:127.0.0.1"
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
		buf.Write([]byte{0x00, 0x50})
		if _, ok := readSOCKS5Target(bufio.NewReader(&buf), addrDomain); ok {
			t.Fatal("readSOCKS5Target accepted IPv4-mapped IPv6 domain literal")
		}
	})

	t.Run("SOCKS5_UDP_Header", func(t *testing.T) {
		pkt := make([]byte, 3+1+16+2+4)
		pkt[3] = addrIPv6
		copy(pkt[4:20], mappedBytes[:])
		binary.BigEndian.PutUint16(pkt[20:22], 53)
		copy(pkt[22:], "ping")
		if _, _, ok := ParseSOCKS5UDPHeader(pkt); ok {
			t.Fatal("ParseSOCKS5UDPHeader accepted IPv4-mapped IPv6 ATYP=0x04")
		}

		host := "::ffff:127.0.0.1"
		domPkt := make([]byte, 3+1+1+len(host)+2+4)
		domPkt[3] = addrDomain
		domPkt[4] = byte(len(host))
		copy(domPkt[5:5+len(host)], host)
		binary.BigEndian.PutUint16(domPkt[5+len(host):7+len(host)], 53)
		copy(domPkt[7+len(host):], "ping")
		if _, _, ok := ParseSOCKS5UDPHeader(domPkt); ok {
			t.Fatal("ParseSOCKS5UDPHeader accepted IPv4-mapped IPv6 domain literal")
		}

		// Native IPv6 ::1 must still be accepted.
		v6Pkt := make([]byte, 3+1+16+2+4)
		v6Pkt[3] = addrIPv6
		v6Pkt[19] = 1
		binary.BigEndian.PutUint16(v6Pkt[20:22], 53)
		copy(v6Pkt[22:], "ping")
		if _, payload, ok := ParseSOCKS5UDPHeader(v6Pkt); !ok || string(payload) != "ping" {
			t.Fatalf("ParseSOCKS5UDPHeader(::1) = ok:%v payload:%q, want ok:true", ok, payload)
		}
	})

	t.Run("HTTP_CONNECT", func(t *testing.T) {
		raw := "CONNECT [::ffff:127.0.0.1]:8080 HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:8080\r\n\r\n"
		_, status, err := ReadHTTPConnectTarget(bufio.NewReader(strings.NewReader(raw)))
		if err == nil || status != http.StatusBadRequest {
			t.Fatalf("ReadHTTPConnectTarget(::ffff:127.0.0.1) = status:%d err:%v, want 400 error", status, err)
		}

		// Native IPv6 [::1]:8080 and IPv4 127.0.0.1:8080 must still be accepted.
		v6Raw := "CONNECT [::1]:8080 HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"
		tgt, status, err := ReadHTTPConnectTarget(bufio.NewReader(strings.NewReader(v6Raw)))
		if err != nil || status != 0 || tgt.AddrType != addrIPv6 || tgt.Host != "::1" || tgt.Port != 8080 {
			t.Fatalf("ReadHTTPConnectTarget([::1]:8080) = %+v status:%d err:%v", tgt, status, err)
		}

		v4Raw := "CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"
		tgt, status, err = ReadHTTPConnectTarget(bufio.NewReader(strings.NewReader(v4Raw)))
		if err != nil || status != 0 || tgt.AddrType != addrIPv4 || tgt.Host != "127.0.0.1" || tgt.Port != 8080 {
			t.Fatalf("ReadHTTPConnectTarget(127.0.0.1:8080) = %+v status:%d err:%v", tgt, status, err)
		}
	})
}
