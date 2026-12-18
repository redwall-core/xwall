package h2

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func computeJA4FromClientHello(ch []byte) (ja4 string, cipherCount int, extCount int, err error) {
	// ch starts after the 4-byte Handshake header (type + uint24 len).
	if len(ch) < 38 {
		return "", 0, 0, fmt.Errorf("ClientHello too short: %d", len(ch))
	}
	legacyVer := binary.BigEndian.Uint16(ch[0:2])
	off := 2 + 32 // version + random
	sessIDLen := int(ch[off])
	off++
	if off+sessIDLen+2 > len(ch) {
		return "", 0, 0, fmt.Errorf("truncated session_id")
	}
	off += sessIDLen

	csLen := int(binary.BigEndian.Uint16(ch[off : off+2]))
	off += 2
	if off+csLen+1 > len(ch) || csLen%2 != 0 {
		return "", 0, 0, fmt.Errorf("truncated cipher_suites")
	}
	var ciphers []string
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(ch[off+i : off+i+2])
		if isGREASE(cs) {
			continue
		}
		ciphers = append(ciphers, fmt.Sprintf("%04x", cs))
	}
	off += csLen

	compLen := int(ch[off])
	off++
	if off+compLen+2 > len(ch) {
		return "", 0, 0, fmt.Errorf("truncated compression_methods")
	}
	off += compLen

	extTotalLen := int(binary.BigEndian.Uint16(ch[off : off+2]))
	off += 2
	if off+extTotalLen > len(ch) {
		return "", 0, 0, fmt.Errorf("truncated extensions")
	}
	extEnd := off + extTotalLen

	hasSNI := false
	alpnFirst := "00"
	maxVer := legacyVer
	var extsForHash []string
	var sigAlgs []string

	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(ch[off : off+2])
		extLen := int(binary.BigEndian.Uint16(ch[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			return "", 0, 0, fmt.Errorf("truncated extension 0x%04x", extType)
		}
		extData := ch[off : off+extLen]
		off += extLen

		if isGREASE(extType) {
			continue
		}
		extCount++
		switch extType {
		case 0x0000: // SNI
			hasSNI = true
		case 0x0010: // ALPN
			if len(extData) >= 3 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if 2+listLen <= len(extData) && listLen >= 2 {
					pLen := int(extData[2])
					if 3+pLen <= len(extData) && pLen >= 1 {
						proto := string(extData[3 : 3+pLen])
						alpnFirst = string([]byte{proto[0], proto[len(proto)-1]})
					}
				}
			}
		case 0x002b: // supported_versions
			if len(extData) >= 3 {
				vLen := int(extData[0])
				for i := 1; i+1 < len(extData) && i < 1+vLen; i += 2 {
					v := binary.BigEndian.Uint16(extData[i : i+2])
					if !isGREASE(v) && v > maxVer {
						maxVer = v
					}
				}
			}
		case 0x000d: // signature_algorithms
			if len(extData) >= 2 {
				sLen := int(binary.BigEndian.Uint16(extData[0:2]))
				for i := 2; i+1 < len(extData) && i < 2+sLen; i += 2 {
					sa := binary.BigEndian.Uint16(extData[i : i+2])
					if !isGREASE(sa) {
						sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", sa))
					}
				}
			}
		}
		if extType != 0x0000 && extType != 0x0010 {
			extsForHash = append(extsForHash, fmt.Sprintf("%04x", extType))
		}
	}

	verStr := "12"
	if maxVer == 0x0304 {
		verStr = "13"
	}
	sniChar := "i"
	if hasSNI {
		sniChar = "d"
	}
	cipherCount = len(ciphers)
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sniChar, min(cipherCount, 99), min(extCount, 99), alpnFirst)

	sort.Strings(ciphers)
	bSum := sha256.Sum256([]byte(strings.Join(ciphers, ",")))
	ja4b := hex.EncodeToString(bSum[:])[:12]

	sort.Strings(extsForHash)
	cInput := strings.Join(extsForHash, ",")
	if len(sigAlgs) > 0 {
		cInput += "_" + strings.Join(sigAlgs, ",")
	}
	cSum := sha256.Sum256([]byte(cInput))
	ja4c := hex.EncodeToString(cSum[:])[:12]

	return ja4a + "_" + ja4b + "_" + ja4c, cipherCount, extCount, nil
}

// P1: Capture raw cold ClientHello (without session resumption) and verify
// exact HelloChrome_155 JA4 fingerprint, cipher count (15), and extension count (17).
func TestH2ChromeJA4MatchesHelloChrome155(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()

	chBytes := make(chan []byte, 1)
	errCh := make(chan error, 1)

	go func() {
		defer func() { _ = serverRaw.Close() }()
		_ = serverRaw.SetReadDeadline(time.Now().Add(3 * time.Second))
		var hdr [5]byte
		if _, err := io.ReadFull(serverRaw, hdr[:]); err != nil {
			errCh <- err
			return
		}
		if hdr[0] != 0x16 {
			errCh <- fmt.Errorf("record type = 0x%02x, want 0x16 (Handshake)", hdr[0])
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		rec := make([]byte, recLen)
		if _, err := io.ReadFull(serverRaw, rec); err != nil {
			errCh <- err
			return
		}
		if len(rec) < 4 || rec[0] != 0x01 {
			errCh <- fmt.Errorf("handshake type = 0x%02x, want 0x01 (ClientHello)", rec[0])
			return
		}
		hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
		if 4+hsLen > len(rec) {
			errCh <- fmt.Errorf("ClientHello length %d exceeds record %d", hsLen, len(rec)-4)
			return
		}
		chBytes <- rec[4 : 4+hsLen]
	}()

	tlsCfg := &utls.Config{
		ServerName:                         "example.com",
		NextProtos:                         []string{"h2", "http/1.1"},
		MinVersion:                         utls.VersionTLS13,
		InsecureSkipVerify:                 true, // #nosec G402 -- local wire capture test
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
	uconn := buildUTLSConn(clientRaw, tlsCfg, utls.HelloChrome_Auto)
	go func() {
		_ = uconn.Handshake()
	}()

	select {
	case err := <-errCh:
		t.Fatalf("capture ClientHello: %v", err)
	case ch := <-chBytes:
		ja4, ciphers, exts, err := computeJA4FromClientHello(ch)
		if err != nil {
			t.Fatalf("computeJA4: %v", err)
		}
		const wantJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"
		if ciphers != 15 {
			t.Fatalf("non-GREASE cipher count = %d, want 15 (ja4=%s)", ciphers, ja4)
		}
		if exts != 17 {
			t.Fatalf("non-GREASE extension count = %d, want 17 (ja4=%s)", exts, ja4)
		}
		if ja4 != wantJA4 {
			t.Fatalf("JA4 = %s, want %s", ja4, wantJA4)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out capturing raw ClientHello")
	}
}

func TestH2ClientTransportDialJA4MatchesHelloChrome155(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	if _, rerr := rand.Read(psk[:]); rerr != nil {
		t.Fatal(rerr)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	chBytes := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var hdr [5]byte
		if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil {
			errCh <- rerr
			return
		}
		if hdr[0] != 0x16 {
			errCh <- fmt.Errorf("record type = 0x%02x, want 0x16 (Handshake)", hdr[0])
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		rec := make([]byte, recLen)
		if _, rerr := io.ReadFull(conn, rec); rerr != nil {
			errCh <- rerr
			return
		}
		if len(rec) < 4 || rec[0] != 0x01 {
			errCh <- fmt.Errorf("handshake type = 0x%02x, want 0x01 (ClientHello)", rec[0])
			return
		}
		hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
		if 4+hsLen > len(rec) {
			errCh <- fmt.Errorf("ClientHello length %d exceeds record %d", hsLen, len(rec)-4)
			return
		}
		chBytes <- rec[4 : 4+hsLen]
	}()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:         ln.Addr().String(),
		ServerPubKey:       priv.PublicKey().Bytes(),
		PSK:                psk[:],
		SNI:                "example.com",
		Path:               "/api/v2/stream",
		Fingerprint:        "chrome",
		InsecureSkipVerify: true, // #nosec G402 -- local ClientHello capture test
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	// Verify residual key material slices are cleared in stored config (LOW-4).
	if tr.cfg.PSK != nil || tr.cfg.ServerPubKey != nil {
		t.Fatal("expected residual cfg.PSK and cfg.ServerPubKey to be nil after NewClientTransport")
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		_, _ = tr.DialLink(dialCtx, carrier.DirectionBidirectional)
	}()

	select {
	case cerr := <-errCh:
		t.Fatalf("capture ClientHello via ClientTransport: %v", cerr)
	case ch := <-chBytes:
		ja4, ciphers, exts, jerr := computeJA4FromClientHello(ch)
		if jerr != nil {
			t.Fatalf("computeJA4: %v", jerr)
		}
		const wantJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"
		if ciphers != 15 {
			t.Fatalf("ClientTransport dial non-GREASE cipher count = %d, want 15 (ja4=%s)", ciphers, ja4)
		}
		if exts != 17 {
			t.Fatalf("ClientTransport dial non-GREASE extension count = %d, want 17 (ja4=%s)", exts, ja4)
		}
		if ja4 != wantJA4 {
			t.Fatalf("ClientTransport dial JA4 = %s, want %s", ja4, wantJA4)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out capturing ClientHello via ClientTransport")
	}
}
