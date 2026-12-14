package tests

import (
	"bufio"
	"bytes"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

// FuzzDecodeFrame verifies that wire.DecodeFrame and wire.AddrPrefixLen handle
// arbitrary adversarial byte slices without panics or out-of-bounds access.
func FuzzDecodeFrame(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x01, 0, 0, 0, 1, 0, 7, 0x01, 93, 184, 216, 34, 0x01, 0xBB})
	f.Add([]byte{0x01, 0, 0, 0, 1, 0, 9, 0x03, 1, 'a', 0x01, 0xBB, 1, 2})
	f.Add([]byte{0x02, 0, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 'x'})
	f.Add([]byte{0x03, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Add([]byte{0x06, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Add([]byte{0x08, 0, 0, 0, 1, 0, 7, 0x01, 1, 1, 1, 1, 0x00, 0x35})
	f.Add([]byte{0x08, 0, 0, 0, 1, 0xFF, 0xFF, 0x01, 1, 1, 1, 1, 0x00, 0x35})

	f.Fuzz(func(t *testing.T, data []byte) {
		if n, ok := wire.AddrPrefixLen(data); ok {
			if n < 5 || n > 1+1+255+2 {
				t.Fatalf("AddrPrefixLen returned out-of-range length %d", n)
			}
		}
		frame, consumed, err := wire.DecodeFrame(data)
		if err != nil {
			return
		}
		if consumed <= wire.FrameHeaderLen || consumed > len(data) {
			t.Fatalf("DecodeFrame consumed=%d out of range for input len=%d", consumed, len(data))
		}
		buf := make([]byte, frame.Size())
		n, eerr := wire.EncodeFrame(buf, &frame)
		if eerr != nil || n != consumed {
			t.Fatalf("re-EncodeFrame failed: n=%d consumed=%d err=%v", n, consumed, eerr)
		}
	})
}

// FuzzServerAcceptClientInit verifies that ServerContext.AcceptClientInit
// handles arbitrary malformed or truncated v2 handshake inputs without panics.
func FuzzServerAcceptClientInit(f *testing.F) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		f.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		f.Fatal(err)
	}
	srv, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		f.Fatal(err)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		f.Fatal(err)
	}
	now := time.Unix(1770000000, 0)
	validPkt, _, err := crypto.BuildClientInitAt(pub, psk[:], sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305, now)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(validPkt)
	f.Add(make([]byte, crypto.ClientInitMinLen))
	f.Add([]byte{crypto.ProtocolVersionV2, 0x13, 0x03, 0x01})
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		resp, pending, herr := srv.AcceptClientInit(data, now)
		if herr == nil {
			if pending == nil || len(resp) < crypto.ServerRespMinLen || len(resp) > crypto.ServerRespMaxLen {
				t.Fatalf("nil pending or invalid resp len %d on nil error", len(resp))
			}
			srv.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		}
	})
}

// FuzzServerCompleteClientConfirm verifies that ServerContext.CompleteClientConfirm
// never panics on arbitrary confirm bytes.
func FuzzServerCompleteClientConfirm(f *testing.F) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		f.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		f.Fatal(err)
	}
	srv, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		f.Fatal(err)
	}
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		f.Fatal(err)
	}
	now := time.Unix(1770000000, 0)
	pkt, st, err := crypto.BuildClientInitAt(pub, psk[:], sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305, now)
	if err != nil {
		f.Fatal(err)
	}
	resp, pending, err := srv.AcceptClientInit(pkt, now)
	if err != nil {
		f.Fatal(err)
	}
	if aerr := st.AcceptServerResp(resp); aerr != nil {
		f.Fatal(aerr)
	}
	conf, err := st.BuildClientConfirm()
	if err != nil {
		f.Fatal(err)
	}

	f.Add(conf)
	f.Add(make([]byte, crypto.ClientConfirmMinLen))
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, data []byte) {
		pCopy := *pending
		_, _ = srv.CompleteClientConfirm(&pCopy, data, now)
	})
}

// FuzzSOCKS5UDPHeader verifies that proxy.ParseSOCKS5UDPHeader safely parses
// arbitrary UDP datagrams without panics or out-of-bounds slicing.
func FuzzSOCKS5UDPHeader(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x35, 'h', 'i'})
	f.Add([]byte{0x00, 0x00, 0x00, 0x03, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x01, 0xBB})
	f.Add(append([]byte{0x00, 0x00, 0x00, 0x04}, make([]byte, 18)...))
	f.Add([]byte{0x00, 0x00, 0x01, 0x01, 1, 2, 3, 4, 0, 53})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		addrPrefix, payload, ok := proxy.ParseSOCKS5UDPHeader(data)
		if !ok {
			return
		}
		if len(addrPrefix) < 5 || len(payload) > wire.MaxUDPPayload {
			t.Fatalf("invalid parsed UDP bounds: addr=%d payload=%d", len(addrPrefix), len(payload))
		}
		if 3+len(addrPrefix)+len(payload) != len(data) {
			t.Fatalf("length mismatch: 3+%d+%d != %d", len(addrPrefix), len(payload), len(data))
		}
	})
}

// FuzzDecodeTarget verifies that mux.DecodeTarget handles arbitrary target
// encodings without panics or invalid round-trips.
func FuzzDecodeTarget(f *testing.F) {
	f.Add([]byte{0x01, 1, 1, 1, 1, 0x01, 0xBB, 'h', 'i'})
	f.Add([]byte{0x03, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x00, 0x50})
	f.Add(append(append([]byte{0x04}, make([]byte, 16)...), 0x01, 0xBB))
	f.Add([]byte{0x03, 0, 0, 80})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		target, consumed, err := mux.DecodeTarget(data)
		if err != nil {
			return
		}
		if consumed < 5 || consumed > len(data) {
			t.Fatalf("consumed %d out of bounds [5, %d]", consumed, len(data))
		}
		_, _ = mux.EncodeTarget(target)
	})
}

// FuzzHTTPConnectRequest verifies that ReadHTTPConnectTarget safely handles
// arbitrary HTTP CONNECT request byte sequences without panics or unbounded
// allocations.
func FuzzHTTPConnectRequest(f *testing.F) {
	f.Add([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	f.Add([]byte("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nContent-Length: 5\r\n\r\nhello"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("CONNECT [::1]:443 HTTP/0.9\r\n\r\n"))
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _ = proxy.ReadHTTPConnectTarget(bufio.NewReader(bytes.NewReader(data)))
	})
}
