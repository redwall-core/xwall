package tests

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/wire"
)

func testKeyMaterial(t *testing.T) (srvPub, psk []byte, srv *crypto.ServerContext) {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pskArr, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := crypto.NewServerContext(priv, pskArr[:])
	if err != nil {
		t.Fatal(err)
	}
	return pub, pskArr[:], srvCtx
}

func TestWireFrameEncodeDecodeRoundTrip(t *testing.T) {
	frames := []wire.Frame{
		{Type: wire.FrameOpenStream, StreamID: 1, Payload: []byte{0x01, 93, 184, 216, 34, 0x01, 0xBB, 'G', 'E', 'T'}},
		{Type: wire.FrameStreamData, StreamID: 42, Payload: append(make([]byte, 8), []byte("payload-bytes")...)},
		{Type: wire.FrameStreamAck, StreamID: 42, Payload: make([]byte, 8)},
		{Type: wire.FrameResumeStream, StreamID: 42, Payload: make([]byte, 8)},
		{Type: wire.FrameCloseStream, StreamID: 42, Payload: []byte{0x00}},
		{Type: wire.FramePing, StreamID: 0, Payload: make([]byte, 8)},
		{Type: wire.FramePong, StreamID: 0, Payload: make([]byte, 8)},
		{Type: wire.FrameUDPData, StreamID: 9, Payload: []byte{0x01, 1, 1, 1, 1, 0x00, 0x35, 'q'}},
		{Type: wire.FrameUDPClose, StreamID: 9, Payload: []byte{0x00}},
	}
	binary.BigEndian.PutUint64(frames[1].Payload[:8], 123456)
	binary.BigEndian.PutUint64(frames[2].Payload[:8], 65536)

	var buf [wire.MaxPackedFramesLen]byte
	off := 0
	for i := range frames {
		n, err := wire.EncodeFrame(buf[off:], &frames[i])
		if err != nil {
			t.Fatalf("EncodeFrame(%d): %v", i, err)
		}
		off += n
	}

	pos := 0
	for i, want := range frames {
		got, consumed, err := wire.DecodeFrame(buf[pos:off])
		if err != nil {
			t.Fatalf("DecodeFrame(%d): %v", i, err)
		}
		if got.Type != want.Type || got.StreamID != want.StreamID || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("frame %d mismatch: got=(%d,%d,%x) want=(%d,%d,%x)", i, got.Type, got.StreamID, got.Payload, want.Type, want.StreamID, want.Payload)
		}
		pos += consumed
	}
	if pos != off {
		t.Fatalf("unconsumed trailing bytes: pos=%d off=%d", pos, off)
	}
}

func TestWireFrameDecodeNegative(t *testing.T) {
	if _, _, err := wire.DecodeFrame([]byte{0x01, 0, 0}); !errors.Is(err, wire.ErrShortFrame) {
		t.Fatalf("expected ErrShortFrame, got %v", err)
	}
	if _, _, err := wire.DecodeFrame([]byte{0x99, 0, 0, 0, 1, 0, 0}); !errors.Is(err, wire.ErrUnknownFrameType) {
		t.Fatalf("expected ErrUnknownFrameType, got %v", err)
	}
}

func TestEnvelopeRoundTripAllCiphers(t *testing.T) {
	suites := []struct {
		name  string
		suite uint16
	}{
		{"AES-128-GCM", crypto.CipherAES128GCM},
		{"AES-256-GCM", crypto.CipherAES256GCM},
		{"ChaCha20-Poly1305", crypto.CipherChaCha20Poly1305},
	}

	pub, psk, srv := testKeyMaterial(t)

	for _, tc := range suites {
		t.Run(tc.name, func(t *testing.T) {
			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			initPkt, st, err := crypto.BuildClientInitAt(pub, psk, sid, crypto.RoleBidirectional, 7, crypto.CarrierH2Stream, tc.suite, now)
			if err != nil {
				t.Fatal(err)
			}
			respPkt, pending, err := srv.AcceptClientInit(initPkt, now)
			if err != nil {
				t.Fatal(err)
			}
			if aerr := st.AcceptServerResp(respPkt); aerr != nil {
				t.Fatal(aerr)
			}
			confPkt, err := st.BuildClientConfirm()
			if err != nil {
				t.Fatal(err)
			}
			peer, err := srv.CompleteClientConfirm(pending, confPkt, now)
			if err != nil {
				t.Fatal(err)
			}

			sealer, err := crypto.NewSealerWithCipher(st.C2SKey[:], tc.suite)
			if err != nil {
				t.Fatal(err)
			}
			opener, err := crypto.NewOpenerWithCipher(peer.C2SKey[:], tc.suite)
			if err != nil {
				t.Fatal(err)
			}
			defer sealer.ClearKeys()
			defer opener.ClearKeys()

			var fbuf [256]byte
			fn, err := wire.EncodeFrame(fbuf[:], &wire.Frame{
				Type:     wire.FrameStreamData,
				StreamID: 3,
				Payload:  []byte("00000000xwall-v2-payload"),
			})
			if err != nil {
				t.Fatal(err)
			}

			sealBuf := crypto.AcquireEnvelopeBuf()
			defer crypto.ReleaseEnvelopeBuf(sealBuf)
			var openBuf [crypto.DefaultMaxBatchBytes]byte

			for i := 0; i < 16; i++ {
				env, serr := crypto.SealEnvelope(sealer, fbuf[:fn], false, crypto.DefaultMaxBatchBytes, sealBuf[:])
				if serr != nil {
					t.Fatal(serr)
				}
				frames, isClose, oerr := crypto.OpenEnvelope(opener, env, openBuf[:])
				if oerr != nil || isClose || !bytes.Equal(frames, fbuf[:fn]) {
					t.Fatalf("iter %d open mismatch: isClose=%v err=%v", i, isClose, oerr)
				}
			}

			// Verify close_notify envelope.
			closeEnv, err := crypto.SealEnvelopeCloseNotify(sealer, sealBuf[:])
			if err != nil {
				t.Fatal(err)
			}
			frames, isClose, err := crypto.OpenEnvelope(opener, closeEnv, openBuf[:])
			if err != nil || !isClose || len(frames) != 0 {
				t.Fatalf("close_notify mismatch: isClose=%v len=%d err=%v", isClose, len(frames), err)
			}
		})
	}
}

func TestEnvelopeZeroAllocSteadyState(t *testing.T) {
	key := make([]byte, 32)
	sealer, err := crypto.NewSealerWithCipher(key, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := crypto.NewOpenerWithCipher(key, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 1400)
	var sealBuf [crypto.DefaultMaxBatchBytes]byte
	var openBuf [crypto.DefaultMaxBatchBytes]byte

	allocs := testing.AllocsPerRun(100, func() {
		env, err := crypto.SealEnvelope(sealer, payload, false, crypto.DefaultMaxBatchBytes, sealBuf[:])
		if err != nil {
			t.Fatal(err)
		}
		out, isClose, err := crypto.OpenEnvelope(opener, env, openBuf[:])
		if err != nil || isClose || len(out) != len(payload) {
			t.Fatal(err)
		}
	})
	if allocs > 0 {
		t.Fatalf("steady-state SealEnvelope+OpenEnvelope allocs = %v, want 0", allocs)
	}
}

func BenchmarkSealOpenRecord(b *testing.B) {
	benchmarkSealOpen(b, crypto.CipherAES256GCM)
}

func BenchmarkSealOpenRecordAES128(b *testing.B) {
	benchmarkSealOpen(b, crypto.CipherAES128GCM)
}

func BenchmarkSealOpenRecordChaCha20(b *testing.B) {
	benchmarkSealOpen(b, crypto.CipherChaCha20Poly1305)
}

func benchmarkSealOpen(b *testing.B, suite uint16) {
	key := make([]byte, 32)
	sealer, err := crypto.NewSealerWithCipher(key, suite)
	if err != nil {
		b.Fatal(err)
	}
	opener, err := crypto.NewOpenerWithCipher(key, suite)
	if err != nil {
		b.Fatal(err)
	}
	frames := make([]byte, 1400)
	var sealBuf [crypto.DefaultMaxBatchBytes]byte
	var openBuf [crypto.DefaultMaxBatchBytes]byte

	b.ReportAllocs()
	b.SetBytes(int64(len(frames)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := crypto.SealEnvelope(sealer, frames, false, crypto.DefaultMaxBatchBytes, sealBuf[:])
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := crypto.OpenEnvelope(opener, env, openBuf[:]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFrameEncodeDecode(b *testing.B) {
	payload := make([]byte, 1300)
	frame := wire.Frame{Type: wire.FrameStreamData, StreamID: 1, Payload: payload}
	var buf [2048]byte

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := wire.EncodeFrame(buf[:], &frame)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := wire.DecodeFrame(buf[:n]); err != nil {
			b.Fatal(err)
		}
	}
}
