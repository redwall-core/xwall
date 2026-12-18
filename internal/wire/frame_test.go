package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func buildIPv4Prefix(a, b, c, d byte, port uint16) []byte {
	out := make([]byte, 7)
	out[0] = 0x01
	out[1], out[2], out[3], out[4] = a, b, c, d
	binary.BigEndian.PutUint16(out[5:7], port)
	return out
}

func buildDomainPrefix(host string, port uint16) []byte {
	out := make([]byte, 1+1+len(host)+2)
	out[0] = 0x03
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], port)
	return out
}

func buildIPv6Prefix(ip [16]byte, port uint16) []byte {
	out := make([]byte, 19)
	out[0] = 0x04
	copy(out[1:17], ip[:])
	binary.BigEndian.PutUint16(out[17:19], port)
	return out
}

func TestFrameTypeStringAndValid(t *testing.T) {
	cases := []struct {
		ft    FrameType
		valid bool
		str   string
	}{
		{FrameOpenStream, true, "OPEN_STREAM"},
		{FrameStreamData, true, "STREAM_DATA"},
		{FrameStreamAck, true, "STREAM_ACK"},
		{FrameResumeStream, true, "RESUME_STREAM"},
		{FrameCloseStream, true, "CLOSE_STREAM"},
		{FramePing, true, "PING"},
		{FramePong, true, "PONG"},
		{FrameUDPData, true, "UDP_DATA"},
		{FrameUDPClose, true, "UDP_CLOSE"},
		{FrameType(0x00), false, "UNKNOWN(0x00)"},
		{FrameType(0x0A), false, "UNKNOWN(0x0a)"},
		{FrameType(0xFF), false, "UNKNOWN(0xff)"},
	}
	for _, tc := range cases {
		if got := tc.ft.Valid(); got != tc.valid {
			t.Fatalf("FrameType(0x%02x).Valid() = %v, want %v", uint8(tc.ft), got, tc.valid)
		}
		if got := tc.ft.String(); got != tc.str {
			t.Fatalf("FrameType(0x%02x).String() = %q, want %q", uint8(tc.ft), got, tc.str)
		}
	}
}

func TestFrameGoldenRoundTripAllTypes(t *testing.T) {
	var ipv6 [16]byte
	ipv6[0], ipv6[1], ipv6[15] = 0x20, 0x01, 0x01

	u64Payload := make([]byte, 8)
	binary.BigEndian.PutUint64(u64Payload, 0x0102030405060708)

	streamDataPayload := make([]byte, 8+5)
	binary.BigEndian.PutUint64(streamDataPayload[:8], 4096)
	copy(streamDataPayload[8:], "hello")

	openIPv4 := append(buildIPv4Prefix(198, 51, 100, 1, 443), []byte("GET /")...)
	openDomain := append(buildDomainPrefix("example.com", 443), []byte("init")...)
	openIPv6 := buildIPv6Prefix(ipv6, 8443)

	udpIPv4 := append(buildIPv4Prefix(8, 8, 8, 8, 53), []byte("dns-query")...)
	udpMax := append(buildIPv4Prefix(8, 8, 4, 4, 53), bytes.Repeat([]byte("U"), MaxUDPPayload)...)
	udpDomain := append(buildDomainPrefix("dns.example", 53), []byte("q")...)
	udpIPv6 := append(buildIPv6Prefix(ipv6, 53), []byte("v6")...)

	vectors := []struct {
		name  string
		frame Frame
	}{
		{"OpenStreamIPv4", Frame{Type: FrameOpenStream, StreamID: 1, Payload: openIPv4}},
		{"OpenStreamDomain", Frame{Type: FrameOpenStream, StreamID: 2, Payload: openDomain}},
		{"OpenStreamIPv6", Frame{Type: FrameOpenStream, StreamID: 3, Payload: openIPv6}},
		{"StreamData", Frame{Type: FrameStreamData, StreamID: 7, Payload: streamDataPayload}},
		{"StreamAck", Frame{Type: FrameStreamAck, StreamID: 7, Payload: u64Payload}},
		{"ResumeStream", Frame{Type: FrameResumeStream, StreamID: 9, Payload: u64Payload}},
		{"CloseStream", Frame{Type: FrameCloseStream, StreamID: 9, Payload: []byte{0x01}}},
		{"Ping", Frame{Type: FramePing, StreamID: 0, Payload: u64Payload}},
		{"Pong", Frame{Type: FramePong, StreamID: 0, Payload: u64Payload}},
		{"UDPDataIPv4", Frame{Type: FrameUDPData, StreamID: 11, Payload: udpIPv4}},
		{"UDPDataMax8192", Frame{Type: FrameUDPData, StreamID: 12, Payload: udpMax}},
		{"UDPDataDomain", Frame{Type: FrameUDPData, StreamID: 13, Payload: udpDomain}},
		{"UDPDataIPv6", Frame{Type: FrameUDPData, StreamID: 14, Payload: udpIPv6}},
		{"UDPClose", Frame{Type: FrameUDPClose, StreamID: 15, Payload: []byte{0x00}}},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, tc.frame.Size())
			n, err := EncodeFrame(buf, &tc.frame)
			if err != nil {
				t.Fatalf("EncodeFrame: %v", err)
			}
			if n != tc.frame.Size() {
				t.Fatalf("encoded len = %d, want Frame.Size() = %d", n, tc.frame.Size())
			}
			// Verify exact golden 7-byte header layout: Type(1) || StreamID(4) || PayloadLen(2).
			if buf[0] != uint8(tc.frame.Type) {
				t.Fatalf("header type byte = 0x%02x, want 0x%02x", buf[0], uint8(tc.frame.Type))
			}
			if gotID := binary.BigEndian.Uint32(buf[1:5]); gotID != tc.frame.StreamID {
				t.Fatalf("header streamID = %d, want %d", gotID, tc.frame.StreamID)
			}
			if gotPLen := int(binary.BigEndian.Uint16(buf[5:7])); gotPLen != len(tc.frame.Payload) {
				t.Fatalf("header payloadLen = %d, want %d", gotPLen, len(tc.frame.Payload))
			}

			// Decode with trailing bytes appended to ensure single-frame consumption.
			withTrailing := append(append([]byte(nil), buf...), 0xDE, 0xAD, 0xBE, 0xEF)
			dec, consumed, err := DecodeFrame(withTrailing)
			if err != nil {
				t.Fatalf("DecodeFrame: %v", err)
			}
			if consumed != n {
				t.Fatalf("consumed = %d, want %d", consumed, n)
			}
			if dec.Type != tc.frame.Type || dec.StreamID != tc.frame.StreamID || !bytes.Equal(dec.Payload, tc.frame.Payload) {
				t.Fatalf("decoded frame mismatch: got %+v, want %+v", dec, tc.frame)
			}
		})
	}
}

func TestFrameNegativeBoundaryCases(t *testing.T) {
	makeRaw := func(ft FrameType, streamID uint32, payload []byte) []byte {
		out := make([]byte, FrameHeaderLen+len(payload))
		out[0] = uint8(ft)
		binary.BigEndian.PutUint32(out[1:5], streamID)
		binary.BigEndian.PutUint16(out[5:7], uint16(len(payload)))
		copy(out[FrameHeaderLen:], payload)
		return out
	}

	var ipv6 [16]byte
	ipv6[15] = 1

	cases := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{"01_EmptyInput", nil, ErrShortFrame},
		{"02_ShortHeader6B", []byte{0x06, 0, 0, 0, 0, 0}, ErrShortFrame},
		{"03_TruncatedPayload", []byte{0x06, 0, 0, 0, 0, 0, 8, 1, 2, 3}, ErrShortFrame},
		{"04_UnknownType0x00", makeRaw(FrameType(0x00), 1, []byte{1}), ErrUnknownFrameType},
		{"05_UnknownType0x0A", makeRaw(FrameType(0x0A), 1, []byte{1}), ErrUnknownFrameType},
		{"06_UnknownType0xFF", makeRaw(FrameType(0xFF), 1, []byte{1}), ErrUnknownFrameType},
		{"07_OpenStreamZeroID", makeRaw(FrameOpenStream, 0, buildIPv4Prefix(1, 1, 1, 1, 80)), ErrInvalidStreamID},
		{"08_StreamDataZeroID", makeRaw(FrameStreamData, 0, make([]byte, 9)), ErrInvalidStreamID},
		{"09_UDPDataZeroID", makeRaw(FrameUDPData, 0, buildIPv4Prefix(8, 8, 8, 8, 53)), ErrInvalidStreamID},
		{"10_PingNonZeroID", makeRaw(FramePing, 1, make([]byte, 8)), ErrInvalidStreamID},
		{"11_PongNonZeroID", makeRaw(FramePong, 42, make([]byte, 8)), ErrInvalidStreamID},
		{"12_StreamDataNoData8B", makeRaw(FrameStreamData, 1, make([]byte, 8)), ErrInvalidPayloadLen},
		{"13_StreamAckShort7B", makeRaw(FrameStreamAck, 1, make([]byte, 7)), ErrInvalidPayloadLen},
		{"14_ResumeStreamLong9B", makeRaw(FrameResumeStream, 1, make([]byte, 9)), ErrInvalidPayloadLen},
		{"15_CloseStreamEmpty", makeRaw(FrameCloseStream, 1, nil), ErrInvalidPayloadLen},
		{"16_UDPCloseLong2B", makeRaw(FrameUDPClose, 1, []byte{0, 1}), ErrInvalidPayloadLen},
		{"17_OpenStreamUnknownAddrType", makeRaw(FrameOpenStream, 1, []byte{0x02, 1, 2, 3, 4, 0, 80}), ErrInvalidPayloadLen},
		{"18_OpenStreamShortIPv4", makeRaw(FrameOpenStream, 1, []byte{0x01, 1, 2, 3, 4, 0}), ErrInvalidPayloadLen},
		{"19_OpenStreamShortIPv6", makeRaw(FrameOpenStream, 1, buildIPv6Prefix(ipv6, 443)[:18]), ErrInvalidPayloadLen},
		{"20_OpenStreamZeroDomainLen", makeRaw(FrameOpenStream, 1, []byte{0x03, 0, 0, 80, 0}), ErrInvalidPayloadLen},
		{"21_OpenStreamTruncatedDomain", makeRaw(FrameOpenStream, 1, []byte{0x03, 10, 'a', 'b', 'c', 0, 80}), ErrInvalidPayloadLen},
		{"22_UDPDataOverMax8193", makeRaw(FrameUDPData, 1, append(buildIPv4Prefix(8, 8, 8, 8, 53), bytes.Repeat([]byte("X"), MaxUDPPayload+1)...)), ErrInvalidPayloadLen},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := DecodeFrame(tc.raw)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DecodeFrame err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("EncodeShortDstBuffer", func(t *testing.T) {
		f := Frame{Type: FramePing, StreamID: 0, Payload: make([]byte, 8)}
		dst := make([]byte, f.Size()-1)
		if _, err := EncodeFrame(dst, &f); !errors.Is(err, ErrShortFrame) {
			t.Fatalf("EncodeFrame short dst err = %v, want ErrShortFrame", err)
		}
	})

	t.Run("EncodeOversizedPayload", func(t *testing.T) {
		f := Frame{Type: FrameStreamData, StreamID: 1, Payload: make([]byte, MaxFramePayloadLen+1)}
		dst := make([]byte, f.Size())
		if _, err := EncodeFrame(dst, &f); !errors.Is(err, ErrInvalidPayloadLen) {
			t.Fatalf("EncodeFrame oversized payload err = %v, want ErrInvalidPayloadLen", err)
		}
	})
}
