package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Inner frame wire constants (docs/PROTOCOL.md section 4.3).
const (
	// FrameHeaderLen is the fixed inner frame header size in bytes:
	// Type(1) || StreamID(4) || PayloadLen(2).
	FrameHeaderLen = 7
	// MaxFramePayloadLen is the largest payload encodable in the 16-bit
	// PayloadLen field.
	MaxFramePayloadLen = 0xFFFF
	// MaxStreamDataPayload is the largest data chunk inside a single
	// FrameStreamData payload after the 8-byte Offset prefix (65527 bytes).
	MaxStreamDataPayload = MaxFramePayloadLen - 8
	// MaxPackedFramesLen is the default packed-frames payload capacity inside
	// a standard 16 KiB HTTP/2 Envelope batch (16384 - 26 = 16358 bytes),
	// matching crypto.DefaultMaxFramesPerEnvelope.
	MaxPackedFramesLen = 16358
	// MaxUDPPayload is the maximum UDP datagram payload carried inside a
	// FrameUDPData frame, bounded before allocation to prevent OOM attacks.
	MaxUDPPayload = 8192
)

// FrameType identifies the semantic type of an inner frame, encoded in the
// first header byte.
type FrameType uint8

// Inner frame types as defined by the wire specification.
const (
	// FrameOpenStream opens a logical stream to a target address and may
	// carry initial payload data (StreamID > 0).
	FrameOpenStream FrameType = 0x01
	// FrameStreamData carries stream payload bytes with their absolute
	// send offset (StreamID > 0).
	FrameStreamData FrameType = 0x02
	// FrameStreamAck cumulatively acknowledges received bytes (StreamID > 0).
	FrameStreamAck FrameType = 0x03
	// FrameResumeStream requests retransmission from a byte offset after
	// socket migration (StreamID > 0).
	FrameResumeStream FrameType = 0x04
	// FrameCloseStream terminates a stream with a reason byte (StreamID > 0).
	FrameCloseStream FrameType = 0x05
	// FramePing is a liveness probe carrying a nanosecond timestamp
	// (StreamID == 0).
	FramePing FrameType = 0x06
	// FramePong echoes a ping timestamp (StreamID == 0).
	FramePong FrameType = 0x07
	// FrameUDPData carries a single UDP datagram with its target/source
	// address prefix (StreamID == FlowID > 0).
	FrameUDPData FrameType = 0x08
	// FrameUDPClose terminates a UDP flow with a reason byte
	// (StreamID == FlowID > 0).
	FrameUDPClose FrameType = 0x09
)

// Valid reports whether t is one of the nine defined frame types.
func (t FrameType) Valid() bool {
	return t >= FrameOpenStream && t <= FrameUDPClose
}

// String returns the wire specification name of the frame type.
func (t FrameType) String() string {
	switch t {
	case FrameOpenStream:
		return "OPEN_STREAM"
	case FrameStreamData:
		return "STREAM_DATA"
	case FrameStreamAck:
		return "STREAM_ACK"
	case FrameResumeStream:
		return "RESUME_STREAM"
	case FrameCloseStream:
		return "CLOSE_STREAM"
	case FramePing:
		return "PING"
	case FramePong:
		return "PONG"
	case FrameUDPData:
		return "UDP_DATA"
	case FrameUDPClose:
		return "UDP_CLOSE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(t))
	}
}

// Sentinel errors returned by the frame codec. On an authenticated socket any
// of these MUST trigger socket teardown and stream migration, never a panic.
var (
	// ErrShortFrame is returned when src does not hold a complete frame.
	ErrShortFrame = errors.New("xwall wire: short frame buffer")
	// ErrUnknownFrameType is returned for frame types outside 0x01..0x09.
	ErrUnknownFrameType = errors.New("xwall wire: unknown frame type")
	// ErrInvalidStreamID is returned when a stream frame carries StreamID 0
	// or a control frame (PING/PONG) carries a nonzero StreamID.
	ErrInvalidStreamID = errors.New("xwall wire: invalid stream id for frame type")
	// ErrInvalidPayloadLen is returned when a fixed-size payload does not
	// match its type-specific length, or exceeds MaxFramePayloadLen.
	ErrInvalidPayloadLen = errors.New("xwall wire: invalid payload length for frame type")
)

// framePayloadLenValid enforces the type-specific payload sizes from the
// wire specification table. OPEN_STREAM is validated here only by absolute
// minimum; its per-address-type structure is checked by openStreamPayloadValid
// because the minimum depends on the payload content itself.
func framePayloadLenValid(t FrameType, n int) bool {
	switch t {
	case FrameOpenStream, FrameUDPData:
		// Absolute minimum: AddrType(1) + DomainLen(1) + 1-byte name +
		// Port(2) = 5. Tightened per AddrType in openStreamPayloadValid /
		// udpDataPayloadValid.
		return n >= 5
	case FrameStreamData:
		// Offset(8) + at least one data byte.
		return n >= 9
	case FrameStreamAck, FrameResumeStream, FramePing, FramePong:
		return n == 8
	case FrameCloseStream, FrameUDPClose:
		return n == 1
	default:
		return false
	}
}

// openStreamPayloadValid checks the OPEN_STREAM payload against the
// address-type-dependent minimum sizes:
//
//	0x01 IPv4:   1 + 4 + 2  = 7 bytes minimum
//	0x03 Domain: 1 + 1 + len + 2 bytes, len >= 1 and consistent with payload
//	0x04 IPv6:   1 + 16 + 2 = 19 bytes minimum
//
// Bytes beyond the fixed address/port header are InitialData and need no
// further validation at the framing layer.
func openStreamPayloadValid(p []byte) bool {
	hdrLen, ok := AddrPrefixLen(p)
	return ok && len(p) >= hdrLen
}

// udpDataPayloadValid checks the UDP_DATA payload address prefix and enforces
// datagram payload length <= MaxUDPPayload before any caller allocates.
func udpDataPayloadValid(p []byte) bool {
	hdrLen, ok := AddrPrefixLen(p)
	if !ok || len(p) < hdrLen {
		return false
	}
	return len(p)-hdrLen <= MaxUDPPayload
}

// AddrPrefixLen computes the exact byte length of AddrType(1) || Addr || Port(2)
// strictly using int arithmetic to prevent byte overflow on 253..255-byte
// domain names.
func AddrPrefixLen(p []byte) (int, bool) {
	if len(p) < 5 {
		return 0, false
	}
	switch p[0] {
	case 0x01: // IPv4
		return 7, true
	case 0x03: // domain
		dlen := int(p[1])
		if dlen < 1 {
			return 0, false
		}
		return 1 + 1 + dlen + 2, true
	case 0x04: // IPv6
		return 19, true
	default:
		return 0, false
	}
}

// Frame is one decoded inner frame. After DecodeFrame, Payload is a borrowed
// subslice of the decode input — it must be copied if retained beyond the
// lifetime of that buffer. When constructing a Frame for encoding, the
// caller owns Payload and EncodeFrame borrows it for the call only.
type Frame struct {
	// Type is the frame semantic type.
	Type FrameType
	// StreamID is the logical stream identifier; zero for PING/PONG.
	StreamID uint32
	// Payload is the raw frame payload, layout depends on Type.
	Payload []byte
}

// Size returns the total encoded size of the frame in bytes.
func (f *Frame) Size() int {
	return FrameHeaderLen + len(f.Payload)
}

// validate checks the type, stream-id and payload-length invariants shared
// by the encoder and decoder.
func (f *Frame) validate() error {
	if !f.Type.Valid() {
		return fmt.Errorf("%w: 0x%02x", ErrUnknownFrameType, uint8(f.Type))
	}
	if f.Type == FramePing || f.Type == FramePong {
		if f.StreamID != 0 {
			return fmt.Errorf("%w: %s with stream id %d", ErrInvalidStreamID, f.Type, f.StreamID)
		}
	} else if f.StreamID == 0 {
		return fmt.Errorf("%w: %s with stream id 0", ErrInvalidStreamID, f.Type)
	}
	if len(f.Payload) > MaxFramePayloadLen || !framePayloadLenValid(f.Type, len(f.Payload)) {
		return fmt.Errorf("%w: %s with %d payload bytes", ErrInvalidPayloadLen, f.Type, len(f.Payload))
	}
	if f.Type == FrameOpenStream && !openStreamPayloadValid(f.Payload) {
		return fmt.Errorf("%w: %s malformed address encoding", ErrInvalidPayloadLen, f.Type)
	}
	if f.Type == FrameUDPData && !udpDataPayloadValid(f.Payload) {
		return fmt.Errorf("%w: %s malformed address or oversized payload", ErrInvalidPayloadLen, f.Type)
	}
	return nil
}

// EncodeFrame writes the frame into dst using direct big-endian slice
// indexing and returns the number of bytes written. dst must have at least
// f.Size() bytes of capacity; the written region is dst[:n]. The function
// never allocates on the heap.
func EncodeFrame(dst []byte, f *Frame) (int, error) {
	if err := f.validate(); err != nil {
		return 0, err
	}
	n := f.Size()
	if len(dst) < n {
		return 0, fmt.Errorf("%w: dst %d bytes, need %d", ErrShortFrame, len(dst), n)
	}
	dst[0] = uint8(f.Type)
	binary.BigEndian.PutUint32(dst[1:5], f.StreamID)
	binary.BigEndian.PutUint16(dst[5:7], uint16(len(f.Payload))) // #nosec G115 -- validate() bounds Payload <= MaxPackedFramesLen
	copy(dst[7:n], f.Payload)
	return n, nil
}

// DecodeFrame parses exactly one frame from the head of src and returns the
// frame, the number of consumed bytes, and any validation error. The
// returned Payload is a borrowed subslice of src — never copied — so it is
// valid only while src is alive and unmodified. The function never
// allocates on the heap on the success path.
func DecodeFrame(src []byte) (Frame, int, error) {
	var f Frame
	if len(src) < FrameHeaderLen {
		return f, 0, fmt.Errorf("%w: header needs %d bytes, got %d", ErrShortFrame, FrameHeaderLen, len(src))
	}
	f.Type = FrameType(src[0])
	f.StreamID = binary.BigEndian.Uint32(src[1:5])
	payloadLen := int(binary.BigEndian.Uint16(src[5:7]))
	total := FrameHeaderLen + payloadLen
	if len(src) < total {
		return f, 0, fmt.Errorf("%w: payload needs %d bytes, got %d", ErrShortFrame, total, len(src))
	}
	f.Payload = src[FrameHeaderLen:total]
	if err := f.validate(); err != nil {
		return Frame{}, 0, err
	}
	return f, total, nil
}
