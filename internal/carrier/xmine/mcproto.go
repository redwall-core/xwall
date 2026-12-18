package xmine

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// maxPreAuthPacket caps any single pre-encryption Minecraft packet frame
	// (Handshake, Status, Ping, Login Start, Encryption Request/Response) to
	// prevent OOM on adversarial inputs.
	maxPreAuthPacket = 4096

	// defaultProtocolVersion is the default Minecraft Java Edition protocol
	// version advertised by XMINE (26.3 -> 777).
	defaultProtocolVersion = 777
	// minShouldAuthProtocol is the first Minecraft protocol version (1.20.5)
	// that includes the trailing ShouldAuthenticate boolean in Encryption Request.
	minShouldAuthProtocol = 766

	// DefaultVersionName is the default Minecraft version string for SLP.
	DefaultVersionName = "26.3"
	// DefaultMOTD is the default Server List Ping description text.
	DefaultMOTD = "A Minecraft Server"
	// DefaultMaxPlayers is the default SLP max player count.
	DefaultMaxPlayers = 20
	// DefaultKickMessage is the default encrypted Login Disconnect JSON component.
	DefaultKickMessage = `{"translate":"multiplayer.disconnect.unverified_username"}`

	mcPktHandshake          int32 = 0x00
	mcPktStatusRequest      int32 = 0x00
	mcPktStatusResponse     int32 = 0x00
	mcPktPingRequest        int32 = 0x01
	mcPktPongResponse       int32 = 0x01
	mcPktLoginStart         int32 = 0x00
	mcPktLoginDisconnect    int32 = 0x00
	mcPktEncryptionRequest  int32 = 0x01
	mcPktEncryptionResponse int32 = 0x01

	mcStateStatus   int32 = 1
	mcStateLogin    int32 = 2
	mcStateTransfer int32 = 3

	mcLegacyPingMagic byte = 0xFE
	mcLegacyKickMagic byte = 0xFF
)

var (
	// ErrInvalidVarInt is returned when a Minecraft VarInt exceeds 5 bytes or overflows 32 bits.
	ErrInvalidVarInt = errors.New("xwall xmine: invalid varint")
	// ErrPacketTooLarge is returned when a pre-auth Minecraft packet exceeds maxPreAuthPacket.
	ErrPacketTooLarge = errors.New("xwall xmine: pre-auth packet too large")
	// ErrMalformedPacket is returned when a Minecraft handshake/login packet fails structural validation.
	ErrMalformedPacket = errors.New("xwall xmine: malformed minecraft packet")
)

// readVarInt reads a signed 32-bit LEB128 VarInt (without ZigZag) strictly
// bounded to 1..5 bytes, rejecting >5 bytes and 32-bit overflow.
func readVarInt(r io.ByteReader) (val int32, n int, err error) {
	var u uint32
	for shift := uint(0); shift < 35; shift += 7 {
		b, rerr := r.ReadByte()
		if rerr != nil {
			return 0, n, rerr
		}
		n++
		if shift == 28 && (b&0xF0) != 0 {
			return 0, n, ErrInvalidVarInt
		}
		u |= uint32(b&0x7F) << shift
		if (b & 0x80) == 0 {
			return int32(u), n, nil // #nosec G115 -- signed 32-bit LEB128 wire format
		}
	}
	return 0, n, ErrInvalidVarInt
}

// appendVarInt appends a signed 32-bit LEB128 VarInt to dst.
func appendVarInt(dst []byte, v int32) []byte {
	u := uint32(v) // #nosec G115 -- signed 32-bit LEB128 wire format
	for {
		if (u & ^uint32(0x7F)) == 0 {
			return append(dst, byte(u)) // #nosec G115 -- bounded to 7 bits
		}
		dst = append(dst, byte((u&0x7F)|0x80)) // #nosec G115 -- masked to 8 bits
		u >>= 7
	}
}

// readMCString reads a VarInt-prefixed UTF-8 string bounded by maxBytes.
func readMCString(r *bytes.Reader, maxBytes int) (string, error) {
	n, _, err := readVarInt(r)
	if err != nil {
		return "", err
	}
	if n < 0 || int(n) > maxBytes || int(n) > r.Len() {
		return "", fmt.Errorf("%w: string length %d", ErrMalformedPacket, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	if !utf8.Valid(buf) {
		return "", fmt.Errorf("%w: invalid utf-8 string", ErrMalformedPacket)
	}
	return string(buf), nil
}

// appendMCString appends a VarInt-prefixed UTF-8 string to dst.
func appendMCString(dst []byte, s string) []byte {
	dst = appendVarInt(dst, int32(len(s))) // #nosec G115 -- bounded by caller
	return append(dst, s...)
}

// readMCByteArray reads a VarInt-prefixed byte slice bounded by maxBytes.
func readMCByteArray(r *bytes.Reader, maxBytes int) ([]byte, error) {
	n, _, err := readVarInt(r)
	if err != nil {
		return nil, err
	}
	if n < 0 || int(n) > maxBytes || int(n) > r.Len() {
		return nil, fmt.Errorf("%w: byte array length %d", ErrMalformedPacket, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// appendMCByteArray appends a VarInt-prefixed byte slice to dst.
func appendMCByteArray(dst []byte, b []byte) []byte {
	dst = appendVarInt(dst, int32(len(b))) // #nosec G115 -- bounded by caller
	return append(dst, b...)
}

// readMCPacket reads one uncompressed Minecraft packet frame:
// VarInt21(packetLen) || VarInt(packetID) || Payload, bounded by maxPreAuthPacket.
// Matching Netty's VarInt21FrameDecoder, packetLen MUST fit in 1..3 bytes (21 bits).
// It returns the parsed packetID, payload slice, and the exact raw wire frame
// (including the leading packetLen VarInt) for optional fallback replay.
func readMCPacket(r *bufio.Reader) (pktID int32, payload []byte, rawFrame []byte, err error) {
	var lenBytes [3]byte
	var u uint32
	lenCount := 0
	for shift := uint(0); shift < 21; shift += 7 {
		b, rerr := r.ReadByte()
		if rerr != nil {
			return 0, nil, nil, rerr
		}
		lenBytes[lenCount] = b
		lenCount++
		u |= uint32(b&0x7F) << shift
		if (b & 0x80) == 0 {
			break
		}
		if lenCount == 3 {
			return 0, nil, nil, ErrInvalidVarInt
		}
	}
	pktLen := int32(u) // #nosec G115 -- bounded to 21 bits
	if pktLen <= 0 || int(pktLen) > maxPreAuthPacket {
		return 0, nil, nil, fmt.Errorf("%w: length %d", ErrPacketTooLarge, pktLen)
	}

	raw := make([]byte, lenCount+int(pktLen))
	copy(raw[:lenCount], lenBytes[:lenCount])
	body := raw[lenCount:]
	if _, rerr := io.ReadFull(r, body); rerr != nil {
		return 0, nil, nil, rerr
	}

	br := bytes.NewReader(body)
	id, idLen, rerr := readVarInt(br)
	if rerr != nil {
		return 0, nil, nil, rerr
	}
	return id, body[idLen:], raw, nil
}

// encodeMCPacket encodes one uncompressed Minecraft packet frame.
func encodeMCPacket(pktID int32, payload []byte) []byte {
	var idBuf [5]byte
	idBytes := appendVarInt(idBuf[:0], pktID)
	bodyLen := len(idBytes) + len(payload)
	out := make([]byte, 0, 5+bodyLen)
	out = appendVarInt(out, int32(bodyLen)) // #nosec G115 -- bounded by maxPreAuthPacket
	out = append(out, idBytes...)
	out = append(out, payload...)
	return out
}

// writeMCPacket encodes and writes one Minecraft packet frame to w.
func writeMCPacket(w io.Writer, pktID int32, payload []byte) error {
	frame := encodeMCPacket(pktID, payload)
	return writeFull(w, frame)
}

// encodeLegacyPingShortResponse builds the pre-1.6 (bare 0xFE) Legacy Server
// List Ping response: 0xFF || uint16BE(utf16Units) || UTF-16BE(motd + "§" + online + "§" + max).
func encodeLegacyPingShortResponse(motd string, online, maxPlayers int) []byte {
	text := fmt.Sprintf("%s\u00a7%d\u00a7%d", motd, online, maxPlayers)
	units := utf16.Encode([]rune(text))
	out := make([]byte, 3+len(units)*2)
	out[0] = mcLegacyKickMagic
	binary.BigEndian.PutUint16(out[1:3], uint16(len(units))) // #nosec G115 -- short legacy SLP string
	for i, u := range units {
		binary.BigEndian.PutUint16(out[3+i*2:5+i*2], u)
	}
	return out
}

// isValidMCUsername checks Minecraft Java's Login Start username rule:
// 1..16 printable ASCII characters (0x21..0x7E).
func isValidMCUsername(name string) bool {
	if len(name) < 1 || len(name) > 16 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x21 || name[i] > 0x7E {
			return false
		}
	}
	return true
}

// encodeLegacyPingResponse builds a standard Minecraft 1.6+ Legacy Server List
// Ping response: 0xFF || uint16BE(utf16Units) || UTF-16BE("§1\x00127\x00ver\x00motd\x00online\x00max").
func encodeLegacyPingResponse(versionName, motd string, online, maxPlayers int) []byte {
	text := fmt.Sprintf("\u00a71\x00127\x00%s\x00%s\x00%d\x00%d", versionName, motd, online, maxPlayers)
	units := utf16.Encode([]rune(text))
	out := make([]byte, 3+len(units)*2)
	out[0] = mcLegacyKickMagic
	binary.BigEndian.PutUint16(out[1:3], uint16(len(units))) // #nosec G115 -- short legacy SLP string
	for i, u := range units {
		binary.BigEndian.PutUint16(out[3+i*2:5+i*2], u)
	}
	return out
}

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
