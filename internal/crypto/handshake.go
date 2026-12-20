package crypto

import (
	"container/list"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Normative v2.0.0 handshake constants.
const (
	// ProtocolVersionV2 is the wire handshake version byte for xwall v2.0.0.
	ProtocolVersionV2 uint8 = 0x02

	// KeyLen is the byte length of X25519 keys and HKDF-derived symmetric keys.
	KeyLen = 32
	// NonceLen is the byte length of AEAD nonces.
	NonceLen = 12
	// PSKLen is the byte length of the pre-shared key (256-bit for CNSA 2.0 / Grover resistance).
	PSKLen = 32
	// UserIDLen is the byte length of the per-PSK masked lookup tag.
	UserIDLen = 4
	// SessionIDLen is the byte length of a mux session identifier (64-bit).
	SessionIDLen = 8
	// MaxSocketID is the inclusive 24-bit limit retained for config compatibility;
	// v2 wire LinkID is a full non-zero uint32.
	MaxSocketID = 0xFFFFFF

	// MaxClockSkew is the maximum accepted absolute clock skew for ClientInit.
	MaxClockSkew = 90 * time.Second
	// ReplayTTL is 2*MaxClockSkew + 60s so NTP rollbacks up to 60s cannot
	// reopen a replay window within the skew interval.
	ReplayTTL = 2*MaxClockSkew + 60*time.Second
	// PendingReplayTTL bounds uncommitted ClientInit entries before ClientConfirm.
	PendingReplayTTL = 10 * time.Second
	// AsyncStoragePendingReplayTTL bounds uncommitted ClientInit entries on
	// high-latency asynchronous object-storage carriers (AsyncStorageHandshakeTTL + 5s margin).
	AsyncStoragePendingReplayTTL = 35 * time.Second

	replayMaxEntries    = 1 << 16 // 65536 committed entries globally
	replayMaxPerUser    = 2048
	pendingMaxEntries   = 4096
	pendingMaxPerUser   = 128
	maxUsersDefault     = 10000
	defaultHandshakeTTL = 10 * time.Second

	// AsyncStorageHandshakeTTL is the handshake deadline for high-latency
	// asynchronous object-storage carriers (Capabilities().AsyncStorage == true).
	AsyncStorageHandshakeTTL = 30 * time.Second

	// MaxUsers caps the number of named user credentials a server may hold.
	MaxUsers = maxUsersDefault
)

// CarrierMode identifies the carrier framing mode bound into the v2 transcript.
type CarrierMode uint8

const (
	// CarrierH2Stream identifies full-duplex HTTP/2 streaming carrier mode.
	CarrierH2Stream CarrierMode = 0x01
	// CarrierH2Split identifies split POST+GET HTTP/2 CDN carrier mode.
	CarrierH2Split CarrierMode = 0x02
	// CarrierMemBlob identifies the in-memory object storage test carrier.
	CarrierMemBlob CarrierMode = 0x03
	// CarrierBlobAsync identifies asynchronous cloud object-storage carriers (XDrop S3 / Google Drive).
	CarrierBlobAsync CarrierMode = 0x04
	// CarrierXMine identifies the XMINE Minecraft Java Edition TCP masquerade carrier.
	CarrierXMine CarrierMode = 0x05
)

// Valid reports whether m is a defined carrier mode.
func (m CarrierMode) Valid() bool {
	return m >= CarrierH2Stream && m <= CarrierXMine
}

// String returns the human-readable carrier mode name.
func (m CarrierMode) String() string {
	switch m {
	case CarrierH2Stream:
		return "h2-stream"
	case CarrierH2Split:
		return "h2-split"
	case CarrierMemBlob:
		return "memblob"
	case CarrierBlobAsync:
		return "blob-async"
	case CarrierXMine:
		return "xmine"
	default:
		return fmt.Sprintf("unknown(0x%02x)", uint8(m))
	}
}

// SocketRole declares the traffic direction a carrier Link may carry.
type SocketRole uint8

const (
	// RoleBidirectional carries frames in both directions.
	RoleBidirectional SocketRole = 0x00
	// RoleUplinkOnly carries client-to-server frames only.
	RoleUplinkOnly SocketRole = 0x01
	// RoleDownlinkOnly carries server-to-client frames only.
	RoleDownlinkOnly SocketRole = 0x02
)

// Valid reports whether r is one of the three defined roles.
func (r SocketRole) Valid() bool {
	return r <= RoleDownlinkOnly
}

// String returns a human-readable name for the role.
func (r SocketRole) String() string {
	switch r {
	case RoleBidirectional:
		return "bidirectional"
	case RoleUplinkOnly:
		return "uplink-only"
	case RoleDownlinkOnly:
		return "downlink-only"
	default:
		return "unknown"
	}
}

// RoleFromDirection converts a carrier.Direction to SocketRole.
func RoleFromDirection(d carrier.Direction) SocketRole {
	return SocketRole(d)
}

// Direction converts r to carrier.Direction.
func (r SocketRole) Direction() carrier.Direction {
	return carrier.Direction(r)
}

// Handshake message sizes and offsets (v2.0.0 CNSA 2.0 normative wire layout).
const (
	// HandshakeMaxPadLen is the maximum random padding appended before each
	// AEAD box in ClientInit and ServerResp to defeat fixed packet-length
	// fingerprinting.
	HandshakeMaxPadLen = 1024
	// ClientConfirmMaxPadLen is the maximum random padding appended before
	// ConfirmBox in ClientConfirm.
	ClientConfirmMaxPadLen = 512

	// ClientInit: Version(1) + Cipher(2) + Mode(1) + Role(1) + SessionID(8) +
	// LinkID(4) + ClientNonce(32) + C_eph_pub(32) + MLKEM_EK(1568) +
	// PadLen(2) + Pad(0..1024) + AuthBox(32)
	clientInitOffVersion   = 0
	clientInitOffCipher    = 1
	clientInitOffMode      = 3
	clientInitOffRole      = 4
	clientInitOffSessionID = 5
	clientInitOffLinkID    = 13
	clientInitOffNonce     = 17
	clientInitOffEphPub    = 49
	clientInitOffMLKEMEK   = 81
	clientInitHeaderLen    = clientInitOffMLKEMEK + mlkem.EncapsulationKeySize1024 // 1649
	clientInitOffPadLen    = clientInitHeaderLen
	clientInitMinBoxOff    = clientInitOffPadLen + 2
	authPlainLen           = 16
	authBoxLen             = authPlainLen + chacha20poly1305.Overhead // 32
	// ClientInitMinLen is the minimum wire size of a v2 ClientInit message (1683 B).
	ClientInitMinLen = clientInitMinBoxOff + authBoxLen
	// ClientInitMaxLen is the maximum wire size of a v2 ClientInit message (2707 B).
	ClientInitMaxLen = ClientInitMinLen + HandshakeMaxPadLen

	// ServerResp: Version(1) + Cipher(2) + ServerNonce(32) + S_eph_pub(32) +
	// MLKEM_CT(1568) + PadLen(2) + Pad(0..1024) + SrvBox(32)
	serverRespOffVersion = 0
	serverRespOffCipher  = 1
	serverRespOffNonce   = 3
	serverRespOffEphPub  = 35
	serverRespOffMLKEMCT = 67
	serverRespHeaderLen  = serverRespOffMLKEMCT + mlkem.CiphertextSize1024 // 1635
	serverRespOffPadLen  = serverRespHeaderLen
	serverRespMinBoxOff  = serverRespOffPadLen + 2
	srvPlainLen          = 16
	srvBoxLen            = srvPlainLen + chacha20poly1305.Overhead // 32
	// ServerRespMinLen is the minimum wire size of a v2 ServerResp message (1669 B).
	ServerRespMinLen = serverRespMinBoxOff + srvBoxLen
	// ServerRespMaxLen is the maximum wire size of a v2 ServerResp message (2693 B).
	ServerRespMaxLen = ServerRespMinLen + HandshakeMaxPadLen

	confirmPlainLen = 16
	confirmBoxLen   = confirmPlainLen + chacha20poly1305.Overhead // 32
	// ClientConfirmMinLen is the minimum wire size of a v2 ClientConfirm message (34 B).
	ClientConfirmMinLen = 2 + confirmBoxLen
	// ClientConfirmMaxLen is the maximum wire size of a v2 ClientConfirm message (546 B).
	ClientConfirmMaxLen = ClientConfirmMinLen + ClientConfirmMaxPadLen

	hybridIKMLen = 2*KeyLen + mlkem.SharedKeySize // 96
	dataSaltLen  = PSKLen + sha512.Size384        // 80

	statusOK byte = 0x01

	hkdfInfoHS      = "xwall-v2-hs"
	hkdfInfoUIDMask = "xwall-v2-uid-mask"
	hkdfInfoC2S     = "xwall-v2-c2s"
	hkdfInfoS2C     = "xwall-v2-s2c"
	hkdfInfoCliFin  = "xwall-v2-cli-fin"
	hkdfInfoSrvFin  = "xwall-v2-srv-fin"
)

// Handshake sentinel errors.
var (
	// ErrShortPacket is returned when a handshake message is truncated.
	ErrShortPacket = errors.New("xwall crypto: short handshake packet")
	// ErrInvalidHandshake is returned when version, lengths, mode, or cipher
	// suite violate the v2 wire format.
	ErrInvalidHandshake = errors.New("xwall crypto: invalid v2 handshake packet")
	// ErrPeerKey is returned when a peer X25519 or ML-KEM-1024 key is malformed.
	ErrPeerKey = errors.New("xwall crypto: invalid peer public key")
	// ErrSharedSecret is returned when X25519 ECDH fails (e.g. low-order point).
	ErrSharedSecret = errors.New("xwall crypto: X25519 shared secret failure")
	// ErrHandshakeAuth is returned when AEAD authentication fails.
	ErrHandshakeAuth = errors.New("xwall crypto: handshake authentication failure")
	// ErrClockSkew is returned when ClientInit timestamp exceeds MaxClockSkew.
	ErrClockSkew = errors.New("xwall crypto: handshake timestamp outside clock skew window")
	// ErrReplayDetected is returned when a handshake is pending, replayed, or
	// hits a fail-closed replay cache quota.
	ErrReplayDetected = errors.New("xwall crypto: handshake replay detected")
	// ErrServerRejected is returned when ServerResp fails validation.
	ErrServerRejected = errors.New("xwall crypto: server rejected handshake")
	// ErrInvalidRole is returned for an unknown SocketRole value.
	ErrInvalidRole = errors.New("xwall crypto: invalid socket role")
	// ErrUserExists is returned by AddUser when the user name already exists.
	ErrUserExists = errors.New("xwall crypto: user already exists")
	// ErrDuplicatePSK is returned when two users share the same PSK.
	ErrDuplicatePSK = errors.New("xwall crypto: duplicate psk")
	// ErrTooManyUsers is returned when adding or loading more than MaxUsers.
	ErrTooManyUsers = errors.New("xwall crypto: max users limit reached")
)

// GenerateServerKeypair creates a fresh X25519 static keypair for a server.
func GenerateServerKeypair() (priv, pub []byte, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate server keypair: %w", err)
	}
	return key.Bytes(), key.PublicKey().Bytes(), nil
}

// GeneratePSK returns a fresh random 32-byte pre-shared key.
func GeneratePSK() ([PSKLen]byte, error) {
	var psk [PSKLen]byte
	if _, err := rand.Read(psk[:]); err != nil {
		return psk, fmt.Errorf("generate psk: %w", err)
	}
	return psk, nil
}

// GenerateSessionID returns a fresh random 8-byte mux session identifier.
func GenerateSessionID() ([SessionIDLen]byte, error) {
	var sid [SessionIDLen]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return sid, fmt.Errorf("generate session id: %w", err)
	}
	return sid, nil
}

// DeriveUserID computes the 4-byte lookup tag SHA384("xwall-uid" || psk)[:4].
func DeriveUserID(psk []byte) [UserIDLen]byte {
	h := sha512.New384()
	_, _ = h.Write([]byte("xwall-uid"))
	_, _ = h.Write(psk)
	var sum [sha512.Size384]byte
	h.Sum(sum[:0])
	var uid [UserIDLen]byte
	copy(uid[:], sum[:UserIDLen])
	return uid
}

func deriveUIDMask(sharedX25519 []byte) ([UserIDLen]byte, error) {
	var out [UserIDLen]byte
	kdf := hkdf.New(sha512.New384, sharedX25519, nil, []byte(hkdfInfoUIDMask))
	if _, err := io.ReadFull(kdf, out[:]); err != nil {
		return out, fmt.Errorf("hkdf %q: %w", hkdfInfoUIDMask, err)
	}
	return out, nil
}

func deriveKey(ikm, salt []byte, info string) ([KeyLen]byte, error) {
	var out [KeyLen]byte
	kdf := hkdf.New(sha512.New384, ikm, salt, []byte(info))
	if _, err := io.ReadFull(kdf, out[:]); err != nil {
		return out, fmt.Errorf("hkdf %q: %w", info, err)
	}
	return out, nil
}

func deriveV2Keys(sharedStatic, sharedEphem, ssMLKEM, psk []byte, transcriptHash [sha512.Size384]byte) (c2s, s2c, cliFin, srvFin [KeyLen]byte, err error) {
	var ikm [hybridIKMLen]byte
	copy(ikm[0:KeyLen], sharedStatic)
	copy(ikm[KeyLen:2*KeyLen], sharedEphem)
	copy(ikm[2*KeyLen:hybridIKMLen], ssMLKEM)
	defer clear(ikm[:])

	var salt [dataSaltLen]byte
	copy(salt[0:PSKLen], psk)
	copy(salt[PSKLen:dataSaltLen], transcriptHash[:])
	defer clear(salt[:])

	c2s, err = deriveKey(ikm[:], salt[:], hkdfInfoC2S)
	if err != nil {
		return c2s, s2c, cliFin, srvFin, err
	}
	s2c, err = deriveKey(ikm[:], salt[:], hkdfInfoS2C)
	if err != nil {
		return c2s, s2c, cliFin, srvFin, err
	}
	cliFin, err = deriveKey(ikm[:], salt[:], hkdfInfoCliFin)
	if err != nil {
		return c2s, s2c, cliFin, srvFin, err
	}
	srvFin, err = deriveKey(ikm[:], salt[:], hkdfInfoSrvFin)
	if err != nil {
		return c2s, s2c, cliFin, srvFin, err
	}
	return c2s, s2c, cliFin, srvFin, nil
}

// ClientState retains client ephemeral keys between ClientInit and ClientConfirm.
type ClientState struct {
	SessionID   [SessionIDLen]byte
	LinkID      uint32
	Role        SocketRole
	Mode        CarrierMode
	CipherSuite uint16

	C2SKey [KeyLen]byte
	S2CKey [KeyLen]byte

	ephPriv        *ecdh.PrivateKey
	sharedStatic   [KeyLen]byte
	cliFinKey      [KeyLen]byte
	psk            [PSKLen]byte
	mlkemDK        *mlkem.DecapsulationKey1024
	rawClientInit  []byte
	trConfirm      [sha512.Size384]byte
	serverAccepted bool
	confirmBuilt   bool
}

// ClearKeys scrubs sensitive ephemeral and derived keys from c.
func (c *ClientState) ClearKeys() {
	if c == nil {
		return
	}
	clear(c.C2SKey[:])
	clear(c.S2CKey[:])
	clear(c.sharedStatic[:])
	clear(c.cliFinKey[:])
	clear(c.psk[:])
	clear(c.trConfirm[:])
	clear(c.rawClientInit)
	c.ephPriv = nil
	c.mlkemDK = nil
}

// BuildClientInit constructs a v2 ClientInit message using time.Now().
func BuildClientInit(serverPub, psk []byte, sessionID [SessionIDLen]byte, role SocketRole, linkID uint32, mode CarrierMode, cipherSuite uint16) ([]byte, *ClientState, error) {
	return BuildClientInitAt(serverPub, psk, sessionID, role, linkID, mode, cipherSuite, time.Now())
}

// BuildClientInitAt constructs a v2 ClientInit message with an explicit timestamp
// for deterministic testing. The returned byte slice is owned by the caller.
func BuildClientInitAt(serverPub, psk []byte, sessionID [SessionIDLen]byte, role SocketRole, linkID uint32, mode CarrierMode, cipherSuite uint16, now time.Time) ([]byte, *ClientState, error) {
	if len(serverPub) != KeyLen {
		return nil, nil, fmt.Errorf("%w: server public key len %d", ErrPeerKey, len(serverPub))
	}
	if len(psk) != PSKLen {
		return nil, nil, fmt.Errorf("xwall crypto: psk len %d, want %d", len(psk), PSKLen)
	}
	if !role.Valid() {
		return nil, nil, ErrInvalidRole
	}
	if !mode.Valid() {
		return nil, nil, fmt.Errorf("%w: unknown carrier mode 0x%02x", ErrInvalidHandshake, uint8(mode))
	}
	if !ValidDataCipher(cipherSuite) {
		return nil, nil, fmt.Errorf("%w: unsupported cipher suite 0x%04x", ErrInvalidHandshake, cipherSuite)
	}
	if linkID == 0 {
		return nil, nil, fmt.Errorf("%w: link id must be non-zero", ErrInvalidHandshake)
	}

	spub, err := ecdh.X25519().NewPublicKey(serverPub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrPeerKey, err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ephemeral x25519: %w", err)
	}
	sharedStatic, err := eph.ECDH(spub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSharedSecret, err)
	}
	defer clear(sharedStatic)

	mlkemDK, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, fmt.Errorf("generate mlkem1024: %w", err)
	}
	mlkemEK := mlkemDK.EncapsulationKey().Bytes()

	hsKey, err := deriveKey(sharedStatic, psk, hkdfInfoHS)
	if err != nil {
		return nil, nil, err
	}
	defer clear(hsKey[:])
	aead, err := chacha20poly1305.New(hsKey[:])
	if err != nil {
		return nil, nil, fmt.Errorf("handshake aead: %w", err)
	}

	var clientNonce [32]byte
	if _, rerr := rand.Read(clientNonce[:28]); rerr != nil {
		return nil, nil, fmt.Errorf("client nonce: %w", rerr)
	}
	uid := DeriveUserID(psk)
	uidMask, err := deriveUIDMask(sharedStatic)
	if err != nil {
		return nil, nil, err
	}
	defer clear(uidMask[:])
	for i := 0; i < UserIDLen; i++ {
		clientNonce[28+i] = uid[i] ^ uidMask[i]
	}

	padLen, err := randomPadLen(HandshakeMaxPadLen)
	if err != nil {
		return nil, nil, err
	}
	authOff := clientInitMinBoxOff + padLen
	pkt := make([]byte, ClientInitMinLen+padLen)
	pkt[clientInitOffVersion] = ProtocolVersionV2
	binary.BigEndian.PutUint16(pkt[clientInitOffCipher:clientInitOffMode], cipherSuite)
	pkt[clientInitOffMode] = uint8(mode)
	pkt[clientInitOffRole] = uint8(role)
	copy(pkt[clientInitOffSessionID:clientInitOffLinkID], sessionID[:])
	binary.BigEndian.PutUint32(pkt[clientInitOffLinkID:clientInitOffNonce], linkID)
	copy(pkt[clientInitOffNonce:clientInitOffEphPub], clientNonce[:])
	copy(pkt[clientInitOffEphPub:clientInitOffMLKEMEK], eph.PublicKey().Bytes())
	copy(pkt[clientInitOffMLKEMEK:clientInitHeaderLen], mlkemEK)
	binary.BigEndian.PutUint16(pkt[clientInitOffPadLen:clientInitMinBoxOff], uint16(padLen)) // #nosec G115 -- bounded by HandshakeMaxPadLen (1024)
	if padLen > 0 {
		if _, rerr := rand.Read(pkt[clientInitMinBoxOff:authOff]); rerr != nil {
			return nil, nil, fmt.Errorf("client init pad: %w", rerr)
		}
	}

	// Transcript AAD binds every unencrypted header byte and variable padding.
	hdrHash := sha512.Sum384(pkt[:authOff])
	var plain [authPlainLen]byte
	binary.BigEndian.PutUint64(plain[0:8], uint64(now.Unix())) // #nosec G115 -- Unix timestamp
	if _, rerr := rand.Read(plain[8:16]); rerr != nil {
		return nil, nil, fmt.Errorf("auth pad: %w", rerr)
	}
	aead.Seal(pkt[authOff:authOff], clientNonce[:NonceLen], plain[:], hdrHash[:])

	st := &ClientState{
		SessionID:     sessionID,
		LinkID:        linkID,
		Role:          role,
		Mode:          mode,
		CipherSuite:   cipherSuite,
		ephPriv:       eph,
		mlkemDK:       mlkemDK,
		rawClientInit: append([]byte(nil), pkt...),
	}
	copy(st.sharedStatic[:], sharedStatic)
	copy(st.psk[:], psk)
	return pkt, st, nil
}

// AcceptServerResp validates ServerResp with full transcript binding and derives
// the hybrid C2S/S2C and confirmation keys.
func (c *ClientState) AcceptServerResp(resp []byte) error {
	if c == nil || c.ephPriv == nil || c.mlkemDK == nil {
		return ErrServerRejected
	}
	if len(resp) < ServerRespMinLen || len(resp) > ServerRespMaxLen {
		return fmt.Errorf("%w: server resp len %d out of range [%d, %d]", ErrShortPacket, len(resp), ServerRespMinLen, ServerRespMaxLen)
	}
	padLen := int(binary.BigEndian.Uint16(resp[serverRespOffPadLen:serverRespMinBoxOff]))
	if padLen > HandshakeMaxPadLen || len(resp) != ServerRespMinLen+padLen {
		return fmt.Errorf("%w: invalid server resp pad len %d for total %d", ErrInvalidHandshake, padLen, len(resp))
	}
	srvBoxOff := serverRespMinBoxOff + padLen
	if resp[serverRespOffVersion] != ProtocolVersionV2 {
		return fmt.Errorf("%w: unexpected version 0x%02x", ErrServerRejected, resp[serverRespOffVersion])
	}
	srvCipher := binary.BigEndian.Uint16(resp[serverRespOffCipher:serverRespOffNonce])
	if srvCipher != c.CipherSuite {
		return fmt.Errorf("%w: cipher mismatch 0x%04x != 0x%04x", ErrServerRejected, srvCipher, c.CipherSuite)
	}

	srvEph, err := ecdh.X25519().NewPublicKey(resp[serverRespOffEphPub:serverRespOffMLKEMCT])
	if err != nil {
		return fmt.Errorf("%w: server eph key: %w", ErrPeerKey, err)
	}
	sharedEphem, err := c.ephPriv.ECDH(srvEph)
	if err != nil {
		return fmt.Errorf("%w: server eph ecdh: %w", ErrSharedSecret, err)
	}
	defer clear(sharedEphem)

	ssMLKEM, err := c.mlkemDK.Decapsulate(resp[serverRespOffMLKEMCT:serverRespHeaderLen])
	if err != nil {
		return fmt.Errorf("%w: mlkem decapsulate: %w", ErrServerRejected, err)
	}
	defer clear(ssMLKEM)

	// Full transcript hash covers ClientInit || ServerResp header + padding.
	h := sha512.New384()
	_, _ = h.Write(c.rawClientInit)
	_, _ = h.Write(resp[:srvBoxOff])
	var trFull [sha512.Size384]byte
	h.Sum(trFull[:0])

	c2s, s2c, cliFin, srvFin, err := deriveV2Keys(c.sharedStatic[:], sharedEphem, ssMLKEM, c.psk[:], trFull)
	if err != nil {
		return err
	}
	defer clear(c2s[:])
	defer clear(s2c[:])
	defer clear(cliFin[:])
	defer clear(srvFin[:])

	srvAEAD, err := chacha20poly1305.New(srvFin[:])
	if err != nil {
		clear(c2s[:])
		clear(s2c[:])
		clear(cliFin[:])
		return fmt.Errorf("srv box aead: %w", err)
	}
	var srvPlain [srvPlainLen]byte
	if _, oerr := srvAEAD.Open(srvPlain[:0], resp[serverRespOffNonce:serverRespOffNonce+NonceLen], resp[srvBoxOff:], trFull[:]); oerr != nil {
		clear(c2s[:])
		clear(s2c[:])
		clear(cliFin[:])
		return fmt.Errorf("%w: %w", ErrHandshakeAuth, oerr)
	}
	if srvPlain[0] != statusOK {
		clear(c2s[:])
		clear(s2c[:])
		clear(cliFin[:])
		return fmt.Errorf("%w: status 0x%02x", ErrServerRejected, srvPlain[0])
	}

	// Transcript for ClientConfirm binds the entire ClientInit || ServerResp.
	_, _ = h.Write(resp[srvBoxOff:])
	h.Sum(c.trConfirm[:0])

	c.C2SKey = c2s
	c.S2CKey = s2c
	c.cliFinKey = cliFin
	c.serverAccepted = true

	clear(c.sharedStatic[:])
	clear(c.psk[:])
	clear(c.rawClientInit)
	c.rawClientInit = nil
	c.ephPriv = nil
	c.mlkemDK = nil
	return nil
}

// BuildClientConfirm produces the one-shot 32-byte ClientConfirm message bound
// to the full handshake transcript.
func (c *ClientState) BuildClientConfirm() ([]byte, error) {
	if c == nil || !c.serverAccepted || c.confirmBuilt {
		return nil, fmt.Errorf("%w: invalid state for ClientConfirm", ErrHandshakeAuth)
	}
	c.confirmBuilt = true
	defer clear(c.cliFinKey[:])

	aead, err := chacha20poly1305.New(c.cliFinKey[:])
	if err != nil {
		return nil, fmt.Errorf("client confirm aead: %w", err)
	}
	padLen, err := randomPadLen(ClientConfirmMaxPadLen)
	if err != nil {
		return nil, err
	}
	var plain [confirmPlainLen]byte
	plain[0] = statusOK
	plain[1] = 0x00
	if _, rerr := rand.Read(plain[2:]); rerr != nil {
		return nil, fmt.Errorf("client confirm pad: %w", rerr)
	}
	var zeroNonce [NonceLen]byte
	out := make([]byte, ClientConfirmMinLen+padLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(padLen)) // #nosec G115 -- bounded by ClientConfirmMaxPadLen (512)
	if padLen > 0 {
		if _, rerr := rand.Read(out[2 : 2+padLen]); rerr != nil {
			return nil, fmt.Errorf("client confirm wire pad: %w", rerr)
		}
	}
	confirmAAD := deriveConfirmAAD(c.trConfirm, out[:2+padLen])
	aead.Seal(out[2+padLen:2+padLen], zeroNonce[:], plain[:], confirmAAD[:])
	return out, nil
}

// UserCredential describes an authorized user in ServerContext.
type UserCredential struct {
	Name         string
	PSK          [PSKLen]byte
	UserID       [UserIDLen]byte
	Gen          uint64
	xmineGateKey [32]byte
	xmineUserID  [XMineUserIDLen]byte
}

func (c *UserCredential) clearSecrets() {
	clear(c.PSK[:])
	clear(c.xmineGateKey[:])
}

// PeerInfo contains authenticated session and key material for a validated Link.
type PeerInfo struct {
	UserName    string
	EphPub      [KeyLen]byte
	SessionID   [SessionIDLen]byte
	LinkID      uint32
	Role        SocketRole
	Mode        CarrierMode
	CipherSuite uint16
	Timestamp   int64
	CredGen     uint64
	PendingGen  uint64
	C2SKey      [KeyLen]byte
	S2CKey      [KeyLen]byte
	InitialRTT  time.Duration
}

// ClearKeys zeroes C2SKey and S2CKey inside p.
func (p *PeerInfo) ClearKeys() {
	if p == nil {
		return
	}
	clear(p.C2SKey[:])
	clear(p.S2CKey[:])
}

// PendingServerHandshake holds ephemeral server state between AcceptClientInit
// and CompleteClientConfirm.
type PendingServerHandshake struct {
	UserName    string
	EphPub      [KeyLen]byte
	SessionID   [SessionIDLen]byte
	LinkID      uint32
	Role        SocketRole
	Mode        CarrierMode
	CipherSuite uint16
	Timestamp   int64
	CredGen     uint64
	PendingGen  uint64

	c2sKey    [KeyLen]byte
	s2cKey    [KeyLen]byte
	cliFinKey [KeyLen]byte
	trConfirm [sha512.Size384]byte
	completed bool
}

// ClearKeys scrubs all key material held by p.
func (p *PendingServerHandshake) ClearKeys() {
	if p == nil {
		return
	}
	clear(p.c2sKey[:])
	clear(p.s2cKey[:])
	clear(p.cliFinKey[:])
	clear(p.trConfirm[:])
}

// ServerContext validates incoming v2 handshakes for one server static keypair
// and a dynamically managed set of user credentials.
type ServerContext struct {
	priv      *ecdh.PrivateKey
	serverPub [KeyLen]byte
	Replay    *ReplayCache

	usersMu        sync.RWMutex
	usersByID      map[[UserIDLen]byte][]UserCredential
	usersByXMineID map[[XMineUserIDLen]byte][]UserCredential
	usersByName    map[string]UserCredential
	usersByPSK     map[[sha512.Size384]byte]string
	nextCredGen    uint64
	checkUserQuota func(userName string, sessionID [SessionIDLen]byte) error
}

// NewServerContext creates a single-user ServerContext for user "default".
func NewServerContext(privKey, psk []byte) (*ServerContext, error) {
	if len(psk) != PSKLen {
		return nil, fmt.Errorf("xwall crypto: psk len %d, want %d", len(psk), PSKLen)
	}
	var pskArr [PSKLen]byte
	copy(pskArr[:], psk)
	return NewServerContextWithUsers(privKey, []UserCredential{{
		Name:   "default",
		PSK:    pskArr,
		UserID: DeriveUserID(pskArr[:]),
	}})
}

// NewServerContextWithUsers creates a ServerContext from an initial user list.
func NewServerContextWithUsers(privKey []byte, creds []UserCredential) (*ServerContext, error) {
	if len(privKey) != KeyLen {
		return nil, fmt.Errorf("xwall crypto: server private key len %d, want %d", len(privKey), KeyLen)
	}
	if len(creds) > MaxUsers {
		return nil, ErrTooManyUsers
	}
	priv, err := ecdh.X25519().NewPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("xwall crypto: invalid server private key: %w", err)
	}
	ctx := &ServerContext{
		priv:           priv,
		Replay:         NewReplayCache(),
		usersByID:      make(map[[UserIDLen]byte][]UserCredential, len(creds)),
		usersByXMineID: make(map[[XMineUserIDLen]byte][]UserCredential, len(creds)),
		usersByName:    make(map[string]UserCredential, len(creds)),
		usersByPSK:     make(map[[sha512.Size384]byte]string, len(creds)),
	}
	copy(ctx.serverPub[:], priv.PublicKey().Bytes())
	for _, u := range creds {
		if _, err := ctx.AddUser(u.Name, u.PSK); err != nil {
			ctx.ClearKeys()
			return nil, err
		}
	}
	return ctx, nil
}

// ClearKeys scrubs server credential state when shutting down.
func (s *ServerContext) ClearKeys() {
	if s == nil {
		return
	}
	s.usersMu.Lock()
	for _, list := range s.usersByID {
		for i := range list {
			clear(list[i].PSK[:])
			clear(list[i].xmineGateKey[:])
		}
	}
	for _, list := range s.usersByXMineID {
		for i := range list {
			clear(list[i].PSK[:])
			clear(list[i].xmineGateKey[:])
		}
	}
	for k, c := range s.usersByName {
		clear(c.PSK[:])
		clear(c.xmineGateKey[:])
		s.usersByName[k] = c
	}
	clear(s.usersByName)
	clear(s.usersByPSK)
	clear(s.usersByID)
	clear(s.usersByXMineID)
	clear(s.serverPub[:])
	s.priv = nil
	s.usersMu.Unlock()
}

// AddUser registers a named user credential dynamically.
func (s *ServerContext) AddUser(name string, psk [PSKLen]byte) (UserCredential, error) {
	if name == "" {
		name = "default"
	}
	gateKey, gerr := DeriveXMineGateKey(psk[:])
	if gerr != nil {
		return UserCredential{}, gerr
	}
	cred := UserCredential{
		Name:         name,
		PSK:          psk,
		UserID:       DeriveUserID(psk[:]),
		xmineGateKey: gateKey,
		xmineUserID:  DeriveXMineUserID(psk[:]),
	}
	s.usersMu.Lock()
	defer s.usersMu.Unlock()
	if _, exists := s.usersByName[name]; exists {
		return UserCredential{}, ErrUserExists
	}
	pskDigest := sha512.Sum384(psk[:])
	defer clear(pskDigest[:])
	if _, dupPSK := s.usersByPSK[pskDigest]; dupPSK {
		return UserCredential{}, ErrDuplicatePSK
	}
	if len(s.usersByName) >= MaxUsers {
		return UserCredential{}, ErrTooManyUsers
	}
	s.nextCredGen++
	cred.Gen = s.nextCredGen
	s.usersByName[name] = cred
	s.usersByPSK[pskDigest] = name
	s.usersByID[cred.UserID] = append(s.usersByID[cred.UserID], cred)
	s.usersByXMineID[cred.xmineUserID] = append(s.usersByXMineID[cred.xmineUserID], cred)
	return cred, nil
}

// DeleteUser removes a named user credential and returns true if it existed.
func (s *ServerContext) DeleteUser(name string) bool {
	s.usersMu.Lock()
	defer s.usersMu.Unlock()
	cred, exists := s.usersByName[name]
	if !exists {
		return false
	}
	s.usersByName[name] = UserCredential{}
	delete(s.usersByName, name)
	pskDigest := sha512.Sum384(cred.PSK[:])
	delete(s.usersByPSK, pskDigest)
	clear(pskDigest[:])
	clear(cred.PSK[:])
	clear(cred.xmineGateKey[:])
	list := s.usersByID[cred.UserID]
	filtered := list[:0]
	for _, c := range list {
		if c.Name != name {
			filtered = append(filtered, c)
		}
	}
	for i := len(filtered); i < len(list); i++ {
		clear(list[i].PSK[:])
		clear(list[i].xmineGateKey[:])
		list[i] = UserCredential{}
	}
	if len(filtered) == 0 {
		delete(s.usersByID, cred.UserID)
	} else {
		s.usersByID[cred.UserID] = filtered
	}
	xlist := s.usersByXMineID[cred.xmineUserID]
	xfiltered := xlist[:0]
	for _, c := range xlist {
		if c.Name != name {
			xfiltered = append(xfiltered, c)
		}
	}
	for i := len(xfiltered); i < len(xlist); i++ {
		clear(xlist[i].PSK[:])
		clear(xlist[i].xmineGateKey[:])
		xlist[i] = UserCredential{}
	}
	if len(xfiltered) == 0 {
		delete(s.usersByXMineID, cred.xmineUserID)
	} else {
		s.usersByXMineID[cred.xmineUserID] = xfiltered
	}
	return true
}

// ReplaceUsers atomically replaces the user credential set, validating MaxUsers
// and rejecting duplicate names or duplicate PSKs before applying any change.
func (s *ServerContext) ReplaceUsers(creds []UserCredential) (added, removedOrRotated []string, err error) {
	if len(creds) > MaxUsers {
		return nil, nil, ErrTooManyUsers
	}
	prepped := make([]UserCredential, len(creds))
	seenNames := make(map[string]struct{}, len(creds))
	seenPSKs := make(map[[sha512.Size384]byte]struct{}, len(creds))
	newByName := make(map[string]UserCredential, len(creds))
	defer func() {
		for i := range prepped {
			clear(prepped[i].PSK[:])
			clear(prepped[i].xmineGateKey[:])
		}
		for k, c := range newByName {
			clear(c.PSK[:])
			clear(c.xmineGateKey[:])
			newByName[k] = c
		}
		clear(newByName)
		clear(seenPSKs)
	}()
	for i, u := range creds {
		if u.Name == "" {
			u.Name = "default"
		}
		if _, dup := seenNames[u.Name]; dup {
			return nil, nil, fmt.Errorf("%w: %q", ErrUserExists, u.Name)
		}
		pskDigest := sha512.Sum384(u.PSK[:])
		if _, dup := seenPSKs[pskDigest]; dup {
			clear(pskDigest[:])
			return nil, nil, fmt.Errorf("%w: user %q", ErrDuplicatePSK, u.Name)
		}
		seenNames[u.Name] = struct{}{}
		seenPSKs[pskDigest] = struct{}{}
		clear(pskDigest[:])
		u.UserID = DeriveUserID(u.PSK[:])
		u.xmineUserID = DeriveXMineUserID(u.PSK[:])
		gateKey, gerr := DeriveXMineGateKey(u.PSK[:])
		if gerr != nil {
			return nil, nil, gerr
		}
		u.xmineGateKey = gateKey
		prepped[i] = u
		newByName[u.Name] = u
	}

	s.usersMu.Lock()
	defer s.usersMu.Unlock()

	for name, oldCred := range s.usersByName {
		newCred, ok := newByName[name]
		if !ok || subtle.ConstantTimeCompare(oldCred.PSK[:], newCred.PSK[:]) != 1 {
			removedOrRotated = append(removedOrRotated, name)
		}
	}

	byID := make(map[[UserIDLen]byte][]UserCredential, len(prepped))
	byXMineID := make(map[[XMineUserIDLen]byte][]UserCredential, len(prepped))
	byName := make(map[string]UserCredential, len(prepped))
	byPSK := make(map[[sha512.Size384]byte]string, len(prepped))
	for _, u := range prepped {
		if oldCred, ok := s.usersByName[u.Name]; ok && subtle.ConstantTimeCompare(oldCred.PSK[:], u.PSK[:]) == 1 {
			u.Gen = oldCred.Gen
		} else {
			s.nextCredGen++
			u.Gen = s.nextCredGen
			if !ok {
				added = append(added, u.Name)
			}
		}
		byName[u.Name] = u
		pskDigest := sha512.Sum384(u.PSK[:])
		byPSK[pskDigest] = u.Name
		clear(pskDigest[:])
		byID[u.UserID] = append(byID[u.UserID], u)
		byXMineID[u.xmineUserID] = append(byXMineID[u.xmineUserID], u)
	}

	for _, list := range s.usersByID {
		for i := range list {
			clear(list[i].PSK[:])
			clear(list[i].xmineGateKey[:])
		}
	}
	for _, list := range s.usersByXMineID {
		for i := range list {
			clear(list[i].PSK[:])
			clear(list[i].xmineGateKey[:])
		}
	}
	for k, oldCred := range s.usersByName {
		clear(oldCred.PSK[:])
		clear(oldCred.xmineGateKey[:])
		s.usersByName[k] = oldCred
	}
	s.usersByName = byName
	s.usersByPSK = byPSK
	s.usersByID = byID
	s.usersByXMineID = byXMineID
	sort.Strings(added)
	sort.Strings(removedOrRotated)
	return added, removedOrRotated, nil
}

// IsCredentialActive reports whether user name is active with credGen.
func (s *ServerContext) IsCredentialActive(name string, credGen uint64) bool {
	s.usersMu.RLock()
	cred, ok := s.usersByName[name]
	s.usersMu.RUnlock()
	return ok && cred.Gen == credGen
}

// HasUser reports whether a user with name is registered.
func (s *ServerContext) HasUser(name string) bool {
	s.usersMu.RLock()
	_, ok := s.usersByName[name]
	s.usersMu.RUnlock()
	return ok
}

// UserNames returns a sorted slice of registered user names.
func (s *ServerContext) UserNames() []string {
	s.usersMu.RLock()
	names := make([]string, 0, len(s.usersByName))
	for name := range s.usersByName {
		names = append(names, name)
	}
	s.usersMu.RUnlock()
	sort.Strings(names)
	return names
}

// UserCount returns the number of currently registered users.
func (s *ServerContext) UserCount() int {
	if s == nil {
		return 0
	}
	s.usersMu.RLock()
	n := len(s.usersByName)
	s.usersMu.RUnlock()
	return n
}

// DeriveUserTags maps each registered user's PSK through derive without
// exposing raw PSK bytes outside ServerContext, returning tag -> userName.
func (s *ServerContext) DeriveUserTags(derive func(psk []byte) string) map[string]string {
	if s == nil || derive == nil {
		return nil
	}
	s.usersMu.RLock()
	out := make(map[string]string, len(s.usersByName))
	for name, cred := range s.usersByName {
		out[derive(cred.PSK[:])] = name
	}
	s.usersMu.RUnlock()
	return out
}

// PublicKey returns the server static X25519 public key bytes.
func (s *ServerContext) PublicKey() []byte {
	if s == nil {
		return nil
	}
	s.usersMu.RLock()
	priv := s.priv
	s.usersMu.RUnlock()
	if priv == nil {
		return nil
	}
	out := make([]byte, KeyLen)
	copy(out, priv.PublicKey().Bytes())
	return out
}

// SetUserQuotaChecker installs an optional callback invoked after ClientInit
// authentication and timestamp validation, before ML-KEM-1024 encapsulation,
// so over-quota new sessions can be rejected without spending KEM CPU.
func (s *ServerContext) SetUserQuotaChecker(fn func(userName string, sessionID [SessionIDLen]byte) error) {
	if s == nil {
		return
	}
	s.usersMu.Lock()
	s.checkUserQuota = fn
	s.usersMu.Unlock()
}

// AcceptClientInit authenticates ClientInit, records a pending anti-replay
// entry (never touching the committed cache until ClientConfirm succeeds),
// encapsulates ML-KEM-1024, derives hybrid keys, and builds ServerResp.
func (s *ServerContext) AcceptClientInit(pkt []byte, now time.Time) ([]byte, *PendingServerHandshake, error) {
	return s.AcceptClientInitWithPendingTTL(pkt, now, PendingReplayTTL)
}

// AcceptClientInitWithPendingTTL behaves like AcceptClientInit with an explicit
// pending anti-replay TTL (e.g. AsyncStoragePendingReplayTTL for async storage
// carriers whose handshake timeout is AsyncStorageHandshakeTTL).
func (s *ServerContext) AcceptClientInitWithPendingTTL(pkt []byte, now time.Time, pendingTTL time.Duration) ([]byte, *PendingServerHandshake, error) {
	if s == nil {
		return nil, nil, ErrHandshakeAuth
	}
	s.usersMu.RLock()
	priv := s.priv
	s.usersMu.RUnlock()
	if priv == nil {
		return nil, nil, ErrHandshakeAuth
	}
	if len(pkt) < ClientInitMinLen || len(pkt) > ClientInitMaxLen {
		return nil, nil, fmt.Errorf("%w: client init len %d out of range [%d, %d]", ErrShortPacket, len(pkt), ClientInitMinLen, ClientInitMaxLen)
	}
	padLen := int(binary.BigEndian.Uint16(pkt[clientInitOffPadLen:clientInitMinBoxOff]))
	if padLen > HandshakeMaxPadLen || len(pkt) != ClientInitMinLen+padLen {
		return nil, nil, fmt.Errorf("%w: invalid client init pad len %d for total %d", ErrInvalidHandshake, padLen, len(pkt))
	}
	authOff := clientInitMinBoxOff + padLen
	if pkt[clientInitOffVersion] != ProtocolVersionV2 {
		return nil, nil, fmt.Errorf("%w: unexpected version 0x%02x", ErrInvalidHandshake, pkt[clientInitOffVersion])
	}
	cipherSuite := binary.BigEndian.Uint16(pkt[clientInitOffCipher:clientInitOffMode])
	if !ValidDataCipher(cipherSuite) {
		return nil, nil, fmt.Errorf("%w: unsupported cipher 0x%04x", ErrInvalidHandshake, cipherSuite)
	}
	mode := CarrierMode(pkt[clientInitOffMode])
	if !mode.Valid() {
		return nil, nil, fmt.Errorf("%w: invalid carrier mode 0x%02x", ErrInvalidHandshake, uint8(mode))
	}
	role := SocketRole(pkt[clientInitOffRole])
	if !role.Valid() {
		return nil, nil, ErrInvalidRole
	}
	linkID := binary.BigEndian.Uint32(pkt[clientInitOffLinkID:clientInitOffNonce])
	if linkID == 0 {
		return nil, nil, fmt.Errorf("%w: zero link id", ErrInvalidHandshake)
	}

	clientNonce := pkt[clientInitOffNonce:clientInitOffEphPub]
	ephBytes := pkt[clientInitOffEphPub:clientInitOffMLKEMEK]
	mlkemEK := pkt[clientInitOffMLKEMEK:clientInitHeaderLen]
	authBox := pkt[authOff:]

	eph, err := ecdh.X25519().NewPublicKey(ephBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrPeerKey, err)
	}
	sharedStatic, err := priv.ECDH(eph)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSharedSecret, err)
	}
	defer clear(sharedStatic)

	uidMask, err := deriveUIDMask(sharedStatic)
	if err != nil {
		return nil, nil, err
	}
	defer clear(uidMask[:])
	var uid [UserIDLen]byte
	for i := 0; i < UserIDLen; i++ {
		uid[i] = clientNonce[28+i] ^ uidMask[i]
	}

	hdrHash := sha512.Sum384(pkt[:authOff])
	var plain [authPlainLen]byte
	var stackCands [4]UserCredential
	s.usersMu.RLock()
	candidates := append(stackCands[:0], s.usersByID[uid]...)
	s.usersMu.RUnlock()
	defer func() {
		for i := range stackCands {
			stackCands[i].clearSecrets()
		}
		for i := range candidates {
			candidates[i].clearSecrets()
		}
	}()

	if len(candidates) == 0 {
		// Constant-work dummy HKDF + AEAD open to prevent UserID timing leaks.
		var dummyPSK [PSKLen]byte
		if dummyKey, kerr := deriveKey(sharedStatic, dummyPSK[:], hkdfInfoHS); kerr == nil {
			if dummyAEAD, aerr := chacha20poly1305.New(dummyKey[:]); aerr == nil {
				_, _ = dummyAEAD.Open(plain[:0], clientNonce[:NonceLen], authBox, hdrHash[:])
			}
			clear(dummyKey[:])
		}
		return nil, nil, fmt.Errorf("%w: unknown user id", ErrHandshakeAuth)
	}

	var matched UserCredential
	matchedOK := false
	for i := range candidates {
		cand := &candidates[i]
		hsKey, kerr := deriveKey(sharedStatic, cand.PSK[:], hkdfInfoHS)
		if kerr != nil {
			for j := range candidates {
				candidates[j].clearSecrets()
			}
			matched.clearSecrets()
			return nil, nil, kerr
		}
		aead, aerr := chacha20poly1305.New(hsKey[:])
		clear(hsKey[:])
		if aerr != nil {
			for j := range candidates {
				candidates[j].clearSecrets()
			}
			matched.clearSecrets()
			return nil, nil, fmt.Errorf("handshake aead: %w", aerr)
		}
		if _, oerr := aead.Open(plain[:0], clientNonce[:NonceLen], authBox, hdrHash[:]); oerr == nil {
			matched = *cand
			matchedOK = true
			break
		}
	}
	for i := range candidates {
		candidates[i].clearSecrets()
	}
	defer matched.clearSecrets()
	if !matchedOK {
		return nil, nil, fmt.Errorf("%w: credential mismatch", ErrHandshakeAuth)
	}

	ts := int64(binary.BigEndian.Uint64(plain[0:8])) // #nosec G115 -- signed Unix seconds
	nowSec := now.Unix()
	maxSkew := int64(MaxClockSkew / time.Second)
	if ts < nowSec-maxSkew || ts > nowSec+maxSkew {
		return nil, nil, fmt.Errorf("%w: ts %d outside [%d, %d]", ErrClockSkew, ts, nowSec-maxSkew, nowSec+maxSkew)
	}

	s.usersMu.RLock()
	quotaFn := s.checkUserQuota
	s.usersMu.RUnlock()
	if quotaFn != nil {
		var sessID [SessionIDLen]byte
		copy(sessID[:], pkt[clientInitOffSessionID:clientInitOffLinkID])
		if qerr := quotaFn(matched.Name, sessID); qerr != nil {
			return nil, nil, qerr
		}
	}

	var ephPub [KeyLen]byte
	copy(ephPub[:], ephBytes)
	pendingGen, replay := s.Replay.BeginPendingWithTTL(matched.Name, ephPub, ts, now, pendingTTL)
	if replay {
		return nil, nil, ErrReplayDetected
	}

	ek, err := mlkem.NewEncapsulationKey1024(mlkemEK)
	if err != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		return nil, nil, fmt.Errorf("%w: mlkem key: %w", ErrPeerKey, err)
	}
	ssMLKEM, mlkemCT := ek.Encapsulate()
	defer clear(ssMLKEM)

	srvEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		return nil, nil, fmt.Errorf("server ephemeral x25519: %w", err)
	}
	sharedEphem, err := srvEph.ECDH(eph)
	if err != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		return nil, nil, fmt.Errorf("%w: server eph ecdh: %w", ErrSharedSecret, err)
	}
	defer clear(sharedEphem)

	srvPadLen, err := randomPadLen(HandshakeMaxPadLen)
	if err != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		return nil, nil, err
	}
	srvBoxOff := serverRespMinBoxOff + srvPadLen
	resp := make([]byte, ServerRespMinLen+srvPadLen)
	resp[serverRespOffVersion] = ProtocolVersionV2
	binary.BigEndian.PutUint16(resp[serverRespOffCipher:serverRespOffNonce], cipherSuite)
	if _, rerr := rand.Read(resp[serverRespOffNonce:serverRespOffEphPub]); rerr != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		return nil, nil, fmt.Errorf("server nonce: %w", rerr)
	}
	copy(resp[serverRespOffEphPub:serverRespOffMLKEMCT], srvEph.PublicKey().Bytes())
	copy(resp[serverRespOffMLKEMCT:serverRespHeaderLen], mlkemCT)
	binary.BigEndian.PutUint16(resp[serverRespOffPadLen:serverRespMinBoxOff], uint16(srvPadLen)) // #nosec G115 -- bounded by HandshakeMaxPadLen (1024)
	if srvPadLen > 0 {
		if _, rerr := rand.Read(resp[serverRespMinBoxOff:srvBoxOff]); rerr != nil {
			s.Replay.AbortPending(ephPub, ts, pendingGen)
			return nil, nil, fmt.Errorf("server resp pad: %w", rerr)
		}
	}

	h := sha512.New384()
	_, _ = h.Write(pkt)
	_, _ = h.Write(resp[:srvBoxOff])
	var trFull [sha512.Size384]byte
	h.Sum(trFull[:0])

	c2s, s2c, cliFin, srvFin, err := deriveV2Keys(sharedStatic, sharedEphem, ssMLKEM, matched.PSK[:], trFull)
	if err != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		return nil, nil, err
	}
	defer clear(c2s[:])
	defer clear(s2c[:])
	defer clear(cliFin[:])
	defer clear(srvFin[:])

	srvAEAD, err := chacha20poly1305.New(srvFin[:])
	if err != nil {
		s.Replay.AbortPending(ephPub, ts, pendingGen)
		clear(c2s[:])
		clear(s2c[:])
		clear(cliFin[:])
		return nil, nil, fmt.Errorf("srv box aead: %w", err)
	}
	var srvPlain [srvPlainLen]byte
	srvPlain[0] = statusOK
	srvAEAD.Seal(resp[srvBoxOff:srvBoxOff], resp[serverRespOffNonce:serverRespOffNonce+NonceLen], srvPlain[:], trFull[:]) // #nosec G407 -- nonce slice is CSPRNG-populated right above at line 1037

	_, _ = h.Write(resp[srvBoxOff:])
	var trConfirm [sha512.Size384]byte
	h.Sum(trConfirm[:0])

	pending := &PendingServerHandshake{
		UserName:    matched.Name,
		EphPub:      ephPub,
		LinkID:      linkID,
		Role:        role,
		Mode:        mode,
		CipherSuite: cipherSuite,
		Timestamp:   ts,
		CredGen:     matched.Gen,
		PendingGen:  pendingGen,
		c2sKey:      c2s,
		s2cKey:      s2c,
		cliFinKey:   cliFin,
		trConfirm:   trConfirm,
	}
	copy(pending.SessionID[:], pkt[clientInitOffSessionID:clientInitOffLinkID])
	return resp, pending, nil
}

// CompleteClientConfirm verifies ClientConfirm against pending and commits the
// anti-replay entry only on success.
func (s *ServerContext) CompleteClientConfirm(pending *PendingServerHandshake, confirm []byte, now time.Time) (*PeerInfo, error) {
	if pending == nil || pending.completed {
		return nil, ErrHandshakeAuth
	}
	pending.completed = true
	defer pending.ClearKeys()

	if len(confirm) < ClientConfirmMinLen || len(confirm) > ClientConfirmMaxLen {
		s.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		return nil, fmt.Errorf("%w: client confirm len %d", ErrShortPacket, len(confirm))
	}
	padLen := int(binary.BigEndian.Uint16(confirm[0:2]))
	if padLen > ClientConfirmMaxPadLen || len(confirm) != ClientConfirmMinLen+padLen {
		s.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		return nil, fmt.Errorf("%w: invalid client confirm pad len %d for total %d", ErrInvalidHandshake, padLen, len(confirm))
	}
	aead, err := chacha20poly1305.New(pending.cliFinKey[:])
	if err != nil {
		s.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		return nil, fmt.Errorf("client confirm aead: %w", err)
	}
	confirmAAD := deriveConfirmAAD(pending.trConfirm, confirm[:2+padLen])
	var zeroNonce [NonceLen]byte
	var plain [confirmPlainLen]byte
	if _, oerr := aead.Open(plain[:0], zeroNonce[:], confirm[2+padLen:], confirmAAD[:]); oerr != nil {
		s.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		return nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, oerr)
	}
	if plain[0] != statusOK {
		s.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		return nil, fmt.Errorf("%w: bad confirm status 0x%02x", ErrHandshakeAuth, plain[0])
	}

	if s.Replay.Commit(pending.UserName, pending.EphPub, pending.Timestamp, pending.PendingGen, now) {
		return nil, ErrReplayDetected
	}

	return &PeerInfo{
		UserName:    pending.UserName,
		EphPub:      pending.EphPub,
		SessionID:   pending.SessionID,
		LinkID:      pending.LinkID,
		Role:        pending.Role,
		Mode:        pending.Mode,
		CipherSuite: pending.CipherSuite,
		Timestamp:   pending.Timestamp,
		CredGen:     pending.CredGen,
		C2SKey:      pending.c2sKey,
		S2CKey:      pending.s2cKey,
	}, nil
}

func handshakeTTLForLink(link carrier.Link) time.Duration {
	if link != nil && link.Capabilities().AsyncStorage {
		return AsyncStorageHandshakeTTL
	}
	return defaultHandshakeTTL
}

func pendingReplayTTLForLink(link carrier.Link) time.Duration {
	if link != nil && link.Capabilities().AsyncStorage {
		return AsyncStoragePendingReplayTTL
	}
	return PendingReplayTTL
}

// ClientHandshakeLink runs the full v2 E2E handshake over link and returns a
// ready Sealer, Opener, and measured handshake RTT.
func ClientHandshakeLink(ctx context.Context, link carrier.Link, serverPub, psk []byte, sessionID [SessionIDLen]byte, mode CarrierMode, cipherSuite uint16) (*Sealer, *Opener, time.Duration, error) {
	caps := link.Capabilities()
	role := RoleFromDirection(caps.Direction)
	initPkt, st, err := BuildClientInit(serverPub, psk, sessionID, role, link.ID(), mode, cipherSuite)
	if err != nil {
		return nil, nil, 0, err
	}
	defer st.ClearKeys()

	hsCtx, cancel := context.WithTimeout(ctx, handshakeTTLForLink(link))
	defer cancel()

	start := time.Now()
	if serr := link.SendBatch(hsCtx, initPkt); serr != nil {
		return nil, nil, 0, fmt.Errorf("send client init: %w", serr)
	}
	var respBuf [ServerRespMaxLen + 64]byte
	n, err := link.RecvBatch(hsCtx, respBuf[:])
	if err != nil {
		return nil, nil, 0, fmt.Errorf("recv server resp: %w", err)
	}
	rtt := time.Since(start)
	if rtt <= 0 {
		rtt = time.Microsecond
	}
	if rp, ok := link.(carrier.RTTProvider); ok {
		if linkRTT := rp.InitialRTT(); linkRTT > 0 {
			rtt = linkRTT
		}
	}
	if aerr := st.AcceptServerResp(respBuf[:n]); aerr != nil {
		return nil, nil, 0, aerr
	}
	confirmPkt, err := st.BuildClientConfirm()
	if err != nil {
		return nil, nil, 0, err
	}
	if serr := link.SendBatch(hsCtx, confirmPkt); serr != nil {
		return nil, nil, 0, fmt.Errorf("send client confirm: %w", serr)
	}

	sealer, err := NewSealerWithCipher(st.C2SKey[:], cipherSuite)
	if err != nil {
		return nil, nil, 0, err
	}
	opener, err := NewOpenerWithCipher(st.S2CKey[:], cipherSuite)
	if err != nil {
		sealer.ClearKeys()
		return nil, nil, 0, err
	}
	return sealer, opener, rtt, nil
}

// ServerHandshakeLink runs the full server-side v2 E2E handshake over link and
// returns PeerInfo, Sealer, and Opener.
func ServerHandshakeLink(ctx context.Context, link carrier.Link, srvCtx *ServerContext) (*PeerInfo, *Sealer, *Opener, error) {
	hsCtx, cancel := context.WithTimeout(ctx, handshakeTTLForLink(link))
	defer cancel()

	var initBuf [ClientInitMaxLen + 64]byte
	n, err := link.RecvBatch(hsCtx, initBuf[:])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("recv client init: %w", err)
	}
	resp, pending, err := srvCtx.AcceptClientInitWithPendingTTL(initBuf[:n], time.Now(), pendingReplayTTLForLink(link))
	if err != nil {
		return nil, nil, nil, err
	}
	if serr := link.SendBatch(hsCtx, resp); serr != nil {
		srvCtx.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		pending.ClearKeys()
		return nil, nil, nil, fmt.Errorf("send server resp: %w", serr)
	}
	var confirmBuf [ClientConfirmMaxLen + 64]byte
	cn, err := link.RecvBatch(hsCtx, confirmBuf[:])
	if err != nil {
		srvCtx.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
		pending.ClearKeys()
		return nil, nil, nil, fmt.Errorf("recv client confirm: %w", err)
	}
	peer, err := srvCtx.CompleteClientConfirm(pending, confirmBuf[:cn], time.Now())
	if err != nil {
		return nil, nil, nil, err
	}
	sealer, err := NewSealerWithCipher(peer.S2CKey[:], peer.CipherSuite)
	if err != nil {
		peer.ClearKeys()
		return nil, nil, nil, err
	}
	opener, err := NewOpenerWithCipher(peer.C2SKey[:], peer.CipherSuite)
	if err != nil {
		sealer.ClearKeys()
		peer.ClearKeys()
		return nil, nil, nil, err
	}
	peer.ClearKeys()
	return peer, sealer, opener, nil
}

func randomPadLen(maxPad int) (int, error) {
	if maxPad <= 0 {
		return 0, nil
	}
	span := uint32(maxPad) + 1 // #nosec G115 -- small positive constant (<= 1024)
	limit := (65536 / span) * span
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("handshake random pad length: %w", err)
		}
		v := uint32(binary.BigEndian.Uint16(b[:]))
		if v < limit {
			return int(v % span), nil
		}
	}
}

func deriveConfirmAAD(trConfirm [sha512.Size384]byte, padHeader []byte) [sha512.Size384]byte {
	h := sha512.New384()
	_, _ = h.Write(trConfirm[:])
	_, _ = h.Write(padHeader)
	var out [sha512.Size384]byte
	h.Sum(out[:0])
	return out
}

// ---- Pending -> Committed Anti-Replay Cache ----

type replayKey [KeyLen + 8]byte

type pendingEntry struct {
	key     replayKey
	user    string
	gen     uint64
	expires time.Time
}

type committedEntry struct {
	key     replayKey
	user    string
	expires time.Time
	userEl  *list.Element
}

// ReplayCache provides two-phase pending->committed handshake replay defense
// with ReplayTTL = 2*MaxClockSkew + 60s, monotonic floor protection against NTP
// rollbacks, per-user quotas enforced in both single-user and multi-user modes,
// and isolated noisy-user eviction so one user cannot block others.
type ReplayCache struct {
	mu            sync.Mutex
	procStart     time.Time
	testClock     func() time.Time
	ll            *list.List
	items         map[replayKey]*list.Element
	userLists     map[string]*list.List
	ttl           time.Duration
	max           int
	maxPerUser    int
	pendingLL     *list.List
	pendingItems  map[replayKey]*list.Element
	pendingByUser map[string]*list.List
	pendingTTL    time.Duration
	pendingMax    int
	pendingUser   int
	nextGen       uint64
}

// NewReplayCache constructs a ReplayCache with production defaults.
func NewReplayCache() *ReplayCache {
	return NewReplayCacheWithBounds(ReplayTTL, replayMaxEntries, replayMaxPerUser)
}

// NewReplayCacheWithBounds constructs a ReplayCache with explicit capacity
// bounds (intended for unit tests verifying isolation and eviction).
func NewReplayCacheWithBounds(ttl time.Duration, maxEntries, maxPerUser int) *ReplayCache {
	if ttl <= 0 {
		ttl = ReplayTTL
	}
	if maxEntries <= 0 {
		maxEntries = replayMaxEntries
	}
	if maxPerUser <= 0 {
		maxPerUser = replayMaxPerUser
	}
	return &ReplayCache{
		procStart:     time.Now(),
		ll:            list.New(),
		items:         make(map[replayKey]*list.Element, 1024),
		userLists:     make(map[string]*list.List),
		ttl:           ttl,
		max:           maxEntries,
		maxPerUser:    maxPerUser,
		pendingLL:     list.New(),
		pendingItems:  make(map[replayKey]*list.Element, 256),
		pendingByUser: make(map[string]*list.List),
		pendingTTL:    PendingReplayTTL,
		pendingMax:    pendingMaxEntries,
		pendingUser:   pendingMaxPerUser,
	}
}

func makeReplayKey(ephPub [KeyLen]byte, ts int64) replayKey {
	var key replayKey
	copy(key[0:32], ephPub[:])
	binary.BigEndian.PutUint64(key[32:40], uint64(ts)) // #nosec G115 -- validated UTC timestamp
	return key
}

// SetMonoClockForTest injects a synthetic monotonic clock for unit tests.
func (c *ReplayCache) SetMonoClockForTest(fn func() time.Time) {
	c.mu.Lock()
	c.testClock = fn
	c.mu.Unlock()
}

func (c *ReplayCache) monotonicNowLocked() time.Time {
	if c.testClock != nil {
		return c.testClock()
	}
	return c.procStart.Add(time.Since(c.procStart))
}

// BeginPending records an unconfirmed handshake into the short-lived pending
// table without consuming committed cache capacity. Returns a non-zero
// ownership generation token when newly inserted, or (0, true) if (ephPub, ts)
// is already committed or currently pending.
func (c *ReplayCache) BeginPending(user string, ephPub [KeyLen]byte, ts int64, now time.Time) (uint64, bool) {
	return c.BeginPendingWithTTL(user, ephPub, ts, now, c.pendingTTL)
}

// BeginPendingWithTTL records an unconfirmed handshake into the pending table
// with an explicit pending TTL (falling back to c.pendingTTL when <= 0).
func (c *ReplayCache) BeginPendingWithTTL(user string, ephPub [KeyLen]byte, ts int64, _ time.Time, pendingTTL time.Duration) (uint64, bool) {
	if user == "" {
		user = "default"
	}
	if pendingTTL <= 0 {
		pendingTTL = c.pendingTTL
	}
	key := makeReplayKey(ephPub, ts)

	c.mu.Lock()
	defer c.mu.Unlock()
	effNow := c.monotonicNowLocked()
	c.sweepLocked(effNow)

	if _, ok := c.items[key]; ok {
		return 0, true
	}
	if _, ok := c.pendingItems[key]; ok {
		return 0, true
	}

	// Enforce per-user pending cap via isolated FIFO eviction so uncompleted
	// handshakes for one user never fill the global cache or block others.
	ul := c.pendingByUser[user]
	if ul == nil {
		ul = list.New()
		c.pendingByUser[user] = ul
	}
	for ul.Len() >= c.pendingUser {
		front := ul.Back()
		if front == nil {
			break
		}
		pk := front.Value.(replayKey)
		c.removePendingKeyLocked(pk)
	}
	for c.pendingLL.Len() >= c.pendingMax {
		back := c.pendingLL.Back()
		if back == nil {
			break
		}
		c.removePendingKeyLocked(back.Value.(pendingEntry).key)
	}

	c.nextGen++
	gen := c.nextGen
	ent := pendingEntry{key: key, user: user, gen: gen, expires: effNow.Add(pendingTTL)}
	var el *list.Element
	for cur := c.pendingLL.Front(); cur != nil; cur = cur.Next() {
		if !ent.expires.Before(cur.Value.(pendingEntry).expires) {
			el = c.pendingLL.InsertBefore(ent, cur)
			break
		}
	}
	if el == nil {
		el = c.pendingLL.PushBack(ent)
	}
	c.pendingItems[key] = el
	ul.PushFront(key)
	return gen, false
}

// AbortPending removes an unconfirmed pending entry only if its ownership
// generation matches gen (preventing stale handlers from evicting a newer entry).
func (c *ReplayCache) AbortPending(ephPub [KeyLen]byte, ts int64, gen uint64) {
	if gen == 0 {
		return
	}
	key := makeReplayKey(ephPub, ts)
	c.mu.Lock()
	if el, ok := c.pendingItems[key]; ok {
		if el.Value.(pendingEntry).gen == gen {
			c.removePendingKeyLocked(key)
		}
	}
	c.mu.Unlock()
}

// Commit promotes (ephPub, ts) from pending (if generation matches) into the
// committed anti-replay cache. Returns true if already committed, if this user's
// quota is exceeded, or if the global cache is saturated with unexpired entries.
func (c *ReplayCache) Commit(user string, ephPub [KeyLen]byte, ts int64, gen uint64, _ time.Time) bool {
	if user == "" {
		user = "default"
	}
	key := makeReplayKey(ephPub, ts)

	c.mu.Lock()
	defer c.mu.Unlock()
	effNow := c.monotonicNowLocked()
	c.sweepLocked(effNow)
	if gen == 0 {
		return true
	}
	pendingEl, ok := c.pendingItems[key]
	if !ok {
		return true
	}
	ent := pendingEl.Value.(pendingEntry)
	if ent.gen != gen || ent.user != user {
		return true
	}
	c.removePendingKeyLocked(key)

	if _, ok := c.items[key]; ok {
		return true
	}

	ul := c.userLists[user]
	if ul != nil && ul.Len() >= c.maxPerUser {
		// Fail closed for this specific user's saturated quota without
		// impacting other users.
		return true
	}

	// Never evict unexpired committed anti-replay entries; fail closed if full.
	if c.ll.Len() >= c.max {
		return true
	}

	if ul == nil {
		ul = list.New()
		c.userLists[user] = ul
	}
	el := c.ll.PushFront(&committedEntry{
		key:     key,
		user:    user,
		expires: effNow.Add(c.ttl),
	})
	userEl := ul.PushFront(el)
	el.Value.(*committedEntry).userEl = userEl
	c.items[key] = el
	return false
}

// Len returns the number of committed entries currently cached.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// PendingLen returns the number of pending entries currently cached.
func (c *ReplayCache) PendingLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pendingLL.Len()
}

func (c *ReplayCache) sweepLocked(now time.Time) {
	for {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*committedEntry)
		if !now.After(ent.expires) && ent.expires.Sub(now) <= c.ttl {
			break
		}
		c.removeCommittedElementLocked(back)
	}
	for {
		front := c.ll.Front()
		if front == nil {
			break
		}
		ent := front.Value.(*committedEntry)
		if ent.expires.Sub(now) <= c.ttl {
			break
		}
		c.removeCommittedElementLocked(front)
	}
	maxPendingTTL := max(c.pendingTTL, AsyncStoragePendingReplayTTL)
	for {
		back := c.pendingLL.Back()
		if back == nil {
			break
		}
		ent := back.Value.(pendingEntry)
		if !now.After(ent.expires) && ent.expires.Sub(now) <= maxPendingTTL {
			break
		}
		c.removePendingKeyLocked(ent.key)
	}
	for {
		front := c.pendingLL.Front()
		if front == nil {
			break
		}
		ent := front.Value.(pendingEntry)
		if ent.expires.Sub(now) <= maxPendingTTL {
			break
		}
		c.removePendingKeyLocked(ent.key)
	}
}

func (c *ReplayCache) removeCommittedElementLocked(el *list.Element) {
	if el == nil {
		return
	}
	ent := el.Value.(*committedEntry)
	delete(c.items, ent.key)
	if ul := c.userLists[ent.user]; ul != nil {
		if ent.userEl != nil {
			ul.Remove(ent.userEl)
		}
		if ul.Len() == 0 {
			delete(c.userLists, ent.user)
		}
	}
	c.ll.Remove(el)
}

func (c *ReplayCache) removePendingKeyLocked(key replayKey) {
	el, ok := c.pendingItems[key]
	if !ok {
		return
	}
	ent := el.Value.(pendingEntry)
	delete(c.pendingItems, key)
	c.pendingLL.Remove(el)
	if ul := c.pendingByUser[ent.user]; ul != nil {
		for e := ul.Back(); e != nil; e = e.Prev() {
			if e.Value.(replayKey) == key {
				ul.Remove(e)
				break
			}
		}
		if ul.Len() == 0 {
			delete(c.pendingByUser, ent.user)
		}
	}
}
