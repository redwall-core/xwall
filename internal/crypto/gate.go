package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"
)

// HTTP/2 pre-authentication cookie gate constants.
const (
	// GatePairIDLen is the length in bytes of the random split-mode stream pair ID.
	GatePairIDLen = 11
	// GateMACLen is the truncated HMAC-SHA384 tag size inside the gate token.
	GateMACLen = 16
	// GatePayloadLen is the raw binary size of a Cookie header-gate token:
	// Ver(1) || TS(8) || PairID(11) || EphPub(32) || MaskedUID(4) || HMAC-SHA384[:16].
	GatePayloadLen = 1 + 8 + GatePairIDLen + KeyLen + UserIDLen + GateMACLen // 72
	// GateTokenEncodedLen is the exact raw base64url character count of GatePayloadLen.
	GateTokenEncodedLen = 96

	// PacketUpUplinkIDLen is the byte length of the per-link packet-up uplink ID.
	PacketUpUplinkIDLen = 16
	// PacketUpMACKeyLen is the byte length of the per-link packet-up HMAC-SHA384 key.
	PacketUpMACKeyLen = KeyLen
	// PacketUpPayloadLen is the raw binary size of a packet-up chunk Cookie token:
	// UplinkID(16) || Seq(8 BE) || HMAC-SHA384[:16].
	PacketUpPayloadLen = PacketUpUplinkIDLen + 8 + GateMACLen // 40
	// PacketUpTokenEncodedLen is the exact raw base64url character count of PacketUpPayloadLen.
	PacketUpTokenEncodedLen = 54

	gateOffVersion   = 0
	gateOffTimestamp = 1
	gateOffPairID    = 9
	gateOffEphPub    = 20
	gateOffMaskedUID = 52
	gateOffMAC       = 56

	hkdfInfoGateUIDMask    = "xwall-v2-gate-uid-mask"
	hkdfInfoGateMAC        = "xwall-v2-gate-mac"
	hkdfInfoPacketUpID     = "xwall-v2-packetup-id"
	hkdfInfoPacketUpMACKey = "xwall-v2-packetup-mac"
)

// GateRole distinguishes standard stream/split tokens from packet-up GET and
// POST seq=0 tokens inside the 1-byte version/role slot of the 72-byte _sid token.
type GateRole uint8

const (
	// GateRoleDefault is the standard v2 gate role used by stream and split modes.
	GateRoleDefault GateRole = GateRole(ProtocolVersionV2)
	// GateRolePacketUpGET identifies a packet-up downlink GET handshake request.
	GateRolePacketUpGET GateRole = 0x12
	// GateRolePacketUpPOST identifies a packet-up uplink POST seq=0 handshake request.
	GateRolePacketUpPOST GateRole = 0x13
)

func isValidGateRole(r GateRole) bool {
	return r == GateRoleDefault || r == GateRolePacketUpGET || r == GateRolePacketUpPOST
}

// BuildHeaderGate constructs a 96-character base64url Cookie authentication
// token bound to path and timestamp now, together with a fresh random PairID
// for correlating split-mode HTTP/2 streams.
func BuildHeaderGate(serverPub, psk []byte, path string, now time.Time) (string, [GatePairIDLen]byte, error) {
	var pairID [GatePairIDLen]byte
	if _, err := rand.Read(pairID[:]); err != nil {
		return "", pairID, fmt.Errorf("gate pair id: %w", err)
	}
	token, err := BuildHeaderGateWithPairID(serverPub, psk, path, pairID, now)
	if err != nil {
		return "", [GatePairIDLen]byte{}, err
	}
	return token, pairID, nil
}

// BuildHeaderGateWithPairID constructs a 96-character base64url Cookie
// authentication token carrying caller-specified pairID bound to path and now.
func BuildHeaderGateWithPairID(serverPub, psk []byte, path string, pairID [GatePairIDLen]byte, now time.Time) (string, error) {
	tok, _, macKey, err := BuildHeaderGateWithRole(serverPub, psk, path, pairID, GateRoleDefault, now)
	clear(macKey[:])
	return tok, err
}

// BuildHeaderGateWithRole constructs a 96-character base64url Cookie
// authentication token with an explicit GateRole. When role is
// GateRolePacketUpPOST, it also derives the per-link (uplinkID, macKey) pair
// used to authenticate subsequent packet-up POST chunks (seq >= 1).
func BuildHeaderGateWithRole(serverPub, psk []byte, path string, pairID [GatePairIDLen]byte, role GateRole, now time.Time) (string, [PacketUpUplinkIDLen]byte, [PacketUpMACKeyLen]byte, error) {
	var zeroID [PacketUpUplinkIDLen]byte
	var zeroKey [PacketUpMACKeyLen]byte
	if !isValidGateRole(role) {
		return "", zeroID, zeroKey, fmt.Errorf("%w: invalid gate role 0x%02x", ErrInvalidHandshake, uint8(role))
	}
	if len(serverPub) != KeyLen {
		return "", zeroID, zeroKey, fmt.Errorf("%w: server pubkey len %d", ErrPeerKey, len(serverPub))
	}
	if len(psk) != PSKLen {
		return "", zeroID, zeroKey, fmt.Errorf("%w: psk len %d", ErrHandshakeAuth, len(psk))
	}
	if path == "" {
		return "", zeroID, zeroKey, fmt.Errorf("%w: empty gate path", ErrInvalidHandshake)
	}
	srvPubKey, err := ecdh.X25519().NewPublicKey(serverPub)
	if err != nil {
		return "", zeroID, zeroKey, fmt.Errorf("%w: %w", ErrPeerKey, err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", zeroID, zeroKey, fmt.Errorf("gate ephemeral x25519: %w", err)
	}
	sharedStatic, err := eph.ECDH(srvPubKey)
	if err != nil {
		return "", zeroID, zeroKey, fmt.Errorf("%w: %w", ErrSharedSecret, err)
	}
	defer clear(sharedStatic)

	uidMask, err := deriveKey(sharedStatic, nil, hkdfInfoGateUIDMask)
	if err != nil {
		return "", zeroID, zeroKey, err
	}
	defer clear(uidMask[:])

	gateKey, err := deriveKey(sharedStatic, psk, hkdfInfoGateMAC)
	if err != nil {
		return "", zeroID, zeroKey, err
	}
	defer clear(gateKey[:])

	uid := DeriveUserID(psk)
	var raw [GatePayloadLen]byte
	raw[gateOffVersion] = uint8(role)
	binary.BigEndian.PutUint64(raw[gateOffTimestamp:gateOffPairID], uint64(now.Unix())) // #nosec G115 -- Unix timestamp
	copy(raw[gateOffPairID:gateOffEphPub], pairID[:])
	copy(raw[gateOffEphPub:gateOffMaskedUID], eph.PublicKey().Bytes())
	for i := 0; i < UserIDLen; i++ {
		raw[gateOffMaskedUID+i] = uid[i] ^ uidMask[i]
	}

	tag := computeGateMAC(gateKey[:], raw[:gateOffMAC], path)
	copy(raw[gateOffMAC:GatePayloadLen], tag[:])

	var uplinkID [PacketUpUplinkIDLen]byte
	var macKey [PacketUpMACKeyLen]byte
	if role == GateRolePacketUpPOST {
		uplinkID, macKey, err = DerivePacketUpKeys(gateKey[:], pairID)
		if err != nil {
			clear(macKey[:])
			return "", zeroID, zeroKey, err
		}
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), uplinkID, macKey, nil
}

// VerifyHeaderGate validates an incoming standard-role Cookie header-gate token
// against path and now using O(1) masked-UID lookup and constant-work dummy verification.
func (s *ServerContext) VerifyHeaderGate(token, path string, now time.Time) ([GatePairIDLen]byte, string, error) {
	pairID, userName, role, _, macKey, err := s.VerifyHeaderGateWithRole(token, path, now)
	clear(macKey[:])
	if err != nil {
		return [GatePairIDLen]byte{}, "", err
	}
	if role != GateRoleDefault {
		return [GatePairIDLen]byte{}, "", fmt.Errorf("%w: unexpected gate role 0x%02x", ErrHandshakeAuth, uint8(role))
	}
	return pairID, userName, nil
}

// VerifyHeaderGateWithRole validates an incoming Cookie header-gate token of any
// valid GateRole against path and now. When role is GateRolePacketUpPOST, it also
// returns the derived per-link (uplinkID, macKey) pair.
func (s *ServerContext) VerifyHeaderGateWithRole(token, path string, now time.Time) ([GatePairIDLen]byte, string, GateRole, [PacketUpUplinkIDLen]byte, [PacketUpMACKeyLen]byte, error) {
	var zeroPair [GatePairIDLen]byte
	var zeroID [PacketUpUplinkIDLen]byte
	var zeroKey [PacketUpMACKeyLen]byte
	if s == nil {
		return zeroPair, "", 0, zeroID, zeroKey, ErrHandshakeAuth
	}
	s.usersMu.RLock()
	priv := s.priv
	s.usersMu.RUnlock()
	if priv == nil {
		return zeroPair, "", 0, zeroID, zeroKey, ErrHandshakeAuth
	}
	if path == "" || len(token) != GateTokenEncodedLen {
		return zeroPair, "", 0, zeroID, zeroKey, ErrHandshakeAuth
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != GatePayloadLen {
		return zeroPair, "", 0, zeroID, zeroKey, ErrHandshakeAuth
	}
	role := GateRole(raw[gateOffVersion])
	if !isValidGateRole(role) {
		return zeroPair, "", 0, zeroID, zeroKey, ErrHandshakeAuth
	}

	ts := int64(binary.BigEndian.Uint64(raw[gateOffTimestamp:gateOffPairID])) // #nosec G115 -- signed Unix seconds
	nowSec := now.Unix()
	maxSkew := int64(MaxClockSkew / time.Second)
	if ts < nowSec-maxSkew || ts > nowSec+maxSkew {
		return zeroPair, "", 0, zeroID, zeroKey, fmt.Errorf("%w: gate ts %d outside [%d, %d]", ErrClockSkew, ts, nowSec-maxSkew, nowSec+maxSkew)
	}

	eph, err := ecdh.X25519().NewPublicKey(raw[gateOffEphPub:gateOffMaskedUID])
	if err != nil {
		return zeroPair, "", 0, zeroID, zeroKey, fmt.Errorf("%w: %w", ErrPeerKey, err)
	}
	sharedStatic, err := priv.ECDH(eph)
	if err != nil {
		return zeroPair, "", 0, zeroID, zeroKey, fmt.Errorf("%w: %w", ErrSharedSecret, err)
	}
	defer clear(sharedStatic)

	uidMask, err := deriveKey(sharedStatic, nil, hkdfInfoGateUIDMask)
	if err != nil {
		return zeroPair, "", 0, zeroID, zeroKey, err
	}
	defer clear(uidMask[:])

	var uid [UserIDLen]byte
	for i := 0; i < UserIDLen; i++ {
		uid[i] = raw[gateOffMaskedUID+i] ^ uidMask[i]
	}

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

	macTag := raw[gateOffMAC:GatePayloadLen]
	if len(candidates) == 0 {
		// Constant-work dummy HKDF + HMAC-SHA384 to avoid UID enumeration timing signals.
		var dummyPSK [PSKLen]byte
		if dummyKey, kerr := deriveKey(sharedStatic, dummyPSK[:], hkdfInfoGateMAC); kerr == nil {
			dummyTag := computeGateMAC(dummyKey[:], raw[:gateOffMAC], path)
			_ = hmac.Equal(dummyTag[:], macTag)
			clear(dummyKey[:])
		}
		return zeroPair, "", 0, zeroID, zeroKey, fmt.Errorf("%w: unknown gate user id", ErrHandshakeAuth)
	}

	for i := range candidates {
		cand := &candidates[i]
		gateKey, kerr := deriveKey(sharedStatic, cand.PSK[:], hkdfInfoGateMAC)
		if kerr != nil {
			clear(gateKey[:])
			return zeroPair, "", 0, zeroID, zeroKey, kerr
		}
		expectedTag := computeGateMAC(gateKey[:], raw[:gateOffMAC], path)
		if hmac.Equal(expectedTag[:], macTag) {
			var pairID [GatePairIDLen]byte
			copy(pairID[:], raw[gateOffPairID:gateOffEphPub])
			var uplinkID [PacketUpUplinkIDLen]byte
			var macKey [PacketUpMACKeyLen]byte
			if role == GateRolePacketUpPOST {
				uplinkID, macKey, kerr = DerivePacketUpKeys(gateKey[:], pairID)
				if kerr != nil {
					clear(gateKey[:])
					clear(macKey[:])
					return zeroPair, "", 0, zeroID, zeroKey, kerr
				}
			}
			clear(gateKey[:])
			return pairID, cand.Name, role, uplinkID, macKey, nil
		}
		clear(gateKey[:])
	}
	return zeroPair, "", 0, zeroID, zeroKey, fmt.Errorf("%w: gate mac mismatch", ErrHandshakeAuth)
}

// DerivePacketUpKeys deterministically derives the per-link uplinkID (16 B) and
// uplinkMACKey (32 B) from gateKey and pairID via HKDF-SHA384.
func DerivePacketUpKeys(gateKey []byte, pairID [GatePairIDLen]byte) ([PacketUpUplinkIDLen]byte, [PacketUpMACKeyLen]byte, error) {
	var uplinkID [PacketUpUplinkIDLen]byte
	var macKey [PacketUpMACKeyLen]byte
	if len(gateKey) != KeyLen {
		return uplinkID, macKey, fmt.Errorf("%w: gate key len %d", ErrHandshakeAuth, len(gateKey))
	}
	idFull, err := deriveKey(gateKey, pairID[:], hkdfInfoPacketUpID)
	if err != nil {
		return uplinkID, macKey, err
	}
	copy(uplinkID[:], idFull[:PacketUpUplinkIDLen])
	clear(idFull[:])

	macKey, err = deriveKey(gateKey, pairID[:], hkdfInfoPacketUpMACKey)
	if err != nil {
		clear(macKey[:])
		return [PacketUpUplinkIDLen]byte{}, [PacketUpMACKeyLen]byte{}, err
	}
	return uplinkID, macKey, nil
}

// EncodePacketUpToken encodes a 40-byte packet-up chunk Cookie token:
// UplinkID(16) || Seq(8 BE) || HMAC-SHA384(macKey, UplinkID||Seq)[:16].
func EncodePacketUpToken(uplinkID [PacketUpUplinkIDLen]byte, seq uint64, macKey []byte) string {
	var raw [PacketUpPayloadLen]byte
	copy(raw[:PacketUpUplinkIDLen], uplinkID[:])
	binary.BigEndian.PutUint64(raw[PacketUpUplinkIDLen:PacketUpUplinkIDLen+8], seq)
	tag := computePacketUpMAC(macKey, raw[:PacketUpUplinkIDLen+8])
	copy(raw[PacketUpUplinkIDLen+8:], tag[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// ParsePacketUpToken decodes a 54-char base64url packet-up chunk Cookie token.
func ParsePacketUpToken(token string) (uplinkID [PacketUpUplinkIDLen]byte, seq uint64, tag [GateMACLen]byte, ok bool) {
	if len(token) != PacketUpTokenEncodedLen {
		return uplinkID, 0, tag, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != PacketUpPayloadLen {
		return uplinkID, 0, tag, false
	}
	copy(uplinkID[:], raw[:PacketUpUplinkIDLen])
	seq = binary.BigEndian.Uint64(raw[PacketUpUplinkIDLen : PacketUpUplinkIDLen+8])
	copy(tag[:], raw[PacketUpUplinkIDLen+8:])
	return uplinkID, seq, tag, true
}

// VerifyPacketUpToken verifies tag in constant time against macKey, uplinkID, and seq.
func VerifyPacketUpToken(uplinkID [PacketUpUplinkIDLen]byte, seq uint64, tag [GateMACLen]byte, macKey []byte) bool {
	if len(macKey) != PacketUpMACKeyLen {
		return false
	}
	var hdr [PacketUpUplinkIDLen + 8]byte
	copy(hdr[:PacketUpUplinkIDLen], uplinkID[:])
	binary.BigEndian.PutUint64(hdr[PacketUpUplinkIDLen:], seq)
	expected := computePacketUpMAC(macKey, hdr[:])
	return hmac.Equal(expected[:], tag[:])
}

func computePacketUpMAC(key, hdr []byte) [GateMACLen]byte {
	mac := hmac.New(sha512.New384, key)
	_, _ = mac.Write(hdr)
	var full [sha512.Size384]byte
	mac.Sum(full[:0])
	var tag [GateMACLen]byte
	copy(tag[:], full[:GateMACLen])
	return tag
}

func computeGateMAC(key, header []byte, path string) [GateMACLen]byte {
	mac := hmac.New(sha512.New384, key)
	_, _ = mac.Write(header)
	_, _ = mac.Write([]byte{0x00})
	_, _ = mac.Write([]byte(path))
	var full [sha512.Size384]byte
	mac.Sum(full[:0])
	var tag [GateMACLen]byte
	copy(tag[:], full[:GateMACLen])
	return tag
}
