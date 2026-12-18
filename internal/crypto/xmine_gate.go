package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	// XMineUserIDLen is the byte length of the masked XMINE pre-auth user lookup tag.
	XMineUserIDLen = 8

	xmineGateKeyInfo   = "xmine-gate-key-v1"
	xmineGateTagDomain = "xmine-gate-v1"
	xmineUIDMaskInfo   = "xmine-uid-mask-v1"
	xmineCTRInfo       = "xmine-ctr-v1"
)

// DeriveXMineUserID computes the 8-byte XMINE pre-auth lookup identifier
// SHA384("xwall-uid" || psk)[:8].
func DeriveXMineUserID(psk []byte) [XMineUserIDLen]byte {
	h := sha512.New384()
	_, _ = h.Write([]byte("xwall-uid"))
	_, _ = h.Write(psk)
	var sum [sha512.Size384]byte
	h.Sum(sum[:0])
	var uid [XMineUserIDLen]byte
	copy(uid[:], sum[:XMineUserIDLen])
	return uid
}

// DeriveXMineUIDMask derives the 8-byte per-connection mask used to blind the
// XMINE user identifier inside Encryption Response Field2[32:40]:
// HKDF-SHA256(serverPubKey, pubKeyDER || verifyToken || field1, "xmine-uid-mask-v1").
func DeriveXMineUIDMask(serverPubKey, pubKeyDER, verifyToken, field1 []byte) ([XMineUserIDLen]byte, error) {
	var out [XMineUserIDLen]byte
	if len(serverPubKey) != KeyLen {
		return out, fmt.Errorf("%w: server pubkey len %d, want %d", ErrPeerKey, len(serverPubKey), KeyLen)
	}
	salt := make([]byte, 0, len(pubKeyDER)+len(verifyToken)+len(field1))
	salt = append(salt, pubKeyDER...)
	salt = append(salt, verifyToken...)
	salt = append(salt, field1...)
	defer clear(salt)

	kdf := hkdf.New(sha256.New, serverPubKey, salt, []byte(xmineUIDMaskInfo))
	if _, err := io.ReadFull(kdf, out[:]); err != nil {
		return out, fmt.Errorf("hkdf %q: %w", xmineUIDMaskInfo, err)
	}
	return out, nil
}

// DeriveXMineGateKey derives the 32-byte XMINE covert pre-auth gate HMAC key
// from a user's 32-byte PSK via HKDF-SHA256(PSK, nil, "xmine-gate-key-v1").
func DeriveXMineGateKey(psk []byte) ([32]byte, error) {
	var out [32]byte
	if len(psk) != PSKLen {
		return out, fmt.Errorf("%w: psk len %d, want %d", ErrHandshakeAuth, len(psk), PSKLen)
	}
	kdf := hkdf.New(sha256.New, psk, nil, []byte(xmineGateKeyInfo))
	if _, err := io.ReadFull(kdf, out[:]); err != nil {
		return out, fmt.Errorf("hkdf %q: %w", xmineGateKeyInfo, err)
	}
	return out, nil
}

// ComputeXMineGateTag computes the 32-byte XMINE covert pre-auth gate tag
// HMAC-SHA256(gateKey, "xmine-gate-v1" || pubKeyDER || verifyToken || field1 || maskedUID).
func ComputeXMineGateTag(gateKey *[32]byte, pubKeyDER, verifyToken, field1, maskedUID []byte) [32]byte {
	mac := hmac.New(sha256.New, gateKey[:])
	_, _ = mac.Write([]byte(xmineGateTagDomain))
	_, _ = mac.Write(pubKeyDER)
	_, _ = mac.Write(verifyToken)
	_, _ = mac.Write(field1)
	_, _ = mac.Write(maskedUID)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

// DeriveXMineCTRMaterial derives 64 bytes of post-login AES-128-CTR stream
// obfuscation key material (c2s_key(16) || c2s_iv(16) || s2c_key(16) || s2c_iv(16))
// via HKDF-SHA256(PSK, verifyToken || field1 || field2Tag, "xmine-ctr-v1").
func DeriveXMineCTRMaterial(psk, verifyToken, field1, field2Tag []byte) ([64]byte, error) {
	var out [64]byte
	if len(psk) != PSKLen {
		return out, fmt.Errorf("%w: psk len %d, want %d", ErrHandshakeAuth, len(psk), PSKLen)
	}
	salt := make([]byte, 0, len(verifyToken)+len(field1)+len(field2Tag))
	salt = append(salt, verifyToken...)
	salt = append(salt, field1...)
	salt = append(salt, field2Tag...)
	defer clear(salt)

	kdf := hkdf.New(sha256.New, psk, salt, []byte(xmineCTRInfo))
	if _, err := io.ReadFull(kdf, out[:]); err != nil {
		return out, fmt.Errorf("hkdf %q: %w", xmineCTRInfo, err)
	}
	return out, nil
}

// VerifyXMineGate checks an incoming XMINE Encryption Response (field1, field2)
// in O(1) time regardless of user count. It unmasks the 8-byte candidate user
// ID from field2[32:40], performs a single map lookup under a short RLock (never
// holding the lock during HMAC computation), and computes exactly one HMAC (or
// one dummy HMAC on miss). On success it returns the authenticated user name and
// the 64-byte post-login AES-128-CTR key/IV material.
func (s *ServerContext) VerifyXMineGate(pubKeyDER, verifyToken, field1, field2 []byte) (string, [64]byte, bool) {
	var zeroCTR [64]byte
	if s == nil || len(field1) != 128 || len(field2) != 128 || len(verifyToken) != 4 || len(pubKeyDER) == 0 {
		return "", zeroCTR, false
	}

	s.usersMu.RLock()
	hasPriv := s.priv != nil
	serverPub := s.serverPub
	s.usersMu.RUnlock()
	if !hasPriv {
		return "", zeroCTR, false
	}

	mask, err := DeriveXMineUIDMask(serverPub[:], pubKeyDER, verifyToken, field1)
	if err != nil {
		return "", zeroCTR, false
	}
	maskedUID := field2[32:40]
	var candidateUID [XMineUserIDLen]byte
	for i := 0; i < XMineUserIDLen; i++ {
		candidateUID[i] = maskedUID[i] ^ mask[i]
	}

	var candStack [2]UserCredential
	s.usersMu.RLock()
	cands := append(candStack[:0], s.usersByXMineID[candidateUID]...)
	s.usersMu.RUnlock()
	defer func() {
		for i := range cands {
			clear(cands[i].PSK[:])
			clear(cands[i].xmineGateKey[:])
		}
	}()

	wantTag := field2[:32]
	if len(cands) == 0 {
		var dummyKey [32]byte
		_ = ComputeXMineGateTag(&dummyKey, pubKeyDER, verifyToken, field1, maskedUID)
		return "", zeroCTR, false
	}

	var (
		matched     bool
		matchedName string
		matchedPSK  [PSKLen]byte
	)
	defer clear(matchedPSK[:])

	for i := range cands {
		tag := ComputeXMineGateTag(&cands[i].xmineGateKey, pubKeyDER, verifyToken, field1, maskedUID)
		if hmac.Equal(tag[:], wantTag) && !matched {
			matched = true
			matchedName = cands[i].Name
			matchedPSK = cands[i].PSK
		}
	}

	if !matched {
		return "", zeroCTR, false
	}
	ctrMat, err := DeriveXMineCTRMaterial(matchedPSK[:], verifyToken, field1, wantTag)
	if err != nil {
		return "", zeroCTR, false
	}
	return matchedName, ctrMat, true
}
