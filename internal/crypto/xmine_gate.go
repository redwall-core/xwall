package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
)

const (
	// XMineUserIDLen is the byte length of the masked XMINE pre-auth user lookup tag.
	XMineUserIDLen = 8

	xmineGateKeyInfo   = "xmine-gate-key-v1"
	xmineGateTagDomain = "xmine-gate-v1"
	xmineUIDMaskInfo   = "xmine-uid-mask-v1"
	xmineCTRInfo       = "xmine-ctr-v1"
)

var (
	xmineGateKeyInfoBytes   = []byte(xmineGateKeyInfo)
	xmineGateTagDomainBytes = []byte(xmineGateTagDomain)
	xmineUIDMaskInfoBytes   = []byte(xmineUIDMaskInfo)
	xmineCTRInfoBytes       = []byte(xmineCTRInfo)
)

// hmacSHA256Parts computes RFC 2104 HMAC-SHA256(key0||key1||key2, m0||m1||m2||m3||m4)
// using stack-allocated SHA-256 state so hot-path gate verification stays allocation-free.
func hmacSHA256Parts(key0, key1, key2, m0, m1, m2, m3, m4 []byte) [sha256.Size]byte {
	var k [sha256.BlockSize]byte
	keyLen := len(key0) + len(key1) + len(key2)
	h := sha256.New()
	if keyLen > sha256.BlockSize {
		if len(key0) > 0 {
			_, _ = h.Write(key0)
		}
		if len(key1) > 0 {
			_, _ = h.Write(key1)
		}
		if len(key2) > 0 {
			_, _ = h.Write(key2)
		}
		h.Sum(k[:0])
		h.Reset()
	} else {
		n := copy(k[:], key0)
		n += copy(k[n:], key1)
		copy(k[n:], key2)
	}

	var pad [sha256.BlockSize]byte
	for i := range pad {
		pad[i] = k[i] ^ 0x36
	}
	_, _ = h.Write(pad[:])
	if len(m0) > 0 {
		_, _ = h.Write(m0)
	}
	if len(m1) > 0 {
		_, _ = h.Write(m1)
	}
	if len(m2) > 0 {
		_, _ = h.Write(m2)
	}
	if len(m3) > 0 {
		_, _ = h.Write(m3)
	}
	if len(m4) > 0 {
		_, _ = h.Write(m4)
	}
	var inner [sha256.Size]byte
	h.Sum(inner[:0])

	for i := range pad {
		pad[i] = k[i] ^ 0x5c
	}
	h.Reset()
	_, _ = h.Write(pad[:])
	_, _ = h.Write(inner[:])
	var out [sha256.Size]byte
	h.Sum(out[:0])

	clear(k[:])
	clear(pad[:])
	clear(inner[:])
	return out
}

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
	prk := hmacSHA256Parts(pubKeyDER, verifyToken, field1, serverPubKey, nil, nil, nil, nil)
	ctr := [1]byte{1}
	t1 := hmacSHA256Parts(prk[:], nil, nil, xmineUIDMaskInfoBytes, ctr[:], nil, nil, nil)
	copy(out[:], t1[:XMineUserIDLen])
	clear(prk[:])
	clear(t1[:])
	return out, nil
}

// DeriveXMineGateKey derives the 32-byte XMINE covert pre-auth gate HMAC key
// from a user's 32-byte PSK via HKDF-SHA256(PSK, nil, "xmine-gate-key-v1").
func DeriveXMineGateKey(psk []byte) ([32]byte, error) {
	var out [32]byte
	if len(psk) != PSKLen {
		return out, fmt.Errorf("%w: psk len %d, want %d", ErrHandshakeAuth, len(psk), PSKLen)
	}
	prk := hmacSHA256Parts(nil, nil, nil, psk, nil, nil, nil, nil)
	ctr := [1]byte{1}
	out = hmacSHA256Parts(prk[:], nil, nil, xmineGateKeyInfoBytes, ctr[:], nil, nil, nil)
	clear(prk[:])
	return out, nil
}

// ComputeXMineGateTag computes the 32-byte XMINE covert pre-auth gate tag
// HMAC-SHA256(gateKey, "xmine-gate-v1" || pubKeyDER || verifyToken || field1 || maskedUID).
func ComputeXMineGateTag(gateKey *[32]byte, pubKeyDER, verifyToken, field1, maskedUID []byte) [32]byte {
	return hmacSHA256Parts(gateKey[:], nil, nil, xmineGateTagDomainBytes, pubKeyDER, verifyToken, field1, maskedUID)
}

// DeriveXMineCTRMaterial derives 64 bytes of post-login AES-128-CTR stream
// obfuscation key material (c2s_key(16) || c2s_iv(16) || s2c_key(16) || s2c_iv(16))
// via HKDF-SHA256(PSK, verifyToken || field1 || field2Tag, "xmine-ctr-v1").
func DeriveXMineCTRMaterial(psk, verifyToken, field1, field2Tag []byte) ([64]byte, error) {
	var out [64]byte
	if len(psk) != PSKLen {
		return out, fmt.Errorf("%w: psk len %d, want %d", ErrHandshakeAuth, len(psk), PSKLen)
	}
	prk := hmacSHA256Parts(verifyToken, field1, field2Tag, psk, nil, nil, nil, nil)
	ctr := [1]byte{1}
	t1 := hmacSHA256Parts(prk[:], nil, nil, xmineCTRInfoBytes, ctr[:], nil, nil, nil)
	ctr[0] = 2
	t2 := hmacSHA256Parts(prk[:], nil, nil, t1[:], xmineCTRInfoBytes, ctr[:], nil, nil)
	copy(out[:32], t1[:])
	copy(out[32:], t2[:])
	clear(prk[:])
	clear(t1[:])
	clear(t2[:])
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

	wantTag := field2[:32]
	if len(cands) == 0 {
		var dummyKey [32]byte
		dummyTag := ComputeXMineGateTag(&dummyKey, pubKeyDER, verifyToken, field1, maskedUID)
		_ = hmac.Equal(dummyTag[:], wantTag)
		return "", zeroCTR, false
	}

	var (
		matched     bool
		matchedName string
		matchedPSK  [PSKLen]byte
	)

	for i := range cands {
		tag := ComputeXMineGateTag(&cands[i].xmineGateKey, pubKeyDER, verifyToken, field1, maskedUID)
		if hmac.Equal(tag[:], wantTag) && !matched {
			matched = true
			matchedName = cands[i].Name
			matchedPSK = cands[i].PSK
		}
		cands[i].clearSecrets()
	}

	if !matched {
		clear(matchedPSK[:])
		return "", zeroCTR, false
	}
	ctrMat, err := DeriveXMineCTRMaterial(matchedPSK[:], verifyToken, field1, wantTag)
	clear(matchedPSK[:])
	if err != nil {
		return "", zeroCTR, false
	}
	return matchedName, ctrMat, true
}
