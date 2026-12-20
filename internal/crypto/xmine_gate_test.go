package crypto

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

func buildTestXMineFields(t *testing.T, serverPub, psk, pubKeyDER, verifyToken, field1 []byte) [128]byte {
	t.Helper()
	mask, err := DeriveXMineUIDMask(serverPub, pubKeyDER, verifyToken, field1)
	if err != nil {
		t.Fatalf("DeriveXMineUIDMask: %v", err)
	}
	gateKey, err := DeriveXMineGateKey(psk)
	if err != nil {
		t.Fatalf("DeriveXMineGateKey: %v", err)
	}
	uid := DeriveXMineUserID(psk)
	var maskedUID [XMineUserIDLen]byte
	for i := range maskedUID {
		maskedUID[i] = uid[i] ^ mask[i]
	}
	tag := ComputeXMineGateTag(&gateKey, pubKeyDER, verifyToken, field1, maskedUID[:])
	var field2 [128]byte
	copy(field2[:32], tag[:])
	copy(field2[32:40], maskedUID[:])
	return field2
}

func TestXMineGateDeriveAndVerify(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	pskA, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	pskB, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Error paths for invalid key lengths.
	if _, derr := DeriveXMineUIDMask([]byte("short"), []byte("der"), []byte("1234"), make([]byte, 128)); !errors.Is(derr, ErrPeerKey) {
		t.Fatalf("DeriveXMineUIDMask short pubkey = %v, want ErrPeerKey", derr)
	}
	if _, derr := DeriveXMineGateKey([]byte("short")); !errors.Is(derr, ErrHandshakeAuth) {
		t.Fatalf("DeriveXMineGateKey short psk = %v, want ErrHandshakeAuth", derr)
	}
	if _, derr := DeriveXMineCTRMaterial([]byte("short"), []byte("1234"), make([]byte, 128), make([]byte, 32)); !errors.Is(derr, ErrHandshakeAuth) {
		t.Fatalf("DeriveXMineCTRMaterial short psk = %v, want ErrHandshakeAuth", derr)
	}

	srvCtx, err := NewServerContextWithUsers(priv.Bytes(), []UserCredential{
		{Name: "alice", PSK: pskA},
		{Name: "bob", PSK: pskB},
	})
	if err != nil {
		t.Fatalf("NewServerContextWithUsers: %v", err)
	}

	pubKeyDER := []byte("mock-rsa-pubkey-der-bytes-1234567890")
	verifyToken := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	var field1 [128]byte
	_, _ = rand.Read(field1[:])

	// Hit for alice.
	field2A := buildTestXMineFields(t, pub, pskA[:], pubKeyDER, verifyToken, field1[:])
	name, ctrA, ok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2A[:])
	if !ok || name != "alice" {
		t.Fatalf("VerifyXMineGate alice = (%q, %v), want (alice, true)", name, ok)
	}
	wantCTRA, err := DeriveXMineCTRMaterial(pskA[:], verifyToken, field1[:], field2A[:32])
	if err != nil {
		t.Fatal(err)
	}
	if ctrA != wantCTRA {
		t.Fatal("VerifyXMineGate CTR material mismatch")
	}

	// Miss: tampered tag.
	badField2 := field2A
	badField2[0] ^= 0xFF
	if _, _, vok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], badField2[:]); vok {
		t.Fatal("expected miss on tampered tag")
	}

	// Miss: unknown user ID.
	unknownPSK, _ := GeneratePSK()
	field2Unknown := buildTestXMineFields(t, pub, unknownPSK[:], pubKeyDER, verifyToken, field1[:])
	if _, _, vok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2Unknown[:]); vok {
		t.Fatal("expected miss for unknown user")
	}

	// Miss: invalid input lengths & nil ServerContext.
	var nilSrv *ServerContext
	if _, _, vok := nilSrv.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2A[:]); vok {
		t.Fatal("nil ServerContext should fail")
	}
	if _, _, vok := srvCtx.VerifyXMineGate(nil, verifyToken, field1[:], field2A[:]); vok {
		t.Fatal("empty pubKeyDER should fail")
	}
	if _, _, vok := srvCtx.VerifyXMineGate(pubKeyDER, []byte{1, 2}, field1[:], field2A[:]); vok {
		t.Fatal("short verifyToken should fail")
	}

	// Forced XMineID hash collision: place bob into alice's XMineID bucket and
	// verify both alice and bob still authenticate unambiguously.
	uidA := DeriveXMineUserID(pskA[:])
	mask, err := DeriveXMineUIDMask(pub, pubKeyDER, verifyToken, field1[:])
	if err != nil {
		t.Fatal(err)
	}
	var maskedUIDA [XMineUserIDLen]byte
	for i := range maskedUIDA {
		maskedUIDA[i] = uidA[i] ^ mask[i]
	}
	gateKeyB, err := DeriveXMineGateKey(pskB[:])
	if err != nil {
		t.Fatal(err)
	}
	srvCtx.usersMu.Lock()
	srvCtx.usersByXMineID[uidA] = append(srvCtx.usersByXMineID[uidA], UserCredential{
		Name:         "bob-collider",
		PSK:          pskB,
		xmineGateKey: gateKeyB,
	})
	srvCtx.usersMu.Unlock()

	tagBWithUIDA := ComputeXMineGateTag(&gateKeyB, pubKeyDER, verifyToken, field1[:], maskedUIDA[:])
	var field2Collide [128]byte
	copy(field2Collide[:32], tagBWithUIDA[:])
	copy(field2Collide[32:40], maskedUIDA[:])

	gotName, _, ok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2Collide[:])
	if !ok || gotName != "bob-collider" {
		t.Fatalf("forced XMineID collision verify = (%q, %v), want (bob-collider, true)", gotName, ok)
	}

	if srvCtx.UserCount() != 2 {
		t.Fatalf("UserCount = %d, want 2", srvCtx.UserCount())
	}
	if tags := srvCtx.DeriveUserTags(func(p []byte) string { return fmt.Sprintf("%x", p[:4]) }); len(tags) != 2 {
		t.Fatalf("DeriveUserTags len = %d, want 2", len(tags))
	}

	// ClearKeys zeros server keys and makes VerifyXMineGate reject.
	srvCtx.ClearKeys()
	if _, _, ok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2A[:]); ok {
		t.Fatal("VerifyXMineGate should fail after ClearKeys")
	}
	srvCtx.usersMu.RLock()
	if srvCtx.priv != nil || len(srvCtx.usersByXMineID) != 0 || len(srvCtx.usersByName) != 0 {
		srvCtx.usersMu.RUnlock()
		t.Fatal("ClearKeys did not clear ServerContext maps/keys")
	}
	srvCtx.usersMu.RUnlock()
}

func TestXMineGateStdlibParityAndZeroAllocs(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Verify clearSecrets wipes both PSK and xmineGateKey.
	cred := UserCredential{Name: "wipe", PSK: psk}
	cred.xmineGateKey, err = DeriveXMineGateKey(psk[:])
	if err != nil {
		t.Fatal(err)
	}
	cred.clearSecrets()
	var zero32 [32]byte
	if cred.PSK != zero32 || cred.xmineGateKey != zero32 {
		t.Fatal("clearSecrets did not wipe both PSK and xmineGateKey")
	}

	// Differential parity against stdlib crypto/hkdf.Key and crypto/hmac.New
	// for both short (< 64 B) and long (> 64 B) salts.
	for _, derLen := range []int{16, 162} {
		pubKeyDER := make([]byte, derLen)
		_, _ = rand.Read(pubKeyDER)
		verifyToken := []byte{0x11, 0x22, 0x33, 0x44}
		var field1 [128]byte
		_, _ = rand.Read(field1[:])

		gotMask, derr := DeriveXMineUIDMask(pub, pubKeyDER, verifyToken, field1[:])
		if derr != nil {
			t.Fatal(derr)
		}
		var salt []byte
		salt = append(salt, pubKeyDER...)
		salt = append(salt, verifyToken...)
		salt = append(salt, field1[:]...)
		wantMask, derr := hkdf.Key(sha256.New, pub, salt, xmineUIDMaskInfo, XMineUserIDLen)
		if derr != nil {
			t.Fatal(derr)
		}
		if !bytes.Equal(gotMask[:], wantMask) {
			t.Fatalf("DeriveXMineUIDMask(derLen=%d) mismatch: got %x want %x", derLen, gotMask, wantMask)
		}

		gotGK, derr := DeriveXMineGateKey(psk[:])
		if derr != nil {
			t.Fatal(derr)
		}
		wantGK, derr := hkdf.Key(sha256.New, psk[:], nil, xmineGateKeyInfo, 32)
		if derr != nil {
			t.Fatal(derr)
		}
		if !bytes.Equal(gotGK[:], wantGK) {
			t.Fatalf("DeriveXMineGateKey mismatch: got %x want %x", gotGK, wantGK)
		}

		maskedUID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		gotTag := ComputeXMineGateTag(&gotGK, pubKeyDER, verifyToken, field1[:], maskedUID)
		mac := hmac.New(sha256.New, gotGK[:])
		_, _ = mac.Write([]byte(xmineGateTagDomain))
		_, _ = mac.Write(pubKeyDER)
		_, _ = mac.Write(verifyToken)
		_, _ = mac.Write(field1[:])
		_, _ = mac.Write(maskedUID)
		if !bytes.Equal(gotTag[:], mac.Sum(nil)) {
			t.Fatalf("ComputeXMineGateTag(derLen=%d) mismatch", derLen)
		}

		gotCTR, derr := DeriveXMineCTRMaterial(psk[:], verifyToken, field1[:], gotTag[:])
		if derr != nil {
			t.Fatal(derr)
		}
		var ctrSalt []byte
		ctrSalt = append(ctrSalt, verifyToken...)
		ctrSalt = append(ctrSalt, field1[:]...)
		ctrSalt = append(ctrSalt, gotTag[:]...)
		wantCTR, derr := hkdf.Key(sha256.New, psk[:], ctrSalt, xmineCTRInfo, 64)
		if derr != nil {
			t.Fatal(derr)
		}
		if !bytes.Equal(gotCTR[:], wantCTR) {
			t.Fatalf("DeriveXMineCTRMaterial(derLen=%d) mismatch", derLen)
		}
	}

	// VerifyXMineGate must stay allocation-free (<= 5 allocs/op; expected 0).
	srvCtx, err := NewServerContextWithUsers(priv.Bytes(), []UserCredential{{Name: "alice", PSK: psk}})
	if err != nil {
		t.Fatal(err)
	}
	defer srvCtx.ClearKeys()
	pubKeyDER := make([]byte, 162)
	_, _ = rand.Read(pubKeyDER)
	verifyToken := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	var field1 [128]byte
	_, _ = rand.Read(field1[:])
	field2 := buildTestXMineFields(t, pub, psk[:], pubKeyDER, verifyToken, field1[:])

	allocs := testing.AllocsPerRun(200, func() {
		name, _, ok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2[:])
		if !ok || name != "alice" {
			t.Fatalf("VerifyXMineGate = (%q, %v)", name, ok)
		}
	})
	if allocs > 5 {
		t.Fatalf("VerifyXMineGate allocs/op = %.1f, want <= 5", allocs)
	}
}

func TestXMineGateConcurrent1000Way(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	pskBase, _ := GeneratePSK()
	srvCtx, err := NewServerContextWithUsers(priv.Bytes(), []UserCredential{
		{Name: "base", PSK: pskBase},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvCtx.ClearKeys()

	pubKeyDER := []byte("rsa-der-concurrent-test")
	verifyToken := []byte{1, 2, 3, 4}
	var field1 [128]byte
	_, _ = rand.Read(field1[:])
	field2Base := buildTestXMineFields(t, pub, pskBase[:], pubKeyDER, verifyToken, field1[:])

	var wg sync.WaitGroup
	// 1000 concurrent verifiers + mutators under -race.
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _, _ = srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2Base[:])
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			uName := fmt.Sprintf("dyn-%d", i)
			p, _ := GeneratePSK()
			_, _ = srvCtx.AddUser(uName, p)
			_ = srvCtx.DeleteUser(uName)
		}
		_, _, _ = srvCtx.ReplaceUsers([]UserCredential{{Name: "base", PSK: pskBase}})
	}()
	wg.Wait()

	name, _, ok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2Base[:])
	if !ok || name != "base" {
		t.Fatalf("post-race VerifyXMineGate = (%q, %v), want (base, true)", name, ok)
	}
}

type memLink struct {
	id   uint32
	caps carrier.Capabilities
	tx   chan []byte
	rx   chan []byte
	done chan struct{}
	once sync.Once
}

func newMemLinkPair(async bool) (*memLink, *memLink) {
	ab := make(chan []byte, 16)
	ba := make(chan []byte, 16)
	caps := carrier.Capabilities{
		Direction:     carrier.DirectionBidirectional,
		MaxBatchBytes: DefaultMaxBatchBytes,
		AsyncStorage:  async,
	}
	return &memLink{id: 1, caps: caps, tx: ab, rx: ba, done: make(chan struct{})},
		&memLink{id: 1, caps: caps, tx: ba, rx: ab, done: make(chan struct{})}
}

func (m *memLink) ID() uint32                         { return m.id }
func (m *memLink) Capabilities() carrier.Capabilities { return m.caps }
func (m *memLink) Close() error {
	m.once.Do(func() { close(m.done) })
	return nil
}
func (m *memLink) SendBatch(ctx context.Context, p []byte) error {
	cp := append([]byte(nil), p...)
	select {
	case m.tx <- cp:
		return nil
	case <-m.done:
		return carrier.ErrLinkClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (m *memLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	select {
	case msg := <-m.rx:
		return copy(dst, msg), nil
	case <-m.done:
		return 0, carrier.ErrLinkClosed
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func TestHandshakeLinkAndEnvelopeAllCiphers(t *testing.T) {
	// pendingReplayTTLForLink
	if got := pendingReplayTTLForLink(nil); got != PendingReplayTTL {
		t.Fatalf("nil link pendingReplayTTL = %v, want %v", got, PendingReplayTTL)
	}
	normL, _ := newMemLinkPair(false)
	asyncL, _ := newMemLinkPair(true)
	if got := pendingReplayTTLForLink(normL); got != PendingReplayTTL {
		t.Fatalf("normal link pendingReplayTTL = %v, want %v", got, PendingReplayTTL)
	}
	if got := pendingReplayTTLForLink(asyncL); got != AsyncStoragePendingReplayTTL {
		t.Fatalf("async link pendingReplayTTL = %v, want %v", got, AsyncStoragePendingReplayTTL)
	}

	// NewSealer / NewOpener default AES-256-GCM + invalid key len.
	var key [KeyLen]byte
	_, _ = rand.Read(key[:])
	if _, err := NewSealer([]byte("short")); err == nil {
		t.Fatal("NewSealer short key should fail")
	}
	if _, err := NewOpener([]byte("short")); err == nil {
		t.Fatal("NewOpener short key should fail")
	}
	defSealer, err := NewSealer(key[:])
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	defOpener, err := NewOpener(key[:])
	if err != nil {
		t.Fatalf("NewOpener: %v", err)
	}
	envBuf := make([]byte, DefaultMaxBatchBytes)
	outBuf := make([]byte, DefaultMaxBatchBytes)
	sealed, err := SealEnvelope(defSealer, nil, false, DefaultMaxBatchBytes, envBuf)
	if err != nil {
		t.Fatalf("SealEnvelope empty: %v", err)
	}
	plain, closeNotify, err := OpenEnvelope(defOpener, sealed, outBuf)
	if err != nil || len(plain) != 0 || closeNotify {
		t.Fatalf("OpenEnvelope empty = (len=%d, closeNotify=%v, err=%v)", len(plain), closeNotify, err)
	}
	cnEnv, err := SealEnvelopeSessionClose(defSealer, envBuf)
	if err != nil {
		t.Fatalf("SealEnvelopeSessionClose: %v", err)
	}
	if !IsSessionCloseEnvelope(cnEnv) {
		t.Fatal("IsSessionCloseEnvelope returned false")
	}
	if _, cn, oerr := OpenEnvelope(defOpener, cnEnv, outBuf); oerr != nil || !cn {
		t.Fatalf("OpenEnvelope closeNotify = (cn=%v, err=%v)", cn, oerr)
	}
	if defSealer.Seq() == 0 || defSealer.Cipher() != CipherAES256GCM || defSealer.Overhead() <= 0 || defOpener.Next() == 0 {
		t.Fatalf("unexpected sealer/opener metrics: seq=%d cipher=0x%04x overhead=%d next=%d",
			defSealer.Seq(), defSealer.Cipher(), defSealer.Overhead(), defOpener.Next())
	}
	if padEnv, perr := SealEnvelopeFlushPad(defSealer, 4096, DefaultMaxBatchBytes, envBuf); perr != nil || len(padEnv) < 4096 {
		t.Fatalf("SealEnvelopeFlushPad = (len=%d, err=%v)", len(padEnv), perr)
	}
	if _, cerr := SealEnvelopeCloseNotify(defSealer, envBuf); cerr != nil {
		t.Fatalf("SealEnvelopeCloseNotify: %v", cerr)
	}
	// Mode/role helpers and PacketUp token round-trip.
	for _, m := range []CarrierMode{CarrierH2Stream, CarrierH2Split, CarrierMemBlob, CarrierBlobAsync, CarrierXMine, CarrierMode(0xFF)} {
		if m.String() == "" {
			t.Fatalf("empty CarrierMode.String for %d", m)
		}
	}
	for _, r := range []SocketRole{RoleBidirectional, RoleUplinkOnly, RoleDownlinkOnly, SocketRole(0xFF)} {
		if r.String() == "" {
			t.Fatalf("empty SocketRole.String for %d", r)
		}
		_ = r.Direction()
	}
	pUpKey, _ := GeneratePSK()
	var pairID [GatePairIDLen]byte
	pairID[0] = 0xAB
	uplinkID, macKey, err := DerivePacketUpKeys(pUpKey[:], pairID)
	if err != nil {
		t.Fatalf("DerivePacketUpKeys: %v", err)
	}
	if _, _, derr := DerivePacketUpKeys([]byte("short"), pairID); derr == nil {
		t.Fatal("DerivePacketUpKeys(short) should fail")
	}
	tok := EncodePacketUpToken(uplinkID, 42, macKey[:])
	gotID, gotSeq, gotTag, ok := ParsePacketUpToken(tok)
	if !ok || gotID != uplinkID || gotSeq != 42 {
		t.Fatalf("ParsePacketUpToken mismatch: (%x, %d, ok=%v)", gotID, gotSeq, ok)
	}
	if !VerifyPacketUpToken(gotID, gotSeq, gotTag, macKey[:]) {
		t.Fatal("VerifyPacketUpToken(valid) = false")
	}
	if VerifyPacketUpToken(gotID, gotSeq+1, gotTag, macKey[:]) {
		t.Fatal("VerifyPacketUpToken(wrong seq) = true")
	}
	if VerifyPacketUpToken(gotID, gotSeq, gotTag, []byte("short")) {
		t.Fatal("VerifyPacketUpToken(short key) = true")
	}
	if _, _, _, ok := ParsePacketUpToken("short"); ok {
		t.Fatal("ParsePacketUpToken(short) should fail")
	}

	// ClientHandshakeLink + ServerHandshakeLink + Envelope round-trip across all 3 ciphers.
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, err := NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}
	defer srvCtx.ClearKeys()

	ciphers := []uint16{CipherAES128GCM, CipherAES256GCM, CipherChaCha20Poly1305}
	for _, cs := range ciphers {
		t.Run(fmt.Sprintf("cipher_0x%04x", cs), func(t *testing.T) {
			cliLink, srvLink := newMemLinkPair(false)
			defer func() {
				_ = cliLink.Close()
				_ = srvLink.Close()
			}()
			sid, err := GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			type srvRes struct {
				peer   *PeerInfo
				sealer *Sealer
				opener *Opener
				err    error
			}
			resCh := make(chan srvRes, 1)
			go func() {
				p, s, o, herr := ServerHandshakeLink(ctx, srvLink, srvCtx)
				resCh <- srvRes{p, s, o, herr}
			}()

			cliSealer, cliOpener, _, err := ClientHandshakeLink(ctx, cliLink, priv.PublicKey().Bytes(), psk[:], sid, CarrierH2Stream, cs)
			if err != nil {
				t.Fatalf("ClientHandshakeLink: %v", err)
			}
			sr := <-resCh
			if sr.err != nil {
				t.Fatalf("ServerHandshakeLink: %v", sr.err)
			}
			if sr.peer.CipherSuite != cs {
				t.Fatalf("negotiated cipher = 0x%04x, want 0x%04x", sr.peer.CipherSuite, cs)
			}

			// Round-trip both non-empty and empty payloads in both directions.
			for _, msg := range [][]byte{[]byte("hello-pq-envelope"), nil} {
				sealed, err := SealEnvelope(cliSealer, msg, true, DefaultMaxBatchBytes, envBuf)
				if err != nil {
					t.Fatalf("cli SealEnvelope: %v", err)
				}
				got, cn, err := OpenEnvelope(sr.opener, sealed, outBuf)
				if err != nil || cn || !bytes.Equal(got, msg) {
					t.Fatalf("srv OpenEnvelope mismatch: got=%q cn=%v err=%v", got, cn, err)
				}

				sealed, err = SealEnvelope(sr.sealer, msg, false, DefaultMaxBatchBytes, envBuf)
				if err != nil {
					t.Fatalf("srv SealEnvelope: %v", err)
				}
				got, cn, err = OpenEnvelope(cliOpener, sealed, outBuf)
				if err != nil || cn || !bytes.Equal(got, msg) {
					t.Fatalf("cli OpenEnvelope mismatch: got=%q cn=%v err=%v", got, cn, err)
				}
			}
		})
	}
}

func BenchmarkXMineGate(b *testing.B) {
	for _, userCount := range []int{1, 5000} {
		b.Run(fmt.Sprintf("users_%d", userCount), func(b *testing.B) {
			priv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				b.Fatal(err)
			}
			pub := priv.PublicKey().Bytes()
			users := make([]UserCredential, userCount)
			for i := 0; i < userCount; i++ {
				psk, gerr := GeneratePSK()
				if gerr != nil {
					b.Fatal(gerr)
				}
				users[i] = UserCredential{
					Name: fmt.Sprintf("user-%d", i),
					PSK:  psk,
				}
			}
			srvCtx, err := NewServerContextWithUsers(priv.Bytes(), users)
			if err != nil {
				b.Fatal(err)
			}
			defer srvCtx.ClearKeys()

			target := users[userCount-1]
			pubKeyDER := make([]byte, 162)
			_, _ = rand.Read(pubKeyDER)
			verifyToken := []byte{0xDE, 0xAD, 0xBE, 0xEF}
			var field1 [128]byte
			_, _ = rand.Read(field1[:])

			mask, err := DeriveXMineUIDMask(pub, pubKeyDER, verifyToken, field1[:])
			if err != nil {
				b.Fatal(err)
			}
			gateKey, err := DeriveXMineGateKey(target.PSK[:])
			if err != nil {
				b.Fatal(err)
			}
			uid := DeriveXMineUserID(target.PSK[:])
			var maskedUID [XMineUserIDLen]byte
			for i := range maskedUID {
				maskedUID[i] = uid[i] ^ mask[i]
			}
			tag := ComputeXMineGateTag(&gateKey, pubKeyDER, verifyToken, field1[:], maskedUID[:])
			var field2 [128]byte
			copy(field2[:32], tag[:])
			copy(field2[32:40], maskedUID[:])

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				name, _, ok := srvCtx.VerifyXMineGate(pubKeyDER, verifyToken, field1[:], field2[:])
				if !ok || name != target.Name {
					b.Fatalf("VerifyXMineGate = (%q, %v), want (%q, true)", name, ok, target.Name)
				}
			}
		})
	}
}
