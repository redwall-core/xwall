package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"testing"
	"time"
)

func TestHandshakeFullTranscriptBinding(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Check every critical offset in ClientInit: flipping ANY bit must fail.
	criticalClientOffsets := []int{
		clientInitOffVersion,     // version
		clientInitOffCipher,      // cipher MSB
		clientInitOffCipher + 1,  // cipher LSB
		clientInitOffMode,        // carrier mode
		clientInitOffRole,        // role
		clientInitOffSessionID,   // sessionID
		clientInitOffLinkID + 3,  // linkID
		clientInitOffNonce,       // client nonce
		clientInitOffNonce + 28,  // masked UID
		clientInitOffEphPub,      // C_eph_pub
		clientInitOffMLKEMEK,     // MLKEM_EK start
		clientInitOffMLKEMEK + 7, // MLKEM_EK mid
		clientInitOffPadLen,      // PadLen high byte
		clientInitOffPadLen + 1,  // PadLen low byte
	}
	for _, off := range criticalClientOffsets {
		pkt, _, berr := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, 42, CarrierH2Stream, CipherAES256GCM, now)
		if berr != nil {
			t.Fatal(berr)
		}
		pkt[off] ^= 0x01
		if _, _, aerr := srv.AcceptClientInit(pkt, now); aerr == nil {
			t.Fatalf("mutation at ClientInit offset %d unexpectedly succeeded", off)
		}
	}
	// Mutating final AuthBox byte must also fail.
	pktAuthMut, _, err := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, 43, CarrierH2Stream, CipherAES256GCM, now)
	if err != nil {
		t.Fatal(err)
	}
	pktAuthMut[len(pktAuthMut)-1] ^= 0x01
	if _, _, aerr := srv.AcceptClientInit(pktAuthMut, now); aerr == nil {
		t.Fatal("mutation at ClientInit AuthBox unexpectedly succeeded")
	}

	// Mutating any byte in ServerResp must break ClientState.AcceptServerResp.
	criticalServerOffsets := []int{
		serverRespOffVersion,
		serverRespOffCipher,
		serverRespOffCipher + 1,
		serverRespOffNonce,
		serverRespOffEphPub,
		serverRespOffMLKEMCT,
		serverRespOffMLKEMCT + 100,
		serverRespOffPadLen,
		serverRespOffPadLen + 1,
	}
	for i, off := range criticalServerOffsets {
		pkt, cst, berr := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, uint32(100+i), CarrierH2Split, CipherChaCha20Poly1305, now)
		if berr != nil {
			t.Fatal(berr)
		}
		resp, pend, aerr := srv.AcceptClientInit(pkt, now)
		if aerr != nil {
			t.Fatalf("AcceptClientInit failed: %v", aerr)
		}
		resp[off] ^= 0x01
		if rerr := cst.AcceptServerResp(resp); rerr == nil {
			t.Fatalf("mutation at ServerResp offset %d unexpectedly succeeded", off)
		}
		srv.Replay.AbortPending(pend.EphPub, pend.Timestamp, pend.PendingGen)
		pend.ClearKeys()
		cst.ClearKeys()
	}

	// Mutating ClientConfirm must fail CompleteClientConfirm.
	pkt, cst, err := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, 999, CarrierH2Stream, CipherAES128GCM, now)
	if err != nil {
		t.Fatal(err)
	}
	resp, pend, err := srv.AcceptClientInit(pkt, now)
	if err != nil {
		t.Fatal(err)
	}
	if aerr := cst.AcceptServerResp(resp); aerr != nil {
		t.Fatal(aerr)
	}
	confirm, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	confirm[len(confirm)-1] ^= 0x01
	if _, cerr := srv.CompleteClientConfirm(pend, confirm, now); !errors.Is(cerr, ErrHandshakeAuth) {
		t.Fatalf("expected ErrHandshakeAuth on tampered ClientConfirm, got %v", cerr)
	}
}

func commitPendingForTest(rc *ReplayCache, user string, eph [KeyLen]byte, ts int64, now time.Time) bool {
	gen, seen := rc.BeginPending(user, eph, ts, now)
	if seen {
		return true
	}
	return rc.Commit(user, eph, ts, gen, now)
}

func TestReplayPendingCommittedAndIsolation(t *testing.T) {
	base := time.Unix(1800000000, 0)
	rc := NewReplayCacheWithBounds(ReplayTTL, 100, 10)

	// 1. Uncompleted handshakes stay in pending and NEVER fill committed cache.
	for i := 0; i < 500; i++ {
		var eph [KeyLen]byte
		_, _ = rand.Read(eph[:])
		if _, seen := rc.BeginPending("attacker", eph, base.Unix(), base); seen {
			t.Fatalf("unexpected pending rejection at %d", i)
		}
	}
	if rc.Len() != 0 {
		t.Fatalf("pending handshakes leaked into committed cache: len=%d", rc.Len())
	}
	if rc.PendingLen() > pendingMaxPerUser {
		t.Fatalf("pending cache exceeded per-user cap: %d > %d", rc.PendingLen(), pendingMaxPerUser)
	}

	// 2. Single-user per-user quota is enforced and isolated; noisy users cannot
	// block legitimate users even when global capacity fills.
	for i := 0; i < 10; i++ {
		var eph [KeyLen]byte
		eph[0] = byte(i)
		eph[1] = 0xAA
		if seen := commitPendingForTest(rc, "default", eph, base.Unix(), base); seen {
			t.Fatalf("unexpected single-user commit rejection at %d", i)
		}
	}
	var extraDefault [KeyLen]byte
	extraDefault[0] = 99
	if seen := commitPendingForTest(rc, "default", extraDefault, base.Unix(), base); !seen {
		t.Fatal("expected single-user per-user quota to fail closed at limit")
	}

	// A separate user "alice" MUST succeed despite "default" hitting its quota.
	var ephAlice [KeyLen]byte
	ephAlice[0] = 0x55
	if seen := commitPendingForTest(rc, "alice", ephAlice, base.Unix(), base); seen {
		t.Fatal("alice was blocked by default user's quota")
	}

	// 3. Global cache with unexpired entries fails closed instead of evicting active replay records.
	rcGlobal := NewReplayCacheWithBounds(ReplayTTL, 20, 15)
	for i := 0; i < 15; i++ {
		var eph [KeyLen]byte
		eph[0] = byte(i)
		eph[1] = 0x11
		if commitPendingForTest(rcGlobal, "noisy", eph, base.Unix(), base) {
			t.Fatalf("noisy commit %d failed", i)
		}
	}
	for i := 0; i < 5; i++ {
		var eph [KeyLen]byte
		eph[0] = byte(i)
		eph[1] = 0x22
		if commitPendingForTest(rcGlobal, "bob", eph, base.Unix(), base) {
			t.Fatalf("bob commit %d failed", i)
		}
	}
	var ephCarol [KeyLen]byte
	ephCarol[0] = 0x77
	if seen := commitPendingForTest(rcGlobal, "carol", ephCarol, base.Unix(), base); !seen {
		t.Fatal("expected Commit to fail closed when global cache is full of unexpired entries")
	}
}

func TestReplayCommitRequiresPendingOwnerAndGen(t *testing.T) {
	now := time.Unix(1770000000, 0)
	rc := NewReplayCache()
	var eph [KeyLen]byte
	_, _ = rand.Read(eph[:])

	if seen := rc.Commit("alice", eph, now.Unix(), 0, now); !seen {
		t.Fatal("Commit with gen=0 did not fail closed")
	}
	if rc.Len() != 0 || rc.PendingLen() != 0 {
		t.Fatalf("gen=0 Commit mutated replay cache: committed=%d pending=%d", rc.Len(), rc.PendingLen())
	}

	gen, replay := rc.BeginPending("alice", eph, now.Unix(), now)
	if replay || gen == 0 {
		t.Fatalf("BeginPending = (%d, %v), want (>0, false)", gen, replay)
	}
	if seen := rc.Commit("alice", eph, now.Unix(), 0, now); !seen {
		t.Fatal("Commit with gen=0 for pending entry did not fail closed")
	}
	if seen := rc.Commit("bob", eph, now.Unix(), gen, now); !seen {
		t.Fatal("Commit with mismatched user did not fail closed")
	}
	if rc.PendingLen() != 1 {
		t.Fatalf("failed Commit removed pending entry: PendingLen=%d", rc.PendingLen())
	}
	if seen := rc.Commit("alice", eph, now.Unix(), gen, now); seen {
		t.Fatal("Commit with matching user and generation unexpectedly failed")
	}
	if rc.Len() != 1 || rc.PendingLen() != 0 {
		t.Fatalf("matching Commit state: committed=%d pending=%d, want 1/0", rc.Len(), rc.PendingLen())
	}
}

func TestReplayMonotonicClockNTPRollback(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1800000000, 0)
	tsClient := t0.Add(MaxClockSkew)

	// Advance monotonic clock within ReplayTTL while wall clock jumps & rolls back -> must NOT reopen replay window.
	monoNow := t0
	srv.Replay.SetMonoClockForTest(func() time.Time { return monoNow })
	pkt, cst, err := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, 1, CarrierH2Stream, CipherAES128GCM, tsClient)
	if err != nil {
		t.Fatal(err)
	}
	resp, pend, err := srv.AcceptClientInit(pkt, t0)
	if err != nil {
		t.Fatal(err)
	}
	if aerr := cst.AcceptServerResp(resp); aerr != nil {
		t.Fatal(aerr)
	}
	confirm, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	if _, cerr := srv.CompleteClientConfirm(pend, confirm, t0); cerr != nil {
		t.Fatal(cerr)
	}

	monoNow = monoNow.Add(2*MaxClockSkew - 10*time.Second)
	g, _ := srv.Replay.BeginPending("default", [KeyLen]byte{1, 2, 3}, t0.Unix(), t0)
	srv.Replay.AbortPending([KeyLen]byte{1, 2, 3}, t0.Unix(), g)
	rolledBack := t0.Add(2*MaxClockSkew - 10*time.Second)
	if _, _, rerr := srv.AcceptClientInit(pkt, rolledBack); !errors.Is(rerr, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected after NTP rollback, got %v", rerr)
	}
}

func TestRecordLimitAndClearKeys(t *testing.T) {
	var key [KeyLen]byte
	_, _ = rand.Read(key[:])
	sealer, err := NewSealerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	if sealer.Limit() != MaxRecordsAES128GCM {
		t.Fatalf("unexpected AES-128-GCM maxRecords: %d != %d", sealer.Limit(), MaxRecordsAES128GCM)
	}
	opener, err := NewOpenerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	sealer.SetMaxRecordsForTest(3)
	opener.SetMaxRecordsForTest(3)

	buf := AcquireEnvelopeBuf()
	defer ReleaseEnvelopeBuf(buf)

	for i := 0; i < 2; i++ {
		env, serr := SealEnvelope(sealer, []byte("hello"), false, DefaultMaxBatchBytes, buf[:])
		if serr != nil {
			t.Fatalf("seal %d: %v", i, serr)
		}
		plain, _, oerr := OpenEnvelope(opener, env, buf[:])
		if oerr != nil || !bytes.Equal(plain, []byte("hello")) {
			t.Fatalf("open %d failed: %v", i, oerr)
		}
	}
	if sealer.Seq() != 3 || opener.Next() != 3 {
		t.Fatalf("expected seq/next == 3 at strict < lim boundary, got %d/%d", sealer.Seq(), opener.Next())
	}
	if _, serr := SealEnvelope(sealer, []byte("limit"), false, DefaultMaxBatchBytes, buf[:]); !errors.Is(serr, ErrRecordLimitReached) {
		t.Fatalf("expected ErrRecordLimitReached at seq == lim, got %v", serr)
	}
	if _, oerr := opener.Open(buf[:0], []byte("dummy"), nil); !errors.Is(oerr, ErrRecordLimitReached) {
		t.Fatalf("expected Opener ErrRecordLimitReached at next == lim, got %v", oerr)
	}

	// Verify exact 2^23 strict boundary (SeqNum < 2^23): 2^23-1 succeeds, 2^23 is rejected.
	sealer2, err := NewSealerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	opener2, err := NewOpenerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	sealer2.seq.Store(MaxRecordsAES128GCM - 1)
	opener2.next = MaxRecordsAES128GCM - 1
	envLast, serr := SealEnvelope(sealer2, []byte("last"), false, DefaultMaxBatchBytes, buf[:])
	if serr != nil {
		t.Fatalf("seal at 2^23-1 failed: %v", serr)
	}
	if plain, _, oerr := OpenEnvelope(opener2, envLast, buf[:]); oerr != nil || !bytes.Equal(plain, []byte("last")) {
		t.Fatalf("open at 2^23-1 failed: %v", oerr)
	}
	if sealer2.Seq() != MaxRecordsAES128GCM {
		t.Fatalf("sealer2.Seq() = %d, want %d", sealer2.Seq(), MaxRecordsAES128GCM)
	}
	if _, serr := SealEnvelope(sealer2, []byte("over"), false, DefaultMaxBatchBytes, buf[:]); !errors.Is(serr, ErrRecordLimitReached) {
		t.Fatalf("expected ErrRecordLimitReached at exact 2^23, got %v", serr)
	}
	if _, oerr := opener2.Open(buf[:0], []byte("dummy"), nil); !errors.Is(oerr, ErrRecordLimitReached) {
		t.Fatalf("expected Opener ErrRecordLimitReached at exact 2^23, got %v", oerr)
	}

	sealer.ClearKeys()
	opener.ClearKeys()
	if _, serr := sealer.Seal(nil, []byte("x"), nil); !errors.Is(serr, ErrNonceExhausted) {
		t.Fatalf("expected ErrNonceExhausted after ClearKeys, got %v", serr)
	}
}

func TestEnvelopeZeroAllocs(t *testing.T) {
	var key [KeyLen]byte
	_, _ = rand.Read(key[:])
	for _, cs := range []uint16{CipherAES128GCM, CipherAES256GCM, CipherChaCha20Poly1305} {
		sealer, err := NewSealerWithCipher(key[:], cs)
		if err != nil {
			t.Fatal(err)
		}
		opener, err := NewOpenerWithCipher(key[:], cs)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, DefaultMaxBatchBytes)
		payload := bytes.Repeat([]byte{0xAB}, 15000)

		allocs := testing.AllocsPerRun(200, func() {
			env, serr := SealEnvelope(sealer, payload, false, DefaultMaxBatchBytes, buf)
			if serr != nil {
				t.Fatal(serr)
			}
			got, closeNotify, oerr := OpenEnvelope(opener, env, buf)
			if oerr != nil || closeNotify || len(got) != len(payload) {
				t.Fatalf("OpenEnvelope failed: len=%d close=%v err=%v", len(got), closeNotify, oerr)
			}
		})
		if allocs != 0 {
			t.Fatalf("cipher 0x%04x envelope roundtrip had %.1f allocs/op, want 0", cs, allocs)
		}
	}
}

func TestEnvelopeSessionCloseZeroAllocs(t *testing.T) {
	var key [KeyLen]byte
	_, _ = rand.Read(key[:])
	sealer, err := NewSealerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := NewOpenerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, DefaultMaxBatchBytes)
	allocs := testing.AllocsPerRun(100, func() {
		env, serr := SealEnvelopeSessionClose(sealer, buf)
		if serr != nil {
			t.Fatal(serr)
		}
		if !IsSessionCloseEnvelope(env) {
			t.Fatal("IsSessionCloseEnvelope returned false for session close envelope")
		}
		frames, closeNotify, oerr := OpenEnvelope(opener, env, buf)
		if oerr != nil || !closeNotify || len(frames) != 0 {
			t.Fatalf("OpenEnvelope(sessionClose) = len=%d close=%v err=%v", len(frames), closeNotify, oerr)
		}
		if !IsSessionCloseEnvelope(env) {
			t.Fatal("IsSessionCloseEnvelope returned false after in-place OpenEnvelope")
		}
	})
	if allocs != 0 {
		t.Fatalf("SealEnvelopeSessionClose/OpenEnvelope roundtrip had %.1f allocs/op, want 0", allocs)
	}

	// Non-zero flags on EnvelopeTypeData must still be rejected.
	dataEnv, err := SealEnvelope(sealer, []byte("abc"), false, DefaultMaxBatchBytes, buf)
	if err != nil {
		t.Fatal(err)
	}
	dataEnv[1] = EnvelopeFlagSessionClose
	if _, _, err := OpenEnvelope(opener, dataEnv, buf); err == nil {
		t.Fatal("OpenEnvelope accepted non-zero flags on EnvelopeTypeData")
	}
}

func BenchmarkEnvelope16KiB(b *testing.B) {
	var key [KeyLen]byte
	_, _ = rand.Read(key[:])
	sealer, err := NewSealerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		b.Fatal(err)
	}
	opener, err := NewOpenerWithCipher(key[:], CipherAES128GCM)
	if err != nil {
		b.Fatal(err)
	}
	sealer.SetMaxRecordsForTest(0)
	opener.SetMaxRecordsForTest(0)
	buf := make([]byte, DefaultMaxBatchBytes)
	payload := bytes.Repeat([]byte{0x42}, 16000)

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, serr := SealEnvelope(sealer, payload, false, DefaultMaxBatchBytes, buf)
		if serr != nil {
			b.Fatal(serr)
		}
		got, _, oerr := OpenEnvelope(opener, env, buf)
		if oerr != nil || len(got) != len(payload) {
			b.Fatal(oerr)
		}
	}
}

func TestHandshakeSizesRandomized(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1770000000, 0)

	initLens := make(map[int]struct{})
	respLens := make(map[int]struct{})
	confLens := make(map[int]struct{})

	for i := 0; i < 24; i++ {
		initPkt, cst, berr := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, uint32(i+1), CarrierH2Stream, CipherAES256GCM, now)
		if berr != nil {
			t.Fatal(berr)
		}
		if len(initPkt) < ClientInitMinLen || len(initPkt) > ClientInitMaxLen {
			t.Fatalf("ClientInit len %d out of [%d, %d]", len(initPkt), ClientInitMinLen, ClientInitMaxLen)
		}
		initLens[len(initPkt)] = struct{}{}

		respPkt, pend, aerr := srv.AcceptClientInit(initPkt, now)
		if aerr != nil {
			t.Fatalf("AcceptClientInit[%d]: %v", i, aerr)
		}
		if len(respPkt) < ServerRespMinLen || len(respPkt) > ServerRespMaxLen {
			t.Fatalf("ServerResp len %d out of [%d, %d]", len(respPkt), ServerRespMinLen, ServerRespMaxLen)
		}
		respLens[len(respPkt)] = struct{}{}

		if serr := cst.AcceptServerResp(respPkt); serr != nil {
			t.Fatalf("AcceptServerResp[%d]: %v", i, serr)
		}
		confPkt, cerr := cst.BuildClientConfirm()
		if cerr != nil {
			t.Fatalf("BuildClientConfirm[%d]: %v", i, cerr)
		}
		if len(confPkt) < ClientConfirmMinLen || len(confPkt) > ClientConfirmMaxLen {
			t.Fatalf("ClientConfirm len %d out of [%d, %d]", len(confPkt), ClientConfirmMinLen, ClientConfirmMaxLen)
		}
		confLens[len(confPkt)] = struct{}{}

		peer, ferr := srv.CompleteClientConfirm(pend, confPkt, now)
		if ferr != nil {
			t.Fatalf("CompleteClientConfirm[%d]: %v", i, ferr)
		}
		peer.ClearKeys()
		cst.ClearKeys()
	}

	if len(initLens) < 2 || len(respLens) < 2 || len(confLens) < 2 {
		t.Fatalf("expected variable handshake lengths, got distinct counts init=%d resp=%d conf=%d",
			len(initLens), len(respLens), len(confLens))
	}
}

func TestHeaderGateAuthAndTimingConstantWork(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pskAlice, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	pskBob, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContextWithUsers(priv, []UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "bob", PSK: pskBob},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1770000000, 0)
	const p1 = "/v2/example-stream"
	const p2 = "/v2/example-stream/u"

	tok1, pairID, err := BuildHeaderGate(pub, pskAlice[:], p1, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok1) != GateTokenEncodedLen {
		t.Fatalf("gate token len = %d, want %d", len(tok1), GateTokenEncodedLen)
	}
	tok2, err := BuildHeaderGateWithPairID(pub, pskAlice[:], p2, pairID, now)
	if err != nil {
		t.Fatal(err)
	}
	if tok1 == tok2 {
		t.Fatal("expected distinct tokens for paired split paths")
	}

	gotPair1, user1, err := srv.VerifyHeaderGate(tok1, p1, now)
	if err != nil || gotPair1 != pairID || user1 != "alice" {
		t.Fatalf("VerifyHeaderGate tok1 = (%x, %q, %v), want (%x, alice, nil)", gotPair1, user1, err, pairID)
	}
	gotPair2, user2, err := srv.VerifyHeaderGate(tok2, p2, now)
	if err != nil || gotPair2 != pairID || user2 != "alice" {
		t.Fatalf("VerifyHeaderGate tok2 = (%x, %q, %v), want (%x, alice, nil)", gotPair2, user2, err, pairID)
	}

	// Path mismatch must fail.
	if _, _, perr := srv.VerifyHeaderGate(tok1, p2, now); !errors.Is(perr, ErrHandshakeAuth) {
		t.Fatalf("expected ErrHandshakeAuth on path mismatch, got %v", perr)
	}
	// Expired token must fail.
	if _, _, eerr := srv.VerifyHeaderGate(tok1, p1, now.Add(MaxClockSkew+2*time.Second)); !errors.Is(eerr, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew on expired token, got %v", eerr)
	}
	// Corrupted MAC character must fail.
	badTok := []byte(tok1)
	badTok[len(badTok)-1] ^= 0x01
	if badTok[len(badTok)-1] == '=' || badTok[len(badTok)-1] < 'A' {
		badTok[len(badTok)-1] = 'A'
		if tok1[len(tok1)-1] == 'A' {
			badTok[len(badTok)-1] = 'B'
		}
	}
	if _, _, merr := srv.VerifyHeaderGate(string(badTok), p1, now); !errors.Is(merr, ErrHandshakeAuth) {
		t.Fatalf("expected ErrHandshakeAuth on tampered token, got %v", merr)
	}
	// Unknown UID exercises constant-work dummy HMAC branch cleanly.
	unknownPSK, _ := GeneratePSK()
	unkTok, _, err := BuildHeaderGate(pub, unknownPSK[:], p1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, uerr := srv.VerifyHeaderGate(unkTok, p1, now); !errors.Is(uerr, ErrHandshakeAuth) {
		t.Fatalf("expected ErrHandshakeAuth on unknown user, got %v", uerr)
	}
}

func TestReplayCacheAbortPendingGenerationSafe(t *testing.T) {
	now := time.Unix(1770000000, 0)
	rc := NewReplayCache()
	var eph [KeyLen]byte
	_, _ = rand.Read(eph[:])

	gen1, replay := rc.BeginPending("alice", eph, now.Unix(), now)
	if replay || gen1 == 0 {
		t.Fatalf("first BeginPending = (%d, %v), want (>0, false)", gen1, replay)
	}
	// Simulate second attempt rejected while gen1 active.
	genBad, replayBad := rc.BeginPending("alice", eph, now.Unix(), now)
	if !replayBad || genBad != 0 {
		t.Fatalf("duplicate BeginPending = (%d, %v), want (0, true)", genBad, replayBad)
	}
	// Calling AbortPending with gen=0 must be a no-op and preserve gen1.
	rc.AbortPending(eph, now.Unix(), 0)
	if rc.PendingLen() != 1 {
		t.Fatalf("PendingLen after AbortPending(0) = %d, want 1", rc.PendingLen())
	}

	// Abort gen1 explicitly, then re-insert as gen2.
	rc.AbortPending(eph, now.Unix(), gen1)
	if rc.PendingLen() != 0 {
		t.Fatalf("PendingLen after AbortPending(gen1) = %d, want 0", rc.PendingLen())
	}
	gen2, replay2 := rc.BeginPending("alice", eph, now.Unix(), now)
	if replay2 || gen2 == gen1 || gen2 == 0 {
		t.Fatalf("re-insert BeginPending = (%d, %v)", gen2, replay2)
	}

	// Stale AbortPending(gen1) must NOT remove gen2.
	rc.AbortPending(eph, now.Unix(), gen1)
	if rc.PendingLen() != 1 {
		t.Fatalf("stale AbortPending(gen1) deleted gen2! PendingLen = %d", rc.PendingLen())
	}

	// Matching AbortPending(gen2) removes it cleanly.
	rc.AbortPending(eph, now.Unix(), gen2)
	if rc.PendingLen() != 0 {
		t.Fatalf("PendingLen after AbortPending(gen2) = %d, want 0", rc.PendingLen())
	}
}

func TestCryptoClockSkewMinInt64Rejected(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	extremeTimes := []time.Time{
		time.Unix(math.MinInt64, 0),
		time.Unix(math.MaxInt64, 0),
		time.Unix(-1<<62, 0),
	}
	for i, badTS := range extremeTimes {
		tok, _, err := BuildHeaderGate(pub, psk[:], "/skew", badTS)
		if err != nil {
			t.Fatalf("case %d BuildHeaderGate: %v", i, err)
		}
		if _, _, verr := srv.VerifyHeaderGate(tok, "/skew", now); !errors.Is(verr, ErrClockSkew) {
			t.Fatalf("case %d VerifyHeaderGate(ts=%d) = %v, want ErrClockSkew", i, badTS.Unix(), verr)
		}

		pkt, _, err := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, uint32(i+1), CarrierH2Stream, CipherAES256GCM, badTS)
		if err != nil {
			t.Fatalf("case %d BuildClientInitAt: %v", i, err)
		}
		if _, _, aerr := srv.AcceptClientInit(pkt, now); !errors.Is(aerr, ErrClockSkew) {
			t.Fatalf("case %d AcceptClientInit(ts=%d) = %v, want ErrClockSkew", i, badTS.Unix(), aerr)
		}
	}
}

func TestReplayCacheCommitChecksGeneration(t *testing.T) {
	now := time.Unix(1770000000, 0)
	rc := NewReplayCache()
	var eph [KeyLen]byte
	_, _ = rand.Read(eph[:])

	gen1, replay1 := rc.BeginPending("alice", eph, now.Unix(), now)
	if replay1 || gen1 == 0 {
		t.Fatalf("BeginPending 1 = (%d, %v), want (>0, false)", gen1, replay1)
	}
	rc.AbortPending(eph, now.Unix(), gen1)

	gen2, replay2 := rc.BeginPending("alice", eph, now.Unix(), now)
	if replay2 || gen2 == 0 || gen2 == gen1 {
		t.Fatalf("BeginPending 2 = (%d, %v), want (>0 != gen1, false)", gen2, replay2)
	}

	// Committing with stale gen1 while pending gen2 is active must fail closed
	// and leave pending[k] with gen2 untouched.
	if seen := rc.Commit("alice", eph, now.Unix(), gen1, now); !seen {
		t.Fatalf("Commit with stale gen1 must fail closed")
	}
	if rc.PendingLen() != 1 {
		t.Fatalf("Commit with stale gen1 removed pending gen2! PendingLen = %d", rc.PendingLen())
	}

	// Committing with matching gen2 removes pending cleanly.
	var eph2 [KeyLen]byte
	_, _ = rand.Read(eph2[:])
	gen3, replay3 := rc.BeginPending("alice", eph2, now.Unix(), now)
	if replay3 || gen3 == 0 {
		t.Fatalf("BeginPending 3 = (%d, %v)", gen3, replay3)
	}
	if seen := rc.Commit("alice", eph2, now.Unix(), gen3, now); seen {
		t.Fatalf("Commit with matching gen3 unexpectedly reported replay")
	}
	if rc.PendingLen() != 1 {
		t.Fatalf("PendingLen after matching Commit(gen3) = %d, want 1 (only gen2 remaining)", rc.PendingLen())
	}
}

func TestHandshakeExpandedPaddingRange(t *testing.T) {
	if HandshakeMaxPadLen != 1024 {
		t.Fatalf("HandshakeMaxPadLen = %d, want 1024", HandshakeMaxPadLen)
	}
	if ClientInitMinLen != 1683 || ClientInitMaxLen != 2707 {
		t.Fatalf("ClientInit range = [%d, %d], want [1683, 2707]", ClientInitMinLen, ClientInitMaxLen)
	}
	if ServerRespMinLen != 1669 || ServerRespMaxLen != 2693 {
		t.Fatalf("ServerResp range = [%d, %d], want [1669, 2693]", ServerRespMinLen, ServerRespMaxLen)
	}
	if ClientConfirmMinLen != 34 || ClientConfirmMaxLen != 546 {
		t.Fatalf("ClientConfirm range = [%d, %d], want [34, 546]", ClientConfirmMinLen, ClientConfirmMaxLen)
	}

	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1770000000, 0)

	var maxInitPad, maxRespPad, maxConfPad int
	for i := 0; i < 64; i++ {
		initPkt, cst, berr := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, uint32(i+1), CarrierH2Stream, CipherAES256GCM, now)
		if berr != nil {
			t.Fatal(berr)
		}
		initPad := len(initPkt) - ClientInitMinLen
		if initPad < 0 || initPad > HandshakeMaxPadLen {
			t.Fatalf("ClientInit pad %d out of [0, %d]", initPad, HandshakeMaxPadLen)
		}
		if initPad > maxInitPad {
			maxInitPad = initPad
		}

		respPkt, pend, aerr := srv.AcceptClientInit(initPkt, now)
		if aerr != nil {
			t.Fatalf("AcceptClientInit[%d]: %v", i, aerr)
		}
		respPad := len(respPkt) - ServerRespMinLen
		if respPad < 0 || respPad > HandshakeMaxPadLen {
			t.Fatalf("ServerResp pad %d out of [0, %d]", respPad, HandshakeMaxPadLen)
		}
		if respPad > maxRespPad {
			maxRespPad = respPad
		}

		if serr := cst.AcceptServerResp(respPkt); serr != nil {
			t.Fatalf("AcceptServerResp[%d]: %v", i, serr)
		}
		confPkt, cerr := cst.BuildClientConfirm()
		if cerr != nil {
			t.Fatalf("BuildClientConfirm[%d]: %v", i, cerr)
		}
		confPad := len(confPkt) - ClientConfirmMinLen
		if confPad < 0 || confPad > 512 {
			t.Fatalf("ClientConfirm pad %d out of [0, 512]", confPad)
		}
		if confPad > maxConfPad {
			maxConfPad = confPad
		}

		peer, ferr := srv.CompleteClientConfirm(pend, confPkt, now)
		if ferr != nil {
			t.Fatalf("CompleteClientConfirm[%d]: %v", i, ferr)
		}
		peer.ClearKeys()
		cst.ClearKeys()
	}

	if maxInitPad <= 255 {
		t.Fatalf("ClientInit max observed pad = %d, expected > 255", maxInitPad)
	}
	if maxRespPad <= 255 {
		t.Fatalf("ServerResp max observed pad = %d, expected > 255", maxRespPad)
	}
	if maxConfPad <= 255 {
		t.Fatalf("ClientConfirm max observed pad = %d, expected > 255", maxConfPad)
	}
}

func TestReplayCacheAsyncStoragePendingTTL(t *testing.T) {
	if AsyncStoragePendingReplayTTL < AsyncStorageHandshakeTTL {
		t.Fatalf("AsyncStoragePendingReplayTTL (%v) must be >= AsyncStorageHandshakeTTL (%v)",
			AsyncStoragePendingReplayTTL, AsyncStorageHandshakeTTL)
	}

	base := time.Unix(1770000000, 0)
	curNow := base
	rc := NewReplayCache()
	rc.SetMonoClockForTest(func() time.Time { return curNow })

	var ephAsync, ephTCP, ephExpired [KeyLen]byte
	_, _ = rand.Read(ephAsync[:])
	_, _ = rand.Read(ephTCP[:])
	_, _ = rand.Read(ephExpired[:])

	// Insert an async-storage pending entry (35s) BEFORE a standard TCP/H2 entry (10s)
	// to verify expiration-ordered sweeping handles mixed carrier TTLs cleanly.
	genAsync, rep := rc.BeginPendingWithTTL("alice", ephAsync, base.Unix(), base, AsyncStoragePendingReplayTTL)
	if rep || genAsync == 0 {
		t.Fatalf("BeginPendingWithTTL(async) = (%d, %v), want (>0, false)", genAsync, rep)
	}
	genTCP, rep := rc.BeginPending("alice", ephTCP, base.Unix(), base)
	if rep || genTCP == 0 {
		t.Fatalf("BeginPending(tcp) = (%d, %v), want (>0, false)", genTCP, rep)
	}

	// At +25s (inside AsyncStorageHandshakeTTL=30s, beyond PendingReplayTTL=10s):
	// TCP/H2 pending entry must be expired, while async-storage entry must still commit.
	curNow = base.Add(25 * time.Second)
	if seen := rc.Commit("alice", ephTCP, base.Unix(), genTCP, curNow); !seen {
		t.Fatalf("expected standard 10s pending entry to expire at +25s")
	}
	if seen := rc.Commit("alice", ephAsync, base.Unix(), genAsync, curNow); seen {
		t.Fatalf("expected AsyncStorage pending entry to remain valid at +25s")
	}

	// Verify async-storage pending entry expires after AsyncStoragePendingReplayTTL (35s).
	genExp, rep := rc.BeginPendingWithTTL("alice", ephExpired, curNow.Unix(), curNow, AsyncStoragePendingReplayTTL)
	if rep || genExp == 0 {
		t.Fatalf("BeginPendingWithTTL(expired) = (%d, %v), want (>0, false)", genExp, rep)
	}
	curNow = curNow.Add(AsyncStoragePendingReplayTTL + time.Second)
	if seen := rc.Commit("alice", ephExpired, base.Unix(), genExp, curNow); !seen {
		t.Fatalf("expected AsyncStorage pending entry to expire after %v", AsyncStoragePendingReplayTTL)
	}

	// Verify ServerContext.AcceptClientInitWithPendingTTL + CompleteClientConfirm at +25s.
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}
	srvNow := base
	srv.Replay.SetMonoClockForTest(func() time.Time { return srvNow })
	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}

	initPkt, cst, err := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, 1, CarrierBlobAsync, CipherAES256GCM, srvNow)
	if err != nil {
		t.Fatal(err)
	}
	defer cst.ClearKeys()

	respPkt, pend, err := srv.AcceptClientInitWithPendingTTL(initPkt, srvNow, AsyncStoragePendingReplayTTL)
	if err != nil {
		t.Fatalf("AcceptClientInitWithPendingTTL: %v", err)
	}
	if aerr := cst.AcceptServerResp(respPkt); aerr != nil {
		t.Fatalf("AcceptServerResp: %v", aerr)
	}
	confPkt, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatalf("BuildClientConfirm: %v", err)
	}

	srvNow = base.Add(25 * time.Second)
	peer, err := srv.CompleteClientConfirm(pend, confPkt, srvNow)
	if err != nil {
		t.Fatalf("CompleteClientConfirm at +25s failed: %v", err)
	}
	peer.ClearKeys()
}

func TestReplayCacheBackwardClockJumpDoesNotBanValidUser(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	curNow := base.Add(3 * time.Hour)

	rc := NewReplayCache()
	rc.SetMonoClockForTest(func() time.Time { return curNow })

	// Fill user "alice" up to replayMaxPerUser at T+3h.
	for i := 0; i < replayMaxPerUser; i++ {
		var eph [KeyLen]byte
		v := uint32(i + 1)
		eph[0], eph[1], eph[2], eph[3] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
		gen, rep := rc.BeginPending("alice", eph, curNow.Unix(), curNow)
		if rep || gen == 0 {
			t.Fatalf("entry %d BeginPending = (%d, %v), want (>0, false)", i, gen, rep)
		}
		if seen := rc.Commit("alice", eph, curNow.Unix(), gen, curNow); seen {
			t.Fatalf("entry %d Commit rejected unexpectedly", i)
		}
	}
	// Also record a pending entry at T+3h to verify pendingLL backward jump sweep.
	var stalePendingEph [KeyLen]byte
	stalePendingEph[0] = 0xEE
	if gen, rep := rc.BeginPending("alice", stalePendingEph, curNow.Unix(), curNow); rep || gen == 0 {
		t.Fatalf("stale pending BeginPending = (%d, %v), want (>0, false)", gen, rep)
	}

	// Simulate an anomalous backward clock jump from T+3h back to T+5m.
	curNow = base.Add(5 * time.Minute)

	// A valid new handshake for "alice" must NOT be banned for 3 hours.
	var freshEph [KeyLen]byte
	freshEph[0] = 0xFF
	gen, rep := rc.BeginPending("alice", freshEph, curNow.Unix(), curNow)
	if rep || gen == 0 {
		t.Fatalf("BeginPending after backward clock jump = (%d, %v), want (>0, false)", gen, rep)
	}
	if seen := rc.Commit("alice", freshEph, curNow.Unix(), gen, curNow); seen {
		t.Fatal("valid user Commit was rejected after backward clock jump (future-stuck entries not swept)")
	}
	if rc.Len() != 1 {
		t.Fatalf("ReplayCache.Len() = %d, want 1 after sweeping future-stuck entries", rc.Len())
	}
	if rc.PendingLen() != 0 {
		t.Fatalf("ReplayCache.PendingLen() = %d, want 0 after sweeping future-stuck pending entries", rc.PendingLen())
	}
}

func TestServerContextCheckUserQuotaPreKEM(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContextWithUsers(priv, []UserCredential{{Name: "alice", PSK: psk}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.ClearKeys()

	errQuota := errors.New("quota exceeded")
	var checkedUser string
	var checkedSID [SessionIDLen]byte
	srv.SetUserQuotaChecker(func(userName string, sessionID [SessionIDLen]byte) error {
		checkedUser = userName
		checkedSID = sessionID
		return errQuota
	})

	sid, err := GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	initPkt, cst, err := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, 1, CarrierH2Stream, CipherAES256GCM, now)
	if err != nil {
		t.Fatal(err)
	}
	defer cst.ClearKeys()

	_, _, err = srv.AcceptClientInit(initPkt, now)
	if !errors.Is(err, errQuota) {
		t.Fatalf("AcceptClientInit = %v, want %v", err, errQuota)
	}
	if checkedUser != "alice" || checkedSID != sid {
		t.Fatalf("quota checker received (%q, %x), want (%q, %x)", checkedUser, checkedSID, "alice", sid)
	}
	// Rejected before BeginPendingWithTTL and before ML-KEM encapsulation,
	// so pending replay cache must remain untouched.
	if got := srv.Replay.PendingLen(); got != 0 {
		t.Fatalf("Replay.PendingLen() = %d, want 0 when rejected pre-KEM", got)
	}
}

func BenchmarkPQHandshake(b *testing.B) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		b.Fatal(err)
	}
	psk, err := GeneratePSK()
	if err != nil {
		b.Fatal(err)
	}
	srv, err := NewServerContext(priv, psk[:])
	if err != nil {
		b.Fatal(err)
	}
	sid, err := GenerateSessionID()
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i > 0 && i%1024 == 0 {
			b.StopTimer()
			srv.Replay = NewReplayCache()
			b.StartTimer()
		}
		initPkt, cst, herr := BuildClientInitAt(pub, psk[:], sid, RoleBidirectional, uint32(i+1), CarrierH2Stream, CipherAES256GCM, now) // #nosec G115 -- benchmark iteration counter
		if herr != nil {
			b.Fatal(herr)
		}
		respPkt, pend, herr := srv.AcceptClientInit(initPkt, now)
		if herr != nil {
			b.Fatal(herr)
		}
		if aerr := cst.AcceptServerResp(respPkt); aerr != nil {
			b.Fatal(aerr)
		}
		confPkt, herr := cst.BuildClientConfirm()
		if herr != nil {
			b.Fatal(herr)
		}
		if _, cerr := srv.CompleteClientConfirm(pend, confPkt, now); cerr != nil {
			b.Fatal(cerr)
		}
	}
}
