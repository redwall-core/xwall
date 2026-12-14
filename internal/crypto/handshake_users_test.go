package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

func TestServerContextDynamicUsers(t *testing.T) {
	priv, pub, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContextWithUsers(priv, nil)
	if err != nil {
		t.Fatalf("empty NewServerContextWithUsers failed: %v", err)
	}
	if len(srv.UserNames()) != 0 {
		t.Fatalf("expected 0 users initially, got %v", srv.UserNames())
	}

	pskAlice, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	pskBob, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Handshake against empty server must fail with ErrHandshakeAuth.
	var sid [SessionIDLen]byte
	_, _ = rand.Read(sid[:])
	pkt, _, err := BuildClientInit(pub, pskAlice[:], sid, RoleBidirectional, 1, CarrierH2Stream, CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, aerr := srv.AcceptClientInit(pkt, time.Now()); !errors.Is(aerr, ErrHandshakeAuth) {
		t.Fatalf("expected ErrHandshakeAuth on empty server, got %v", aerr)
	}

	credAlice, err := srv.AddUser("alice", pskAlice)
	if err != nil {
		t.Fatalf("AddUser alice: %v", err)
	}
	if credAlice.Gen == 0 {
		t.Fatal("expected non-zero Gen")
	}
	if !srv.IsCredentialActive("alice", credAlice.Gen) {
		t.Fatal("expected alice credential active")
	}
	if !srv.HasUser("alice") {
		t.Fatal("expected HasUser(alice) true")
	}

	// Duplicate name and duplicate PSK must fail.
	if _, aerr := srv.AddUser("alice", pskBob); !errors.Is(aerr, ErrUserExists) {
		t.Fatalf("expected ErrUserExists, got %v", aerr)
	}
	if _, aerr := srv.AddUser("bob", pskAlice); !errors.Is(aerr, ErrDuplicatePSK) {
		t.Fatalf("expected ErrDuplicatePSK, got %v", aerr)
	}

	credBob, err := srv.AddUser("bob", pskBob)
	if err != nil {
		t.Fatalf("AddUser bob: %v", err)
	}
	names := srv.UserNames()
	if len(names) != 2 || names[0] != "alice" || names[1] != "bob" {
		t.Fatalf("unexpected UserNames: %v", names)
	}

	// Authenticate alice through full ClientInit -> ServerResp -> ClientConfirm.
	pkt2, cst, err := BuildClientInit(pub, pskAlice[:], sid, RoleBidirectional, 2, CarrierH2Stream, CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	resp2, pend2, err := srv.AcceptClientInit(pkt2, time.Now())
	if err != nil {
		t.Fatalf("AcceptClientInit alice: %v", err)
	}
	if aerr := cst.AcceptServerResp(resp2); aerr != nil {
		t.Fatalf("AcceptServerResp alice: %v", aerr)
	}
	confirm2, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatalf("BuildClientConfirm alice: %v", err)
	}
	peer, err := srv.CompleteClientConfirm(pend2, confirm2, time.Now())
	if err != nil {
		t.Fatalf("CompleteClientConfirm alice: %v", err)
	}
	if peer.UserName != "alice" || peer.CredGen != credAlice.Gen {
		t.Fatalf("unexpected peer: %+v", peer)
	}

	// ReplaceUsers must reject duplicate names or PSKs before mutating state.
	if _, _, rerr := srv.ReplaceUsers([]UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "alice", PSK: pskBob},
	}); !errors.Is(rerr, ErrUserExists) {
		t.Fatalf("expected ErrUserExists in ReplaceUsers, got %v", rerr)
	}
	if _, _, rerr := srv.ReplaceUsers([]UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "bob2", PSK: pskAlice},
	}); !errors.Is(rerr, ErrDuplicatePSK) {
		t.Fatalf("expected ErrDuplicatePSK in ReplaceUsers, got %v", rerr)
	}

	// Valid ReplaceUsers: keep alice unchanged, rotate bob's PSK, add charlie.
	pskBobNew, _ := GeneratePSK()
	pskCharlie, _ := GeneratePSK()
	added, removedOrRotated, err := srv.ReplaceUsers([]UserCredential{
		{Name: "alice", PSK: pskAlice},
		{Name: "bob", PSK: pskBobNew},
		{Name: "charlie", PSK: pskCharlie},
	})
	if err != nil {
		t.Fatalf("ReplaceUsers failed: %v", err)
	}
	if len(added) != 1 || added[0] != "charlie" {
		t.Fatalf("expected added=[charlie], got %v", added)
	}
	if len(removedOrRotated) != 1 || removedOrRotated[0] != "bob" {
		t.Fatalf("expected removedOrRotated=[bob], got %v", removedOrRotated)
	}
	if !srv.IsCredentialActive("alice", credAlice.Gen) {
		t.Fatal("alice Gen should be preserved across ReplaceUsers")
	}
	if srv.IsCredentialActive("bob", credBob.Gen) {
		t.Fatal("old bob Gen should be invalidated after PSK rotation")
	}

	// DeleteUser.
	if !srv.DeleteUser("bob") {
		t.Fatal("expected DeleteUser(bob) true")
	}
	if srv.DeleteUser("bob") {
		t.Fatal("expected second DeleteUser(bob) false")
	}
	if srv.HasUser("bob") {
		t.Fatal("expected HasUser(bob) false")
	}

	// Verify old bob PSK fails auth.
	pktBobOld, _, err := BuildClientInit(pub, pskBob[:], sid, RoleBidirectional, 3, CarrierH2Stream, CipherAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.AcceptClientInit(pktBobOld, time.Now()); !errors.Is(err, ErrHandshakeAuth) {
		t.Fatalf("expected ErrHandshakeAuth for deleted bob, got %v", err)
	}
	if bytes.Equal(pskAlice[:], pskBob[:]) {
		t.Fatal("unexpected equal PSKs")
	}
}

func TestServerContextClearKeysConcurrentVerifyRace(t *testing.T) {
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

	now := time.Now()
	tok, _, err := BuildHeaderGate(pub, psk[:], "/test", now)
	if err != nil {
		t.Fatal(err)
	}
	pkt, _, err := BuildClientInitAt(pub, psk[:], [SessionIDLen]byte{1, 2, 3, 4}, RoleBidirectional, 1, CarrierH2Stream, CipherChaCha20Poly1305, now)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _, _ = srv.VerifyHeaderGate(tok, "/test", now)
				_, p, aerr := srv.AcceptClientInit(pkt, now)
				if aerr == nil && p != nil {
					srv.Replay.AbortPending(p.EphPub, p.Timestamp, p.PendingGen)
					p.ClearKeys()
				}
				_ = srv.PublicKey()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		srv.ClearKeys()
	}()
	wg.Wait()
}

type fakeCapLink struct {
	carrier.Link
	caps carrier.Capabilities
}

func (f fakeCapLink) Capabilities() carrier.Capabilities { return f.caps }

func TestDeleteUserZeroesTailAndAsyncHandshakeTTL(t *testing.T) {
	priv, _, err := GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk1, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	psk2, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServerContextWithUsers(priv, []UserCredential{
		{Name: "alice", PSK: psk1},
		{Name: "bob", PSK: psk2},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Force bob into the same UserID bucket as alice to verify slice-tail zeroing.
	srv.usersMu.Lock()
	aliceCred := srv.usersByName["alice"]
	bobCred := srv.usersByName["bob"]
	bobCred.UserID = aliceCred.UserID
	srv.usersByName["bob"] = bobCred
	srv.usersByID[aliceCred.UserID] = []UserCredential{aliceCred, bobCred}
	backing := srv.usersByID[aliceCred.UserID]
	srv.usersMu.Unlock()

	if !srv.DeleteUser("alice") {
		t.Fatal("DeleteUser(alice) returned false")
	}
	if backing[1] != (UserCredential{}) {
		t.Fatalf("freed tail element in usersByID backing array was not zeroed: %+v", backing[1])
	}

	if got := handshakeTTLForLink(fakeCapLink{caps: carrier.Capabilities{AsyncStorage: false}}); got != defaultHandshakeTTL {
		t.Fatalf("handshakeTTLForLink(sync) = %v, want %v", got, defaultHandshakeTTL)
	}
	if got := handshakeTTLForLink(fakeCapLink{caps: carrier.Capabilities{AsyncStorage: true}}); got != AsyncStorageHandshakeTTL {
		t.Fatalf("handshakeTTLForLink(async) = %v, want %v", got, AsyncStorageHandshakeTTL)
	}
}
