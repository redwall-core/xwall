package mux

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func TestServerRegistryUserAllowedTOCTOU(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var allowed atomic.Bool
	allowed.Store(false)

	reg := NewServerRegistry(ctx, ServerConfig{
		UserAllowed: func(userName string, credGen uint64) bool {
			return allowed.Load() && userName == "bob" && credGen == 2
		},
	})
	defer func() { _ = reg.Close() }()

	c1, c2 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = c2.Close() }()
	_, _, srvS, srvO := testCryptoPair(t, crypto.CipherAES128GCM)

	peer := &crypto.PeerInfo{
		UserName:    "bob",
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		CipherSuite: crypto.CipherAES128GCM,
		CredGen:     1,
	}
	err := reg.AttachLink(c1, srvS, srvO, peer)
	if !errors.Is(err, ErrUserRevoked) {
		t.Fatalf("expected ErrUserRevoked, got %v", err)
	}
	if reg.SessionCount() != 0 {
		t.Fatalf("expected 0 sessions, got %d", reg.SessionCount())
	}
	snap := reg.Stats()
	if len(snap.Users) != 0 {
		t.Fatalf("expected no zombie userStats entries, got %+v", snap.Users)
	}
}

func TestServerRegistryStatsAndReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{})
	defer func() { _ = reg.Close() }()

	reg.RegisterUser("alice")
	reg.RegisterUser("bob")

	reg.mu.Lock()
	reg.userStats["alice"].bytesIn.Store(120)
	reg.userStats["alice"].bytesOut.Store(340)
	reg.userStats["bob"].bytesIn.Store(500)
	reg.userStats["bob"].bytesOut.Store(700)
	reg.mu.Unlock()

	if _, ok := reg.StatsAndReset("nonexistent"); ok {
		t.Fatal("expected false for nonexistent user")
	}

	snapAlice, ok := reg.StatsAndReset("alice")
	if !ok {
		t.Fatal("expected true for alice")
	}
	if len(snapAlice.Users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(snapAlice.Users))
	}
	for _, u := range snapAlice.Users {
		switch u.Name {
		case "alice":
			if u.BytesIn != 120 || u.BytesOut != 340 {
				t.Fatalf("unexpected alice snapshot: %+v", u)
			}
		case "bob":
			if u.BytesIn != 500 || u.BytesOut != 700 {
				t.Fatalf("unexpected bob snapshot: %+v", u)
			}
		}
	}

	afterAlice := reg.Stats()
	for _, u := range afterAlice.Users {
		switch u.Name {
		case "alice":
			if u.BytesIn != 0 || u.BytesOut != 0 {
				t.Fatalf("expected alice reset to 0, got %+v", u)
			}
		case "bob":
			if u.BytesIn != 500 || u.BytesOut != 700 {
				t.Fatalf("expected bob untouched, got %+v", u)
			}
		}
	}

	snapAll, ok := reg.StatsAndReset("")
	if !ok {
		t.Fatal("expected true for global reset")
	}
	for _, u := range snapAll.Users {
		if u.Name == "bob" && (u.BytesIn != 500 || u.BytesOut != 700) {
			t.Fatalf("expected bob 500/700 in reset snapshot, got %+v", u)
		}
	}
	afterAll := reg.Stats()
	for _, u := range afterAll.Users {
		if u.BytesIn != 0 || u.BytesOut != 0 {
			t.Fatalf("expected all users reset to 0, got %+v", u)
		}
	}
}

func TestServerRegistryKickUserRecordsTombstone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{})
	defer func() { _ = reg.Close() }()

	sid := [crypto.SessionIDLen]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	c1, c2 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = c2.Close() }()
	_, _, srvS1, srvO1 := testCryptoPair(t, crypto.CipherAES256GCM)

	peer1 := &crypto.PeerInfo{
		UserName:    "alice",
		SessionID:   sid,
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		CipherSuite: crypto.CipherAES256GCM,
		CredGen:     1,
	}
	if err := reg.AttachLink(c1, srvS1, srvO1, peer1); err != nil {
		t.Fatalf("initial AttachLink: %v", err)
	}
	if got := reg.KickUser("alice"); got != 1 {
		t.Fatalf("KickUser(alice) = %d, want 1", got)
	}

	// An in-flight reconnect with the kicked SessionID must be rejected via tombstone.
	c3, c4 := newPipeLinkPair(2, carrier.DirectionBidirectional)
	defer func() { _ = c4.Close() }()
	_, _, srvS2, srvO2 := testCryptoPair(t, crypto.CipherAES256GCM)
	peer2 := &crypto.PeerInfo{
		UserName:    "alice",
		SessionID:   sid,
		LinkID:      2,
		Role:        crypto.RoleBidirectional,
		CipherSuite: crypto.CipherAES256GCM,
		CredGen:     1,
	}
	err := reg.AttachLink(c3, srvS2, srvO2, peer2)
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("AttachLink after KickUser = %v, want ErrSessionClosed", err)
	}
	if reg.SessionCount() != 0 {
		t.Fatalf("SessionCount after rejected reconnect = %d, want 0", reg.SessionCount())
	}
}

func TestServerRegistryCheckSessionQuota(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewServerRegistry(ctx, ServerConfig{
		MaxSessionsPerUser: 1,
	})
	defer func() { _ = reg.Close() }()

	sid1 := [crypto.SessionIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	sid2 := [crypto.SessionIDLen]byte{8, 7, 6, 5, 4, 3, 2, 1}

	if err := reg.CheckSessionQuota("alice", sid1); err != nil {
		t.Fatalf("CheckSessionQuota(alice, sid1) before attach = %v, want nil", err)
	}

	c1, c2 := newPipeLinkPair(1, carrier.DirectionBidirectional)
	defer func() { _ = c2.Close() }()
	_, _, srvS, srvO := testCryptoPair(t, crypto.CipherAES256GCM)
	if err := reg.AttachLink(c1, srvS, srvO, &crypto.PeerInfo{
		UserName:    "alice",
		SessionID:   sid1,
		LinkID:      1,
		Role:        crypto.RoleBidirectional,
		CipherSuite: crypto.CipherAES256GCM,
	}); err != nil {
		t.Fatalf("AttachLink(sid1): %v", err)
	}

	// Existing session sid1 must remain allowed for link rotation / pool replenishment.
	if err := reg.CheckSessionQuota("alice", sid1); err != nil {
		t.Fatalf("CheckSessionQuota(alice, existing sid1) = %v, want nil", err)
	}
	// New session sid2 exceeds MaxSessionsPerUser=1 and must fail pre-KEM.
	if err := reg.CheckSessionQuota("alice", sid2); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("CheckSessionQuota(alice, new sid2) = %v, want ErrTooManySessions", err)
	}
	// Another user "bob" must still be allowed.
	if err := reg.CheckSessionQuota("bob", sid2); err != nil {
		t.Fatalf("CheckSessionQuota(bob, sid2) = %v, want nil", err)
	}
}
