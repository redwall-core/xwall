package xmine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

type wireEvent struct {
	dir string // "c2s" or "s2c"
	n   int
}

type dirTapConn struct {
	net.Conn
	mu     sync.Mutex
	events []wireEvent
}

func (c *dirTapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		c.events = append(c.events, wireEvent{dir: "c2s", n: n})
		c.mu.Unlock()
	}
	return n, err
}

func (c *dirTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.events = append(c.events, wireEvent{dir: "s2c", n: n})
		c.mu.Unlock()
	}
	return n, err
}

func TestServerFirstPrologueChunkedClientInitAndFailFast(t *testing.T) {
	_, addr, pub, psk, linkCh := newTestServerEnv(t, nil)

	// 1. Authorized connection: verify s2c server-first prologue and chunked c2s ClientInit.
	var tap *dirTapConn
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk[:],
		DialBase: func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, derr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
			if derr != nil {
				return nil, derr
			}
			tap = &dirTapConn{Conn: raw}
			return tap, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cliLink, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	defer func() { _ = cliLink.Close() }()

	sid, _ := crypto.GenerateSessionID()
	s, o, _, err := crypto.ClientHandshakeLink(ctx, cliLink, pub, psk[:], sid, crypto.CarrierXMine, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("ClientHandshakeLink: %v", err)
	}
	s.ClearKeys()
	o.ClearKeys()

	select {
	case srvLink := <-linkCh:
		_ = srvLink.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server OnLink")
	}

	// Inspect recorded wire events:
	// [0] c2s: Handshake + Login Start
	// [1] s2c: Encryption Request
	// [2] c2s: Encryption Response (~263 B)
	// [3] s2c: Server-first CTR prologue (102..294 B)
	// [4..] c2s: Chunked PQ ClientInit (each write <= 640 B, never > 1 KiB!)
	tap.mu.Lock()
	events := append([]wireEvent(nil), tap.events...)
	tap.mu.Unlock()

	if len(events) < 6 {
		t.Fatalf("expected >= 6 wire events (hs, encReq, encResp, prologue, chunked ClientInit...), got %v", events)
	}
	// Find Encryption Response index (the second c2s write, ~260..270 B).
	encRespIdx := -1
	c2sSeen := 0
	for i, ev := range events {
		if ev.dir == "c2s" {
			c2sSeen++
			if c2sSeen == 2 {
				encRespIdx = i
				break
			}
		}
	}
	if encRespIdx < 0 || encRespIdx+2 >= len(events) {
		t.Fatalf("could not locate Encryption Response in events: %v", events)
	}
	// First post-Encryption-Response event MUST be s2c (server-first prologue).
	firstPost := events[encRespIdx+1]
	if firstPost.dir != "s2c" {
		t.Fatalf("first post-gate segment must be s2c (server-first prologue), got %+v (all=%v)", firstPost, events)
	}
	prologueBytes := 0
	idx := encRespIdx + 1
	for idx < len(events) && events[idx].dir == "s2c" {
		prologueBytes += events[idx].n
		idx++
	}
	if prologueBytes < 6+xminePrologueMinPad || prologueBytes > 6+xminePrologueMaxPad {
		t.Fatalf("server prologue size %d outside [%d, %d]", prologueBytes, 6+xminePrologueMinPad, 6+xminePrologueMaxPad)
	}
	// Collect contiguous c2s writes of PQ ClientInit right after the prologue.
	var firstClientWrites []int
	for ; idx < len(events) && events[idx].dir == "c2s"; idx++ {
		firstClientWrites = append(firstClientWrites, events[idx].n)
	}
	if len(firstClientWrites) < 3 {
		t.Fatalf("expected PQ ClientInit to be chunked into >=3 writes, got %v", firstClientWrites)
	}
	for i, sz := range firstClientWrites {
		if sz > firstSendMaxChunk {
			t.Fatalf("ClientInit chunk %d was %d bytes (> %d, monolithic burst!)", i, sz, firstSendMaxChunk)
		}
	}

	// 2. Wrong PSK must fail fast (< 500 ms) with ErrAuthRejected + ErrPermanent.
	wrongPSK, _ := crypto.GeneratePSK()
	badTr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          wrongPSK[:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport wrong psk: %v", err)
	}
	defer func() { _ = badTr.Close() }()

	t0 := time.Now()
	_, err = badTr.DialLink(ctx, carrier.DirectionBidirectional)
	elapsed := time.Since(t0)
	if err == nil {
		t.Fatal("expected DialLink with wrong PSK to fail")
	}
	if !errors.Is(err, carrier.ErrAuthRejected) || !errors.Is(err, carrier.ErrPermanent) {
		t.Fatalf("expected ErrPermanent+ErrAuthRejected, got: %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("wrong PSK took %v, want fail-fast < 500ms", elapsed)
	}
}

func TestCovertGateField2Uniformity100K(t *testing.T) {
	_, srvPub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	gateKey, err := crypto.DeriveXMineGateKey(psk[:])
	if err != nil {
		t.Fatalf("DeriveXMineGateKey: %v", err)
	}
	uid := crypto.DeriveXMineUserID(psk[:])

	//nolint:staticcheck // RSA-1024 required by Minecraft Java wire format
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	var modN [128]byte
	rsaKey.N.FillBytes(modN[:])

	const samples = 100_000
	var tok [4]byte
	_, _ = rand.Read(tok[:])

	f1EqTop := 0
	f2EqTop := 0
	f1Int := new(big.Int)
	f2Int := new(big.Int)

	for i := 0; i < samples; i++ {
		f1, f2, err := buildCovertEncryptionResponse(srvPub, &uid, &gateKey, modN[:], pubDER, tok[:])
		if err != nil {
			t.Fatalf("sample %d: %v", i, err)
		}
		f1Int.SetBytes(f1[:])
		f2Int.SetBytes(f2[:])
		if f1Int.Sign() <= 0 || f1Int.Cmp(rsaKey.N) >= 0 {
			t.Fatalf("sample %d: Field1 out of (0, N)", i)
		}
		if f2Int.Sign() <= 0 || f2Int.Cmp(rsaKey.N) >= 0 {
			t.Fatalf("sample %d: Field2 out of (0, N)", i)
		}
		if f1[0] == modN[0] {
			f1EqTop++
		}
		if f2[0] == modN[0] {
			f2EqTop++
		}
	}
	t.Logf("100k uniformity (N[0]=0x%02x): Field1[0]==N[0]: %d, Field2[0]==N[0]: %d", modN[0], f1EqTop, f2EqTop)
	if f2EqTop == 0 {
		t.Fatalf("Field2[0] == N[0] occurred 0 times in %d samples (uniformity bias!)", samples)
	}
}

func TestCovertGateO1Lookup1Vs5000Users(t *testing.T) {
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk1, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}

	// Build 1-user context and 5000-user context.
	ctx1, err := crypto.NewServerContextWithUsers(priv, []crypto.UserCredential{
		{Name: "u0", PSK: psk1},
	})
	if err != nil {
		t.Fatalf("NewServerContextWithUsers(1): %v", err)
	}
	defer ctx1.ClearKeys()

	users5000 := make([]crypto.UserCredential, 5000)
	users5000[0] = crypto.UserCredential{Name: "u0", PSK: psk1}
	for i := 1; i < 5000; i++ {
		p, gerr := crypto.GeneratePSK()
		if gerr != nil {
			t.Fatalf("GeneratePSK %d: %v", i, gerr)
		}
		users5000[i] = crypto.UserCredential{Name: fmt.Sprintf("u%d", i), PSK: p}
	}
	ctx5000, err := crypto.NewServerContextWithUsers(priv, users5000)
	if err != nil {
		t.Fatalf("NewServerContextWithUsers(5000): %v", err)
	}
	defer ctx5000.ClearKeys()

	//nolint:staticcheck // RSA-1024 required by Minecraft Java wire format
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	pubDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	var modN [128]byte
	rsaKey.N.FillBytes(modN[:])
	var tok [4]byte
	_, _ = rand.Read(tok[:])

	gateKey, _ := crypto.DeriveXMineGateKey(psk1[:])
	uid := crypto.DeriveXMineUserID(psk1[:])
	f1, f2, err := buildCovertEncryptionResponse(pub, &uid, &gateKey, modN[:], pubDER, tok[:])
	if err != nil {
		t.Fatalf("buildCovertEncryptionResponse: %v", err)
	}

	var randF1, randF2 [128]byte
	_, _ = rand.Read(randF1[:])
	_, _ = rand.Read(randF2[:])

	// Verify correctness first.
	name1, _, ok1 := ctx1.VerifyXMineGate(pubDER, tok[:], f1[:], f2[:])
	name5000, _, ok5000 := ctx5000.VerifyXMineGate(pubDER, tok[:], f1[:], f2[:])
	if !ok1 || name1 != "u0" || !ok5000 || name5000 != "u0" {
		t.Fatalf("gate verify failed: 1=(%q,%v) 5000=(%q,%v)", name1, ok1, name5000, ok5000)
	}
	if _, _, ok := ctx5000.VerifyXMineGate(pubDER, tok[:], randF1[:], randF2[:]); ok {
		t.Fatal("random encryption response should not match")
	}

	const iters = 2000
	measure := func(sc *crypto.ServerContext, a, b []byte) time.Duration {
		start := time.Now()
		for i := 0; i < iters; i++ {
			_, _, _ = sc.VerifyXMineGate(pubDER, tok[:], a, b)
		}
		return time.Since(start) / iters
	}
	hit1 := measure(ctx1, f1[:], f2[:])
	hit5000 := measure(ctx5000, f1[:], f2[:])
	miss1 := measure(ctx1, randF1[:], randF2[:])
	miss5000 := measure(ctx5000, randF1[:], randF2[:])

	t.Logf("O(1) gate verify: hit(1)=%v hit(5000)=%v | miss(1)=%v miss(5000)=%v", hit1, hit5000, miss1, miss5000)
	if miss5000 > miss1*5+50*time.Microsecond {
		t.Fatalf("VerifyXMineGate miss does not appear O(1): 1=%v vs 5000=%v", miss1, miss5000)
	}
	if hit5000 > hit1*5+50*time.Microsecond {
		t.Fatalf("VerifyXMineGate hit does not appear O(1): 1=%v vs 5000=%v", hit1, hit5000)
	}
}

func TestVanillaProtocolFidelity(t *testing.T) {
	// 1. UUIDv4 version/variant + expanded nickname generator diversity.
	seen := make(map[string]struct{}, 1000)
	for i := 0; i < 1000; i++ {
		psk, _ := crypto.GeneratePSK()
		name := derivePlausibleUsername(psk[:])
		if len(name) < 3 || len(name) > 16 || !isValidMCUsername(name) {
			t.Fatalf("invalid generated username %q", name)
		}
		seen[name] = struct{}{}
		u := deriveClientUUIDv4(psk[:], name)
		if (u[6] & 0xF0) != 0x40 {
			t.Fatalf("expected UUID version 4, got 0x%02x", u[6])
		}
		if (u[8] & 0xC0) != 0x80 {
			t.Fatalf("expected RFC 4122 variant 2, got 0x%02x", u[8])
		}
	}
	if len(seen) < 980 {
		t.Fatalf("expected >= 980 unique usernames out of 1000 PSKs, got %d", len(seen))
	}

	// 2. Vanilla SLP JSON exact field order, omitted empty sample, explicit max_players=0.
	zeroMax := 0
	_, addrZero, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
		cfg.MaxPlayers = &zeroMax
		cfg.MOTD = "VanillaFidelity MOTD"
	})
	conn, err := testDialTCP(addrZero, 5*time.Second)
	if err != nil {
		t.Fatalf("dial slp: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var hs []byte
	hs = appendVarInt(hs, 777)
	hs = appendMCString(hs, "play.example.com")
	hs = binary.BigEndian.AppendUint16(hs, 25565)
	hs = appendVarInt(hs, mcStateStatus)
	_ = writeMCPacket(conn, mcPktHandshake, hs)
	_ = writeMCPacket(conn, mcPktStatusRequest, nil)
	br := bufio.NewReader(conn)
	_, payload, _, err := readMCPacket(br)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read slp: %v", err)
	}
	rawJSON, err := readMCString(bytes.NewReader(payload), maxPreAuthPacket)
	if err != nil {
		t.Fatalf("read slp json: %v", err)
	}
	wantJSON := `{"description":"VanillaFidelity MOTD","players":{"max":0,"online":0},"version":{"name":"26.3","protocol":777},"enforcesSecureChat":true}`
	if rawJSON != wantJSON {
		t.Fatalf("SLP JSON mismatch:\n got: %s\nwant: %s", rawJSON, wantJSON)
	}

	// 3. FakeOnlinePlayers populates sample with valid UUIDv4s when online > 0.
	max50 := 50
	_, addrFake, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
		cfg.MaxPlayers = &max50
		cfg.FakeOnlinePlayers = true
	})
	respFake, _ := vanillaStatusPing(t, addrFake)
	if respFake.Players.Online > 0 && len(respFake.Players.Sample) == 0 {
		t.Fatalf("expected non-empty sample when FakeOnlinePlayers=true and online=%d", respFake.Players.Online)
	}

	// 4. Direct Ping Request (0x01) in Status state without Status Request -> Pong + close.
	_, addr, _, _, _ := newTestServerEnv(t, nil)
	pconn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial direct ping: %v", err)
	}
	_ = pconn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = writeMCPacket(pconn, mcPktHandshake, hs)
	var pingPayload [8]byte
	binary.BigEndian.PutUint64(pingPayload[:], 0xCAFEBABE12345678)
	_ = writeMCPacket(pconn, mcPktPingRequest, pingPayload[:])
	pbr := bufio.NewReader(pconn)
	pid, ppay, _, perr := readMCPacket(pbr)
	_ = pconn.Close()
	if perr != nil || pid != mcPktPongResponse || !bytes.Equal(ppay, pingPayload[:]) {
		t.Fatalf("direct ping without status failed: pid=%d err=%v", pid, perr)
	}

	// 5. nextState == 3 (Transfer) -> plaintext Login Disconnect transfers_disabled.
	tconn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial transfer: %v", err)
	}
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	var hsTrans []byte
	hsTrans = appendVarInt(hsTrans, 777)
	hsTrans = appendMCString(hsTrans, "play.example.com")
	hsTrans = binary.BigEndian.AppendUint16(hsTrans, 25565)
	hsTrans = appendVarInt(hsTrans, mcStateTransfer)
	_ = writeMCPacket(tconn, mcPktHandshake, hsTrans)
	tbr := bufio.NewReader(tconn)
	pid, tpay, _, terr := readMCPacket(tbr)
	_ = tconn.Close()
	if terr != nil || pid != mcPktLoginDisconnect {
		t.Fatalf("transfer disconnect failed: pid=%d err=%v", pid, terr)
	}
	tmsg, _ := readMCString(bytes.NewReader(tpay), maxPreAuthPacket)
	if !strings.Contains(tmsg, "multiplayer.disconnect.transfers_disabled") {
		t.Fatalf("unexpected transfer disconnect message: %q", tmsg)
	}

	// 6. Incompatible protocol version -> plaintext Login Disconnect incompatible.
	iconn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial incompatible: %v", err)
	}
	_ = iconn.SetDeadline(time.Now().Add(5 * time.Second))
	var hsOld []byte
	hsOld = appendVarInt(hsOld, 769) // server is 777
	hsOld = appendMCString(hsOld, "play.example.com")
	hsOld = binary.BigEndian.AppendUint16(hsOld, 25565)
	hsOld = appendVarInt(hsOld, mcStateLogin)
	var loginStart []byte
	loginStart = appendMCString(loginStart, "TestUser")
	u := deriveClientUUIDv4(make([]byte, 32), "TestUser")
	loginStart = append(loginStart, u[:]...)
	_ = writeMCPacket(iconn, mcPktHandshake, hsOld)
	_ = writeMCPacket(iconn, mcPktLoginStart, loginStart)
	ibr := bufio.NewReader(iconn)
	pid, ipay, _, ierr := readMCPacket(ibr)
	_ = iconn.Close()
	if ierr != nil || pid != mcPktLoginDisconnect {
		t.Fatalf("incompatible version disconnect failed: pid=%d err=%v", pid, ierr)
	}
	imsg, _ := readMCString(bytes.NewReader(ipay), maxPreAuthPacket)
	if !strings.Contains(imsg, "multiplayer.disconnect.incompatible") || !strings.Contains(imsg, "26.3") {
		t.Fatalf("unexpected incompatible disconnect message: %q", imsg)
	}

	// 7. Strict Login Start validation (17-char username & missing UUID -> vanilla Login Disconnect).
	for _, badLogin := range [][]byte{
		append(appendMCString(nil, "SeventeenCharName"), u[:]...), // 17 chars
		appendMCString(nil, "NoUUID"),                             // missing 16-byte UUID for proto 777
	} {
		bconn, derr := testDialTCP(addr, 5*time.Second)
		if derr != nil {
			t.Fatalf("dial bad login: %v", derr)
		}
		_ = bconn.SetDeadline(time.Now().Add(2 * time.Second))
		var hsL []byte
		hsL = appendVarInt(hsL, 777)
		hsL = appendMCString(hsL, "play.example.com")
		hsL = binary.BigEndian.AppendUint16(hsL, 25565)
		hsL = appendVarInt(hsL, mcStateLogin)
		_ = writeMCPacket(bconn, mcPktHandshake, hsL)
		_ = writeMCPacket(bconn, mcPktLoginStart, badLogin)
		bbr := bufio.NewReader(bconn)
		pid, bpay, _, rerr := readMCPacket(bbr)
		if rerr != nil || pid != mcPktLoginDisconnect {
			_ = bconn.Close()
			t.Fatalf("expected plaintext Login Disconnect for malformed Login Start, got pid=%d err=%v", pid, rerr)
		}
		bmsg, _ := readMCString(bytes.NewReader(bpay), maxPreAuthPacket)
		if !strings.Contains(bmsg, "Failed to decode packet 'serverbound/minecraft:hello'") {
			_ = bconn.Close()
			t.Fatalf("unexpected malformed Login Start disconnect: %q", bmsg)
		}
		_, eofErr := bbr.ReadByte()
		_ = bconn.Close()
		if !errors.Is(eofErr, io.EOF) {
			t.Fatalf("expected clean EOF after Login Disconnect, got %v", eofErr)
		}
	}

	// 8. Legacy Ping differentiation: bare 0xFE (short) vs 0xFE 0x01 (full 1.6) vs malformed 0xFE 0x01 0xFA.
	readLegacy := func(send []byte, timeout time.Duration) string {
		c, derr := testDialTCP(addr, 5*time.Second)
		if derr != nil {
			t.Fatalf("dial legacy: %v", derr)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(timeout))
		_, _ = c.Write(send)
		raw, _ := io.ReadAll(c)
		if len(raw) < 3 || raw[0] != 0xFF {
			return ""
		}
		n := int(binary.BigEndian.Uint16(raw[1:3]))
		if len(raw) != 3+n*2 {
			return ""
		}
		units := make([]uint16, n)
		for i := 0; i < n; i++ {
			units[i] = binary.BigEndian.Uint16(raw[3+i*2 : 5+i*2])
		}
		return string(utf16.Decode(units))
	}
	bareResp := readLegacy([]byte{0xFE}, 2*time.Second)
	fullResp := readLegacy([]byte{0xFE, 0x01}, 2*time.Second)
	badFAResp := readLegacy([]byte{0xFE, 0x01, 0xFA, 0x00, 0x01, 0x00}, 250*time.Millisecond)
	if strings.HasPrefix(bareResp, "\u00a71\x00") || !strings.Contains(bareResp, "Test Survival SMP\u00a70\u00a740") {
		t.Fatalf("bare 0xFE should return short pre-1.6 format, got %q", bareResp)
	}
	if !strings.HasPrefix(fullResp, "\u00a71\x00127\x0026.3\x00") {
		t.Fatalf("0xFE 0x01 should return full 1.6 format, got %q", fullResp)
	}
	if badFAResp != "" {
		t.Fatalf("malformed 0xFE 0x01 0xFA should return no response, got %q", badFAResp)
	}

	// 9. Netty VarInt21FrameDecoder rejects 4-byte overlong packet length.
	vconn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial varint21: %v", err)
	}
	_ = vconn.SetDeadline(time.Now().Add(2 * time.Second))
	// Encode length 5 as a 4-byte overlong VarInt: 0x85 0x80 0x80 0x00
	_, _ = vconn.Write([]byte{0x85, 0x80, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	_, rerr := vconn.Read(make([]byte, 16))
	_ = vconn.Close()
	if rerr == nil {
		t.Fatal("expected 4-byte overlong frame length to be rejected")
	}

	// 10. Realistic decoy Login delay (>= 110 ms) before AES-CFB8 disconnect.
	dconn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial decoy delay: %v", err)
	}
	defer func() { _ = dconn.Close() }()
	_ = dconn.SetDeadline(time.Now().Add(5 * time.Second))
	var hsL []byte
	hsL = appendVarInt(hsL, 777)
	hsL = appendMCString(hsL, "play.example.com")
	hsL = binary.BigEndian.AppendUint16(hsL, 25565)
	hsL = appendVarInt(hsL, mcStateLogin)
	_ = writeMCPacket(dconn, mcPktHandshake, hsL)
	_ = writeMCPacket(dconn, mcPktLoginStart, loginStart)
	dbr := bufio.NewReader(dconn)
	_, encReqPay, _, err := readMCPacket(dbr)
	if err != nil {
		t.Fatalf("read encReq: %v", err)
	}
	pr := bytes.NewReader(encReqPay)
	_, _ = readMCString(pr, 20)
	pubDER, _ := readMCByteArray(pr, 512)
	vTok, _ := readMCByteArray(pr, 16)
	pubAny, _ := x509.ParsePKIXPublicKey(pubDER)
	rsaPub := pubAny.(*rsa.PublicKey)
	var sec [16]byte
	_, _ = rand.Read(sec[:])
	//nolint:staticcheck // vanilla Minecraft RSA-1024 PKCS#1 v1.5
	encS, _ := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, sec[:])
	//nolint:staticcheck // vanilla Minecraft RSA-1024 PKCS#1 v1.5
	encT, _ := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, vTok)
	var erPay []byte
	erPay = appendMCByteArray(erPay, encS)
	erPay = appendMCByteArray(erPay, encT)
	t0 := time.Now()
	_ = writeMCPacket(dconn, mcPktEncryptionResponse, erPay)
	decS, _ := newCFB8Decrypter(sec[:], sec[:])
	decR := bufio.NewReader(cipher.StreamReader{S: decS, R: dbr})
	_, _, _, err = readMCPacket(decR)
	decoyDur := time.Since(t0)
	if err != nil {
		t.Fatalf("read decoy kick: %v", err)
	}
	if decoyDur < 110*time.Millisecond {
		t.Fatalf("decoy login kick arrived too fast (%v < 110ms)", decoyDur)
	}

	// 11. Default rate limiter handles 80 rapid SLP pings (80/80) within the
	// per-IP concurrent pre-auth cap (defaultMaxPreAuthPerIP = 16).
	var wg sync.WaitGroup
	var okCount int
	var okMu sync.Mutex
	sem := make(chan struct{}, defaultMaxPreAuthPerIP/2)
	for i := 0; i < 80; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, derr := testDialTCP(addr, 5*time.Second)
			if derr != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if writeMCPacket(c, mcPktHandshake, hs) != nil || writeMCPacket(c, mcPktStatusRequest, nil) != nil {
				return
			}
			pid, _, _, rerr := readMCPacket(bufio.NewReader(c))
			if rerr == nil && pid == mcPktStatusResponse {
				okMu.Lock()
				okCount++
				okMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 80 {
		t.Fatalf("expected 80/80 rapid SLP pings with default rate limit, got %d/80", okCount)
	}

	// 12. DNS SRV target validation rejects private/loopback targets by default.
	for _, badTarget := range []string{"localhost", "sub.localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1", "::1"} {
		if err := validateSRVTarget(context.Background(), badTarget, 25565, false); err == nil {
			t.Errorf("expected SRV target %q to be rejected", badTarget)
		}
		if err := validateSRVTarget(context.Background(), badTarget, 25565, true); err != nil {
			t.Errorf("expected SRV target %q to be allowed when AllowPrivateTargets=true, got %v", badTarget, err)
		}
	}

	// Suppress unused json import if needed.
	_ = json.Valid
}

func TestVanillaErrorPacketsLegacyHoldAndFailFast(t *testing.T) {
	srv, addr, pub, _, _ := newTestServerEnv(t, nil)
	srv.preAuthTimeout.Store(int64(300 * time.Millisecond))

	u := deriveClientUUIDv4(make([]byte, 32), "TestUser")
	buildHandshake := func() []byte {
		var hs []byte
		hs = appendVarInt(hs, 777)
		hs = appendMCString(hs, "play.example.com")
		hs = binary.BigEndian.AppendUint16(hs, 25565)
		hs = appendVarInt(hs, mcStateLogin)
		return hs
	}

	// 1. Malformed Login Start variants -> plaintext Login Disconnect (0x00) + FIN.
	malformedLogins := []struct {
		name     string
		payload  []byte
		wantJSON string
	}{
		{"too_long_name", append(appendMCString(nil, "SeventeenCharName"), u[:]...), vanillaLoginStartDecodeErrJSON},
		{"empty_name", append(appendMCString(nil, ""), u[:]...), vanillaLoginStartDecodeErrJSON},
		{"invalid_chars", append(appendMCString(nil, "Bad Name"), u[:]...), vanillaLoginStartDecodeErrJSON},
		{"missing_uuid", appendMCString(nil, "ValidUser"), vanillaLoginStartDecodeErrJSON},
		{"trailing_bytes", append(append(appendMCString(nil, "ValidUser"), u[:]...), 0x42), fmt.Sprintf(vanillaLoginStartExtraBytesErrFmt, 1)},
	}
	for _, tc := range malformedLogins {
		t.Run("malformed_login_"+tc.name, func(t *testing.T) {
			c, err := testDialTCP(addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_ = writeMCPacket(c, mcPktHandshake, buildHandshake())
			_ = writeMCPacket(c, mcPktLoginStart, tc.payload)
			br := bufio.NewReader(c)
			pid, pay, _, err := readMCPacket(br)
			if err != nil || pid != mcPktLoginDisconnect {
				t.Fatalf("expected Login Disconnect (0x00), got pid=%d err=%v", pid, err)
			}
			msg, err := readMCString(bytes.NewReader(pay), maxPreAuthPacket)
			if err != nil || msg != tc.wantJSON {
				t.Fatalf("disconnect mismatch:\n got: %q (err=%v)\nwant: %q", msg, err, tc.wantJSON)
			}
			if _, eofErr := br.ReadByte(); !errors.Is(eofErr, io.EOF) {
				t.Fatalf("expected EOF after disconnect, got %v", eofErr)
			}
		})
	}

	// 2. Invalid Encryption Response (bad RSA ciphertext / wrong verify token) ->
	// plaintext Login Disconnect (0x00) with Protocol error + FIN.
	t.Run("invalid_encryption_response", func(t *testing.T) {
		c, err := testDialTCP(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_ = writeMCPacket(c, mcPktHandshake, buildHandshake())
		loginStart := append(appendMCString(nil, "ValidUser"), u[:]...)
		_ = writeMCPacket(c, mcPktLoginStart, loginStart)
		br := bufio.NewReader(c)
		pid, _, _, err := readMCPacket(br)
		if err != nil || pid != mcPktEncryptionRequest {
			t.Fatalf("expected Encryption Request, got pid=%d err=%v", pid, err)
		}
		var badF1, badF2 [128]byte
		_, _ = rand.Read(badF1[:])
		_, _ = rand.Read(badF2[:])
		var erPay []byte
		erPay = appendMCByteArray(erPay, badF1[:])
		erPay = appendMCByteArray(erPay, badF2[:])
		_ = writeMCPacket(c, mcPktEncryptionResponse, erPay)

		pid, pay, _, err := readMCPacket(br)
		if err != nil || pid != mcPktLoginDisconnect {
			t.Fatalf("expected plaintext Login Disconnect (0x00), got pid=%d err=%v", pid, err)
		}
		msg, err := readMCString(bytes.NewReader(pay), maxPreAuthPacket)
		if err != nil || msg != vanillaProtocolErrJSON {
			t.Fatalf("disconnect mismatch:\n got: %q (err=%v)\nwant: %q", msg, err, vanillaProtocolErrJSON)
		}
		if _, eofErr := br.ReadByte(); !errors.Is(eofErr, io.EOF) {
			t.Fatalf("expected EOF after disconnect, got %v", eofErr)
		}
	})

	// 3. Broken MC|PingHost channel length holds connection open until preAuthTimeout
	// (no prompt EOF) and closes cleanly at deadline.
	t.Run("broken_mc_pinghost_holds_until_deadline", func(t *testing.T) {
		c, err := testDialTCP(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		t0 := time.Now()
		_, _ = c.Write([]byte{0xFE, 0x01, 0xFA, 0x00, 0x01, 0x00})
		raw, err := io.ReadAll(c)
		elapsed := time.Since(t0)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if len(raw) != 0 {
			t.Fatalf("expected 0 response bytes for broken MC|PingHost, got %d", len(raw))
		}
		if elapsed < 180*time.Millisecond {
			t.Fatalf("broken MC|PingHost closed too fast (%v < 180ms); should wait until pre-auth deadline", elapsed)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("broken MC|PingHost did not close near preAuthTimeout (elapsed=%v)", elapsed)
		}
	})

	// 4. xmine client with wrong PSK still fails fast (< 200 ms) with ErrPermanent + ErrAuthRejected
	// even though server now replies with plaintext Login Disconnect.
	t.Run("xmine_wrong_psk_fail_fast_under_200ms", func(t *testing.T) {
		wrongPSK, _ := crypto.GeneratePSK()
		badTr, err := NewClientTransport(ClientConfig{
			ServerAddr:   addr,
			ServerPubKey: pub,
			PSK:          wrongPSK[:],
		})
		if err != nil {
			t.Fatalf("NewClientTransport: %v", err)
		}
		defer func() { _ = badTr.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		t0 := time.Now()
		_, err = badTr.DialLink(ctx, carrier.DirectionBidirectional)
		elapsed := time.Since(t0)
		if !errors.Is(err, carrier.ErrPermanent) || !errors.Is(err, carrier.ErrAuthRejected) {
			t.Fatalf("expected ErrPermanent+ErrAuthRejected, got: %v", err)
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("wrong PSK fail-fast took %v, want < 200ms", elapsed)
		}
	})
}

func TestFallbackAFKKeepAliveAndHungBackend(t *testing.T) {
	dialVanillaLogin := func(t *testing.T, addr string) (net.Conn, *bufio.Reader, cipher.Stream, cipher.Stream) {
		t.Helper()
		c, err := testDialTCP(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var hs []byte
		hs = appendVarInt(hs, 774)
		hs = appendMCString(hs, "play.example.com")
		hs = binary.BigEndian.AppendUint16(hs, 25565)
		hs = appendVarInt(hs, mcStateLogin)
		u := deriveClientUUIDv4(make([]byte, 32), "AFKPlayer")
		loginStart := append(appendMCString(nil, "AFKPlayer"), u[:]...)
		_ = writeMCPacket(c, mcPktHandshake, hs)
		_ = writeMCPacket(c, mcPktLoginStart, loginStart)

		br := bufio.NewReader(c)
		pid, encReqPay, _, err := readMCPacket(br)
		if err != nil || pid != mcPktEncryptionRequest {
			_ = c.Close()
			t.Fatalf("read Encryption Request: pid=%d err=%v", pid, err)
		}
		pr := bytes.NewReader(encReqPay)
		_, _ = readMCString(pr, 20)
		pubDER, _ := readMCByteArray(pr, 512)
		vTok, _ := readMCByteArray(pr, 16)
		pubAny, _ := x509.ParsePKIXPublicKey(pubDER)
		rsaPub := pubAny.(*rsa.PublicKey)

		var sec [16]byte
		_, _ = rand.Read(sec[:])
		//nolint:staticcheck // vanilla Minecraft RSA-1024 PKCS#1 v1.5
		encS, _ := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, sec[:])
		//nolint:staticcheck // vanilla Minecraft RSA-1024 PKCS#1 v1.5
		encT, _ := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, vTok)
		var erPay []byte
		erPay = appendMCByteArray(erPay, encS)
		erPay = appendMCByteArray(erPay, encT)
		_ = writeMCPacket(c, mcPktEncryptionResponse, erPay)

		encS2, _ := newCFB8Encrypter(sec[:], sec[:])
		decS2, _ := newCFB8Decrypter(sec[:], sec[:])
		_ = c.SetDeadline(time.Time{})
		return c, br, encS2, decS2
	}

	// (a) AFK player replying only to backend Keep Alive at interval > fallbackStatusTimeout
	// stays connected across multiple cycles (total > fallbackPlayTimeout).
	t.Run("afk_keepalive_survives_past_status_timeout", func(t *testing.T) {
		backendLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen backend: %v", err)
		}
		defer func() { _ = backendLn.Close() }()

		const keepAliveCycles = 4
		const keepAliveInterval = 260 * time.Millisecond
		backendErrCh := make(chan error, 1)
		go func() {
			bc, aerr := backendLn.Accept()
			if aerr != nil {
				backendErrCh <- aerr
				return
			}
			defer func() { _ = bc.Close() }()
			_ = bc.SetDeadline(time.Now().Add(5 * time.Second))
			bbr := bufio.NewReader(bc)
			// Read replayed Handshake + Login Start.
			if _, _, _, rerr := readMCPacket(bbr); rerr != nil {
				backendErrCh <- fmt.Errorf("read hs: %w", rerr)
				return
			}
			if _, _, _, rerr := readMCPacket(bbr); rerr != nil {
				backendErrCh <- fmt.Errorf("read login start: %w", rerr)
				return
			}
			// Initial Play/Login response so bridge transitions to active play timeout.
			if werr := writeMCPacket(bc, 0x02, []byte("JOIN")); werr != nil {
				backendErrCh <- fmt.Errorf("write join: %w", werr)
				return
			}
			for i := 0; i < keepAliveCycles; i++ {
				time.Sleep(keepAliveInterval)
				var ka [8]byte
				binary.BigEndian.PutUint64(ka[:], uint64(i+1))
				if werr := writeMCPacket(bc, 0x26, ka[:]); werr != nil {
					backendErrCh <- fmt.Errorf("cycle %d write keepalive: %w", i, werr)
					return
				}
				pid, pay, _, rerr := readMCPacket(bbr)
				if rerr != nil || pid != 0x18 || !bytes.Equal(pay, ka[:]) {
					backendErrCh <- fmt.Errorf("cycle %d read keepalive ack: pid=%d err=%w", i, pid, rerr)
					return
				}
			}
			backendErrCh <- nil
		}()

		srv, addr, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
			cfg.ProtocolVersion = 774
			cfg.FallbackAddr = backendLn.Addr().String()
		})
		srv.fallbackStatusTimeout.Store(int64(180 * time.Millisecond))
		srv.fallbackPlayTimeout.Store(int64(800 * time.Millisecond))

		c, br, encS, decS := dialVanillaLogin(t, addr)
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		encW := cipher.StreamWriter{S: encS, W: c}
		decR := bufio.NewReader(cipher.StreamReader{S: decS, R: br})

		pid, pay, _, err := readMCPacket(decR)
		if err != nil || pid != 0x02 || string(pay) != "JOIN" {
			t.Fatalf("read JOIN: pid=%d pay=%q err=%v", pid, pay, err)
		}
		for i := 0; i < keepAliveCycles; i++ {
			pid, ka, _, rerr := readMCPacket(decR)
			if rerr != nil || pid != 0x26 || len(ka) != 8 {
				t.Fatalf("cycle %d read keepalive: pid=%d len=%d err=%v", i, pid, len(ka), rerr)
			}
			if werr := writeMCPacket(encW, 0x18, ka); werr != nil {
				t.Fatalf("cycle %d write keepalive ack: %v", i, werr)
			}
		}
		if berr := <-backendErrCh; berr != nil {
			t.Fatalf("backend error: %v", berr)
		}
	})

	// (b) Hung backend (0 bytes sent) still closes near fallbackStatusTimeout without goroutine leak.
	t.Run("hung_backend_closes_at_status_timeout", func(t *testing.T) {
		backendLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen hung backend: %v", err)
		}
		defer func() { _ = backendLn.Close() }()

		backendClosed := make(chan struct{})
		go func() {
			bc, aerr := backendLn.Accept()
			if aerr != nil {
				close(backendClosed)
				return
			}
			defer func() {
				_ = bc.Close()
				close(backendClosed)
			}()
			// Read client bytes and never reply; exit when proxy closes backend.
			_, _ = io.Copy(io.Discard, bc)
		}()

		srv, addr, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
			cfg.ProtocolVersion = 774
			cfg.FallbackAddr = backendLn.Addr().String()
		})
		srv.fallbackStatusTimeout.Store(int64(200 * time.Millisecond))
		srv.fallbackPlayTimeout.Store(int64(3 * time.Second))

		c, br, _, _ := dialVanillaLogin(t, addr)
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))

		t0 := time.Now()
		_, rerr := br.ReadByte()
		elapsed := time.Since(t0)
		if rerr == nil {
			t.Fatal("expected hung backend connection to close")
		}
		if elapsed < 150*time.Millisecond || elapsed > 900*time.Millisecond {
			t.Fatalf("hung backend closed in %v, expected near fallbackStatusTimeout (200ms)", elapsed)
		}
		select {
		case <-backendClosed:
		case <-time.After(1 * time.Second):
			t.Fatal("backend side was not closed after hung timeout (possible goroutine leak)")
		}
	})
}

func TestLoginStartExtraBytesVanillaParity(t *testing.T) {
	_, addr, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
		cfg.ProtocolVersion = 774
		cfg.VersionName = "1.21.11"
	})

	sendLoginStart := func(t *testing.T, loginPayload []byte) (int32, []byte, string) {
		t.Helper()
		c, err := testDialTCP(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		var hs []byte
		hs = appendVarInt(hs, 774)
		hs = appendMCString(hs, "localhost")
		hs = binary.BigEndian.AppendUint16(hs, 25565)
		hs = appendVarInt(hs, mcStateLogin)
		if werr := writeMCPacket(c, mcPktHandshake, hs); werr != nil {
			t.Fatalf("write handshake: %v", werr)
		}
		if werr := writeMCPacket(c, mcPktLoginStart, loginPayload); werr != nil {
			t.Fatalf("write login start: %v", werr)
		}
		br := bufio.NewReader(c)
		pid, pay, raw, err := readMCPacket(br)
		if err != nil {
			t.Fatalf("read disconnect: %v", err)
		}
		reason, err := readMCString(bytes.NewReader(pay), 4096)
		if err != nil {
			t.Fatalf("decode disconnect reason: %v", err)
		}
		return pid, raw, reason
	}

	for _, extra := range []int{1, 5} {
		t.Run(fmt.Sprintf("uuid_extra_%d", extra), func(t *testing.T) {
			var ls []byte
			ls = appendMCString(ls, "ProbeUser")
			ls = append(ls, make([]byte, 16)...)
			ls = append(ls, bytes.Repeat([]byte{0x42}, extra)...)

			pid, raw, reason := sendLoginStart(t, ls)
			if pid != mcPktLoginDisconnect {
				t.Fatalf("packet ID = %d, want %d", pid, mcPktLoginDisconnect)
			}
			wantJSON := fmt.Sprintf(vanillaLoginStartExtraBytesErrFmt, extra)
			if reason != wantJSON {
				t.Fatalf("disconnect JSON mismatch:\n got: %s\nwant: %s", reason, wantJSON)
			}
			// Vanilla 1.21.11 wire length for single-digit extra count: 283 B (payload 280 B).
			if len(raw) != 283 {
				t.Fatalf("wire frame length = %d, want 283", len(raw))
			}
		})
	}

	t.Run("user17_keeps_generic_decode_error", func(t *testing.T) {
		var ls []byte
		ls = appendMCString(ls, "SeventeenCharName")
		ls = append(ls, make([]byte, 16)...)
		pid, _, reason := sendLoginStart(t, ls)
		if pid != mcPktLoginDisconnect || reason != vanillaLoginStartDecodeErrJSON {
			t.Fatalf("user17 mismatch: pid=%d reason=%s", pid, reason)
		}
	})

	t.Run("omitted_uuid_keeps_generic_decode_error", func(t *testing.T) {
		ls := appendMCString(nil, "ProbeUser")
		pid, _, reason := sendLoginStart(t, ls)
		if pid != mcPktLoginDisconnect || reason != vanillaLoginStartDecodeErrJSON {
			t.Fatalf("omitted_uuid mismatch: pid=%d reason=%s", pid, reason)
		}
	})
}

func TestSLPBurst80Concurrent(t *testing.T) {
	_, addr, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
		cfg.ProtocolVersion = 774
		cfg.VersionName = "1.21.11"
		cfg.FakeOnlinePlayers = true
	})

	const burst = 80
	errCh := make(chan error, burst)
	sem := make(chan struct{}, defaultMaxPreAuthPerIP/2)
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := 0; i < burst; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := testDialTCP(addr, 5*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("conn %d dial: %w", idx, err)
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))

			var hs []byte
			hs = appendVarInt(hs, 774)
			hs = appendMCString(hs, "localhost")
			hs = binary.BigEndian.AppendUint16(hs, 25565)
			hs = appendVarInt(hs, mcStateStatus)
			if werr := writeMCPacket(c, mcPktHandshake, hs); werr != nil {
				errCh <- fmt.Errorf("conn %d handshake: %w", idx, werr)
				return
			}
			if werr := writeMCPacket(c, mcPktStatusRequest, nil); werr != nil {
				errCh <- fmt.Errorf("conn %d status req: %w", idx, werr)
				return
			}
			br := bufio.NewReader(c)
			pid, pay, _, err := readMCPacket(br)
			if err != nil || pid != mcPktStatusResponse {
				errCh <- fmt.Errorf("conn %d status resp: pid=%d err=%w", idx, pid, err)
				return
			}
			rawJSON, err := readMCString(bytes.NewReader(pay), 32768)
			if err != nil || !json.Valid([]byte(rawJSON)) {
				errCh <- fmt.Errorf("conn %d invalid status json: err=%w", idx, err)
				return
			}
			var ping [8]byte
			binary.BigEndian.PutUint64(ping[:], uint64(idx+1))
			if werr := writeMCPacket(c, mcPktPingRequest, ping[:]); werr != nil {
				errCh <- fmt.Errorf("conn %d ping req: %w", idx, werr)
				return
			}
			pid, pong, _, err := readMCPacket(br)
			if err != nil || pid != mcPktPongResponse || !bytes.Equal(pong, ping[:]) {
				errCh <- fmt.Errorf("conn %d pong: pid=%d err=%w", idx, pid, err)
				return
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(t0)
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	t.Logf("80 concurrent SLP requests completed in %v", elapsed)
	if elapsed > 2*time.Second {
		t.Fatalf("80 concurrent SLP burst took %v, want < 2s", elapsed)
	}
}

func TestSLPEnforcesSecureChatOption(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	cases := []struct {
		name      string
		val       *bool
		wantKey   bool
		wantValue bool
	}{
		{name: "default_nil", val: nil, wantKey: true, wantValue: true},
		{name: "explicit_true", val: boolPtr(true), wantKey: true, wantValue: true},
		{name: "explicit_false", val: boolPtr(false), wantKey: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, addr, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
				cfg.ProtocolVersion = 774
				cfg.VersionName = "1.21.11"
				cfg.EnforcesSecureChat = tc.val
			})
			c, err := testDialTCP(addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))

			var hs []byte
			hs = appendVarInt(hs, 774)
			hs = appendMCString(hs, "localhost")
			hs = binary.BigEndian.AppendUint16(hs, 25565)
			hs = appendVarInt(hs, mcStateStatus)
			_ = writeMCPacket(c, mcPktHandshake, hs)
			_ = writeMCPacket(c, mcPktStatusRequest, nil)

			br := bufio.NewReader(c)
			pid, pay, _, err := readMCPacket(br)
			if err != nil || pid != mcPktStatusResponse {
				t.Fatalf("read status response: pid=%d err=%v", pid, err)
			}
			rawJSON, err := readMCString(bytes.NewReader(pay), 32768)
			if err != nil {
				t.Fatalf("decode status json: %v", err)
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(rawJSON), &obj); err != nil {
				t.Fatalf("unmarshal status json: %v", err)
			}
			gotVal, exists := obj["enforcesSecureChat"]
			if exists != tc.wantKey {
				t.Fatalf("enforcesSecureChat present=%v, want %v (json=%s)", exists, tc.wantKey, rawJSON)
			}
			if tc.wantKey && gotVal != tc.wantValue {
				t.Fatalf("enforcesSecureChat=%v, want %v", gotVal, tc.wantValue)
			}
		})
	}
}
