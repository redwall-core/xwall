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
	"image"
	"image/color"
	"image/png"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func newTestServerEnv(t *testing.T, modify func(*ServerConfig)) (*Server, string, []byte, [crypto.PSKLen]byte, <-chan carrier.Link) {
	t.Helper()
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatalf("NewServerContext: %v", err)
	}
	t.Cleanup(srvCtx.ClearKeys)

	linkCh := make(chan carrier.Link, 16)
	maxP := 40
	cfg := ServerConfig{
		SrvCtx:          srvCtx,
		ProtocolVersion: 777,
		VersionName:     "26.3",
		MOTD:            "Test Survival SMP",
		MaxPlayers:      &maxP,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			peer.ClearKeys()
			sealer.ClearKeys()
			opener.ClearKeys()
			linkCh <- link
			return nil
		},
	}
	if modify != nil {
		modify(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	return srv, ln.Addr().String(), pub, psk, linkCh
}

func testDialTCP(addr string, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(context.Background(), "tcp", addr)
}

func vanillaStatusPing(t *testing.T, addr string) (slpResponse, int64) {
	t.Helper()
	conn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var hs []byte
	hs = appendVarInt(hs, 777)
	hs = appendMCString(hs, "play.example.com")
	hs = binary.BigEndian.AppendUint16(hs, 25565)
	hs = appendVarInt(hs, mcStateStatus)
	if werr := writeMCPacket(conn, mcPktHandshake, hs); werr != nil {
		t.Fatalf("write handshake: %v", werr)
	}
	if werr := writeMCPacket(conn, mcPktStatusRequest, nil); werr != nil {
		t.Fatalf("write status request: %v", werr)
	}

	br := bufio.NewReader(conn)
	pktID, payload, _, err := readMCPacket(br)
	if err != nil {
		t.Fatalf("read status response: %v", err)
	}
	if pktID != mcPktStatusResponse {
		t.Fatalf("unexpected status pktID %d", pktID)
	}
	jsonStr, err := readMCString(bytes.NewReader(payload), maxPreAuthPacket)
	if err != nil {
		t.Fatalf("read status json string: %v", err)
	}
	var resp slpResponse
	if uerr := json.Unmarshal([]byte(jsonStr), &resp); uerr != nil {
		t.Fatalf("unmarshal status json %q: %v", jsonStr, uerr)
	}

	pingVal := int64(0x1122334455667788)
	var pingBuf [8]byte
	binary.BigEndian.PutUint64(pingBuf[:], uint64(pingVal))
	if werr := writeMCPacket(conn, mcPktPingRequest, pingBuf[:]); werr != nil {
		t.Fatalf("write ping request: %v", werr)
	}
	pktID, pongPayload, _, err := readMCPacket(br)
	if err != nil {
		t.Fatalf("read pong response: %v", err)
	}
	if pktID != mcPktPongResponse || len(pongPayload) != 8 {
		t.Fatalf("unexpected pong pktID=%d len=%d", pktID, len(pongPayload))
	}
	gotPong := int64(binary.BigEndian.Uint64(pongPayload))
	return resp, gotPong
}

func TestVanillaStatusPingAndLegacyPing(t *testing.T) {
	_, addr, _, _, _ := newTestServerEnv(t, nil)

	// 1. Modern Status Ping: repeated pings in same window return identical smooth online count.
	resp1, pong1 := vanillaStatusPing(t, addr)
	if pong1 != 0x1122334455667788 {
		t.Fatalf("pong mismatch: got %x", pong1)
	}
	if resp1.Version.Name != "26.3" || resp1.Version.Protocol != 777 {
		t.Fatalf("unexpected version: %+v", resp1.Version)
	}
	if desc, ok := resp1.Description.(string); !ok || desc != "Test Survival SMP" || resp1.EnforcesSecureChat == nil || !*resp1.EnforcesSecureChat {
		t.Fatalf("unexpected description/secureChat: %+v", resp1)
	}
	if resp1.Players.Max != 40 || resp1.Players.Online != 0 || len(resp1.Players.Sample) != 0 {
		t.Fatalf("unexpected players: %+v", resp1.Players)
	}
	resp2, _ := vanillaStatusPing(t, addr)
	if resp2.Players.Online != resp1.Players.Online {
		t.Fatalf("online count jumped between immediate pings: %d -> %d", resp1.Players.Online, resp2.Players.Online)
	}

	// Verify smoothOnlinePlayers never makes wild jumps between adjacent 3-minute buckets.
	base := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	prev := smoothOnlinePlayers(base, 100, 12345)
	for step := 1; step < 480; step++ {
		cur := smoothOnlinePlayers(base.Add(time.Duration(step)*3*time.Minute), 100, 12345)
		diff := cur - prev
		if diff < 0 {
			diff = -diff
		}
		if diff > 4 {
			t.Fatalf("online count jumped too sharply at step %d: %d -> %d", step, prev, cur)
		}
		prev = cur
	}

	// 2. Legacy Ping (0xFE 0x01).
	conn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial legacy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, werr := conn.Write([]byte{0xFE, 0x01}); werr != nil {
		t.Fatalf("write legacy ping: %v", werr)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read legacy response: %v", err)
	}
	if len(raw) < 5 || raw[0] != 0xFF {
		t.Fatalf("invalid legacy response header: len=%d first=0x%02x", len(raw), raw[0])
	}
	unitCount := int(binary.BigEndian.Uint16(raw[1:3]))
	if len(raw) != 3+unitCount*2 {
		t.Fatalf("legacy utf16 length mismatch: got %d bytes, want %d", len(raw), 3+unitCount*2)
	}
	units := make([]uint16, unitCount)
	for i := 0; i < unitCount; i++ {
		units[i] = binary.BigEndian.Uint16(raw[3+i*2 : 5+i*2])
	}
	decoded := string(utf16.Decode(units))
	if !strings.Contains(decoded, "26.3") || !strings.Contains(decoded, "Test Survival SMP") {
		t.Fatalf("unexpected legacy ping text: %q", decoded)
	}
}

func TestVanillaLoginDecoyAESCFB8Kick(t *testing.T) {
	_, addr, _, _, _ := newTestServerEnv(t, nil)

	conn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var hs []byte
	hs = appendVarInt(hs, 777)
	hs = appendMCString(hs, "play.example.com")
	hs = binary.BigEndian.AppendUint16(hs, 25565)
	hs = appendVarInt(hs, mcStateLogin)
	var login []byte
	login = appendMCString(login, "StevePlayer")
	uuid := deriveClientUUIDv4(make([]byte, 32), "StevePlayer")
	login = append(login, uuid[:]...)
	if werr := writeMCPacket(conn, mcPktHandshake, hs); werr != nil {
		t.Fatalf("write hs: %v", werr)
	}
	if werr := writeMCPacket(conn, mcPktLoginStart, login); werr != nil {
		t.Fatalf("write login: %v", werr)
	}

	br := bufio.NewReader(conn)
	pktID, payload, _, err := readMCPacket(br)
	if err != nil || pktID != mcPktEncryptionRequest {
		t.Fatalf("read encryption request: pktID=%d err=%v", pktID, err)
	}
	pr := bytes.NewReader(payload)
	srvID, _ := readMCString(pr, 20)
	pubDER, err := readMCByteArray(pr, 512)
	if err != nil || len(pubDER) != 162 {
		t.Fatalf("unexpected RSA-1024 pubkey DER len=%d err=%v (srvID=%q)", len(pubDER), err, srvID)
	}
	verifyTok, err := readMCByteArray(pr, 16)
	if err != nil || len(verifyTok) != 4 {
		t.Fatalf("unexpected verify token len=%d err=%v", len(verifyTok), err)
	}
	shouldAuth, err := pr.ReadByte()
	if err != nil || shouldAuth != 1 {
		t.Fatalf("expected ShouldAuthenticate=1, got %d err=%v", shouldAuth, err)
	}

	pubAny, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	rsaPub := pubAny.(*rsa.PublicKey)

	var sharedSecret [16]byte
	_, _ = rand.Read(sharedSecret[:])
	//nolint:staticcheck // Vanilla Minecraft client protocol requires RSA-1024 PKCS#1 v1.5
	encSecret, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, sharedSecret[:])
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	//nolint:staticcheck // Vanilla Minecraft client protocol requires RSA-1024 PKCS#1 v1.5
	encTok, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, verifyTok)
	if err != nil {
		t.Fatalf("encrypt token: %v", err)
	}

	var encResp []byte
	encResp = appendMCByteArray(encResp, encSecret)
	encResp = appendMCByteArray(encResp, encTok)
	if werr := writeMCPacket(conn, mcPktEncryptionResponse, encResp); werr != nil {
		t.Fatalf("write enc response: %v", werr)
	}

	// Enable AES-128-CFB8 decryption and read Login Disconnect (0x00).
	decStream, err := newCFB8Decrypter(sharedSecret[:], sharedSecret[:])
	if err != nil {
		t.Fatalf("newCFB8Decrypter: %v", err)
	}
	decReader := bufio.NewReader(cipher.StreamReader{S: decStream, R: br})
	pktID, kickPayload, _, err := readMCPacket(decReader)
	if err != nil {
		t.Fatalf("read encrypted Login Disconnect: %v", err)
	}
	if pktID != mcPktLoginDisconnect {
		t.Fatalf("expected Login Disconnect (0x00), got 0x%02x", pktID)
	}
	kickJSON, err := readMCString(bytes.NewReader(kickPayload), maxPreAuthPacket)
	if err != nil {
		t.Fatalf("read kick json: %v", err)
	}
	if !strings.Contains(kickJSON, "unverified_username") {
		t.Fatalf("unexpected kick message: %q", kickJSON)
	}
}

func TestFallbackAddrStatusAndLoginAndXWallCoexistence(t *testing.T) {
	// Start a mock offline-mode Minecraft backend.
	backendLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer func() { _ = backendLn.Close() }()

	go func() {
		for {
			c, aerr := backendLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				pktID, hsPayload, _, rerr := readMCPacket(br)
				if rerr != nil || pktID != mcPktHandshake {
					return
				}
				hr := bytes.NewReader(hsPayload)
				_, _, _ = readVarInt(hr)
				_, _ = readMCString(hr, 255)
				var pb [2]byte
				_, _ = io.ReadFull(hr, pb[:])
				nextState, _, _ := readVarInt(hr)
				if nextState == mcStateStatus {
					_, _, _, _ = readMCPacket(br)
					var sp []byte
					sp = appendMCString(sp, `{"version":{"name":"Paper 26.3","protocol":777},"players":{"max":100,"online":17,"sample":[]},"description":{"text":"LIVE_BACKEND_MOTD"},"enforcesSecureChat":true}`)
					_ = writeMCPacket(conn, mcPktStatusResponse, sp)
					pid, pp, _, perr := readMCPacket(br)
					if perr == nil && pid == mcPktPingRequest {
						_ = writeMCPacket(conn, mcPktPongResponse, pp)
					}
					return
				}
				if nextState == mcStateLogin {
					// Offline-mode backend receives replayed Login Start and replies with Login Disconnect/Welcome.
					pid, lp, _, lerr := readMCPacket(br)
					if lerr != nil || pid != mcPktLoginStart {
						return
					}
					name, _ := readMCString(bytes.NewReader(lp), 64)
					var resp []byte
					resp = appendMCString(resp, `{"text":"BACKEND_GREET:`+name+`"}`)
					_ = writeMCPacket(conn, mcPktLoginDisconnect, resp)
				}
			}(c)
		}
	}()

	_, addr, pub, psk, linkCh := newTestServerEnv(t, func(cfg *ServerConfig) {
		cfg.FallbackAddr = backendLn.Addr().String()
	})

	// 1. Status Ping returns live backend MOTD.
	slp, _ := vanillaStatusPing(t, addr)
	descMap, ok := slp.Description.(map[string]any)
	if !ok || descMap["text"] != "LIVE_BACKEND_MOTD" || slp.Players.Online != 17 {
		t.Fatalf("expected backend SLP, got %+v", slp)
	}

	// 2. Vanilla Login after AES-128-CFB8 reaches backend and returns encrypted backend greeting!
	conn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial vanilla login: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var hs []byte
	hs = appendVarInt(hs, 777)
	hs = appendMCString(hs, "play.example.com")
	hs = binary.BigEndian.AppendUint16(hs, 25565)
	hs = appendVarInt(hs, mcStateLogin)
	var login []byte
	login = appendMCString(login, "AlexVanilla")
	u := deriveClientUUIDv4(make([]byte, 32), "AlexVanilla")
	login = append(login, u[:]...)
	_ = writeMCPacket(conn, mcPktHandshake, hs)
	_ = writeMCPacket(conn, mcPktLoginStart, login)

	br := bufio.NewReader(conn)
	_, payload, _, err := readMCPacket(br)
	if err != nil {
		t.Fatalf("read enc req: %v", err)
	}
	pr := bytes.NewReader(payload)
	_, _ = readMCString(pr, 20)
	pubDER, _ := readMCByteArray(pr, 512)
	verifyTok, _ := readMCByteArray(pr, 16)
	pubAny, _ := x509.ParsePKIXPublicKey(pubDER)
	rsaPub := pubAny.(*rsa.PublicKey)

	var secret [16]byte
	_, _ = rand.Read(secret[:])
	//nolint:staticcheck // Vanilla Minecraft client protocol requires RSA-1024 PKCS#1 v1.5
	encS, _ := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, secret[:])
	//nolint:staticcheck // Vanilla Minecraft client protocol requires RSA-1024 PKCS#1 v1.5
	encT, _ := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, verifyTok)
	var er []byte
	er = appendMCByteArray(er, encS)
	er = appendMCByteArray(er, encT)
	_ = writeMCPacket(conn, mcPktEncryptionResponse, er)

	decS, _ := newCFB8Decrypter(secret[:], secret[:])
	decR := bufio.NewReader(cipher.StreamReader{S: decS, R: br})
	pktID, kickP, _, err := readMCPacket(decR)
	if err != nil || pktID != mcPktLoginDisconnect {
		t.Fatalf("read bridged backend response: pktID=%d err=%v", pktID, err)
	}
	msg, _ := readMCString(bytes.NewReader(kickP), maxPreAuthPacket)
	if !strings.Contains(msg, "BACKEND_GREET:AlexVanilla") {
		t.Fatalf("expected bridged backend greeting, got %q", msg)
	}

	// 3. Authorized xwall XMINE client connects on the SAME port and completes PQ handshake!
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk[:],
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
}

func TestCovertGateFieldBounds100Handshakes(t *testing.T) {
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

	// Generate 5 distinct RSA-1024 keys and run 20 handshakes each (= 100 total).
	for k := 0; k < 5; k++ {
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

		for i := 0; i < 20; i++ {
			var tok [4]byte
			_, _ = rand.Read(tok[:])
			f1, f2, err := buildCovertEncryptionResponse(srvPub, &uid, &gateKey, modN[:], pubDER, tok[:])
			if err != nil {
				t.Fatalf("iter %d/%d: buildCovertEncryptionResponse: %v", k, i, err)
			}
			f1Int := new(big.Int).SetBytes(f1[:])
			f2Int := new(big.Int).SetBytes(f2[:])
			if f1Int.Sign() <= 0 || f1Int.Cmp(rsaKey.N) >= 0 {
				t.Fatalf("Field1 out of (0, N)")
			}
			if f2Int.Sign() <= 0 || f2Int.Cmp(rsaKey.N) >= 0 {
				t.Fatalf("Field2 out of (0, N)")
			}
		}
	}
}

type tapConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *tapConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	_, _ = c.buf.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestPostLoginWireObfuscationNoPlaintextMarkers(t *testing.T) {
	_, addr, pub, psk, linkCh := newTestServerEnv(t, nil)

	var wireTap *tapConn
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk[:],
		DialBase: func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, derr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
			if derr != nil {
				return nil, derr
			}
			wireTap = &tapConn{Conn: raw}
			return wireTap, nil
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
	defer s.ClearKeys()
	defer o.ClearKeys()

	srvLink := <-linkCh
	defer func() { _ = srvLink.Close() }()

	marker := []byte("XWALL_SENSITIVE_PLAINTEXT_MARKER_0123456789")
	if serr := cliLink.SendBatch(ctx, marker); serr != nil {
		t.Fatalf("SendBatch: %v", serr)
	}
	recvBuf := make([]byte, 1024)
	n, err := srvLink.RecvBatch(ctx, recvBuf)
	if err != nil {
		t.Fatalf("RecvBatch: %v", err)
	}
	if !bytes.Equal(recvBuf[:n], marker) {
		t.Fatalf("payload mismatch")
	}

	wireTap.mu.Lock()
	captured := append([]byte(nil), wireTap.buf.Bytes()...)
	wireTap.mu.Unlock()
	if bytes.Contains(captured, marker) {
		t.Fatal("plaintext marker leaked onto the wire after Encryption Response")
	}
}

func TestReplayAndActiveProbingDoS(t *testing.T) {
	srv, addr, pub, psk, _ := newTestServerEnv(t, nil)

	// 1. Replay cache directly rejects duplicate Field1[:16].
	var rk [16]byte
	_, _ = rand.Read(rk[:])
	if !srv.recordGateReplay(rk) {
		t.Fatal("first recordGateReplay should succeed")
	}
	if srv.recordGateReplay(rk) {
		t.Fatal("replayed Field1[:16] must be rejected")
	}

	// 2. Replaying an old Encryption Response on a fresh connection is rejected.
	gateKey, _ := crypto.DeriveXMineGateKey(psk[:])
	uid := crypto.DeriveXMineUserID(psk[:])
	var modN [128]byte
	srv.rsaKey.N.FillBytes(modN[:])
	var oldTok [4]byte
	_, _ = rand.Read(oldTok[:])
	oldF1, oldF2, err := buildCovertEncryptionResponse(pub, &uid, &gateKey, modN[:], srv.pubKeyDER, oldTok[:])
	if err != nil {
		t.Fatalf("buildCovertEncryptionResponse: %v", err)
	}

	conn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial replay: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var hs []byte
	hs = appendVarInt(hs, 777)
	hs = appendMCString(hs, "play.example.com")
	hs = binary.BigEndian.AppendUint16(hs, 25565)
	hs = appendVarInt(hs, mcStateLogin)
	var login []byte
	login = appendMCString(login, "ReplayBot")
	u := deriveClientUUIDv4(make([]byte, 32), "ReplayBot")
	login = append(login, u[:]...)
	_ = writeMCPacket(conn, mcPktHandshake, hs)
	_ = writeMCPacket(conn, mcPktLoginStart, login)
	br := bufio.NewReader(conn)
	_, _, _, _ = readMCPacket(br)
	var er []byte
	er = appendMCByteArray(er, oldF1[:])
	er = appendMCByteArray(er, oldF2[:])
	_ = writeMCPacket(conn, mcPktEncryptionResponse, er)
	// Server must reject with vanilla plaintext Login Disconnect (0x00) and close cleanly.
	pid, discPay, _, rerr := readMCPacket(br)
	if rerr != nil || pid != mcPktLoginDisconnect {
		_ = conn.Close()
		t.Fatalf("expected vanilla Login Disconnect for replayed Encryption Response, got pid=%d err=%v", pid, rerr)
	}
	discMsg, derr := readMCString(bytes.NewReader(discPay), maxPreAuthPacket)
	if derr != nil || discMsg != vanillaProtocolErrJSON {
		_ = conn.Close()
		t.Fatalf("unexpected disconnect message: %q (err=%v)", discMsg, derr)
	}
	_, eofErr := br.ReadByte()
	_ = conn.Close()
	if !errors.Is(eofErr, io.EOF) {
		t.Fatalf("expected clean EOF after Login Disconnect, got %v", eofErr)
	}

	// 3. Garbage probes: HTTP GET, TLS ClientHello, truncated VarInt, 6-byte overflowing VarInt, 10 MiB length.
	probes := [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
		{0x80, 0x80},                         // truncated VarInt
		{0x80, 0x80, 0x80, 0x80, 0x80, 0x01}, // >5-byte VarInt
		appendVarInt(nil, 10<<20),            // 10 MiB packet length
		{0x04, 0x00, 0xFF, 0xFF, 0xFF},       // malformed handshake
	}
	for i, probe := range probes {
		pc, derr := testDialTCP(addr, 3*time.Second)
		if derr != nil {
			t.Fatalf("probe %d dial: %v", i, derr)
		}
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = pc.Write(probe)
		if tc, ok := pc.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_, _ = io.Copy(io.Discard, pc)
		_ = pc.Close()
	}
}

func TestProxyProtocolV1AndV2(t *testing.T) {
	// v1 TCP4
	br1 := bufio.NewReader(strings.NewReader("PROXY TCP4 203.0.113.42 198.51.100.1 54321 25565\r\nREST"))
	ip1, err := readProxyProtocolIP(br1, "127.0.0.1")
	if err != nil || ip1 != "203.0.113.42" {
		t.Fatalf("v1 parse: ip=%q err=%v", ip1, err)
	}

	// v2 IPv4
	var v2 bytes.Buffer
	v2.Write(proxyV2Sig)
	v2.WriteByte(0x21) // version 2, PROXY command
	v2.WriteByte(0x11) // AF_INET, STREAM
	v2.Write([]byte{0x00, 0x0C})
	v2.Write([]byte{203, 0, 113, 99, 198, 51, 100, 1, 0x12, 0x34, 0x63, 0xDD})
	br2 := bufio.NewReader(&v2)
	ip2, err := readProxyProtocolIP(br2, "127.0.0.1")
	if err != nil || ip2 != "203.0.113.99" {
		t.Fatalf("v2 parse: ip=%q err=%v", ip2, err)
	}

	// Malformed header rejected.
	brBad := bufio.NewReader(strings.NewReader("NOT_A_PROXY_HEADER\r\n"))
	if _, err := readProxyProtocolIP(brBad, "127.0.0.1"); err == nil {
		t.Fatal("expected malformed PROXY header to fail")
	}
}

func TestFaviconValidation64x64PNG(t *testing.T) {
	dir := t.TempDir()

	writePNG := func(name string, w, h int) string {
		p := filepath.Join(dir, name)
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		img.Set(0, 0, color.RGBA{R: 0x3A, G: 0x9D, B: 0x23, A: 0xFF})
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatalf("png.Encode: %v", err)
		}
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return p
	}

	validPath := writePNG("ok64.png", 64, 64)
	badDimPath := writePNG("bad32.png", 32, 32)
	badFmtPath := filepath.Join(dir, "notpng.png")
	if err := os.WriteFile(badFmtPath, []byte("not a png"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	priv, _, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatalf("GenerateServerKeypair: %v", err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatalf("NewServerContext: %v", err)
	}
	t.Cleanup(srvCtx.ClearKeys)

	noopOnLink := func(carrier.Link, *crypto.PeerInfo, *crypto.Sealer, *crypto.Opener) error { return nil }

	if _, serr := NewServer(ServerConfig{SrvCtx: srvCtx, OnLink: noopOnLink, FaviconPath: badFmtPath}); serr == nil {
		t.Fatal("expected non-PNG favicon to fail")
	}
	if _, serr := NewServer(ServerConfig{SrvCtx: srvCtx, OnLink: noopOnLink, FaviconPath: badDimPath}); serr == nil {
		t.Fatal("expected 32x32 PNG favicon to fail")
	}

	srv, err := NewServer(ServerConfig{SrvCtx: srvCtx, OnLink: noopOnLink, FaviconPath: validPath})
	if err != nil {
		t.Fatalf("valid 64x64 PNG favicon failed: %v", err)
	}
	if !strings.HasPrefix(srv.favicon, "data:image/png;base64,") {
		t.Fatalf("unexpected favicon prefix: %q", srv.favicon[:min(32, len(srv.favicon))])
	}
	if strings.ContainsAny(srv.favicon, "\r\n") {
		t.Fatal("favicon data URI must not contain newlines")
	}
}

func TestVanillaLoginDecoyLegacyProtocol765(t *testing.T) {
	_, addr, _, _, _ := newTestServerEnv(t, func(cfg *ServerConfig) {
		cfg.ProtocolVersion = 765
		cfg.VersionName = "1.20.4"
	})

	conn, err := testDialTCP(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var hs []byte
	hs = appendVarInt(hs, 765) // Minecraft 1.20.4 (< 766, no ShouldAuthenticate byte)
	hs = appendMCString(hs, "play.example.com")
	hs = binary.BigEndian.AppendUint16(hs, 25565)
	hs = appendVarInt(hs, mcStateLogin)
	var login []byte
	login = appendMCString(login, "LegacyPlayer")
	uuid := deriveClientUUIDv4(make([]byte, 32), "LegacyPlayer")
	login = append(login, uuid[:]...)
	if werr := writeMCPacket(conn, mcPktHandshake, hs); werr != nil {
		t.Fatalf("write hs: %v", werr)
	}
	if werr := writeMCPacket(conn, mcPktLoginStart, login); werr != nil {
		t.Fatalf("write login: %v", werr)
	}

	br := bufio.NewReader(conn)
	pktID, payload, _, err := readMCPacket(br)
	if err != nil || pktID != mcPktEncryptionRequest {
		t.Fatalf("read encryption request: pktID=%d err=%v", pktID, err)
	}
	pr := bytes.NewReader(payload)
	if _, serr := readMCString(pr, 20); serr != nil {
		t.Fatalf("read serverID: %v", serr)
	}
	pubDER, err := readMCByteArray(pr, 512)
	if err != nil || len(pubDER) != 162 {
		t.Fatalf("unexpected pubDER len=%d err=%v", len(pubDER), err)
	}
	verifyTok, err := readMCByteArray(pr, 16)
	if err != nil || len(verifyTok) != 4 {
		t.Fatalf("unexpected verifyTok len=%d err=%v", len(verifyTok), err)
	}
	if pr.Len() != 0 {
		t.Fatalf("expected no trailing ShouldAuthenticate byte for protocol 765, got %d extra bytes", pr.Len())
	}
}
