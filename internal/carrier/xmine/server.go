package xmine

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	defaultServerPreGateRate    = 100.0
	defaultServerPreGateBurst   = 200
	defaultMaxConcurrentPreAuth = 512
	defaultMaxPreAuthPerIP      = 16
	defaultMaxFallbackConns     = 128
	maxServerPreGateBuckets     = 16384
	maxGateReplayEntries        = 16384
	gateReplayTTL               = 60 * time.Second
	preAuthConnTimeout          = 10 * time.Second
	fallbackDialTimeout         = 5 * time.Second
	fallbackStatusIdleTimeout   = 10 * time.Second
	fallbackPlayIdleTimeout     = 60 * time.Second
	pqHandshakeTimeout          = 10 * time.Second
	maxFaviconFileBytes         = 128 << 10 // 128 KiB
	legacyPingPeekTimeout       = 50 * time.Millisecond
	decoyMojangMinDelayMs       = 120
	decoyMojangMaxDelayMs       = 260

	vanillaLoginStartDecodeErrJSON    = `{"translate":"disconnect.genericReason","with":["Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:hello'"]}`
	vanillaLoginStartExtraBytesErrFmt = `{"translate":"disconnect.genericReason","with":["Internal Exception: io.netty.handler.codec.DecoderException: java.io.IOException: Packet login/serverbound/minecraft:hello (aky) was larger than I expected, found %d bytes extra whilst reading packet serverbound/minecraft:hello"]}`
	vanillaProtocolErrJSON            = `{"translate":"disconnect.genericReason","with":["Internal Exception: java.lang.IllegalStateException: Protocol error"]}`
)

// ServerConfig configures an XMINE Minecraft Java Edition masquerade server.
type ServerConfig struct {
	Listen             string
	SrvCtx             *crypto.ServerContext
	OnLink             func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error
	ProtocolVersion    int
	VersionName        string
	MOTD               string
	MaxPlayers         *int
	FakeOnlinePlayers  bool
	EnforcesSecureChat *bool
	FaviconPath        string
	KickMessage        string
	FallbackAddr       string
	ProxyProtocol      bool
	TrustProxyHeaders  bool
	PreGateRate        float64
	PreGateBurst       int
}

type preGateBucket struct {
	key    string
	tokens float64
	lastNs int64
	elem   *list.Element
}

type gateReplayEntry struct {
	key       [16]byte
	expiresNs int64
	elem      *list.Element
}

type cachedSLPFrame struct {
	bucket int64
	frame  []byte
}

// Server listens on TCP (default :25565), responds to Minecraft Legacy Ping,
// Server List Ping, and non-xwall Login probes, and hands authenticated xwall
// connections to OnLink.
type Server struct {
	cfg       ServerConfig
	rsaKey    *rsa.PrivateKey
	pubKeyDER []byte
	favicon   string
	slpSeed   uint64
	slpCache  atomic.Pointer[cachedSLPFrame]

	// Internal timeouts (overridable in package tests for deterministic timing).
	preAuthTimeout        atomic.Int64
	fallbackStatusTimeout atomic.Int64
	fallbackPlayTimeout   atomic.Int64

	lnMu   sync.Mutex
	ln     net.Listener
	closed atomic.Bool
	wg     sync.WaitGroup

	nextLinkID atomic.Uint32

	procStart time.Time

	globalPreAuthSem chan struct{}
	preAuthIPMu      sync.Mutex
	preAuthIPCounts  map[string]int
	maxPreAuthPerIP  int
	rsaDecryptSem    chan struct{}
	fallbackSem      chan struct{}

	rateMu      sync.Mutex
	rateBuckets map[string]*preGateBucket
	rateLRU     *list.List

	replayMu      sync.Mutex
	replayEntries map[[16]byte]*gateReplayEntry
	replayLRU     *list.List
}

// NewServer validates cfg, generates an ephemeral in-memory 1024-bit RSA keypair
// (matching vanilla Minecraft Java servers), and returns a ready Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.SrvCtx == nil {
		return nil, errors.New("xwall xmine: SrvCtx is required")
	}
	if cfg.OnLink == nil {
		return nil, errors.New("xwall xmine: OnLink callback is required")
	}
	if cfg.ProtocolVersion <= 0 {
		cfg.ProtocolVersion = defaultProtocolVersion
	}
	if cfg.VersionName == "" {
		cfg.VersionName = DefaultVersionName
	}
	if cfg.MOTD == "" {
		cfg.MOTD = DefaultMOTD
	}
	if cfg.MaxPlayers == nil {
		def := DefaultMaxPlayers
		cfg.MaxPlayers = &def
	} else if *cfg.MaxPlayers < 0 {
		return nil, fmt.Errorf("xwall xmine: max_players %d must be non-negative", *cfg.MaxPlayers)
	}
	if cfg.KickMessage == "" {
		cfg.KickMessage = DefaultKickMessage
	}
	if cfg.PreGateRate <= 0 {
		cfg.PreGateRate = defaultServerPreGateRate
	}
	if cfg.PreGateBurst <= 0 {
		cfg.PreGateBurst = defaultServerPreGateBurst
	}

	var faviconDataURI string
	if cfg.FaviconPath != "" {
		data, err := os.ReadFile(filepath.Clean(cfg.FaviconPath)) // #nosec G304 -- operator-configured favicon path
		if err != nil {
			return nil, fmt.Errorf("xwall xmine: read favicon %q: %w", cfg.FaviconPath, err)
		}
		if len(data) == 0 || len(data) > maxFaviconFileBytes {
			return nil, fmt.Errorf("xwall xmine: favicon size %d out of range [1, %d]", len(data), maxFaviconFileBytes)
		}
		imgCfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("xwall xmine: favicon %q is not a valid PNG: %w", cfg.FaviconPath, err)
		}
		if imgCfg.Width != 64 || imgCfg.Height != 64 {
			return nil, fmt.Errorf("xwall xmine: favicon %q must be 64x64 PNG, got %dx%d", cfg.FaviconPath, imgCfg.Width, imgCfg.Height)
		}
		if _, err := png.Decode(bytes.NewReader(data)); err != nil {
			return nil, fmt.Errorf("xwall xmine: favicon %q failed PNG decode: %w", cfg.FaviconPath, err)
		}
		faviconDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
	}

	// #nosec G403 -- Minecraft Java Edition Online Mode wire protocol mandates RSA-1024 SPKI (162 B); actual tunnel security uses X25519 + ML-KEM-1024 + PSK.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, fmt.Errorf("xwall xmine: generate rsa-1024 key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("xwall xmine: marshal rsa pubkey: %w", err)
	}

	var seedBuf [8]byte
	_, _ = rand.Read(seedBuf[:])

	rsaLimit := runtime.GOMAXPROCS(0) * 4
	if rsaLimit < 4 {
		rsaLimit = 4
	}

	s := &Server{
		cfg:              cfg,
		rsaKey:           rsaKey,
		pubKeyDER:        pubDER,
		favicon:          faviconDataURI,
		slpSeed:          binary.BigEndian.Uint64(seedBuf[:]),
		procStart:        time.Now().Add(-time.Second),
		globalPreAuthSem: make(chan struct{}, defaultMaxConcurrentPreAuth),
		preAuthIPCounts:  make(map[string]int, 64),
		maxPreAuthPerIP:  defaultMaxPreAuthPerIP,
		rsaDecryptSem:    make(chan struct{}, rsaLimit),
		fallbackSem:      make(chan struct{}, defaultMaxFallbackConns),
		rateBuckets:      make(map[string]*preGateBucket, 64),
		rateLRU:          list.New(),
		replayEntries:    make(map[[16]byte]*gateReplayEntry, 64),
		replayLRU:        list.New(),
	}
	s.preAuthTimeout.Store(int64(preAuthConnTimeout))
	s.fallbackStatusTimeout.Store(int64(fallbackStatusIdleTimeout))
	s.fallbackPlayTimeout.Store(int64(fallbackPlayIdleTimeout))
	s.nextLinkID.Store(1)
	return s, nil
}

func (s *Server) getPreAuthTimeout() time.Duration {
	return time.Duration(s.preAuthTimeout.Load())
}

func (s *Server) getFallbackStatusTimeout() time.Duration {
	return time.Duration(s.fallbackStatusTimeout.Load())
}

func (s *Server) getFallbackPlayTimeout() time.Duration {
	return time.Duration(s.fallbackPlayTimeout.Load())
}

// Start binds cfg.Listen and serves incoming connections until ctx is cancelled
// or Close is called.
func (s *Server) Start(ctx context.Context) error {
	var lc net.ListenConfig
	lc.KeepAlive = -1
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("xwall xmine: listen %s: %w", s.cfg.Listen, err)
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections from ln until ctx is cancelled or Close is called.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.lnMu.Lock()
	if s.closed.Load() {
		s.lnMu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.ln = ln
	s.lnMu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.closed.Load() || ctx.Err() != nil {
				s.wg.Wait()
				return nil //nolint:nilerr // graceful shutdown on listener close or context cancellation
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			s.wg.Wait()
			return err
		}
		select {
		case s.globalPreAuthSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		if tc, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
			_ = tc.SetNoDelay(true)
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

// Addr returns the bound listener address, or nil if not listening.
func (s *Server) Addr() net.Addr {
	s.lnMu.Lock()
	ln := s.ln
	s.lnMu.Unlock()
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

// Close stops accepting new connections and waits for active handlers only in Serve.
func (s *Server) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.lnMu.Lock()
	ln := s.ln
	s.lnMu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) acquirePreAuthIP(ip string) bool {
	s.preAuthIPMu.Lock()
	defer s.preAuthIPMu.Unlock()
	if s.preAuthIPCounts[ip] >= s.maxPreAuthPerIP {
		return false
	}
	s.preAuthIPCounts[ip]++
	return true
}

func (s *Server) releasePreAuthIP(ip string) {
	s.preAuthIPMu.Lock()
	if cur := s.preAuthIPCounts[ip]; cur <= 1 {
		delete(s.preAuthIPCounts, ip)
	} else {
		s.preAuthIPCounts[ip] = cur - 1
	}
	s.preAuthIPMu.Unlock()
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	globalReleased := false
	releaseGlobal := func() {
		if !globalReleased {
			globalReleased = true
			<-s.globalPreAuthSem
		}
	}
	ipAcquired := false
	var ipKey string
	releasePreAuth := func() {
		if ipAcquired {
			ipAcquired = false
			s.releasePreAuthIP(ipKey)
		}
		releaseGlobal()
	}
	defer releasePreAuth()

	handOff := false
	defer func() {
		if !handOff {
			_ = conn.Close()
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(s.getPreAuthTimeout()))
	br := bufio.NewReaderSize(conn, 4096)

	clientIP := remoteIPKey(conn.RemoteAddr())
	if s.cfg.ProxyProtocol && isTrustedProxyPeer(conn.RemoteAddr(), s.cfg.TrustProxyHeaders) {
		parsedIP, perr := readProxyProtocolIP(br, clientIP)
		if perr != nil {
			return
		}
		clientIP = normalizeIPBucketKey(parsedIP)
	}

	if !s.acquirePreAuthIP(clientIP) {
		return
	}
	ipKey = clientIP
	ipAcquired = true

	if !s.allowPreGate(clientIP) {
		return
	}

	// Peek first byte to detect Legacy Server List Ping (0xFE).
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}
	if firstByte[0] == mcLegacyPingMagic {
		s.handleLegacyPing(ctx, conn, br)
		return
	}

	// Read Handshake (0x00).
	pktID, hsPayload, rawHandshake, err := readMCPacket(br)
	if err != nil || pktID != mcPktHandshake {
		return
	}
	hr := bytes.NewReader(hsPayload)
	protoVer, _, err := readVarInt(hr)
	if err != nil {
		return
	}
	maxServerAddrLen := 255
	if s.cfg.FallbackAddr != "" {
		maxServerAddrLen = 1024
	}
	if _, serr := readMCString(hr, maxServerAddrLen); serr != nil {
		return
	}
	var portBuf [2]byte
	if _, rerr := io.ReadFull(hr, portBuf[:]); rerr != nil {
		return
	}
	nextState, _, err := readVarInt(hr)
	if err != nil || hr.Len() != 0 {
		return
	}

	switch nextState {
	case mcStateStatus:
		s.handleStatus(ctx, conn, br, rawHandshake)
	case mcStateLogin:
		// Vanilla protocol version check (when no fallback backend is configured):
		// reply immediately after Handshake (before Login Start) with plaintext
		// Login Disconnect (incompatible version), matching vanilla Minecraft.
		if s.cfg.FallbackAddr == "" && int(protoVer) != s.cfg.ProtocolVersion {
			s.sendIncompatibleDisconnect(conn)
			return
		}
		handOff = s.handleLogin(ctx, conn, br, protoVer, rawHandshake, releasePreAuth)
	case mcStateTransfer:
		if s.cfg.FallbackAddr != "" {
			releasePreAuth()
			s.relayToFallback(ctx, conn, br, rawHandshake)
			return
		}
		s.sendPlainLoginDisconnect(conn, `{"translate":"multiplayer.disconnect.transfers_disabled"}`)
	default:
		return
	}
}

func (s *Server) sendIncompatibleDisconnect(conn net.Conn) {
	incompat, merr := json.Marshal(struct {
		Translate string   `json:"translate"`
		With      []string `json:"with"`
	}{
		Translate: "multiplayer.disconnect.incompatible",
		With:      []string{s.cfg.VersionName},
	})
	if merr == nil {
		s.sendPlainLoginDisconnect(conn, string(incompat))
	}
}

func (s *Server) effectiveMaxPlayers() int {
	if s.cfg.MaxPlayers == nil {
		return DefaultMaxPlayers
	}
	return *s.cfg.MaxPlayers
}

func (s *Server) effectiveEnforcesSecureChat() bool {
	if s.cfg.EnforcesSecureChat == nil {
		return true
	}
	return *s.cfg.EnforcesSecureChat
}

func (s *Server) effectiveOnlinePlayers(now time.Time) int {
	if !s.cfg.FakeOnlinePlayers {
		return 0
	}
	return smoothOnlinePlayers(now, s.effectiveMaxPlayers(), s.slpSeed)
}

func (s *Server) sendPlainLoginDisconnect(conn net.Conn, reasonJSON string) {
	var payload []byte
	payload = appendMCString(payload, reasonJSON)
	_ = writeMCPacket(conn, mcPktLoginDisconnect, payload)
}

func (s *Server) handleLegacyPing(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	if s.cfg.FallbackAddr != "" {
		s.relayToFallback(ctx, conn, br, nil)
		return
	}
	// Consume leading 0xFE.
	if _, err := br.ReadByte(); err != nil {
		return
	}
	maxP := s.effectiveMaxPlayers()
	online := s.effectiveOnlinePlayers(time.Now())

	// Distinguish bare 0xFE (1.4/1.5 short format), 0xFE 0x01 (1.6 full format),
	// and 0xFE 0x01 0xFA ... (1.6.4 MC|PingHost).
	_ = conn.SetReadDeadline(time.Now().Add(legacyPingPeekTimeout))
	b2, err := br.ReadByte()
	if err != nil {
		// Bare 0xFE -> short pre-1.6 response.
		_ = conn.SetDeadline(time.Now().Add(s.getPreAuthTimeout()))
		resp := encodeLegacyPingShortResponse(s.cfg.MOTD, online, maxP)
		_ = writeFull(conn, resp)
		return
	}
	if b2 != 0x01 {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(legacyPingPeekTimeout))
	b3, err := br.ReadByte()
	if err != nil {
		// Exact 0xFE 0x01 -> full 1.6 response.
		_ = conn.SetDeadline(time.Now().Add(s.getPreAuthTimeout()))
		resp := encodeLegacyPingResponse(s.cfg.VersionName, s.cfg.MOTD, online, maxP)
		_ = writeFull(conn, resp)
		return
	}
	if b3 != 0xFA {
		return
	}
	// Validate 1.6.4 MC|PingHost plugin message:
	// uint16BE(11) || UTF-16BE("MC|PingHost") || uint16BE(remLen) || remBytes.
	// On invalid/truncated MC|PingHost payloads, match vanilla 1.21.11 by
	// holding the connection open (draining boundedly) until pre-auth deadline
	// rather than sending a prompt EOF.
	_ = conn.SetReadDeadline(time.Now().Add(s.getPreAuthTimeout()))
	var chLenBuf [2]byte
	if _, rerr := io.ReadFull(br, chLenBuf[:]); rerr != nil {
		return
	}
	chLen := int(binary.BigEndian.Uint16(chLenBuf[:]))
	if chLen != 11 {
		s.drainUntilPreAuthDeadline(ctx, conn, br)
		return
	}
	var chBytes [22]byte
	if _, rerr := io.ReadFull(br, chBytes[:]); rerr != nil {
		return
	}
	expectedCh := []byte{
		0, 'M', 0, 'C', 0, '|', 0, 'P', 0, 'i', 0, 'n', 0, 'g', 0, 'H', 0, 'o', 0, 's', 0, 't',
	}
	if !bytes.Equal(chBytes[:], expectedCh) {
		s.drainUntilPreAuthDeadline(ctx, conn, br)
		return
	}
	var remLenBuf [2]byte
	if _, rerr := io.ReadFull(br, remLenBuf[:]); rerr != nil {
		return
	}
	remLen := int(binary.BigEndian.Uint16(remLenBuf[:]))
	if remLen < 7 || remLen > 1024 {
		s.drainUntilPreAuthDeadline(ctx, conn, br)
		return
	}
	var rem [1024]byte
	if _, rerr := io.ReadFull(br, rem[:remLen]); rerr != nil {
		return
	}
	resp := encodeLegacyPingResponse(s.cfg.VersionName, s.cfg.MOTD, online, maxP)
	_ = writeFull(conn, resp)
}

func (s *Server) drainUntilPreAuthDeadline(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	var scratch [256]byte
	remaining := maxPreAuthPacket
	for remaining > 0 {
		n, err := br.Read(scratch[:min(len(scratch), remaining)])
		remaining -= n
		if err != nil {
			return
		}
	}
}

type slpResponse struct {
	Description        any        `json:"description"`
	Players            slpPlayers `json:"players"`
	Version            slpVersion `json:"version"`
	EnforcesSecureChat *bool      `json:"enforcesSecureChat,omitempty"`
	Favicon            string     `json:"favicon,omitempty"`
}

type slpVersion struct {
	Name     string `json:"name"`
	Protocol int    `json:"protocol"`
}

type slpPlayers struct {
	Max    int               `json:"max"`
	Online int               `json:"online"`
	Sample []slpPlayerSample `json:"sample,omitempty"`
}

type slpPlayerSample struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

func (s *Server) slpDescriptionValue() any {
	if len(s.cfg.MOTD) > 0 && s.cfg.MOTD[0] == '{' && json.Valid([]byte(s.cfg.MOTD)) {
		return json.RawMessage(s.cfg.MOTD)
	}
	return s.cfg.MOTD
}

func buildFakePlayerSample(now time.Time, online int, seed uint64) []slpPlayerSample {
	if online <= 0 {
		return nil
	}
	n := online
	if n > 12 {
		n = 12
	}
	bucket := uint64(now.Unix() / 180) // #nosec G115 -- deterministic 3-minute window
	out := make([]slpPlayerSample, 0, n)
	var seedBuf [24]byte
	binary.BigEndian.PutUint64(seedBuf[0:8], seed)
	binary.BigEndian.PutUint64(seedBuf[8:16], bucket)
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint64(seedBuf[16:24], uint64(i))
		name := derivePlausibleUsername(seedBuf[:])
		u := deriveClientUUIDv4(seedBuf[:], name)
		idStr := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
			binary.BigEndian.Uint32(u[0:4]),
			binary.BigEndian.Uint16(u[4:6]),
			binary.BigEndian.Uint16(u[6:8]),
			binary.BigEndian.Uint16(u[8:10]),
			u[10:16],
		)
		out = append(out, slpPlayerSample{Name: name, ID: idStr})
	}
	return out
}

func (s *Server) handleStatus(ctx context.Context, conn net.Conn, br *bufio.Reader, rawHandshake []byte) {
	if s.cfg.FallbackAddr != "" {
		s.relayToFallback(ctx, conn, br, rawHandshake)
		return
	}

	pktID, payload, _, err := readMCPacket(br)
	if err != nil {
		return
	}
	// Vanilla allows a direct Ping Request (0x01) in Status state without a
	// preceding Status Request (0x00).
	if pktID == mcPktPingRequest {
		if len(payload) != 8 {
			return
		}
		_ = writeMCPacket(conn, mcPktPongResponse, payload)
		return
	}
	if pktID != mcPktStatusRequest || len(payload) != 0 {
		return
	}

	frame, err := s.cachedStatusResponseFrame(time.Now())
	if err != nil {
		return
	}
	if werr := writeFull(conn, frame); werr != nil {
		return
	}

	// Optional Ping Request (0x01) -> Pong Response (0x01).
	pktID, pingPayload, _, err := readMCPacket(br)
	if err != nil || pktID != mcPktPingRequest || len(pingPayload) != 8 {
		return
	}
	_ = writeMCPacket(conn, mcPktPongResponse, pingPayload)
}

func (s *Server) cachedStatusResponseFrame(now time.Time) ([]byte, error) {
	bucket := now.Unix() / 180
	if cached := s.slpCache.Load(); cached != nil && cached.bucket == bucket {
		return cached.frame, nil
	}
	online := s.effectiveOnlinePlayers(now)
	var sample []slpPlayerSample
	if s.cfg.FakeOnlinePlayers && online > 0 {
		sample = buildFakePlayerSample(now, online, s.slpSeed)
	}
	var secureChatPtr *bool
	if s.effectiveEnforcesSecureChat() {
		v := true
		secureChatPtr = &v
	}
	respObj := slpResponse{
		Description: s.slpDescriptionValue(),
		Players: slpPlayers{
			Max:    s.effectiveMaxPlayers(),
			Online: online,
			Sample: sample,
		},
		Version: slpVersion{
			Name:     s.cfg.VersionName,
			Protocol: s.cfg.ProtocolVersion,
		},
		EnforcesSecureChat: secureChatPtr,
		Favicon:            s.favicon,
	}
	rawJSON, err := json.Marshal(respObj)
	if err != nil {
		return nil, err
	}
	var statusPayload []byte
	statusPayload = appendMCString(statusPayload, string(rawJSON))
	frame := encodeMCPacket(mcPktStatusResponse, statusPayload)
	s.slpCache.Store(&cachedSLPFrame{bucket: bucket, frame: frame})
	return frame, nil
}

func (s *Server) handleLogin(ctx context.Context, conn net.Conn, br *bufio.Reader, protoVer int32, rawHandshake []byte, releasePreAuth func()) bool {
	pktID, loginPayload, rawLoginStart, err := readMCPacket(br)
	if err != nil {
		return false
	}
	if pktID != mcPktLoginStart {
		s.sendPlainLoginDisconnect(conn, vanillaProtocolErrJSON)
		return false
	}
	lr := bytes.NewReader(loginPayload)
	username, serr := readMCString(lr, 16)
	if serr != nil || !isValidMCUsername(username) {
		s.sendPlainLoginDisconnect(conn, vanillaLoginStartDecodeErrJSON)
		return false
	}
	// Strict UUID field validation per protocol version.
	validUUID := false
	extraBytes := 0
	switch {
	case protoVer >= 764: // 1.20.2+: mandatory 16-byte UUID, no trailing bytes
		if lr.Len() == 16 {
			validUUID = true
		} else if lr.Len() > 16 {
			extraBytes = lr.Len() - 16
		}
	case protoVer >= 761: // 1.19.3..1.20.1: optional boolean + 16-byte UUID
		hasUUID, berr := lr.ReadByte()
		if berr == nil {
			switch hasUUID {
			case 0x00:
				if lr.Len() == 0 {
					validUUID = true
				} else {
					extraBytes = lr.Len()
				}
			case 0x01:
				if lr.Len() == 16 {
					validUUID = true
				} else if lr.Len() > 16 {
					extraBytes = lr.Len() - 16
				}
			}
		}
	default:
		validUUID = lr.Len() == 0 || lr.Len() == 1 || lr.Len() == 16 || lr.Len() == 17
	}
	if !validUUID {
		if extraBytes > 0 {
			s.sendPlainLoginDisconnect(conn, fmt.Sprintf(vanillaLoginStartExtraBytesErrFmt, extraBytes))
		} else {
			s.sendPlainLoginDisconnect(conn, vanillaLoginStartDecodeErrJSON)
		}
		return false
	}

	var verifyToken [4]byte
	if _, rerr := rand.Read(verifyToken[:]); rerr != nil {
		return false
	}

	// Send Encryption Request (0x01).
	var encReq []byte
	encReq = appendMCString(encReq, "")
	encReq = appendMCByteArray(encReq, s.pubKeyDER)
	encReq = appendMCByteArray(encReq, verifyToken[:])
	if protoVer >= minShouldAuthProtocol {
		encReq = append(encReq, 0x01) // ShouldAuthenticate = true
	}
	if werr := writeMCPacket(conn, mcPktEncryptionRequest, encReq); werr != nil {
		return false
	}

	// Read Encryption Response (0x01).
	pktID, encResp, _, err := readMCPacket(br)
	if err != nil || pktID != mcPktEncryptionResponse {
		return false
	}
	er := bytes.NewReader(encResp)
	field1, err := readMCByteArray(er, 256)
	if err != nil {
		return false
	}
	field2, err := readMCByteArray(er, 256)
	if err != nil || er.Len() != 0 {
		return false
	}
	if len(field1) != 128 || len(field2) != 128 {
		s.sendPlainLoginDisconnect(conn, vanillaProtocolErrJSON)
		return false
	}

	// Check Covert Pre-Auth Gate in O(1) time.
	gateUser, ctrMat, matched := s.cfg.SrvCtx.VerifyXMineGate(s.pubKeyDER, verifyToken[:], field1, field2)
	defer clear(ctrMat[:])

	if matched {
		var replayKey [16]byte
		copy(replayKey[:], field1[:16])
		if !s.recordGateReplay(replayKey) {
			return false
		}

		// Authenticated xwall client: switch to post-login AES-128-CTR, send the
		// server-first CTR prologue, and then run the PQ handshake.
		_ = conn.SetDeadline(time.Time{})

		linkID := s.nextLinkID.Add(1)
		if linkID == 0 {
			linkID = s.nextLinkID.Add(1)
		}
		// Server encrypts with s2c (bytes 32..64) and decrypts with c2s (bytes 0..32).
		link, lerr := newXMineLink(
			linkID,
			conn,
			br,
			ctrMat[32:48], ctrMat[48:64],
			ctrMat[0:16], ctrMat[16:32],
			0,
			nil,
			false,
		)
		if lerr != nil {
			return false
		}

		_ = conn.SetWriteDeadline(time.Now().Add(pqHandshakeTimeout))
		if perr := link.sendServerPrologue(); perr != nil {
			_ = link.Close()
			return true
		}
		_ = conn.SetWriteDeadline(time.Time{})

		hsCtx, cancel := context.WithTimeout(ctx, pqHandshakeTimeout)
		peer, sealer, opener, herr := crypto.ServerHandshakeLink(hsCtx, link, s.cfg.SrvCtx)
		cancel()
		if herr != nil {
			_ = link.Close()
			return true
		}
		if peer.Mode != crypto.CarrierXMine || peer.Role != crypto.RoleBidirectional || peer.UserName != gateUser {
			peer.ClearKeys()
			sealer.ClearKeys()
			opener.ClearKeys()
			_ = link.Close()
			return true
		}
		if aerr := s.cfg.OnLink(link, peer, sealer, opener); aerr != nil {
			peer.ClearKeys()
			sealer.ClearKeys()
			opener.ClearKeys()
			_ = link.Close()
			return true
		}
		return true
	}

	// Non-matching client (vanilla Minecraft player or active probe):
	// Bound concurrent RSA-1024 decryptions to prevent CPU DoS, and always
	// perform both RSA-1024 PKCS#1 v1.5 decryptions unconditionally to avoid
	// a 1-vs-2 RSA timing oracle on Field1.
	rsaWait := time.NewTimer(s.getPreAuthTimeout())
	select {
	case s.rsaDecryptSem <- struct{}{}:
		rsaWait.Stop()
	case <-rsaWait.C:
		return false
	case <-ctx.Done():
		rsaWait.Stop()
		return false
	}
	//nolint:staticcheck // Minecraft Java Edition wire protocol mandates RSA-1024 PKCS#1 v1.5 for vanilla client decoy/fallback
	sharedSecret, err1 := rsa.DecryptPKCS1v15(rand.Reader, s.rsaKey, field1)
	defer clear(sharedSecret)
	//nolint:staticcheck // Minecraft Java Edition wire protocol mandates RSA-1024 PKCS#1 v1.5 for vanilla client decoy/fallback
	decToken, err2 := rsa.DecryptPKCS1v15(rand.Reader, s.rsaKey, field2)
	defer clear(decToken)
	<-s.rsaDecryptSem

	if err1 != nil || len(sharedSecret) != 16 || err2 != nil || subtle.ConstantTimeCompare(decToken, verifyToken[:]) != 1 {
		s.sendPlainLoginDisconnect(conn, vanillaProtocolErrJSON)
		return false
	}

	encCFB8, err := newCFB8Encrypter(sharedSecret, sharedSecret)
	if err != nil {
		return false
	}
	decCFB8, err := newCFB8Decrypter(sharedSecret, sharedSecret)
	if err != nil {
		return false
	}

	if s.cfg.FallbackAddr != "" {
		// Bridge AES-128-CFB8 client <-> plaintext offline-mode fallback backend.
		releasePreAuth()
		preReplay := make([]byte, 0, len(rawHandshake)+len(rawLoginStart))
		preReplay = append(preReplay, rawHandshake...)
		preReplay = append(preReplay, rawLoginStart...)
		s.relayEncryptedToFallback(ctx, conn, br, encCFB8, decCFB8, preReplay)
		return false
	}

	// Built-in decoy: simulate realistic Mojang sessionserver verification
	// latency (120..260 ms) before sending AES-128-CFB8 Login Disconnect (0x00).
	delay := time.Duration(decoyMojangMinDelayMs+randIntRange(decoyMojangMaxDelayMs-decoyMojangMinDelayMs+1)) * time.Millisecond
	timer := time.NewTimer(delay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return false
	case <-timer.C:
	}

	var kickPayload []byte
	kickPayload = appendMCString(kickPayload, s.cfg.KickMessage)
	frame := encodeMCPacket(mcPktLoginDisconnect, kickPayload)
	encCFB8.XORKeyStream(frame, frame)
	_ = writeFull(conn, frame)
	return false
}

func (s *Server) relayToFallback(ctx context.Context, clientConn net.Conn, br *bufio.Reader, preBytes []byte) {
	select {
	case s.fallbackSem <- struct{}{}:
		defer func() { <-s.fallbackSem }()
	default:
		return
	}
	d := net.Dialer{Timeout: fallbackDialTimeout}
	backend, err := d.DialContext(ctx, "tcp", s.cfg.FallbackAddr)
	if err != nil {
		return
	}
	defer func() { _ = backend.Close() }()

	statusTimeout := s.getFallbackStatusTimeout()
	if len(preBytes) > 0 {
		_ = backend.SetWriteDeadline(time.Now().Add(statusTimeout))
		if err := writeFull(backend, preBytes); err != nil {
			return
		}
	}

	var src io.Reader = clientConn
	if br != nil && br.Buffered() > 0 {
		src = br
	}
	bridgeConns(ctx, clientConn, src, clientConn, backend, statusTimeout, statusTimeout)
}

func (s *Server) relayEncryptedToFallback(ctx context.Context, clientConn net.Conn, br *bufio.Reader, enc, dec cipher.Stream, preBytes []byte) {
	select {
	case s.fallbackSem <- struct{}{}:
		defer func() { <-s.fallbackSem }()
	default:
		return
	}
	d := net.Dialer{Timeout: fallbackDialTimeout}
	backend, err := d.DialContext(ctx, "tcp", s.cfg.FallbackAddr)
	if err != nil {
		return
	}
	defer func() { _ = backend.Close() }()

	statusTimeout := s.getFallbackStatusTimeout()
	playTimeout := s.getFallbackPlayTimeout()
	if len(preBytes) > 0 {
		_ = backend.SetWriteDeadline(time.Now().Add(statusTimeout))
		if err := writeFull(backend, preBytes); err != nil {
			return
		}
	}

	var rawSrc io.Reader = clientConn
	if br != nil && br.Buffered() > 0 {
		rawSrc = br
	}
	clientDecReader := cipher.StreamReader{S: dec, R: rawSrc}
	clientEncWriter := cipher.StreamWriter{S: enc, W: clientConn}
	bridgeConns(ctx, clientConn, clientDecReader, clientEncWriter, backend, statusTimeout, playTimeout)
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func bridgeConns(ctx context.Context, clientConn net.Conn, clientR io.Reader, clientW io.Writer, backend net.Conn, initialIdle, activeIdle time.Duration) {
	_ = clientConn.SetDeadline(time.Time{})
	_ = backend.SetDeadline(time.Time{})

	stop := context.AfterFunc(ctx, func() {
		_ = clientConn.Close()
		_ = backend.Close()
	})
	defer stop()

	var backendResponded atomic.Bool
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	copyDir := func(dstConn, srcConn net.Conn, dst io.Writer, src io.Reader, fromBackend bool) bool {
		buf := make([]byte, 8192)
		for {
			var waitDur time.Duration
			switch {
			case !backendResponded.Load():
				waitDur = initialIdle
			default:
				elapsed := time.Since(time.Unix(0, lastActivity.Load()))
				if elapsed >= activeIdle {
					return false
				}
				waitDur = activeIdle - elapsed
			}
			_ = srcConn.SetReadDeadline(time.Now().Add(waitDur))
			n, rerr := src.Read(buf)
			if n > 0 {
				if fromBackend {
					backendResponded.Store(true)
				}
				lastActivity.Store(time.Now().UnixNano())
				_ = dstConn.SetWriteDeadline(time.Now().Add(activeIdle))
				if werr := writeFull(dst, buf[:n]); werr != nil {
					return false
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					return true
				}
				if isNetTimeout(rerr) && backendResponded.Load() {
					if time.Since(time.Unix(0, lastActivity.Load())) < activeIdle {
						continue
					}
				}
				return false
			}
		}
	}

	closeWrite := func(c net.Conn) {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = c.Close()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if copyDir(backend, clientConn, backend, clientR, false) {
			closeWrite(backend)
			return
		}
		_ = backend.Close()
		_ = clientConn.Close()
	}()
	go func() {
		defer wg.Done()
		if copyDir(clientConn, backend, clientW, backend, true) {
			closeWrite(clientConn)
			return
		}
		_ = clientConn.Close()
		_ = backend.Close()
	}()
	wg.Wait()
}

// smoothOnlinePlayers returns a deterministic, smoothly varying online player
// count cached in 3-minute windows so repeated SLP pings never jump erratically.
func smoothOnlinePlayers(now time.Time, maxPlayers int, seed uint64) int {
	if maxPlayers <= 0 {
		return 0
	}
	bucket := now.Unix() / 180 // 3-minute deterministic window
	// Diurnal sine wave peaking in the evening (UTC 18:00) and dipping at night.
	dayFrac := float64(bucket%480) / 480.0
	phase := 2*math.Pi*(dayFrac-0.5) + float64(seed%360)*math.Pi/1800.0
	wave := 0.35 + 0.25*math.Sin(phase) // [0.10, 0.60] of maxPlayers

	// Tiny deterministic +/-1 drift per 3-minute bucket.
	mix := uint64(bucket)*0x9E3779B97F4A7C15 ^ seed // #nosec G115 -- deterministic hash mixing
	mix ^= mix >> 30
	mix *= 0xBF58476D1CE4E5B9
	mix ^= mix >> 27
	jitter := int(mix%3) - 1 // -1, 0, or +1

	count := int(math.Round(wave*float64(maxPlayers))) + jitter
	if count < 0 {
		count = 0
	}
	if count > maxPlayers {
		count = maxPlayers
	}
	return count
}

func (s *Server) allowPreGate(key string) bool {
	nowNs := time.Since(s.procStart).Nanoseconds()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	b, ok := s.rateBuckets[key]
	if !ok {
		if len(s.rateBuckets) >= maxServerPreGateBuckets {
			if back := s.rateLRU.Back(); back != nil {
				old := back.Value.(*preGateBucket)
				delete(s.rateBuckets, old.key)
				s.rateLRU.Remove(back)
			}
		}
		b = &preGateBucket{
			key:    key,
			tokens: float64(s.cfg.PreGateBurst) - 1.0,
			lastNs: nowNs,
		}
		b.elem = s.rateLRU.PushFront(b)
		s.rateBuckets[key] = b
		return true
	}

	elapsedSec := float64(nowNs-b.lastNs) / float64(time.Second)
	if elapsedSec > 0 {
		b.tokens += elapsedSec * s.cfg.PreGateRate
		if b.tokens > float64(s.cfg.PreGateBurst) {
			b.tokens = float64(s.cfg.PreGateBurst)
		}
		b.lastNs = nowNs
	}
	s.rateLRU.MoveToFront(b.elem)
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (s *Server) recordGateReplay(key [16]byte) bool {
	nowNs := time.Since(s.procStart).Nanoseconds()
	expNs := nowNs + int64(gateReplayTTL)

	s.replayMu.Lock()
	defer s.replayMu.Unlock()

	// Evict expired entries from the tail.
	for back := s.replayLRU.Back(); back != nil; {
		prev := back.Prev()
		ent := back.Value.(*gateReplayEntry)
		if ent.expiresNs <= nowNs {
			delete(s.replayEntries, ent.key)
			s.replayLRU.Remove(back)
		} else {
			break
		}
		back = prev
	}

	if ent, exists := s.replayEntries[key]; exists && ent.expiresNs > nowNs {
		return false
	}
	if len(s.replayEntries) >= maxGateReplayEntries {
		if back := s.replayLRU.Back(); back != nil {
			old := back.Value.(*gateReplayEntry)
			delete(s.replayEntries, old.key)
			s.replayLRU.Remove(back)
		}
	}
	ent := &gateReplayEntry{key: key, expiresNs: expNs}
	ent.elem = s.replayLRU.PushFront(ent)
	s.replayEntries[key] = ent
	return true
}

func remoteIPKey(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return normalizeIPBucketKey(host)
}

func normalizeIPBucketKey(host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap()
	if ip.Is6() {
		p := netip.PrefixFrom(ip, 64).Masked()
		return p.String()
	}
	return ip.String()
}
