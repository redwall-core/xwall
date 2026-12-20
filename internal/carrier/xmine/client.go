package xmine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"golang.org/x/crypto/hkdf"
)

const (
	defaultMinecraftPort = 25565
	clientDialTimeout    = 10 * time.Second
	clientPreAuthTimeout = 10 * time.Second
	maxGateSampleIters   = 4096
)

var (
	// ErrInvalidServerKey is returned when the server sends a non-RSA-1024 public key.
	ErrInvalidServerKey = errors.New("xwall xmine: server RSA-1024 public key invalid")
	// ErrGateSamplingFailed is returned when covert gate rejection sampling fails unexpectedly.
	ErrGateSamplingFailed = errors.New("xwall xmine: covert gate sampling exhausted")
)

// ClientConfig configures the XMINE client carrier transport.
type ClientConfig struct {
	// ServerAddr is the server endpoint ("host:port" or "host" with DNS SRV
	// _minecraft._tcp.<host> lookup falling back to :25565).
	ServerAddr string
	// ServerAddress optionally overrides the hostname placed in the Minecraft
	// Handshake packet (defaults to the host portion of ServerAddr).
	ServerAddress string
	// ProtocolVersion is the Minecraft Java protocol version (default 777).
	ProtocolVersion int
	// Username is the optional Minecraft player name (3..16 [A-Za-z0-9_]);
	// omitted generates a plausible deterministic player nickname.
	Username string
	// ServerPubKey is the server's 32-byte static X25519 public key used to
	// mask the 8-byte XMINE user lookup tag in Encryption Response Field2[32:40].
	ServerPubKey []byte
	// PSK is the user's 32-byte pre-shared key.
	PSK []byte
	// MaxUploadMbps optionally caps client-to-server upload throughput in Mbps
	// (0 = unlimited). Shared across all links of this ClientTransport.
	MaxUploadMbps float64
	// AllowPrivateTargets permits DNS SRV targets pointing to loopback/private
	// IP addresses (disabled by default to prevent DNS-SRV SSRF).
	AllowPrivateTargets bool
	// BindAddr optionally binds outbound TCP sockets to a local IP address.
	BindAddr string
	// DialBase optionally overrides raw TCP dialing.
	DialBase func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ClientTransport implements carrier.Transport for XMINE.
type ClientTransport struct {
	cfg       ClientConfig
	serverPub [crypto.KeyLen]byte
	psk       [crypto.PSKLen]byte
	gateKey   [32]byte
	xmineUID  [crypto.XMineUserIDLen]byte
	username  string
	uuid      [16]byte
	pacer     *tokenPacer
	nextID    atomic.Uint32
	closed    atomic.Bool
}

var _ carrier.Transport = (*ClientTransport)(nil)

// NewClientTransport validates cfg and builds an XMINE client carrier.Transport.
func NewClientTransport(cfg ClientConfig) (*ClientTransport, error) {
	if strings.TrimSpace(cfg.ServerAddr) == "" {
		return nil, fmt.Errorf("%w: empty server_addr", carrier.ErrPermanent)
	}
	if len(cfg.ServerPubKey) != crypto.KeyLen {
		return nil, fmt.Errorf("%w: server_pub_key len %d, want %d", carrier.ErrPermanent, len(cfg.ServerPubKey), crypto.KeyLen)
	}
	if len(cfg.PSK) != crypto.PSKLen {
		return nil, fmt.Errorf("%w: psk len %d, want %d", carrier.ErrPermanent, len(cfg.PSK), crypto.PSKLen)
	}
	if cfg.ProtocolVersion <= 0 {
		cfg.ProtocolVersion = defaultProtocolVersion
	}
	gateKey, err := crypto.DeriveXMineGateKey(cfg.PSK)
	if err != nil {
		return nil, err
	}
	var serverPub [crypto.KeyLen]byte
	copy(serverPub[:], cfg.ServerPubKey)
	var psk [crypto.PSKLen]byte
	copy(psk[:], cfg.PSK)

	username := strings.TrimSpace(cfg.Username)
	if username == "" {
		username = derivePlausibleUsername(psk[:])
	}
	uuid := deriveClientUUIDv4(psk[:], username)
	xmineUID := crypto.DeriveXMineUserID(psk[:])
	// Drop raw key slice references from the retained config copy so all
	// key material lives solely in the fixed arrays scrubbed by Close().
	cfg.PSK = nil
	cfg.ServerPubKey = nil

	t := &ClientTransport{
		cfg:       cfg,
		serverPub: serverPub,
		psk:       psk,
		gateKey:   gateKey,
		xmineUID:  xmineUID,
		username:  username,
		uuid:      uuid,
		pacer:     newTokenPacer(cfg.MaxUploadMbps),
	}
	t.nextID.Store(1)
	return t, nil
}

// DialLink opens a TCP connection to the XMINE server, performs the vanilla
// Minecraft Handshake -> Login Start -> Encryption Request -> Covert
// Encryption Response -> Server-First CTR Prologue sequence, and returns the
// AES-128-CTR carrier Link.
func (t *ClientTransport) DialLink(ctx context.Context, _ carrier.Direction) (carrier.Link, error) {
	if t.closed.Load() {
		return nil, carrier.ErrTransportClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dialAddr, hsHost, hsPort, err := t.resolveEndpoint(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := t.dialTCP(ctx, dialAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(true)
	}

	preAuthDL := time.Now().Add(clientPreAuthTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(preAuthDL) {
		preAuthDL = dl
	}
	_ = conn.SetDeadline(preAuthDL)

	// 1. Send Handshake (0x00, nextState=2) + Login Start (0x00) in one write.
	var hsPayload []byte
	hsPayload = appendVarInt(hsPayload, int32(t.cfg.ProtocolVersion)) // #nosec G115 -- validated protocol version
	hsPayload = appendMCString(hsPayload, hsHost)
	hsPayload = binary.BigEndian.AppendUint16(hsPayload, hsPort)
	hsPayload = appendVarInt(hsPayload, mcStateLogin)

	var loginPayload []byte
	loginPayload = appendMCString(loginPayload, t.username)
	loginPayload = append(loginPayload, t.uuid[:]...)

	initBuf := make([]byte, 0, len(hsPayload)+len(loginPayload)+16)
	initBuf = append(initBuf, encodeMCPacket(mcPktHandshake, hsPayload)...)
	initBuf = append(initBuf, encodeMCPacket(mcPktLoginStart, loginPayload)...)

	t0 := time.Now()
	if werr := writeFull(conn, initBuf); werr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("xwall xmine: send handshake/login: %w", werr)
	}

	// 2. Read Encryption Request (0x01).
	br := bufio.NewReaderSize(conn, 4096)
	pktID, payload, _, err := readMCPacket(br)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("xwall xmine: read encryption request: %w", err)
	}
	initialRTT := time.Since(t0)
	if pktID == mcPktLoginDisconnect {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: server disconnected during login", carrier.ErrPermanent)
	}
	if pktID == 0x02 || pktID == 0x03 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w: server responded with offline-mode login packet 0x%02x", carrier.ErrPermanent, ErrMalformedPacket, pktID)
	}
	if pktID != mcPktEncryptionRequest {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: unexpected login packet id 0x%02x", ErrMalformedPacket, pktID)
	}

	pr := bytes.NewReader(payload)
	serverID, err := readMCString(pr, 20)
	if err != nil || serverID != "" {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: unexpected server_id %q", ErrMalformedPacket, serverID)
	}
	pubKeyDER, err := readMCByteArray(pr, 512)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: pubkey: %w", ErrInvalidServerKey, err)
	}
	verifyToken, err := readMCByteArray(pr, 64)
	if err != nil || len(verifyToken) != 4 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: invalid verify_token len %d", ErrMalformedPacket, len(verifyToken))
	}
	// Optional trailing ShouldAuthenticate bool (protocol >= 766).
	if pr.Len() == 1 {
		if _, berr := pr.ReadByte(); berr != nil {
			_ = conn.Close()
			return nil, berr
		}
	} else if pr.Len() != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: trailing bytes in encryption request (%d)", ErrMalformedPacket, pr.Len())
	}

	pubAny, err := x509.ParsePKIXPublicKey(pubKeyDER)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrInvalidServerKey, err)
	}
	rsaPub, ok := pubAny.(*rsa.PublicKey)
	if !ok || rsaPub.N == nil || rsaPub.N.BitLen() != 1024 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: want 1024-bit RSA key", ErrInvalidServerKey)
	}
	var modN [128]byte
	rsaPub.N.FillBytes(modN[:])

	// 3. Covert Pre-Auth Gate: rejection-sample 0 < Field1 < N and 0 < Field2 < N.
	field1, field2, err := buildCovertEncryptionResponse(t.serverPub[:], &t.xmineUID, &t.gateKey, modN[:], pubKeyDER, verifyToken)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	var respPayload []byte
	respPayload = appendMCByteArray(respPayload, field1[:])
	respPayload = appendMCByteArray(respPayload, field2[:])
	if werr := writeMCPacket(conn, mcPktEncryptionResponse, respPayload); werr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("xwall xmine: send encryption response: %w", werr)
	}

	// 4. Switch to post-login AES-128-CTR stream obfuscation.
	ctrMat, err := crypto.DeriveXMineCTRMaterial(t.psk[:], verifyToken, field1[:], field2[:32])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	defer clear(ctrMat[:])

	_ = conn.SetDeadline(time.Time{})

	linkID := t.nextID.Add(1)
	if linkID == 0 {
		linkID = t.nextID.Add(1)
	}
	// Client encrypts with c2s (bytes 0..32) and decrypts with s2c (bytes 32..64).
	link, err := newXMineLink(
		linkID,
		conn,
		br,
		ctrMat[0:16], ctrMat[16:32],
		ctrMat[32:48], ctrMat[48:64],
		initialRTT,
		t.pacer,
		true,
	)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 5. Wait for server-first CTR prologue (fail-fast on wrong PSK / deleted user).
	if perr := link.readServerPrologue(ctx); perr != nil {
		_ = link.Close()
		return nil, perr
	}
	return link, nil
}

// Close closes the ClientTransport and scrubs cached key material.
func (t *ClientTransport) Close() error {
	if t.closed.Swap(true) {
		return nil
	}
	clear(t.serverPub[:])
	clear(t.psk[:])
	clear(t.gateKey[:])
	clear(t.xmineUID[:])
	return nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// buildCovertEncryptionResponse produces two 128-byte fields mathematically
// indistinguishable from uniform RSA-1024 ciphertexts (0 < Field1 < N and
// 0 < Field2 < N), embedding tag(32) || maskedUID(8) || randPad(88) in Field2.
func buildCovertEncryptionResponse(
	serverPubKey []byte,
	userID *[crypto.XMineUserIDLen]byte,
	gateKey *[32]byte,
	modN, pubKeyDER, verifyToken []byte,
) (field1, field2 [128]byte, err error) {
	if len(modN) != 128 || modN[0] == 0 {
		return field1, field2, ErrInvalidServerKey
	}

	for i := 0; i < maxGateSampleIters; i++ {
		if _, rerr := rand.Read(field1[:]); rerr != nil {
			return field1, field2, rerr
		}
		// Full 128-byte big-endian unsigned check: 0 < Field1 < N.
		if isAllZero(field1[:]) || bytes.Compare(field1[:], modN) >= 0 {
			continue
		}
		mask, merr := crypto.DeriveXMineUIDMask(serverPubKey, pubKeyDER, verifyToken, field1[:])
		if merr != nil {
			return field1, field2, merr
		}
		var maskedUID [crypto.XMineUserIDLen]byte
		for j := 0; j < crypto.XMineUserIDLen; j++ {
			maskedUID[j] = userID[j] ^ mask[j]
		}
		tag := crypto.ComputeXMineGateTag(gateKey, pubKeyDER, verifyToken, field1[:], maskedUID[:])
		copy(field2[0:32], tag[:])
		copy(field2[32:40], maskedUID[:])
		if _, rerr := rand.Read(field2[40:]); rerr != nil {
			return field1, field2, rerr
		}
		// Full 128-byte big-endian unsigned check: 0 < Field2 < N (allows Field2[0] == modN[0]).
		if isAllZero(field2[:]) || bytes.Compare(field2[:], modN) >= 0 {
			continue
		}
		return field1, field2, nil
	}
	return field1, field2, ErrGateSamplingFailed
}

func (t *ClientTransport) resolveEndpoint(ctx context.Context) (dialAddr, hsHost string, hsPort uint16, err error) {
	raw := strings.TrimSpace(t.cfg.ServerAddr)
	host, portStr, splitErr := net.SplitHostPort(raw)
	if splitErr == nil {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", 0, fmt.Errorf("%w: invalid port in server_addr %q", carrier.ErrPermanent, raw)
		}
		dialAddr = raw
		hsHost = host
		hsPort = uint16(p)
	} else {
		// No explicit port: attempt DNS SRV lookup for _minecraft._tcp.<host>,
		// falling back to host:25565 (matching vanilla Minecraft Java behavior).
		cleanHost := strings.Trim(raw, "[]")
		hsHost = cleanHost
		hsPort = defaultMinecraftPort
		dialAddr = net.JoinHostPort(cleanHost, strconv.Itoa(defaultMinecraftPort))
		if net.ParseIP(cleanHost) == nil {
			srvCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, addrs, srvErr := net.DefaultResolver.LookupSRV(srvCtx, "minecraft", "tcp", cleanHost)
			cancel()
			if srvErr == nil && len(addrs) > 0 && addrs[0].Port > 0 {
				target := strings.TrimSuffix(addrs[0].Target, ".")
				resolvedHost, verr := resolveAndValidateSRVTarget(ctx, target, addrs[0].Port, t.cfg.AllowPrivateTargets)
				if verr != nil {
					return "", "", 0, verr
				}
				dialAddr = net.JoinHostPort(resolvedHost, strconv.Itoa(int(addrs[0].Port)))
				hsPort = addrs[0].Port
			}
		}
	}
	if override := strings.TrimSpace(t.cfg.ServerAddress); override != "" {
		hsHost = override
	}
	return dialAddr, hsHost, hsPort, nil
}

var srvCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

// validateSRVTarget validates a DNS SRV target host and port, rejecting
// malformed hosts, DNS failures, and loopback/private/link-local/CGNAT targets
// unless allowPrivate is true.
func validateSRVTarget(ctx context.Context, target string, port uint16, allowPrivate bool) error {
	_, err := resolveAndValidateSRVTarget(ctx, target, port, allowPrivate)
	return err
}

// resolveAndValidateSRVTarget validates a DNS SRV target and returns the
// already-validated IP literal to dial (eliminating DNS rebinding TOCTOU).
func resolveAndValidateSRVTarget(ctx context.Context, target string, port uint16, allowPrivate bool) (string, error) {
	if target == "" || len(target) > 255 || port == 0 || !utf8.ValidString(target) {
		return "", fmt.Errorf("%w: invalid SRV target %q:%d", carrier.ErrPermanent, target, port)
	}
	for _, r := range target {
		if unicode.IsControl(r) || r == ' ' || r == '/' || r == '\\' {
			return "", fmt.Errorf("%w: invalid SRV target %q", carrier.ErrPermanent, target)
		}
	}
	if allowPrivate {
		return target, nil
	}
	lower := strings.ToLower(target)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", fmt.Errorf("%w: SRV target %q points to localhost", carrier.ErrPermanent, target)
	}
	if ip, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		if isBlockedSRVAddr(ip) {
			return "", fmt.Errorf("%w: SRV target %q points to private/loopback/CGNAT IP", carrier.ErrPermanent, target)
		}
		return ip.Unmap().String(), nil
	}
	resCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(resCtx, "ip", target)
	cancel()
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("%w: SRV target %q failed DNS resolution: %w", carrier.ErrPermanent, target, err)
	}
	for _, ip := range ips {
		if isBlockedSRVAddr(ip) {
			return "", fmt.Errorf("%w: SRV target %q resolves to private/loopback/CGNAT IP", carrier.ErrPermanent, target)
		}
	}
	return ips[0].Unmap().String(), nil
}

func isBlockedSRVAddr(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Is4In6() {
		return true
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || srvCGNATPrefix.Contains(ip)
}

func (t *ClientTransport) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if t.cfg.DialBase != nil {
		return t.cfg.DialBase(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: clientDialTimeout}
	if t.cfg.BindAddr != "" {
		if ip := net.ParseIP(t.cfg.BindAddr); ip != nil {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	return d.DialContext(ctx, "tcp", addr)
}

var (
	nickFirst = []string{
		"Alex", "Ash", "Aero", "Atlas", "Blaze", "Birch", "Cinder", "Cloud",
		"Cobalt", "Copper", "Crest", "Crisp", "Dusk", "Drift", "Echo", "Ember",
		"Fern", "Flint", "Frost", "Gale", "Glint", "Granite", "Grove", "Hazel",
		"Hollow", "Indigo", "Iron", "Ivory", "Jade", "Juniper", "Kestrel", "Lark",
		"Lichen", "Linden", "Lunar", "Maple", "Marsh", "Meadow", "Mist", "Moss",
		"Nether", "North", "Nova", "Onyx", "Opal", "Orchid", "Pebble", "Pine",
		"Pixel", "Quartz", "Quill", "Raven", "Reed", "Ridge", "River", "Rowan",
		"Sable", "Sage", "Shale", "Silver", "Slate", "Snow", "Solar", "Spruce",
		"Star", "Stone", "Storm", "Swift", "Tide", "Timber", "Vale", "Willow",
	}
	nickSecond = []string{
		"Arrow", "Badger", "Bear", "Blade", "Bolt", "Brook", "Builder", "Canyon",
		"Cedar", "Chisel", "Claw", "Comet", "Craft", "Crane", "Crow", "Dagger",
		"Dawn", "Deer", "Delta", "Drake", "Falcon", "Fang", "Feather", "Finch",
		"Flame", "Forge", "Fox", "Golem", "Guard", "Hammer", "Harbor", "Hawk",
		"Hearth", "Heron", "Hound", "Hunter", "Jay", "Keeper", "Knight", "Lantern",
		"Leaf", "Lynx", "Miner", "Moth", "Otter", "Owl", "Path", "Peak",
		"Pick", "Pillar", "Pulse", "Ranger", "Rook", "Runner", "Scout", "Shade",
		"Shield", "Spark", "Spear", "Sprite", "Stag", "Stride", "Thorn", "Torch",
		"Trail", "Viper", "Voxel", "Walker", "Warden", "Wing", "Wolf", "Wren",
	}
	nickShort = []string{
		"max", "leo", "sam", "kai", "dan", "ben", "tom", "eli", "noah", "owen",
		"finn", "milo", "ezra", "nico", "jude", "cole", "luke", "jack", "ryan", "adam",
		"evan", "alex", "zack", "kyle", "jake", "liam", "theo", "hugo", "otto", "ivan",
		"mark", "paul", "erik", "nick", "carl", "seth", "wade", "toby", "drew", "joel",
		"nora", "mila", "aria", "luna", "maya", "emma", "ella", "lily", "zoe", "chloe",
		"ruby", "iris", "jade", "clara", "elena", "anna", "sara", "kate", "vera", "lyra",
	}
	nickSuffixes = []string{
		"mc", "gg", "tv", "hd", "yt", "xp", "pro", "dev", "xd", "play",
		"plays", "craft", "builds", "smp", "pvp", "live", "real", "orig",
	}
)

// derivePlausibleUsername generates a deterministic, realistic Minecraft player
// nickname (3..16 chars, [A-Za-z0-9_]) from a large multi-pattern namespace so
// default configs never emit anomalous names or a small enumerable template.
func derivePlausibleUsername(seed []byte) string {
	var b [16]byte
	kdf := hkdf.New(sha256.New, seed, nil, []byte("xmine-nick-v2"))
	_, _ = io.ReadFull(kdf, b[:])

	pattern := int(b[0]) % 6
	w1 := nickFirst[int(b[1])%len(nickFirst)]
	w2 := nickSecond[int(b[2])%len(nickSecond)]
	sh := nickShort[int(b[3])%len(nickShort)]
	suf := nickSuffixes[int(b[4])%len(nickSuffixes)]
	n2 := int(binary.BigEndian.Uint16(b[5:7])) % 100
	n3 := int(binary.BigEndian.Uint16(b[7:9])) % 1000
	n4 := int(binary.BigEndian.Uint16(b[9:11])) % 10000

	var name string
	switch pattern {
	case 0: // CamelCase + 2 digits (e.g. "SpruceFalcon42")
		name = fmt.Sprintf("%s%s%02d", w1, w2, n2)
	case 1: // snake_case pair (e.g. "flint_warden")
		name = strings.ToLower(w1) + "_" + strings.ToLower(w2)
	case 2: // lowercase name + 3..4 digits (e.g. "milo_4821")
		if b[11]&1 == 0 {
			name = fmt.Sprintf("%s%d", sh, n4)
		} else {
			name = fmt.Sprintf("%s_%d", sh, n3)
		}
	case 3: // name + gaming suffix + optional digits (e.g. "kai_plays87")
		if b[11]&1 == 0 {
			name = fmt.Sprintf("%s_%s", sh, suf)
		} else {
			name = fmt.Sprintf("%s%s%02d", strings.ToLower(w1), suf, n2)
		}
	case 4: // x-prefixed or underscore-framed handle (e.g. "xRaven913")
		if b[11]&1 == 0 {
			name = fmt.Sprintf("x%s%d", w1, n3)
		} else {
			name = fmt.Sprintf("its%s%02d", w2, n2)
		}
	default: // clean two-word CamelCase (e.g. "GraniteOwl")
		name = w1 + w2
	}

	if len(name) > 16 {
		name = name[:16]
	}
	if len(name) < 3 {
		name = fmt.Sprintf("%s%02d", sh, n2)
	}
	return name
}

// deriveClientUUIDv4 derives a deterministic RFC 4122 version-4 UUID (variant 2)
// from (PSK, username) via HKDF-SHA256 so each client presents a stable,
// valid online-mode Mojang-style UUIDv4 on the wire.
func deriveClientUUIDv4(psk []byte, name string) [16]byte {
	var id [16]byte
	kdf := hkdf.New(sha256.New, psk, []byte(name), []byte("xmine-uuid-v4"))
	_, _ = io.ReadFull(kdf, id[:])
	id[6] = (id[6] & 0x0F) | 0x40 // version 4
	id[8] = (id[8] & 0x3F) | 0x80 // RFC 4122 variant 2
	return id
}
