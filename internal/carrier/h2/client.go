package h2

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

const (
	defaultDialTimeout    = 8 * time.Second
	idleH2ConnGracePeriod = 500 * time.Millisecond
	gatePadCookieName     = "_p"
	gatePadMinChars       = 16
	gatePadMaxChars       = 96
	grpcUserAgent         = "grpc-go/1.68.0"
)

var (
	// ErrTransportClosed is returned when DialLink is called on a closed Transport.
	ErrTransportClosed = errors.New("xwall h2: client transport closed")
)

// ClientConfig parameterizes an HTTP/2 + uTLS ClientTransport.
type ClientConfig struct {
	ServerAddr            string
	DownlinkAddr          string
	DownlinkSNI           string
	ServerPubKey          []byte
	PSK                   []byte
	SNI                   string
	Path                  string
	SplitPath             string
	SplitMode             bool
	PacketUpMode          bool
	MaxEachPostBytes      int
	PacketUpConcurrency   int
	Fingerprint           string
	H2Streams             int
	BindAddr              string
	TLSCertSHA256         string
	DownlinkTLSCertSHA256 string
	RootCAs               *x509.CertPool
	InsecureSkipVerify    bool
	PlainHTTP2            bool
	DialTimeout           time.Duration
	MaxBatchBytes         int
	DialBase              func(ctx context.Context, network, addr string) (net.Conn, error)
	onHandshake           func(didResume bool)
	packetUpDebugPostHook func(seq uint64)
}

type pooledH2Conn struct {
	addr       string
	poolKey    string
	profile    string
	cc         *http2.ClientConn //nolint:staticcheck // x/net/http2 needed for uTLS NewClientConn and Ping
	ccMu       sync.Mutex        // serializes CanTakeNewRequest vs SetDoNotReuse (x/net/http2 transport_wrap.go reads doNotReuse unlocked)
	dead       atomic.Bool
	raw        net.Conn
	initialRTT time.Duration
	lastRecvNs atomic.Int64
	active     int
	evicted    bool
	closed     bool
	idleTimer  *time.Timer
}

func (p *pooledH2Conn) canTakeNewRequest() bool {
	if p == nil || p.dead.Load() || p.cc == nil {
		return false
	}
	p.ccMu.Lock()
	ok := !p.dead.Load() && p.cc.CanTakeNewRequest()
	p.ccMu.Unlock()
	return ok
}

func (p *pooledH2Conn) markDoNotReuse() {
	if p == nil {
		return
	}
	p.dead.Store(true)
	if p.cc == nil {
		return
	}
	p.ccMu.Lock()
	p.cc.SetDoNotReuse()
	p.ccMu.Unlock()
}

type errLinkRejected struct {
	status int
}

func (e errLinkRejected) Error() string {
	return fmt.Sprintf("xwall h2: unexpected status %d", e.status)
}

func (e errLinkRejected) Unwrap() error {
	if e.status >= 400 && e.status < 500 && e.status != http.StatusRequestTimeout && e.status != http.StatusTooManyRequests {
		return carrier.ErrAuthRejected
	}
	return nil
}

// ClientTransport implements carrier.Transport over real uTLS + HTTP/2.
type ClientTransport struct {
	cfg                ClientConfig
	serverPub          [crypto.KeyLen]byte
	psk                [crypto.PSKLen]byte
	h2Trans            *http2.Transport //nolint:staticcheck // x/net/http2 needed for uTLS NewClientConn
	localIP            net.IP
	effectiveHelloID   utls.ClientHelloID
	effectiveProfile   string
	hasCertPin         bool
	certPin            [sha256.Size]byte
	downlinkSNI        string
	hasDownlinkCertPin bool
	downlinkCertPin    [sha256.Size]byte

	mu        sync.Mutex
	tlsCaches map[string]utls.ClientSessionCache
	pool      map[string][]*pooledH2Conn
	closed    bool
	nextID    atomic.Uint32
}

// NewClientTransport constructs a ready HTTP/2 + uTLS client carrier transport.
func NewClientTransport(cfg ClientConfig) (*ClientTransport, error) {
	if cfg.ServerAddr == "" {
		return nil, errors.New("xwall h2: ServerAddr is required")
	}
	if cfg.Path == "" {
		return nil, errors.New("xwall h2: Path is required")
	}
	if cfg.SplitPath == "" {
		cfg.SplitPath = cfg.Path
	}
	if cfg.H2Streams <= 0 {
		cfg.H2Streams = 1
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.MaxBatchBytes <= 0 {
		cfg.MaxBatchBytes = crypto.DefaultMaxBatchBytes
	}
	if cfg.MaxBatchBytes > maxCarrierMessageBytes {
		return nil, fmt.Errorf("xwall h2: MaxBatchBytes %d exceeds maximum framed message size %d", cfg.MaxBatchBytes, maxCarrierMessageBytes)
	}
	if cfg.MaxEachPostBytes <= 0 {
		cfg.MaxEachPostBytes = DefaultMaxEachPostBytes
	}
	if cfg.MaxEachPostBytes < MinMaxEachPostBytes || cfg.MaxEachPostBytes > MaxMaxEachPostBytes {
		return nil, fmt.Errorf("xwall h2: MaxEachPostBytes %d out of range [%d, %d]", cfg.MaxEachPostBytes, MinMaxEachPostBytes, MaxMaxEachPostBytes)
	}
	if cfg.PacketUpConcurrency <= 0 {
		cfg.PacketUpConcurrency = DefaultPacketUpConcurrency
	}
	if cfg.PacketUpConcurrency > MaxPacketUpConcurrency {
		return nil, fmt.Errorf("xwall h2: PacketUpConcurrency %d out of range [1, %d]", cfg.PacketUpConcurrency, MaxPacketUpConcurrency)
	}

	var localIP net.IP
	if cfg.BindAddr != "" {
		localIP = net.ParseIP(cfg.BindAddr)
		if localIP == nil {
			return nil, fmt.Errorf("xwall h2: invalid bind_addr %q", cfg.BindAddr)
		}
	}
	if len(cfg.ServerPubKey) != crypto.KeyLen {
		return nil, fmt.Errorf("xwall h2: ServerPubKey len %d, want %d", len(cfg.ServerPubKey), crypto.KeyLen)
	}
	if len(cfg.PSK) != crypto.PSKLen {
		return nil, fmt.Errorf("xwall h2: PSK len %d, want %d", len(cfg.PSK), crypto.PSKLen)
	}
	var hasCertPin bool
	var certPin [sha256.Size]byte
	if pinHex := strings.TrimSpace(cfg.TLSCertSHA256); pinHex != "" {
		decoded, herr := hex.DecodeString(pinHex)
		if herr != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("xwall h2: invalid tls_cert_sha256 (want 64 hex chars)")
		}
		copy(certPin[:], decoded)
		hasCertPin = true
	}
	downlinkSNI := strings.TrimSpace(cfg.DownlinkSNI)
	if downlinkSNI == "" {
		downlinkSNI = cfg.SNI
	}
	hasDownlinkCertPin := hasCertPin
	downlinkCertPin := certPin
	if dlPinHex := strings.TrimSpace(cfg.DownlinkTLSCertSHA256); dlPinHex != "" {
		decoded, herr := hex.DecodeString(dlPinHex)
		if herr != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("xwall h2: invalid downlink_tls_cert_sha256 (want 64 hex chars)")
		}
		copy(downlinkCertPin[:], decoded)
		hasDownlinkCertPin = true
	}

	helloID, profile := resolveFingerprint(cfg.Fingerprint)
	tr := &ClientTransport{
		cfg:                cfg,
		localIP:            localIP,
		effectiveHelloID:   helloID,
		effectiveProfile:   profile,
		hasCertPin:         hasCertPin,
		certPin:            certPin,
		downlinkSNI:        downlinkSNI,
		hasDownlinkCertPin: hasDownlinkCertPin,
		downlinkCertPin:    downlinkCertPin,
		tlsCaches:          make(map[string]utls.ClientSessionCache),
		pool:               make(map[string][]*pooledH2Conn),
		h2Trans: &http2.Transport{ //nolint:staticcheck // x/net/http2 needed for uTLS NewClientConn and Ping
			AllowHTTP:                  cfg.PlainHTTP2,         //nolint:staticcheck // x/net/http2 Transport option
			PingTimeout:                5 * time.Second,        //nolint:staticcheck // x/net/http2 Transport option
			MaxReadFrameSize:           maxCarrierMessageBytes, //nolint:staticcheck // match server MaxReadFrameSize
			StrictMaxConcurrentStreams: true,                   //nolint:staticcheck // respect server MAX_CONCURRENT_STREAMS
			DisableCompression:         true,                   //nolint:staticcheck // prevent Accept-Encoding: gzip on split GET
		},
	}
	copy(tr.serverPub[:], cfg.ServerPubKey)
	copy(tr.psk[:], cfg.PSK)
	return tr, nil
}

// DialLink establishes one logical HTTP/2 carrier Link (stream or split mode),
// reusing an active underlying HTTP/2 connection when H2Streams > 1.
func (t *ClientTransport) DialLink(ctx context.Context, role carrier.Direction) (carrier.Link, error) {
	linkID := t.nextID.Add(1)
	if linkID == 0 {
		linkID = t.nextID.Add(1)
	}

	if !t.cfg.SplitMode && !t.cfg.PacketUpMode {
		pconn, err := t.acquireConn(ctx, t.cfg.ServerAddr, t.cfg.SNI, t.hasCertPin, t.certPin, 1)
		if err != nil {
			return nil, err
		}
		return newClientStreamLink(t, pconn, linkID, role), nil
	}

	downAddr := t.cfg.ServerAddr
	if t.cfg.DownlinkAddr != "" {
		downAddr = t.cfg.DownlinkAddr
	}
	sameConn := downAddr == t.cfg.ServerAddr &&
		t.downlinkSNI == t.cfg.SNI &&
		t.hasDownlinkCertPin == t.hasCertPin &&
		t.downlinkCertPin == t.certPin
	if sameConn {
		slots := 1
		if t.cfg.H2Streams > 1 {
			slots = 2
		}
		pconn, err := t.acquireConn(ctx, t.cfg.ServerAddr, t.cfg.SNI, t.hasCertPin, t.certPin, slots)
		if err != nil {
			return nil, err
		}
		var lnk carrier.Link
		if t.cfg.PacketUpMode {
			lnk, err = newClientPacketUpLink(t, pconn, pconn, true, slots, linkID, role)
		} else {
			lnk, err = newClientSplitLink(t, pconn, pconn, true, slots, linkID, role)
		}
		if err != nil {
			t.releaseConn(pconn, slots, false)
			return nil, err
		}
		return lnk, nil
	}
	downConn, err := t.acquireConn(ctx, downAddr, t.downlinkSNI, t.hasDownlinkCertPin, t.downlinkCertPin, 1)
	if err != nil {
		return nil, err
	}
	upConn, err := t.acquireConn(ctx, t.cfg.ServerAddr, t.cfg.SNI, t.hasCertPin, t.certPin, 1)
	if err != nil {
		t.releaseConn(downConn, 1, false)
		return nil, err
	}
	var lnk carrier.Link
	if t.cfg.PacketUpMode {
		lnk, err = newClientPacketUpLink(t, upConn, downConn, false, 1, linkID, role)
	} else {
		lnk, err = newClientSplitLink(t, upConn, downConn, false, 1, linkID, role)
	}
	if err != nil {
		t.releaseConn(upConn, 1, false)
		t.releaseConn(downConn, 1, false)
		return nil, err
	}
	return lnk, nil
}

func (t *ClientTransport) copyPSK() ([crypto.PSKLen]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return [crypto.PSKLen]byte{}, false
	}
	return t.psk, true
}

// Close closes all active and idle HTTP/2 carrier connections immediately.
func (t *ClientTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	var toClose []*pooledH2Conn
	for addr, list := range t.pool {
		for _, c := range list {
			if c.idleTimer != nil {
				c.idleTimer.Stop()
				c.idleTimer = nil
			}
			c.closed = true
			toClose = append(toClose, c)
		}
		delete(t.pool, addr)
	}
	clear(t.psk[:])
	t.mu.Unlock()

	for _, c := range toClose {
		_ = c.cc.Close()
		_ = c.raw.Close()
	}
	return nil
}

func (t *ClientTransport) acquireConn(ctx context.Context, addr, sni string, hasPin bool, pin [sha256.Size]byte, slots int) (*pooledH2Conn, error) {
	if slots <= 0 {
		slots = 1
	}
	poolKey := addr + "|" + sni + "|0"
	if hasPin {
		poolKey = addr + "|" + sni + "|1|" + hex.EncodeToString(pin[:])
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, ErrTransportClosed
	}
	list := t.pool[poolKey]
	var alive []*pooledH2Conn
	var picked *pooledH2Conn
	for _, c := range list {
		if c.closed {
			continue
		}
		if !c.canTakeNewRequest() && c.active == 0 {
			c.closed = true
			_ = c.cc.Close()
			_ = c.raw.Close()
			continue
		}
		alive = append(alive, c)
		if picked == nil && c.active+slots <= t.cfg.H2Streams && c.canTakeNewRequest() {
			if c.idleTimer != nil {
				c.idleTimer.Stop()
				c.idleTimer = nil
			}
			c.active += slots
			picked = c
		}
	}
	if len(alive) == 0 {
		delete(t.pool, poolKey)
	} else {
		t.pool[poolKey] = alive
	}
	t.mu.Unlock()
	if picked != nil {
		return picked, nil
	}

	cc, raw, rtt, profile, err := t.dialH2(ctx, addr, sni, hasPin, pin)
	if err != nil {
		return nil, err
	}
	p := &pooledH2Conn{
		addr:       addr,
		poolKey:    poolKey,
		profile:    profile,
		cc:         cc,
		raw:        raw,
		initialRTT: rtt,
		active:     slots,
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = cc.Close()
		_ = raw.Close()
		return nil, ErrTransportClosed
	}
	t.pool[poolKey] = append(t.pool[poolKey], p)
	t.mu.Unlock()
	return p, nil
}

func (t *ClientTransport) forceCloseConn(p *pooledH2Conn) {
	if p == nil {
		return
	}
	var closeNow *pooledH2Conn
	t.mu.Lock()
	if !p.evicted {
		p.evicted = true
		t.removeConnLocked(p)
	}
	p.markDoNotReuse()
	if !p.closed {
		p.closed = true
		if p.idleTimer != nil {
			p.idleTimer.Stop()
			p.idleTimer = nil
		}
		closeNow = p
	}
	t.mu.Unlock()

	if closeNow != nil {
		if closeNow.cc != nil {
			_ = closeNow.cc.Close()
		}
		if closeNow.raw != nil {
			_ = closeNow.raw.Close()
		}
	}
}

func (t *ClientTransport) releaseConn(p *pooledH2Conn, slots int, broken bool) {
	if p == nil {
		return
	}
	if slots <= 0 {
		slots = 1
	}
	var closeNow *pooledH2Conn
	t.mu.Lock()
	p.active -= slots
	if p.active < 0 {
		p.active = 0
	}
	if broken || p.evicted || t.closed {
		if broken && !p.evicted {
			p.evicted = true
			t.removeConnLocked(p)
		}
		if (t.closed || p.active == 0 || !p.canTakeNewRequest()) && !p.closed {
			p.closed = true
			if p.idleTimer != nil {
				p.idleTimer.Stop()
				p.idleTimer = nil
			}
			t.removeConnLocked(p)
			closeNow = p
		}
	} else if p.active == 0 && !p.closed && p.idleTimer == nil {
		p.idleTimer = time.AfterFunc(idleH2ConnGracePeriod, func() {
			t.evictIdle(p)
		})
	}
	t.mu.Unlock()

	if closeNow != nil {
		if closeNow.cc != nil {
			_ = closeNow.cc.Close()
		}
		if closeNow.raw != nil {
			_ = closeNow.raw.Close()
		}
	}
}

func (t *ClientTransport) evictIdle(p *pooledH2Conn) {
	t.mu.Lock()
	if p.closed || p.active > 0 {
		t.mu.Unlock()
		return
	}
	p.closed = true
	p.idleTimer = nil
	t.removeConnLocked(p)
	t.mu.Unlock()

	if p.cc != nil {
		_ = p.cc.Close()
	}
	if p.raw != nil {
		_ = p.raw.Close()
	}
}

func (t *ClientTransport) removeConnLocked(p *pooledH2Conn) {
	list := t.pool[p.poolKey]
	for i, c := range list {
		if c == p {
			last := len(list) - 1
			list[i] = list[last]
			list[last] = nil
			list = list[:last]
			break
		}
	}
	if len(list) == 0 {
		delete(t.pool, p.poolKey)
	} else {
		t.pool[p.poolKey] = list
	}
}

func (t *ClientTransport) getTLSCache(addr, sni, profile string) utls.ClientSessionCache {
	key := addr + "|" + sni + "|" + profile
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.tlsCaches[key]
	if c == nil {
		c = utls.NewLRUClientSessionCache(64)
		t.tlsCaches[key] = c
	}
	return c
}

func (t *ClientTransport) dialH2(ctx context.Context, addr, sni string, hasPin bool, pin [sha256.Size]byte) (*http2.ClientConn, net.Conn, time.Duration, string, error) { //nolint:staticcheck // x/net/http2 ClientConn
	dialCtx, cancel := context.WithTimeout(ctx, t.cfg.DialTimeout)
	defer cancel()

	var rawConn net.Conn
	var err error
	tcpStart := time.Now()
	if t.cfg.DialBase != nil {
		rawConn, err = t.cfg.DialBase(dialCtx, "tcp", addr)
	} else {
		var localAddr net.Addr
		if t.localIP != nil {
			localAddr = &net.TCPAddr{IP: t.localIP}
		}
		d := &net.Dialer{Timeout: t.cfg.DialTimeout, LocalAddr: localAddr}
		d.SetMultipathTCP(false)
		rawConn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("dial tcp %s: %w", addr, err)
	}
	if oerr := applyCarrierSocketOptions(rawConn); oerr != nil {
		_ = rawConn.Close()
		return nil, nil, 0, "", oerr
	}

	helloID, profile := t.effectiveHelloID, t.effectiveProfile
	if t.cfg.PlainHTTP2 {
		rtt := time.Since(tcpStart)
		if rtt <= 0 {
			rtt = time.Microsecond
		}
		cc, cerr := t.h2Trans.NewClientConn(rawConn) //nolint:staticcheck // x/net/http2 NewClientConn
		if cerr != nil {
			_ = rawConn.Close()
			return nil, nil, 0, "", fmt.Errorf("new h2c conn: %w", cerr)
		}
		return cc, rawConn, rtt, profile, nil
	}

	tlsCfg := &utls.Config{
		ServerName:                         sni,
		NextProtos:                         []string{"h2", "http/1.1"},
		MinVersion:                         utls.VersionTLS13,
		RootCAs:                            t.cfg.RootCAs,
		InsecureSkipVerify:                 t.cfg.InsecureSkipVerify || hasPin, // #nosec G402 -- default false; operator override or explicit cert pin below
		ClientSessionCache:                 t.getTLSCache(addr, sni, profile),
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
	if hasPin {
		expectedPin := pin
		tlsCfg.VerifyConnection = func(cs utls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: xwall h2: tls_cert_sha256 verification failed: no peer certificates", carrier.ErrPermanent)
			}
			leafSum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			spkiSum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(leafSum[:], expectedPin[:]) == 1 ||
				subtle.ConstantTimeCompare(spkiSum[:], expectedPin[:]) == 1 {
				return nil
			}
			return fmt.Errorf("%w: xwall h2: tls_cert_sha256 pin mismatch", carrier.ErrPermanent)
		}
	}
	uconn := buildUTLSConn(rawConn, tlsCfg, helloID)
	hsStart := time.Now()
	if herr := uconn.HandshakeContext(dialCtx); herr != nil {
		_ = rawConn.Close()
		return nil, nil, 0, "", fmt.Errorf("utls handshake %s: %w", sni, herr)
	}
	state := uconn.ConnectionState()
	if state.Version != utls.VersionTLS13 {
		_ = uconn.Close()
		return nil, nil, 0, "", fmt.Errorf("%w: tls server negotiated version 0x%04x, want TLS 1.3", carrier.ErrPermanent, state.Version)
	}
	rtt := time.Since(hsStart)
	if rtt <= 0 {
		rtt = time.Microsecond
	}
	if t.cfg.onHandshake != nil {
		t.cfg.onHandshake(uconn.ConnectionState().DidResume)
	}
	if proto := uconn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		_ = uconn.Close()
		return nil, nil, 0, "", fmt.Errorf("%w: tls server negotiated %q, want h2", carrier.ErrPermanent, proto)
	}

	cc, cerr := t.h2Trans.NewClientConn(uconn) //nolint:staticcheck // x/net/http2 NewClientConn
	if cerr != nil {
		_ = uconn.Close()
		return nil, nil, 0, "", fmt.Errorf("new h2 conn: %w", cerr)
	}
	return cc, uconn, rtt, profile, nil
}

func resolveFingerprint(fp string) (utls.ClientHelloID, string) {
	switch fp {
	case "firefox":
		return utls.HelloFirefox_Auto, "firefox"
	case "safari":
		return utls.HelloSafari_Auto, "safari"
	case "randomized":
		type profileChoice struct {
			id   utls.ClientHelloID
			name string
		}
		profiles := []profileChoice{
			{utls.HelloChrome_Auto, "chrome"},
			{utls.HelloFirefox_Auto, "firefox"},
			{utls.HelloSafari_Auto, "safari"},
		}
		var b [1]byte
		_, _ = rand.Read(b[:])
		choice := profiles[int(b[0])%len(profiles)]
		return choice.id, choice.name
	default:
		return utls.HelloChrome_Auto, "chrome"
	}
}

// buildUTLSConn constructs a uTLS client connection. If the base browser preset
// already includes psk_key_exchange_modes (0x002d) (Chrome, Safari) and there
// is no cached ticket, the native uTLS preset is used untouched. If the base
// preset omits 0x002d (e.g. HelloFirefox_148), 0x002d is inserted strictly
// before FakeRecordSizeLimitExtension (0x001c) / ECH (0xfe0d) even on cold
// handshakes so the server issues a TLS 1.3 NewSessionTicket. When a cached
// ticket exists, pre_shared_key (0x0029) is appended last per RFC 8446.
func buildUTLSConn(raw net.Conn, tlsCfg *utls.Config, helloID utls.ClientHelloID) *utls.UConn {
	hasTicket := false
	if tlsCfg.ClientSessionCache != nil && tlsCfg.ServerName != "" {
		_, hasTicket = tlsCfg.ClientSessionCache.Get(tlsCfg.ServerName)
	}
	if spec, err := utls.UTLSIdToSpec(helloID); err == nil {
		hasPSK := false
		hasPSKModes := false
		for _, ext := range spec.Extensions {
			if _, isPSK := ext.(utls.PreSharedKeyExtension); isPSK {
				hasPSK = true
			}
			if _, isModes := ext.(*utls.PSKKeyExchangeModesExtension); isModes {
				hasPSKModes = true
			}
		}
		modified := false
		if !hasPSKModes {
			insertIdx := findPSKModesInsertIndex(spec.Extensions)
			modeExt := &utls.PSKKeyExchangeModesExtension{
				Modes: []uint8{utls.PskModeDHE},
			}
			spec.Extensions = append(spec.Extensions, nil)
			copy(spec.Extensions[insertIdx+1:], spec.Extensions[insertIdx:])
			spec.Extensions[insertIdx] = modeExt
			modified = true
		}
		if hasTicket && !hasPSK {
			spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})
			modified = true
		}
		if modified {
			uc := utls.UClient(raw, tlsCfg, utls.HelloCustom)
			if aerr := uc.ApplyPreset(&spec); aerr == nil {
				return uc
			}
		}
	}
	return utls.UClient(raw, tlsCfg, helloID)
}

func findPSKModesInsertIndex(exts []utls.TLSExtension) int {
	for i, ext := range exts {
		if _, ok := ext.(*utls.FakeRecordSizeLimitExtension); ok {
			return i
		}
	}
	for i, ext := range exts {
		switch ext.(type) {
		case *utls.SupportedVersionsExtension, *utls.KeyShareExtension, *utls.GREASEEncryptedClientHelloExtension:
			return i
		}
	}
	return len(exts)
}

type respOrErr struct {
	resp *http.Response
	err  error
}

const h2PipeCap = 128 << 10

// h2Pipe is a bounded 128 KiB ring-buffered pipe shared between SendBatch
// callers and HTTP/2 client request-body readers. Buffering decouples
// per-16KiB envelope writes from synchronous HTTP/2 window ACKs while balancing
// upload throughput with low interactive latency in split mode.
type h2Pipe struct {
	mu       sync.Mutex
	notEmpty *sync.Cond
	notFull  *sync.Cond

	buf     [h2PipeCap]byte
	r       int
	w       int
	n       int
	closedR bool
	closedW bool
}

func newH2Pipe() *h2Pipe {
	p := &h2Pipe{}
	p.notEmpty = sync.NewCond(&p.mu)
	p.notFull = sync.NewCond(&p.mu)
	return p
}

func (p *h2Pipe) broadcastAll() {
	p.mu.Lock()
	p.notEmpty.Broadcast()
	p.notFull.Broadcast()
	p.mu.Unlock()
}

func (p *h2Pipe) writeBytesLocked(src []byte) {
	if len(src) == 0 {
		return
	}
	first := h2PipeCap - p.w
	if first > len(src) {
		first = len(src)
	}
	copy(p.buf[p.w:p.w+first], src[:first])
	p.w = (p.w + first) % h2PipeCap
	if rem := len(src) - first; rem > 0 {
		copy(p.buf[0:rem], src[first:])
		p.w = rem
	}
	p.n += len(src)
}

func (p *h2Pipe) WriteMessage(ctx context.Context, grpcPrefix bool, payload []byte) error {
	if len(payload) > maxCarrierMessageBytes {
		return ErrMessageTooLarge
	}
	var hdr [5]byte
	hdrLen := 4
	if grpcPrefix {
		hdr[0] = 0x00
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload))) // #nosec G115 -- len(payload) <= maxCarrierMessageBytes
		hdrLen = 5
	} else {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(payload))) // #nosec G115 -- len(payload) <= maxCarrierMessageBytes
	}
	totalLen := hdrLen + len(payload)
	if totalLen > h2PipeCap {
		return ErrMessageTooLarge
	}

	var stop func() bool
	defer func() {
		if stop != nil {
			stop()
		}
	}()

	p.mu.Lock()
	for !p.closedW && !p.closedR && h2PipeCap-p.n < totalLen {
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return err
		}
		if stop == nil && ctx.Done() != nil {
			stop = context.AfterFunc(ctx, p.broadcastAll)
		}
		p.notFull.Wait()
	}
	if p.closedW || p.closedR {
		p.mu.Unlock()
		return io.ErrClosedPipe
	}
	p.writeBytesLocked(hdr[:hdrLen])
	p.writeBytesLocked(payload)
	p.notEmpty.Signal()
	p.mu.Unlock()
	return nil
}

func (p *h2Pipe) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	p.mu.Lock()
	for p.n == 0 && !p.closedW && !p.closedR {
		p.notEmpty.Wait()
	}
	if p.closedR {
		p.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if p.n == 0 && p.closedW {
		p.mu.Unlock()
		return 0, io.EOF
	}
	toRead := p.n
	if toRead > len(dst) {
		toRead = len(dst)
	}
	first := h2PipeCap - p.r
	if first > toRead {
		first = toRead
	}
	copy(dst[:first], p.buf[p.r:p.r+first])
	p.r = (p.r + first) % h2PipeCap
	if rem := toRead - first; rem > 0 {
		copy(dst[first:toRead], p.buf[0:rem])
		p.r = rem
	}
	p.n -= toRead
	p.notFull.Signal()
	p.mu.Unlock()
	return toRead, nil
}

// CloseWrite marks the write side closed and performs a best-effort 30ms drain
// so an encrypted close_notify has a chance to flush before teardown; stream
// correctness is guaranteed at the mux layer, not by this timeout.
func (p *h2Pipe) CloseWrite() error {
	p.mu.Lock()
	if p.closedW {
		p.mu.Unlock()
		return nil
	}
	p.closedW = true
	p.notEmpty.Broadcast()
	p.notFull.Broadcast()
	if p.n == 0 || p.closedR {
		p.mu.Unlock()
		return nil
	}
	deadline := time.Now().Add(30 * time.Millisecond)
	timer := time.AfterFunc(30*time.Millisecond, p.broadcastAll)
	for p.n > 0 && !p.closedR && time.Now().Before(deadline) {
		p.notFull.Wait()
	}
	p.mu.Unlock()
	timer.Stop()
	return nil
}

func (p *h2Pipe) Close() error {
	p.mu.Lock()
	p.closedR = true
	p.closedW = true
	p.notEmpty.Broadcast()
	p.notFull.Broadcast()
	p.mu.Unlock()
	return nil
}

type clientStreamLink struct {
	id   uint32
	caps carrier.Capabilities
	tr   *ClientTransport
	conn *pooledH2Conn

	scheme     string
	pipe       *h2Pipe
	linkCtx    context.Context
	linkCancel context.CancelFunc

	startOnce sync.Once
	respCh    chan respOrErr
	respBody  io.ReadCloser
	respErr   error

	wmu       sync.Mutex
	rmu       sync.Mutex
	bodyMu    sync.Mutex
	readEpoch atomic.Uint64

	closed     atomic.Bool
	broken     atomic.Bool
	recvActive atomic.Bool
	eofOnce    sync.Once
	eofCh      chan struct{}
	closeOnce  sync.Once
	doneCh     chan struct{}
}

func newClientStreamLink(tr *ClientTransport, conn *pooledH2Conn, id uint32, role carrier.Direction) *clientStreamLink {
	scheme := "https"
	if tr.cfg.PlainHTTP2 {
		scheme = "http"
	}
	linkCtx, linkCancel := context.WithCancel(context.Background())
	return &clientStreamLink{
		id: id,
		caps: carrier.Capabilities{
			Direction:       role,
			MaxBatchBytes:   tr.cfg.MaxBatchBytes,
			NativeKeepalive: true,
		},
		tr:         tr,
		conn:       conn,
		scheme:     scheme,
		pipe:       newH2Pipe(),
		linkCtx:    linkCtx,
		linkCancel: linkCancel,
		respCh:     make(chan respOrErr, 1),
		eofCh:      make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
}

func (l *clientStreamLink) ID() uint32                         { return l.id }
func (l *clientStreamLink) Capabilities() carrier.Capabilities { return l.caps }
func (l *clientStreamLink) InitialRTT() time.Duration          { return l.conn.initialRTT }
func (l *clientStreamLink) MarkBroken() {
	l.broken.Store(true)
	l.tr.forceCloseConn(l.conn)
}

func (l *clientStreamLink) Ping(ctx context.Context) error {
	startRecv := l.conn.lastRecvNs.Load()
	err := l.conn.cc.Ping(ctx)
	if err != nil && errors.Is(err, context.DeadlineExceeded) && l.conn.lastRecvNs.Load() > startRecv {
		return nil
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		l.broken.Store(true)
		l.tr.forceCloseConn(l.conn)
	}
	return err
}

func (l *clientStreamLink) ensureStarted() {
	l.startOnce.Do(func() {
		psk, ok := l.tr.copyPSK()
		defer clear(psk[:])
		if !ok {
			_ = l.pipe.Close()
			l.respCh <- respOrErr{err: ErrTransportClosed}
			return
		}
		gateTok, _, err := crypto.BuildHeaderGate(l.tr.serverPub[:], psk[:], l.tr.cfg.Path, time.Now())
		if err != nil {
			_ = l.pipe.Close()
			l.respCh <- respOrErr{err: err}
			return
		}
		req, err := http.NewRequestWithContext(l.linkCtx, http.MethodPost, l.scheme+"://"+l.tr.cfg.SNI+l.tr.cfg.Path, l.pipe)
		if err != nil {
			_ = l.pipe.Close()
			l.respCh <- respOrErr{err: err}
			return
		}
		req.Header.Set("Cookie", buildGateCookieHeader(gateTok))
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
		req.Header.Set("User-Agent", grpcUserAgent)
		go func() {
			resp, rerr := l.conn.cc.RoundTrip(req) //nolint:bodyclose // closed in RoundTrip closed check, RecvBatch error path, or Close; #nosec G704 -- configured operator endpoint
			if rerr != nil {
				l.respCh <- respOrErr{err: rerr}
				return
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				l.respCh <- respOrErr{err: errLinkRejected{status: resp.StatusCode}}
				return
			}
			l.bodyMu.Lock()
			if l.closed.Load() {
				l.bodyMu.Unlock()
				_ = resp.Body.Close()
				l.respCh <- respOrErr{err: carrier.ErrLinkClosed}
				return
			}
			l.respBody = resp.Body
			l.bodyMu.Unlock()
			l.respCh <- respOrErr{resp: resp}
		}()
	})
}

func (l *clientStreamLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if maxBatch := l.caps.MaxBatchBytes; maxBatch > 0 && len(payload) > maxBatch {
		return carrier.ErrBatchTooLarge
	}
	l.ensureStarted()

	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if err := l.pipe.WriteMessage(ctx, true, payload); err != nil {
		if shouldMarkConnBroken(err, l.conn) {
			l.broken.Store(true)
		}
		return err
	}
	return nil
}

func (l *clientStreamLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}

	l.rmu.Lock()
	defer l.rmu.Unlock()
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}
	l.bodyMu.Lock()
	rb := l.respBody
	stickyErr := l.respErr
	l.bodyMu.Unlock()
	if rb == nil && stickyErr != nil {
		return 0, stickyErr
	}
	if rb == nil {
		select {
		case res := <-l.respCh:
			if res.err != nil {
				if shouldMarkConnBroken(res.err, l.conn) {
					l.broken.Store(true)
				}
				l.bodyMu.Lock()
				if l.respErr == nil {
					l.respErr = res.err
				}
				stickyErr = l.respErr
				l.bodyMu.Unlock()
				return 0, stickyErr
			}
			rb = res.resp.Body
		case <-ctx.Done():
			_ = l.Close()
			return 0, ctx.Err()
		case <-l.doneCh:
			return 0, carrier.ErrLinkClosed
		}
	}

	var stop func() bool
	if ctx.Done() != nil {
		ep := l.readEpoch.Add(1)
		stop = context.AfterFunc(ctx, func() {
			if l.readEpoch.Load() == ep {
				_ = l.Close()
			}
		})
	}

	l.recvActive.Store(true)
	n, err := readMessage(rb, true, dst)
	l.recvActive.Store(false)
	if err != nil {
		l.eofOnce.Do(func() { close(l.eofCh) })
	}
	if stop != nil {
		l.readEpoch.Add(1)
		stop()
	}
	if err != nil {
		if shouldMarkConnBroken(err, l.conn) {
			l.broken.Store(true)
		}
		return 0, err
	}
	l.conn.lastRecvNs.Store(time.Now().UnixNano())
	return n, nil
}

func (l *clientStreamLink) Close() error {
	l.closeOnce.Do(func() {
		l.bodyMu.Lock()
		l.closed.Store(true)
		rb := l.respBody
		l.respBody = nil
		l.bodyMu.Unlock()
		close(l.doneCh)
		if !l.broken.Load() {
			_ = l.pipe.CloseWrite()
			if rb != nil && l.recvActive.Load() {
				timer := time.NewTimer(150 * time.Millisecond)
				select {
				case <-l.eofCh:
				case <-timer.C:
				}
				timer.Stop()
			}
		}
		l.linkCancel()
		_ = l.pipe.Close()
		if rb != nil {
			_ = rb.Close()
		}
		l.tr.releaseConn(l.conn, 1, l.broken.Load())
	})
	return nil
}

type clientSplitLink struct {
	id         uint32
	caps       carrier.Capabilities
	tr         *ClientTransport
	upConn     *pooledH2Conn
	dnConn     *pooledH2Conn
	sameConn   bool
	slots      int
	pairID     [crypto.GatePairIDLen]byte
	scheme     string
	linkCtx    context.Context
	linkCancel context.CancelFunc

	pipe *h2Pipe

	startGet  sync.Once
	startPost sync.Once

	getRespCh  chan respOrErr
	getBody    io.ReadCloser
	getRespErr error

	wmu       sync.Mutex
	rmu       sync.Mutex
	bodyMu    sync.Mutex
	readEpoch atomic.Uint64

	closed     atomic.Bool
	brokenUp   atomic.Bool
	brokenDn   atomic.Bool
	recvActive atomic.Bool
	eofOnce    sync.Once
	eofCh      chan struct{}
	closeOnce  sync.Once
	doneCh     chan struct{}
}

func newClientSplitLink(tr *ClientTransport, upConn, dnConn *pooledH2Conn, sameConn bool, slots int, id uint32, role carrier.Direction) (*clientSplitLink, error) {
	var pairID [crypto.GatePairIDLen]byte
	if _, err := rand.Read(pairID[:]); err != nil {
		return nil, err
	}
	scheme := "https"
	if tr.cfg.PlainHTTP2 {
		scheme = "http"
	}
	linkCtx, linkCancel := context.WithCancel(context.Background())
	return &clientSplitLink{
		id: id,
		caps: carrier.Capabilities{
			Direction:       role,
			MaxBatchBytes:   tr.cfg.MaxBatchBytes,
			NativeKeepalive: true,
		},
		tr:         tr,
		upConn:     upConn,
		dnConn:     dnConn,
		sameConn:   sameConn,
		slots:      slots,
		pairID:     pairID,
		scheme:     scheme,
		linkCtx:    linkCtx,
		linkCancel: linkCancel,
		pipe:       newH2Pipe(),
		getRespCh:  make(chan respOrErr, 1),
		eofCh:      make(chan struct{}),
		doneCh:     make(chan struct{}),
	}, nil
}

func (l *clientSplitLink) ID() uint32                         { return l.id }
func (l *clientSplitLink) Capabilities() carrier.Capabilities { return l.caps }
func (l *clientSplitLink) InitialRTT() time.Duration          { return l.dnConn.initialRTT }
func (l *clientSplitLink) MarkBroken() {
	if l.caps.Direction == carrier.DirectionDownlinkOnly {
		l.brokenDn.Store(true)
		l.tr.forceCloseConn(l.dnConn)
		return
	}
	l.brokenUp.Store(true)
	l.tr.forceCloseConn(l.upConn)
	if !l.sameConn && l.dnConn != nil {
		l.brokenDn.Store(true)
		l.tr.forceCloseConn(l.dnConn)
	}
}

func (l *clientSplitLink) Ping(ctx context.Context) error {
	pingOne := func(p *pooledH2Conn, brokenFlag *atomic.Bool) error {
		startRecv := p.lastRecvNs.Load()
		err := p.cc.Ping(ctx)
		if err != nil && errors.Is(err, context.DeadlineExceeded) && p.lastRecvNs.Load() > startRecv {
			return nil
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			brokenFlag.Store(true)
			l.tr.forceCloseConn(p)
		}
		return err
	}
	if l.caps.Direction == carrier.DirectionDownlinkOnly {
		return pingOne(l.dnConn, &l.brokenDn)
	}
	if l.caps.Direction == carrier.DirectionBidirectional && !l.sameConn {
		dnCh := make(chan error, 1)
		go func() {
			dnCh <- pingOne(l.dnConn, &l.brokenDn)
		}()
		upErr := pingOne(l.upConn, &l.brokenUp)
		dnErr := <-dnCh
		if upErr != nil {
			return upErr
		}
		return dnErr
	}
	return pingOne(l.upConn, &l.brokenUp)
}

func (l *clientSplitLink) ensureGETStarted() {
	l.startGet.Do(func() {
		psk, ok := l.tr.copyPSK()
		defer clear(psk[:])
		if !ok {
			l.getRespCh <- respOrErr{err: ErrTransportClosed}
			return
		}
		gateTok, err := crypto.BuildHeaderGateWithPairID(l.tr.serverPub[:], psk[:], l.tr.cfg.Path, l.pairID, time.Now())
		if err != nil {
			l.getRespCh <- respOrErr{err: err}
			return
		}
		getHost := l.tr.cfg.SNI
		if !l.sameConn {
			getHost = l.tr.downlinkSNI
		}
		req, err := http.NewRequestWithContext(l.linkCtx, http.MethodGet, l.scheme+"://"+getHost+l.tr.cfg.Path, nil)
		if err != nil {
			l.getRespCh <- respOrErr{err: err}
			return
		}
		req.Header.Set("Cookie", buildGateCookieHeader(gateTok))
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("User-Agent", defaultUserAgent(l.dnConn.profile))
		go func() {
			resp, rerr := l.dnConn.cc.RoundTrip(req) //nolint:bodyclose // closed in RoundTrip closed check, RecvBatch error path, or Close; #nosec G704 -- configured operator endpoint
			if rerr != nil {
				l.getRespCh <- respOrErr{err: rerr}
				return
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				l.getRespCh <- respOrErr{err: errLinkRejected{status: resp.StatusCode}}
				return
			}
			l.bodyMu.Lock()
			if l.closed.Load() {
				l.bodyMu.Unlock()
				_ = resp.Body.Close()
				l.getRespCh <- respOrErr{err: carrier.ErrLinkClosed}
				return
			}
			l.getBody = resp.Body
			l.bodyMu.Unlock()
			l.getRespCh <- respOrErr{resp: resp}
		}()
	})
}

func (l *clientSplitLink) ensurePOSTStarted() {
	l.startPost.Do(func() {
		psk, ok := l.tr.copyPSK()
		defer clear(psk[:])
		if !ok {
			_ = l.Close()
			return
		}
		gateTok, err := crypto.BuildHeaderGateWithPairID(l.tr.serverPub[:], psk[:], l.tr.cfg.SplitPath, l.pairID, time.Now())
		if err != nil {
			_ = l.Close()
			return
		}
		req, err := http.NewRequestWithContext(l.linkCtx, http.MethodPost, l.scheme+"://"+l.tr.cfg.SNI+l.tr.cfg.SplitPath, l.pipe)
		if err != nil {
			_ = l.Close()
			return
		}
		req.Header.Set("Cookie", buildGateCookieHeader(gateTok))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("User-Agent", defaultUserAgent(l.upConn.profile))
		go func() {
			resp, rerr := l.upConn.cc.RoundTrip(req) // #nosec G704 -- configured operator endpoint
			if rerr != nil {
				if shouldMarkConnBroken(rerr, l.upConn) {
					l.brokenUp.Store(true)
				}
				_ = l.Close()
				return
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				_ = l.Close()
				return
			}
			var buf [64]byte
			for {
				n, rerr := resp.Body.Read(buf[:])
				if n > 0 {
					l.upConn.lastRecvNs.Store(time.Now().UnixNano())
				}
				if rerr != nil {
					break
				}
			}
			_ = resp.Body.Close()
			_ = l.Close()
		}()
	})
}

func (l *clientSplitLink) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if maxBatch := l.caps.MaxBatchBytes; maxBatch > 0 && len(payload) > maxBatch {
		return carrier.ErrBatchTooLarge
	}

	l.ensureGETStarted()
	l.ensurePOSTStarted()

	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if err := l.pipe.WriteMessage(ctx, false, payload); err != nil {
		if shouldMarkConnBroken(err, l.upConn) {
			l.brokenUp.Store(true)
		}
		return err
	}
	return nil
}

func (l *clientSplitLink) RecvBatch(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}

	l.rmu.Lock()
	defer l.rmu.Unlock()
	if l.closed.Load() {
		return 0, carrier.ErrLinkClosed
	}
	l.ensureGETStarted()
	l.bodyMu.Lock()
	gb := l.getBody
	stickyErr := l.getRespErr
	l.bodyMu.Unlock()
	if gb == nil && stickyErr != nil {
		return 0, stickyErr
	}
	if gb == nil {
		select {
		case res := <-l.getRespCh:
			if res.err != nil {
				if shouldMarkConnBroken(res.err, l.dnConn) {
					l.brokenDn.Store(true)
				}
				l.bodyMu.Lock()
				if l.getRespErr == nil {
					l.getRespErr = res.err
				}
				stickyErr = l.getRespErr
				l.bodyMu.Unlock()
				return 0, stickyErr
			}
			gb = res.resp.Body
		case <-ctx.Done():
			_ = l.Close()
			return 0, ctx.Err()
		case <-l.doneCh:
			return 0, carrier.ErrLinkClosed
		}
	}

	var stop func() bool
	if ctx.Done() != nil {
		ep := l.readEpoch.Add(1)
		stop = context.AfterFunc(ctx, func() {
			if l.readEpoch.Load() == ep {
				_ = l.Close()
			}
		})
	}

	l.recvActive.Store(true)
	n, err := readMessage(gb, false, dst)
	l.recvActive.Store(false)
	if err != nil {
		l.eofOnce.Do(func() { close(l.eofCh) })
	}
	if stop != nil {
		l.readEpoch.Add(1)
		stop()
	}
	if err != nil {
		if shouldMarkConnBroken(err, l.dnConn) {
			l.brokenDn.Store(true)
		}
		return 0, err
	}
	l.dnConn.lastRecvNs.Store(time.Now().UnixNano())
	return n, nil
}

func (l *clientSplitLink) Close() error {
	l.closeOnce.Do(func() {
		l.bodyMu.Lock()
		l.closed.Store(true)
		gb := l.getBody
		l.getBody = nil
		l.bodyMu.Unlock()
		close(l.doneCh)
		if !l.brokenUp.Load() {
			_ = l.pipe.CloseWrite()
			if gb != nil && !l.brokenDn.Load() && l.recvActive.Load() {
				timer := time.NewTimer(150 * time.Millisecond)
				select {
				case <-l.eofCh:
				case <-timer.C:
				}
				timer.Stop()
			}
		}
		l.linkCancel()
		_ = l.pipe.Close()
		if gb != nil {
			_ = gb.Close()
		}
		if l.sameConn {
			l.tr.releaseConn(l.upConn, l.slots, l.brokenUp.Load() || l.brokenDn.Load())
		} else {
			l.tr.releaseConn(l.upConn, 1, l.brokenUp.Load())
			l.tr.releaseConn(l.dnConn, 1, l.brokenDn.Load())
		}
	})
	return nil
}

func shouldMarkConnBroken(err error, p *pooledH2Conn) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, carrier.ErrLinkClosed) || errors.Is(err, context.Canceled) {
		return false
	}
	if p == nil || p.dead.Load() || p.cc == nil {
		return true
	}
	st := p.cc.State()
	if st.Closed || st.Closing {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrInvalidFrame) || errors.Is(err, ErrMessageTooLarge) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.ErrShortBuffer) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, carrier.ErrShortBuffer) {
		return false
	}
	var rej errLinkRejected
	if errors.As(err, &rej) {
		return false
	}
	var streamErr http2.StreamError
	return !errors.As(err, &streamErr)
}

func buildGateCookieHeader(gateTok string) string {
	var lenByte [1]byte
	_, _ = rand.Read(lenByte[:])
	padChars := gatePadMinChars + int(lenByte[0])%(gatePadMaxChars-gatePadMinChars+1)
	rawLen := (padChars*3 + 3) / 4
	var rawBuf [72]byte
	_, _ = rand.Read(rawBuf[:rawLen])
	padVal := base64.RawURLEncoding.EncodeToString(rawBuf[:rawLen])[:padChars]
	return gateCookieName + "=" + gateTok + "; " + gatePadCookieName + "=" + padVal
}

func defaultUserAgent(fp string) string {
	switch fp {
	case "firefox":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0"
	case "safari":
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 Safari/605.1.15"
	default:
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
	}
}

func unwrapCarrierConn(conn net.Conn) (*net.TCPConn, syscall.Conn) {
	type netConner interface {
		NetConn() net.Conn
	}
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if tcp, ok := cur.(*net.TCPConn); ok {
			return tcp, tcp
		}
		nc, ok := cur.(netConner)
		if !ok {
			break
		}
		next := nc.NetConn()
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	if sc, ok := cur.(syscall.Conn); ok {
		return nil, sc
	}
	return nil, nil
}
