package xwallclient

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/carrier/xmine"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

// ErrClientClosed is returned when an operation is attempted on a closed Client.
var ErrClientClosed = errors.New("xwallclient: client closed")

// IsPermanentError reports whether err represents a non-retryable transport,
// authentication, or certificate-pin failure.
func IsPermanentError(err error) bool {
	return errors.Is(err, carrier.ErrPermanent) || errors.Is(err, carrier.ErrAuthRejected)
}

// BaseDialer establishes a stream-oriented TCP carrier connection. The network
// argument is always "tcp". Implementations may apply routing policy, bind a
// specific interface, or chain the carrier through another streaming proxy.
type BaseDialer func(ctx context.Context, network, addr string) (net.Conn, error)

// XDropConfig configures the XDrop asynchronous cloud object-storage carrier
// when Config.Transport == "xdrop".
type XDropConfig struct {
	Backend                 string
	Endpoint                string
	Region                  string
	Bucket                  string
	Prefix                  string
	AccessKey               string
	SecretKey               string
	SessionToken            string
	PathStyle               bool
	FolderID                string
	ClientID                string
	ClientSecret            string
	RefreshToken            string
	TokenURL                string
	APIBaseURL              string
	FrontingAddr            string
	FrontingPort            int
	Fingerprint             string
	TLSCertSHA256           string
	TokenTLSCertSHA256      string
	BindAddr                string
	Preset                  string
	SegmentBytes            int
	SendIntervalMs          int
	ActivePollMs            int
	WakeMaxPollMs           int
	SleepPollMs             int
	SleepAfterSec           int
	Concurrency             int
	MissingSegmentTimeoutMs int
	SessionTTLSec           int
	NightHours              string
	NightUTCOffset          int
	NightScale              int
	PollJitterPct           *int
	DiscoveryMode           string
	MaxRateMbps             int
}

// XMineConfig configures the XMINE Minecraft Java Edition TCP masquerade
// carrier when Config.Transport == "xmine".
type XMineConfig struct {
	ProtocolVersion int
	ServerAddress   string
	Username        string
	MaxUploadMbps   float64
}

// Config configures an embeddable xwall v2 client.
type Config struct {
	// Transport selects the carrier transport ("h2" default, "xdrop", or "xmine").
	Transport string
	// XDrop configures the XDrop cloud storage carrier when Transport == "xdrop".
	XDrop *XDropConfig
	// XMine configures the XMINE Minecraft masquerade carrier when Transport == "xmine".
	XMine *XMineConfig
	// ServerAddr is the primary xwall server endpoint in host:port form.
	ServerAddr string
	// DownlinkAddr is an optional separate host:port endpoint for downlink
	// links when H2Mode == "split".
	DownlinkAddr string
	// DownlinkSNI optionally overrides SNI for DownlinkAddr connections when
	// H2Mode == "split"; omitted inherits SNI.
	DownlinkSNI string
	// ServerPubKey is the server static X25519 public key in raw base64url.
	ServerPubKey string
	// PSK is the 32-byte pre-shared key in raw base64url.
	PSK string
	// SNI sets the TLS ClientHello Server Name Indication. When empty it is
	// derived from ServerAddr if ServerAddr uses a domain hostname.
	SNI string
	// Path is the secret HTTP/2 carrier endpoint path (e.g. "/secret-tun").
	Path string
	// SplitPath is the optional separate POST uplink path when H2Mode == "split".
	SplitPath string
	// H2Mode selects "stream" (default), "split", or "packet-up".
	H2Mode string
	// MaxEachPostBytes caps each finite POST body in packet-up mode (64 KiB..4 MiB; zero selects 256 KiB).
	MaxEachPostBytes int
	// PacketUpConcurrency controls concurrent in-flight POSTs per link in packet-up mode (1..4; zero selects 2).
	PacketUpConcurrency int
	// Fingerprint selects the uTLS browser fingerprint ("chrome", "firefox",
	// "safari", or "randomized"; default "chrome").
	Fingerprint string
	// H2Streams controls concurrent HTTP/2 streams per TLS connection (1..4). Zero selects 1.
	H2Streams int
	// Cipher selects the E2E AEAD cipher ("aes-256-gcm", "chacha20-poly1305",
	// or "aes-128-gcm"; default "aes-256-gcm").
	Cipher string
	// PoolSize is the number of pooled links per direction. Zero selects 2 (or 1 for xdrop).
	PoolSize int
	// IdlePoolTimeout controls idle pool scale-down. Zero selects the protocol
	// default (120 seconds for h2, or xdrop.sleep_after_sec for xdrop so idle
	// clients enter zero-request Sleep standby), positive values override it,
	// and negative values disable idle scale-down.
	IdlePoolTimeout time.Duration
	// BindAddr optionally binds direct outbound carrier sockets to a local IP.
	BindAddr string
	// TLSCertSHA256 optionally pins the server leaf certificate or SPKI
	// SHA-256 digest (64 hex characters).
	TLSCertSHA256 string
	// DownlinkTLSCertSHA256 optionally pins the DownlinkAddr leaf certificate
	// or SPKI SHA-256 digest (64 hex characters); omitted inherits TLSCertSHA256.
	DownlinkTLSCertSHA256 string
	// RootCAs optionally overrides trusted root certificates for TLS verification.
	RootCAs *x509.CertPool
	// InsecureSkipVerify disables TLS certificate verification (for testing only).
	InsecureSkipVerify bool
	// PlainHTTP2 uses cleartext HTTP/2 prior knowledge instead of TLS (for local proxies/tests).
	PlainHTTP2 bool
	// BaseDialer optionally overrides carrier TCP connection establishment.
	BaseDialer BaseDialer
}

const (
	defaultH2SessionInitTimeout    = 15 * time.Second
	defaultXDropSessionInitTimeout = 45 * time.Second
)

type sessionInitAttempt struct {
	done chan struct{}
	sess *mux.Session
	err  error
}

// Client is a thread-safe embeddable xwall client. The underlying mux session
// is started lazily on first use, or eagerly by calling Start.
type Client struct {
	cfg                *config.ClientConfig
	idlePoolTimeout    time.Duration
	rootCAs            *x509.CertPool
	insecureSkipVerify bool
	plainHTTP2         bool
	baseDialer         BaseDialer

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	sess        *mux.Session
	transport   carrier.Transport
	initAttempt *sessionInitAttempt
	closed      bool

	closeOnce sync.Once
	closeErr  error
	closeWg   sync.WaitGroup
}

// NewClient validates cfg and returns a client. No network connection is
// established until Start, DialTCP, or OpenUDP is called.
func NewClient(cfg Config) (*Client, error) {
	icfg, idleTimeout, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		cfg:                icfg,
		idlePoolTimeout:    idleTimeout,
		rootCAs:            cfg.RootCAs,
		insecureSkipVerify: cfg.InsecureSkipVerify,
		plainHTTP2:         cfg.PlainHTTP2,
		baseDialer:         cfg.BaseDialer,
		ctx:                ctx,
		cancel:             cancel,
	}, nil
}

// Start eagerly establishes the initial carrier link pool. It is safe to
// call Start concurrently with DialTCP or OpenUDP; only one session is created.
func (c *Client) Start(ctx context.Context) error {
	_, err := c.session(ctx)
	return err
}

// Close shuts down the mux session, carrier transport, streams, and UDP flows.
// Close is idempotent and safe for concurrent use.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		sess := c.sess
		tr := c.transport
		c.sess = nil
		c.transport = nil
		c.mu.Unlock()

		if sess != nil {
			c.closeErr = sess.Close()
		}
		if tr != nil {
			_ = tr.Close()
		}
		c.cancel()
		c.closeWg.Wait()

		c.mu.Lock()
		lateSess := c.sess
		lateTr := c.transport
		c.sess = nil
		c.transport = nil
		c.mu.Unlock()

		if lateSess != nil {
			if err := lateSess.Close(); err != nil && c.closeErr == nil {
				c.closeErr = err
			}
		}
		if lateTr != nil {
			_ = lateTr.Close()
		}
	})
	return c.closeErr
}

// CloseSession force-closes the currently established carrier session while
// keeping the client itself open so subsequent DialTCP/OpenUDP calls start a
// fresh session cleanly.
func (c *Client) CloseSession() error {
	c.mu.Lock()
	closed := c.closed
	sess := c.sess
	tr := c.transport
	c.sess = nil
	c.transport = nil
	tracked := !closed && (sess != nil || tr != nil)
	if tracked {
		c.closeWg.Add(1)
	}
	c.mu.Unlock()
	if tracked {
		defer c.closeWg.Done()
	}

	if closed {
		return ErrClientClosed
	}
	var err error
	if sess != nil {
		err = sess.Close()
	}
	if tr != nil {
		_ = tr.Close()
	}
	return err
}

// DialTCP opens a logical TCP stream to targetHost:targetPort and returns it
// as a net.Conn.
func (c *Client) DialTCP(ctx context.Context, targetHost string, targetPort uint16) (net.Conn, error) {
	target, err := makeTarget(targetHost, targetPort)
	if err != nil {
		return nil, err
	}
	sess, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream(target, nil)
	if errors.Is(err, mux.ErrSessionClosed) && ctx.Err() == nil {
		c.replaceSession(sess)
		sess, err = c.session(ctx)
		if err == nil {
			stream, err = sess.OpenStream(target, nil)
		}
	}
	if err != nil {
		return nil, err
	}
	return newTCPConn(stream, target), nil
}

// OpenUDP opens one FullCone UDP flow multiplexed over the client session.
func (c *Client) OpenUDP(ctx context.Context) (*UDPConn, error) {
	sess, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	flow, err := sess.OpenUDPFlow()
	if errors.Is(err, mux.ErrSessionClosed) && ctx.Err() == nil {
		c.replaceSession(sess)
		sess, err = c.session(ctx)
		if err == nil {
			flow, err = sess.OpenUDPFlow()
		}
	}
	if err != nil {
		return nil, err
	}
	return newUDPConn(flow), nil
}

func normalizeConfig(cfg Config) (*config.ClientConfig, time.Duration, error) {
	icfg := &config.ClientConfig{
		Socks5Listen:          config.DefaultSocks5Listen,
		Transport:             strings.TrimSpace(cfg.Transport),
		ServerAddr:            strings.TrimSpace(cfg.ServerAddr),
		DownlinkAddr:          strings.TrimSpace(cfg.DownlinkAddr),
		DownlinkSNI:           strings.TrimSpace(cfg.DownlinkSNI),
		ServerPubKey:          strings.TrimSpace(cfg.ServerPubKey),
		PSK:                   strings.TrimSpace(cfg.PSK),
		SNI:                   strings.TrimSpace(cfg.SNI),
		Path:                  strings.TrimSpace(cfg.Path),
		SplitPath:             strings.TrimSpace(cfg.SplitPath),
		H2Mode:                strings.TrimSpace(cfg.H2Mode),
		MaxEachPostBytes:      cfg.MaxEachPostBytes,
		PacketUpConcurrency:   cfg.PacketUpConcurrency,
		Fingerprint:           strings.TrimSpace(cfg.Fingerprint),
		H2Streams:             cfg.H2Streams,
		Cipher:                strings.TrimSpace(cfg.Cipher),
		PoolSize:              cfg.PoolSize,
		BindAddr:              strings.TrimSpace(cfg.BindAddr),
		TLSCertSHA256:         strings.TrimSpace(cfg.TLSCertSHA256),
		DownlinkTLSCertSHA256: strings.TrimSpace(cfg.DownlinkTLSCertSHA256),
	}
	if cfg.XDrop != nil {
		icfg.XDrop = &config.XDropConfig{
			Backend:                 strings.TrimSpace(cfg.XDrop.Backend),
			Endpoint:                strings.TrimSpace(cfg.XDrop.Endpoint),
			Region:                  strings.TrimSpace(cfg.XDrop.Region),
			Bucket:                  strings.TrimSpace(cfg.XDrop.Bucket),
			Prefix:                  strings.TrimSpace(cfg.XDrop.Prefix),
			AccessKey:               strings.TrimSpace(cfg.XDrop.AccessKey),
			SecretKey:               strings.TrimSpace(cfg.XDrop.SecretKey),
			SessionToken:            strings.TrimSpace(cfg.XDrop.SessionToken),
			PathStyle:               cfg.XDrop.PathStyle,
			FolderID:                strings.TrimSpace(cfg.XDrop.FolderID),
			ClientID:                strings.TrimSpace(cfg.XDrop.ClientID),
			ClientSecret:            strings.TrimSpace(cfg.XDrop.ClientSecret),
			RefreshToken:            strings.TrimSpace(cfg.XDrop.RefreshToken),
			TokenURL:                strings.TrimSpace(cfg.XDrop.TokenURL),
			APIBaseURL:              strings.TrimSpace(cfg.XDrop.APIBaseURL),
			FrontingAddr:            strings.TrimSpace(cfg.XDrop.FrontingAddr),
			FrontingPort:            cfg.XDrop.FrontingPort,
			Fingerprint:             strings.TrimSpace(cfg.XDrop.Fingerprint),
			TLSCertSHA256:           strings.TrimSpace(cfg.XDrop.TLSCertSHA256),
			TokenTLSCertSHA256:      strings.TrimSpace(cfg.XDrop.TokenTLSCertSHA256),
			BindAddr:                strings.TrimSpace(cfg.XDrop.BindAddr),
			Preset:                  strings.TrimSpace(cfg.XDrop.Preset),
			SegmentBytes:            cfg.XDrop.SegmentBytes,
			SendIntervalMs:          cfg.XDrop.SendIntervalMs,
			ActivePollMs:            cfg.XDrop.ActivePollMs,
			WakeMaxPollMs:           cfg.XDrop.WakeMaxPollMs,
			SleepPollMs:             cfg.XDrop.SleepPollMs,
			SleepAfterSec:           cfg.XDrop.SleepAfterSec,
			Concurrency:             cfg.XDrop.Concurrency,
			MissingSegmentTimeoutMs: cfg.XDrop.MissingSegmentTimeoutMs,
			SessionTTLSec:           cfg.XDrop.SessionTTLSec,
			NightHours:              strings.TrimSpace(cfg.XDrop.NightHours),
			NightUTCOffset:          cfg.XDrop.NightUTCOffset,
			NightScale:              cfg.XDrop.NightScale,
			PollJitterPct:           cfg.XDrop.PollJitterPct,
			DiscoveryMode:           strings.TrimSpace(cfg.XDrop.DiscoveryMode),
			MaxRateMbps:             cfg.XDrop.MaxRateMbps,
		}
	}
	if cfg.XMine != nil {
		icfg.XMine = &config.XMineClientConfig{
			ProtocolVersion: cfg.XMine.ProtocolVersion,
			ServerAddress:   strings.TrimSpace(cfg.XMine.ServerAddress),
			Username:        strings.TrimSpace(cfg.XMine.Username),
			MaxUploadMbps:   cfg.XMine.MaxUploadMbps,
		}
	}
	if err := icfg.Validate(); err != nil {
		return nil, 0, err
	}
	idleTimeout := cfg.IdlePoolTimeout
	if idleTimeout == 0 && icfg.IsXDrop() {
		idleTimeout = icfg.IdlePoolTimeoutDuration
	}
	return icfg, idleTimeout, nil
}

func (c *Client) session(ctx context.Context) (*mux.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClientClosed
	}
	if c.sess != nil {
		sess := c.sess
		c.mu.Unlock()
		return sess, nil
	}
	attempt := c.initAttempt
	if attempt == nil {
		attempt = &sessionInitAttempt{done: make(chan struct{})}
		c.initAttempt = attempt
		c.closeWg.Add(1)
		go c.runSessionInit(attempt)
	}
	c.mu.Unlock()

	select {
	case <-attempt.done:
		if attempt.err != nil {
			return nil, attempt.err
		}
		return attempt.sess, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) runSessionInit(attempt *sessionInitAttempt) {
	defer c.closeWg.Done()
	defer close(attempt.done)

	timeout := defaultH2SessionInitTimeout
	if c.cfg.IsXDrop() {
		timeout = defaultXDropSessionInitTimeout
	}
	initCtx, initCancel := context.WithTimeout(c.ctx, timeout)
	defer initCancel()

	sess, tr, err := c.dialAndStartSession(initCtx)

	c.mu.Lock()
	if c.initAttempt == attempt {
		c.initAttempt = nil
	}
	if err != nil {
		attempt.err = err
		c.mu.Unlock()
		return
	}
	if c.closed {
		attempt.err = ErrClientClosed
		c.mu.Unlock()
		_ = sess.Close()
		_ = tr.Close()
		return
	}
	if c.sess != nil {
		attempt.sess = c.sess
		c.mu.Unlock()
		_ = sess.Close()
		_ = tr.Close()
		return
	}
	c.sess = sess
	c.transport = tr
	attempt.sess = sess
	c.mu.Unlock()
}

func (c *Client) dialAndStartSession(ctx context.Context) (*mux.Session, carrier.Transport, error) {
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		return nil, nil, err
	}
	var tr carrier.Transport
	switch {
	case c.cfg.IsXDrop():
		bCfg := c.cfg.XDrop.ToBackendConfig()
		bCfg.S3.Allow403NotFound = true
		bCfg.S3.RootCAs = c.rootCAs
		bCfg.S3.InsecureSkipVerify = c.insecureSkipVerify
		bCfg.GDrive.RootCAs = c.rootCAs
		bCfg.GDrive.InsecureSkipVerify = c.insecureSkipVerify
		if bCfg.S3.BindAddr == "" {
			bCfg.S3.BindAddr = c.cfg.BindAddr
		}
		if bCfg.GDrive.BindAddr == "" {
			bCfg.GDrive.BindAddr = c.cfg.BindAddr
		}
		if c.baseDialer != nil {
			bd := c.baseDialer
			dialFn := func(dctx context.Context, network, addr string) (net.Conn, error) {
				return bd(dctx, network, addr)
			}
			bCfg.S3.DialBase = dialFn
			bCfg.GDrive.DialBase = dialFn
		}
		backend, berr := xdrop.NewBackend(bCfg)
		if berr != nil {
			return nil, nil, berr
		}
		tr, err = xdrop.NewClientTransport(xdrop.ClientConfig{
			Config:       c.cfg.XDrop.ToXDropConfig(),
			Backend:      backend,
			ServerPubKey: c.cfg.ServerPubKeyBytes[:],
			PSK:          c.cfg.PSKBytes[:],
		})
		if err != nil {
			_ = backend.Close()
			return nil, nil, err
		}
	case c.cfg.IsXMine():
		xmCfg := xmine.ClientConfig{
			ServerAddr:      c.cfg.ServerAddr,
			ServerAddress:   c.cfg.XMine.ServerAddress,
			ProtocolVersion: c.cfg.XMine.ProtocolVersion,
			Username:        c.cfg.XMine.Username,
			ServerPubKey:    c.cfg.ServerPubKeyBytes[:],
			PSK:             c.cfg.PSKBytes[:],
			MaxUploadMbps:   c.cfg.XMine.MaxUploadMbps,
			BindAddr:        c.cfg.BindAddr,
		}
		if c.baseDialer != nil {
			bd := c.baseDialer
			xmCfg.DialBase = func(dctx context.Context, network, addr string) (net.Conn, error) {
				return bd(dctx, network, addr)
			}
		}
		tr, err = xmine.NewClientTransport(xmCfg)
		if err != nil {
			return nil, nil, err
		}
	default:
		trCfg := h2.ClientConfig{
			ServerAddr:            c.cfg.ServerAddr,
			DownlinkAddr:          c.cfg.DownlinkAddr,
			DownlinkSNI:           c.cfg.DownlinkSNI,
			ServerPubKey:          c.cfg.ServerPubKeyBytes[:],
			PSK:                   c.cfg.PSKBytes[:],
			SNI:                   c.cfg.SNI,
			Path:                  c.cfg.Path,
			SplitPath:             c.cfg.SplitPath,
			SplitMode:             c.cfg.IsSplitMode(),
			PacketUpMode:          c.cfg.IsPacketUpMode(),
			MaxEachPostBytes:      c.cfg.MaxEachPostBytes,
			PacketUpConcurrency:   c.cfg.PacketUpConcurrency,
			Fingerprint:           c.cfg.Fingerprint,
			H2Streams:             c.cfg.H2Streams,
			BindAddr:              c.cfg.BindAddr,
			TLSCertSHA256:         c.cfg.TLSCertSHA256,
			DownlinkTLSCertSHA256: c.cfg.DownlinkTLSCertSHA256,
			RootCAs:               c.rootCAs,
			InsecureSkipVerify:    c.insecureSkipVerify,
			PlainHTTP2:            c.plainHTTP2,
		}
		if c.baseDialer != nil {
			bd := c.baseDialer
			trCfg.DialBase = func(dctx context.Context, network, addr string) (net.Conn, error) {
				return bd(dctx, network, addr)
			}
		}
		tr, err = h2.NewClientTransport(trCfg)
		if err != nil {
			return nil, nil, err
		}
	}
	var startTimeout time.Duration
	if c.cfg.IsXDrop() {
		startTimeout = defaultXDropSessionInitTimeout
	}
	sess, err := mux.NewClientSession(c.ctx, mux.ClientConfig{
		Dial: proxy.NewLinkDialer(
			tr,
			c.cfg.ServerPubKeyBytes[:],
			c.cfg.PSKBytes[:],
			sid,
			c.cfg.CarrierMode(),
			c.cfg.CipherSuite,
		),
		SessionID:       sid,
		PoolSize:        c.cfg.PoolSize,
		StartTimeout:    startTimeout,
		Split:           false,
		IdlePoolTimeout: c.idlePoolTimeout,
	})
	if err != nil {
		_ = tr.Close()
		return nil, nil, err
	}
	if err := startSession(ctx, sess); err != nil {
		_ = sess.Close()
		_ = tr.Close()
		return nil, nil, err
	}
	return sess, tr, nil
}

func startSession(ctx context.Context, sess *mux.Session) error {
	done := make(chan error, 1)
	go func() { done <- sess.Start() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = sess.Close()
		if <-done != nil {
			return ctx.Err()
		}
		return ctx.Err()
	}
}

func (c *Client) replaceSession(sess *mux.Session) {
	var tr carrier.Transport
	c.mu.Lock()
	if c.sess == sess {
		c.sess = nil
		tr = c.transport
		c.transport = nil
	}
	tracked := !c.closed
	if tracked {
		c.closeWg.Add(1)
	}
	c.mu.Unlock()
	if tracked {
		defer c.closeWg.Done()
	}
	_ = sess.Close()
	if tr != nil {
		_ = tr.Close()
	}
}

func makeTarget(host string, port uint16) (mux.Target, error) {
	host = strings.TrimSpace(host)
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return mux.Target{}, errors.New("xwallclient: target host is empty")
	}
	if port == 0 {
		return mux.Target{}, errors.New("xwallclient: target port is zero")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Zone() != "" {
			addr = addr.WithZone("")
		}
		if addr.Is4() {
			return mux.Target{AddrType: 0x01, Host: addr.String(), Port: port}, nil
		}
		return mux.Target{AddrType: 0x04, Host: addr.String(), Port: port}, nil
	}
	if len(host) > 255 {
		return mux.Target{}, fmt.Errorf("xwallclient: domain target length %d out of range", len(host))
	}
	return mux.Target{AddrType: 0x03, Host: host, Port: port}, nil
}

func joinHostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}
