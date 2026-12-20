package h2

import (
	"bufio"
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

const (
	defaultMaxConcurrentHandshakes = 512
	defaultMaxHandshakesPerIP      = 24
	defaultMaxConcurrentConfirm    = 256
	defaultMaxConfirmPerUser       = 32
	defaultPreGateRate             = 60.0
	defaultPreGateBurst            = 120
	defaultInitTimeout             = 2 * time.Second
	defaultConfirmTimeout          = 5 * time.Second
	defaultUnixSocketMode          = os.FileMode(0660)
	gateCookieName                 = "_sid"
	unixUnknownIPBucket            = "unix-unknown"
	gateReplayTTL                  = 2*crypto.MaxClockSkew + 60*time.Second
	maxPreGateBuckets              = 16384
	maxGatePerUser                 = 2048
	splitPOSTHeartbeatWriteTimeout = 5 * time.Second
)

const default404HTML = `<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
</body>
</html>
`

// default404NginxHTML matches the exact 146-byte response body emitted by
// nginx with server_tokens off so rejected requests behind an nginx reverse
// proxy are byte-for-byte indistinguishable from nginx's own 404 responses.
const default404NginxHTML = "<html>\r\n" +
	"<head><title>404 Not Found</title></head>\r\n" +
	"<body>\r\n" +
	"<center><h1>404 Not Found</h1></center>\r\n" +
	"<hr><center>nginx</center>\r\n" +
	"</body>\r\n" +
	"</html>\r\n"

// ServerConfig configures the HTTP/2 (h2c or standalone TLS 1.3) server listener.
type ServerConfig struct {
	Listen                  string
	Transport               string // "h2c" or "tls"
	Path                    string
	SplitPath               string
	TLSCert                 string
	TLSKey                  string
	DecoyRoot               string
	DecoyURL                string
	UnixMode                os.FileMode
	SrvCtx                  *crypto.ServerContext
	OnLink                  func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error
	MaxConcurrentHandshakes int
	MaxHandshakesPerIP      int
	MaxConcurrentConfirm    int
	MaxConfirmPerUser       int
	PreGateRate             float64
	PreGateBurst            int
	InitTimeout             time.Duration
	ConfirmTimeout          time.Duration
	MaxBatchBytes           int
	MaxPacketUpPostBytes    int
	MaxPacketUpLinks        int
	SplitH1EarlyResponse    bool
	TrustProxyHeaders       bool
	AllowPrivateTargets     bool
}

const (
	gateUseStream uint8 = 1 << 0
	gateUseGET    uint8 = 1 << 1
	gateUsePOST   uint8 = 1 << 2
)

type preGateBucket struct {
	key      string
	tokens   float64
	lastNs   int64
	lastSeen int64
	elem     *list.Element
}

type gateUseEntry struct {
	mask      uint8
	expiresNs int64
}

const (
	splitStateActive uint8 = iota
	splitStateLinked
	splitStateClosed
)

type splitWaitKey struct {
	pairID [crypto.GatePairIDLen]byte
	user   string
}

type pendingSplitEntry struct {
	key           splitWaitKey
	nowMonoNs     func() int64
	getWriter     http.ResponseWriter
	getFlush      http.Flusher
	getReqCtx     context.Context
	respCh        chan []byte
	respFlushed   chan struct{}
	respFailed    atomic.Bool
	getDone       chan struct{}
	getDoneOnce   sync.Once
	postDone      chan struct{}
	postDoneOnce  sync.Once
	linkReady     chan *serverSplitLink
	packetUpReady chan *packetUpInitHandoff
	expiresAt     atomic.Int64

	mu           sync.Mutex
	getAttached  bool
	postAttached bool
	isPacketUp   bool
	state        uint8
}

func (e *pendingSplitEntry) extendExpiry(d time.Duration) {
	target := e.nowMonoNs() + int64(d)
	for {
		cur := e.expiresAt.Load()
		if cur >= target {
			return
		}
		if e.expiresAt.CompareAndSwap(cur, target) {
			return
		}
	}
}

func (e *pendingSplitEntry) closeGetDone() {
	e.getDoneOnce.Do(func() { close(e.getDone) })
}

func (e *pendingSplitEntry) closePostDone() {
	e.postDoneOnce.Do(func() { close(e.postDone) })
}

func (e *pendingSplitEntry) tryLink() bool {
	e.mu.Lock()
	if e.state != splitStateActive || !e.getAttached || !e.postAttached {
		e.mu.Unlock()
		return false
	}
	e.state = splitStateLinked
	e.mu.Unlock()
	return true
}

func (e *pendingSplitEntry) closeEntry() {
	e.mu.Lock()
	if e.state != splitStateActive {
		e.mu.Unlock()
		return
	}
	e.state = splitStateClosed
	e.mu.Unlock()
	e.closeGetDone()
	e.closePostDone()
}

// Server implements a real HTTP/2 (h2c or standalone TLS 1.3) carrier listener
// with active-probing immunity (uniform 404 before HTTP 200 OK).
type Server struct {
	cfg                        ServerConfig
	splitPath                  string
	decoy                      http.Handler
	decoyClose                 func()
	srvMu                      sync.Mutex
	httpSrv                    *http.Server
	ln                         net.Listener
	srvCtx                     context.Context
	srvCancel                  context.CancelFunc
	connsMu                    sync.Mutex
	activeConns                map[net.Conn]struct{}
	certPtr                    atomic.Pointer[tls.Certificate]
	nextID                     atomic.Uint32
	globalSem                  chan struct{}
	ipMu                       sync.Mutex
	ipCounts                   map[string]int
	preGateMu                  sync.Mutex
	preGateMap                 map[string]*preGateBucket
	preGateLRU                 *list.List
	lastPreGateSweepNs         int64
	decoyDrainSem              chan struct{}
	gateMu                     sync.Mutex
	gateUsed                   map[splitWaitKey]gateUseEntry
	gateByUser                 map[string]int
	procStart                  time.Time
	confirmSem                 chan struct{}
	confirmMu                  sync.Mutex
	confirmCnt                 map[string]int
	splitMu                    sync.Mutex
	splitWait                  map[splitWaitKey]*pendingSplitEntry
	packetUpMu                 sync.RWMutex
	packetUpLinks              map[[crypto.PacketUpUplinkIDLen]byte]*packetUpServerLink
	splitHeartbeatInterval     time.Duration
	splitHeartbeatWriteTimeout time.Duration
	unixNoRealIPWarnOnce       sync.Once
	closed                     atomic.Bool
	wg                         sync.WaitGroup
}

// NewServer constructs an HTTP/2 carrier server ready for Start.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.SrvCtx == nil {
		return nil, errors.New("xwall h2 server: SrvCtx is required")
	}
	if cfg.OnLink == nil {
		return nil, errors.New("xwall h2 server: OnLink callback is required")
	}
	if cfg.Path == "" {
		return nil, errors.New("xwall h2 server: Path is required")
	}
	if cfg.SplitPath == "" {
		cfg.SplitPath = cfg.Path
	}
	if cfg.Transport == "" {
		cfg.Transport = "h2c"
	}
	if cfg.UnixMode == 0 {
		cfg.UnixMode = defaultUnixSocketMode
	}
	if cfg.MaxConcurrentHandshakes <= 0 {
		cfg.MaxConcurrentHandshakes = defaultMaxConcurrentHandshakes
	}
	if cfg.MaxHandshakesPerIP <= 0 {
		cfg.MaxHandshakesPerIP = defaultMaxHandshakesPerIP
	}
	if cfg.MaxConcurrentConfirm <= 0 {
		cfg.MaxConcurrentConfirm = defaultMaxConcurrentConfirm
	}
	if cfg.MaxConfirmPerUser <= 0 {
		cfg.MaxConfirmPerUser = defaultMaxConfirmPerUser
	}
	if cfg.PreGateRate <= 0 {
		cfg.PreGateRate = defaultPreGateRate
	}
	if cfg.PreGateBurst <= 0 {
		cfg.PreGateBurst = defaultPreGateBurst
	}
	if cfg.InitTimeout <= 0 {
		cfg.InitTimeout = defaultInitTimeout
	}
	if cfg.ConfirmTimeout <= 0 {
		cfg.ConfirmTimeout = defaultConfirmTimeout
	}
	if cfg.MaxBatchBytes > maxCarrierMessageBytes {
		return nil, fmt.Errorf("xwall h2: MaxBatchBytes %d exceeds maximum framed message size %d", cfg.MaxBatchBytes, maxCarrierMessageBytes)
	}

	s := &Server{
		cfg:           cfg,
		splitPath:     cfg.SplitPath,
		globalSem:     make(chan struct{}, cfg.MaxConcurrentHandshakes),
		ipCounts:      make(map[string]int),
		preGateMap:    make(map[string]*preGateBucket),
		preGateLRU:    list.New(),
		decoyDrainSem: make(chan struct{}, 64),
		gateUsed:      make(map[splitWaitKey]gateUseEntry),
		gateByUser:    make(map[string]int),
		procStart:     time.Now().Add(-time.Second),
		confirmSem:    make(chan struct{}, cfg.MaxConcurrentConfirm),
		confirmCnt:    make(map[string]int),
		splitWait:     make(map[splitWaitKey]*pendingSplitEntry),
		packetUpLinks: make(map[[crypto.PacketUpUplinkIDLen]byte]*packetUpServerLink),
	}

	var err error
	behindProxy := cfg.TLSCert == ""
	s.decoy, s.decoyClose, err = buildDecoyHandler(cfg.DecoyRoot, cfg.DecoyURL, behindProxy, cfg.AllowPrivateTargets)
	if err != nil {
		return nil, err
	}
	if cfg.Transport == "tls" {
		if err := s.ReloadTLS(); err != nil {
			if s.decoyClose != nil {
				s.decoyClose()
			}
			return nil, err
		}
	}
	return s, nil
}

// ReloadTLS reloads the TLS certificate and private key from disk without
// disturbing active HTTP/2 connections.
func (s *Server) ReloadTLS() error {
	if s.cfg.Transport != "tls" {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(s.cfg.TLSCert, s.cfg.TLSKey)
	if err != nil {
		return fmt.Errorf("load tls cert/key: %w", err)
	}
	s.certPtr.Store(&cert)
	return nil
}

// Addr returns the bound listener address after Start is called.
func (s *Server) Addr() string {
	s.srvMu.Lock()
	ln := s.ln
	s.srvMu.Unlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// Start opens the configured Unix or TCP listener and begins serving until ctx
// is cancelled or Close is called.
func (s *Server) Start(ctx context.Context) error {
	ln, err := s.openListener(ctx)
	if err != nil {
		return err
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves HTTP/2 traffic on an existing net.Listener (useful in tests).
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	var protos http.Protocols
	if s.cfg.Transport == "h2c" {
		protos.SetHTTP1(true)
		protos.SetUnencryptedHTTP2(true)
	} else {
		protos.SetHTTP1(true)
		protos.SetHTTP2(true)
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()

	httpSrv := &http.Server{
		Handler:           s,
		BaseContext:       func(net.Listener) context.Context { return srvCtx },
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       300 * time.Second,
		MaxHeaderBytes:    32 << 10,
		Protocols:         &protos,
		ConnState: func(c net.Conn, st http.ConnState) {
			switch st {
			case http.StateNew:
				s.connsMu.Lock()
				if s.closed.Load() {
					s.connsMu.Unlock()
					_ = c.Close()
					return
				}
				if s.activeConns == nil {
					s.activeConns = make(map[net.Conn]struct{})
				}
				s.activeConns[c] = struct{}{}
				s.connsMu.Unlock()
			case http.StateClosed, http.StateHijacked:
				s.connsMu.Lock()
				delete(s.activeConns, c)
				s.connsMu.Unlock()
			case http.StateActive, http.StateIdle:
			}
		},
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          256,
			MaxReadFrameSize:              h2MaxReadFrameSize,
			MaxReceiveBufferPerConnection: 15 << 20,
			MaxReceiveBufferPerStream:     6 << 20,
		},
	}
	if s.cfg.Transport == "tls" {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2", "http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c := s.certPtr.Load(); c != nil {
					return c, nil
				}
				return nil, errors.New("no tls certificate loaded")
			},
		}
	}

	s.srvMu.Lock()
	if s.closed.Load() {
		s.srvMu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.ln = ln
	s.httpSrv = httpSrv
	s.srvCtx = srvCtx
	s.srvCancel = srvCancel
	s.srvMu.Unlock()

	stopSplitSweeper := make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				s.sweepExpiredSplitEntries(s.monoNowNs())
				s.sweepExpiredGateTokens()
				s.sweepPreGateBuckets(s.monoNowNs())
			case <-stopSplitSweeper:
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = s.Close()
	})
	defer stopWatch()

	var serveErr error
	if s.cfg.Transport == "tls" {
		serveErr = httpSrv.ServeTLS(ln, "", "")
	} else {
		serveErr = httpSrv.Serve(ln)
	}
	if errors.Is(serveErr, http.ErrServerClosed) && (ctx.Err() != nil || s.closed.Load()) {
		serveErr = nil
	}
	close(stopSplitSweeper)
	s.wg.Wait()
	return serveErr
}

// Close gracefully closes the listener and active server.
func (s *Server) Close() error {
	s.srvMu.Lock()
	alreadyClosed := s.closed.Swap(true)
	httpSrv := s.httpSrv
	ln := s.ln
	srvCancel := s.srvCancel
	s.srvMu.Unlock()
	if alreadyClosed {
		return nil
	}
	if srvCancel != nil {
		srvCancel()
	}
	s.closeAllPacketUpLinks()
	var err error
	if httpSrv != nil {
		err = httpSrv.Close()
	} else if ln != nil {
		err = ln.Close()
	}
	s.connsMu.Lock()
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
		delete(s.activeConns, c)
	}
	s.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if s.decoyClose != nil {
		s.decoyClose()
	}
	return err
}

func (s *Server) openListener(ctx context.Context) (net.Listener, error) {
	if sockPath, isUnix := strings.CutPrefix(s.cfg.Listen, "unix:"); isUnix {
		if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale unix socket %q: %w", sockPath, err)
		}
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "unix", sockPath)
		if err != nil {
			return nil, fmt.Errorf("listen unix %q: %w", sockPath, err)
		}
		if cerr := os.Chmod(sockPath, s.cfg.UnixMode); cerr != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chmod unix %q: %w", sockPath, cerr)
		}
		return ln, nil
	}
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %q: %w", s.cfg.Listen, err)
	}
	return ln, nil
}

// ServeHTTP dispatches authenticated stream/split handshakes and delegates all
// unauthorized or unmatched HTTP requests to the decoy 404/static handler BEFORE
// sending HTTP 200 OK.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == s.cfg.Path && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc"):
		s.handleStream(w, r)
	case r.Method == http.MethodGet && r.URL.Path == s.cfg.Path:
		s.handleSplitGET(w, r)
	case r.Method == http.MethodPost && r.URL.Path == s.splitPath:
		s.handleSplitPOST(w, r)
	default:
		s.serveDecoyNoBodyDrain(w, r, true)
	}
}

func extractCookieToken(r *http.Request) string {
	c, err := r.Cookie(gateCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func abortRequestBody(w http.ResponseWriter, r *http.Request) {
	if http.NewResponseController(w).SetReadDeadline(time.Now()) == nil {
		_ = r.Body.Close()
	}
}

func (s *Server) serveDecoyNoBodyDrain(w http.ResponseWriter, r *http.Request, allowDrain bool) {
	forceClose := false
	if r.Body != nil && r.Body != http.NoBody {
		// Bodies larger than 64 KiB cannot be drained within the fast decoy
		// budget; abort immediately so incomplete-body probes have zero
		// timing oracle relative to static Nginx 404 responses.
		if allowDrain && r.ContentLength <= (64<<10) {
			select {
			case s.decoyDrainSem <- struct{}{}:
				// Drain already-buffered small POST bodies under a 1 ms deadline
				// so complete unauthorized POSTs preserve keep-alive and avoid
				// HTTP/2 RST_STREAM races without adding a measurable timing oracle.
				rc := http.NewResponseController(w)
				if err := rc.SetReadDeadline(time.Now().Add(time.Millisecond)); err == nil {
					_, derr := io.CopyN(io.Discard, r.Body, (64<<10)+1)
					drained := errors.Is(derr, io.EOF)
					if drained {
						_ = rc.SetReadDeadline(time.Time{})
					} else {
						if rc.SetReadDeadline(time.Now()) == nil {
							_ = r.Body.Close()
						}
						forceClose = true
					}
				} else {
					forceClose = true
				}
				<-s.decoyDrainSem
			default:
				abortRequestBody(w, r)
				forceClose = true
			}
		} else {
			abortRequestBody(w, r)
			forceClose = true
		}
	}
	proxyCtx, cancel := context.WithTimeout(s.baseCtx(), 3*time.Second)
	defer cancel()
	r2 := r.Clone(proxyCtx)
	r2.Body = http.NoBody
	r2.ContentLength = 0
	r2.TransferEncoding = nil
	r2.Header.Del("Content-Length")
	r2.Header.Del("Transfer-Encoding")
	if forceClose && r.ProtoMajor == 1 {
		bw := &decoyBufferWriter{w: w, hdr: make(http.Header), status: http.StatusOK, limit: 64 << 10}
		s.decoy.ServeHTTP(bw, r2)
		bw.finish()
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		if conn, rw, herr := rc.Hijack(); herr == nil {
			if bw.needsChunkedZeroChunk(r.Method) {
				_, _ = rw.WriteString("0\r\n")
				writeHijackedTrailers(rw, w.Header())
				_, _ = rw.WriteString("\r\n")
				_ = rw.Flush()
			}
			_ = conn.Close()
		}
		return
	}
	s.decoy.ServeHTTP(w, r2)
}

func (s *Server) baseCtx() context.Context {
	s.srvMu.Lock()
	ctx := s.srvCtx
	s.srvMu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func writeHijackedTrailers(rw *bufio.ReadWriter, hdr http.Header) {
	if rw == nil || hdr == nil {
		return
	}
	written := make(map[string]struct{})
	writeVals := func(ck string, vals []string) {
		for _, v := range vals {
			v = strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v))
			if v == "" {
				continue
			}
			_, _ = rw.WriteString(ck)
			_, _ = rw.WriteString(": ")
			_, _ = rw.WriteString(v)
			_, _ = rw.WriteString("\r\n")
		}
	}
	for _, raw := range hdr.Values("Trailer") {
		for _, part := range strings.Split(raw, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				continue
			}
			ck := http.CanonicalHeaderKey(name)
			if _, ok := written[ck]; ok {
				continue
			}
			written[ck] = struct{}{}
			vals := hdr.Values(http.TrailerPrefix + ck)
			if len(vals) == 0 {
				vals = hdr.Values(ck)
			}
			writeVals(ck, vals)
		}
	}
	for k, vv := range hdr {
		if !strings.HasPrefix(k, http.TrailerPrefix) {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(k, http.TrailerPrefix))
		if name == "" {
			continue
		}
		ck := http.CanonicalHeaderKey(name)
		if _, ok := written[ck]; ok {
			continue
		}
		written[ck] = struct{}{}
		writeVals(ck, vv)
	}
}

type decoyBufferWriter struct {
	w           http.ResponseWriter
	hdr         http.Header
	buf         []byte
	status      int
	wroteHeader bool
	overflowed  bool
	limit       int
}

func (b *decoyBufferWriter) needsChunkedZeroChunk(reqMethod string) bool {
	if !b.overflowed || reqMethod == http.MethodHead {
		return false
	}
	if b.status < 200 || b.status == http.StatusNoContent || b.status == http.StatusNotModified {
		return false
	}
	if b.w.Header().Get("Content-Length") != "" {
		return false
	}
	return true
}

func (b *decoyBufferWriter) Header() http.Header {
	if b.overflowed {
		return b.w.Header()
	}
	return b.hdr
}

func (b *decoyBufferWriter) hasTrailer() bool {
	if len(b.hdr.Values("Trailer")) > 0 {
		return true
	}
	for k := range b.hdr {
		if strings.HasPrefix(k, http.TrailerPrefix) {
			return true
		}
	}
	return false
}

func (b *decoyBufferWriter) promoteToStreaming() error {
	if b.overflowed {
		return nil
	}
	b.overflowed = true
	dst := b.w.Header()
	for k, vv := range b.hdr {
		dst[k] = append([]string(nil), vv...)
	}
	if b.hasTrailer() {
		dst.Del("Content-Length")
	}
	dst.Set("Connection", "close")
	b.w.WriteHeader(b.status)
	if len(b.buf) > 0 {
		if _, err := b.w.Write(b.buf); err != nil {
			b.buf = nil
			return err
		}
		b.buf = nil
	}
	return nil
}

func (b *decoyBufferWriter) WriteHeader(code int) {
	if b.overflowed || b.wroteHeader {
		return
	}
	b.status = code
	b.wroteHeader = true
	if b.hasTrailer() {
		_ = b.promoteToStreaming()
	}
}

func (b *decoyBufferWriter) Write(p []byte) (int, error) {
	if b.overflowed {
		return b.w.Write(p)
	}
	if !b.wroteHeader {
		b.status = http.StatusOK
		b.wroteHeader = true
	}
	if b.hasTrailer() || len(b.buf)+len(p) > b.limit {
		if err := b.promoteToStreaming(); err != nil {
			return 0, err
		}
		return b.w.Write(p)
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *decoyBufferWriter) finish() {
	if b.overflowed {
		return
	}
	if !b.wroteHeader {
		b.status = http.StatusOK
	}
	b.hdr.Del("Transfer-Encoding")
	dst := b.w.Header()
	for k, vv := range b.hdr {
		dst[k] = append([]string(nil), vv...)
	}
	dst.Set("Content-Length", strconv.Itoa(len(b.buf)))
	dst.Set("Connection", "close")
	b.w.WriteHeader(b.status)
	if len(b.buf) > 0 {
		_, _ = b.w.Write(b.buf)
	}
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	if !s.allowPreGate(r) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	now := time.Now()
	pairID, gateUser, gerr := s.cfg.SrvCtx.VerifyHeaderGate(extractCookieToken(r), r.URL.Path, now)
	if gerr != nil || !s.claimGateToken(splitWaitKey{pairID: pairID, user: gateUser}, gateUseStream) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseAuth, ok := s.acquirePreAuthSlot(r)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	released := false
	releaseOnce := func() {
		if !released {
			released = true
			releaseAuth()
		}
	}
	defer releaseOnce()

	flusher, ok := w.(http.Flusher)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	// Enforce init timeout before committing HTTP 200 OK so Slowloris cannot
	// pin pre-auth slots. SetReadDeadline works for both HTTP/1.1 and HTTP/2.
	var initBuf [crypto.ClientInitMaxLen + 64]byte
	rc := http.NewResponseController(w)
	if s.cfg.InitTimeout > 0 {
		if derr := rc.SetReadDeadline(time.Now().Add(s.cfg.InitTimeout)); derr != nil {
			s.serveDecoyNoBodyDrain(w, r, false)
			return
		}
	}
	n, err := readMessage(r.Body, true, initBuf[:])
	if err != nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	if s.cfg.InitTimeout > 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}

	respPkt, pending, err := s.cfg.SrvCtx.AcceptClientInit(initBuf[:n], time.Now())
	if err != nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseOnce()

	confirmed := false
	defer func() {
		if !confirmed && pending != nil {
			s.cfg.SrvCtx.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
			pending.ClearKeys()
		}
	}()
	if pending.UserName != gateUser {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseConfirm, ok := s.acquireConfirmSlot(pending.UserName)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	confirmReleased := false
	releaseConfirmOnce := func() {
		if !confirmReleased {
			confirmReleased = true
			releaseConfirm()
		}
	}
	defer releaseConfirmOnce()

	// Auth of ClientInit passed: commit 200 OK + ServerResp. HTTP/1.1 needs
	// explicit full-duplex permission because ClientConfirm is still unread.
	if r.ProtoMajor == 1 {
		if derr := http.NewResponseController(w).EnableFullDuplex(); derr != nil {
			s.serveDecoyNoBodyDrain(w, r, false)
			return
		}
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if werr := writeMessage(w, flusher, true, respPkt); werr != nil {
		return
	}

	var confirmBuf [crypto.ClientConfirmMaxLen + 32]byte
	if s.cfg.ConfirmTimeout > 0 {
		if derr := rc.SetReadDeadline(time.Now().Add(s.cfg.ConfirmTimeout)); derr != nil {
			return
		}
	}
	cn, cerr := readMessage(r.Body, true, confirmBuf[:])
	if cerr != nil {
		return
	}
	if s.cfg.ConfirmTimeout > 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}

	confirmed = true
	peer, err := s.cfg.SrvCtx.CompleteClientConfirm(pending, confirmBuf[:cn], time.Now())
	releaseConfirmOnce()
	if err != nil {
		return
	}
	defer peer.ClearKeys()
	if peer.Mode != crypto.CarrierH2Stream || peer.Role != crypto.RoleBidirectional {
		return
	}

	sealer, opener, err := serverDataCiphers(peer)
	if err != nil {
		return
	}

	lnk := newServerStreamLink(s.allocLinkID(), s.streamMaxBatchBytes(), r.Body, w, flusher)
	defer func() {
		lnk.markHandlerExited()
		lnk.markReadHandlerExited()
	}()
	if aerr := s.cfg.OnLink(lnk, peer, sealer, opener); aerr != nil {
		sealer.ClearKeys()
		opener.ClearKeys()
		_ = lnk.Close()
		return
	}

	// Keep ServeHTTP alive until link.Close() or client stream cancel so w and
	// r.Body remain valid for concurrent SendBatch/RecvBatch calls.
	select {
	case <-lnk.doneCh:
	case <-r.Context().Done():
		_ = lnk.Close()
	}
	lnk.waitIdle()
}

func (s *Server) handleSplitGET(w http.ResponseWriter, r *http.Request) {
	if !s.allowPreGate(r) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	now := time.Now()
	pairID, gateUser, role, _, macKey, gerr := s.cfg.SrvCtx.VerifyHeaderGateWithRole(extractCookieToken(r), r.URL.Path, now)
	clear(macKey[:])
	isPacketUp := role == crypto.GateRolePacketUpGET
	key := splitWaitKey{pairID: pairID, user: gateUser}
	if gerr != nil || (role != crypto.GateRoleDefault && !isPacketUp) || !s.claimGateToken(key, gateUseGET) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseAuth, ok := s.acquirePreAuthSlot(r)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	released := false
	releaseOnce := func() {
		if !released {
			released = true
			releaseAuth()
		}
	}
	defer releaseOnce()

	flusher, ok := w.(http.Flusher)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	ent := s.joinSplitGET(r.Context(), key, w, flusher, isPacketUp)
	if ent == nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	if isPacketUp {
		s.finishPacketUpGET(w, r, flusher, ent, releaseOnce)
		return
	}

	initWait := time.NewTimer(s.cfg.InitTimeout + s.cfg.ConfirmTimeout)
	defer initWait.Stop()

	var respPkt []byte
	select {
	case respPkt = <-ent.respCh:
	case <-ent.postDone:
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-initWait.C:
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-r.Context().Done():
		s.removeAndCloseSplitEntry(ent)
		return
	}
	initWait.Stop()
	releaseOnce()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if werr := writeMessage(w, flusher, false, respPkt); werr != nil {
		ent.respFailed.Store(true)
		close(ent.respFlushed)
		if lnk := s.closeSplitEntryOrWaitLink(ent); lnk != nil {
			_ = lnk.Close()
			lnk.waitWriterIdle()
			lnk.markHandlerExited()
		}
		return
	}
	close(ent.respFlushed)
	ent.extendExpiry(s.cfg.ConfirmTimeout)

	confirmTimer := time.NewTimer(s.cfg.ConfirmTimeout)
	defer confirmTimer.Stop()

	var lnk *serverSplitLink
	select {
	case lnk = <-ent.linkReady:
	case <-confirmTimer.C:
		lnk = s.closeSplitEntryOrWaitLink(ent)
		if lnk == nil {
			return
		}
	case <-r.Context().Done():
		lnk = s.closeSplitEntryOrWaitLink(ent)
		if lnk != nil {
			_ = lnk.Close()
			lnk.waitWriterIdle()
			lnk.markHandlerExited()
		}
		return
	case <-ent.postDone:
		lnk = s.closeSplitEntryOrWaitLink(ent)
		if lnk == nil {
			return
		}
	}
	confirmTimer.Stop()

	select {
	case <-lnk.doneCh:
	case <-r.Context().Done():
		_ = lnk.Close()
	}
	lnk.waitWriterIdle()
	lnk.markHandlerExited()
}

func (s *Server) handleSplitPOST(w http.ResponseWriter, r *http.Request) {
	tok := extractCookieToken(r)
	if len(tok) == crypto.PacketUpTokenEncodedLen {
		s.handlePacketUpChunkPOST(w, r, tok)
		return
	}
	if !s.allowPreGate(r) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	now := time.Now()
	pairID, gateUser, role, uplinkID, macKey, gerr := s.cfg.SrvCtx.VerifyHeaderGateWithRole(tok, r.URL.Path, now)
	defer clear(macKey[:])
	isPacketUp := role == crypto.GateRolePacketUpPOST
	key := splitWaitKey{pairID: pairID, user: gateUser}
	if gerr != nil || (role != crypto.GateRoleDefault && !isPacketUp) || !s.claimGateToken(key, gateUsePOST) {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	if isPacketUp {
		s.handlePacketUpInitPOST(w, r, key, gateUser, uplinkID, macKey)
		return
	}
	releaseAuth, ok := s.acquirePreAuthSlot(r)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	released := false
	releaseOnce := func() {
		if !released {
			released = true
			releaseAuth()
		}
	}
	defer releaseOnce()

	var initBuf [crypto.ClientInitMaxLen + 64]byte
	rc := http.NewResponseController(w)
	if s.cfg.InitTimeout > 0 {
		if derr := rc.SetReadDeadline(time.Now().Add(s.cfg.InitTimeout)); derr != nil {
			s.serveDecoyNoBodyDrain(w, r, false)
			return
		}
	}
	n, err := readMessage(r.Body, false, initBuf[:])
	if err != nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	if s.cfg.InitTimeout > 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}

	respPkt, pending, err := s.cfg.SrvCtx.AcceptClientInit(initBuf[:n], time.Now())
	if err != nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseOnce()

	confirmed := false
	defer func() {
		if !confirmed && pending != nil {
			s.cfg.SrvCtx.Replay.AbortPending(pending.EphPub, pending.Timestamp, pending.PendingGen)
			pending.ClearKeys()
		}
	}()
	if pending.UserName != gateUser {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	releaseConfirm, ok := s.acquireConfirmSlot(pending.UserName)
	if !ok {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	confirmReleased := false
	releaseConfirmOnce := func() {
		if !confirmReleased {
			confirmReleased = true
			releaseConfirm()
		}
	}
	defer releaseConfirmOnce()

	ent := s.joinSplitPOST(key, false)
	if ent == nil {
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	defer func() {
		s.removeSplitFromMap(ent)
		ent.closePostDone()
	}()

	ent.respCh <- respPkt

	pairTimer := time.NewTimer(s.cfg.ConfirmTimeout)
	defer pairTimer.Stop()
	select {
	case <-ent.respFlushed:
		if ent.respFailed.Load() {
			s.removeAndCloseSplitEntry(ent)
			s.serveDecoyNoBodyDrain(w, r, true)
			return
		}
	case <-ent.getDone:
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-pairTimer.C:
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	case <-r.Context().Done():
		s.removeAndCloseSplitEntry(ent)
		return
	}
	pairTimer.Stop()

	var confirmBuf [crypto.ClientConfirmMaxLen + 32]byte
	if s.cfg.ConfirmTimeout > 0 {
		if derr := rc.SetReadDeadline(time.Now().Add(s.cfg.ConfirmTimeout)); derr != nil {
			s.removeAndCloseSplitEntry(ent)
			s.serveDecoyNoBodyDrain(w, r, false)
			return
		}
	}
	cn, cerr := readMessage(r.Body, false, confirmBuf[:])
	if cerr != nil {
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	if s.cfg.ConfirmTimeout > 0 {
		_ = rc.SetReadDeadline(time.Time{})
	}

	confirmed = true
	peer, err := s.cfg.SrvCtx.CompleteClientConfirm(pending, confirmBuf[:cn], time.Now())
	releaseConfirmOnce()
	if err != nil {
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	defer peer.ClearKeys()
	if peer.Mode != crypto.CarrierH2Split || !peer.Role.Valid() {
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	sealer, opener, err := serverDataCiphers(peer)
	if err != nil {
		s.removeAndCloseSplitEntry(ent)
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}

	if !ent.tryLink() {
		sealer.ClearKeys()
		opener.ClearKeys()
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	s.removeSplitFromMap(ent)

	lnk := newServerSplitLink(s.allocLinkID(), carrier.Direction(peer.Role), s.splitMaxBatchBytes(), r.Body, w, ent.getWriter, ent.getFlush)
	defer lnk.markReadHandlerExited()
	if aerr := s.cfg.OnLink(lnk, peer, sealer, opener); aerr != nil {
		sealer.ClearKeys()
		opener.ClearKeys()
		lnk.markReadHandlerExited()
		_ = lnk.Close()
		ent.linkReady <- lnk
		s.serveDecoyNoBodyDrain(w, r, true)
		return
	}
	ent.linkReady <- lnk

	headersSent := false
	flusher, hasFlusher := w.(http.Flusher)
	earlyResp := r.ProtoMajor >= 2
	if r.ProtoMajor == 1 && s.cfg.SplitH1EarlyResponse {
		if derr := rc.EnableFullDuplex(); derr == nil {
			earlyResp = true
		}
	}
	if earlyResp {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		if hasFlusher {
			flusher.Flush()
		}
		headersSent = true
	}

	hbInterval := s.splitHeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = 45 * time.Second
	}
	hbWriteTimeout := s.splitHeartbeatWriteTimeout
	if hbWriteTimeout <= 0 {
		hbWriteTimeout = splitPOSTHeartbeatWriteTimeout
	}
	hb := time.NewTicker(hbInterval)
	defer hb.Stop()
loop:
	for {
		select {
		case <-lnk.doneCh:
			break loop
		case <-r.Context().Done():
			_ = lnk.Close()
			break loop
		case <-hb.C:
			if headersSent {
				lnk.readHandlerMu.Lock()
				if lnk.closed.Load() {
					lnk.readHandlerMu.Unlock()
					break loop
				}
				lnk.readWriteActive = true
				derr := rc.SetWriteDeadline(time.Now().Add(hbWriteTimeout))
				lnk.readHandlerMu.Unlock()
				if derr != nil {
					lnk.readHandlerMu.Lock()
					lnk.readWriteActive = false
					lnk.readHandlerMu.Unlock()
					_ = lnk.Close()
					break loop
				}
				_, werr := w.Write([]byte{0x00})
				if werr == nil {
					werr = rc.Flush()
				}
				lnk.readHandlerMu.Lock()
				lnk.readWriteActive = false
				if !lnk.closed.Load() {
					_ = rc.SetWriteDeadline(time.Time{})
				}
				lnk.readHandlerMu.Unlock()
				if werr != nil {
					_ = lnk.Close()
					break loop
				}
			}
		}
	}
	lnk.waitReaderIdle()
	if !headersSent && r.Context().Err() == nil {
		_ = rc.SetWriteDeadline(time.Now().Add(time.Second))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	} else if headersSent && r.Context().Err() == nil {
		_ = rc.SetWriteDeadline(time.Now().Add(time.Second))
	}
}

func (s *Server) newPendingSplitEntryLocked(key splitWaitKey, isPacketUp bool) *pendingSplitEntry {
	ent := &pendingSplitEntry{
		key:           key,
		nowMonoNs:     s.monoNowNs,
		respCh:        make(chan []byte, 1),
		respFlushed:   make(chan struct{}),
		getDone:       make(chan struct{}),
		postDone:      make(chan struct{}),
		linkReady:     make(chan *serverSplitLink, 1),
		packetUpReady: make(chan *packetUpInitHandoff, 1),
		isPacketUp:    isPacketUp,
	}
	ent.expiresAt.Store(s.monoNowNs() + int64(s.cfg.InitTimeout+s.cfg.ConfirmTimeout))
	return ent
}

func (s *Server) joinSplitGET(reqCtx context.Context, key splitWaitKey, w http.ResponseWriter, flusher http.Flusher, isPacketUp bool) *pendingSplitEntry {
	s.splitMu.Lock()
	ent := s.splitWait[key]
	if ent == nil {
		if len(s.splitWait) >= s.cfg.MaxConcurrentHandshakes {
			s.splitMu.Unlock()
			return nil
		}
		ent = s.newPendingSplitEntryLocked(key, isPacketUp)
		s.splitWait[key] = ent
	}
	s.splitMu.Unlock()

	ent.mu.Lock()
	if ent.state != splitStateActive || ent.getAttached || ent.isPacketUp != isPacketUp {
		ent.mu.Unlock()
		return nil
	}
	ent.getAttached = true
	ent.getWriter = w
	ent.getFlush = flusher
	ent.getReqCtx = reqCtx
	secondLeg := ent.postAttached
	ent.mu.Unlock()
	if secondLeg {
		ent.extendExpiry(s.cfg.ConfirmTimeout)
	}
	return ent
}

func (s *Server) joinSplitPOST(key splitWaitKey, isPacketUp bool) *pendingSplitEntry {
	s.splitMu.Lock()
	ent := s.splitWait[key]
	if ent == nil {
		if len(s.splitWait) >= s.cfg.MaxConcurrentHandshakes {
			s.splitMu.Unlock()
			return nil
		}
		ent = s.newPendingSplitEntryLocked(key, isPacketUp)
		s.splitWait[key] = ent
	}
	s.splitMu.Unlock()

	ent.mu.Lock()
	if ent.state != splitStateActive || ent.postAttached || ent.isPacketUp != isPacketUp {
		ent.mu.Unlock()
		return nil
	}
	ent.postAttached = true
	secondLeg := ent.getAttached
	ent.mu.Unlock()
	if secondLeg {
		ent.extendExpiry(s.cfg.ConfirmTimeout)
	}
	return ent
}

func (s *Server) removeSplitFromMap(ent *pendingSplitEntry) {
	s.splitMu.Lock()
	if cur, ok := s.splitWait[ent.key]; ok && cur == ent {
		delete(s.splitWait, ent.key)
	}
	s.splitMu.Unlock()
}

func (s *Server) removeAndCloseSplitEntry(ent *pendingSplitEntry) {
	s.removeSplitFromMap(ent)
	ent.closeEntry()
}

func (s *Server) closeSplitEntryOrWaitLink(ent *pendingSplitEntry) *serverSplitLink {
	s.removeSplitFromMap(ent)
	ent.mu.Lock()
	linked := ent.state == splitStateLinked
	if !linked {
		ent.state = splitStateClosed
	}
	ent.mu.Unlock()
	if linked {
		return <-ent.linkReady
	}
	ent.closeGetDone()
	ent.closePostDone()
	return nil
}

func (s *Server) sweepExpiredSplitEntries(nowNs int64) {
	var expired []*pendingSplitEntry
	s.splitMu.Lock()
	for k, ent := range s.splitWait {
		if nowNs > ent.expiresAt.Load() {
			expired = append(expired, ent)
			delete(s.splitWait, k)
		}
	}
	s.splitMu.Unlock()
	for _, ent := range expired {
		ent.closeEntry()
	}
}

func (s *Server) monoNowNs() int64 {
	return time.Since(s.procStart).Nanoseconds()
}

func (s *Server) sweepPreGateBuckets(nowNs int64) {
	staleCutoff := nowNs - int64(60*time.Second)
	s.preGateMu.Lock()
	for k, b := range s.preGateMap {
		if b.lastSeen < staleCutoff {
			delete(s.preGateMap, k)
			if b.elem != nil && s.preGateLRU != nil {
				s.preGateLRU.Remove(b.elem)
				b.elem = nil
			}
		}
	}
	s.preGateMu.Unlock()
}

func (s *Server) allowPreGate(r *http.Request) bool {
	ipKey := normalizeRateLimitIP(s.extractClientIP(r))
	nowNs := s.monoNowNs()
	burst := float64(s.cfg.PreGateBurst)
	rate := s.cfg.PreGateRate

	s.preGateMu.Lock()
	defer s.preGateMu.Unlock()
	if s.preGateLRU == nil {
		s.preGateLRU = list.New()
	}
	b := s.preGateMap[ipKey]
	if b == nil {
		if len(s.preGateMap) >= maxPreGateBuckets {
			if nowNs-s.lastPreGateSweepNs >= int64(time.Second) {
				s.lastPreGateSweepNs = nowNs
				staleCutoff := nowNs - int64(60*time.Second)
				for k, entry := range s.preGateMap {
					if entry.lastSeen < staleCutoff {
						delete(s.preGateMap, k)
						if entry.elem != nil {
							s.preGateLRU.Remove(entry.elem)
							entry.elem = nil
						}
					}
				}
			}
			for len(s.preGateMap) >= maxPreGateBuckets {
				if back := s.preGateLRU.Back(); back != nil {
					evicted, ok := back.Value.(*preGateBucket)
					s.preGateLRU.Remove(back)
					if ok {
						evicted.elem = nil
						delete(s.preGateMap, evicted.key)
						continue
					}
				}
				var oldestKey string
				var oldestSeen int64
				first := true
				for k, entry := range s.preGateMap {
					if first || entry.lastSeen < oldestSeen {
						oldestKey = k
						oldestSeen = entry.lastSeen
						first = false
					}
				}
				if first {
					break
				}
				delete(s.preGateMap, oldestKey)
			}
		}
		b = &preGateBucket{key: ipKey, tokens: burst - 1, lastNs: nowNs, lastSeen: nowNs}
		b.elem = s.preGateLRU.PushFront(b)
		s.preGateMap[ipKey] = b
		return true
	}
	if nowNs > b.lastNs {
		elapsed := float64(nowNs-b.lastNs) / float64(time.Second)
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.lastNs = nowNs
	}
	b.lastSeen = nowNs
	if b.elem != nil {
		s.preGateLRU.MoveToFront(b.elem)
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (s *Server) deleteGateTokenLocked(k splitWaitKey) {
	delete(s.gateUsed, k)
	if n := s.gateByUser[k.user]; n <= 1 {
		delete(s.gateByUser, k.user)
	} else {
		s.gateByUser[k.user] = n - 1
	}
}

func (s *Server) sweepExpiredGateTokensLocked(nowNs int64) {
	for k, ent := range s.gateUsed {
		if nowNs > ent.expiresNs {
			s.deleteGateTokenLocked(k)
		}
	}
}

func (s *Server) claimGateToken(key splitWaitKey, bit uint8) bool {
	nowNs := s.monoNowNs()
	expNs := nowNs + int64(gateReplayTTL)

	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	ent, exists := s.gateUsed[key]
	if exists && nowNs <= ent.expiresNs {
		if bit == gateUseStream {
			return false
		}
		if ent.mask&gateUseStream != 0 || ent.mask&bit != 0 {
			return false
		}
		ent.mask |= bit
		s.gateUsed[key] = ent
		return true
	}
	if exists {
		s.deleteGateTokenLocked(key)
	}
	if s.gateByUser[key.user] >= maxGatePerUser {
		s.sweepExpiredGateTokensLocked(nowNs)
		if s.gateByUser[key.user] >= maxGatePerUser {
			return false
		}
	}
	if len(s.gateUsed) >= maxPreGateBuckets {
		s.sweepExpiredGateTokensLocked(nowNs)
		if len(s.gateUsed) >= maxPreGateBuckets {
			return false
		}
	}
	s.gateUsed[key] = gateUseEntry{mask: bit, expiresNs: expNs}
	s.gateByUser[key.user]++
	return true
}

func (s *Server) sweepExpiredGateTokens() {
	nowNs := s.monoNowNs()
	s.gateMu.Lock()
	s.sweepExpiredGateTokensLocked(nowNs)
	s.gateMu.Unlock()
}

func (s *Server) acquirePreAuthSlot(r *http.Request) (func(), bool) {
	select {
	case s.globalSem <- struct{}{}:
	default:
		return nil, false
	}
	ipKey := normalizeRateLimitIP(s.extractClientIP(r))
	s.ipMu.Lock()
	if s.ipCounts[ipKey] >= s.cfg.MaxHandshakesPerIP {
		s.ipMu.Unlock()
		<-s.globalSem
		return nil, false
	}
	s.ipCounts[ipKey]++
	s.ipMu.Unlock()
	return func() {
		s.ipMu.Lock()
		if c := s.ipCounts[ipKey]; c <= 1 {
			delete(s.ipCounts, ipKey)
		} else {
			s.ipCounts[ipKey] = c - 1
		}
		s.ipMu.Unlock()
		<-s.globalSem
	}, true
}

func (s *Server) acquireConfirmSlot(user string) (func(), bool) {
	if user == "" {
		user = "default"
	}
	select {
	case s.confirmSem <- struct{}{}:
	default:
		return nil, false
	}
	s.confirmMu.Lock()
	if s.confirmCnt[user] >= s.cfg.MaxConfirmPerUser {
		s.confirmMu.Unlock()
		<-s.confirmSem
		return nil, false
	}
	s.confirmCnt[user]++
	s.confirmMu.Unlock()
	return func() {
		s.confirmMu.Lock()
		if c := s.confirmCnt[user]; c <= 1 {
			delete(s.confirmCnt, user)
		} else {
			s.confirmCnt[user] = c - 1
		}
		s.confirmMu.Unlock()
		<-s.confirmSem
	}, true
}

func (s *Server) extractClientIP(r *http.Request) string {
	trustHeader := strings.HasPrefix(s.cfg.Listen, "unix:") || s.cfg.TrustProxyHeaders
	remoteAddr := r.RemoteAddr
	if remoteAddr == "" || remoteAddr == "@" {
		if trustHeader {
			if ip := parseRealIPHeader(r); ip != unixUnknownIPBucket {
				return ip
			}
		}
		s.unixNoRealIPWarnOnce.Do(func() {
			log.Printf("WARNING: xwall h2 server received unix socket request without a valid X-Real-IP header; per-IP rate limiting falls back to shared %q bucket", unixUnknownIPBucket)
		})
		return unixUnknownIPBucket
	}
	if trustHeader {
		if raw := strings.TrimSpace(r.Header.Get("X-Real-IP")); raw != "" {
			if ip, err := netip.ParseAddr(raw); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	host := extractRemoteIP(remoteAddr)
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return host
}

func normalizeRateLimitIP(ipKey string) string {
	ip, err := netip.ParseAddr(ipKey)
	if err != nil {
		return ipKey
	}
	unmapped := ip.Unmap()
	if unmapped.Is6() {
		return netip.PrefixFrom(unmapped, 64).Masked().String()
	}
	return unmapped.String()
}

func parseRealIPHeader(r *http.Request) string {
	if raw := strings.TrimSpace(r.Header.Get("X-Real-IP")); raw != "" {
		if ip, err := netip.ParseAddr(raw); err == nil {
			return ip.Unmap().String()
		}
	}
	return unixUnknownIPBucket
}

func extractRemoteIP(remoteAddr string) string {
	if remoteAddr == "" || remoteAddr == "@" {
		return ""
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func (s *Server) streamMaxBatchBytes() int {
	if s.cfg.MaxBatchBytes > 0 {
		return s.cfg.MaxBatchBytes
	}
	return defaultH2StreamMaxBatch
}

func (s *Server) splitMaxBatchBytes() int {
	if s.cfg.MaxBatchBytes > 0 {
		return s.cfg.MaxBatchBytes
	}
	return defaultH2SplitMaxBatch
}

func (s *Server) allocLinkID() uint32 {
	id := s.nextID.Add(1)
	if id == 0 {
		id = s.nextID.Add(1)
	}
	return id
}

func serverDataCiphers(peer *crypto.PeerInfo) (*crypto.Sealer, *crypto.Opener, error) {
	// Server seals with S2CKey and opens with C2SKey.
	sealer, err := crypto.NewSealerWithCipher(peer.S2CKey[:], peer.CipherSuite)
	clear(peer.S2CKey[:])
	if err != nil {
		clear(peer.C2SKey[:])
		return nil, nil, err
	}
	opener, err := crypto.NewOpenerWithCipher(peer.C2SKey[:], peer.CipherSuite)
	clear(peer.C2SKey[:])
	if err != nil {
		sealer.ClearKeys()
		return nil, nil, err
	}
	return sealer, opener, nil
}

func writeDefault404(w http.ResponseWriter, behindProxy bool) {
	connHdr := w.Header().Get("Connection")
	clear(w.Header())
	if connHdr != "" {
		w.Header().Set("Connection", connHdr)
	}
	if behindProxy {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(default404NginxHTML)))
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, default404NginxHTML)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(default404HTML)))
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, default404HTML)
}

type decoy404FilterWriter struct {
	w     http.ResponseWriter
	code  int
	wrote bool
}

func (d *decoy404FilterWriter) Header() http.Header { return d.w.Header() }

func (d *decoy404FilterWriter) WriteHeader(status int) {
	if d.wrote {
		return
	}
	d.wrote = true
	d.code = status
	if status == http.StatusNotFound {
		return
	}
	d.w.WriteHeader(status)
}

func (d *decoy404FilterWriter) Write(p []byte) (int, error) {
	if !d.wrote {
		d.WriteHeader(http.StatusOK)
	}
	if d.code == http.StatusNotFound {
		return len(p), nil
	}
	return d.w.Write(p)
}

func (d *decoy404FilterWriter) Unwrap() http.ResponseWriter { return d.w }

func stripCookieFromRequest(req *http.Request, names ...string) {
	cookies := req.Cookies()
	req.Header.Del("Cookie")
	for _, c := range cookies {
		drop := false
		for _, name := range names {
			if c.Name == name {
				drop = true
				break
			}
		}
		if !drop {
			req.AddCookie(c)
		}
	}
}

var (
	errDecoyBlockedTarget      = errors.New("xwall h2 decoy: target IP is blocked by SSRF policy")
	errDecoyResponseTooLarge   = errors.New("xwall h2 decoy: response exceeds maximum allowed size")
	decoyResponseHeaderTimeout = 5 * time.Second
	decoyRequestTimeout        = 15 * time.Second
	decoyMaxResponseBytes      = int64(16 << 20)
)

var decoyBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "This" network (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),    // CGNAT (RFC 6598)
	netip.MustParsePrefix("168.63.129.16/32"), // Cloud platform virtual metadata VIP
	netip.MustParsePrefix("169.254.0.0/16"),   // Link-local / cloud IMDS (169.254.169.254)
	netip.MustParsePrefix("192.0.0.0/24"),     // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),     // TEST-NET-1 documentation (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),   // Deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),    // Benchmarking / TUN fake-IP (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"),  // TEST-NET-2 documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),   // TEST-NET-3 documentation (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),      // Reserved / broadcast (RFC 1112 / RFC 919)
	netip.MustParsePrefix("::/96"),            // IPv4-compatible IPv6 prefix (deprecated, RFC 4291)
	netip.MustParsePrefix("100::/64"),         // IPv6 Discard-Only (RFC 6666)
	netip.MustParsePrefix("100:0:0:1::/64"),   // Dummy IPv6 prefix (RFC 9780)
	netip.MustParsePrefix("3fff::/20"),        // IPv6 documentation prefix (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),        // SRv6 segment routing block (RFC 9602)
	netip.MustParsePrefix("64:ff9b::/96"),     // IPv6 NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),   // IPv6 NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("fec0::/10"),        // IPv6 deprecated site-local (RFC 3879)
	netip.MustParsePrefix("2001::/32"),        // IPv6 Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),      // IPv6 BMWG benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:db8::/32"),    // IPv6 documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),        // IPv6 6to4 tunneling (RFC 3056)
	netip.MustParsePrefix("::ffff:0:0:0/96"),  // IPv4-translated prefix
}

func isBlockedDecoyIP(addr netip.Addr, allowLiteralLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Is4In6() {
		return true
	}
	ip := addr.Unmap()
	if allowLiteralLoopback && ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, p := range decoyBlockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// safeDecoyRootFS wraps os.Root.FS() so that path-escape errors from symlinks
// or junctions map cleanly to fs.ErrNotExist instead of HTTP 500.
type safeDecoyRootFS struct {
	fsys fs.FS
}

func (s safeDecoyRootFS) Open(name string) (fs.File, error) {
	f, err := s.fsys.Open(name)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, fs.ErrPermission
		}
		return nil, fs.ErrNotExist
	}
	return f, nil
}

type decoyCancelKey struct{}

type limitedReadCloser struct {
	io.Reader
	closer io.Closer
	cancel context.CancelFunc
}

func (l *limitedReadCloser) Close() error {
	err := l.closer.Close()
	if l.cancel != nil {
		l.cancel()
	}
	return err
}

func buildDecoyHandler(decoyRoot, decoyURL string, behindProxy, allowPrivateTargets bool) (http.Handler, func(), error) {
	if decoyRoot != "" {
		root, err := os.OpenRoot(decoyRoot)
		if err != nil {
			return nil, nil, fmt.Errorf("open decoy_root %q: %w", decoyRoot, err)
		}
		dir := http.FS(safeDecoyRootFS{fsys: root.FS()})
		fileSrv := http.FileServer(dir)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				cleanPath := path.Clean("/" + r.URL.Path)
				if f, oerr := dir.Open(cleanPath); oerr == nil {
					_ = f.Close()
					w.Header().Set("Allow", "GET, HEAD")
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				writeDefault404(w, behindProxy)
				return
			}
			dw := &decoy404FilterWriter{w: w}
			fileSrv.ServeHTTP(dw, r)
			if dw.code == http.StatusNotFound {
				writeDefault404(w, behindProxy)
			}
		}), func() { _ = root.Close() }, nil
	}
	if decoyURL != "" {
		u, err := url.Parse(decoyURL)
		if err != nil || u.Host == "" {
			return nil, nil, fmt.Errorf("parse decoy_url: invalid url %q", decoyURL)
		}
		allowLiteralLoopback := false
		if literalIP, perr := netip.ParseAddr(u.Hostname()); perr == nil && !literalIP.Is4In6() && literalIP.Unmap().IsLoopback() {
			allowLiteralLoopback = true
		}
		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		dialer.SetMultipathTCP(false)
		if !allowPrivateTargets {
			dialer.Control = func(_, address string, _ syscall.RawConn) error {
				host, _, serr := net.SplitHostPort(address)
				if serr != nil {
					return errDecoyBlockedTarget
				}
				ip, perr := netip.ParseAddr(host)
				if perr != nil || isBlockedDecoyIP(ip, allowLiteralLoopback) {
					return errDecoyBlockedTarget
				}
				return nil
			}
		}
		tr := &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: decoyResponseHeaderTimeout,
			ExpectContinueTimeout: 1 * time.Second,
		}
		rp := &httputil.ReverseProxy{
			Transport: tr,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				stripCookieFromRequest(pr.Out, gateCookieName, gatePadCookieName)
				if _, hasDL := pr.Out.Context().Deadline(); !hasDL && decoyRequestTimeout > 0 {
					ctx, cancel := context.WithTimeout(pr.Out.Context(), decoyRequestTimeout)
					ctx = context.WithValue(ctx, decoyCancelKey{}, cancel)
					pr.Out = pr.Out.WithContext(ctx)
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				var cancel context.CancelFunc
				if resp.Request != nil {
					cancel, _ = resp.Request.Context().Value(decoyCancelKey{}).(context.CancelFunc)
				}
				if decoyMaxResponseBytes > 0 {
					if resp.ContentLength > decoyMaxResponseBytes {
						_ = resp.Body.Close()
						if cancel != nil {
							cancel()
						}
						return errDecoyResponseTooLarge
					}
					resp.Body = &limitedReadCloser{
						Reader: io.LimitReader(resp.Body, decoyMaxResponseBytes),
						closer: resp.Body,
						cancel: cancel,
					}
				} else if cancel != nil {
					resp.Body = &limitedReadCloser{
						Reader: resp.Body,
						closer: resp.Body,
						cancel: cancel,
					}
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
				if cancel, ok := r.Context().Value(decoyCancelKey{}).(context.CancelFunc); ok && cancel != nil {
					cancel()
				}
				writeDefault404(w, behindProxy)
			},
		}
		return rp, tr.CloseIdleConnections, nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeDefault404(w, behindProxy)
	}), nil, nil
}

type serverLinkBase struct {
	id         uint32
	caps       carrier.Capabilities
	grpcPrefix bool
	r          io.ReadCloser
	br         *bufio.Reader
	readW      http.ResponseWriter
	w          http.ResponseWriter
	flusher    http.Flusher

	wmu               sync.Mutex
	rmu               sync.Mutex
	handlerMu         sync.Mutex
	handlerExited     bool
	writeActive       bool
	readHandlerMu     sync.Mutex
	readHandlerExited bool
	readActive        bool
	readWriteActive   bool
	writeEpoch        atomic.Uint64
	readEpoch         atomic.Uint64
	closed            atomic.Bool
	closeOnce         sync.Once
	doneCh            chan struct{}
}

func newServerStreamLink(id uint32, maxBatch int, r io.ReadCloser, w http.ResponseWriter, flusher http.Flusher) *serverLinkBase {
	return &serverLinkBase{
		id: id,
		caps: carrier.Capabilities{
			Direction:       carrier.DirectionBidirectional,
			MaxBatchBytes:   maxBatch,
			NativeKeepalive: true,
		},
		grpcPrefix: true,
		r:          r,
		br:         bufio.NewReaderSize(r, h2ReadBufSize),
		readW:      w,
		w:          w,
		flusher:    flusher,
		doneCh:     make(chan struct{}),
	}
}

type serverSplitLink struct {
	serverLinkBase
}

func newServerSplitLink(id uint32, dir carrier.Direction, maxBatch int, r io.ReadCloser, postW http.ResponseWriter, w http.ResponseWriter, flusher http.Flusher) *serverSplitLink {
	return &serverSplitLink{
		serverLinkBase: serverLinkBase{
			id: id,
			caps: carrier.Capabilities{
				Direction:       dir,
				MaxBatchBytes:   maxBatch,
				NativeKeepalive: true,
			},
			grpcPrefix: false,
			r:          r,
			br:         bufio.NewReaderSize(r, h2ReadBufSize),
			readW:      postW,
			w:          w,
			flusher:    flusher,
			doneCh:     make(chan struct{}),
		},
	}
}

func (l *serverLinkBase) ID() uint32                         { return l.id }
func (l *serverLinkBase) Capabilities() carrier.Capabilities { return l.caps }

func (l *serverLinkBase) SendBatch(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	if maxBatch := l.caps.MaxBatchBytes; maxBatch > 0 && len(payload) > maxBatch {
		return carrier.ErrBatchTooLarge
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	dl, hasDL := ctx.Deadline()
	l.handlerMu.Lock()
	if l.closed.Load() || l.handlerExited {
		l.handlerMu.Unlock()
		return carrier.ErrLinkClosed
	}
	l.writeActive = true
	epoch := l.writeEpoch.Add(1)
	if hasDL && l.w != nil {
		_ = http.NewResponseController(l.w).SetWriteDeadline(dl)
	}
	l.handlerMu.Unlock()

	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			l.expireWriterIfEpoch(epoch)
		})
	}
	err := writeMessage(l.w, l.flusher, l.grpcPrefix, payload)
	if stopCancel != nil {
		stopCancel()
	}
	l.handlerMu.Lock()
	l.writeActive = false
	l.writeEpoch.Add(1)
	if l.w != nil && !l.closed.Load() && !l.handlerExited {
		_ = http.NewResponseController(l.w).SetWriteDeadline(time.Time{})
	}
	l.handlerMu.Unlock()
	if err != nil && l.closed.Load() {
		return carrier.ErrLinkClosed
	}
	return err
}

func (l *serverLinkBase) RecvBatch(ctx context.Context, dst []byte) (int, error) {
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
	dl, hasDL := ctx.Deadline()
	l.readHandlerMu.Lock()
	if l.closed.Load() || l.readHandlerExited {
		l.readHandlerMu.Unlock()
		return 0, carrier.ErrLinkClosed
	}
	l.readActive = true
	ep := l.readEpoch.Add(1)
	if hasDL && l.readW != nil {
		_ = http.NewResponseController(l.readW).SetReadDeadline(dl)
	}
	l.readHandlerMu.Unlock()

	var stop func() bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, func() {
			if l.readEpoch.Load() == ep {
				l.expireReaderIfEpoch(ep)
				_ = l.Close()
			}
		})
	}
	var reader io.Reader = l.r
	if l.br != nil {
		reader = l.br
	}
	n, err := readMessage(reader, l.grpcPrefix, dst)
	if stop != nil {
		l.readEpoch.Add(1)
		stop()
	}
	l.readHandlerMu.Lock()
	l.readActive = false
	if stop == nil {
		l.readEpoch.Add(1)
	}
	if l.readW != nil && !l.closed.Load() && !l.readHandlerExited {
		_ = http.NewResponseController(l.readW).SetReadDeadline(time.Time{})
	}
	l.readHandlerMu.Unlock()
	return n, err
}

func (l *serverLinkBase) markHandlerExited() {
	l.handlerMu.Lock()
	l.handlerExited = true
	l.handlerMu.Unlock()
}

func (l *serverLinkBase) markReadHandlerExited() {
	l.readHandlerMu.Lock()
	l.readHandlerExited = true
	l.readHandlerMu.Unlock()
}

func (l *serverLinkBase) expireWriterIfEpoch(epoch uint64) {
	l.handlerMu.Lock()
	if l.writeEpoch.Load() == epoch && !l.handlerExited && l.w != nil {
		_ = http.NewResponseController(l.w).SetWriteDeadline(time.Now())
	}
	l.handlerMu.Unlock()
}

func (l *serverLinkBase) expireReaderIfEpoch(epoch uint64) {
	l.readHandlerMu.Lock()
	if l.readEpoch.Load() == epoch && !l.readHandlerExited && l.readW != nil {
		_ = http.NewResponseController(l.readW).SetReadDeadline(time.Now())
	}
	l.readHandlerMu.Unlock()
}

func (l *serverLinkBase) Close() error {
	l.closeOnce.Do(func() {
		l.handlerMu.Lock()
		l.closed.Store(true)
		if l.writeActive && !l.handlerExited && l.w != nil {
			_ = http.NewResponseController(l.w).SetWriteDeadline(time.Now())
		}
		l.handlerMu.Unlock()
		l.readHandlerMu.Lock()
		if !l.readHandlerExited && l.readW != nil {
			rc := http.NewResponseController(l.readW)
			if l.readActive {
				_ = rc.SetReadDeadline(time.Now())
			}
			if l.readW != l.w || l.readWriteActive {
				_ = rc.SetWriteDeadline(time.Now())
			}
		}
		l.readHandlerMu.Unlock()
		close(l.doneCh)
		_ = l.r.Close()
	})
	return nil
}

func (l *serverLinkBase) waitIdle() {
	l.waitWriterIdle()
	l.waitReaderIdle()
}

func (l *serverLinkBase) waitWriterIdle() {
	l.wmu.Lock()
	l.wmu.Unlock() //nolint:staticcheck // barrier until active SendBatch returns
}

func (l *serverLinkBase) waitReaderIdle() {
	l.rmu.Lock()
	l.rmu.Unlock() //nolint:staticcheck // barrier until active RecvBatch returns
}
