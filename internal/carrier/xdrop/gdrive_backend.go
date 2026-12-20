package xdrop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	utls "github.com/refraction-networking/utls"
)

const (
	// DefaultGDriveTokenURL is the standard Google OAuth2 token endpoint.
	DefaultGDriveTokenURL = "https://oauth2.googleapis.com/token" // #nosec G101 -- public OAuth2 endpoint URL, not a credential
	// DefaultGDriveAPIBaseURL is the standard Google Drive API v3 base URL.
	DefaultGDriveAPIBaseURL = "https://www.googleapis.com"

	gdriveTokenRefreshMargin = 60 * time.Second
	gdriveFileCacheMax       = 4096
	gdriveDeleteConcurrency  = 4
	gdriveMaxRetries         = 4
	gdriveMaxRetryDelay      = 10 * time.Second
	gdriveMaxListPages       = 10
)

// GDriveConfig configures the pure-Go Google Drive API v3 StorageBackend.
type GDriveConfig struct {
	FolderID           string
	ClientID           string
	ClientSecret       string
	RefreshToken       string
	TokenURL           string
	APIBaseURL         string
	FrontingAddr       string
	FrontingPort       int
	Fingerprint        string
	TLSCertSHA256      string
	TokenTLSCertSHA256 string
	BindAddr           string
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool
	AllowInsecureHTTP  bool
	HTTPTimeout        time.Duration
	DialTimeout        time.Duration
	DialBase           func(ctx context.Context, network, addr string) (net.Conn, error)
	Clock              func() time.Time
}

type tokenRefreshCall struct {
	done  chan struct{}
	token string
	err   error
}

type cachedDriveFile struct {
	id       string
	size     int64
	extraIDs []string
	maybeDup bool
}

// GDriveBackend implements StorageBackend over Google Drive API v3 using pure
// Go OAuth2 refresh tokens and uTLS with optional domain fronting.
type GDriveBackend struct {
	cfg             GDriveConfig
	tokenURL        string
	tokenHostPort   string
	apiBaseURL      string
	localIP         net.IP
	helloID         utls.ClientHelloID
	hasCertPin      bool
	certPin         [sha256.Size]byte
	hasTokenCertPin bool
	tokenCertPin    [sha256.Size]byte
	clock           func() time.Time

	tlsCacheMu sync.Mutex
	tlsCache   utls.ClientSessionCache

	transport *http.Transport
	client    *http.Client

	baseCtx    context.Context
	baseCancel context.CancelFunc

	tokenMu         sync.Mutex
	clientSecret    []byte
	refreshToken    []byte
	accessToken     string
	tokenExpiry     time.Time
	refreshInFlight *tokenRefreshCall

	cacheMu   sync.Mutex
	fileCache map[string]cachedDriveFile
}

// NewGDriveBackend validates cfg and constructs a ready Google Drive v3 backend.
func NewGDriveBackend(cfg GDriveConfig) (*GDriveBackend, error) {
	if strings.TrimSpace(cfg.FolderID) == "" {
		return nil, fmt.Errorf("%w: gdrive folder_id is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" || strings.TrimSpace(cfg.RefreshToken) == "" {
		return nil, fmt.Errorf("%w: gdrive client_id, client_secret, and refresh_token are required", ErrInvalidConfig)
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = DefaultGDriveTokenURL
	}
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = DefaultGDriveAPIBaseURL
	}
	for _, pair := range []struct {
		name string
		raw  string
	}{
		{"token_url", cfg.TokenURL},
		{"api_base_url", cfg.APIBaseURL},
	} {
		u, err := url.Parse(strings.TrimSpace(pair.raw))
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("%w: invalid gdrive %s %q", ErrInvalidConfig, pair.name, pair.raw)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && (scheme != "http" || !cfg.AllowInsecureHTTP) {
			return nil, fmt.Errorf("%w: gdrive %s must use https", ErrInvalidConfig, pair.name)
		}
	}
	if cfg.FrontingPort < 0 || cfg.FrontingPort > 65535 {
		return nil, fmt.Errorf("%w: fronting_port %d out of range [0, 65535]", ErrInvalidConfig, cfg.FrontingPort)
	}

	var localIP net.IP
	if strings.TrimSpace(cfg.BindAddr) != "" {
		localIP = net.ParseIP(strings.TrimSpace(cfg.BindAddr))
		if localIP == nil {
			return nil, fmt.Errorf("%w: invalid bind_addr %q", ErrInvalidConfig, cfg.BindAddr)
		}
	}

	var hasCertPin bool
	var certPin [sha256.Size]byte
	if pinHex := strings.TrimSpace(cfg.TLSCertSHA256); pinHex != "" {
		decoded, herr := hex.DecodeString(pinHex)
		if herr != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("%w: invalid tls_cert_sha256 (want 64 hex chars)", ErrInvalidConfig)
		}
		copy(certPin[:], decoded)
		hasCertPin = true
	}

	var hasTokenCertPin bool
	var tokenCertPin [sha256.Size]byte
	if pinHex := strings.TrimSpace(cfg.TokenTLSCertSHA256); pinHex != "" {
		decoded, herr := hex.DecodeString(pinHex)
		if herr != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("%w: invalid token_tls_cert_sha256 (want 64 hex chars)", ErrInvalidConfig)
		}
		copy(tokenCertPin[:], decoded)
		hasTokenCertPin = true
	}

	tokURLParsed, _ := url.Parse(strings.TrimSpace(cfg.TokenURL))
	tokPort := tokURLParsed.Port()
	if tokPort == "" {
		if strings.EqualFold(tokURLParsed.Scheme, "http") {
			tokPort = "80"
		} else {
			tokPort = "443"
		}
	}
	tokenHostPort := net.JoinHostPort(tokURLParsed.Hostname(), tokPort)

	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultS3Timeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultS3DialTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	clientSecret := []byte(cfg.ClientSecret)
	refreshToken := []byte(cfg.RefreshToken)
	cfg.ClientSecret = ""
	cfg.RefreshToken = ""

	baseCtx, baseCancel := context.WithCancel(context.Background())
	b := &GDriveBackend{
		cfg:             cfg,
		tokenURL:        strings.TrimRight(strings.TrimSpace(cfg.TokenURL), "/"),
		tokenHostPort:   tokenHostPort,
		apiBaseURL:      strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/"),
		localIP:         localIP,
		helloID:         resolveS3Fingerprint(cfg.Fingerprint),
		hasCertPin:      hasCertPin,
		certPin:         certPin,
		hasTokenCertPin: hasTokenCertPin,
		tokenCertPin:    tokenCertPin,
		clock:           cfg.Clock,
		tlsCache:        utls.NewLRUClientSessionCache(64),
		baseCtx:         baseCtx,
		baseCancel:      baseCancel,
		clientSecret:    clientSecret,
		refreshToken:    refreshToken,
		fileCache:       make(map[string]cachedDriveFile),
	}

	b.transport = &http.Transport{
		DialContext:         b.dialTCP,
		DialTLSContext:      b.dialUTLS,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	b.client = &http.Client{
		Transport: b.transport,
		Timeout:   cfg.HTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return b, nil
}

func (b *GDriveBackend) targetDialAddr(addr string) string {
	fa := strings.TrimSpace(b.cfg.FrontingAddr)
	if fa == "" {
		return addr
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "443"
	}
	if b.cfg.FrontingPort > 0 {
		port = strconv.Itoa(b.cfg.FrontingPort)
	}
	return net.JoinHostPort(fa, port)
}

func (b *GDriveBackend) dialTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, b.cfg.DialTimeout)
	defer cancel()
	target := b.targetDialAddr(addr)
	if b.cfg.DialBase != nil {
		return b.cfg.DialBase(dialCtx, network, target)
	}
	var localAddr net.Addr
	if b.localIP != nil {
		localAddr = &net.TCPAddr{IP: b.localIP}
	}
	d := &net.Dialer{Timeout: b.cfg.DialTimeout, LocalAddr: localAddr}
	d.SetMultipathTCP(false)
	return d.DialContext(dialCtx, network, target)
}

func (b *GDriveBackend) dialUTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := b.dialTCP(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	sni, _, serr := net.SplitHostPort(addr)
	if serr != nil {
		sni = addr
	}
	b.tlsCacheMu.Lock()
	cache := b.tlsCache
	b.tlsCacheMu.Unlock()

	usePin := b.hasCertPin
	expectedPin := b.certPin
	if strings.EqualFold(addr, b.tokenHostPort) && b.hasTokenCertPin {
		usePin = true
		expectedPin = b.tokenCertPin
	}

	tlsCfg := &utls.Config{
		ServerName:                         sni,
		NextProtos:                         []string{"http/1.1"},
		MinVersion:                         utls.VersionTLS12,
		RootCAs:                            b.cfg.RootCAs,
		InsecureSkipVerify:                 b.cfg.InsecureSkipVerify || usePin, // #nosec G402 -- default false; explicit operator override or cert pin below
		ClientSessionCache:                 cache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
	if usePin {
		pin := expectedPin
		tlsCfg.VerifyConnection = func(cs utls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: xwall xdrop gdrive: tls_cert_sha256 verification failed: no peer certificates", carrier.ErrPermanent)
			}
			leafSum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			spkiSum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(leafSum[:], pin[:]) == 1 ||
				subtle.ConstantTimeCompare(spkiSum[:], pin[:]) == 1 {
				return nil
			}
			return fmt.Errorf("%w: xwall xdrop gdrive: tls_cert_sha256 pin mismatch", carrier.ErrPermanent)
		}
	}
	uconn := buildS3UTLSConn(rawConn, tlsCfg, b.helloID)
	hsCtx, cancel := context.WithTimeout(ctx, b.cfg.DialTimeout)
	defer cancel()
	if herr := uconn.HandshakeContext(hsCtx); herr != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("xdrop gdrive utls handshake %s: %w", sni, herr)
	}
	return uconn, nil
}

// encodeDriveName converts a hierarchical object key to a flat filename stored
// directly inside folder_id without creating intermediate folders.
func encodeDriveName(key string) string {
	return strings.ReplaceAll(strings.TrimLeft(key, "/"), "/", "_")
}

// escapeDriveQuery escapes backslashes and single quotes for Google Drive API
// v3 `q` query string literals to prevent query injection.
func escapeDriveQuery(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

// isKnockKey reports whether key refers to a doorbell knock object under .../k/...
// Knock keys may be overwritten or duplicated and must never be served from fileCache.
func isKnockKey(key string) bool {
	k := strings.TrimLeft(key, "/")
	return strings.Contains(k, "/k/") || strings.HasPrefix(k, "k/")
}

func (b *GDriveBackend) cachePut(key string, entry cachedDriveFile) {
	if isKnockKey(key) {
		return
	}
	b.cacheMu.Lock()
	if len(b.fileCache) >= gdriveFileCacheMax {
		// Evict roughly half to keep memory strictly bounded.
		evict := len(b.fileCache) / 2
		for k := range b.fileCache {
			delete(b.fileCache, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	if prev, ok := b.fileCache[key]; ok {
		entry.maybeDup = entry.maybeDup || prev.maybeDup
		if prev.id != "" && prev.id != entry.id {
			extras := make([]string, 0, 1+len(prev.extraIDs)+len(entry.extraIDs))
			extras = append(extras, prev.id)
			extras = append(extras, prev.extraIDs...)
			extras = append(extras, entry.extraIDs...)
			entry.extraIDs = extras
		}
	}
	b.fileCache[key] = entry
	b.cacheMu.Unlock()
}

func (b *GDriveBackend) cacheGet(key string) (cachedDriveFile, bool) {
	b.cacheMu.Lock()
	entry, ok := b.fileCache[key]
	b.cacheMu.Unlock()
	return entry, ok
}

func (b *GDriveBackend) cacheDelete(key string) {
	b.cacheMu.Lock()
	delete(b.fileCache, key)
	b.cacheMu.Unlock()
}

func (b *GDriveBackend) invalidateToken(badToken string) {
	b.tokenMu.Lock()
	if b.accessToken == badToken {
		b.accessToken = ""
		b.tokenExpiry = time.Time{}
	}
	b.tokenMu.Unlock()
}

func (b *GDriveBackend) getAccessToken(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := b.clock()
	b.tokenMu.Lock()
	if b.accessToken != "" && now.Add(gdriveTokenRefreshMargin).Before(b.tokenExpiry) {
		tok := b.accessToken
		b.tokenMu.Unlock()
		return tok, nil
	}
	call := b.refreshInFlight
	if call == nil {
		call = &tokenRefreshCall{done: make(chan struct{})}
		b.refreshInFlight = call
		clientID := b.cfg.ClientID
		secretCopy := make([]byte, len(b.clientSecret))
		copy(secretCopy, b.clientSecret)
		refreshCopy := make([]byte, len(b.refreshToken))
		copy(refreshCopy, b.refreshToken)
		go func() {
			defer clear(secretCopy)
			defer clear(refreshCopy)
			refreshCtx, cancel := context.WithTimeout(b.baseCtx, b.cfg.HTTPTimeout)
			defer cancel()

			tok, expiresIn, err := b.fetchOAuthToken(refreshCtx, clientID, secretCopy, refreshCopy)

			b.tokenMu.Lock()
			if err == nil && b.baseCtx.Err() == nil {
				b.accessToken = tok
				b.tokenExpiry = b.clock().Add(time.Duration(expiresIn) * time.Second)
			}
			if b.refreshInFlight == call {
				b.refreshInFlight = nil
			}
			b.tokenMu.Unlock()

			call.token = tok
			call.err = err
			close(call.done)
		}()
	}
	b.tokenMu.Unlock()

	select {
	case <-call.done:
		return call.token, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func formatGDriveStatusErr(op string, status int, body []byte, isRootNotFound bool) error {
	bodyStr := strings.TrimSpace(string(body))
	permanent := false
	switch status {
	case http.StatusUnauthorized:
		permanent = true
	case http.StatusForbidden:
		permanent = !isDriveRateLimitBody(body)
	case http.StatusBadRequest:
		permanent = strings.Contains(bodyStr, "invalid_grant")
	case http.StatusNotFound:
		permanent = isRootNotFound
	}
	if permanent {
		return fmt.Errorf("%w: %s: status %d: %s", ErrPermanentStorage, op, status, bodyStr)
	}
	return fmt.Errorf("%s: status %d: %s", op, status, bodyStr)
}

func (b *GDriveBackend) fetchOAuthToken(ctx context.Context, clientID string, clientSecret, refreshToken []byte) (string, int, error) {
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", string(clientSecret))
	form.Set("refresh_token", string(refreshToken))
	form.Set("grant_type", "refresh_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("gdrive oauth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := b.client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("gdrive oauth exchange: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", 0, fmt.Errorf("gdrive oauth read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, formatGDriveStatusErr("gdrive oauth", resp.StatusCode, body, false)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, fmt.Errorf("gdrive oauth json: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", 0, errors.New("gdrive oauth: empty access_token")
	}
	if parsed.ExpiresIn <= 0 {
		parsed.ExpiresIn = 3600
	}
	return parsed.AccessToken, parsed.ExpiresIn, nil
}

func (b *GDriveBackend) doAuthed(ctx context.Context, buildReq func(token string) (*http.Request, error)) (*http.Response, error) {
	refreshed401 := false
	for attempt := 0; attempt < gdriveMaxRetries; attempt++ {
		tok, err := b.getAccessToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := buildReq(tok)
		if err != nil {
			return nil, err
		}
		resp, err := b.client.Do(req)
		if err != nil {
			if ctx.Err() == nil && attempt+1 < gdriveMaxRetries && isTransientNetErr(err) {
				delay := parseRetryAfter("", attempt, b.clock())
				if !sleepCtx(ctx, delay) {
					return nil, ctx.Err()
				}
				continue
			}
			return nil, err
		}

		if resp.StatusCode == http.StatusUnauthorized && !refreshed401 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			b.invalidateToken(tok)
			refreshed401 = true
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			delay := parseRetryAfter(resp.Header.Get("Retry-After"), attempt, b.clock())
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if attempt+1 >= gdriveMaxRetries {
				return nil, fmt.Errorf("gdrive rate limited (status 429) after %d attempts", gdriveMaxRetries)
			}
			if !sleepCtx(ctx, delay) {
				return nil, ctx.Err()
			}
			continue
		}

		if resp.StatusCode == http.StatusForbidden {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if isDriveRateLimitBody(snippet) && attempt+1 < gdriveMaxRetries {
				delay := parseRetryAfter(resp.Header.Get("Retry-After"), attempt, b.clock())
				if !sleepCtx(ctx, delay) {
					return nil, ctx.Err()
				}
				continue
			}
			// Re-wrap snippet so callers can inspect status 403 cleanly.
			resp.Body = io.NopCloser(bytes.NewReader(snippet))
			return resp, nil
		}

		if resp.StatusCode >= http.StatusInternalServerError && resp.StatusCode <= http.StatusGatewayTimeout {
			delay := parseRetryAfter(resp.Header.Get("Retry-After"), attempt, b.clock())
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if attempt+1 >= gdriveMaxRetries {
				if len(snippet) > 512 {
					snippet = snippet[:512]
				}
				return nil, fmt.Errorf("gdrive transient status %d after %d attempts: %s", resp.StatusCode, gdriveMaxRetries, strings.TrimSpace(string(snippet)))
			}
			if !sleepCtx(ctx, delay) {
				return nil, ctx.Err()
			}
			continue
		}

		return resp, nil
	}
	return nil, errors.New("gdrive: retry budget exhausted")
}

func isDriveRateLimitBody(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "rateLimitExceeded") || strings.Contains(s, "userRateLimitExceeded")
}

func parseRetryAfter(hdr string, attempt int, now time.Time) time.Duration {
	hdr = strings.TrimSpace(hdr)
	if hdr != "" {
		if secs, err := strconv.Atoi(hdr); err == nil && secs >= 0 {
			d := time.Duration(secs) * time.Second
			if d > gdriveMaxRetryDelay {
				d = gdriveMaxRetryDelay
			}
			return d
		}
		if t, err := http.ParseTime(hdr); err == nil {
			d := t.Sub(now)
			if d < 0 {
				d = 0
			}
			if d > gdriveMaxRetryDelay {
				d = gdriveMaxRetryDelay
			}
			return d
		}
	}
	base := (200 * time.Millisecond) << uint(attempt) // #nosec G115 -- attempt in [0, gdriveMaxRetries)
	if base > gdriveMaxRetryDelay {
		base = gdriveMaxRetryDelay
	}
	return applyPollJitter(base, 25, 50*time.Millisecond)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Put uploads body as a flat multipart file inside cfg.FolderID.
func (b *GDriveBackend) Put(ctx context.Context, key string, body []byte) error {
	meta := struct {
		Name          string            `json:"name"`
		Parents       []string          `json:"parents"`
		AppProperties map[string]string `json:"appProperties,omitempty"`
	}{
		Name:          encodeDriveName(key),
		Parents:       []string{b.cfg.FolderID},
		AppProperties: map[string]string{"k": key},
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("gdrive put marshal meta: %w", err)
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	metaHdr := make(textproto.MIMEHeader)
	metaHdr.Set("Content-Type", "application/json; charset=UTF-8")
	pw1, err := mw.CreatePart(metaHdr)
	if err != nil {
		return err
	}
	if _, err = pw1.Write(metaJSON); err != nil {
		return err
	}
	mediaHdr := make(textproto.MIMEHeader)
	mediaHdr.Set("Content-Type", "application/octet-stream")
	pw2, err := mw.CreatePart(mediaHdr)
	if err != nil {
		return err
	}
	if _, err = pw2.Write(body); err != nil {
		return err
	}
	if err = mw.Close(); err != nil {
		return err
	}

	uploadBytes := buf.Bytes()
	contentType := "multipart/related; boundary=" + mw.Boundary()
	endpoint := b.apiBaseURL + "/upload/drive/v3/files?uploadType=multipart&fields=id,size"

	attempts := 0
	resp, err := b.doAuthed(ctx, func(token string) (*http.Request, error) {
		attempts++
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(uploadBytes))
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = int64(len(uploadBytes))
		return req, nil
	})
	if err != nil {
		if attempts > 1 {
			b.cachePut(key, cachedDriveFile{maybeDup: true})
		}
		return fmt.Errorf("gdrive put %s: %w", key, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		if attempts > 1 {
			b.cachePut(key, cachedDriveFile{maybeDup: true})
		}
		return formatGDriveStatusErr("gdrive put "+key, resp.StatusCode, respBody, true)
	}
	var created struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(respBody, &created) == nil && created.ID != "" {
		b.cachePut(key, cachedDriveFile{id: created.ID, size: int64(len(body)), maybeDup: attempts > 1})
	}
	return nil
}

type driveFileItem struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Size          string            `json:"size"`
	ModifiedTime  string            `json:"modifiedTime"`
	AppProperties map[string]string `json:"appProperties"`
}

func (b *GDriveBackend) lookupFiles(ctx context.Context, key string, pageSize int) ([]cachedDriveFile, error) {
	q := fmt.Sprintf("name='%s' and '%s' in parents and trashed=false",
		escapeDriveQuery(encodeDriveName(key)),
		escapeDriveQuery(b.cfg.FolderID),
	)
	params := url.Values{}
	params.Set("q", q)
	params.Set("fields", "files(id,size)")
	params.Set("orderBy", "modifiedTime desc")
	params.Set("pageSize", strconv.Itoa(pageSize))
	endpoint := b.apiBaseURL + "/drive/v3/files?" + params.Encode()

	resp, err := b.doAuthed(ctx, func(token string) (*http.Request, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	})
	if err != nil {
		return nil, fmt.Errorf("gdrive lookup %s: %w", key, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, fmt.Errorf("gdrive lookup %s read: %w", key, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, formatGDriveStatusErr("gdrive lookup "+key, resp.StatusCode, respBody, true)
	}
	var parsed struct {
		Files []driveFileItem `json:"files"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("gdrive lookup %s json: %w", key, err)
	}
	out := make([]cachedDriveFile, 0, len(parsed.Files))
	for _, f := range parsed.Files {
		if f.ID == "" {
			continue
		}
		var sz int64
		if f.Size != "" {
			sz, _ = strconv.ParseInt(f.Size, 10, 64)
		}
		out = append(out, cachedDriveFile{id: f.ID, size: sz})
	}
	return out, nil
}

func (b *GDriveBackend) lookupFile(ctx context.Context, key string) (cachedDriveFile, bool, error) {
	if !isKnockKey(key) {
		if entry, ok := b.cacheGet(key); ok && entry.id != "" {
			return entry, true, nil
		}
	}
	files, err := b.lookupFiles(ctx, key, 10)
	if err != nil {
		return cachedDriveFile{}, false, err
	}
	if len(files) == 0 {
		return cachedDriveFile{}, false, nil
	}
	entry := files[0]
	if len(files) > 1 {
		extra := make([]string, 0, len(files)-1)
		for _, f := range files[1:] {
			extra = append(extra, f.id)
		}
		entry.extraIDs = extra
	}
	b.cachePut(key, entry)
	return entry, true, nil
}

// Get downloads key from cfg.FolderID if it exists and does not exceed maxBytes.
// It validates file metadata size BEFORE downloading alt=media and also enforces
// Content-Length and io.LimitReader caps on the download response.
func (b *GDriveBackend) Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	data, size, found, _, err := b.getWithID(ctx, key, maxBytes)
	return data, size, found, err
}

func (b *GDriveBackend) getKnock(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, string, error) {
	return b.getWithID(ctx, key, maxBytes)
}

func (b *GDriveBackend) deleteKnockID(ctx context.Context, key, fileID string) error {
	if fileID == "" {
		return b.deleteOne(ctx, key)
	}
	return b.deleteFileID(ctx, key, fileID)
}

func (b *GDriveBackend) getWithID(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, string, error) {
	entry, found, err := b.lookupFile(ctx, key)
	if err != nil || !found {
		return nil, 0, false, "", err
	}
	if maxBytes > 0 && entry.size > maxBytes {
		return nil, entry.size, true, entry.id, ErrObjectTooLarge
	}

	endpoint := b.apiBaseURL + "/drive/v3/files/" + url.PathEscape(entry.id) + "?alt=media"
	resp, err := b.doAuthed(ctx, func(token string) (*http.Request, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	})
	if err != nil {
		return nil, 0, false, entry.id, fmt.Errorf("gdrive get %s: %w", key, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		b.cacheDelete(key)
		return nil, 0, false, "", nil
	}
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if len(errBody) > 512 {
			errBody = errBody[:512]
		}
		return nil, 0, false, entry.id, formatGDriveStatusErr("gdrive get "+key, resp.StatusCode, errBody, false)
	}
	if maxBytes > 0 && resp.ContentLength > maxBytes {
		return nil, resp.ContentLength, true, entry.id, ErrObjectTooLarge
	}

	var r io.Reader = resp.Body
	if maxBytes > 0 {
		r = io.LimitReader(resp.Body, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, 0, false, entry.id, fmt.Errorf("gdrive get %s read: %w", key, err)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, int64(len(data)), true, entry.id, ErrObjectTooLarge
	}
	return data, int64(len(data)), true, entry.id, nil
}

// List lists objects in cfg.FolderID matching prefix and caches discovered file IDs.
func (b *GDriveBackend) List(ctx context.Context, prefix string, maxKeys int) ([]ObjectMeta, error) {
	if maxKeys <= 0 || maxKeys > 1000 {
		maxKeys = 1000
	}
	encPrefix := encodeDriveName(prefix)
	q := fmt.Sprintf("'%s' in parents and trashed=false", escapeDriveQuery(b.cfg.FolderID))
	if encPrefix != "" {
		q += fmt.Sprintf(" and name contains '%s'", escapeDriveQuery(encPrefix))
	}

	out := make([]ObjectMeta, 0, min(maxKeys, 64))
	pageToken := ""

	for page := 0; page < gdriveMaxListPages; page++ {
		params := url.Values{}
		params.Set("q", q)
		params.Set("fields", "nextPageToken,files(id,name,size,modifiedTime,appProperties)")
		params.Set("pageSize", strconv.Itoa(maxKeys))
		if pageToken != "" {
			params.Set("pageToken", pageToken)
		}
		endpoint := b.apiBaseURL + "/drive/v3/files?" + params.Encode()

		resp, err := b.doAuthed(ctx, func(token string) (*http.Request, error) {
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if rerr != nil {
				return nil, rerr
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return req, nil
		})
		if err != nil {
			return nil, fmt.Errorf("gdrive list %s: %w", prefix, err)
		}
		respBody, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, fmt.Errorf("gdrive list %s read: %w", prefix, rerr)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, formatGDriveStatusErr("gdrive list "+prefix, resp.StatusCode, respBody, true)
		}
		var parsed struct {
			NextPageToken string          `json:"nextPageToken"`
			Files         []driveFileItem `json:"files"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return nil, fmt.Errorf("gdrive list %s json: %w", prefix, err)
		}

		for _, f := range parsed.Files {
			if encPrefix != "" && !strings.HasPrefix(f.Name, encPrefix) {
				continue
			}
			origKey := f.AppProperties["k"]
			if origKey == "" {
				if encPrefix != "" && strings.HasPrefix(f.Name, encPrefix) {
					origKey = prefix + strings.TrimPrefix(f.Name, encPrefix)
				} else {
					origKey = f.Name
				}
			}
			if prefix != "" && !strings.HasPrefix(origKey, prefix) {
				continue
			}
			var sz int64
			if f.Size != "" {
				sz, _ = strconv.ParseInt(f.Size, 10, 64)
			}
			var mod time.Time
			if f.ModifiedTime != "" {
				if t, terr := time.Parse(time.RFC3339Nano, f.ModifiedTime); terr == nil {
					mod = t
				} else if t2, terr2 := time.Parse(time.RFC3339, f.ModifiedTime); terr2 == nil {
					mod = t2
				}
			}
			if f.ID != "" {
				b.cachePut(origKey, cachedDriveFile{id: f.ID, size: sz})
			}
			out = append(out, ObjectMeta{Key: origKey, Size: sz, ModTime: mod})
			if len(out) >= maxKeys {
				return out, nil
			}
		}

		if parsed.NextPageToken == "" {
			break
		}
		pageToken = parsed.NextPageToken
	}
	return out, nil
}

// DeleteBatch deletes keys via Google Drive API v3 DELETE /drive/v3/files/<id>
// with bounded concurrency (4) and clears deleted entries from the local cache.
func (b *GDriveBackend) DeleteBatch(ctx context.Context, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	sem := make(chan struct{}, gdriveDeleteConcurrency)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error

	for _, k := range keys {
		if k == "" {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			defer func() { <-sem }()
			if derr := b.deleteOne(ctx, key); derr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = derr
				}
				errMu.Unlock()
			}
		}(k)
	}
	wg.Wait()
	return firstErr
}

func (b *GDriveBackend) deleteOne(ctx context.Context, key string) error {
	var ids []string
	if isKnockKey(key) {
		files, err := b.lookupFiles(ctx, key, 20)
		if err != nil {
			return err
		}
		for _, f := range files {
			ids = append(ids, f.id)
		}
	} else {
		entry, ok := b.cacheGet(key)
		if ok && !entry.maybeDup && len(entry.extraIDs) == 0 && entry.id != "" {
			ids = []string{entry.id}
		} else {
			files, err := b.lookupFiles(ctx, key, 20)
			if err != nil {
				return err
			}
			for _, f := range files {
				ids = append(ids, f.id)
			}
		}
	}
	b.cacheDelete(key)

	var firstErr error
	for _, id := range ids {
		if derr := b.deleteFileID(ctx, key, id); derr != nil && firstErr == nil {
			firstErr = derr
		}
	}
	return firstErr
}

func (b *GDriveBackend) deleteFileID(ctx context.Context, key, id string) error {
	endpoint := b.apiBaseURL + "/drive/v3/files/" + url.PathEscape(id)
	resp, err := b.doAuthed(ctx, func(token string) (*http.Request, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("gdrive delete %s: %w", key, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("gdrive delete %s: status %d", key, resp.StatusCode)
	}
	return nil
}

// Close clears cached credentials and closes idle HTTP connections.
func (b *GDriveBackend) Close() error {
	if b.baseCancel != nil {
		b.baseCancel()
	}

	b.tokenMu.Lock()
	b.accessToken = ""
	b.tokenExpiry = time.Time{}
	clear(b.clientSecret)
	b.clientSecret = nil
	clear(b.refreshToken)
	b.refreshToken = nil
	b.cfg.ClientSecret = ""
	b.cfg.RefreshToken = ""
	b.tokenMu.Unlock()

	b.cacheMu.Lock()
	clear(b.fileCache)
	b.cacheMu.Unlock()

	b.transport.CloseIdleConnections()
	return nil
}
