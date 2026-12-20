package xdrop

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- AWS S3 DeleteObjects API requires Content-MD5 header
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	utls "github.com/refraction-networking/utls"
)

const (
	defaultS3Timeout     = 30 * time.Second
	defaultS3DialTimeout = 10 * time.Second
	s3DeleteBatchMax     = 1000
	s3PutMaxAttempts     = 3
	s3ServiceName        = "s3"
	emptySHA256Hex       = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func isTransientHTTPStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, carrier.ErrPermanent) {
		return false
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		sysRootsErr x509.SystemRootsError
	)
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) || errors.As(err, &sysRootsErr) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

func s3PutRetryDelay(attempt int) time.Duration {
	base := 150 * time.Millisecond
	if attempt > 0 {
		base = 400 * time.Millisecond
	}
	return applyPollJitter(base, 25, 25*time.Millisecond)
}

// S3Config configures the pure-Go SigV4 S3 StorageBackend.
type S3Config struct {
	Endpoint           string
	Region             string
	Bucket             string
	Prefix             string
	AccessKey          string
	SecretKey          string
	SessionToken       string
	PathStyle          bool
	FrontingAddr       string
	FrontingPort       int
	Fingerprint        string
	TLSCertSHA256      string
	BindAddr           string
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool
	AllowInsecureHTTP  bool
	Allow403NotFound   bool
	HTTPTimeout        time.Duration
	DialTimeout        time.Duration
	DialBase           func(ctx context.Context, network, addr string) (net.Conn, error)
	Clock              func() time.Time
}

// S3Backend implements StorageBackend using pure Go AWS SigV4 over uTLS.
type S3Backend struct {
	cfg        S3Config
	scheme     string
	host       string // HTTP Host header (virtual-hosted or path-style)
	sni        string // TLS ServerName (host without port)
	dialAddr   string // TCP dial target (host:port or fronting_addr:fronting_port)
	basePath   string // optional base path from endpoint URL
	localIP    net.IP
	helloID    utls.ClientHelloID
	hasCertPin bool
	certPin    [sha256.Size]byte
	clock      func() time.Time

	tlsCacheMu sync.Mutex
	tlsCache   utls.ClientSessionCache

	credMu       sync.RWMutex
	accessKey    string
	secretKey    []byte
	sessionToken []byte

	transport *http.Transport
	client    *http.Client
}

// NewS3Backend validates cfg and creates a ready pure-Go SigV4 S3 backend.
func NewS3Backend(cfg S3Config) (*S3Backend, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("%w: s3 endpoint is required", ErrInvalidConfig)
	}
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid s3 endpoint %q", ErrInvalidConfig, cfg.Endpoint)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !cfg.AllowInsecureHTTP {
			return nil, fmt.Errorf("%w: s3 endpoint must use https", ErrInvalidConfig)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported s3 endpoint scheme %q", ErrInvalidConfig, u.Scheme)
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return nil, fmt.Errorf("%w: s3 region is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, fmt.Errorf("%w: s3 bucket is required", ErrInvalidConfig)
	}
	if strings.ContainsAny(cfg.Bucket, "/\\ \t\r\n") {
		return nil, fmt.Errorf("%w: invalid s3 bucket %q", ErrInvalidConfig, cfg.Bucket)
	}
	if strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, fmt.Errorf("%w: s3 access_key and secret_key are required", ErrInvalidConfig)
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

	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultS3Timeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultS3DialTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	epHost := u.Hostname()
	epPort := u.Port()
	defaultPort := "443"
	if scheme == "http" {
		defaultPort = "80"
	}

	effectiveHost := epHost
	if !cfg.PathStyle {
		effectiveHost = cfg.Bucket + "." + epHost
	}
	hostHeader := effectiveHost
	if epPort != "" && epPort != defaultPort {
		hostHeader = net.JoinHostPort(effectiveHost, epPort)
	}

	dialHost := effectiveHost
	dialPort := epPort
	if dialPort == "" {
		dialPort = defaultPort
	}
	if fa := strings.TrimSpace(cfg.FrontingAddr); fa != "" {
		dialHost = fa
		if cfg.FrontingPort > 0 {
			dialPort = strconv.Itoa(cfg.FrontingPort)
		}
	}
	dialAddr := net.JoinHostPort(dialHost, dialPort)

	accessKey := cfg.AccessKey
	secretKey := []byte(cfg.SecretKey)
	var sessionToken []byte
	if cfg.SessionToken != "" {
		sessionToken = []byte(cfg.SessionToken)
	}
	cfg.AccessKey = ""
	cfg.SecretKey = ""
	cfg.SessionToken = ""

	helloID := resolveS3Fingerprint(cfg.Fingerprint)
	b := &S3Backend{
		cfg:          cfg,
		scheme:       scheme,
		host:         hostHeader,
		sni:          effectiveHost,
		dialAddr:     dialAddr,
		basePath:     strings.TrimRight(u.Path, "/"),
		localIP:      localIP,
		helloID:      helloID,
		hasCertPin:   hasCertPin,
		certPin:      certPin,
		clock:        cfg.Clock,
		tlsCache:     utls.NewLRUClientSessionCache(64),
		accessKey:    accessKey,
		secretKey:    secretKey,
		sessionToken: sessionToken,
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

func (b *S3Backend) dialTCP(ctx context.Context, network, _ string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, b.cfg.DialTimeout)
	defer cancel()
	if b.cfg.DialBase != nil {
		return b.cfg.DialBase(dialCtx, network, b.dialAddr)
	}
	var localAddr net.Addr
	if b.localIP != nil {
		localAddr = &net.TCPAddr{IP: b.localIP}
	}
	d := &net.Dialer{Timeout: b.cfg.DialTimeout, LocalAddr: localAddr}
	d.SetMultipathTCP(false)
	return d.DialContext(dialCtx, network, b.dialAddr)
}

func (b *S3Backend) dialUTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := b.dialTCP(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	b.tlsCacheMu.Lock()
	cache := b.tlsCache
	b.tlsCacheMu.Unlock()

	tlsCfg := &utls.Config{
		ServerName:                         b.sni,
		NextProtos:                         []string{"http/1.1"},
		MinVersion:                         utls.VersionTLS12,
		RootCAs:                            b.cfg.RootCAs,
		InsecureSkipVerify:                 b.cfg.InsecureSkipVerify || b.hasCertPin, // #nosec G402 -- default false; explicit operator override or cert pin below
		ClientSessionCache:                 cache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
	if b.hasCertPin {
		expectedPin := b.certPin
		tlsCfg.VerifyConnection = func(cs utls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: xwall xdrop: tls_cert_sha256 verification failed: no peer certificates", carrier.ErrPermanent)
			}
			leafSum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			spkiSum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(leafSum[:], expectedPin[:]) == 1 ||
				subtle.ConstantTimeCompare(spkiSum[:], expectedPin[:]) == 1 {
				return nil
			}
			return fmt.Errorf("%w: xwall xdrop: tls_cert_sha256 pin mismatch", carrier.ErrPermanent)
		}
	}

	uconn := buildS3UTLSConn(rawConn, tlsCfg, b.helloID)
	hsCtx, cancel := context.WithTimeout(ctx, b.cfg.DialTimeout)
	defer cancel()
	if herr := uconn.HandshakeContext(hsCtx); herr != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("xdrop utls handshake %s: %w", b.sni, herr)
	}
	return uconn, nil
}

func buildS3UTLSConn(raw net.Conn, tlsCfg *utls.Config, helloID utls.ClientHelloID) *utls.UConn {
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		return utls.UClient(raw, tlsCfg, helloID)
	}
	// Restrict ALPN to http/1.1 because net/http.Transport speaks HTTP/1.1
	// over custom DialTLSContext connections (*utls.UConn).
	for i := range spec.Extensions {
		if alpn, ok := spec.Extensions[i].(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	uconn := utls.UClient(raw, tlsCfg, utls.HelloCustom)
	if aerr := uconn.ApplyPreset(&spec); aerr != nil {
		return utls.UClient(raw, tlsCfg, helloID)
	}
	return uconn
}

func resolveS3Fingerprint(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "randomized":
		choices := []utls.ClientHelloID{
			utls.HelloChrome_Auto,
			utls.HelloFirefox_Auto,
			utls.HelloSafari_Auto,
		}
		var b [1]byte
		_, _ = rand.Read(b[:])
		return choices[int(b[0])%len(choices)]
	default:
		return utls.HelloChrome_Auto
	}
}

func (b *S3Backend) objectPath(key string) string {
	key = strings.TrimLeft(key, "/")
	if b.cfg.PathStyle {
		return b.basePath + "/" + b.cfg.Bucket + "/" + key
	}
	return b.basePath + "/" + key
}

func (b *S3Backend) bucketPath() string {
	if b.cfg.PathStyle {
		return b.basePath + "/" + b.cfg.Bucket
	}
	if b.basePath != "" {
		return b.basePath + "/"
	}
	return "/"
}

func (b *S3Backend) buildRequest(ctx context.Context, method, rawPath, rawQuery string, body []byte, extraHeaders map[string]string) (*http.Request, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	u := &url.URL{
		Scheme:   b.scheme,
		Host:     b.host,
		Path:     rawPath,
		RawPath:  canonicalizeURI(rawPath),
		RawQuery: rawQuery,
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	req.Host = b.host
	req.ContentLength = int64(len(body))
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	b.credMu.RLock()
	ak := b.accessKey
	secretCopy := make([]byte, len(b.secretKey))
	copy(secretCopy, b.secretKey)
	var tokenCopy []byte
	if len(b.sessionToken) > 0 {
		tokenCopy = make([]byte, len(b.sessionToken))
		copy(tokenCopy, b.sessionToken)
	}
	b.credMu.RUnlock()
	defer clear(secretCopy)
	defer clear(tokenCopy)
	signSigV4(req, body, ak, secretCopy, tokenCopy, b.cfg.Region, s3ServiceName, b.clock())
	return req, nil
}

type s3ErrorXML struct {
	Code string `xml:"Code"`
}

func formatS3StatusErr(op, target string, status int, body []byte) error {
	snippet := body
	if len(snippet) > 512 {
		snippet = snippet[:512]
	}
	msg := strings.TrimSpace(string(snippet))
	var parsed s3ErrorXML
	_ = xml.Unmarshal(body, &parsed)
	if status == http.StatusUnauthorized || status == http.StatusForbidden || parsed.Code == "NoSuchBucket" {
		return fmt.Errorf("s3 %s %s: status %d: %s: %w", op, target, status, msg, ErrPermanentStorage)
	}
	return fmt.Errorf("s3 %s %s: status %d: %s", op, target, status, msg)
}

// Put uploads body to key using S3 PutObject, retrying transient 429/5xx
// and network errors up to s3PutMaxAttempts times.
func (b *S3Backend) Put(ctx context.Context, key string, body []byte) error {
	var lastErr error
	for attempt := 0; attempt < s3PutMaxAttempts; attempt++ {
		req, err := b.buildRequest(ctx, http.MethodPut, b.objectPath(key), "", body, map[string]string{
			"Content-Type": "application/octet-stream",
		})
		if err != nil {
			return err
		}
		resp, err := b.client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("s3 put %s: %w", key, err)
			if ctx.Err() == nil && attempt+1 < s3PutMaxAttempts && isTransientNetErr(err) {
				if !sleepCtx(ctx, s3PutRetryDelay(attempt)) {
					return fmt.Errorf("s3 put %s: %w", key, ctx.Err())
				}
				continue
			}
			return lastErr
		}
		status := resp.StatusCode
		if status == http.StatusOK || status == http.StatusCreated || status == http.StatusNoContent {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil
		}
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		lastErr = formatS3StatusErr("put", key, status, errBody)
		if isTransientHTTPStatus(status) && attempt+1 < s3PutMaxAttempts {
			if !sleepCtx(ctx, s3PutRetryDelay(attempt)) {
				return fmt.Errorf("s3 put %s: %w", key, ctx.Err())
			}
			continue
		}
		return lastErr
	}
	return lastErr
}

// Get downloads key if it exists and does not exceed maxBytes.
// When Content-Length > maxBytes, it closes the response immediately without
// downloading the body and returns (nil, contentLength, true, ErrObjectTooLarge).
func (b *S3Backend) Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	req, err := b.buildRequest(ctx, http.MethodGet, b.objectPath(key), "", nil, nil)
	if err != nil {
		return nil, 0, false, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, 0, false, fmt.Errorf("s3 get %s: %w", key, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, false, nil
	}
	if resp.StatusCode == http.StatusForbidden {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var s3Err s3ErrorXML
		if xml.Unmarshal(errBody, &s3Err) == nil && b.cfg.Allow403NotFound && s3Err.Code == "AccessDenied" {
			return nil, 0, false, nil
		}
		return nil, 0, false, formatS3StatusErr("get", key, resp.StatusCode, errBody)
	}
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, 0, false, formatS3StatusErr("get", key, resp.StatusCode, errBody)
	}

	// Refuse oversized objects BEFORE reading any body bytes to prevent OOM.
	if maxBytes > 0 && resp.ContentLength > maxBytes {
		return nil, resp.ContentLength, true, ErrObjectTooLarge
	}

	var r io.Reader = resp.Body
	if maxBytes > 0 {
		r = io.LimitReader(resp.Body, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, 0, false, fmt.Errorf("s3 get %s read: %w", key, err)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, int64(len(data)), true, ErrObjectTooLarge
	}
	return data, int64(len(data)), true, nil
}

type listBucketResultXML struct {
	Contents []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
}

// List performs S3 ListObjectsV2 under prefix, returning up to maxKeys entries.
func (b *S3Backend) List(ctx context.Context, prefix string, maxKeys int) ([]ObjectMeta, error) {
	q := url.Values{}
	q.Set("list-type", "2")
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if maxKeys > 0 {
		q.Set("max-keys", strconv.Itoa(maxKeys))
	}
	req, err := b.buildRequest(ctx, http.MethodGet, b.bucketPath(), q.Encode(), nil, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 list %s: %w", prefix, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, formatS3StatusErr("list", prefix, resp.StatusCode, errBody)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("s3 list %s read: %w", prefix, err)
	}
	var parsed listBucketResultXML
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("s3 list %s xml: %w", prefix, err)
	}
	out := make([]ObjectMeta, 0, len(parsed.Contents))
	for _, c := range parsed.Contents {
		var mod time.Time
		if c.LastModified != "" {
			if t, terr := time.Parse(time.RFC3339Nano, c.LastModified); terr == nil {
				mod = t
			} else if t2, terr2 := time.Parse(time.RFC3339, c.LastModified); terr2 == nil {
				mod = t2
			}
		}
		out = append(out, ObjectMeta{
			Key:     c.Key,
			Size:    c.Size,
			ModTime: mod,
		})
	}
	return out, nil
}

type deleteObjectsXML struct {
	XMLName xml.Name          `xml:"Delete"`
	Xmlns   string            `xml:"xmlns,attr"`
	Quiet   bool              `xml:"Quiet"`
	Objects []deleteObjectXML `xml:"Object"`
}

type deleteObjectXML struct {
	Key string `xml:"Key"`
}

type deleteResultXML struct {
	Errors []struct {
		Key     string `xml:"Key"`
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

// DeleteBatch deletes keys in chunks of up to 1000 using S3 DeleteObjects
// (POST /?delete with Content-MD5), falling back to individual DELETE calls
// if the backend does not support batch delete.
func (b *S3Backend) DeleteBatch(ctx context.Context, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	for start := 0; start < len(keys); start += s3DeleteBatchMax {
		end := start + s3DeleteBatchMax
		if end > len(keys) {
			end = len(keys)
		}
		if err := b.deleteChunk(ctx, keys[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (b *S3Backend) deleteChunk(ctx context.Context, keys []string) error {
	payload := deleteObjectsXML{
		Xmlns:   "http://s3.amazonaws.com/doc/2006-03-01/",
		Quiet:   true,
		Objects: make([]deleteObjectXML, 0, len(keys)),
	}
	for _, k := range keys {
		if k != "" {
			payload.Objects = append(payload.Objects, deleteObjectXML{Key: k})
		}
	}
	if len(payload.Objects) == 0 {
		return nil
	}
	xmlBytes, err := xml.Marshal(payload)
	if err != nil {
		return fmt.Errorf("s3 delete batch marshal: %w", err)
	}
	sum := md5.Sum(xmlBytes) // #nosec G401 -- AWS S3 DeleteObjects API requires Content-MD5
	contentMD5 := base64.StdEncoding.EncodeToString(sum[:])

	req, err := b.buildRequest(ctx, http.MethodPost, b.bucketPath(), "delete=", xmlBytes, map[string]string{
		"Content-Type": "application/xml",
		"Content-MD5":  contentMD5,
	})
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete batch: %w", err)
	}
	status := resp.StatusCode
	var respBody []byte
	if status == http.StatusOK {
		respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	} else {
		respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if status == http.StatusNoContent {
		return nil
	}
	if status == http.StatusOK {
		if len(respBody) == 0 {
			return nil
		}
		var parsed deleteResultXML
		if err := xml.Unmarshal(respBody, &parsed); err != nil {
			return b.deleteIndividually(ctx, keys)
		}
		if len(parsed.Errors) > 0 {
			var failedKeys []string
			for _, e := range parsed.Errors {
				if e.Code == "NoSuchKey" || e.Key == "" {
					continue
				}
				failedKeys = append(failedKeys, e.Key)
			}
			if len(failedKeys) > 0 {
				return b.deleteIndividually(ctx, failedKeys)
			}
		}
		return nil
	}
	if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented || status == http.StatusBadRequest {
		return b.deleteIndividually(ctx, keys)
	}
	return formatS3StatusErr("delete batch", b.cfg.Bucket, status, respBody)
}

func (b *S3Backend) deleteIndividually(ctx context.Context, keys []string) error {
	var firstErr error
	for _, k := range keys {
		if k == "" {
			continue
		}
		req, err := b.buildRequest(ctx, http.MethodDelete, b.objectPath(k), "", nil, nil)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		resp, err := b.client.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("s3 delete %s: %w", k, err)
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
			if firstErr == nil {
				firstErr = fmt.Errorf("s3 delete %s: status %d", k, resp.StatusCode)
			}
		}
	}
	return firstErr
}

// Close scrubs held credentials and closes idle HTTP connections held by the S3 backend.
func (b *S3Backend) Close() error {
	b.credMu.Lock()
	clear(b.secretKey)
	clear(b.sessionToken)
	b.secretKey = nil
	b.sessionToken = nil
	b.accessKey = ""
	b.cfg.AccessKey = ""
	b.cfg.SecretKey = ""
	b.cfg.SessionToken = ""
	b.credMu.Unlock()

	b.transport.CloseIdleConnections()
	return nil
}

// signSigV4 signs req in place using AWS Signature Version 4 (AWS4-HMAC-SHA256).
func signSigV4(req *http.Request, body []byte, accessKey string, secretKey, sessionToken []byte, region, service string, now time.Time) {
	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")

	payloadHash := emptySHA256Hex
	if len(body) > 0 {
		h := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(h[:])
	}

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if len(sessionToken) > 0 {
		req.Header.Set("X-Amz-Security-Token", string(sessionToken))
	}

	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}

	canonicalURI := canonicalizeURI(req.URL.Path)
	canonicalQuery := canonicalizeQuery(req.URL.RawQuery)
	canonicalHeaders, signedHeaders := canonicalizeHeaders(req, host)

	canonicalReq := req.Method + "\n" +
		canonicalURI + "\n" +
		canonicalQuery + "\n" +
		canonicalHeaders + "\n" +
		signedHeaders + "\n" +
		payloadHash

	credScope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	crHash := sha256.Sum256([]byte(canonicalReq))
	stringToSign := "AWS4-HMAC-SHA256\n" +
		amzDate + "\n" +
		credScope + "\n" +
		hex.EncodeToString(crHash[:])

	signingKey := deriveSigV4Key(secretKey, dateStamp, region, service)
	defer clear(signingKey)
	sig := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credScope, signedHeaders, sig,
	))
}

func deriveSigV4Key(secretKey []byte, dateStamp, region, service string) []byte {
	prefixed := make([]byte, 4+len(secretKey))
	copy(prefixed, "AWS4")
	copy(prefixed[4:], secretKey)
	defer clear(prefixed)

	kDate := hmacSHA256(prefixed, dateStamp)
	defer clear(kDate)
	kRegion := hmacSHA256(kDate, region)
	defer clear(kRegion)
	kService := hmacSHA256(kRegion, service)
	defer clear(kService)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalizeURI(path string) string {
	if path == "" {
		return "/"
	}
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = awsURIEncode(p)
	}
	res := strings.Join(parts, "/")
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func canonicalizeQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct {
		k, v string
	}
	rawParts := strings.Split(rawQuery, "&")
	pairs := make([]kv, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" {
			continue
		}
		kRaw, vRaw, _ := strings.Cut(part, "=")
		kDec, err := url.QueryUnescape(kRaw)
		if err != nil {
			kDec = kRaw
		}
		vDec, err := url.QueryUnescape(vRaw)
		if err != nil {
			vDec = vRaw
		}
		pairs = append(pairs, kv{
			k: awsURIEncode(kDec),
			v: awsURIEncode(vDec),
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var sb strings.Builder
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.k)
		sb.WriteByte('=')
		sb.WriteString(p.v)
	}
	return sb.String()
}

func canonicalizeHeaders(req *http.Request, host string) (canonical, signed string) {
	hdrMap := make(map[string][]string, len(req.Header)+1)
	hdrMap["host"] = []string{trimSpaces(host)}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "user-agent" || lk == "accept-encoding" || lk == "content-length" {
			continue
		}
		cleaned := make([]string, len(vals))
		for i, v := range vals {
			cleaned[i] = trimSpaces(v)
		}
		hdrMap[lk] = append(hdrMap[lk], cleaned...)
	}

	keys := make([]string, 0, len(hdrMap))
	for k := range hdrMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var cbuf strings.Builder
	for _, k := range keys {
		cbuf.WriteString(k)
		cbuf.WriteByte(':')
		cbuf.WriteString(strings.Join(hdrMap[k], ","))
		cbuf.WriteByte('\n')
	}
	return cbuf.String(), strings.Join(keys, ";")
}

func trimSpaces(s string) string {
	s = strings.TrimSpace(s)
	var sb strings.Builder
	sb.Grow(len(s))
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			if !prevSpace {
				sb.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		sb.WriteByte(c)
	}
	return sb.String()
}

func awsURIEncode(s string) string {
	const hexChars = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hexChars[c>>4])
			sb.WriteByte(hexChars[c&0x0F])
		}
	}
	return sb.String()
}
