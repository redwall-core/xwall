package xdrop

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockS3Object struct {
	data    []byte
	modTime time.Time
}

type mockS3Server struct {
	srv          *httptest.Server
	accessKey    string
	secretKey    string
	sessionToken string
	region       string
	bucket       string
	pathStyle    bool

	mu                  sync.Mutex
	objects             map[string]mockS3Object
	blockCh             chan struct{}
	falseFailPutEvery   int64 // if > 0, every Nth PUT saves object then returns 500 (at most once per key)
	falseFailedKeys     map[string]bool
	deleteFailLeft      atomic.Int32
	deletePermanentCode atomic.Int32
	malformedDeleteXML  atomic.Bool

	putCount    atomic.Int64
	getCount    atomic.Int64
	listCount   atomic.Int64
	deleteCount atomic.Int64
	bytesServed atomic.Int64
	sigErrors   atomic.Int64
	md5Errors   atomic.Int64
}

func newMockS3Server(t *testing.T, sessionToken string, pathStyle bool) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		accessKey:    "YOUR_ACCESS_KEY",
		secretKey:    "YOUR_SECRET_KEY",
		sessionToken: sessionToken,
		region:       "ru-central1",
		bucket:       "example-bucket",
		pathStyle:    pathStyle,
		objects:      make(map[string]mockS3Object),
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	t.Cleanup(func() {
		m.srv.Close()
	})
	return m
}

func (m *mockS3Server) rootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(m.srv.Certificate())
	return pool
}

func (m *mockS3Server) certSHA256Hex() string {
	sum := sha256.Sum256(m.srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func (m *mockS3Server) putDirect(key string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.mu.Lock()
	m.objects[key] = mockS3Object{data: cp, modTime: time.Now().UTC()}
	m.mu.Unlock()
}

func (m *mockS3Server) objectCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.objects)
}

func (m *mockS3Server) setBlock(ch chan struct{}) {
	m.mu.Lock()
	m.blockCh = ch
	m.mu.Unlock()
}

func (m *mockS3Server) verifySigV4(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return fmt.Errorf("missing AWS4-HMAC-SHA256 Authorization")
	}
	if m.sessionToken != "" && r.Header.Get("X-Amz-Security-Token") != m.sessionToken {
		return fmt.Errorf("session token mismatch")
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if len(amzDate) != 16 {
		return fmt.Errorf("invalid X-Amz-Date %q", amzDate)
	}
	parsedTime, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return fmt.Errorf("parse X-Amz-Date: %w", err)
	}

	// Reconstruct expected Authorization header using a cloned request.
	clone := r.Clone(r.Context())
	clone.Header = make(http.Header)
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "user-agent" || lk == "accept-encoding" || lk == "content-length" || lk == "connection" {
			continue
		}
		clone.Header[k] = append([]string(nil), vals...)
	}
	clone.Host = r.Host
	signSigV4(clone, body, m.accessKey, []byte(m.secretKey), []byte(m.sessionToken), m.region, s3ServiceName, parsedTime)
	expected := clone.Header.Get("Authorization")
	if auth != expected {
		return fmt.Errorf("sigv4 mismatch:\n got: %s\nwant: %s", auth, expected)
	}
	return nil
}

func (m *mockS3Server) extractKey(r *http.Request) (key string, isBucketRoot bool, ok bool) {
	path := r.URL.Path
	if m.pathStyle {
		prefix := "/" + m.bucket
		if path == prefix || path == prefix+"/" {
			return "", true, true
		}
		if strings.HasPrefix(path, prefix+"/") {
			return strings.TrimPrefix(path, prefix+"/"), false, true
		}
		return "", false, false
	}
	host := r.Host
	if idx := strings.IndexByte(host, ':'); idx >= 0 {
		host = host[:idx]
	}
	if !strings.HasPrefix(host, m.bucket+".") {
		return "", false, false
	}
	if path == "/" || path == "" {
		return "", true, true
	}
	return strings.TrimPrefix(path, "/"), false, true
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	blockCh := m.blockCh
	m.mu.Unlock()
	if blockCh != nil {
		select {
		case <-blockCh:
		case <-r.Context().Done():
			return
		}
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body", http.StatusInternalServerError)
		return
	}
	if err := m.verifySigV4(r, body); err != nil {
		m.sigErrors.Add(1)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	key, isRoot, ok := m.extractKey(r)
	if !ok {
		http.Error(w, "invalid bucket", http.StatusNotFound)
		return
	}

	// Bucket-level operations
	if isRoot {
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			m.handleList(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			m.handleDeleteBatch(w, r, body)
			return
		}
		http.Error(w, "unsupported bucket op", http.StatusMethodNotAllowed)
		return
	}

	switch r.Method {
	case http.MethodPut:
		n := m.putCount.Add(1)
		cp := make([]byte, len(body))
		copy(cp, body)
		m.mu.Lock()
		m.objects[key] = mockS3Object{data: cp, modTime: time.Now().UTC()}
		ffEvery := m.falseFailPutEvery
		shouldFalseFail := false
		if ffEvery > 0 && n%ffEvery == 0 && !m.falseFailedKeys[key] {
			if m.falseFailedKeys == nil {
				m.falseFailedKeys = make(map[string]bool)
			}
			m.falseFailedKeys[key] = true
			shouldFalseFail = true
		}
		m.mu.Unlock()
		if shouldFalseFail {
			http.Error(w, "<Error><Code>InternalError</Code></Error>", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		m.getCount.Add(1)
		m.mu.Lock()
		obj, exists := m.objects[key]
		m.mu.Unlock()
		if !exists {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		// Write in 16 KiB chunks so early client close stops server streaming.
		const chunk = 16 << 10
		for off := 0; off < len(obj.data); off += chunk {
			end := off + chunk
			if end > len(obj.data) {
				end = len(obj.data)
			}
			n, werr := w.Write(obj.data[off:end])
			m.bytesServed.Add(int64(n))
			if flusher != nil {
				flusher.Flush()
			}
			if werr != nil {
				return
			}
		}

	case http.MethodDelete:
		m.deleteCount.Add(1)
		m.mu.Lock()
		delete(m.objects, key)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *mockS3Server) handleList(w http.ResponseWriter, r *http.Request) {
	m.listCount.Add(1)
	prefix := r.URL.Query().Get("prefix")
	maxKeys := 1000
	if mk := r.URL.Query().Get("max-keys"); mk != "" {
		if parsed, err := strconv.Atoi(mk); err == nil && parsed > 0 {
			maxKeys = parsed
		}
	}

	m.mu.Lock()
	keys := make([]string, 0, len(m.objects))
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > maxKeys {
		keys = keys[:maxKeys]
	}
	var resp listBucketResultXML
	for _, k := range keys {
		obj := m.objects[k]
		resp.Contents = append(resp.Contents, struct {
			Key          string `xml:"Key"`
			Size         int64  `xml:"Size"`
			LastModified string `xml:"LastModified"`
		}{
			Key:          k,
			Size:         int64(len(obj.data)),
			LastModified: obj.modTime.UTC().Format(time.RFC3339),
		})
	}
	m.mu.Unlock()

	out, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"ListBucketResult"`
		listBucketResultXML
	}{listBucketResultXML: resp})
	if err != nil {
		http.Error(w, "xml marshal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (m *mockS3Server) handleDeleteBatch(w http.ResponseWriter, r *http.Request, body []byte) {
	m.deleteCount.Add(1)
	if code := int(m.deletePermanentCode.Load()); code > 0 {
		http.Error(w, "<Error><Code>InternalError</Code></Error>", code)
		return
	}
	if m.deleteFailLeft.Add(-1) >= 0 {
		http.Error(w, "<Error><Code>InternalError</Code></Error>", http.StatusInternalServerError)
		return
	}
	gotMD5 := r.Header.Get("Content-MD5")
	sum := md5.Sum(body)
	wantMD5 := base64.StdEncoding.EncodeToString(sum[:])
	if gotMD5 != wantMD5 {
		m.md5Errors.Add(1)
		http.Error(w, "InvalidDigest", http.StatusBadRequest)
		return
	}
	var req deleteObjectsXML
	if err := xml.Unmarshal(body, &req); err != nil {
		http.Error(w, "MalformedXML", http.StatusBadRequest)
		return
	}
	if m.malformedDeleteXML.Load() {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = bytes.NewBufferString(`<DeleteResult><Broken`).WriteTo(w)
		return
	}
	m.mu.Lock()
	for _, o := range req.Objects {
		delete(m.objects, o.Key)
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = bytes.NewBufferString(`<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`).WriteTo(w)
}
