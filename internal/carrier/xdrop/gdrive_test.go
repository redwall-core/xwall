package xdrop

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

type mockDriveFile struct {
	id            string
	name          string
	parents       []string
	appProperties map[string]string
	data          []byte
	modTime       time.Time
}

type mockGDriveServer struct {
	srv          *httptest.Server
	folderID     string
	clientID     string
	clientSecret string
	refreshToken string

	mu                   sync.Mutex
	files                map[string]*mockDriveFile
	nextID               int
	validTokens          map[string]bool
	tokenSeq             int
	inject429Left        atomic.Int32
	inject503Left        atomic.Int32
	falseFailUploadEvery atomic.Int64 // if > 0, every Nth matching upload saves file then returns 500 (at most once per key)
	falseFailKeyContains string       // optional substring filter on AppProperties["k"] for falseFailUploadEvery
	falseFailedKeys      map[string]bool
	listPageCap          int // optional max items per page in handleList (0 = unlimited)
	ignoreContainsQ      bool
	lastListQueries      []string

	tokenRefreshes atomic.Int64
	mediaDownloads atomic.Int64
	uploadCount    atomic.Int64
	deleteCount    atomic.Int64
}

func newMockGDriveServer(t *testing.T) *mockGDriveServer {
	t.Helper()
	m := &mockGDriveServer{
		folderID:     "YOUR_GDRIVE_FOLDER_ID",
		clientID:     "YOUR_OAUTH_CLIENT_ID",
		clientSecret: "YOUR_OAUTH_CLIENT_SECRET",
		refreshToken: "YOUR_OAUTH_REFRESH_TOKEN",
		files:        make(map[string]*mockDriveFile),
		validTokens:  make(map[string]bool),
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	t.Cleanup(func() { m.srv.Close() })
	return m
}

func (m *mockGDriveServer) rootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(m.srv.Certificate())
	return pool
}

func (m *mockGDriveServer) fileCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.files)
}

func (m *mockGDriveServer) putDirect(key string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.mu.Lock()
	m.nextID++
	id := fmt.Sprintf("file-%d", m.nextID)
	m.files[id] = &mockDriveFile{
		id:            id,
		name:          encodeDriveName(key),
		parents:       []string{m.folderID},
		appProperties: map[string]string{"k": key},
		data:          cp,
		modTime:       time.Now().UTC(),
	}
	m.mu.Unlock()
}

func (m *mockGDriveServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" && r.Method == http.MethodPost {
		m.handleToken(w, r)
		return
	}

	// Authenticate Bearer token
	auth := r.Header.Get("Authorization")
	tok := strings.TrimPrefix(auth, "Bearer ")
	m.mu.Lock()
	valid := strings.HasPrefix(auth, "Bearer ") && m.validTokens[tok]
	m.mu.Unlock()
	if !valid {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if m.inject429Left.Add(-1) >= 0 {
		w.Header().Set("Retry-After", "0")
		http.Error(w, "rateLimitExceeded", http.StatusTooManyRequests)
		return
	}
	if m.inject503Left.Add(-1) >= 0 {
		w.Header().Set("Retry-After", "0")
		http.Error(w, "backendError", http.StatusServiceUnavailable)
		return
	}

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
		m.handleUpload(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
		m.handleList(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
		m.handleDownload(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
		m.handleDelete(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (m *mockGDriveServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("client_id") != m.clientID ||
		r.Form.Get("client_secret") != m.clientSecret ||
		r.Form.Get("refresh_token") != m.refreshToken ||
		r.Form.Get("grant_type") != "refresh_token" {
		http.Error(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	m.tokenRefreshes.Add(1)
	m.mu.Lock()
	m.tokenSeq++
	tok := fmt.Sprintf("access-token-%d", m.tokenSeq)
	m.validTokens[tok] = true
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": tok,
		"expires_in":   3600,
		"token_type":   "Bearer",
	})
}

func (m *mockGDriveServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		http.Error(w, "bad multipart", http.StatusBadRequest)
		return
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	part1, err := mr.NextPart()
	if err != nil {
		http.Error(w, "missing meta part", http.StatusBadRequest)
		return
	}
	metaBytes, err := io.ReadAll(part1)
	if err != nil {
		http.Error(w, "read meta", http.StatusBadRequest)
		return
	}
	var meta struct {
		Name          string            `json:"name"`
		Parents       []string          `json:"parents"`
		AppProperties map[string]string `json:"appProperties"`
	}
	if uerr := json.Unmarshal(metaBytes, &meta); uerr != nil {
		http.Error(w, "bad meta json", http.StatusBadRequest)
		return
	}
	part2, err := mr.NextPart()
	if err != nil {
		http.Error(w, "missing media part", http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(part2)
	if err != nil {
		http.Error(w, "read media", http.StatusBadRequest)
		return
	}

	n := m.uploadCount.Add(1)
	m.mu.Lock()
	m.nextID++
	id := fmt.Sprintf("file-%d", m.nextID)
	m.files[id] = &mockDriveFile{
		id:            id,
		name:          meta.Name,
		parents:       meta.Parents,
		appProperties: meta.AppProperties,
		data:          data,
		modTime:       time.Now().UTC(),
	}
	shouldFalseFail := false
	if ffEvery := m.falseFailUploadEvery.Load(); ffEvery > 0 && n%ffEvery == 0 &&
		(m.falseFailKeyContains == "" || strings.Contains(meta.AppProperties["k"], m.falseFailKeyContains)) {
		ffKey := meta.AppProperties["k"]
		if ffKey == "" {
			ffKey = meta.Name
		}
		if !m.falseFailedKeys[ffKey] {
			if m.falseFailedKeys == nil {
				m.falseFailedKeys = make(map[string]bool)
			}
			m.falseFailedKeys[ffKey] = true
			shouldFalseFail = true
		}
	}
	m.mu.Unlock()

	if shouldFalseFail {
		w.Header().Set("Retry-After", "0")
		http.Error(w, "backendError", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":   id,
		"size": strconv.Itoa(len(data)),
	})
}

// parseMockNameFilter extracts the unescaped literal from `name='...'` if present.
func parseMockNameFilter(q string) (string, bool) {
	idx := strings.Index(q, "name='")
	if idx < 0 {
		return "", false
	}
	s := q[idx+len("name='"):]
	var sb strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			sb.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' {
			return sb.String(), true
		}
		sb.WriteByte(c)
	}
	return "", false
}

func parseMockContainsFilter(q string) (string, bool) {
	idx := strings.Index(q, "name contains '")
	if idx < 0 {
		return "", false
	}
	s := q[idx+len("name contains '"):]
	var sb strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			sb.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' {
			return sb.String(), true
		}
		sb.WriteByte(c)
	}
	return "", false
}

func (m *mockGDriveServer) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	orderBy := r.URL.Query().Get("orderBy")
	pageToken := r.URL.Query().Get("pageToken")
	pageSize := 1000
	if ps := r.URL.Query().Get("pageSize"); ps != "" {
		if parsed, err := strconv.Atoi(ps); err == nil && parsed > 0 {
			pageSize = parsed
		}
	}

	nameFilter, hasName := parseMockNameFilter(q)
	containsFilter, hasContains := parseMockContainsFilter(q)

	m.mu.Lock()
	m.lastListQueries = append(m.lastListQueries, q)
	if m.listPageCap > 0 && pageSize > m.listPageCap {
		pageSize = m.listPageCap
	}
	ignoreContains := m.ignoreContainsQ

	matched := make([]*mockDriveFile, 0, len(m.files))
	for _, f := range m.files {
		if hasName && f.name != nameFilter {
			continue
		}
		if hasContains && !ignoreContains && !strings.Contains(f.name, containsFilter) {
			continue
		}
		matched = append(matched, f)
	}
	if strings.Contains(orderBy, "modifiedTime desc") {
		sort.Slice(matched, func(i, j int) bool {
			if !matched[i].modTime.Equal(matched[j].modTime) {
				return matched[i].modTime.After(matched[j].modTime)
			}
			return matched[i].id > matched[j].id
		})
	} else {
		// Sort by creation order (name/id) so newly added files appear at the end.
		sort.Slice(matched, func(i, j int) bool {
			if matched[i].name != matched[j].name {
				return matched[i].name < matched[j].name
			}
			return matched[i].id < matched[j].id
		})
	}

	offset := 0
	if pageToken != "" {
		if parsed, err := strconv.Atoi(pageToken); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	if offset > len(matched) {
		offset = len(matched)
	}
	end := offset + pageSize
	nextToken := ""
	if end < len(matched) {
		nextToken = strconv.Itoa(end)
	} else {
		end = len(matched)
	}

	items := make([]driveFileItem, 0, end-offset)
	for _, f := range matched[offset:end] {
		items = append(items, driveFileItem{
			ID:            f.id,
			Name:          f.name,
			Size:          strconv.Itoa(len(f.data)),
			ModifiedTime:  f.modTime.UTC().Format(time.RFC3339Nano),
			AppProperties: f.appProperties,
		})
	}
	m.mu.Unlock()

	resp := map[string]any{"files": items}
	if nextToken != "" {
		resp["nextPageToken"] = nextToken
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockGDriveServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
	m.mu.Lock()
	f, ok := m.files[id]
	m.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	m.mediaDownloads.Add(1)
	w.Header().Set("Content-Length", strconv.Itoa(len(f.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(f.data)
}

func (m *mockGDriveServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
	m.deleteCount.Add(1)
	m.mu.Lock()
	delete(m.files, id)
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func newTestGDriveBackend(t *testing.T, mock *mockGDriveServer, clock func() time.Time) *GDriveBackend {
	t.Helper()
	b, err := NewGDriveBackend(GDriveConfig{
		FolderID:     mock.folderID,
		ClientID:     mock.clientID,
		ClientSecret: mock.clientSecret,
		RefreshToken: mock.refreshToken,
		TokenURL:     mock.srv.URL + "/token",
		APIBaseURL:   mock.srv.URL,
		Fingerprint:  "chrome",
		RootCAs:      mock.rootCAs(),
		Clock:        clock,
	})
	if err != nil {
		t.Fatalf("NewGDriveBackend: %v", err)
	}
	return b
}

func TestGDriveOAuthSingleflightAndRefresh(t *testing.T) {
	t.Parallel()
	mock := newMockGDriveServer(t)

	var mu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	b := newTestGDriveBackend(t, mock, clock)
	defer func() { _ = b.Close() }()

	// 10 concurrent goroutines requesting access token MUST trigger exactly 1 OAuth refresh.
	const workers = 10
	var wg sync.WaitGroup
	tokens := make([]string, workers)
	errs := make([]error, workers)
	startCh := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			tokens[idx], errs[idx] = b.getAccessToken(context.Background())
		}(i)
	}
	close(startCh)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d err: %v", i, errs[i])
		}
		if tokens[i] != tokens[0] || tokens[i] == "" {
			t.Fatalf("worker %d token = %q, want %q", i, tokens[i], tokens[0])
		}
	}
	if got := mock.tokenRefreshes.Load(); got != 1 {
		t.Fatalf("tokenRefreshes = %d, want exactly 1 under 10 concurrent callers", got)
	}

	// Advance clock to 30s before expiry (within 60s refresh margin) -> must refresh.
	mu.Lock()
	curTime = curTime.Add(3570 * time.Second)
	mu.Unlock()
	tok2, err := b.getAccessToken(context.Background())
	if err != nil {
		t.Fatalf("second getAccessToken: %v", err)
	}
	if tok2 == tokens[0] {
		t.Fatalf("expected refreshed token, got same %q", tok2)
	}
	if got := mock.tokenRefreshes.Load(); got != 2 {
		t.Fatalf("tokenRefreshes = %d, want 2 after proactive refresh", got)
	}
}

func TestGDriveQueryEscapingAnd429RetryAndOversized(t *testing.T) {
	t.Parallel()
	mock := newMockGDriveServer(t)
	b := newTestGDriveBackend(t, mock, nil)
	defer func() { _ = b.Close() }()

	if escaped := escapeDriveQuery(`a'b\c`); escaped != `a\'b\\c` {
		t.Fatalf("escapeDriveQuery = %q, want %q", escaped, `a\'b\\c`)
	}

	ctx := context.Background()

	// Special characters in key + 429 Retry-After recovery.
	specialKey := `sync/u/user'1\test/c2s/000000000001`
	payload := []byte("special-key-payload")
	mock.inject429Left.Store(2)
	if err := b.Put(ctx, specialKey, payload); err != nil {
		t.Fatalf("Put with 429 retry failed: %v", err)
	}
	// Clear cache to force Drive `q` lookup with escaped special characters.
	b.cacheDelete(specialKey)
	got, sz, found, err := b.Get(ctx, specialKey, 1024)
	if err != nil || !found || sz != int64(len(payload)) || !bytes.Equal(got, payload) {
		t.Fatalf("Get specialKey = (%q, %d, %v, %v)", got, sz, found, err)
	}

	// Oversized object rejected BEFORE alt=media download, then deleted via DeleteBatch.
	const maxBytes = 2048
	oversizedKey := "sync/k/oversized-test"
	mock.putDirect(oversizedKey, make([]byte, maxBytes+100))
	mock.mediaDownloads.Store(0)
	data, size, found, err := b.Get(ctx, oversizedKey, maxBytes)
	if !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("Get oversized err = %v, want ErrObjectTooLarge", err)
	}
	if !found || size != maxBytes+100 || data != nil {
		t.Fatalf("Get oversized = (data=%v, size=%d, found=%v)", data != nil, size, found)
	}
	if dl := mock.mediaDownloads.Load(); dl != 0 {
		t.Fatalf("expected 0 alt=media downloads for oversized file, got %d", dl)
	}

	if err := b.DeleteBatch(ctx, []string{specialKey, oversizedKey}); err != nil {
		t.Fatalf("DeleteBatch: %v", err)
	}
	if mock.fileCount() != 0 {
		t.Fatalf("remaining files = %d, want 0", mock.fileCount())
	}
}

func TestGDriveFullDuplexXDropTransfer(t *testing.T) {
	t.Parallel()
	mock := newMockGDriveServer(t)
	cliBackend := newTestGDriveBackend(t, mock, nil)
	srvBackend := newTestGDriveBackend(t, mock, nil)
	sctx, srvPub, psks := makeTestServerCtx(t, 2)

	cfg := fastTestXDropConfig()
	srv, err := NewServerListener(ServerConfig{
		Config:    cfg,
		Backend:   srvBackend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatalf("NewServerListener: %v", err)
	}
	defer func() { _ = srv.Close() }()

	cli, err := NewClientTransport(ClientConfig{
		Config:       cfg,
		Backend:      cliBackend,
		ServerPubKey: srvPub,
		PSK:          psks[0][:],
	})
	if err != nil {
		t.Fatalf("NewClientTransport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cLink, err := cli.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink: %v", err)
	}
	if serr := cLink.SendBatch(ctx, []byte("gdrive-hello")); serr != nil {
		t.Fatalf("SendBatch knock: %v", serr)
	}
	sLink, err := srv.AcceptLink(ctx)
	if err != nil {
		t.Fatalf("AcceptLink: %v", err)
	}
	buf := make([]byte, 256<<10)
	n, err := sLink.RecvBatch(ctx, buf)
	if err != nil || string(buf[:n]) != "gdrive-hello" {
		t.Fatalf("server RecvBatch knock = (%q, %v)", buf[:n], err)
	}

	// 2 MiB DL + 1 MiB UL full-duplex with 100% SHA-256 verification.
	const dlBytes = 2 << 20
	const ulBytes = 1 << 20
	const chunkSize = 16 << 10

	dlData := make([]byte, dlBytes)
	ulData := make([]byte, ulBytes)
	if _, rerr := rand.Read(dlData); rerr != nil {
		t.Fatal(rerr)
	}
	if _, rerr := rand.Read(ulData); rerr != nil {
		t.Fatal(rerr)
	}
	wantDL := sha256.Sum256(dlData)
	wantUL := sha256.Sum256(ulData)

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for off := 0; off < len(dlData); off += chunkSize {
			end := min(off+chunkSize, len(dlData))
			if werr := sLink.SendBatch(ctx, dlData[off:end]); werr != nil {
				errCh <- fmt.Errorf("server send dl: %w", werr)
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		h := sha256.New()
		rb := make([]byte, 256<<10)
		got := 0
		for got < dlBytes {
			rn, rerr := cLink.RecvBatch(ctx, rb)
			if rerr != nil {
				errCh <- fmt.Errorf("client recv dl: %w", rerr)
				return
			}
			h.Write(rb[:rn])
			got += rn
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		if sum != wantDL {
			errCh <- errors.New("gdrive DL SHA-256 mismatch")
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for off := 0; off < len(ulData); off += chunkSize {
			end := min(off+chunkSize, len(ulData))
			if werr := cLink.SendBatch(ctx, ulData[off:end]); werr != nil {
				errCh <- fmt.Errorf("client send ul: %w", werr)
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		h := sha256.New()
		rb := make([]byte, 256<<10)
		got := 0
		for got < ulBytes {
			rn, rerr := sLink.RecvBatch(ctx, rb)
			if rerr != nil {
				errCh <- fmt.Errorf("server recv ul: %w", rerr)
				return
			}
			h.Write(rb[:rn])
			got += rn
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		if sum != wantUL {
			errCh <- errors.New("gdrive UL SHA-256 mismatch")
		}
	}()

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	_ = cLink.Close()
	_ = sLink.Close()
	_ = cli.Close()
	_ = srv.Close()

	if rem := mock.fileCount(); rem != 0 {
		t.Fatalf("remaining files in mock Drive after Close = %d, want 0", rem)
	}
}

func TestGDriveListFiltersAndPaginatesPast300Files(t *testing.T) {
	t.Parallel()

	mock := newMockGDriveServer(t)
	// Force pagination with 200 items per page and also simulate Drive returning
	// false-positive `contains` matches before the real knock files on page 2.
	mock.listPageCap = 200
	mock.ignoreContainsQ = true

	// Add 350 c2s/s2c files that sort BEFORE xdrop_k_ (e.g., xdrop_a_c2s_... or xdrop_0_...)
	// Wait: in ASCII, 'a' < 'k' < 'u', so put 350 files with names sorting before xdrop_k_
	// (e.g., xdrop/a/c2s/000000000000..000000000349) so all 5 knock files land on page 2!
	for i := 0; i < 350; i++ {
		dir := "c2s"
		if i%2 == 1 {
			dir = "s2c"
		}
		key := fmt.Sprintf("xdrop/a/%s/%012d", dir, i)
		mock.putDirect(key, []byte("seg"))
	}
	wantKnocks := make(map[string]bool)
	for i := 0; i < 5; i++ {
		k := fmt.Sprintf("xdrop/k/user%d-link%d", i, i)
		mock.putDirect(k, []byte("knock"))
		wantKnocks[k] = true
	}

	b := newTestGDriveBackend(t, mock, nil)
	ctx := context.Background()

	items, err := b.List(ctx, "xdrop/k/", 256)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 5 {
		t.Fatalf("List returned %d items, want 5 knock files", len(items))
	}
	for _, it := range items {
		if !wantKnocks[it.Key] {
			t.Fatalf("unexpected key %q in List result", it.Key)
		}
	}

	// Verify Drive query q included name contains 'xdrop_k_'.
	mock.mu.Lock()
	queries := append([]string(nil), mock.lastListQueries...)
	mock.mu.Unlock()
	if len(queries) < 2 {
		t.Fatalf("expected >= 2 paginated List requests, got %d", len(queries))
	}
	for i, q := range queries {
		if !strings.Contains(q, "name contains 'xdrop_k_'") {
			t.Fatalf("query[%d] = %q, missing name contains 'xdrop_k_'", i, q)
		}
	}
}

func (m *mockGDriveServer) putDirectWithTime(key string, data []byte, mod time.Time) {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.mu.Lock()
	m.nextID++
	id := fmt.Sprintf("file-%d", m.nextID)
	m.files[id] = &mockDriveFile{
		id:            id,
		name:          encodeDriveName(key),
		parents:       []string{m.folderID},
		appProperties: map[string]string{"k": key},
		data:          cp,
		modTime:       mod,
	}
	m.mu.Unlock()
}

func TestGDriveDuplicateFilenamesReadsNewestAndDeletesAll(t *testing.T) {
	t.Parallel()

	mock := newMockGDriveServer(t)
	now := time.Now().UTC()
	// Insert old file first and newer file second with the exact same key/filename.
	mock.putDirectWithTime("xdrop/k/user-dup", []byte("old-knock"), now.Add(-10*time.Second))
	mock.putDirectWithTime("xdrop/k/user-dup", []byte("new-knock"), now)

	b := newTestGDriveBackend(t, mock, nil)
	ctx := context.Background()

	got, _, found, err := b.Get(ctx, "xdrop/k/user-dup", 4096)
	if err != nil || !found {
		t.Fatalf("Get duplicate: found=%v err=%v", found, err)
	}
	if string(got) != "new-knock" {
		t.Fatalf("Get duplicate returned %q, want newest %q", string(got), "new-knock")
	}

	// Overwriting knock key must not return stale cached ID.
	mock.putDirectWithTime("xdrop/k/user-dup", []byte("newest-knock"), now.Add(5*time.Second))
	got2, _, found2, err := b.Get(ctx, "xdrop/k/user-dup", 4096)
	if err != nil || !found2 || string(got2) != "newest-knock" {
		t.Fatalf("Get updated knock = (%q, %v, %v), want newest-knock", string(got2), found2, err)
	}

	// DeleteBatch MUST remove ALL duplicate file IDs with that name.
	if err := b.DeleteBatch(ctx, []string{"xdrop/k/user-dup"}); err != nil {
		t.Fatalf("DeleteBatch duplicate: %v", err)
	}
	if rem := mock.fileCount(); rem != 0 {
		t.Fatalf("remaining files after DeleteBatch on duplicates = %d, want 0", rem)
	}
}

func newDistinctTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "token-test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, der
}

func TestGDriveSeparateTokenAndAPICertPins(t *testing.T) {
	t.Parallel()

	apiMock := newMockGDriveServer(t)
	tokenSrv, tokCertDER := newDistinctTLSServer(t, http.HandlerFunc(apiMock.handleToken))

	apiPinBytes := sha256.Sum256(apiMock.srv.Certificate().Raw)
	tokPinBytes := sha256.Sum256(tokCertDER)
	apiPin := hex.EncodeToString(apiPinBytes[:])
	tokPin := hex.EncodeToString(tokPinBytes[:])
	if apiPin == tokPin {
		t.Fatalf("expected distinct self-signed certs for token and API servers")
	}

	b, err := NewGDriveBackend(GDriveConfig{
		FolderID:           apiMock.folderID,
		ClientID:           apiMock.clientID,
		ClientSecret:       apiMock.clientSecret,
		RefreshToken:       apiMock.refreshToken,
		TokenURL:           tokenSrv.URL + "/token",
		APIBaseURL:         apiMock.srv.URL,
		Fingerprint:        "chrome",
		TLSCertSHA256:      apiPin,
		TokenTLSCertSHA256: tokPin,
	})
	if err != nil {
		t.Fatalf("NewGDriveBackend: %v", err)
	}
	defer func() { _ = b.Close() }()

	if perr := b.Put(context.Background(), "xdrop/pin-test", []byte("pinned-ok")); perr != nil {
		t.Fatalf("Put with separate token and API cert pins failed: %v", perr)
	}
	got, _, found, err := b.Get(context.Background(), "xdrop/pin-test", 4096)
	if err != nil || !found || string(got) != "pinned-ok" {
		t.Fatalf("Get with separate pins = (%q, %v, %v), want pinned-ok", string(got), found, err)
	}
}

func TestGDriveRetriesTransient503OnPut(t *testing.T) {
	t.Parallel()

	mock := newMockGDriveServer(t)
	mock.inject503Left.Store(2)

	b := newTestGDriveBackend(t, mock, nil)
	if err := b.Put(context.Background(), "xdrop/retry503", []byte("after-503")); err != nil {
		t.Fatalf("Put after two 503 responses failed: %v", err)
	}
	got, _, found, err := b.Get(context.Background(), "xdrop/retry503", 4096)
	if err != nil || !found || string(got) != "after-503" {
		t.Fatalf("Get after 503 retry = (%q, %v, %v), want after-503", string(got), found, err)
	}
}
