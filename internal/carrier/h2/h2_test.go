package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func generateTestCertFiles(t *testing.T, sni string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{sni},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if werr := os.WriteFile(certPath, certPEM, 0600); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(keyPath, keyPEM, 0600); werr != nil {
		t.Fatal(werr)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

var errFakeReadDeadline = errors.New("fake read deadline exceeded")

type fakeReadDeadlineState struct {
	mu         sync.Mutex
	deadlineCh chan struct{}
	gen        uint64
}

func (s *fakeReadDeadlineState) setReadDeadline(deadline time.Time) error {
	s.mu.Lock()
	s.gen++
	gen := s.gen
	if deadline.IsZero() {
		s.deadlineCh = nil
		s.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	s.deadlineCh = ch
	d := time.Until(deadline)
	s.mu.Unlock()
	if d <= 0 {
		close(ch)
		return nil
	}
	time.AfterFunc(d, func() {
		s.mu.Lock()
		if s.gen == gen && s.deadlineCh == ch {
			close(ch)
		}
		s.mu.Unlock()
	})
	return nil
}

type fakeDeadlineBody struct {
	state     *fakeReadDeadlineState
	closedCh  chan struct{}
	closeOnce sync.Once
}

func newFakeDeadlineBody(state *fakeReadDeadlineState) *fakeDeadlineBody {
	return &fakeDeadlineBody{state: state, closedCh: make(chan struct{})}
}

func (b *fakeDeadlineBody) Read([]byte) (int, error) {
	for {
		b.state.mu.Lock()
		deadlineCh := b.state.deadlineCh
		b.state.mu.Unlock()
		if deadlineCh != nil {
			select {
			case <-deadlineCh:
				return 0, errFakeReadDeadline
			case <-b.closedCh:
				return 0, io.EOF
			}
		}
		select {
		case <-b.closedCh:
			return 0, io.EOF
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (b *fakeDeadlineBody) Close() error {
	b.closeOnce.Do(func() { close(b.closedCh) })
	return nil
}

type deadlineSupportRecorder struct {
	*httptest.ResponseRecorder
	state *fakeReadDeadlineState
}

func (w *deadlineSupportRecorder) SetReadDeadline(deadline time.Time) error {
	return w.state.setReadDeadline(deadline)
}
func (w *deadlineSupportRecorder) SetWriteDeadline(time.Time) error { return nil }

func startH2TestServer(ctx context.Context, t *testing.T, path string) (
	addr string,
	sni string,
	pub []byte,
	psk []byte,
	rootCAs *x509.CertPool,
	registry *mux.ServerRegistry,
	srv *Server,
) {
	t.Helper()
	sni = "edge.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk = make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	var pskArr [crypto.PSKLen]byte
	copy(pskArr[:], psk)
	srvCtx, err := crypto.NewServerContextWithUsers(privKey.Bytes(), []crypto.UserCredential{{
		Name:   "default",
		PSK:    pskArr,
		UserID: crypto.DeriveUserID(pskArr[:]),
	}})
	if err != nil {
		t.Fatal(err)
	}

	registry = mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				_, _ = io.Copy(st, st)
				st.CloseWithReason(mux.CloseEOF)
			}()
		},
		AcceptUDP: func(f *mux.UDPFlow) {
			go func() {
				defer func() { _ = f.Close() }()
				for {
					pkt, ok := f.Recv(ctx)
					if !ok {
						return
					}
					_ = f.SendFromAddrPort(netip.MustParseAddr("127.0.0.1"), 9000, pkt.Payload())
					pkt.Release()
				}
			}()
		},
		ScanInterval: 20 * time.Millisecond,
	})
	registry.RegisterUsers([]string{"default"})

	srv, err = NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		Path:      path,
		TLSCert:   certPath,
		TLSKey:    keyPath,
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = srv.ServeListener(ctx, ln)
	}()
	return ln.Addr().String(), sni, privKey.PublicKey().Bytes(), psk, rootCAs, registry, srv
}

func TestH2StreamModeAndSplitModeE2E(t *testing.T) {
	for _, splitMode := range []bool{false, true} {
		name := "stream"
		if splitMode {
			name = "split"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			secretPath := "/v2-carrier-e2e"
			addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
			defer func() {
				_ = srv.Close()
				_ = registry.Close()
			}()

			var dialMu sync.Mutex
			var dialedTCP []net.Conn
			h2Streams := 2
			if splitMode {
				h2Streams = 4 // each split link consumes 2 HTTP/2 streams (GET + POST)
			}
			var dialCount atomic.Int32
			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:   addr,
				ServerPubKey: pub,
				PSK:          psk,
				SNI:          sni,
				Path:         secretPath,
				SplitMode:    splitMode,
				Fingerprint:  "chrome",
				H2Streams:    h2Streams,
				RootCAs:      rootCAs,
				DialBase: func(dctx context.Context, network, target string) (net.Conn, error) {
					var d net.Dialer
					c, derr := d.DialContext(dctx, network, target)
					if derr == nil {
						dialMu.Lock()
						dialedTCP = append(dialedTCP, c)
						dialMu.Unlock()
						dialCount.Add(1)
					}
					return c, derr
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			mode := crypto.CarrierH2Stream
			if splitMode {
				mode = crypto.CarrierH2Split
			}
			sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
				Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
					lnk, derr := tr.DialLink(dctx, role)
					if derr != nil {
						return nil, nil, nil, 0, derr
					}
					sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pub, psk, sid, mode, crypto.CipherChaCha20Poly1305)
					if herr != nil {
						_ = lnk.Close()
						return nil, nil, nil, 0, herr
					}
					return lnk, sealer, opener, rtt, nil
				},
				SessionID:       sid,
				PoolSize:        2,
				ScanInterval:    20 * time.Millisecond,
				IdlePoolTimeout: 30 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			if serr := sess.Start(); serr != nil {
				t.Fatal(serr)
			}
			defer func() { _ = sess.Close() }()

			// 1. Half-close TCP echo.
			st1, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 443}, []byte("half-close-init|"))
			if err != nil {
				t.Fatal(err)
			}
			if _, werr := st1.Write([]byte("second-part")); werr != nil {
				t.Fatal(werr)
			}
			_ = st1.CloseWrite()
			got1, err := io.ReadAll(st1)
			_ = st1.Close()
			if err != nil || string(got1) != "half-close-init|second-part" {
				t.Fatalf("half-close echo mismatch: got=%q err=%v", got1, err)
			}

			// 2. FullCone UDP round-trip.
			uf, err := sess.OpenUDPFlow()
			if err != nil {
				t.Fatal(err)
			}
			if serr := uf.SendTo(mux.Target{AddrType: 0x01, Host: "1.1.1.1", Port: 53}, []byte("dns-ping")); serr != nil {
				t.Fatal(serr)
			}
			pkt, ok := uf.Recv(ctx)
			if !ok {
				t.Fatal("udp recv closed unexpectedly")
			}
			gotUDP := string(pkt.Payload())
			pkt.Release()
			_ = uf.Close()
			if gotUDP != "dns-ping" {
				t.Fatalf("udp echo = %q, want dns-ping", gotUDP)
			}

			// 3. 2 MiB bulk stream with forced TCP connection kill mid-transfer.
			bulkSize := 2 << 20
			payload := make([]byte, bulkSize)
			if _, rerr := rand.Read(payload); rerr != nil {
				t.Fatal(rerr)
			}
			wantSum := sha256.Sum256(payload)

			stBulk, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 80}, nil)
			if err != nil {
				t.Fatal(err)
			}

			go func() {
				chunk := 32 << 10
				killed := false
				for off := 0; off < len(payload); off += chunk {
					end := off + chunk
					if end > len(payload) {
						end = len(payload)
					}
					if _, werr := stBulk.Write(payload[off:end]); werr != nil {
						return
					}
					if !killed && off >= bulkSize/3 {
						killed = true
						dialMu.Lock()
						if len(dialedTCP) > 0 {
							_ = dialedTCP[0].Close()
						}
						dialMu.Unlock()
					}
				}
				_ = stBulk.CloseWrite()
			}()

			recvBulk, err := io.ReadAll(stBulk)
			_ = stBulk.Close()
			if err != nil {
				t.Fatalf("bulk ReadAll after mid-transfer kill failed: %v", err)
			}
			gotSum := sha256.Sum256(recvBulk)
			if gotSum != wantSum {
				t.Fatalf("bulk SHA-256 mismatch: len=%d want=%d", len(recvBulk), len(payload))
			}
		})
	}
}

func TestH2ActiveProbingIndistinguishability(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	secretPath := "/secret-probe-check"
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: sni,
				RootCAs:    rootCAs,
				MinVersion: tls.VersionTLS13,
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}
	baseURL := "https://" + addr

	doProbe := func(req *http.Request) (int, string, string, []byte) {
		req.Host = sni
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("probe %s %s failed: %v", req.Method, req.URL.Path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, rerr := io.ReadAll(resp.Body)
		if rerr != nil {
			t.Fatalf("read probe body: %v", rerr)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Server"), body
	}

	// Baseline 404 from wrong path.
	reqBase, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/robots.txt", nil)
	baseCode, baseCT, baseSrv, baseBody := doProbe(reqBase)
	if baseCode != http.StatusNotFound {
		t.Fatalf("baseline code = %d, want 404", baseCode)
	}

	assertMatchesBaseline := func(label string, req *http.Request) {
		code, ct, srvHdr, body := doProbe(req)
		if code != baseCode || ct != baseCT || srvHdr != baseSrv || !bytes.Equal(body, baseBody) {
			t.Fatalf("probe %s distinguishable! got=(%d, %q, %q, %q) want=(%d, %q, %q, %q)",
				label, code, ct, srvHdr, body, baseCode, baseCT, baseSrv, baseBody)
		}
	}

	// 1. Secret path GET without auth header.
	r1, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+secretPath, nil)
	assertMatchesBaseline("GET secret path no init", r1)

	// 2. Secret path POST without grpc content-type or token.
	r2, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+secretPath, bytes.NewReader([]byte("hello")))
	assertMatchesBaseline("POST secret path plain", r2)

	// 3. Secret path POST grpc with malformed length prefix + garbage.
	var garbage [20]byte
	garbage[0] = 0x00
	binary.BigEndian.PutUint32(garbage[1:5], 12)
	r3, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+secretPath, bytes.NewReader(garbage[:]))
	r3.Header.Set("Content-Type", "application/grpc")
	assertMatchesBaseline("POST grpc garbage", r3)

	// 4. Secret path POST grpc with wrong-PSK ClientInit.
	sid, _ := crypto.GenerateSessionID()
	wrongPSK := make([]byte, crypto.PSKLen)
	wrongInit, _, err := crypto.BuildClientInit(pub, wrongPSK, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	var grpcWrong bytes.Buffer
	_ = writeMessage(&grpcWrong, nil, true, wrongInit)
	r4, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+secretPath, &grpcWrong)
	r4.Header.Set("Content-Type", "application/grpc")
	assertMatchesBaseline("POST grpc wrong PSK", r4)

	// 5. Split GET with invalid _sid cookie.
	r5, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+secretPath, nil)
	r5.Header.Set("Cookie", gateCookieName+"=not_a_valid_96_char_gate_token")
	assertMatchesBaseline("GET split bad cookie", r5)

	// 6. Split POST with invalid _sid cookie.
	r6, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+secretPath, bytes.NewReader([]byte("test")))
	r6.Header.Set("Cookie", gateCookieName+"="+strings.Repeat("A", crypto.GateTokenEncodedLen))
	assertMatchesBaseline("POST split bad cookie", r6)

	// 7. Replayed valid ClientInit over gRPC MUST also return exact 404.
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          sni,
		Path:         secretPath,
		Fingerprint:  "chrome",
		RootCAs:      rootCAs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	// Perform legitimate ClientHandshakeLink capturing init packet via Replay check:
	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	replayPkt, st, err := crypto.BuildClientInit(pub, psk, sid, crypto.RoleBidirectional, lnk.ID(), crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	if serr := lnk.SendBatch(ctx, replayPkt); serr != nil {
		t.Fatal(serr)
	}
	var respBuf [crypto.ServerRespMaxLen + 64]byte
	rn, err := lnk.RecvBatch(ctx, respBuf[:])
	if err != nil {
		t.Fatal(err)
	}
	if aerr := st.AcceptServerResp(respBuf[:rn]); aerr != nil {
		t.Fatal(aerr)
	}
	confPkt, err := st.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	if err := lnk.SendBatch(ctx, confPkt); err != nil {
		t.Fatal(err)
	}
	// Wait until the server finishes reading ClientConfirm and commits the nonce to ReplayCache
	// (buffered client writes return asynchronously once queued).
	commitDeadline := time.Now().Add(2 * time.Second)
	for srv.cfg.SrvCtx.Replay.Len() == 0 && time.Now().Before(commitDeadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if srv.cfg.SrvCtx.Replay.Len() == 0 {
		t.Fatal("timed out waiting for server to commit handshake to replay cache")
	}
	_ = lnk.Close()

	// Replay the exact same ClientInit via raw HTTP/2 probe -> MUST return 404!
	var grpcReplay bytes.Buffer
	_ = writeMessage(&grpcReplay, nil, true, replayPkt)
	r7, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+secretPath, &grpcReplay)
	r7.Header.Set("Content-Type", "application/grpc")
	assertMatchesBaseline("POST grpc replayed ClientInit", r7)
}

func TestH2TLSResumptionUsesPSK(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	secretPath := "/resumption-test"
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	for _, fp := range []string{"chrome", "firefox", "safari", "randomized"} {
		t.Run(fp, func(t *testing.T) {
			var resumeMu sync.Mutex
			var resumedStates []bool

			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:   addr,
				ServerPubKey: pub,
				PSK:          psk,
				SNI:          sni,
				Path:         secretPath,
				Fingerprint:  fp,
				RootCAs:      rootCAs,
				onHandshake: func(didResume bool) {
					resumeMu.Lock()
					resumedStates = append(resumedStates, didResume)
					resumeMu.Unlock()
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}

			// First connection: full handshake -> receives TLS 1.3 NewSessionTicket.
			lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
			if err != nil {
				t.Fatal(err)
			}
			s1, o1, _, err := crypto.ClientHandshakeLink(ctx, lnk1, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
			if err != nil {
				t.Fatal(err)
			}
			s1.ClearKeys()
			o1.ClearKeys()
			_ = lnk1.Close()

			// Wait slightly past idleH2ConnGracePeriod so pool closes conn 1 and
			// forces a fresh TCP+uTLS dial on the next DialLink.
			time.Sleep(idleH2ConnGracePeriod + 150*time.Millisecond)

			lnk2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
			if err != nil {
				t.Fatal(err)
			}
			s2, o2, _, err := crypto.ClientHandshakeLink(ctx, lnk2, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
			if err != nil {
				t.Fatal(err)
			}
			s2.ClearKeys()
			o2.ClearKeys()
			_ = lnk2.Close()

			resumeMu.Lock()
			got := append([]bool(nil), resumedStates...)
			resumeMu.Unlock()
			if len(got) != 2 {
				t.Fatalf("expected 2 handshakes for %s, got %v", fp, got)
			}
			if got[0] {
				t.Fatalf("%s first handshake unexpectedly resumed", fp)
			}
			if !got[1] {
				t.Fatalf("%s second handshake did NOT use TLS 1.3 PSK resumption: %v", fp, got)
			}
		})
	}
}

func TestH2IdleTimeoutClosesUnderlyingConnAndResumes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	secretPath := "/idle-test"
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	var hsCount atomic.Int32
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          sni,
		Path:         secretPath,
		Fingerprint:  "chrome",
		RootCAs:      rootCAs,
		onHandshake:  func(_ bool) { hsCount.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			return lnk, sealer, opener, rtt, nil
		},
		SessionID:       sid,
		PoolSize:        1,
		IdlePoolTimeout: 250 * time.Millisecond,
		PingInterval:    100 * time.Millisecond,
		ScanInterval:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	st1, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 80}, []byte("before-idle"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st1.CloseWrite()
	got1, err := io.ReadAll(st1)
	_ = st1.Close()
	if err != nil || string(got1) != "before-idle" {
		t.Fatalf("before-idle echo = %q, err=%v", got1, err)
	}

	// Wait for idle_pool_timeout -> pool drops to 0 links -> idle h2Conn closes.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tr.mu.Lock()
		nPool := len(tr.pool)
		tr.mu.Unlock()
		if sess.LiveSocketCount() == 0 && nPool == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	tr.mu.Lock()
	nPool := len(tr.pool)
	tr.mu.Unlock()
	if sess.LiveSocketCount() != 0 || nPool != 0 {
		t.Fatalf("expected 0 active links and 0 idle H2 conns, got links=%d h2pool=%d", sess.LiveSocketCount(), nPool)
	}

	// Re-open traffic after full idle teardown: must wake cleanly and resume.
	st2, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 80}, []byte("after-idle"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.CloseWrite()
	got2, err := io.ReadAll(st2)
	_ = st2.Close()
	if err != nil || string(got2) != "after-idle" {
		t.Fatalf("after-idle echo = %q, err=%v", got2, err)
	}
	if got := hsCount.Load(); got < 2 {
		t.Fatalf("expected fresh TLS handshake after idle close, got count=%d", got)
	}
	_ = fmt.Sprintf("verified %d handshakes", hsCount.Load())
}

func TestSplitGETConfirmTimeoutVsPOSTRace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sni := "split.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var pskArr [crypto.PSKLen]byte
	if _, rerr := rand.Read(pskArr[:]); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContextWithUsers(privKey.Bytes(), []crypto.UserCredential{{
		Name:   "default",
		PSK:    pskArr,
		UserID: crypto.DeriveUserID(pskArr[:]),
	}})
	if err != nil {
		t.Fatal(err)
	}

	var accepted atomic.Int32
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "tls",
		Path:           "/split-race",
		TLSCert:        certPath,
		TLSKey:         keyPath,
		ConfirmTimeout: 12 * time.Millisecond,
		SrvCtx:         srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			accepted.Add(1)
			go func() {
				// Simulate brief write/close work under -race on split link.
				_ = link.Close()
				sealer.ClearKeys()
				opener.ClearKeys()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	h2c := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    rootCAs,
				ServerName: sni,
				NextProtos: []string{"h2"},
			},
		},
	}
	defer h2c.CloseIdleConnections()

	pub := privKey.PublicKey().Bytes()
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	u := "https://" + ln.Addr().String() + "/split-race"

	var wg sync.WaitGroup
	for i := 0; i < 36; i++ {
		wg.Add(1)
		go func(iter int) {
			defer wg.Done()
			initPkt, state, berr := crypto.BuildClientInit(pub, pskArr[:], sid, crypto.RoleBidirectional, uint32(iter+1), crypto.CarrierH2Split, crypto.CipherChaCha20Poly1305)
			if berr != nil {
				t.Errorf("BuildClientInit: %v", berr)
				return
			}
			defer state.ClearKeys()

			getTok, pairID, gterr := crypto.BuildHeaderGate(pub, pskArr[:], "/split-race", time.Now())
			if gterr != nil {
				t.Errorf("BuildHeaderGate: %v", gterr)
				return
			}
			postTok, pterr := crypto.BuildHeaderGateWithPairID(pub, pskArr[:], "/split-race", pairID, time.Now())
			if pterr != nil {
				t.Errorf("BuildHeaderGateWithPairID: %v", pterr)
				return
			}

			getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			getReq.Header.Set("Cookie", gateCookieName+"="+getTok)
			getReq.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", iter+1))

			getDone := make(chan struct{})
			respReady := make(chan []byte, 1)
			go func() {
				defer close(getDone)
				resp, gerr := h2c.Do(getReq)
				if gerr != nil {
					close(respReady)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				var tmp [2048]byte
				n, rerr := readMessage(resp.Body, false, tmp[:])
				if rerr == nil && n > 0 {
					respReady <- append([]byte(nil), tmp[:n]...)
				} else {
					close(respReady)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
			}()

			// Wait around ConfirmTimeout (12ms) to hit confirmTimer vs takePendingSplit race window.
			time.Sleep(time.Duration(8+(iter%9)) * time.Millisecond)

			pr, pw := io.Pipe()
			postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, pr)
			postReq.Header.Set("Cookie", gateCookieName+"="+postTok)
			postReq.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", iter+1))
			postDone := make(chan int, 1)
			go func() {
				presp, perr := h2c.Do(postReq)
				if perr != nil {
					postDone <- 0
					return
				}
				_, _ = io.Copy(io.Discard, presp.Body)
				_ = presp.Body.Close()
				postDone <- presp.StatusCode
			}()

			// Send ClientInit inside POST body first, then ServerResp/ClientConfirm.
			var initHdr [4]byte
			binary.BigEndian.PutUint32(initHdr[:], uint32(len(initPkt)))
			_, _ = pw.Write(initHdr[:])
			_, _ = pw.Write(initPkt)

			var msg []byte
			var respPkt []byte
			select {
			case respPkt = <-respReady:
			case <-time.After(15 * time.Millisecond):
			}
			if len(respPkt) > 0 && state.AcceptServerResp(respPkt) == nil {
				if confirmPkt, cerr := state.BuildClientConfirm(); cerr == nil {
					msg = confirmPkt
				}
			}
			if len(msg) == 0 {
				msg = make([]byte, crypto.ClientConfirmMinLen)
			}
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(msg)))
			_, _ = pw.Write(hdr[:])
			_, _ = pw.Write(msg)
			_ = pw.Close()

			status := <-postDone
			if status != 0 && status != http.StatusOK && status != http.StatusNotFound {
				t.Errorf("unexpected POST status %d", status)
			}
			<-getDone
		}(i)
	}
	wg.Wait()
	_ = accepted.Load()
}

func TestServerLoopbackPreAuthWithRealIPQuota(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, _, _, _, registry, srv := startH2TestServer(ctx, t, "/loopback-limit")
	srv.cfg.TrustProxyHeaders = true
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	// Distinct X-Real-IP headers forwarded over loopback do not collide.
	var releases []func()
	for i := 0; i < 40; i++ {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://example.invalid/loopback-limit", nil)
		req.RemoteAddr = fmt.Sprintf("127.0.0.1:%d", 10000+i)
		req.Header.Set("X-Real-IP", fmt.Sprintf("203.0.113.%d", i+1))
		rel, ok := srv.acquirePreAuthSlot(req)
		if !ok {
			t.Fatalf("loopback + distinct X-Real-IP slot rejected at %d", i)
		}
		releases = append(releases, rel)
	}
	for _, rel := range releases {
		rel()
	}

	// Non-loopback IP is capped at MaxHandshakesPerIP.
	releases = releases[:0]
	for i := 0; i < srv.cfg.MaxHandshakesPerIP; i++ {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://example.invalid/loopback-limit", nil)
		req.RemoteAddr = fmt.Sprintf("198.51.100.7:%d", 20000+i)
		rel, ok := srv.acquirePreAuthSlot(req)
		if !ok {
			t.Fatalf("non-loopback pre-auth slot rejected early at %d", i)
		}
		releases = append(releases, rel)
	}
	overflowReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://example.invalid/loopback-limit", nil)
	overflowReq.RemoteAddr = "198.51.100.7:29999"
	if _, ok := srv.acquirePreAuthSlot(overflowReq); ok {
		t.Fatal("expected non-loopback IP to hit MaxHandshakesPerIP limit")
	}
	for _, rel := range releases {
		rel()
	}

	// Loopback without X-Real-IP falls into conservative unix-unknown bucket and caps cleanly.
	releases = releases[:0]
	for i := 0; i < srv.cfg.MaxHandshakesPerIP; i++ {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://example.invalid/loopback-limit", nil)
		req.RemoteAddr = fmt.Sprintf("127.0.0.1:%d", 30000+i)
		rel, ok := srv.acquirePreAuthSlot(req)
		if !ok {
			t.Fatalf("unix-unknown pre-auth slot rejected early at %d", i)
		}
		releases = append(releases, rel)
	}
	unkOverflow := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://example.invalid/loopback-limit", nil)
	unkOverflow.RemoteAddr = "127.0.0.1:39999"
	if _, ok := srv.acquirePreAuthSlot(unkOverflow); ok {
		t.Fatal("expected loopback without X-Real-IP to hit unix-unknown limit")
	}
	for _, rel := range releases {
		rel()
	}
}

func TestH2PipeBufferingAndCloseDuringRoundTrip(t *testing.T) {
	// Verify h2Pipe buffers multiple messages without blocking when reader has not started
	// and cleanly unblocks blocked writers on context cancellation without frame corruption.
	p := newH2Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	payload := bytes.Repeat([]byte{0xAB}, 16384)
	for i := 0; i < 6; i++ {
		if err := p.WriteMessage(ctx, true, payload); err != nil {
			t.Fatalf("buffered WriteMessage %d: %v", i, err)
		}
	}

	// Oversized message above h2PipeCap must fail immediately with ErrMessageTooLarge.
	oversized := make([]byte, h2PipeCap+1)
	if err := p.WriteMessage(ctx, false, oversized); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge for oversized payload, got %v", err)
	}

	// Fill remaining capacity until blocked, then test per-call timeout cancellation.
	shortCtx, shortCancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer shortCancel()
	var writeErr error
	for i := 0; i < 64; i++ {
		if err := p.WriteMessage(shortCtx, true, payload); err != nil {
			writeErr = err
			break
		}
	}
	if !errors.Is(writeErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when pipe full, got %v", writeErr)
	}

	// Reading back must preserve exact message boundaries (no partial message from failed write).
	var got [32768]byte
	for i := 0; i < 6; i++ {
		n, err := readMessage(p, true, got[:])
		if err != nil || n != len(payload) || !bytes.Equal(got[:n], payload) {
			t.Fatalf("readMessage %d: n=%d err=%v", i, n, err)
		}
	}
	_ = p.Close()

	// Verify Close() while client link RoundTrip is in flight does not leak or race.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx2, t, "/close-in-flight")
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	for _, splitMode := range []bool{false, true} {
		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   addr,
			ServerPubKey: pub,
			PSK:          psk,
			SNI:          sni,
			Path:         "/close-in-flight",
			Fingerprint:  "chrome",
			RootCAs:      rootCAs,
			SplitMode:    splitMode,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 10; i++ {
			lnk, derr := tr.DialLink(ctx2, carrier.DirectionBidirectional)
			if derr != nil {
				t.Fatalf("DialLink: %v", derr)
			}
			// Trigger RoundTrip asynchronously and immediately close concurrently.
			done := make(chan struct{})
			go func() {
				_ = lnk.SendBatch(ctx2, []byte("invalid-handshake-trigger"))
				close(done)
			}()
			_ = lnk.Close()
			<-done
		}
		_ = tr.Close()
	}
}

func TestH2SingleTCPConnWithPool2Streams2(t *testing.T) {
	for _, splitMode := range []bool{false, true} {
		name := "stream"
		if splitMode {
			name = "split"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			secretPath := "/single-tcp-check"
			addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
			defer func() {
				_ = srv.Close()
				_ = registry.Close()
			}()

			h2Streams := 2
			if splitMode {
				h2Streams = 4 // each split link consumes 2 HTTP/2 streams (GET + POST)
			}
			var dialCount atomic.Int32
			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:   addr,
				ServerPubKey: pub,
				PSK:          psk,
				SNI:          sni,
				Path:         secretPath,
				SplitMode:    splitMode,
				Fingerprint:  "chrome",
				H2Streams:    h2Streams,
				RootCAs:      rootCAs,
				DialBase: func(dctx context.Context, network, targetAddr string) (net.Conn, error) {
					dialCount.Add(1)
					return (&net.Dialer{}).DialContext(dctx, network, targetAddr)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			mode := crypto.CarrierH2Stream
			if splitMode {
				mode = crypto.CarrierH2Split
			}
			sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
				Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
					lnk, derr := tr.DialLink(dctx, role)
					if derr != nil {
						return nil, nil, nil, 0, derr
					}
					sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pub, psk, sid, mode, crypto.CipherAES256GCM)
					if herr != nil {
						_ = lnk.Close()
						return nil, nil, nil, 0, herr
					}
					return lnk, sealer, opener, rtt, nil
				},
				SessionID:       sid,
				PoolSize:        2,
				ScanInterval:    20 * time.Millisecond,
				IdlePoolTimeout: 30 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			if serr := sess.Start(); serr != nil {
				t.Fatal(serr)
			}
			defer func() { _ = sess.Close() }()

			deadline := time.Now().Add(3 * time.Second)
			for sess.LiveSocketCount() < 2 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if sess.LiveSocketCount() != 2 {
				t.Fatalf("LiveSocketCount = %d, want 2", sess.LiveSocketCount())
			}
			if got := dialCount.Load(); got != 1 {
				t.Fatalf("TCP dialCount = %d for pool=2 h2_streams=2 (%s), want exactly 1", got, name)
			}

			st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 443}, []byte("single-tcp-ping"))
			if err != nil {
				t.Fatal(err)
			}
			_ = st.CloseWrite()
			out, err := io.ReadAll(st)
			_ = st.Close()
			if err != nil || string(out) != "single-tcp-ping" {
				t.Fatalf("echo = %q, err=%v", out, err)
			}
		})
	}
}

func TestH2ActiveProbeTimingNoSecretPathOracle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	secretPath := "/v2/oracle-secret"
	addr, sni, _, _, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    rootCAs,
				ServerName: sni,
				NextProtos: []string{"h2"},
			},
		},
	}
	defer client.CloseIdleConnections()

	// Send Slowloris (unclosed pipe) gRPC POST without _sid cookie on BOTH decoy and secret path.
	// Neither may read r.Body or wait for InitTimeout (2s); both must return 404 immediately.
	for _, path := range []string{"/not-a-secret-path", secretPath} {
		pr, pw := io.Pipe()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, pr)
		req.Header.Set("Content-Type", "application/grpc")
		start := time.Now()
		resp, err := client.Do(req)
		elapsed := time.Since(start)
		_ = pw.Close()
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("POST %s status = %d, want 404", path, resp.StatusCode)
		}
		if elapsed > 250*time.Millisecond {
			t.Fatalf("POST %s Slowloris probe took %v, expected immediate <250ms 404 before body read", path, elapsed)
		}
	}
}

func TestH2CloseCancelsPendingRoundTrip(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)

	for _, splitMode := range []bool{false, true} {
		name := "stream"
		if splitMode {
			name = "split"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			reqSeen := make(chan struct{}, 2)
			reqCanceled := make(chan struct{}, 2)
			muxH := http.NewServeMux()
			muxH.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				reqSeen <- struct{}{}
				<-r.Context().Done()
				reqCanceled <- struct{}{}
			})

			ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			var protos http.Protocols
			protos.SetUnencryptedHTTP2(true)
			h2srv := &http.Server{Handler: muxH, Protocols: &protos, ReadHeaderTimeout: 5 * time.Second}
			go func() { _ = h2srv.Serve(ln) }()
			defer func() { _ = h2srv.Close() }()

			tr, err := NewClientTransport(ClientConfig{
				ServerAddr:   ln.Addr().String(),
				ServerPubKey: pub,
				PSK:          psk,
				SNI:          "cancel.example.invalid",
				Path:         "/stall",
				SplitMode:    splitMode,
				PlainHTTP2:   true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()

			lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
			if err != nil {
				t.Fatal(err)
			}
			if serr := lnk.SendBatch(ctx, []byte("trigger-roundtrip")); serr != nil {
				t.Fatal(serr)
			}
			select {
			case <-reqSeen:
			case <-time.After(2 * time.Second):
				t.Fatal("server never received stalled RoundTrip")
			}

			recvDone := make(chan error, 1)
			go func() {
				var buf [128]byte
				_, rerr := lnk.RecvBatch(ctx, buf[:])
				recvDone <- rerr
			}()

			_ = lnk.Close()

			select {
			case <-reqCanceled:
			case <-time.After(2 * time.Second):
				t.Fatal("lnk.Close() did not cancel hung RoundTrip request context")
			}
			select {
			case rerr := <-recvDone:
				if rerr == nil {
					t.Fatal("expected RecvBatch error after Close")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("RecvBatch remained blocked after Close")
			}
		})
	}
}

func TestH2StreamResetDoesNotKillSiblingLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)

	var reqNum atomic.Int32
	muxH := http.NewServeMux()
	muxH.HandleFunc("/rst", func(w http.ResponseWriter, r *http.Request) {
		n := reqNum.Add(1)
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if n == 1 {
			// Isolated stream reset (RST_STREAM) without tearing down TCP/H2 conn.
			panic(http.ErrAbortHandler)
		}
		_ = writeMessage(w, w.(http.Flusher), true, []byte("ok-after-rst"))
	})

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	h2srv := &http.Server{Handler: muxH, Protocols: &protos, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = h2srv.Serve(ln) }()
	defer func() { _ = h2srv.Close() }()

	var dialCount atomic.Int32
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          "rst.example.invalid",
		Path:         "/rst",
		H2Streams:    4,
		PlainHTTP2:   true,
		DialBase: func(dctx context.Context, network, target string) (net.Conn, error) {
			dialCount.Add(1)
			return (&net.Dialer{}).DialContext(dctx, network, target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	l1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	_ = l1.SendBatch(ctx, []byte("one"))
	var buf [64]byte
	if _, rerr := l1.RecvBatch(ctx, buf[:]); rerr == nil {
		t.Fatal("expected RST_STREAM error on first link")
	}
	_ = l1.Close()

	l2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l2.Close() }()
	if serr := l2.SendBatch(ctx, []byte("two")); serr != nil {
		t.Fatal(serr)
	}
	n, err := l2.RecvBatch(ctx, buf[:])
	if err != nil || string(buf[:n]) != "ok-after-rst" {
		t.Fatalf("second link = (%q, %v), want ok-after-rst", buf[:n], err)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialCount = %d, want 1 (isolated RST_STREAM poisoned H2 conn)", got)
	}
}

func TestH2SplitNoCustomInitHeaderAndOrderIndependent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	pub := priv.PublicKey().Bytes()

	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/split-order",
		SplitPath:      "/split-order/u",
		SrvCtx:         srvCtx,
		ConfirmTimeout: 2 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				var buf [128]byte
				_, _ = link.RecvBatch(ctx, buf[:])
				_ = link.Close()
				sealer.ClearKeys()
				opener.ClearKeys()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var customHdrSeen atomic.Bool
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-stream-") {
				customHdrSeen.Store(true)
			}
		}
		srv.ServeHTTP(w, r)
	})
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	h2srv := &http.Server{Handler: wrapped, Protocols: &protos, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = h2srv.Serve(ln) }()
	defer func() { _ = h2srv.Close() }()

	// 1. Standard ClientTransport split mode sends zero X-Stream-* headers.
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: pub,
		PSK:          psk[:],
		SNI:          "split.example.invalid",
		Path:         "/split-order",
		SplitPath:    "/split-order/u",
		SplitMode:    true,
		PlainHTTP2:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := crypto.GenerateSessionID()
	s1, o1, _, err := crypto.ClientHandshakeLink(ctx, lnk, pub, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("ClientHandshakeLink (standard split): %v", err)
	}
	s1.ClearKeys()
	o1.ClearKeys()
	_ = lnk.Close()
	if customHdrSeen.Load() {
		t.Fatal("observed forbidden X-Stream-* header in split mode")
	}

	// 2. Deliberately send POST BEFORE GET (order-independent pairing on PairID).
	h2c := &http.Client{
		Transport: &http.Transport{
			Protocols: &protos,
		},
	}
	defer h2c.CloseIdleConnections()

	initPkt, cst, err := crypto.BuildClientInit(pub, psk[:], sid, crypto.RoleBidirectional, 77, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	defer cst.ClearKeys()

	tokGet, pairID, err := crypto.BuildHeaderGate(pub, psk[:], "/split-order", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tokPost, err := crypto.BuildHeaderGateWithPairID(pub, psk[:], "/split-order/u", pairID, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+"/split-order/u", pr)
	postReq.Header.Set("Cookie", gateCookieName+"="+tokPost)
	type postRes struct {
		status int
		err    error
	}
	postStatus := make(chan postRes, 1)
	postDone := make(chan struct{})
	go func() {
		defer close(postDone)
		presp, perr := h2c.Do(postReq)
		if perr != nil {
			postStatus <- postRes{err: perr}
			return
		}
		postStatus <- postRes{status: presp.StatusCode}
		_, _ = io.Copy(io.Discard, presp.Body)
		_ = presp.Body.Close()
	}()

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(initPkt)))
	_, _ = pw.Write(hdr[:])
	_, _ = pw.Write(initPkt)

	// Give server time to process POST ClientInit and insert into splitWait BEFORE GET arrives.
	time.Sleep(40 * time.Millisecond)

	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+"/split-order", nil)
	getReq.Header.Set("Cookie", gateCookieName+"="+tokGet)
	gresp, err := h2c.Do(getReq)
	if err != nil {
		t.Fatalf("delayed GET failed: %v", err)
	}
	defer func() { _ = gresp.Body.Close() }()
	if gresp.StatusCode != http.StatusOK {
		t.Fatalf("delayed GET status = %d, want 200", gresp.StatusCode)
	}
	var rbuf [crypto.ServerRespMaxLen + 64]byte
	rn, err := readMessage(gresp.Body, false, rbuf[:])
	if err != nil {
		t.Fatalf("read ServerResp from delayed GET: %v", err)
	}
	if aerr := cst.AcceptServerResp(rbuf[:rn]); aerr != nil {
		t.Fatalf("AcceptServerResp: %v", aerr)
	}
	confPkt, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(hdr[:], uint32(len(confPkt)))
	_, _ = pw.Write(hdr[:])
	_, _ = pw.Write(confPkt)

	// Wait for the server's 200 OK response headers before closing the POST uplink
	// so OnLink's EOF-triggered link.Close() cannot race with early response delivery.
	res := <-postStatus
	_ = pw.Close()
	<-postDone
	if res.err != nil || res.status != http.StatusOK {
		t.Fatalf("POST status = %d (err=%v), want 200", res.status, res.err)
	}
}

func TestH2PreAuthPerIPBehindUnixSocketWithXRealIP(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	pub := priv.PublicKey().Bytes()

	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen:             "unix:/tmp/xwall-test-unix-ip.sock",
		Transport:          "h2c",
		Path:               "/unix-ip",
		SrvCtx:             srvCtx,
		MaxHandshakesPerIP: 2,
		InitTimeout:        5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			sealer.ClearKeys()
			opener.ClearKeys()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	holdSlowReq := func(remoteAddr, realIP string) (stop func(), status <-chan int) {
		deadlineState := &fakeReadDeadlineState{}
		body := newFakeDeadlineBody(deadlineState)
		tok, _, terr := crypto.BuildHeaderGate(pub, psk[:], "/unix-ip", time.Now())
		if terr != nil {
			t.Fatal(terr)
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.invalid/unix-ip", body)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Cookie", gateCookieName+"="+tok)
		if realIP != "" {
			req.Header.Set("X-Real-IP", realIP)
		}
		ch := make(chan int, 1)
		rec := &deadlineSupportRecorder{ResponseRecorder: httptest.NewRecorder(), state: deadlineState}
		go func() {
			srv.ServeHTTP(rec, req)
			ch <- rec.Code
		}()
		return func() { _ = body.Close() }, ch
	}

	waitIPCount := func(bucket string, want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			srv.ipMu.Lock()
			c := srv.ipCounts[bucket]
			srv.ipMu.Unlock()
			if c == want {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		srv.ipMu.Lock()
		got := srv.ipCounts[bucket]
		srv.ipMu.Unlock()
		t.Fatalf("timed out waiting for ipCounts[%q] == %d (got %d)", bucket, want, got)
	}

	stop1, _ := holdSlowReq("@", "198.51.100.10")
	stop2, _ := holdSlowReq("@", "198.51.100.10")
	defer stop1()
	defer stop2()

	// Wait deterministically until both slow handshakes occupy 2/2 slots for 198.51.100.10.
	waitIPCount("198.51.100.10", 2)

	// 3rd request for 198.51.100.10 over unix "@" must be rejected immediately (404).
	stop3, st3 := holdSlowReq("@", "198.51.100.10")
	defer stop3()
	if code := <-st3; code != http.StatusNotFound {
		t.Fatalf("3rd request for saturated X-Real-IP returned %d, want 404", code)
	}

	// Different X-Real-IP 198.51.100.11 over unix "@" succeeds into pre-auth body wait.
	stopOther, stOther := holdSlowReq("@", "198.51.100.11")
	waitIPCount("198.51.100.11", 1)
	select {
	case code := <-stOther:
		t.Fatalf("different X-Real-IP was unexpectedly blocked early with %d", code)
	default:
	}
	stopOther()
	<-stOther
	waitIPCount("198.51.100.11", 0)

	// Missing X-Real-IP over unix "@" uses conservative unix-unknown bucket and caps at 2.
	stopU1, _ := holdSlowReq("@", "")
	stopU2, _ := holdSlowReq("@", "")
	defer stopU1()
	defer stopU2()
	waitIPCount(unixUnknownIPBucket, 2)
	stopU3, stU3 := holdSlowReq("@", "not-an-ip")
	defer stopU3()
	if code := <-stU3; code != http.StatusNotFound {
		t.Fatalf("3rd unix-unknown request returned %d, want 404", code)
	}
}

func TestHandshakeConfirmStageBoundedAndClearsKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	pub := priv.PublicKey().Bytes()

	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen:               "127.0.0.1:0",
		Transport:            "h2c",
		Path:                 "/confirm-cap",
		SrvCtx:               srvCtx,
		MaxConcurrentConfirm: 1,
		MaxConfirmPerUser:    1,
		ConfirmTimeout:       2 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			sealer.ClearKeys()
			opener.ClearKeys()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	h2srv := &http.Server{Handler: srv, Protocols: &protos, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = h2srv.Serve(ln) }()
	defer func() { _ = h2srv.Close() }()

	h2c := &http.Client{
		Transport: &http.Transport{
			Protocols: &protos,
		},
	}
	defer h2c.CloseIdleConnections()

	sid, _ := crypto.GenerateSessionID()
	init1, _, err := crypto.BuildClientInit(pub, psk[:], sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	tok1, _, _ := crypto.BuildHeaderGate(pub, psk[:], "/confirm-cap", time.Now())

	pr1, pw1 := io.Pipe()
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+"/confirm-cap", pr1)
	req1.Header.Set("Content-Type", "application/grpc")
	req1.Header.Set("Cookie", gateCookieName+"="+tok1)
	resp1Ch := make(chan *http.Response, 1)
	go func() {
		resp, _ := h2c.Do(req1) //nolint:bodyclose // closed below after confirm check
		resp1Ch <- resp
	}()
	var gHdr [5]byte
	binary.BigEndian.PutUint32(gHdr[1:5], uint32(len(init1)))
	_, _ = pw1.Write(gHdr[:])
	_, _ = pw1.Write(init1)

	resp1 := <-resp1Ch
	if resp1 == nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("req1 status = %v, want 200 (entering confirm stage)", resp1)
	}

	// While req1 holds the 1/1 confirm slot awaiting ClientConfirm, req2 must fail immediately with 404.
	init2, _, _ := crypto.BuildClientInit(pub, psk[:], sid, crypto.RoleBidirectional, 2, crypto.CarrierH2Stream, crypto.CipherAES256GCM)
	tok2, _, _ := crypto.BuildHeaderGate(pub, psk[:], "/confirm-cap", time.Now())
	var body2 bytes.Buffer
	_ = writeMessage(&body2, nil, true, init2)
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+"/confirm-cap", &body2)
	req2.Header.Set("Content-Type", "application/grpc")
	req2.Header.Set("Cookie", gateCookieName+"="+tok2)
	resp2, err := h2c.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("req2 while confirm stage saturated = %d, want 404", resp2.StatusCode)
	}

	// Abort req1 without ClientConfirm -> pending slot & replay entry must be released.
	_ = pw1.Close()
	_ = resp1.Body.Close()
	deadline := time.Now().Add(time.Second)
	for srvCtx.Replay.PendingLen() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if pLen := srvCtx.Replay.PendingLen(); pLen != 0 {
		t.Fatalf("Replay.PendingLen = %d after aborted confirm, want 0", pLen)
	}
}

func TestH2ConfirmSemReleasedAfterConfirm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sni := "split.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)
	var pskArr [crypto.PSKLen]byte
	copy(pskArr[:], psk)
	srvCtx, err := crypto.NewServerContextWithUsers(privKey.Bytes(), []crypto.UserCredential{{
		Name:   "default",
		PSK:    pskArr,
		UserID: crypto.DeriveUserID(pskArr[:]),
	}})
	if err != nil {
		t.Fatal(err)
	}

	var activeLinks atomic.Int32
	srv, err := NewServer(ServerConfig{
		Listen:            "127.0.0.1:0",
		Transport:         "tls",
		Path:              "/sem-release",
		TLSCert:           certPath,
		TLSKey:            keyPath,
		SrvCtx:            srvCtx,
		MaxConfirmPerUser: 2,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			activeLinks.Add(1)
			defer activeLinks.Add(-1)
			var buf [64]byte
			_, _ = link.RecvBatch(ctx, buf[:])
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: privKey.PublicKey().Bytes(),
		PSK:          psk,
		SNI:          sni,
		Path:         "/sem-release",
		Fingerprint:  "chrome",
		H2Streams:    6,
		RootCAs:      rootCAs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, _ := crypto.GenerateSessionID()
	links := make([]carrier.Link, 0, 6)
	for i := 0; i < 6; i++ {
		lnk, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if derr != nil {
			t.Fatalf("DialLink %d failed despite confirmSem release: %v", i+1, derr)
		}
		if _, _, _, herr := crypto.ClientHandshakeLink(ctx, lnk, privKey.PublicKey().Bytes(), psk, sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM); herr != nil {
			_ = lnk.Close()
			t.Fatalf("ClientHandshakeLink %d failed despite confirmSem release: %v", i+1, herr)
		}
		links = append(links, lnk)
	}
	if activeLinks.Load() < 6 {
		// Wait briefly for server OnLink goroutines to increment.
		deadline := time.Now().Add(time.Second)
		for activeLinks.Load() < 6 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if got := activeLinks.Load(); got != 6 {
		t.Fatalf("activeLinks = %d, want 6 concurrent active links (> MaxConfirmPerUser=2)", got)
	}
	for _, lnk := range links {
		_ = lnk.Close()
	}
}

func TestH2ServerSendBatchUnblocksOnCloseAndTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sni := "split.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)
	srvCtx, err := crypto.NewServerContext(privKey.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	linkCh := make(chan carrier.Link, 1)
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		Path:      "/stall-send",
		TLSCert:   certPath,
		TLSKey:    keyPath,
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			linkCh <- link
			<-ctx.Done()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	// Use a stdlib http.Transport with ForceAttemptHTTP2 so server SendBatch blocks
	// in H2 flow-control while the client stalls reading resp.Body.
	h2Tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: sni,
			RootCAs:    rootCAs,
			NextProtos: []string{"h2"},
		},
		ForceAttemptHTTP2: true,
	}
	defer h2Tr.CloseIdleConnections()

	sid, _ := crypto.GenerateSessionID()
	initPkt, cst, err := crypto.BuildClientInit(privKey.PublicKey().Bytes(), psk, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Stream, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := crypto.BuildHeaderGate(privKey.PublicKey().Bytes(), psk, "/stall-send", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/stall-send", pr)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Cookie", gateCookieName+"="+tok)

	var gHdr [5]byte
	gHdr[0] = 0x00
	binary.BigEndian.PutUint32(gHdr[1:5], uint32(len(initPkt)))
	go func() {
		_, _ = pw.Write(gHdr[:])
		_, _ = pw.Write(initPkt)
	}()

	resp, err := h2Tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close(); _ = pw.Close() }()

	var srvBuf [4096]byte
	srvN, err := readMessage(resp.Body, true, srvBuf[:])
	if err != nil {
		t.Fatal(err)
	}
	if aerr := cst.AcceptServerResp(srvBuf[:srvN]); aerr != nil {
		t.Fatal(aerr)
	}
	confirmPkt, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeMessage(pw, nil, true, confirmPkt); err != nil {
		t.Fatal(err)
	}

	srvLink := <-linkCh
	chunk := make([]byte, 64*1024)
	// 1. Fill H2 flow-control window (~4 MiB default) until SendBatch hits short deadline.
	timedOut := false
	for i := 0; i < 128; i++ {
		sctx, scancel := context.WithTimeout(ctx, 40*time.Millisecond)
		serr := srvLink.SendBatch(sctx, chunk)
		scancel()
		if serr != nil {
			timedOut = true
			break
		}
	}
	if !timedOut {
		t.Fatal("expected SendBatch to unblock with deadline error against stalled client")
	}

	// 2. Start a blocking SendBatch and call Close() concurrently -> must unblock without deadlock.
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srvLink.SendBatch(ctx, chunk)
	}()
	time.Sleep(30 * time.Millisecond)
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- srvLink.Close()
	}()
	select {
	case cerr := <-closeDone:
		if cerr != nil {
			t.Fatalf("srvLink.Close() error: %v", cerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srvLink.Close() deadlocked waiting for blocked SendBatch")
	}
	select {
	case sendErr := <-sendDone:
		_ = sendErr
	case <-time.After(2 * time.Second):
		t.Fatal("blocked SendBatch did not unblock after srvLink.Close()")
	}
}

func TestH2SplitPairExtendsExpiryOnSecondLeg(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sni := "split.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)
	srvCtx, err := crypto.NewServerContext(privKey.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	onLinkCh := make(chan struct{}, 1)
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "tls",
		Path:           "/split-extend",
		TLSCert:        certPath,
		TLSKey:         keyPath,
		SrvCtx:         srvCtx,
		InitTimeout:    300 * time.Millisecond,
		ConfirmTimeout: 400 * time.Millisecond,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			onLinkCh <- struct{}{}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	h2Tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: sni,
			RootCAs:    rootCAs,
			NextProtos: []string{"h2"},
		},
		ForceAttemptHTTP2: true,
	}
	defer h2Tr.CloseIdleConnections()

	sid, _ := crypto.GenerateSessionID()
	initPkt, cst, err := crypto.BuildClientInit(privKey.PublicKey().Bytes(), psk, sid, crypto.RoleBidirectional, 1, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, _ := crypto.BuildHeaderGate(privKey.PublicKey().Bytes(), psk, "/split-extend", time.Now())

	// Leg 1 (GET) arrives first with the shared _sid gate token.
	reqGET, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ln.Addr().String()+"/split-extend", nil)
	reqGET.Header.Set("Cookie", gateCookieName+"="+tok)
	respGETCh := make(chan *http.Response, 1)
	errGETCh := make(chan error, 1)
	go func() {
		r, gerr := h2Tr.RoundTrip(reqGET) //nolint:bodyclose // closed below on respGET
		if gerr != nil {
			errGETCh <- gerr
			return
		}
		respGETCh <- r
	}()

	// Wait 200ms (< InitTimeout+ConfirmTimeout=700ms), then send Leg 2 (POST) and delay ClientConfirm by 250ms.
	// Total elapsed from GET start (~450ms) exceeds InitTimeout (300ms) and nearly hits initial 700ms,
	// verifying that Leg 2 arrival extended expiresAt by ConfirmTimeout.
	time.Sleep(200 * time.Millisecond)
	pr, pw := io.Pipe()
	reqPOST, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/split-extend", pr)
	reqPOST.Header.Set("Content-Type", "application/octet-stream")
	reqPOST.Header.Set("Cookie", gateCookieName+"="+tok)
	respPOSTCh := make(chan *http.Response, 1)
	go func() {
		r, perr := h2Tr.RoundTrip(reqPOST) //nolint:bodyclose // closed below on respPOSTCh
		if perr == nil {
			respPOSTCh <- r
		}
	}()
	if werr := writeMessage(pw, nil, false, initPkt); werr != nil {
		t.Fatal(werr)
	}

	var respGET *http.Response
	select {
	case respGET = <-respGETCh:
	case gerr := <-errGETCh:
		t.Fatal(gerr)
	}
	defer func() { _ = respGET.Body.Close(); _ = pw.Close() }()

	var srvBuf [4096]byte
	srvN, err := readMessage(respGET.Body, false, srvBuf[:])
	if err != nil {
		t.Fatal(err)
	}
	if aerr := cst.AcceptServerResp(srvBuf[:srvN]); aerr != nil {
		t.Fatal(aerr)
	}
	confirmPkt, err := cst.BuildClientConfirm()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if err := writeMessage(pw, nil, false, confirmPkt); err != nil {
		t.Fatal(err)
	}

	select {
	case <-onLinkCh:
	case <-time.After(2 * time.Second):
		t.Fatal("OnLink was not invoked after extended split expiry")
	}
	select {
	case r := <-respPOSTCh:
		_ = r.Body.Close()
	default:
	}
}

func TestH2SharedConnSurvives404AndStreamReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	secretPath := "/shared-conn"
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	var dialCount atomic.Int32
	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          sni,
		Path:         secretPath,
		Fingerprint:  "chrome",
		H2Streams:    4,
		RootCAs:      rootCAs,
		DialBase: func(dctx context.Context, network, target string) (net.Conn, error) {
			var d net.Dialer
			c, derr := d.DialContext(dctx, network, target)
			if derr == nil {
				dialCount.Add(1)
			}
			return c, derr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, _ := crypto.GenerateSessionID()
	// 1. Open link 1 on the shared H2 connection.
	lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnk1.Close() }()
	if _, _, _, herr := crypto.ClientHandshakeLink(ctx, lnk1, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM); herr != nil {
		t.Fatal(herr)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("dialCount after link1 = %d, want 1", dialCount.Load())
	}

	// 2. Trigger errLinkRejected (404 via wrong path) on the same pooled transport;
	// verify DialBase is NOT re-dialed for subsequent healthy links.
	tr.cfg.Path = "/wrong-path"
	lnk2, derr := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if derr != nil {
		t.Fatalf("DialLink 2 unexpected error: %v", derr)
	}
	var rejected errLinkRejected
	if _, _, _, rerr := crypto.ClientHandshakeLink(ctx, lnk2, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM); !errors.As(rerr, &rejected) {
		_ = lnk2.Close()
		t.Fatalf("expected errLinkRejected on 404 path, got %v", rerr)
	}
	_ = lnk2.Close()
	tr.cfg.Path = secretPath

	lnk3, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatalf("DialLink 3 after errLinkRejected failed: %v", err)
	}
	defer func() { _ = lnk3.Close() }()
	if _, _, _, herr := crypto.ClientHandshakeLink(ctx, lnk3, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherAES256GCM); herr != nil {
		t.Fatalf("ClientHandshakeLink 3 failed: %v", herr)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialCount after errLinkRejected + link3 = %d, want 1 (shared H2 conn spared)", got)
	}
}

func TestH2GateTokenReplayRejectedAndPreGateRateLimited(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sni := "split.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)
	srvCtx, err := crypto.NewServerContext(privKey.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		Listen:       "127.0.0.1:0",
		Transport:    "tls",
		Path:         "/gate-test",
		TLSCert:      certPath,
		TLSKey:       keyPath,
		SrvCtx:       srvCtx,
		PreGateRate:  1.0,
		PreGateBurst: 3,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: sni,
				RootCAs:    rootCAs,
				NextProtos: []string{"h2"},
			},
			ForceAttemptHTTP2: true,
		},
	}

	// 1. Replay of a valid gate token must fail with 404 on the 2nd attempt.
	tok, _, err := crypto.BuildHeaderGate(privKey.PublicKey().Bytes(), psk, "/gate-test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		// Send malformed/short body so gate passes on attempt 1 (and fails body read),
		// then attempt 2 must still be rejected by gate replay cache with 404.
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/gate-test", bytes.NewReader([]byte{0x00}))
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Cookie", gateCookieName+"="+tok)
		resp, rerr := hc.Do(req)
		if rerr != nil {
			t.Fatal(rerr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("attempt %d status = %d, want 404", attempt, resp.StatusCode)
		}
	}

	// 2. Burst > PreGateBurst=3 must be throttled before VerifyHeaderGate (still 404).
	for i := 0; i < 6; i++ {
		tokN, _, _ := crypto.BuildHeaderGate(privKey.PublicKey().Bytes(), psk, "/gate-test", time.Now())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ln.Addr().String()+"/gate-test", bytes.NewReader([]byte{0x00}))
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Cookie", gateCookieName+"="+tokN)
		resp, rerr := hc.Do(req)
		if rerr != nil {
			t.Fatal(rerr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("burst %d status = %d, want 404", i, resp.StatusCode)
		}
	}
	if srv.allowPreGate(&http.Request{RemoteAddr: "127.0.0.1:12345"}) {
		t.Fatal("expected pre-gate limiter to be exhausted after burst > PreGateBurst=3")
	}
}

func TestH2SplitDifferentSplitPathE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sni := "split.example.invalid"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)
	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	_, _ = rand.Read(psk)
	pub := privKey.PublicKey().Bytes()
	srvCtx, err := crypto.NewServerContext(privKey.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				_, _ = io.Copy(st, st)
				st.CloseWithReason(mux.CloseEOF)
			}()
		},
	})
	defer func() { _ = registry.Close() }()
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "tls",
		Path:      "/a",
		SplitPath: "/b",
		TLSCert:   certPath,
		TLSKey:    keyPath,
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()
	addr := ln.Addr().String()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   addr,
		ServerPubKey: pub,
		PSK:          psk,
		SNI:          sni,
		Path:         "/a",
		SplitPath:    "/b",
		SplitMode:    true,
		Fingerprint:  "chrome",
		H2Streams:    2,
		RootCAs:      rootCAs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	sid, _ := crypto.GenerateSessionID()
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		SessionID: sid,
		PoolSize:  1,
		Split:     false,
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, pub, psk, sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			return lnk, sealer, opener, rtt, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("split-path-a-to-b-roundtrip")
	if _, werr := st.Write(payload); werr != nil {
		t.Fatal(werr)
	}
	if cerr := st.CloseWrite(); cerr != nil {
		t.Fatal(cerr)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}
}

func TestH2RandomizedProfileAlwaysResumesTLS13(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	secretPath := "/randomized-resumption-test"
	addr, sni, pub, psk, rootCAs, registry, srv := startH2TestServer(ctx, t, secretPath)
	defer func() {
		_ = srv.Close()
		_ = registry.Close()
	}()

	const repeats = 20
	for i := 0; i < repeats; i++ {
		var resumeMu sync.Mutex
		var resumedStates []bool

		tr, err := NewClientTransport(ClientConfig{
			ServerAddr:   addr,
			ServerPubKey: pub,
			PSK:          psk,
			SNI:          sni,
			Path:         secretPath,
			Fingerprint:  "randomized",
			RootCAs:      rootCAs,
			onHandshake: func(didResume bool) {
				resumeMu.Lock()
				resumedStates = append(resumedStates, didResume)
				resumeMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("iter %d NewClientTransport: %v", i, err)
		}

		sid, err := crypto.GenerateSessionID()
		if err != nil {
			_ = tr.Close()
			t.Fatal(err)
		}

		lnk1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			_ = tr.Close()
			t.Fatalf("iter %d DialLink 1: %v", i, err)
		}
		s1, o1, _, err := crypto.ClientHandshakeLink(ctx, lnk1, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
		if err != nil {
			_ = lnk1.Close()
			_ = tr.Close()
			t.Fatalf("iter %d handshake 1: %v", i, err)
		}
		s1.ClearKeys()
		o1.ClearKeys()
		_ = lnk1.Close()

		time.Sleep(idleH2ConnGracePeriod + 150*time.Millisecond)

		lnk2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
		if err != nil {
			_ = tr.Close()
			t.Fatalf("iter %d DialLink 2: %v", i, err)
		}
		s2, o2, _, err := crypto.ClientHandshakeLink(ctx, lnk2, pub, psk, sid, crypto.CarrierH2Stream, crypto.CipherChaCha20Poly1305)
		if err != nil {
			_ = lnk2.Close()
			_ = tr.Close()
			t.Fatalf("iter %d handshake 2: %v", i, err)
		}
		s2.ClearKeys()
		o2.ClearKeys()
		_ = lnk2.Close()
		_ = tr.Close()

		resumeMu.Lock()
		got := append([]bool(nil), resumedStates...)
		resumeMu.Unlock()
		if len(got) != 2 || got[0] || !got[1] {
			t.Fatalf("iter %d randomized resumption = %v, want [false true]", i, got)
		}
	}
}

func TestH2FramingReadMessageMidDrainUnexpectedEOF(t *testing.T) {
	// Frame claims 100 bytes, dst is 16 bytes (triggers drain), but stream ends after 20 bytes.
	var wireBuf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 100)
	wireBuf.Write(hdr[:])
	wireBuf.Write(bytes.Repeat([]byte{0xab}, 20))

	var dst [16]byte
	_, err := readMessage(&wireBuf, false, dst[:])
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("readMessage mid-drain err = %v, want io.ErrUnexpectedEOF", err)
	}
}
