package xdrop_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

type delayedMemBackend struct {
	mu      sync.Mutex
	objects map[string]delayedObj
	putRTT  time.Duration
	getRTT  time.Duration
}

type delayedObj struct {
	data    []byte
	modTime time.Time
}

func newDelayedMemBackend(putRTT, getRTT time.Duration) *delayedMemBackend {
	return &delayedMemBackend{
		objects: make(map[string]delayedObj),
		putRTT:  putRTT,
		getRTT:  getRTT,
	}
}

func (b *delayedMemBackend) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *delayedMemBackend) Put(ctx context.Context, key string, body []byte) error {
	if err := b.sleep(ctx, b.putRTT); err != nil {
		return err
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	b.mu.Lock()
	b.objects[key] = delayedObj{data: cp, modTime: time.Now().UTC()}
	b.mu.Unlock()
	return nil
}

func (b *delayedMemBackend) Get(ctx context.Context, key string, maxBytes int64) ([]byte, int64, bool, error) {
	if err := b.sleep(ctx, b.getRTT); err != nil {
		return nil, 0, false, err
	}
	b.mu.Lock()
	obj, ok := b.objects[key]
	b.mu.Unlock()
	if !ok {
		return nil, 0, false, nil
	}
	size := int64(len(obj.data))
	if maxBytes > 0 && size > maxBytes {
		return nil, size, true, xdrop.ErrObjectTooLarge
	}
	cp := make([]byte, len(obj.data))
	copy(cp, obj.data)
	return cp, size, true, nil
}

func (b *delayedMemBackend) List(ctx context.Context, prefix string, maxKeys int) ([]xdrop.ObjectMeta, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]xdrop.ObjectMeta, 0)
	for k, obj := range b.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, xdrop.ObjectMeta{
				Key:     k,
				Size:    int64(len(obj.data)),
				ModTime: obj.modTime,
			})
			if maxKeys > 0 && len(out) >= maxKeys {
				break
			}
		}
	}
	return out, nil
}

func (b *delayedMemBackend) DeleteBatch(ctx context.Context, keys []string) error {
	b.mu.Lock()
	for _, k := range keys {
		delete(b.objects, k)
	}
	b.mu.Unlock()
	return nil
}

func (b *delayedMemBackend) Close() error {
	return nil
}

func TestXDropHighRTTDownloadNoRetransmitStorm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	sctx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	const payloadSize = 5 << 20 // 5 MiB
	payload := make([]byte, payloadSize)
	if _, rerr := rand.Read(payload); rerr != nil {
		t.Fatal(rerr)
	}
	wantSum := sha256.Sum256(payload)

	// Simulate real Yandex S3 high-RTT object storage (~450ms per Put/Get).
	backend := newDelayedMemBackend(450*time.Millisecond, 450*time.Millisecond)
	xdCfg := xdrop.Config{
		Preset:        xdrop.PresetBalanced,
		Prefix:        "sync",
		SleepPoll:     200 * time.Millisecond,
		NoPollJitter:  true,
		DiscoveryMode: xdrop.DiscoveryGet,
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { _ = st.Close() }()
				// Wait for 1-byte trigger from client, then stream 5 MiB DL.
				var trig [1]byte
				if _, rerr := io.ReadFull(st, trig[:]); rerr != nil {
					return
				}
				_, _ = st.Write(payload)
				_ = st.CloseWrite()
			}()
		},
		IdleTimeout: 60 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	srvLn, err := xdrop.NewServerListener(xdrop.ServerConfig{
		Config:    xdCfg,
		Backend:   backend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvLn.Close() }()
	go func() {
		for {
			link, aerr := srvLn.AcceptLink(ctx)
			if aerr != nil {
				return
			}
			go func(lnk carrier.Link) {
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, sctx)
				if herr != nil {
					_ = lnk.Close()
					return
				}
				if aerr := reg.AttachLink(lnk, sealer, opener, peer); aerr != nil {
					_ = lnk.Close()
				}
			}(link)
		}
	}()

	cliTr, err := xdrop.NewClientTransport(xdrop.ClientConfig{
		Config:       xdCfg,
		Backend:      backend,
		ServerPubKey: pub,
		PSK:          psk[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliTr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: proxy.NewLinkDialer(
			cliTr,
			pub,
			psk[:],
			sid,
			crypto.CarrierBlobAsync,
			crypto.CipherAES256GCM,
		),
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	if serr := sess.Start(); serr != nil {
		t.Fatalf("sess.Start: %v", serr)
	}

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 80}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer func() { _ = st.Close() }()

	dlStart := time.Now()
	if _, werr := st.Write([]byte{'G'}); werr != nil {
		t.Fatalf("Write trigger: %v", werr)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	elapsed := time.Since(dlStart)
	if len(got) != payloadSize {
		t.Fatalf("received %d bytes, want %d", len(got), payloadSize)
	}
	gotSum := sha256.Sum256(got)
	if gotSum != wantSum {
		t.Fatalf("SHA-256 mismatch on 5 MiB download")
	}

	stats := reg.Stats()
	maxRetx := uint64(payloadSize / 20) // < 5%
	if stats.TotalRetxBytes > maxRetx {
		t.Fatalf("retransmit storm detected: TotalRetxBytes = %d (> %d) in %v", stats.TotalRetxBytes, maxRetx, elapsed)
	}
	t.Logf("5 MiB high-RTT XDrop DL completed in %v, TotalRetxBytes=%d", elapsed, stats.TotalRetxBytes)
}

func TestXDropMaxRateMbpsLimiter(t *testing.T) {
	// Validation bounds: 0..1000 allowed; negative or > 1000 rejected.
	if _, err := (xdrop.Config{MaxRateMbps: -1}).NormalizeAndValidate(); err == nil {
		t.Fatal("expected error for negative MaxRateMbps")
	}
	if _, err := (xdrop.Config{MaxRateMbps: 1001}).NormalizeAndValidate(); err == nil {
		t.Fatal("expected error for MaxRateMbps > 1000")
	}
	if _, err := (xdrop.Config{MaxRateMbps: 0}).NormalizeAndValidate(); err != nil {
		t.Fatalf("MaxRateMbps=0 rejected: %v", err)
	}
	if _, err := (xdrop.Config{MaxRateMbps: 1000}).NormalizeAndValidate(); err != nil {
		t.Fatalf("MaxRateMbps=1000 rejected: %v", err)
	}

	// Verify active rate limiting throttles outgoing Put cleanly without errors.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	sctx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	backend := newDelayedMemBackend(0, 0)
	// 2 Mbps = 250 KB/s; SegmentBytes = 64 KiB; initial burst = 250 KB.
	// Sending 512 KiB (~524 KB) needs ~274 KB beyond initial burst => ~1.1s.
	srvCfg := xdrop.Config{
		Preset:        xdrop.PresetFast,
		Prefix:        "rate",
		SegmentBytes:  64 << 10,
		SendInterval:  10 * time.Millisecond,
		ActivePoll:    10 * time.Millisecond,
		WakeMaxPoll:   50 * time.Millisecond,
		SleepPoll:     50 * time.Millisecond,
		NoPollJitter:  true,
		DiscoveryMode: xdrop.DiscoveryGet,
		MaxRateMbps:   2,
	}
	cliCfg := srvCfg
	cliCfg.MaxRateMbps = 0

	const payloadSize = 512 << 10
	payload := make([]byte, payloadSize)
	if _, rerr := rand.Read(payload); rerr != nil {
		t.Fatal(rerr)
	}
	wantSum := sha256.Sum256(payload)

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { _ = st.Close() }()
				var trig [1]byte
				if _, rerr := io.ReadFull(st, trig[:]); rerr != nil {
					return
				}
				_, _ = st.Write(payload)
				_ = st.CloseWrite()
			}()
		},
		IdleTimeout: 30 * time.Second,
	})
	defer func() { _ = reg.Close() }()

	srvLn, err := xdrop.NewServerListener(xdrop.ServerConfig{
		Config:    srvCfg,
		Backend:   backend,
		ServerCtx: sctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvLn.Close() }()
	go func() {
		for {
			link, aerr := srvLn.AcceptLink(ctx)
			if aerr != nil {
				return
			}
			go func(lnk carrier.Link) {
				peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, sctx)
				if herr != nil {
					_ = lnk.Close()
					return
				}
				if aerr := reg.AttachLink(lnk, sealer, opener, peer); aerr != nil {
					_ = lnk.Close()
				}
			}(link)
		}
	}()

	cliTr, err := xdrop.NewClientTransport(xdrop.ClientConfig{
		Config:       cliCfg,
		Backend:      backend,
		ServerPubKey: pub,
		PSK:          psk[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliTr.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: proxy.NewLinkDialer(
			cliTr,
			pub,
			psk[:],
			sid,
			crypto.CarrierBlobAsync,
			crypto.CipherAES256GCM,
		),
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	if serr := sess.Start(); serr != nil {
		t.Fatalf("sess.Start: %v", serr)
	}
	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 80}, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer func() { _ = st.Close() }()

	start := time.Now()
	if _, werr := st.Write([]byte{'R'}); werr != nil {
		t.Fatal(werr)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	elapsed := time.Since(start)
	if len(got) != payloadSize || sha256.Sum256(got) != wantSum {
		t.Fatalf("payload mismatch: len=%d", len(got))
	}
	if elapsed < 700*time.Millisecond {
		t.Fatalf("rate limiter did not throttle transfer: elapsed=%v, want >= 700ms", elapsed)
	}
	if stats := reg.Stats(); stats.TotalRetxBytes != 0 {
		t.Fatalf("unexpected retransmits under rate limit: TotalRetxBytes=%d", stats.TotalRetxBytes)
	}
}
