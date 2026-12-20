package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

func packFrame(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

func TestPacketUpServerReorderAndDuplicate(t *testing.T) {
	var uid [crypto.PacketUpUplinkIDLen]byte
	var macKey [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(uid[:])
	_, _ = rand.Read(macKey[:])

	lnk := newPacketUpServerLink(nil, 1, crypto.DefaultMaxBatchBytes, uid, macKey, 0)
	defer func() { _ = lnk.Close() }()

	chunks := make([][]byte, 5)
	for i := range chunks {
		chunks[i] = packFrame([]byte(fmt.Sprintf("chunk-%d-payload", i)))
	}

	// Deliver out-of-order: 2, 1, 0, 4, 3 plus duplicate seq=1 and seq=0.
	if res := lnk.deliverChunk(2, chunks[2]); res != chunkDelivered {
		t.Fatalf("deliver seq=2 = %v, want chunkDelivered", res)
	}
	if res := lnk.deliverChunk(1, chunks[1]); res != chunkDelivered {
		t.Fatalf("deliver seq=1 = %v, want chunkDelivered", res)
	}
	// Duplicate while still in pending map.
	if res := lnk.deliverChunk(1, chunks[1]); res != chunkDuplicate {
		t.Fatalf("duplicate pending seq=1 = %v, want chunkDuplicate", res)
	}
	if res := lnk.deliverChunk(0, chunks[0]); res != chunkDelivered {
		t.Fatalf("deliver seq=0 = %v, want chunkDelivered", res)
	}
	// Duplicate after already advanced past seq=1.
	if res := lnk.deliverChunk(1, chunks[1]); res != chunkDuplicate {
		t.Fatalf("duplicate past seq=1 = %v, want chunkDuplicate", res)
	}
	if res := lnk.deliverChunk(4, chunks[4]); res != chunkDelivered {
		t.Fatalf("deliver seq=4 = %v, want chunkDelivered", res)
	}
	if res := lnk.deliverChunk(3, chunks[3]); res != chunkDelivered {
		t.Fatalf("deliver seq=3 = %v, want chunkDelivered", res)
	}

	var dst [256]byte
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < 5; i++ {
		n, err := lnk.RecvBatch(ctx, dst[:])
		if err != nil {
			t.Fatalf("RecvBatch[%d] error: %v", i, err)
		}
		want := fmt.Sprintf("chunk-%d-payload", i)
		if string(dst[:n]) != want {
			t.Fatalf("RecvBatch[%d] = %q, want %q", i, string(dst[:n]), want)
		}
	}
}

func TestPacketUpServerHTTPChunkDuplicateAndActiveProbingZeroOracle(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/cdn/sync",
		SplitPath:      "/cdn/sync/up",
		SrvCtx:         srvCtx,
		InitTimeout:    2 * time.Second,
		ConfirmTimeout: 2 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			sealer.ClearKeys()
			opener.ClearKeys()
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.ServeListener(ctx, ln)
	}()

	// Register a live packetUpServerLink directly to test HTTP chunk delivery,
	// duplicate idempotency, and active probing zero-oracle responses.
	var uid [crypto.PacketUpUplinkIDLen]byte
	var macKey [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(uid[:])
	_, _ = rand.Read(macKey[:])
	lnk := newPacketUpServerLink(srv, 99, crypto.DefaultMaxBatchBytes, uid, macKey, 1)
	if !srv.registerPacketUpLink(uid, lnk) {
		t.Fatal("registerPacketUpLink failed")
	}

	addr := ln.Addr().String()
	httpClient := &http.Client{Timeout: 3 * time.Second}

	// 1. Valid seq=1 POST -> 200 OK, Content-Length: 0.
	tok1 := crypto.EncodePacketUpToken(uid, 1, macKey[:])
	postChunk := func(cookieVal string, body []byte) (int, int64, string) {
		t.Helper()
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/cdn/sync/up", bytes.NewReader(body))
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.ContentLength = int64(len(body))
		req.Header.Set("Cookie", buildGateCookieHeader(cookieVal))
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, rerr := httpClient.Do(req)
		if rerr != nil {
			t.Fatal(rerr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.ContentLength, string(raw)
	}

	st1, cl1, body := postChunk(tok1, packFrame([]byte("hello-seq-1")))
	if st1 != http.StatusNoContent || cl1 > 0 || body != "" {
		t.Fatalf("valid seq=1 POST = status %d cl=%d body=%q, want 204 empty", st1, cl1, body)
	}
	// Duplicate seq=1 -> idempotent 204 No Content, NOT duplicated in RecvBatch.
	stDup, clDup, bodyDup := postChunk(tok1, packFrame([]byte("hello-seq-1")))
	if stDup != http.StatusNoContent || clDup > 0 || bodyDup != "" {
		t.Fatalf("duplicate seq=1 POST = status %d cl=%d body=%q, want 204 empty", stDup, clDup, bodyDup)
	}
	var dst [128]byte
	n, err := lnk.RecvBatch(ctx, dst[:])
	if err != nil || string(dst[:n]) != "hello-seq-1" {
		t.Fatalf("RecvBatch = (%q, %v), want hello-seq-1", string(dst[:n]), err)
	}
	// Verify no second duplicate message is queued.
	shortCtx, shortCancel := context.WithTimeout(ctx, 30*time.Millisecond)
	_, err = lnk.RecvBatch(shortCtx, dst[:])
	shortCancel()
	if err == nil {
		t.Fatal("duplicate seq=1 was delivered twice to RecvBatch")
	}

	// 2. Baseline decoy response from /random.
	baseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/random", nil)
	if err != nil {
		t.Fatal(err)
	}
	baseResp, err := httpClient.Do(baseReq)
	if err != nil {
		t.Fatal(err)
	}
	baseBody, _ := io.ReadAll(baseResp.Body)
	_ = baseResp.Body.Close()
	if baseResp.StatusCode != http.StatusNotFound {
		t.Fatalf("/random status = %d, want 404", baseResp.StatusCode)
	}

	// 3. Active-probing checks: garbage 40B _sid, foreign uplinkID, bad MAC,
	//    and raw TCP incomplete body with Content-Length: 5000 (1 byte sent).
	var junk [crypto.PacketUpPayloadLen]byte
	_, _ = rand.Read(junk[:])
	garbageTok := base64.RawURLEncoding.EncodeToString(junk[:])

	var foreignUID [crypto.PacketUpUplinkIDLen]byte
	_, _ = rand.Read(foreignUID[:])
	foreignTok := crypto.EncodePacketUpToken(foreignUID, 2, macKey[:])

	var badKey [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(badKey[:])
	badMACTok := crypto.EncodePacketUpToken(uid, 2, badKey[:])

	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"garbage_40B_sid", garbageTok},
		{"foreign_uplinkID", foreignTok},
		{"bad_MAC", badMACTok},
		{"seq_zero_40B", crypto.EncodePacketUpToken(uid, 0, macKey[:])},
	} {
		st, _, b := postChunk(tc.tok, packFrame([]byte("probe")))
		if st != baseResp.StatusCode || b != string(baseBody) {
			t.Fatalf("probe %s = (%d, %q), want identical decoy (%d, %q)", tc.name, st, b, baseResp.StatusCode, string(baseBody))
		}
	}

	// Raw TCP probe: Content-Length: 5000 with only 1 byte sent -> fast 404 decoy.
	rawConn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	rawReq := fmt.Sprintf("POST /cdn/sync/up HTTP/1.1\r\nHost: example.com\r\nCookie: _sid=%s\r\nContent-Type: application/octet-stream\r\nContent-Length: 5000\r\n\r\nX", badMACTok)
	if _, err := io.WriteString(rawConn, rawReq); err != nil {
		t.Fatal(err)
	}
	rawResp, _ := io.ReadAll(rawConn)
	_ = rawConn.Close()
	if !strings.Contains(string(rawResp), "404 Not Found") || !strings.Contains(string(rawResp), string(baseBody)) {
		t.Fatalf("raw TCP probe did not receive identical 404 decoy: %q", string(rawResp))
	}

	// Close server and verify packetUpLinks is empty and goroutines don't leak.
	beforeCloseG := runtime.NumGoroutine()
	_ = srv.Close()
	cancel()
	if serr := <-serveDone; serr != nil {
		t.Logf("serve exit: %v", serr)
	}

	srv.packetUpMu.RLock()
	remaining := len(srv.packetUpLinks)
	srv.packetUpMu.RUnlock()
	if remaining != 0 {
		t.Fatalf("packetUpLinks remaining after Server.Close() = %d, want 0", remaining)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeCloseG {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if afterG := runtime.NumGoroutine(); afterG > beforeCloseG+2 {
		t.Fatalf("goroutine leak after Server.Close(): before=%d after=%d", beforeCloseG, afterG)
	}
}

func TestPacketUpServerReorderBufferDoSBounds(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/cdn/sync",
		SplitPath: "/cdn/sync/up",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			sealer.ClearKeys()
			opener.ClearKeys()
			_ = link.Close()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	// Case 1: seq=1000 outside reorder window (32) -> closes link & unregisters.
	var uid1 [crypto.PacketUpUplinkIDLen]byte
	var key1 [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(uid1[:])
	_, _ = rand.Read(key1[:])
	lnk1 := newPacketUpServerLink(srv, 1, crypto.DefaultMaxBatchBytes, uid1, key1, 0)
	if !srv.registerPacketUpLink(uid1, lnk1) {
		t.Fatal("register lnk1 failed")
	}
	if res := lnk1.deliverChunk(1000, packFrame([]byte("far-future"))); res != chunkOverflow {
		t.Fatalf("seq=1000 deliverChunk = %v, want chunkOverflow", res)
	}
	if !lnk1.closed.Load() {
		t.Fatal("lnk1 was not closed after out-of-window seq=1000")
	}

	// Case 2: flood > 2 MiB of out-of-order chunks without seq=0 -> hard cap closes link, 0 OOM.
	var uid2 [crypto.PacketUpUplinkIDLen]byte
	var key2 [crypto.PacketUpMACKeyLen]byte
	_, _ = rand.Read(uid2[:])
	_, _ = rand.Read(key2[:])
	lnk2 := newPacketUpServerLink(srv, 2, crypto.DefaultMaxBatchBytes, uid2, key2, 0)
	if !srv.registerPacketUpLink(uid2, lnk2) {
		t.Fatal("register lnk2 failed")
	}
	bigChunk := make([]byte, 1<<20) // 1 MiB each; exceeds maxReorderBytes (up to 16 MiB)
	overflowed := false
	for seq := uint64(1); seq <= 20; seq++ {
		res := lnk2.deliverChunk(seq, bigChunk)
		if res == chunkOverflow {
			overflowed = true
			break
		}
		if res != chunkDelivered {
			t.Fatalf("seq=%d unexpected result %v", seq, res)
		}
	}
	if !overflowed {
		t.Fatal("expected reorder flood exceeding maxReorderBytes without seq=0 to trigger chunkOverflow")
	}
	if !lnk2.closed.Load() {
		t.Fatal("lnk2 was not closed after exceeding reorder cap")
	}

	srv.packetUpMu.RLock()
	n := len(srv.packetUpLinks)
	srv.packetUpMu.RUnlock()
	if n != 0 {
		t.Fatalf("packetUpLinks len = %d after overflow close, want 0", n)
	}
}

// startBufferingHTTP11Proxy starts an h2c frontend proxy that fully buffers
// every POST request body with io.ReadAll before forwarding via HTTP/1.1 to
// originAddr (emulating CloudFront / Cloudflare / Nginx default buffering),
// while streaming GET responses with immediate Flush.
func startBufferingHTTP11Proxy(t *testing.T, originAddr string) (string, func()) {
	t.Helper()
	h1Transport := &http.Transport{
		ForceAttemptHTTP2: false,
		MaxIdleConns:      32,
		IdleConnTimeout:   30 * time.Second,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyReader io.Reader
		var contentLen int64
		if r.Method == http.MethodPost {
			// Strictly buffer the entire POST body (where streaming split would deadlock).
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read body failed", http.StatusBadGateway)
				return
			}
			bodyReader = bytes.NewReader(raw)
			contentLen = int64(len(raw))
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+originAddr+r.URL.RequestURI(), bodyReader)
		if err != nil {
			http.Error(w, "bad req", http.StatusBadGateway)
			return
		}
		outReq.ContentLength = contentLen
		for k, vv := range r.Header {
			for _, v := range vv {
				outReq.Header.Add(k, v)
			}
		}
		resp, err := h1Transport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, "upstream failed", http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		flusher, hasFlush := w.(http.Flusher)
		if hasFlush {
			flusher.Flush()
		}
		buf := make([]byte, 16384)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if hasFlush {
					flusher.Flush()
				}
			}
			if rerr != nil {
				return
			}
		}
	})

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:   handler,
		Protocols: &protos,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 256,
			MaxReadFrameSize:     maxCarrierMessageBytes,
		},
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		h1Transport.CloseIdleConnections()
	}
}

func TestH2PacketUpThroughBufferingHTTP11Proxy(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const (
		dlTotal   = 8 << 20 // 8 MiB DL
		ulTotal   = 4 << 20 // 4 MiB UL
		chunkSize = 14000
	)
	dlSrc := make([]byte, dlTotal)
	ulSrc := make([]byte, ulTotal)
	_, _ = rand.Read(dlSrc)
	_, _ = rand.Read(ulSrc)
	wantDLHash := sha256.Sum256(dlSrc)
	wantULHash := sha256.Sum256(ulSrc)

	srvULHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 1)

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/cdn/pu/down",
		SplitPath:      "/cdn/pu/up",
		SrvCtx:         srvCtx,
		InitTimeout:    5 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				defer func() {
					sealer.ClearKeys()
					opener.ClearKeys()
					_ = link.Close()
				}()
				// Concurrently send 8 MiB DL and receive 4 MiB UL.
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					envBuf := crypto.AcquireEnvelopeBuf()
					defer crypto.ReleaseEnvelopeBuf(envBuf)
					for off := 0; off < len(dlSrc); off += chunkSize {
						end := off + chunkSize
						if end > len(dlSrc) {
							end = len(dlSrc)
						}
						sealed, serr := crypto.SealEnvelope(sealer, dlSrc[off:end], false, crypto.DefaultMaxBatchBytes, envBuf[:])
						if serr != nil {
							srvErrCh <- serr
							return
						}
						if serr := link.SendBatch(ctx, sealed); serr != nil {
							srvErrCh <- serr
							return
						}
					}
				}()

				h := sha256.New()
				rawBuf := make([]byte, maxCarrierMessageBytes)
				plainBuf := make([]byte, maxCarrierMessageBytes)
				got := 0
				for got < ulTotal {
					n, rerr := link.RecvBatch(ctx, rawBuf)
					if rerr != nil {
						srvErrCh <- fmt.Errorf("server RecvBatch at %d/%d: %w", got, ulTotal, rerr)
						wg.Wait()
						return
					}
					frames, _, oerr := crypto.OpenEnvelope(opener, rawBuf[:n], plainBuf)
					if oerr != nil {
						srvErrCh <- fmt.Errorf("server OpenEnvelope at %d/%d: %w", got, ulTotal, oerr)
						wg.Wait()
						return
					}
					_, _ = h.Write(frames)
					got += len(frames)
				}
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				srvULHashCh <- sum
				wg.Wait()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	proxyAddr, closeProxy := startBufferingHTTP11Proxy(t, ln.Addr().String())
	defer closeProxy()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          proxyAddr,
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "cdn.example.com",
		Path:                "/cdn/pu/down",
		SplitPath:           "/cdn/pu/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    128 << 10,
		PacketUpConcurrency: 2,
		PlainHTTP2:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnk.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("ClientHandshakeLink over buffering HTTP/1.1 proxy failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	// Concurrently upload 4 MiB and download 8 MiB.
	ulErrCh := make(chan error, 1)
	go func() {
		envBuf := crypto.AcquireEnvelopeBuf()
		defer crypto.ReleaseEnvelopeBuf(envBuf)
		for off := 0; off < len(ulSrc); off += chunkSize {
			end := off + chunkSize
			if end > len(ulSrc) {
				end = len(ulSrc)
			}
			sealed, serr := crypto.SealEnvelope(cliSealer, ulSrc[off:end], false, crypto.DefaultMaxBatchBytes, envBuf[:])
			if serr != nil {
				ulErrCh <- serr
				return
			}
			if serr := lnk.SendBatch(ctx, sealed); serr != nil {
				ulErrCh <- serr
				return
			}
		}
		ulErrCh <- nil
	}()

	dlHash := sha256.New()
	rawBuf := make([]byte, maxCarrierMessageBytes)
	plainBuf := make([]byte, maxCarrierMessageBytes)
	gotDL := 0
	for gotDL < dlTotal {
		n, rerr := lnk.RecvBatch(ctx, rawBuf)
		if rerr != nil {
			t.Fatalf("client RecvBatch at %d/%d: %v", gotDL, dlTotal, rerr)
		}
		frames, _, oerr := crypto.OpenEnvelope(cliOpener, rawBuf[:n], plainBuf)
		if oerr != nil {
			t.Fatalf("client OpenEnvelope at %d/%d: %v", gotDL, dlTotal, oerr)
		}
		_, _ = dlHash.Write(frames)
		gotDL += len(frames)
	}
	if err := <-ulErrCh; err != nil {
		t.Fatalf("client UL failed: %v", err)
	}
	select {
	case serr := <-srvErrCh:
		t.Fatalf("server error: %v", serr)
	case gotULHash := <-srvULHashCh:
		if gotULHash != wantULHash {
			t.Fatal("UL SHA-256 mismatch")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server UL hash")
	}
	var gotDLHash [32]byte
	copy(gotDLHash[:], dlHash.Sum(nil))
	if gotDLHash != wantDLHash {
		t.Fatal("DL SHA-256 mismatch")
	}

	// Clean close and verify server packetUpLinks clears to 0 within < 1s.
	beforeG := runtime.NumGoroutine()
	_ = lnk.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		srv.packetUpMu.RLock()
		rem := len(srv.packetUpLinks)
		srv.packetUpMu.RUnlock()
		if rem == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.packetUpMu.RLock()
	rem := len(srv.packetUpLinks)
	srv.packetUpMu.RUnlock()
	if rem != 0 {
		t.Fatalf("packetUpLinks remaining after client Close() = %d, want 0", rem)
	}
	if afterG := runtime.NumGoroutine(); afterG > beforeG+2 {
		t.Fatalf("goroutine growth after Close(): before=%d after=%d", beforeG, afterG)
	}
}

func TestH2PacketUpDualHostTLS(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	upCertPath, upKeyPath, _ := generateTestCertFiles(t, "up.example.com")
	dlCertPath, dlKeyPath, _ := generateTestCertFiles(t, "dl.example.com")

	upCert, err := tls.LoadX509KeyPair(upCertPath, upKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	dlCert, err := tls.LoadX509KeyPair(dlCertPath, dlKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	upPinBytes := sha256.Sum256(upCert.Certificate[0])
	dlPinBytes := sha256.Sum256(dlCert.Certificate[0])

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Origin h2c server behind two distinct TLS 1.3 listeners (different SNI & cert pins).
	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/dual/down",
		SplitPath:      "/dual/up",
		SrvCtx:         srvCtx,
		InitTimeout:    5 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				defer func() {
					sealer.ClearKeys()
					opener.ClearKeys()
					_ = link.Close()
				}()
				raw := make([]byte, maxCarrierMessageBytes)
				plain := make([]byte, maxCarrierMessageBytes)
				out := make([]byte, maxCarrierMessageBytes)
				n, rerr := link.RecvBatch(ctx, raw)
				if rerr != nil {
					return
				}
				frames, _, oerr := crypto.OpenEnvelope(opener, raw[:n], plain)
				if oerr != nil {
					return
				}
				sealed, serr := crypto.SealEnvelope(sealer, append([]byte("echo:"), frames...), false, crypto.DefaultMaxBatchBytes, out)
				if serr != nil {
					return
				}
				_ = link.SendBatch(ctx, sealed)
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	startTLSFront := func(cert tls.Certificate) (string, func()) {
		var lc net.ListenConfig
		ln, lerr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		var protos http.Protocols
		protos.SetHTTP2(true)
		hs := &http.Server{
			Handler:   srv,
			Protocols: &protos,
			TLSConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				NextProtos:   []string{"h2"},
				Certificates: []tls.Certificate{cert},
			},
		}
		go func() { _ = hs.ServeTLS(ln, "", "") }()
		return ln.Addr().String(), func() { _ = hs.Close() }
	}

	upAddr, closeUp := startTLSFront(upCert)
	defer closeUp()
	dlAddr, closeDl := startTLSFront(dlCert)
	defer closeDl()
	defer func() { _ = srv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:            upAddr,
		DownlinkAddr:          dlAddr,
		SNI:                   "up.example.com",
		DownlinkSNI:           "dl.example.com",
		TLSCertSHA256:         hex.EncodeToString(upPinBytes[:]),
		DownlinkTLSCertSHA256: hex.EncodeToString(dlPinBytes[:]),
		ServerPubKey:          priv.PublicKey().Bytes(),
		PSK:                   psk[:],
		Path:                  "/dual/down",
		SplitPath:             "/dual/up",
		PacketUpMode:          true,
		Fingerprint:           "chrome",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnk.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("dual-host packet-up handshake failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	out := make([]byte, maxCarrierMessageBytes)
	sealed, err := crypto.SealEnvelope(cliSealer, []byte("dual-host-hello"), false, crypto.DefaultMaxBatchBytes, out)
	if err != nil {
		t.Fatal(err)
	}
	if serr := lnk.SendBatch(ctx, sealed); serr != nil {
		t.Fatal(serr)
	}
	raw := make([]byte, maxCarrierMessageBytes)
	plain := make([]byte, maxCarrierMessageBytes)
	n, err := lnk.RecvBatch(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	frames, _, err := crypto.OpenEnvelope(cliOpener, raw[:n], plain)
	if err != nil {
		t.Fatal(err)
	}
	if string(frames) != "echo:dual-host-hello" {
		t.Fatalf("dual-host echo = %q, want echo:dual-host-hello", string(frames))
	}
	if pinger, ok := lnk.(carrier.Pinger); ok {
		if err := pinger.Ping(ctx); err != nil {
			t.Fatalf("dual-host Ping failed: %v", err)
		}
	}
}

func TestH2PacketUpHighConcurrencyPipelineOutOfOrder(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var psk [crypto.PSKLen]byte
	_, _ = rand.Read(psk[:])
	srvCtx, err := crypto.NewServerContext(priv.Bytes(), psk[:])
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const (
		totalBytes = 4 << 20 // 4 MiB upload with artificial out-of-order POST jitter
		chunkSize  = 14000
	)
	src := make([]byte, totalBytes)
	_, _ = rand.Read(src)
	wantHash := sha256.Sum256(src)

	gotHashCh := make(chan [32]byte, 1)
	srvErrCh := make(chan error, 1)

	srv, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:0",
		Transport:      "h2c",
		Path:           "/ooo/down",
		SplitPath:      "/ooo/up",
		SrvCtx:         srvCtx,
		InitTimeout:    5 * time.Second,
		ConfirmTimeout: 5 * time.Second,
		OnLink: func(link carrier.Link, _ *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			go func() {
				defer func() {
					sealer.ClearKeys()
					opener.ClearKeys()
					_ = link.Close()
				}()
				h := sha256.New()
				raw := make([]byte, maxCarrierMessageBytes)
				plain := make([]byte, maxCarrierMessageBytes)
				got := 0
				for got < totalBytes {
					n, rerr := link.RecvBatch(ctx, raw)
					if rerr != nil {
						srvErrCh <- fmt.Errorf("RecvBatch at %d/%d: %w", got, totalBytes, rerr)
						return
					}
					frames, _, oerr := crypto.OpenEnvelope(opener, raw[:n], plain)
					if oerr != nil {
						srvErrCh <- fmt.Errorf("OpenEnvelope (AEAD nonce order error!) at %d/%d: %w", got, totalBytes, oerr)
						return
					}
					_, _ = h.Write(frames)
					got += len(frames)
				}
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				gotHashCh <- sum
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeListener(ctx, ln) }()
	defer func() { _ = srv.Close() }()

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:          ln.Addr().String(),
		ServerPubKey:        priv.PublicKey().Bytes(),
		PSK:                 psk[:],
		SNI:                 "ooo.example.com",
		Path:                "/ooo/down",
		SplitPath:           "/ooo/up",
		PacketUpMode:        true,
		MaxEachPostBytes:    64 << 10,
		PacketUpConcurrency: 4,
		PlainHTTP2:          true,
		packetUpDebugPostHook: func(seq uint64) {
			// Invert arrival order across concurrent workers: even seqs wait slightly longer.
			if seq >= 2 && seq%2 == 0 {
				time.Sleep(12 * time.Millisecond)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	lnk, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnk.Close() }()

	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	cliSealer, cliOpener, _, err := crypto.ClientHandshakeLink(ctx, lnk, priv.PublicKey().Bytes(), psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer cliSealer.ClearKeys()
	defer cliOpener.ClearKeys()

	envBuf := crypto.AcquireEnvelopeBuf()
	defer crypto.ReleaseEnvelopeBuf(envBuf)
	for off := 0; off < len(src); off += chunkSize {
		end := off + chunkSize
		if end > len(src) {
			end = len(src)
		}
		sealed, serr := crypto.SealEnvelope(cliSealer, src[off:end], false, crypto.DefaultMaxBatchBytes, envBuf[:])
		if serr != nil {
			t.Fatal(serr)
		}
		if serr := lnk.SendBatch(ctx, sealed); serr != nil {
			t.Fatalf("SendBatch at %d: %v", off, serr)
		}
	}

	select {
	case err := <-srvErrCh:
		t.Fatalf("server failed under out-of-order pipeline: %v", err)
	case got := <-gotHashCh:
		if got != wantHash {
			t.Fatal("SHA-256 mismatch under out-of-order pipeline")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server hash")
	}
}
