package tests

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

func TestPacketUpGETCleanChunkedEOFOnClose(t *testing.T) {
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
	srvCtx, err := crypto.NewServerContext(priv, psk[:])
	if err != nil {
		t.Fatal(err)
	}

	reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			defer func() { _ = st.Close() }()
			_, _ = io.Copy(st, st)
		},
	})
	defer func() { _ = reg.Close() }()

	h2Srv, err := h2.NewServer(h2.ServerConfig{
		Listen:    "127.0.0.1:0",
		Transport: "h2c",
		Path:      "/pu/down",
		SplitPath: "/pu/up",
		SrvCtx:    srvCtx,
		OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return reg.AttachLink(link, sealer, opener, peer)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	originLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h2Srv.ServeListener(ctx, originLn) }()
	defer func() { _ = h2Srv.Close() }()

	// Simulate Nginx HTTP/2 edge -> HTTP/1.1 upstream proxy_pass without buffering.
	var prematureUpstreamEOF atomic.Int32
	originURL, _ := url.Parse("http://" + originLn.Addr().String())
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(originURL)
		},
		FlushInterval: -1,
		Transport: &http.Transport{
			ForceAttemptHTTP2: false,
			DisableKeepAlives: false,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
			if r.Method == http.MethodGet && !errors.Is(e, context.Canceled) {
				prematureUpstreamEOF.Add(1)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	baseTr := rp.Transport
	rp.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, rerr := baseTr.RoundTrip(req)
		if rerr != nil || req.Method != http.MethodGet {
			return resp, rerr
		}
		origBody := resp.Body
		resp.Body = &eofWatchReadCloser{
			ReadCloser: origBody,
			onErr: func(berr error) {
				if !errors.Is(berr, io.EOF) && !errors.Is(berr, context.Canceled) {
					prematureUpstreamEOF.Add(1)
				}
			},
		}
		return resp, nil
	})

	var edgeProtos http.Protocols
	edgeProtos.SetHTTP1(true)
	edgeProtos.SetUnencryptedHTTP2(true)
	edgeLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := &http.Server{
		Handler:   rp,
		Protocols: &edgeProtos,
	}
	go func() { _ = edgeSrv.Serve(edgeLn) }()
	defer func() { _ = edgeSrv.Close() }()

	tr, err := h2.NewClientTransport(h2.ClientConfig{
		ServerAddr:   edgeLn.Addr().String(),
		ServerPubKey: pub,
		PSK:          psk[:],
		SNI:          "edge.example.invalid",
		Path:         "/pu/down",
		SplitPath:    "/pu/up",
		PacketUpMode: true,
		PlainHTTP2:   true,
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
		Dial:      proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM),
		SessionID: sid,
		PoolSize:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("clean-chunked-eof-check")
	if _, err = st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err = io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = sess.Close()

	deadline := time.Now().Add(3 * time.Second)
	for reg.Stats().ActiveSessions > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	if bad := prematureUpstreamEOF.Load(); bad != 0 {
		t.Fatalf("detected %d premature upstream HTTP/1.1 GET chunked close errors, want 0", bad)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type eofWatchReadCloser struct {
	io.ReadCloser
	once  sync.Once
	onErr func(error)
}

func (r *eofWatchReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err != nil {
		r.once.Do(func() { r.onErr(err) })
	}
	return n, err
}

func TestPacketUpCDNBufferingNoCyclicDisconnectNoRetx(t *testing.T) {
	t.Run("time_buffered_edge_6s_zero_disconnect_zero_retx", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()

		priv, pub, err := crypto.GenerateServerKeypair()
		if err != nil {
			t.Fatal(err)
		}
		psk, err := crypto.GeneratePSK()
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, err := crypto.NewServerContext(priv, psk[:])
		if err != nil {
			t.Fatal(err)
		}

		reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
			Accept: func(st *mux.Stream) {
				defer func() { _ = st.Close() }()
				buf := make([]byte, 1024)
				for {
					n, rerr := st.Read(buf)
					if n > 0 {
						if _, werr := st.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			},
		})
		defer func() { _ = reg.Close() }()

		h2Srv, err := h2.NewServer(h2.ServerConfig{
			Listen:    "127.0.0.1:0",
			Transport: "h2c",
			Path:      "/cf/down",
			SplitPath: "/cf/up",
			SrvCtx:    srvCtx,
			OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				return reg.AttachLink(link, sealer, opener, peer)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var lc net.ListenConfig
		originLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = h2Srv.ServeListener(ctx, originLn) }()
		defer func() { _ = h2Srv.Close() }()

		var enableDelay atomic.Bool
		var getRequests atomic.Int32
		originURL, _ := url.Parse("http://" + originLn.Addr().String())
		edgeMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				rp := &httputil.ReverseProxy{
					Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(originURL) },
					FlushInterval: -1,
				}
				rp.ServeHTTP(w, r)
				return
			}
			getRequests.Add(1)
			upReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, originURL.String()+r.RequestURI, nil)
			upReq.Header = r.Header.Clone()
			upResp, uerr := http.DefaultTransport.RoundTrip(upReq)
			if uerr != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer func() { _ = upResp.Body.Close() }()
			for k, vv := range upResp.Header {
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(upResp.StatusCode)
			fl, _ := w.(http.Flusher)
			if fl != nil {
				fl.Flush()
			}

			type chunk struct {
				data []byte
				err  error
			}
			ch := make(chan chunk, 64)
			go func() {
				defer close(ch)
				buf := make([]byte, 16<<10)
				for {
					n, rerr := upResp.Body.Read(buf)
					if n > 0 {
						cp := make([]byte, n)
						copy(cp, buf[:n])
						ch <- chunk{data: cp}
					}
					if rerr != nil {
						ch <- chunk{err: rerr}
						return
					}
				}
			}()

			var pending bytes.Buffer
			flushTimer := time.NewTimer(time.Hour)
			flushTimer.Stop()
			defer flushTimer.Stop()
			timerArmed := false

			for {
				select {
				case <-r.Context().Done():
					return
				case c, ok := <-ch:
					if !ok {
						if pending.Len() > 0 {
							_, _ = w.Write(pending.Bytes())
							if fl != nil {
								fl.Flush()
							}
						}
						return
					}
					if len(c.data) > 0 {
						if !enableDelay.Load() {
							_, _ = w.Write(c.data)
							if fl != nil {
								fl.Flush()
							}
						} else {
							_, _ = pending.Write(c.data)
							if !timerArmed {
								flushTimer.Reset(6 * time.Second)
								timerArmed = true
							}
						}
					}
					if c.err != nil {
						if pending.Len() > 0 {
							_, _ = w.Write(pending.Bytes())
							if fl != nil {
								fl.Flush()
							}
						}
						return
					}
				case <-flushTimer.C:
					timerArmed = false
					if pending.Len() > 0 {
						_, _ = w.Write(pending.Bytes())
						pending.Reset()
						if fl != nil {
							fl.Flush()
						}
					}
				}
			}
		})

		var edgeProtos http.Protocols
		edgeProtos.SetUnencryptedHTTP2(true)
		edgeLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		edgeSrv := &http.Server{Handler: edgeMux, Protocols: &edgeProtos}
		go func() { _ = edgeSrv.Serve(edgeLn) }()
		defer func() { _ = edgeSrv.Close() }()

		tr, err := h2.NewClientTransport(h2.ClientConfig{
			ServerAddr:   edgeLn.Addr().String(),
			ServerPubKey: pub,
			PSK:          psk[:],
			SNI:          "cf.example.invalid",
			Path:         "/cf/down",
			SplitPath:    "/cf/up",
			PacketUpMode: true,
			PlainHTTP2:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()

		sid, err := crypto.GenerateSessionID()
		if err != nil {
			t.Fatal(err)
		}
		var dialCount atomic.Int32
		baseDial := proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM)
		sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
			Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
				dialCount.Add(1)
				return baseDial(dctx, role)
			},
			SessionID:    sid,
			PoolSize:     1,
			ScanInterval: 25 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if serr := sess.Start(); serr != nil {
			t.Fatal(serr)
		}
		defer func() { _ = sess.Close() }()

		enableDelay.Store(true)

		st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		for turn := 0; turn < 2; turn++ {
			msg := []byte(fmt.Sprintf("interactive-turn-%d-payload-64B-padding-xxxxxxxxxxxxxxxxxxxx", turn))
			if _, werr := st.Write(msg); werr != nil {
				t.Fatalf("turn %d write: %v", turn, werr)
			}
			reply := make([]byte, len(msg))
			if _, rerr := io.ReadFull(st, reply); rerr != nil {
				t.Fatalf("turn %d read: %v", turn, rerr)
			}
			if !bytes.Equal(reply, msg) {
				t.Fatalf("turn %d echo mismatch: got %q want %q", turn, reply, msg)
			}
		}

		if got := dialCount.Load(); got != 1 {
			t.Fatalf("cyclic packet-up reconnect detected under 6s CDN buffering: dialCount=%d getRequests=%d, want 1", got, getRequests.Load())
		}
		if got := getRequests.Load(); got != 1 {
			t.Fatalf("GET downlink torn down under 6s CDN buffering: getRequests=%d, want 1", got)
		}
		if retx := sess.TotalRetxBytes(); retx != 0 {
			t.Fatalf("spurious client retransmission storm under 6s CDN buffering: TotalRetxBytes=%d, want 0", retx)
		}
	})

	t.Run("size_buffered_4KiB_edge_flushed_fast_by_server_pad", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		priv, pub, err := crypto.GenerateServerKeypair()
		if err != nil {
			t.Fatal(err)
		}
		psk, err := crypto.GeneratePSK()
		if err != nil {
			t.Fatal(err)
		}
		srvCtx, err := crypto.NewServerContext(priv, psk[:])
		if err != nil {
			t.Fatal(err)
		}

		reg := mux.NewServerRegistry(ctx, mux.ServerConfig{
			Accept: func(st *mux.Stream) {
				defer func() { _ = st.Close() }()
				buf := make([]byte, 512)
				n, rerr := st.Read(buf)
				if n > 0 {
					_, _ = st.Write(buf[:n])
				}
				if rerr != nil {
					return
				}
			},
		})
		defer func() { _ = reg.Close() }()

		h2Srv, err := h2.NewServer(h2.ServerConfig{
			Listen:    "127.0.0.1:0",
			Transport: "h2c",
			Path:      "/cf4k/down",
			SplitPath: "/cf4k/up",
			SrvCtx:    srvCtx,
			OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				return reg.AttachLink(link, sealer, opener, peer)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var lc net.ListenConfig
		originLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = h2Srv.ServeListener(ctx, originLn) }()
		defer func() { _ = h2Srv.Close() }()

		var buffer4K atomic.Bool
		originURL, _ := url.Parse("http://" + originLn.Addr().String())
		edgeMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				(&httputil.ReverseProxy{
					Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(originURL) },
					FlushInterval: -1,
				}).ServeHTTP(w, r)
				return
			}
			upReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, originURL.String()+r.RequestURI, nil)
			upReq.Header = r.Header.Clone()
			upResp, uerr := http.DefaultTransport.RoundTrip(upReq)
			if uerr != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer func() { _ = upResp.Body.Close() }()
			w.WriteHeader(upResp.StatusCode)
			fl, _ := w.(http.Flusher)
			if fl != nil {
				fl.Flush()
			}
			var hold bytes.Buffer
			buf := make([]byte, 8192)
			for {
				n, rerr := upResp.Body.Read(buf)
				if n > 0 {
					if !buffer4K.Load() {
						_, _ = w.Write(buf[:n])
						if fl != nil {
							fl.Flush()
						}
					} else {
						_, _ = hold.Write(buf[:n])
						if hold.Len() >= 4096 {
							_, _ = w.Write(hold.Bytes())
							hold.Reset()
							if fl != nil {
								fl.Flush()
							}
						}
					}
				}
				if rerr != nil {
					if hold.Len() > 0 {
						_, _ = w.Write(hold.Bytes())
						if fl != nil {
							fl.Flush()
						}
					}
					return
				}
			}
		})

		var edgeProtos http.Protocols
		edgeProtos.SetUnencryptedHTTP2(true)
		edgeLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		edgeSrv := &http.Server{Handler: edgeMux, Protocols: &edgeProtos}
		go func() { _ = edgeSrv.Serve(edgeLn) }()
		defer func() { _ = edgeSrv.Close() }()

		tr, err := h2.NewClientTransport(h2.ClientConfig{
			ServerAddr:   edgeLn.Addr().String(),
			ServerPubKey: pub,
			PSK:          psk[:],
			SNI:          "cf4k.example.invalid",
			Path:         "/cf4k/down",
			SplitPath:    "/cf4k/up",
			PacketUpMode: true,
			PlainHTTP2:   true,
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
			Dial:      proxy.NewLinkDialer(tr, pub, psk[:], sid, crypto.CarrierH2Split, crypto.CipherAES256GCM),
			SessionID: sid,
			PoolSize:  1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if serr := sess.Start(); serr != nil {
			t.Fatal(serr)
		}
		defer func() { _ = sess.Close() }()

		buffer4K.Store(true)

		start := time.Now()
		st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "127.0.0.1", Port: 80}, nil)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("tiny-32B-interactive-ping-msg!!!")
		if _, err = st.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err = io.ReadFull(st, got); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		_ = st.Close()
		if elapsed > 1*time.Second {
			t.Fatalf("4KiB-buffered CDN edge reply took %v, expected < 1s via adaptive server flush pad", elapsed)
		}
	})
}
