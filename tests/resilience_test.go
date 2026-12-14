package tests

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func echoRoundTrip(t *testing.T, st *mux.Stream, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	if err := st.SetDeadline(start.Add(limit)); err != nil {
		t.Error(err)
		return limit
	}
	payload := bytes.Repeat([]byte("xwl-blackhole!!!"), 2048)
	if _, err := st.Write(payload); err != nil {
		t.Errorf("write after %v: %v", time.Since(start), err)
		return limit
	}
	if err := st.CloseWrite(); err != nil {
		t.Error(err)
		return limit
	}
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, payload) {
		t.Errorf("echo after %v: bytes=%d/%d err=%v", time.Since(start), len(got), len(payload), err)
		return limit
	}
	return time.Since(start)
}

func TestSplitModeAllUplinksBlackholeFromStartRecoversFast(t *testing.T) {
	for _, tc := range []struct {
		name      string
		blackhole int
	}{{"all-uplinks", 3}, {"one-uplink", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startMuxServer(t, echoStream)
			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			tracker := newConnTracker()
			base := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0)
			var dropped atomic.Int32
			sess, err := mux.NewClientSession(srv.ctx, mux.ClientConfig{
				SessionID: sid, PoolSize: 3, Split: true, PingInterval: 25 * time.Second,
				Dial: func(ctx context.Context, r carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
					lnk, sealer, opener, rtt, derr := base(ctx, r)
					if derr == nil && r == carrier.DirectionUplinkOnly && int(dropped.Add(1)) <= tc.blackhole {
						lnk = &splitBlackholeLink{Link: lnk, role: r, done: make(chan struct{})}
					}
					return lnk, sealer, opener, rtt, derr
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sess.Close() }()
			if serr := sess.Start(); serr != nil {
				t.Fatal(serr)
			}
			var wg sync.WaitGroup
			elapsed := make([]time.Duration, 3)
			for i := range elapsed {
				st, oerr := sess.OpenStream(echoTarget, nil)
				if oerr != nil {
					t.Fatal(oerr)
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					elapsed[i] = echoRoundTrip(t, st, 10*time.Second)
				}()
			}
			wg.Wait()
			for _, d := range elapsed {
				if d >= 10*time.Second {
					t.Fatalf("recovery took %v, want < 10s", d)
				}
			}
			if tc.blackhole == 1 {
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
					if _, down, _ := tracker.roleCounts(); down >= 3 {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
				if _, down, _ := tracker.roleCounts(); down != 3 {
					t.Fatalf("healthy idle downlinks were recycled: %d downlink dials, want exactly 3", down)
				}
			}
			t.Logf("recovered in %v (blackholed uplinks: %d)", elapsed, tc.blackhole)
		})
	}
}

// TestSplitModePool3AllDownlinksBlackholeRecovers verifies that with pool=3
// and all 3 initial downlinks blackholed, the second silent-uplink timeout
// replaces the dead downlinks and recovers traffic within 12s.
func TestSplitModePool3AllDownlinksBlackholeRecovers(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	base := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0)
	var dropped atomic.Int32
	sess, err := mux.NewClientSession(srv.ctx, mux.ClientConfig{
		SessionID: sid, PoolSize: 3, Split: true, PingInterval: 25 * time.Second,
		Dial: func(ctx context.Context, r carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, sealer, opener, rtt, derr := base(ctx, r)
			if derr == nil && r == carrier.DirectionDownlinkOnly && int(dropped.Add(1)) <= 3 {
				lnk = &splitBlackholeLink{Link: lnk, role: r, done: make(chan struct{})}
			}
			return lnk, sealer, opener, rtt, derr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	st, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := echoRoundTrip(t, st, 12*time.Second)
	if d >= 12*time.Second {
		t.Fatalf("recovery took %v, want < 12s", d)
	}
	t.Logf("recovered pool=3 all-downlinks blackhole in %v", d)
}

// freezeUplinkLink blackholes every batch send after freeze() while keeping the
// link open, emulating a mid-session TSPU freeze of a single carrier.
type freezeUplinkLink struct {
	carrier.Link
	frozen atomic.Bool
}

func (c *freezeUplinkLink) SendBatch(ctx context.Context, p []byte) error {
	if c.frozen.Load() {
		return nil
	}
	return c.Link.SendBatch(ctx, p)
}

// TestSplitModeMidSessionUplinkFreezeKeepsHealthyDownlinks waits for the full
// 3 uplink + 3 downlink pool, pushes traffic, freezes one live uplink and
// requires that the frozen uplink is replaced while none of the healthy,
// mostly idle downlinks are recycled (exactly 3 downlink dials in total).
func TestSplitModeMidSessionUplinkFreezeKeepsHealthyDownlinks(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnTracker()
	base := makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 0)
	var mu sync.Mutex
	var uplinks []*freezeUplinkLink
	sess, err := mux.NewClientSession(srv.ctx, mux.ClientConfig{
		SessionID: sid, PoolSize: 3, Split: true, PingInterval: 25 * time.Second,
		Dial: func(ctx context.Context, r carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, sealer, opener, rtt, derr := base(ctx, r)
			if derr == nil && r == carrier.DirectionUplinkOnly {
				fc := &freezeUplinkLink{Link: lnk}
				mu.Lock()
				uplinks = append(uplinks, fc)
				mu.Unlock()
				lnk = fc
			}
			return lnk, sealer, opener, rtt, derr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if up, down, _ := tracker.roleCounts(); up >= 3 && down >= 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if up, down, _ := tracker.roleCounts(); up != 3 || down != 3 {
		t.Fatalf("split pool incomplete: up=%d down=%d, want 3/3", up, down)
	}

	warm, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := echoRoundTrip(t, warm, 10*time.Second); d >= 10*time.Second {
		t.Fatal("warm-up echo failed")
	}

	mu.Lock()
	uplinks[0].frozen.Store(true)
	mu.Unlock()

	var wg sync.WaitGroup
	for range 3 {
		st, oerr := sess.OpenStream(echoTarget, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d := echoRoundTrip(t, st, 20*time.Second); d >= 20*time.Second {
				t.Error("echo through partially frozen uplink pool did not complete")
			}
		}()
	}
	wg.Wait()

	until := time.Now().Add(12 * time.Second)
	for time.Now().Before(until) {
		if up, _, _ := tracker.roleCounts(); up >= 4 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	up, down, _ := tracker.roleCounts()
	if up < 4 {
		t.Fatalf("frozen uplink was never replaced (uplink dials=%d); scenario not exercised", up)
	}
	if down != 3 {
		t.Fatalf("healthy downlinks were recycled: %d downlink dials, want exactly 3", down)
	}
}

// TestPeriodicRSTWithReapedCloses mixes a long-lived bulk stream with short
// half-closed streams while resetting a loopback TCP carrier every two seconds.
func TestPeriodicRSTWithReapedCloses(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprintf("split=%t", split), func(t *testing.T) {
			srv := startMuxServer(t, echoStream)
			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(srv.ctx, 60*time.Second)
			defer cancel()
			tracker := newConnTracker()
			sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
				SessionID: sid, PoolSize: 3, Split: split,
				Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, tracker, 1024*1024),
				PoolDialStagger: 10 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			t.Cleanup(func() {
				cancel()
				_ = sess.Close()
				wg.Wait()
			})
			if startErr := sess.Start(); startErr != nil {
				t.Fatal(startErr)
			}
			bulk, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				t.Fatal(err)
			}
			if deadlineErr := bulk.SetDeadline(time.Now().Add(45 * time.Second)); deadlineErr != nil {
				t.Fatal(deadlineErr)
			}
			errs := make(chan error, 4)
			stopChurn := make(chan struct{})
			var churnWG sync.WaitGroup
			var echoed atomic.Int64
			for worker := range 4 {
				wg.Add(1)
				churnWG.Add(1)
				go func() {
					defer wg.Done()
					defer churnWG.Done()
					tick := time.NewTicker(20 * time.Millisecond)
					defer tick.Stop()
					payload := bytes.Repeat([]byte{byte(worker + 1)}, 128)
					for {
						select {
						case <-ctx.Done():
							return
						case <-stopChurn:
							return
						case <-tick.C:
						}
						roundErr := func() error {
							st, openErr := sess.OpenStream(echoTarget, nil)
							if openErr != nil {
								return openErr
							}
							if deadlineErr := st.SetDeadline(time.Now().Add(15 * time.Second)); deadlineErr != nil {
								return deadlineErr
							}
							if _, werr := st.Write(payload); werr != nil {
								return werr
							}
							if cerr := st.CloseWrite(); cerr != nil {
								return cerr
							}
							got, rerr := io.ReadAll(st)
							if rerr != nil {
								return fmt.Errorf("stream %d echo/EOF after %d/%d bytes: %w",
									st.ID(), len(got), len(payload), rerr)
							}
							if !bytes.Equal(got, payload) {
								return fmt.Errorf("short stream echo mismatch: %d/%d bytes", len(got), len(payload))
							}
							return nil
						}()
						if roundErr != nil {
							if ctx.Err() == nil {
								errs <- roundErr
							}
							return
						}
						echoed.Add(1)
					}
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				tick := time.NewTicker(2 * time.Second)
				defer tick.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
						tracker.resetOne()
					}
				}
			}()
			payload := bytes.Repeat([]byte("periodic-rst-msg"), 640*1024) // 10 MiB
			writeErr := make(chan error, 1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				werr := writeAllStream(bulk, payload, 32*1024)
				if werr == nil {
					werr = bulk.CloseWrite()
				}
				writeErr <- werr
			}()
			got, err := io.ReadAll(bulk)
			if err != nil {
				t.Fatalf("bulk echo: %d/%d bytes, %v", len(got), len(payload), err)
			}
			if err := <-writeErr; err != nil {
				t.Fatalf("bulk write: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("bulk echo mismatch: %d/%d bytes", len(got), len(payload))
			}
			// Stop opening streams, but require every in-flight echo and EOF
			// to finish under continued RSTs before canceling the session.
			close(stopChurn)
			churnWG.Wait()
			cancel()
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Errorf("short stream: %v", err)
			}
			if kills := tracker.killCount(); kills < 3 {
				t.Fatalf("only %d RSTs injected, want at least 3", kills)
			}
			if echoed.Load() < 256 {
				t.Fatalf("only %d short streams completed, want at least 256", echoed.Load())
			}
			t.Logf("%s: %d real RSTs, %d dials, %d bytes and %d short streams echoed intact",
				srv.addr, tracker.killCount(), tracker.dialCount(), len(got), echoed.Load())
		})
	}
}

func TestServerRestartFailsOrphanedStreamsFast(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprintf("split=%t", split), func(t *testing.T) {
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
			var lc net.ListenConfig
			ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			var regPtr atomic.Pointer[mux.ServerRegistry]
			reg1 := mux.NewServerRegistry(ctx, mux.ServerConfig{Accept: echoStream})
			regPtr.Store(reg1)

			var srvWG sync.WaitGroup
			var srvConnsMu sync.Mutex
			srvConns := make(map[net.Conn]struct{})
			trackConn := func(c net.Conn) {
				srvConnsMu.Lock()
				srvConns[c] = struct{}{}
				srvConnsMu.Unlock()
			}
			untrackConn := func(c net.Conn) {
				srvConnsMu.Lock()
				delete(srvConns, c)
				srvConnsMu.Unlock()
			}
			srvWG.Add(1)
			go func() {
				defer srvWG.Done()
				for {
					conn, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					trackConn(conn)
					srvWG.Add(1)
					go func(c net.Conn) {
						defer srvWG.Done()
						defer untrackConn(c)
						lnk := newTCPFrameLink(c, nextTestLinkID.Add(1), carrier.DirectionBidirectional)
						peer, sealer, opener, herr := crypto.ServerHandshakeLink(ctx, lnk, srvCtx)
						if herr != nil || peer == nil {
							_ = lnk.Close()
							return
						}
						if aerr := regPtr.Load().AttachLink(lnk, sealer, opener, peer); aerr != nil {
							_ = lnk.Close()
						}
					}(conn)
				}
			}()
			t.Cleanup(func() {
				cancel()
				_ = ln.Close()
				if r := regPtr.Load(); r != nil {
					_ = r.Close()
				}
				srvWG.Wait()
			})

			sid, err := crypto.GenerateSessionID()
			if err != nil {
				t.Fatal(err)
			}
			sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
				SessionID:       sid,
				PoolSize:        2,
				Split:           split,
				Dial:            makeDialer(ln.Addr().String(), pub, psk[:], sid, newConnTracker(), 0),
				PoolDialStagger: 10 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sess.Close() })
			if err = sess.Start(); err != nil {
				t.Fatal(err)
			}

			// Open 2 long-lived streams (simulating SSH and game), do 1 exchange, then stay idle on Read.
			st1, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				t.Fatal(err)
			}
			st2, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			for i, st := range []*mux.Stream{st1, st2} {
				msg := []byte(fmt.Sprintf("ping-%d", i))
				if _, werr := st.Write(msg); werr != nil {
					t.Fatal(werr)
				}
				if _, rerr := io.ReadFull(st, buf[:len(msg)]); rerr != nil {
					t.Fatal(rerr)
				}
			}

			// Hard restart: swap to a brand-new empty ServerRegistry and close the old one (simulating kill -9 + restart).
			srvConnsMu.Lock()
			for c := range srvConns {
				if tcp, ok := c.(*net.TCPConn); ok {
					_ = tcp.SetLinger(0)
				}
				_ = c.Close()
			}
			srvConnsMu.Unlock()
			reg2 := mux.NewServerRegistry(ctx, mux.ServerConfig{Accept: echoStream})
			regPtr.Store(reg2)
			_ = reg1.Close()

			readErrs := make(chan error, 2)
			for _, st := range []*mux.Stream{st1, st2} {
				go func(s *mux.Stream) {
					_ = s.SetReadDeadline(time.Now().Add(6 * time.Second))
					var b [1]byte
					_, rerr := s.Read(b[:])
					readErrs <- rerr
				}(st)
			}
			for i := 0; i < 2; i++ {
				select {
				case rerr := <-readErrs:
					if !errors.Is(rerr, mux.ErrStreamReset) {
						t.Fatalf("orphaned stream %d Read error = %v, want ErrStreamReset", i, rerr)
					}
				case <-time.After(6 * time.Second):
					t.Fatalf("orphaned stream %d hung past 6s after server restart", i)
				}
			}
			_ = st1.Close()
			_ = st2.Close()

			// New OpenStream on the same client session must work immediately.
			st3, err := sess.OpenStream(echoTarget, nil)
			if err != nil {
				t.Fatalf("OpenStream after restart: %v", err)
			}
			_ = echoRoundTrip(t, st3, 5*time.Second)
			_ = st3.Close()
		})
	}
}

func TestKickUserFailsOrphanedStreamsOnReconnect(t *testing.T) {
	srv := startMuxServer(t, echoStream)
	sid, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(srv.ctx, 20*time.Second)
	defer cancel()

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		SessionID:       sid,
		PoolSize:        2,
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid, newConnTracker(), 0),
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	if err = sess.Start(); err != nil {
		t.Fatal(err)
	}

	st1, err := sess.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello-kick")
	if _, err = st1.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err = io.ReadFull(st1, buf); err != nil {
		t.Fatal(err)
	}

	if kicked := srv.registry.KickUser("default"); kicked != 1 {
		t.Fatalf("KickUser(default) = %d, want 1", kicked)
	}

	// Kicked SessionID is tombstoned so in-flight reconnects with the old
	// SessionID must be rejected rather than resurrecting the session.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.registry.SessionCount() == 0 && sess.LiveSocketCount() == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := srv.registry.SessionCount(); got != 0 {
		t.Fatalf("SessionCount after KickUser = %d, want 0", got)
	}
	time.Sleep(150 * time.Millisecond)
	if got := srv.registry.SessionCount(); got != 0 {
		t.Fatalf("kicked SessionID resurrected: SessionCount = %d, want 0", got)
	}
	_ = st1.Close()
	_ = sess.Close()

	// A new client session with a fresh SessionID succeeds immediately after KickUser.
	sid2, err := crypto.GenerateSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := mux.NewClientSession(ctx, mux.ClientConfig{
		SessionID:       sid2,
		PoolSize:        1,
		Dial:            makeDialer(srv.addr.String(), srv.pub, srv.psk, sid2, newConnTracker(), 0),
		PoolDialStagger: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess2.Close() })
	if err = sess2.Start(); err != nil {
		t.Fatalf("new session Start after KickUser: %v", err)
	}
	st2, err := sess2.OpenStream(echoTarget, nil)
	if err != nil {
		t.Fatalf("OpenStream after KickUser: %v", err)
	}
	_ = echoRoundTrip(t, st2, 5*time.Second)
	_ = st2.Close()
}
