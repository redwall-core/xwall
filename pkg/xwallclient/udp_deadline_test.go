package xwallclient

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestUDPReadFromDeadlineCtxCanceledEarly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c := newRegressionClientServer(ctx, t, nil)
	defer func() { _ = c.Close() }()

	uconn, err := c.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer func() { _ = uconn.Close() }()

	// Set a future deadline, then cancel readCtx slightly early (simulating
	// time.AfterFunc firing before time.Now() >= deadline).
	if err := uconn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	go func() {
		time.Sleep(25 * time.Millisecond)
		uconn.mu.Lock()
		rcancel := uconn.readCancel
		uconn.mu.Unlock()
		if rcancel != nil {
			rcancel()
		}
	}()

	buf := make([]byte, 128)
	_, _, rerr := uconn.ReadFrom(buf)
	if !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom after early readCtx cancel = %v, want os.ErrDeadlineExceeded", rerr)
	}

	// Verify closed UDPConn still returns net.ErrClosed.
	_ = uconn.Close()
	if _, _, cerr := uconn.ReadFrom(buf); !errors.Is(cerr, net.ErrClosed) {
		t.Fatalf("ReadFrom after Close = %v, want net.ErrClosed", cerr)
	}
}
