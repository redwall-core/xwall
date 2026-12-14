package memblob

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
)

func TestMemBlobPutGetHeadDeleteAndLink(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	store := NewStore(10 * time.Millisecond)
	tr := NewTransport(store, Config{})
	defer func() { _ = tr.Close() }()
	ln := NewListener(store, Config{})
	defer func() { _ = ln.Close() }()

	cliLink, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliLink.Close() }()

	if caps := cliLink.Capabilities(); !caps.AsyncStorage || caps.MaxBatchBytes != DefaultMaxBatchBytes {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	acceptedCh := make(chan carrier.Link, 1)
	errCh := make(chan error, 1)
	go func() {
		l, aerr := ln.AcceptLink(ctx)
		if aerr != nil {
			errCh <- aerr
			return
		}
		acceptedCh <- l
	}()

	msg1 := []byte("hello memblob v2")
	if serr := cliLink.SendBatch(ctx, msg1); serr != nil {
		t.Fatal(serr)
	}

	var srvLink carrier.Link
	select {
	case srvLink = <-acceptedCh:
	case aerr := <-errCh:
		t.Fatal(aerr)
	}
	defer func() { _ = srvLink.Close() }()

	buf := make([]byte, 1024)
	n, err := srvLink.RecvBatch(ctx, buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], msg1) {
		t.Fatalf("got %q, want %q", buf[:n], msg1)
	}

	// Head should report missing after consumer Delete.
	if _, exists, herr := store.Head(ctx, objectKey(cliLink.(*Link).sidTag, "c2s", 0)); herr != nil || exists {
		t.Fatalf("expected consumed object deleted: exists=%v err=%v", exists, herr)
	}

	reply := []byte("ack from server")
	if serr := srvLink.SendBatch(ctx, reply); serr != nil {
		t.Fatal(serr)
	}
	n, err = cliLink.RecvBatch(ctx, buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("got %q, want %q", buf[:n], reply)
	}
	if got := store.ObjectCount(); got != 0 {
		t.Fatalf("expected 0 leaked objects in store, got %d", got)
	}
}

func TestMemblobRandomTagAndOrphanCleanup(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	store := NewStore(-1)
	tr := NewTransport(store, Config{})

	l1, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := tr.DialLink(ctx, carrier.DirectionBidirectional)
	if err != nil {
		t.Fatal(err)
	}
	tag1 := l1.(*Link).sidTag
	tag2 := l2.(*Link).sidTag
	if len(tag1) != 32 || len(tag2) != 32 || tag1 == tag2 {
		t.Fatalf("expected distinct 32-char random sidTags, got %q and %q", tag1, tag2)
	}

	// Put unread objects for l1 both c2s and s2c, plus knock doorbells.
	if serr := l1.SendBatch(ctx, []byte("orphan-c2s")); serr != nil {
		t.Fatal(serr)
	}
	if perr := store.Put(ctx, objectKey(tag1, "s2c", 0), []byte("orphan-s2c")); perr != nil {
		t.Fatal(perr)
	}
	store.Knock(tag1 + "/s2c")
	_ = l1.Close()
	// Inbound objects (s2c) for closed l1 are cleaned immediately.
	if _, exists, _ := store.Head(ctx, objectKey(tag1, "s2c", 0)); exists {
		t.Fatal("expected unread inbound object deleted on Link.Close")
	}

	// Drain l2/tx and Transport.Close must GC remaining objects and empty doorbells.
	_ = tr.Close()
	if got := store.ObjectCount(); got != 0 {
		t.Fatalf("expected 0 orphaned objects after Transport.Close, got %d", got)
	}

	// Also verify SweepExpired removes stale objects.
	if perr := store.Put(ctx, "s/stale/c2s/0", []byte("old")); perr != nil {
		t.Fatal(perr)
	}
	time.Sleep(25 * time.Millisecond)
	if swept := store.SweepExpired(10 * time.Millisecond); swept != 1 {
		t.Fatalf("expected SweepExpired=1, got %d", swept)
	}
	if store.ObjectCount() != 0 {
		t.Fatalf("expected 0 objects after SweepExpired, got %d", store.ObjectCount())
	}
}
