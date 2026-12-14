package h2

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

type recordingWriter struct {
	buf    bytes.Buffer
	writes int
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.buf.Write(p)
}

type failWriter struct {
	failAfter int
	writes    int
	err       error
}

func (w *failWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.failAfter {
		return 0, w.err
	}
	return len(p), nil
}

func TestFramingBoundarySizesAndCoalescing(t *testing.T) {
	sizes := []int{0, 16394, 16395, 16396, 16400, 32768, maxCarrierMessageBytes}

	for _, grpcPrefix := range []bool{false, true} {
		hdrLen := 4
		if grpcPrefix {
			hdrLen = 5
		}
		for _, sz := range sizes {
			payload := make([]byte, sz)
			for i := range payload {
				payload[i] = byte((i*31 + sz) & 0xff)
			}
			snapshot := append([]byte(nil), payload...)

			var w recordingWriter
			if err := writeMessage(&w, nil, grpcPrefix, payload); err != nil {
				t.Fatalf("grpc=%v size=%d writeMessage failed: %v", grpcPrefix, sz, err)
			}

			wantWrites := 1
			if hdrLen+sz > coalesceFrameBufSize {
				wantWrites = 2
			}
			if w.writes != wantWrites {
				t.Fatalf("grpc=%v size=%d writes=%d want=%d", grpcPrefix, sz, w.writes, wantWrites)
			}
			if w.buf.Len() != hdrLen+sz {
				t.Fatalf("grpc=%v size=%d encoded len=%d want=%d", grpcPrefix, sz, w.buf.Len(), hdrLen+sz)
			}

			// Mutate original payload after writeMessage to verify no aliasing.
			for i := range payload {
				payload[i] ^= 0xff
			}

			dst := make([]byte, maxCarrierMessageBytes)
			n, err := readMessage(&w.buf, grpcPrefix, dst)
			if err != nil {
				t.Fatalf("grpc=%v size=%d readMessage failed: %v", grpcPrefix, sz, err)
			}
			if n != sz {
				t.Fatalf("grpc=%v size=%d read len=%d want=%d", grpcPrefix, sz, n, sz)
			}
			if !bytes.Equal(dst[:n], snapshot) {
				t.Fatalf("grpc=%v size=%d payload mismatch", grpcPrefix, sz)
			}
		}
	}
}

func TestFramingErrorsReturnPooledBuffers(t *testing.T) {
	errBoom := errors.New("write boom")

	// Oversized payload rejected before writing.
	oversized := make([]byte, maxCarrierMessageBytes+1)
	if err := writeMessage(io.Discard, nil, true, oversized); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge, got %v", err)
	}

	// Failing writer on coalesced and split paths.
	for _, sz := range []int{16395, 16396, 32768} {
		fw := &failWriter{failAfter: 0, err: errBoom}
		if err := writeMessage(fw, nil, true, make([]byte, sz)); !errors.Is(err, errBoom) {
			t.Fatalf("size=%d expected errBoom on first write, got %v", sz, err)
		}
		if sz > coalesceFrameBufSize-5 {
			fw2 := &failWriter{failAfter: 1, err: errBoom}
			if err := writeMessage(fw2, nil, true, make([]byte, sz)); !errors.Is(err, errBoom) {
				t.Fatalf("size=%d expected errBoom on second write, got %v", sz, err)
			}
		}
	}

	// Invalid gRPC compression flag.
	var bad bytes.Buffer
	bad.Write([]byte{0x01, 0x00, 0x00, 0x00, 0x04, 't', 'e', 's', 't'})
	if _, err := readMessage(&bad, true, make([]byte, 16)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame, got %v", err)
	}

	// Short destination buffer drains frame and returns carrier.ErrShortBuffer.
	var wireBuf bytes.Buffer
	if err := writeMessage(&wireBuf, nil, true, []byte("hello-world")); err != nil {
		t.Fatalf("writeMessage: %v", err)
	}
	if _, err := readMessage(&wireBuf, true, make([]byte, 4)); !errors.Is(err, carrier.ErrShortBuffer) {
		t.Fatalf("expected ErrShortBuffer, got %v", err)
	}
	if wireBuf.Len() != 0 {
		t.Fatalf("expected frame drained on ErrShortBuffer, remaining=%d", wireBuf.Len())
	}
}

func TestFramingConcurrentPoolRace(t *testing.T) {
	sizes := []int{0, 16394, 16395, 16396, 16400, 32768}
	const workers = 8
	const iters = 16

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			dst := make([]byte, 32768)
			var buf bytes.Buffer
			for iter := 0; iter < iters; iter++ {
				grpcPrefix := (id+iter)%2 == 0
				for _, sz := range sizes {
					buf.Reset()
					payload := make([]byte, sz)
					fill := byte((id*17 + iter*7 + sz) & 0xff)
					for i := range payload {
						payload[i] = fill ^ byte(i)
					}
					if err := writeMessage(&buf, nil, grpcPrefix, payload); err != nil {
						errCh <- err
						return
					}
					n, err := readMessage(&buf, grpcPrefix, dst)
					if err != nil {
						errCh <- err
						return
					}
					if n != sz || !bytes.Equal(dst[:n], payload) {
						errCh <- errors.New("concurrent framing round-trip mismatch")
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestH2SendBatchExceedsMaxBatchBytesReturnsErrBatchTooLarge(t *testing.T) {
	ctx := context.Background()
	const maxBatch = crypto.DefaultMaxBatchBytes
	oversized := make([]byte, maxBatch+1)

	cases := []struct {
		name string
		link carrier.Link
	}{
		{
			name: "client_stream",
			link: &clientStreamLink{
				caps: carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: maxBatch},
			},
		},
		{
			name: "client_split",
			link: &clientSplitLink{
				caps: carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: maxBatch},
			},
		},
		{
			name: "client_packet_up",
			link: &clientPacketUpLink{
				caps: carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: maxBatch},
			},
		},
		{
			name: "server_stream",
			link: &serverLinkBase{
				caps:       carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: maxBatch},
				grpcPrefix: true,
			},
		},
		{
			name: "server_split",
			link: &serverSplitLink{
				serverLinkBase: serverLinkBase{
					caps: carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: maxBatch},
				},
			},
		},
		{
			name: "server_packet_up",
			link: &packetUpServerLink{
				caps: carrier.Capabilities{Direction: carrier.DirectionBidirectional, MaxBatchBytes: maxBatch},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.link.SendBatch(ctx, oversized)
			if !errors.Is(err, carrier.ErrBatchTooLarge) {
				t.Fatalf("%s SendBatch(%d > %d) = %v, want carrier.ErrBatchTooLarge", tc.name, len(oversized), maxBatch, err)
			}
		})
	}
}
