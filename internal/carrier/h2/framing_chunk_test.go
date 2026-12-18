package h2

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// P0: Verify cappedChunkReader across boundary lengths and buffer sizes plus repeated EOF.
func TestCappedChunkReaderRoundTrip(t *testing.T) {
	dataLens := []int{16370, 16371, 16375, 16376, 32751}
	bufLens := []int{127, 16375, 32768}

	for _, dLen := range dataLens {
		src := make([]byte, dLen)
		for i := range src {
			src[i] = byte((i*31 + 7) & 0xff)
		}
		for _, bLen := range bufLens {
			r := &cappedChunkReader{data: src, maxChunk: h2MaxWriteChunkBytes}
			buf := make([]byte, bLen)
			var out bytes.Buffer
			for {
				n, err := r.Read(buf)
				if n > h2MaxWriteChunkBytes {
					t.Fatalf("dLen=%d bLen=%d: Read returned %d > maxChunk %d", dLen, bLen, n, h2MaxWriteChunkBytes)
				}
				if n > bLen {
					t.Fatalf("dLen=%d bLen=%d: Read returned %d > len(buf) %d", dLen, bLen, n, bLen)
				}
				if n > 0 {
					out.Write(buf[:n])
				}
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("dLen=%d bLen=%d: unexpected error %v", dLen, bLen, err)
				}
			}
			if !bytes.Equal(out.Bytes(), src) {
				t.Fatalf("dLen=%d bLen=%d: round-trip mismatch (got %d bytes, want %d)", dLen, bLen, out.Len(), len(src))
			}
			// Repeated Read after EOF must consistently return (0, io.EOF).
			for i := 0; i < 3; i++ {
				n, err := r.Read(buf)
				if n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("dLen=%d bLen=%d: post-EOF Read[%d] = (%d, %v), want (0, io.EOF)", dLen, bLen, i, n, err)
				}
			}
		}
	}
}
