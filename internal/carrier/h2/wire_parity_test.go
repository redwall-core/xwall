package h2

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

// tlsRecordTap passively parses TLS record headers (type || ver || uint16BE(len))
// from raw TCP reads (DL) and writes (UL) on the client net.Conn.
type tlsRecordTap struct {
	net.Conn
	mu  sync.Mutex
	ul  tlsDirParser
	dl  tlsDirParser
	ulS tlsRecordStats
	dlS tlsRecordStats
}

type tlsDirParser struct {
	buf      []byte
	prevFull bool
}

type tlsRecordStats struct {
	totalAppRecords int
	full16KRecords  int // ciphertext len == 16401 (16384 B plaintext + 17 B TLS 1.3 tag/type)
	splitTailCount  int // <= 64 B record immediately following a full16K record (classic split-tail)
	smallAfterFull  int // <= 256 B record immediately following a full16K record
	maxRecordLen    int
	sizes           []int
}

func (p *tlsDirParser) feed(data []byte, st *tlsRecordStats) {
	p.buf = append(p.buf, data...)
	for len(p.buf) >= 5 {
		recType := p.buf[0]
		recLen := int(binary.BigEndian.Uint16(p.buf[3:5]))
		if len(p.buf) < 5+recLen {
			return
		}
		if recType == 0x17 { // Application Data
			st.totalAppRecords++
			st.sizes = append(st.sizes, recLen)
			if recLen > st.maxRecordLen {
				st.maxRecordLen = recLen
			}
			if recLen >= 16384 {
				st.full16KRecords++
				p.prevFull = true
			} else {
				if p.prevFull && recLen <= 64 {
					st.splitTailCount++
				}
				if p.prevFull && recLen <= 256 {
					st.smallAfterFull++
				}
				p.prevFull = false
			}
		}
		p.buf = p.buf[5+recLen:]
	}
}

func (t *tlsRecordTap) Write(b []byte) (int, error) {
	n, err := t.Conn.Write(b)
	if n > 0 {
		t.mu.Lock()
		t.ul.feed(b[:n], &t.ulS)
		t.mu.Unlock()
	}
	return n, err
}

func (t *tlsRecordTap) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 {
		t.mu.Lock()
		t.dl.feed(b[:n], &t.dlS)
		t.mu.Unlock()
	}
	return n, err
}

func (t *tlsRecordTap) stats() (ul, dl tlsRecordStats) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ul = t.ulS
	dl = t.dlS
	ul.sizes = append([]int(nil), t.ulS.sizes...)
	dl.sizes = append([]int(nil), t.dlS.sizes...)
	return ul, dl
}

func bulkPercentiles(sizes []int) (count, p50, p95, maxVal int) {
	bulk := make([]int, 0, len(sizes))
	for _, s := range sizes {
		if s >= 1024 {
			bulk = append(bulk, s)
		}
	}
	if len(bulk) == 0 {
		return 0, 0, 0, 0
	}
	sort.Ints(bulk)
	n := len(bulk)
	return n, bulk[n/2], bulk[(n*95)/100], bulk[n-1]
}

// h2FrameTap passively parses raw HTTP/2 frames over h2c TCP reads (DL) and writes (UL).
type h2FrameTap struct {
	net.Conn
	mu  sync.Mutex
	ul  h2DirParser
	dl  h2DirParser
	ulS h2FrameStats
	dlS h2FrameStats
}

type h2DirParser struct {
	skipPreface bool
	prefaceDone bool
	buf         []byte
}

type h2FrameStats struct {
	dataFrames          int
	dataBytes           int64
	dataLE8K            int // <= 8192 B
	dataExact8K         int // 8000..8256 B (old x/net/http2 8 KiB fragmentation)
	data8Kto16K         int // 8193..16384 B
	dataGT16K           int // > 16384 B
	maxDataLen          int
	dataSizes           []int
	windowUpdates       int
	windowUpdateBytes   int64
	minWindowUpdate     uint32
	initialConnWU       uint32
	settingsHeaderTable uint32
	settingsEnablePush  uint32
	hasEnablePush       bool
	settingsInitialWin  uint32
	settingsMaxFrame    uint32
	settingsMaxHdrList  uint32
}

var h2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

func (p *h2DirParser) feed(data []byte, st *h2FrameStats) {
	p.buf = append(p.buf, data...)
	if p.skipPreface && !p.prefaceDone {
		if len(p.buf) < len(h2ClientPreface) {
			return
		}
		if bytes.Equal(p.buf[:len(h2ClientPreface)], h2ClientPreface) {
			p.buf = p.buf[len(h2ClientPreface):]
		}
		p.prefaceDone = true
	}
	for len(p.buf) >= 9 {
		fLen := int(p.buf[0])<<16 | int(p.buf[1])<<8 | int(p.buf[2])
		fType := p.buf[3]
		fFlags := p.buf[4]
		streamID := binary.BigEndian.Uint32(p.buf[5:9]) & 0x7fffffff
		if len(p.buf) < 9+fLen {
			return
		}
		payload := p.buf[9 : 9+fLen]
		switch fType {
		case 0x00: // DATA
			st.dataFrames++
			st.dataBytes += int64(fLen)
			st.dataSizes = append(st.dataSizes, fLen)
			if fLen > st.maxDataLen {
				st.maxDataLen = fLen
			}
			if fLen >= 8000 && fLen <= 8256 {
				st.dataExact8K++
			}
			switch {
			case fLen <= 8192:
				st.dataLE8K++
			case fLen <= 16384:
				st.data8Kto16K++
			default:
				st.dataGT16K++
			}
		case 0x04: // SETTINGS
			if fFlags&0x01 == 0 { // ignore ACK
				for i := 0; i+6 <= len(payload); i += 6 {
					id := binary.BigEndian.Uint16(payload[i : i+2])
					val := binary.BigEndian.Uint32(payload[i+2 : i+6])
					switch id {
					case 0x1: // HEADER_TABLE_SIZE
						st.settingsHeaderTable = val
					case 0x2: // ENABLE_PUSH
						st.settingsEnablePush = val
						st.hasEnablePush = true
					case 0x4: // INITIAL_WINDOW_SIZE
						st.settingsInitialWin = val
					case 0x5: // MAX_FRAME_SIZE
						st.settingsMaxFrame = val
					case 0x6: // MAX_HEADER_LIST_SIZE
						st.settingsMaxHdrList = val
					}
				}
			}
		case 0x08: // WINDOW_UPDATE
			if len(payload) == 4 {
				inc := binary.BigEndian.Uint32(payload) & 0x7fffffff
				st.windowUpdates++
				st.windowUpdateBytes += int64(inc)
				if streamID == 0 && st.initialConnWU == 0 {
					st.initialConnWU = inc
				}
				if st.minWindowUpdate == 0 || inc < st.minWindowUpdate {
					st.minWindowUpdate = inc
				}
			}
		}
		p.buf = p.buf[9+fLen:]
	}
}

func (t *h2FrameTap) Write(b []byte) (int, error) {
	n, err := t.Conn.Write(b)
	if n > 0 {
		t.mu.Lock()
		t.ul.feed(b[:n], &t.ulS)
		t.mu.Unlock()
	}
	return n, err
}

func (t *h2FrameTap) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 {
		t.mu.Lock()
		t.dl.feed(b[:n], &t.dlS)
		t.mu.Unlock()
	}
	return n, err
}

func (t *h2FrameTap) stats() (ul, dl h2FrameStats) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ul = t.ulS
	dl = t.dlS
	ul.dataSizes = append([]int(nil), t.ulS.dataSizes...)
	dl.dataSizes = append([]int(nil), t.dlS.dataSizes...)
	return ul, dl
}

func runH2BulkTransfer(t *testing.T, modeName string, plainH2 bool, totalBytes int) (ulTLS, dlTLS tlsRecordStats, ulH2, dlH2 h2FrameStats) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, crypto.PSKLen)
	if _, rerr := rand.Read(psk); rerr != nil {
		t.Fatal(rerr)
	}
	srvCtx, err := crypto.NewServerContext(privKey.Bytes(), psk)
	if err != nil {
		t.Fatal(err)
	}

	sni := "parity.example.com"
	secretPath := "/v2-parity"
	certPath, keyPath, rootCAs := generateTestCertFiles(t, sni)

	// Sink-then-source server: reads totalBytes from stream, then writes totalBytes back.
	registry := mux.NewServerRegistry(ctx, mux.ServerConfig{
		Accept: func(st *mux.Stream) {
			go func() {
				defer func() { st.CloseWithReason(mux.CloseEOF) }()
				_, _ = io.CopyN(io.Discard, st, int64(totalBytes))
				chunk := bytes.Repeat([]byte{0x5A}, 32<<10)
				rem := totalBytes
				for rem > 0 {
					n := len(chunk)
					if n > rem {
						n = rem
					}
					if _, werr := st.Write(chunk[:n]); werr != nil {
						return
					}
					rem -= n
				}
			}()
		},
		ScanInterval: 20 * time.Millisecond,
	})
	defer func() { _ = registry.Close() }()

	transport := "tls"
	if plainH2 {
		transport = "h2c"
	}
	srv, err := NewServer(ServerConfig{
		Transport: transport,
		Path:      secretPath,
		SplitPath: secretPath,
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

	var tapsMu sync.Mutex
	var tlsTaps []*tlsRecordTap
	var h2Taps []*h2FrameTap

	splitMode := modeName == "split"
	packetUpMode := modeName == "packet-up"
	h2Streams := 1
	if splitMode || packetUpMode {
		h2Streams = 2
	}

	tr, err := NewClientTransport(ClientConfig{
		ServerAddr:   ln.Addr().String(),
		ServerPubKey: privKey.PublicKey().Bytes(),
		PSK:          psk,
		SNI:          sni,
		Path:         secretPath,
		SplitMode:    splitMode,
		PacketUpMode: packetUpMode,
		Fingerprint:  "chrome",
		H2Streams:    h2Streams,
		RootCAs:      rootCAs,
		PlainHTTP2:   plainH2,
		DialBase: func(dctx context.Context, network, target string) (net.Conn, error) {
			var d net.Dialer
			c, derr := d.DialContext(dctx, network, target)
			if derr != nil {
				return nil, derr
			}
			tapsMu.Lock()
			defer tapsMu.Unlock()
			if plainH2 {
				tap := &h2FrameTap{Conn: c, ul: h2DirParser{skipPreface: true}}
				h2Taps = append(h2Taps, tap)
				return tap, nil
			}
			tap := &tlsRecordTap{Conn: c}
			tlsTaps = append(tlsTaps, tap)
			return tap, nil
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
	carrierMode := crypto.CarrierH2Stream
	if splitMode || packetUpMode {
		carrierMode = crypto.CarrierH2Split
	}

	sess, err := mux.NewClientSession(ctx, mux.ClientConfig{
		Dial: func(dctx context.Context, role carrier.Direction) (carrier.Link, *crypto.Sealer, *crypto.Opener, time.Duration, error) {
			lnk, derr := tr.DialLink(dctx, role)
			if derr != nil {
				return nil, nil, nil, 0, derr
			}
			sealer, opener, rtt, herr := crypto.ClientHandshakeLink(dctx, lnk, privKey.PublicKey().Bytes(), psk, sid, carrierMode, crypto.CipherAES256GCM)
			if herr != nil {
				_ = lnk.Close()
				return nil, nil, nil, 0, herr
			}
			return lnk, sealer, opener, rtt, nil
		},
		SessionID:       sid,
		PoolSize:        1,
		ScanInterval:    50 * time.Millisecond,
		IdlePoolTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if serr := sess.Start(); serr != nil {
		t.Fatal(serr)
	}
	defer func() { _ = sess.Close() }()

	st, err := sess.OpenStream(mux.Target{AddrType: 0x01, Host: "93.184.216.34", Port: 443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Upload totalBytes
	chunk := bytes.Repeat([]byte{0xA5}, 32<<10)
	rem := totalBytes
	for rem > 0 {
		n := len(chunk)
		if n > rem {
			n = rem
		}
		if _, werr := st.Write(chunk[:n]); werr != nil {
			t.Fatalf("upload write: %v", werr)
		}
		rem -= n
	}
	// Download totalBytes
	got, rerr := io.CopyN(io.Discard, st, int64(totalBytes))
	if rerr != nil || got != int64(totalBytes) {
		t.Fatalf("download read: got=%d want=%d err=%v", got, totalBytes, rerr)
	}

	tapsMu.Lock()
	defer tapsMu.Unlock()
	for _, tap := range tlsTaps {
		u, d := tap.stats()
		ulTLS.totalAppRecords += u.totalAppRecords
		ulTLS.full16KRecords += u.full16KRecords
		ulTLS.splitTailCount += u.splitTailCount
		ulTLS.smallAfterFull += u.smallAfterFull
		ulTLS.sizes = append(ulTLS.sizes, u.sizes...)
		if u.maxRecordLen > ulTLS.maxRecordLen {
			ulTLS.maxRecordLen = u.maxRecordLen
		}
		dlTLS.totalAppRecords += d.totalAppRecords
		dlTLS.full16KRecords += d.full16KRecords
		dlTLS.splitTailCount += d.splitTailCount
		dlTLS.smallAfterFull += d.smallAfterFull
		dlTLS.sizes = append(dlTLS.sizes, d.sizes...)
		if d.maxRecordLen > dlTLS.maxRecordLen {
			dlTLS.maxRecordLen = d.maxRecordLen
		}
	}
	for _, tap := range h2Taps {
		u, d := tap.stats()
		ulH2.dataFrames += u.dataFrames
		ulH2.dataBytes += u.dataBytes
		ulH2.dataLE8K += u.dataLE8K
		ulH2.dataExact8K += u.dataExact8K
		ulH2.data8Kto16K += u.data8Kto16K
		ulH2.dataGT16K += u.dataGT16K
		ulH2.dataSizes = append(ulH2.dataSizes, u.dataSizes...)
		if u.maxDataLen > ulH2.maxDataLen {
			ulH2.maxDataLen = u.maxDataLen
		}
		ulH2.windowUpdates += u.windowUpdates
		ulH2.windowUpdateBytes += u.windowUpdateBytes
		if u.minWindowUpdate > 0 && (ulH2.minWindowUpdate == 0 || u.minWindowUpdate < ulH2.minWindowUpdate) {
			ulH2.minWindowUpdate = u.minWindowUpdate
		}
		if u.initialConnWU > 0 {
			ulH2.initialConnWU = u.initialConnWU
		}
		if u.settingsHeaderTable > 0 {
			ulH2.settingsHeaderTable = u.settingsHeaderTable
		}
		if u.hasEnablePush {
			ulH2.settingsEnablePush = u.settingsEnablePush
			ulH2.hasEnablePush = true
		}
		if u.settingsInitialWin > 0 {
			ulH2.settingsInitialWin = u.settingsInitialWin
		}
		if u.settingsMaxFrame > 0 {
			ulH2.settingsMaxFrame = u.settingsMaxFrame
		}
		if u.settingsMaxHdrList > 0 {
			ulH2.settingsMaxHdrList = u.settingsMaxHdrList
		}

		dlH2.dataFrames += d.dataFrames
		dlH2.dataBytes += d.dataBytes
		dlH2.dataLE8K += d.dataLE8K
		dlH2.dataExact8K += d.dataExact8K
		dlH2.data8Kto16K += d.data8Kto16K
		dlH2.dataGT16K += d.dataGT16K
		dlH2.dataSizes = append(dlH2.dataSizes, d.dataSizes...)
		if d.maxDataLen > dlH2.maxDataLen {
			dlH2.maxDataLen = d.maxDataLen
		}
		dlH2.windowUpdates += d.windowUpdates
		dlH2.windowUpdateBytes += d.windowUpdateBytes
		if d.minWindowUpdate > 0 && (dlH2.minWindowUpdate == 0 || d.minWindowUpdate < dlH2.minWindowUpdate) {
			dlH2.minWindowUpdate = d.minWindowUpdate
		}
		if d.settingsMaxFrame > 0 {
			dlH2.settingsMaxFrame = d.settingsMaxFrame
		}
	}
	return ulTLS, dlTLS, ulH2, dlH2
}

func TestH2WireParity(t *testing.T) {
	const transferBytes = 5 << 20 // 5 MiB UL + 5 MiB DL to exercise Chrome 3 MiB stream WU threshold
	const transferMiB = float64(transferBytes) / (1 << 20)
	const wantTLS13BulkRecord = 16401

	for _, mode := range []string{"stream", "split", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			ulTLS, dlTLS, _, _ := runH2BulkTransfer(t, mode, false, transferBytes)
			_, _, ulH2, dlH2 := runH2BulkTransfer(t, mode, true, transferBytes)

			ulBulkCnt, ulP50, ulP95, ulMax := bulkPercentiles(ulTLS.sizes)
			dlBulkCnt, dlP50, dlP95, dlMax := bulkPercentiles(dlTLS.sizes)
			ulWUPerMiB := float64(ulH2.windowUpdates) / transferMiB

			t.Logf("[%s TLS UL] totalApp=%d bulk=%d full16K=%d p50=%d p95=%d max=%d splitTail=%d smallAfterFull=%d",
				mode, ulTLS.totalAppRecords, ulBulkCnt, ulTLS.full16KRecords, ulP50, ulP95, ulMax, ulTLS.splitTailCount, ulTLS.smallAfterFull)
			t.Logf("[%s TLS DL] totalApp=%d bulk=%d full16K=%d p50=%d p95=%d max=%d splitTail=%d smallAfterFull=%d",
				mode, dlTLS.totalAppRecords, dlBulkCnt, dlTLS.full16KRecords, dlP50, dlP95, dlMax, dlTLS.splitTailCount, dlTLS.smallAfterFull)

			ulAvgData := int64(0)
			if ulH2.dataFrames > 0 {
				ulAvgData = ulH2.dataBytes / int64(ulH2.dataFrames)
			}
			dlAvgData := int64(0)
			if dlH2.dataFrames > 0 {
				dlAvgData = dlH2.dataBytes / int64(dlH2.dataFrames)
			}
			t.Logf("[%s H2 UL] DATA=%d (<=8K:%d 8Kfrag:%d 8K..16K:%d >16K:%d avg=%d max=%d) WU=%d (%.2f/MiB min=%d initConnWU=%d) SETTINGS(hdrTbl=%d push=%d initWin=%d maxFrame=%d maxHdrList=%d)",
				mode, ulH2.dataFrames, ulH2.dataLE8K, ulH2.dataExact8K, ulH2.data8Kto16K, ulH2.dataGT16K, ulAvgData, ulH2.maxDataLen,
				ulH2.windowUpdates, ulWUPerMiB, ulH2.minWindowUpdate, ulH2.initialConnWU,
				ulH2.settingsHeaderTable, ulH2.settingsEnablePush, ulH2.settingsInitialWin, ulH2.settingsMaxFrame, ulH2.settingsMaxHdrList)
			t.Logf("[%s H2 DL] DATA=%d (<=8K:%d 8Kfrag:%d 8K..16K:%d >16K:%d avg=%d max=%d) WU=%d (min=%d) MaxFrame=%d",
				mode, dlH2.dataFrames, dlH2.dataLE8K, dlH2.dataExact8K, dlH2.data8Kto16K, dlH2.dataGT16K, dlAvgData, dlH2.maxDataLen,
				dlH2.windowUpdates, dlH2.minWindowUpdate, dlH2.settingsMaxFrame)

			// 1. Bulk TLS 1.3 ciphertext records must match Chromium 139 (16401 B)
			//    with zero split-tail tails on c2s.
			if ulTLS.totalAppRecords == 0 || dlTLS.totalAppRecords == 0 {
				t.Fatalf("expected TLS application data records, got ul=%d dl=%d", ulTLS.totalAppRecords, dlTLS.totalAppRecords)
			}
			if ulP50 != wantTLS13BulkRecord || ulP95 != wantTLS13BulkRecord || ulMax != wantTLS13BulkRecord {
				t.Fatalf("UL bulk TLS 1.3 record sizes p50=%d p95=%d max=%d, want all %d", ulP50, ulP95, ulMax, wantTLS13BulkRecord)
			}
			if dlP50 != wantTLS13BulkRecord || dlP95 != wantTLS13BulkRecord || dlMax != wantTLS13BulkRecord {
				t.Fatalf("DL bulk TLS 1.3 record sizes p50=%d p95=%d max=%d, want all %d", dlP50, dlP95, dlMax, wantTLS13BulkRecord)
			}
			if ulTLS.splitTailCount != 0 {
				t.Fatalf("UL TLS split-tail count = %d, want 0", ulTLS.splitTailCount)
			}

			// 2. Client initial SETTINGS and conn WINDOW_UPDATE must match Chromium 139.
			if ulH2.settingsHeaderTable != chromeHeaderTableSize {
				t.Fatalf("client SETTINGS_HEADER_TABLE_SIZE = %d, want %d", ulH2.settingsHeaderTable, chromeHeaderTableSize)
			}
			if !ulH2.hasEnablePush || ulH2.settingsEnablePush != chromeEnablePush {
				t.Fatalf("client SETTINGS_ENABLE_PUSH = %d (present=%v), want %d", ulH2.settingsEnablePush, ulH2.hasEnablePush, chromeEnablePush)
			}
			if ulH2.settingsInitialWin != chromeInitialWindowSize {
				t.Fatalf("client SETTINGS_INITIAL_WINDOW_SIZE = %d, want %d", ulH2.settingsInitialWin, chromeInitialWindowSize)
			}
			if ulH2.settingsMaxFrame != 0 {
				t.Fatalf("client sent explicit SETTINGS_MAX_FRAME_SIZE = %d, want omitted (0)", ulH2.settingsMaxFrame)
			}
			if ulH2.settingsMaxHdrList != chromeMaxHeaderListSize {
				t.Fatalf("client SETTINGS_MAX_HEADER_LIST_SIZE = %d, want %d", ulH2.settingsMaxHdrList, chromeMaxHeaderListSize)
			}
			if ulH2.initialConnWU != chromeInitialConnWindowUpdate {
				t.Fatalf("client initial conn WINDOW_UPDATE = %d, want %d", ulH2.initialConnWU, chromeInitialConnWindowUpdate)
			}
			if dlH2.settingsMaxFrame != h2MaxReadFrameSize {
				t.Fatalf("server SETTINGS_MAX_FRAME_SIZE = %d, want %d", dlH2.settingsMaxFrame, h2MaxReadFrameSize)
			}

			// 3. Exact 16375 B bulk H2 DATA frames (p50 == p95 == max == 16375 B),
			//    zero >16 KiB, and no 8 KiB fragmentation (< 2% of bulk DATA frames
			//    and <= 2 frames in 8000..8256 B to allow an occasional stream tail).
			ulDataBulkN, ulDataP50, ulDataP95, ulDataMax := bulkPercentiles(ulH2.dataSizes)
			dlDataBulkN, dlDataP50, dlDataP95, dlDataMax := bulkPercentiles(dlH2.dataSizes)
			if ulDataBulkN == 0 || dlDataBulkN == 0 {
				t.Fatalf("expected bulk H2 DATA frames, got ul=%d dl=%d", ulDataBulkN, dlDataBulkN)
			}
			if ulDataP50 != h2MaxDataPayloadBytes || ulDataP95 != h2MaxDataPayloadBytes || ulDataMax != h2MaxDataPayloadBytes {
				t.Fatalf("UL bulk H2 DATA sizes p50=%d p95=%d max=%d, want all %d",
					ulDataP50, ulDataP95, ulDataMax, h2MaxDataPayloadBytes)
			}
			if dlDataP50 != h2MaxDataPayloadBytes || dlDataP95 != h2MaxDataPayloadBytes || dlDataMax != h2MaxDataPayloadBytes {
				t.Fatalf("DL bulk H2 DATA sizes p50=%d p95=%d max=%d, want all %d",
					dlDataP50, dlDataP95, dlDataMax, h2MaxDataPayloadBytes)
			}
			if ulH2.dataGT16K != 0 || dlH2.dataGT16K != 0 {
				t.Fatalf("unexpected >16 KiB DATA frames: ul=%d dl=%d", ulH2.dataGT16K, dlH2.dataGT16K)
			}
			ul8KFrac := float64(ulH2.dataExact8K) / float64(ulDataBulkN)
			dl8KFrac := float64(dlH2.dataExact8K) / float64(dlDataBulkN)
			if ulH2.dataExact8K > 2 || ul8KFrac >= 0.02 {
				t.Fatalf("UL 8 KiB DATA fragmentation: %d/%d (%.2f%%), want <= 2 and < 2%%",
					ulH2.dataExact8K, ulDataBulkN, ul8KFrac*100)
			}
			if dlH2.dataExact8K > 2 || dl8KFrac >= 0.02 {
				t.Fatalf("DL 8 KiB DATA fragmentation: %d/%d (%.2f%%), want <= 2 and < 2%%",
					dlH2.dataExact8K, dlDataBulkN, dl8KFrac*100)
			}
			if ulH2.data8Kto16K <= ulH2.dataLE8K {
				t.Fatalf("UL bulk DATA fragmented: <=8K=%d, 8K..16K=%d", ulH2.dataLE8K, ulH2.data8Kto16K)
			}
			if dlH2.data8Kto16K <= dlH2.dataLE8K {
				t.Fatalf("DL bulk DATA fragmented: <=8K=%d, 8K..16K=%d", dlH2.dataLE8K, dlH2.data8Kto16K)
			}

			// 4. Client c2s WINDOW_UPDATE cadence must match Chromium (<= 2.0 WU/MiB, target ~0.4/MiB).
			if ulWUPerMiB > 2.0 {
				t.Fatalf("excessive client c2s WINDOW_UPDATE rate: %.2f WU/MiB (%d WUs / %.1f MiB), want <= 2.0 WU/MiB",
					ulWUPerMiB, ulH2.windowUpdates, transferMiB)
			}

			// 5. Server s2c DL bulk parity checks (without weakening UL invariants).
			if dlTLS.full16KRecords*100 < dlBulkCnt*80 {
				t.Fatalf("DL TLS full 16K record share too low: %d/%d, want >= 80%%", dlTLS.full16KRecords, dlBulkCnt)
			}
			if dlAvgData < 8192 {
				t.Fatalf("DL average H2 DATA frame size = %d, want >= 8192", dlAvgData)
			}
			if dlH2.dataBytes < int64(transferMiB*(1<<20)) {
				t.Fatalf("DL total H2 DATA bytes = %d, want >= %d", dlH2.dataBytes, int64(transferMiB*(1<<20)))
			}
			if mode != "packet-up" && dlTLS.splitTailCount > 10 {
				t.Fatalf("DL TLS split-tail count = %d, want <= 10 in %s mode", dlTLS.splitTailCount, mode)
			}
		})
	}
}
