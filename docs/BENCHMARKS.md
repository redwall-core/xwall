# xwall v2.1.0 — Performance Benchmarks

[English](BENCHMARKS.md) | [Русский](BENCHMARKS.ru.md)

All results below are reproducible measurements collected on **Go 1.27.5** in a quiet single-host environment with zero background compilation.

## Testbed

| Parameter | Value |
|---|---|
| CPU | AMD Ryzen 5 5600 6-Core Processor (`12` logical CPUs, AES-NI / AVX2) |
| OS / Arch | `windows/amd64` |
| Go Toolchain | `go1.27.5` |
| Micro-benchmark Duration | `-benchtime=2s -benchmem` |
| Integration / Report Benchmarks | `-benchtime=1x` |

---

## 1. Crypto & Wire Hot-Path Micro-Benchmarks

![xwall v2.1.0 Crypto and Wire Hot-Path Throughput](./assets/bench-crypto-wire.svg)

| Benchmark | Payload / Operation | Latency | Throughput | Heap Allocs |
|---|---|---:|---:|---:|
| `BenchmarkFrameEncodeDecode` | 1,300 B inner frame (encode + decode) | `30.01 ns/op` | **`43,315.8 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkEnvelope16KiB` | 16,000 B Envelope AES-128-GCM | `7,076 ns/op` | **`2,261.2 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES128GCM` | 16,358 B Envelope (seal + open) | `7,562 ns/op` | **`2,163.3 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES256GCM` | 16,358 B Envelope (seal + open, **default**) | `8,258 ns/op` | **`1,980.9 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecord` | 1,400 B Envelope AES-256-GCM | `1,033 ns/op` | **`1,355.0 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/ChaCha20Poly1305` | 16,358 B Envelope (seal + open) | `12,492 ns/op` | **`1,309.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkPQHandshake` | `internal/crypto` 3-msg PQ handshake | `668.6 µs/op` | **`1,496 hs/s`** | `59,923 B/op · 265 allocs/op` |
| `BenchmarkReportHandshakePQ` | Full 3-msg `ML-KEM-1024 + X25519 + PSK` | `770.1 µs/op` | **`1,299 hs/s`** | `59,947 B/op · 265 allocs/op` |
| `BenchmarkXMineGate/users_1` | `O(1)` `VerifyXMineGate` (1 user) | `4.79 µs/op` | **`208,600 ops/s`** | `3,976 B/op · 49 allocs/op` |
| `BenchmarkXMineGate/users_5000` | `O(1)` `VerifyXMineGate` (5,000 users) | `5.08 µs/op` | **`196,700 ops/s`** | `3,976 B/op · 49 allocs/op` |

> **`XMINE` Pre-Auth Gate Scaling:** `VerifyXMineGate` unmasks the 8-byte `maskedUID` in `O(1)` via a hash bucket lookup and checks the 32-byte HMAC-SHA256 tag before touching RSA or PQ state: `4.79 µs/op` at 1 user vs. `5.08 µs/op` at 5,000 users (constant allocations).

**Reproduce:**

```bash
go test -run '^$' -bench='^(BenchmarkEnvelope16KiB|BenchmarkPQHandshake|BenchmarkXMineGate)' -benchtime=2s -benchmem ./internal/crypto
go test -run '^$' -bench='^(BenchmarkSealOpenRecord|BenchmarkFrameEncodeDecode|BenchmarkReportRecord16KiB|BenchmarkReportHandshakePQ)$' -benchtime=2s -benchmem ./tests
```

---

## 2. Mux Core, `uTLS + HTTP/2` (Chrome 155 Framer) & `XMINE` Transports

![xwall v2.1.0 Transport Modes Throughput](./assets/bench-transports.svg)

### 2.1 Mux Core Loopback (`newTCPFrameLink`, 3-link pool)

| Cipher | 1-Stream (8 MiB echo) | 4-Stream Parallel (16 MiB echo) |
|---|---:|---:|
| `AES-256-GCM` (default) | `137.3 MiB/s` (`1.151 Gbps`) | `272.0 MiB/s` (`2.282 Gbps`) |
| `AES-128-GCM` | `165.0 MiB/s` (`1.384 Gbps`) | `258.0 MiB/s` (`2.165 Gbps`) |
| `ChaCha20-Poly1305` | `141.7 MiB/s` (`1.189 Gbps`) | `239.5 MiB/s` (`2.009 Gbps`) |

### 2.2 Real Loopback Transports (`AES-256-GCM`, 1-Stream 8 MiB Echo)

| Transport Mode | Configuration | 1-Stream Echo (8 MiB) | Warm Stream TTFB p50 | Warm Stream TTFB p95 |
|---|---|---:|---:|---:|
| **`xmine`** (Minecraft Java TCP) | `pool_size=1`, `max_upload_mbps=0` | **`151.4 MiB/s` (`1.270 Gbps`)** | **`< 0.50 ms`** | **`0.50 ms`** |
| `h2 / stream` (`chromeH2Conn` gRPC) | `pool_size=2`, `h2_streams=1` | `117.0 MiB/s` (`0.981 Gbps`) | `< 0.50 ms` | `0.78 ms` |
| `h2 / split` (`chromeH2Conn` GET+POST) | `pool_size=2`, `h2_streams=1` | `113.9 MiB/s` (`0.955 Gbps`) | `< 0.50 ms` | `0.50 ms` |
| `h2 / packet-up` (`chromeH2Conn` 256 KiB POSTs) | `pool_size=2`, `h2_streams=1` | `55.7 MiB/s` (`0.468 Gbps`) | `0.25 ms` | `0.78 ms` |

> **Notes on `chromeH2Conn` and `XMINE`:**
> - Replacing `x/net/http2.Transport` with the custom `chromeH2Conn` wire-parity framer increased `h2 / stream` loopback throughput from `79.4 MiB/s` (`v2.0.0`) to **`117.0 MiB/s`** (`+47%`) while matching Chrome 155's 4-setting preface and `15 MiB` connection window.
> - `XMINE` avoids TLS + HTTP/2 framing overhead on the hot path (`uint32BE || Envelope` inside `AES-128-CTR`), reaching **`151.4 MiB/s`** (`1.270 Gbps`) on a single link. When `max_upload_mbps > 0` is enabled for stealth pacing, only Lane-2 bulk TCP is token-bucket shaped while Lane-0 control/close and Lane-1 UDP/interactive TCP bypass the pacer.

### 2.3 Latency, 3-Lane QoS, Chaos Migration & Ring Memory

| Scenario | Metric | Result |
|---|---|---|
| **Emulated 50 ms RTT — Stream Open TTFB** | Cold vs. Warm Pool (p50) | `113.0 ms` cold vs. **`50.60 ms`** warm (**`2.23×`** faster) |
| **Emulated 50 ms RTT — 3-Lane QoS** | 64 B Lane-1 TCP RTT (idle vs. 4 Lane-2 bulk streams) | `50.60 ms` -> **`56.37 ms`** (**`+5.77 ms`** p50 delta) |
| **Chaos: Forced TCP RST Migration** | 4 MiB echo with mid-stream TCP RST | **`0%` loss**, SHA-256 match, `1.00 ms` recovery gap (`3.14 ms` max gap) |
| **Chaos: Proactive Rotation** | 8 MiB echo across 8 carrier link dials | **`0%` loss**, SHA-256 match |
| **Server Ring Memory Scaling (`max_memory_mb=64`)** | Peak ring bytes at `1 / 10 / 50 / 100` streams | `178 / 1,780 / 8,900 / 17,800 KiB` (`178.0 KiB/stream`, linear) |

> **Operating envelope notes:** 3-Lane QoS guarantees strict scheduling priority inside the `xwall` multiplexer (`+5.77 ms` p50 under 4 bulk streams when bottlenecked in mux/app queues); when an external physical TCP link itself is 100% saturated, interactive traffic still shares kernel/bottleneck TCP queuing. Proactive carrier link rotation under continuous bulk load incurs ~2–3% typical retransmission overhead on in-flight frames during link drain.

**Reproduce:**

```bash
go test -run '^$' -bench='^(BenchmarkReportStreamOpenRTT50ms|BenchmarkReportQoSUnderBulkRTT50ms|BenchmarkReportThroughputAndMemory|BenchmarkReportChaosMigration|BenchmarkReportH2Transports|BenchmarkReportXMineTransport|BenchmarkReportXDropEconomics)$' -benchtime=1x -timeout 300s ./tests
```

---

## 3. `XDrop` (S3) Request Economics

> **Scope:** The zero-`LIST` data plane and request economics below apply strictly to the **S3** backend (`backend: "s3"`). The Google Drive API v3 backend (`backend: "gdrive"`) resolves uncached segments via Drive `files.list` lookups and is positioned as a higher-latency emergency whitelist fallback.

![xwall v2.1.0 XDrop S3 Request Economics](./assets/bench-xdrop-economics.svg)

### 3.1 Data Plane: Measured `4 MiB Download + 2 MiB Upload` (`preset="balanced"`, `discovery_mode="auto"`)

| S3 Operation | Measured Count | Notes |
|---|---:|---|
| `LIST` (`ListObjectsV2`) | **`0`** | Zero-LIST deterministic sequential data plane |
| `PUT` (`PutObject`) | **`34`** | `15` client + `19` server (`AsyncStorage` ACK coalescing: `256 KiB` / `250 ms`) |
| `GET` (`GetObject`) | **`71`** | Sequential segment fetches with prefetch (`concurrency=2`) |
| `DELETE` (`DeleteObjects`) | **`4`** | Server-side batched deletions with `Content-MD5` |
| **Total API Calls** | **`109`** | Combined `6 MiB` bidirectional transfer (`1.60 MiB/s`) |

### 3.2 24-Hour Idle Server Discovery Formula (`preset="balanced"`, `sleep_poll = 10 s`)

For a night window of `8 h` (`night_hours = "23:00-07:00"`) and daytime `16 h`:

$$\text{cycles/day} = \frac{16 \times 3600}{T_{\text{sleep}}} + \frac{8 \times 3600}{T_{\text{sleep}} \times \text{night\_scale}}$$

- `night_scale = 1`: `8,640` cycles/day.
- `night_scale = 3`: `5,760 + 960 = 6,720` cycles/day (**`-22.2%`**).

| Active Users | `discovery_mode="auto"` | `night_scale = 1` (24h idle) | `night_scale = 3` (24h idle) |
|---|---|---:|---:|
| **1 user** | `get` (`0 LIST`) | `8,640 GET` | **`6,720 GET`** |
| **10 users** | `get` (`0 LIST`) | `86,400 GET` | **`67,200 GET`** |
| **50 users** | `list` (`1 LIST/cycle`) | `8,640 LIST` (vs. `432,000 GET` naive) | **`6,720 LIST`** |

**Reproduce:**

```bash
go test -run '^$' -bench='^BenchmarkReportXDropEconomics$' -benchtime=1x ./tests
```
