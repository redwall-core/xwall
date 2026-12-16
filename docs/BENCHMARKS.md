# xwall v2.0.0 — Performance Benchmarks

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

![xwall v2.0.0 Crypto and Wire Hot-Path Throughput](./assets/bench-crypto-wire.svg)

| Benchmark | Payload / Operation | Latency | Throughput | Heap Allocs |
|---|---|---:|---:|---:|
| `BenchmarkFrameEncodeDecode` | 1,300 B inner frame (encode + decode) | `24.96 ns/op` | **`52,089 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES128GCM` | 16,358 B Envelope (seal + open) | `7,254 ns/op` | **`2,255.2 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkEnvelope16KiB` | 16,000 B Envelope AES-128-GCM | `7,106 ns/op` | **`2,251.6 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES256GCM` | 16,358 B Envelope (seal + open, **default**) | `7,943 ns/op` | **`2,059.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/ChaCha20Poly1305` | 16,358 B Envelope (seal + open) | `11,161 ns/op` | **`1,465.6 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecord` | 1,400 B Envelope AES-256-GCM | `914.7 ns/op` | **`1,530.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecordAES128` | 1,400 B Envelope AES-128-GCM | `916.5 ns/op` | **`1,527.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecordChaCha20` | 1,400 B Envelope ChaCha20-Poly1305 | `1,424 ns/op` | **`982.9 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportHandshakePQ` | Full 3-msg `ML-KEM-1024 + X25519 + PSK` | `646.9 µs/op` | **`1,546 hs/s`** | `59,782 B/op · 265 allocs/op` |

**Reproduce:**

```bash
go test -run '^$' -bench='^(BenchmarkEnvelope16KiB|BenchmarkPQHandshake)$' -benchtime=2s -benchmem ./internal/crypto
go test -run '^$' -bench='^(BenchmarkSealOpenRecord|BenchmarkFrameEncodeDecode|BenchmarkReportRecord16KiB|BenchmarkReportHandshakePQ)$' -benchtime=2s -benchmem ./tests
```

---

## 2. Mux Core & Real Loopback `uTLS (TLS 1.3) + HTTP/2` Transports

![xwall v2.0.0 Transport Modes Throughput](./assets/bench-transports.svg)

### 2.1 Mux Core Loopback (`newTCPFrameLink`, 3-link pool)

| Cipher | 1-Stream (8 MiB echo) | 4-Stream Parallel (16 MiB echo) |
|---|---:|---:|
| `AES-256-GCM` (default) | `145.5 MiB/s` (`1.221 Gbps`) | `278.2 MiB/s` (`2.334 Gbps`) |
| `AES-128-GCM` | `147.2 MiB/s` (`1.235 Gbps`) | `290.7 MiB/s` (`2.439 Gbps`) |
| `ChaCha20-Poly1305` | `181.0 MiB/s` (`1.518 Gbps`) | `288.3 MiB/s` (`2.419 Gbps`) |

### 2.2 Real Loopback `uTLS (TLS 1.3) + HTTP/2` (`AES-256-GCM`, `pool_size=2`, `h2_streams=1`)

| HTTP/2 Mode | 1-Stream Echo (8 MiB) | Warm Stream TTFB p50 | Warm Stream TTFB p95 |
|---|---:|---:|---:|
| `stream` (full-duplex gRPC) | `79.4 MiB/s` (`0.666 Gbps`) | `0.50 ms` | `1.78 ms` |
| `split` (GET + streaming POST) | `125.3 MiB/s` (`1.051 Gbps`) | `< 0.50 ms` | `0.50 ms` |
| `packet-up` (GET + finite 256 KiB POSTs) | `98.8 MiB/s` (`0.829 Gbps`) | `0.50 ms` | `0.51 ms` |

### 2.3 Latency, 3-Lane QoS, Chaos Migration & Ring Memory

| Scenario | Metric | Result |
|---|---|---|
| **Emulated 50 ms RTT — Stream Open TTFB** | Cold vs. Warm Pool (p50) | `112.1 ms` cold vs. **`50.62 ms`** warm (**`2.22×`** faster) |
| **Emulated 50 ms RTT — 3-Lane QoS** | 64 B Lane-1 TCP RTT (idle vs. 4 Lane-2 bulk streams) | `50.74 ms` -> **`51.01 ms`** (**`+0.26 ms`** p50 delta) |
| **Chaos: Forced TCP RST Migration** | 4 MiB echo with mid-stream TCP RST | **`0%` loss**, SHA-256 match, `0.50 ms` recovery gap (`4.56 ms` max gap) |
| **Chaos: Proactive Rotation** | 8 MiB echo across 9 carrier link dials | **`0%` loss**, SHA-256 match |
| **Server Ring Memory Scaling (`max_memory_mb=64`)** | Peak ring bytes at `1 / 10 / 50 / 100` streams | `178 / 1,780 / 8,900 / 17,828 KiB` (`178.3 KiB/stream`, linear) |

> **Operating envelope notes:** 3-Lane QoS guarantees strict scheduling priority inside the `xwall` multiplexer (`+0.26 ms` p50 under 4 bulk streams when bottlenecked in mux/app queues); when an external physical TCP link itself is 100% saturated, interactive traffic still shares kernel/bottleneck TCP queuing. Proactive carrier link rotation under continuous bulk load incurs ~2–3% typical retransmission overhead on in-flight frames during link drain.

**Reproduce:**

```bash
go test -run '^$' -bench='^(BenchmarkReportStreamOpenRTT50ms|BenchmarkReportQoSUnderBulkRTT50ms|BenchmarkReportThroughputAndMemory|BenchmarkReportChaosMigration|BenchmarkReportH2Transports)$' -benchtime=1x -timeout 300s ./tests
```

---

## 3. `XDrop` (S3) Request Economics

> **Scope:** The zero-`LIST` data plane and request economics below apply strictly to the **S3** backend (`backend: "s3"`). The Google Drive API v3 backend (`backend: "gdrive"`) resolves uncached segments via Drive `files.list` lookups and is positioned as a higher-latency emergency whitelist fallback.

![xwall v2.0.0 XDrop S3 Request Economics](./assets/bench-xdrop-economics.svg)

### 3.1 Data Plane: Measured `4 MiB Download + 2 MiB Upload` (`preset="balanced"`, `discovery_mode="auto"`)

| S3 Operation | Measured Count | Notes |
|---|---:|---|
| `LIST` (`ListObjectsV2`) | **`0`** | Zero-LIST deterministic sequential data plane |
| `PUT` (`PutObject`) | **`33`** | `15` client + `18` server (`AsyncStorage` ACK coalescing: `256 KiB` / `250 ms`) |
| `GET` (`GetObject`) | **`65`** | Sequential segment fetches with prefetch (`concurrency=2`) |
| `DELETE` (`DeleteObjects`) | **`4`** | Server-side batched deletions with `Content-MD5` |
| **Total API Calls** | **`102`** | Combined `6 MiB` bidirectional transfer |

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
