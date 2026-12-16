# xwall v2.0.0 — Бенчмарки производительности

[English](BENCHMARKS.md) | [Русский](BENCHMARKS.ru.md)

Все приведённые ниже результаты воспроизводимы и сняты на **Go 1.27.5** в тихой среде без параллельной компиляции.

## Тестовый стенд

| Параметр | Значение |
|---|---|
| Процессор | AMD Ryzen 5 5600 6-Core Processor (`12` логических потоков, AES-NI / AVX2) |
| ОС / Архитектура | `windows/amd64` |
| Компилятор | `go1.27.5` |
| Микробенчмарки | `-benchtime=2s -benchmem` |
| Интеграционные / отчётные бенчмарки | `-benchtime=1x` |

---

## 1. Микробенчмарки криптографии и фрейминга (горячий путь)

![xwall v2.0.0 — Производительность криптографии и фрейминга](./assets/bench-crypto-wire.svg)

| Бенчмарк | Операция / размер | Задержка | Скорость | Аллокации |
|---|---|---:|---:|---:|
| `BenchmarkFrameEncodeDecode` | 1 300 Б внутренний фрейм (encode + decode) | `24.96 ns/op` | **`52 089 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES128GCM` | 16 358 Б Envelope (seal + open) | `7 254 ns/op` | **`2 255.2 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkEnvelope16KiB` | 16 000 Б Envelope AES-128-GCM | `7 106 ns/op` | **`2 251.6 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES256GCM` | 16 358 Б Envelope (seal + open, **по умолч.**) | `7 943 ns/op` | **`2 059.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/ChaCha20Poly1305` | 16 358 Б Envelope (seal + open) | `11 161 ns/op` | **`1 465.6 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecord` | 1 400 Б Envelope AES-256-GCM | `914.7 ns/op` | **`1 530.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecordAES128` | 1 400 Б Envelope AES-128-GCM | `916.5 ns/op` | **`1 527.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecordChaCha20` | 1 400 Б Envelope ChaCha20-Poly1305 | `1 424 ns/op` | **`982.9 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportHandshakePQ` | Полное рукопожатие `ML-KEM-1024 + X25519 + PSK` | `646.9 µs/op` | **`1 546 hs/s`** | `59 782 B/op · 265 allocs/op` |

**Воспроизведение:**

```bash
go test -run '^$' -bench='^(BenchmarkEnvelope16KiB|BenchmarkPQHandshake)$' -benchtime=2s -benchmem ./internal/crypto
go test -run '^$' -bench='^(BenchmarkSealOpenRecord|BenchmarkFrameEncodeDecode|BenchmarkReportRecord16KiB|BenchmarkReportHandshakePQ)$' -benchtime=2s -benchmem ./tests
```

---

## 2. Ядро мультиплексора и реальный loopback `uTLS (TLS 1.3) + HTTP/2`

![xwall v2.0.0 — Сравнение транспортных режимов](./assets/bench-transports.svg)

### 2.1 Ядро мультиплексора (`newTCPFrameLink`, пул из 3 линков)

| Шифр | 1 поток (8 MiB echo) | 4 параллельных потока (16 MiB echo) |
|---|---:|---:|
| `AES-256-GCM` (по умолч.) | `145.5 MiB/s` (`1.221 Gbps`) | `278.2 MiB/s` (`2.334 Gbps`) |
| `AES-128-GCM` | `147.2 MiB/s` (`1.235 Gbps`) | `290.7 MiB/s` (`2.439 Gbps`) |
| `ChaCha20-Poly1305` | `181.0 MiB/s` (`1.518 Gbps`) | `288.3 MiB/s` (`2.419 Gbps`) |

### 2.2 Реальный loopback `uTLS (TLS 1.3) + HTTP/2` (`AES-256-GCM`, `pool_size=2`, `h2_streams=1`)

| Режим HTTP/2 | 1 поток (8 MiB echo) | Warm TTFB p50 | Warm TTFB p95 |
|---|---:|---:|---:|
| `stream` (полнодуплексный gRPC) | `79.4 MiB/s` (`0.666 Gbps`) | `0.50 ms` | `1.78 ms` |
| `split` (GET + потоковый POST) | `125.3 MiB/s` (`1.051 Gbps`) | `< 0.50 ms` | `0.50 ms` |
| `packet-up` (GET + конечные POST 256 KiB) | `98.8 MiB/s` (`0.829 Gbps`) | `0.50 ms` | `0.51 ms` |

### 2.3 Задержки, 3-уровневый QoS, Chaos-миграция и память

| Сценарий | Метрика | Результат |
|---|---|---|
| **Эмулируемый RTT 50 мс — TTFB открытия потока** | Холодный vs тёплый пул (p50) | `112.1 ms` vs **`50.62 ms`** (**в `2.22×` быстрее**) |
| **Эмулируемый RTT 50 мс — 3-уровневый QoS** | 64 Б Lane-1 TCP RTT (простой vs 4 bulk-потока Lane-2) | `50.74 ms` -> **`51.01 ms`** (дельта **`+0.26 ms`**) |
| **Chaos: принудительный TCP RST** | 4 MiB echo с обрывом линка по RST | **`0%` потерь**, совпадение SHA-256, восстановление **`0.50 ms`** (`4.56 ms` макс. пауза) |
| **Chaos: проактивная ротация** | 8 MiB echo через 9 пересозданий линка | **`0%` потерь**, совпадение SHA-256 |
| **Масштабирование буферов (`max_memory_mb=64`)** | Пиковая память при `1 / 10 / 50 / 100` потоках | `178 / 1 780 / 8 900 / 17 828 KiB` (`178.3 KiB/поток`, линейно) |

> **Примечания по режимам работы:** 3-уровневый QoS обеспечивает строгий приоритет внутри планировщика `xwall` (`+0.26 ms` p50 под 4 bulk-потоками); при 100% насыщении внешнего физического TCP-канала интерактивный трафик всё равно разделяет очередь TCP на уровне ОС/маршрутизатора. Проактивная ротация линков под непрерывной bulk-нагрузкой создаёт типичный оверхед ~2–3% ретрансмитов на незавершённых кадрах во время дренирования.

**Воспроизведение:**

```bash
go test -run '^$' -bench='^(BenchmarkReportStreamOpenRTT50ms|BenchmarkReportQoSUnderBulkRTT50ms|BenchmarkReportThroughputAndMemory|BenchmarkReportChaosMigration|BenchmarkReportH2Transports)$' -benchtime=1x -timeout 300s ./tests
```

---

## 3. Экономика S3-запросов `XDrop`

> **Область действия:** Data plane с `0 LIST` и расчёт API-запросов ниже относятся строго к **S3**-бэкенду (`backend: "s3"`). Бэкенд Google Drive API v3 (`backend: "gdrive"`) выполняет запросы `files.list` для поиска некэшированных сегментов и позиционируется как высоколатентный аварийный whitelist fallback.

![xwall v2.0.0 — Экономика S3-запросов XDrop](./assets/bench-xdrop-economics.svg)

### 3.1 Плоскость данных: `4 MiB Download + 2 MiB Upload` (`preset="balanced"`, `discovery_mode="auto"`)

| Операция S3 | Измеренное число | Примечание |
|---|---:|---|
| `LIST` (`ListObjectsV2`) | **`0`** | Детерминированные ключи на data plane без `LIST` |
| `PUT` (`PutObject`) | **`33`** | `15` клиент + `18` сервер (коалесцинг ACK: `256 KiB` / `250 ms`) |
| `GET` (`GetObject`) | **`65`** | Последовательная выборка сегментов (`concurrency=2`) |
| `DELETE` (`DeleteObjects`) | **`4`** | Серверное пакетное удаление с `Content-MD5` |
| **Итого запросов** | **`102`** | На `6 MiB` двустороннего трафика |

### 3.2 Расчёт 24 часов простоя сервера (`preset="balanced"`, `sleep_poll = 10 s`)

При ночном окне `8 ч` (`night_hours = "23:00-07:00"`) и дневном `16 ч`:

$$\text{циклов/сутки} = \frac{16 \times 3600}{T_{\text{sleep}}} + \frac{8 \times 3600}{T_{\text{sleep}} \times \text{night\_scale}}$$

- `night_scale = 1`: `8 640` циклов/сутки.
- `night_scale = 3`: `5 760 + 960 = 6 720` циклов/сутки (**`-22.2%`**).

| Пользователей | `discovery_mode="auto"` | `night_scale = 1` (24ч простоя) | `night_scale = 3` (24ч простоя) |
|---|---|---:|---:|
| **1 юзер** | `get` (`0 LIST`) | `8 640 GET` | **`6 720 GET`** |
| **10 юзеров** | `get` (`0 LIST`) | `86 400 GET` | **`67 200 GET`** |
| **50 юзеров** | `list` (`1 LIST/цикл`) | `8 640 LIST` (против `432 000 GET`) | **`6 720 LIST`** |

**Воспроизведение:**

```bash
go test -run '^$' -bench='^BenchmarkReportXDropEconomics$' -benchtime=1x ./tests
```
