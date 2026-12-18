# xwall v2.1.0 — Бенчмарки производительности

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

![xwall v2.1.0 — Производительность криптографии и фрейминга](./assets/bench-crypto-wire.svg)

| Бенчмарк | Операция / размер | Задержка | Скорость | Аллокации |
|---|---|---:|---:|---:|
| `BenchmarkFrameEncodeDecode` | 1 300 Б внутренний фрейм (encode + decode) | `30.01 ns/op` | **`43 315.8 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkEnvelope16KiB` | 16 000 Б Envelope AES-128-GCM | `7 076 ns/op` | **`2 261.2 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES128GCM` | 16 358 Б Envelope (seal + open) | `7 562 ns/op` | **`2 163.3 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES256GCM` | 16 358 Б Envelope (seal + open, **по умолч.**) | `8 258 ns/op` | **`1 980.9 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecord` | 1 400 Б Envelope AES-256-GCM | `1 033 ns/op` | **`1 355.0 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/ChaCha20Poly1305` | 16 358 Б Envelope (seal + open) | `12 492 ns/op` | **`1 309.5 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkPQHandshake` | `internal/crypto` 3-msg PQ рукопожатие | `668.6 µs/op` | **`1 496 hs/s`** | `59 923 B/op · 265 allocs/op` |
| `BenchmarkReportHandshakePQ` | Полное рукопожатие `ML-KEM-1024 + X25519 + PSK` | `770.1 µs/op` | **`1 299 hs/s`** | `59 947 B/op · 265 allocs/op` |
| `BenchmarkXMineGate/users_1` | `O(1)` `VerifyXMineGate` (1 пользователь) | `4.79 µs/op` | **`208 600 ops/s`** | `3 976 B/op · 49 allocs/op` |
| `BenchmarkXMineGate/users_5000` | `O(1)` `VerifyXMineGate` (5 000 пользователей) | `5.08 µs/op` | **`196 700 ops/s`** | `3 976 B/op · 49 allocs/op` |

> **Масштабирование pre-auth гейта `XMINE`:** `VerifyXMineGate` снимает маску с 8-байтного `maskedUID` за `O(1)` по хэш-таблице и проверяет 32-байтный тег HMAC-SHA256 до выделения PQ-состояния: `4.79 µs/op` при 1 пользователе против `5.08 µs/op` при 5 000 пользователей (неизменные аллокации).

**Воспроизведение:**

```bash
go test -run '^$' -bench='^(BenchmarkEnvelope16KiB|BenchmarkPQHandshake|BenchmarkXMineGate)' -benchtime=2s -benchmem ./internal/crypto
go test -run '^$' -bench='^(BenchmarkSealOpenRecord|BenchmarkFrameEncodeDecode|BenchmarkReportRecord16KiB|BenchmarkReportHandshakePQ)$' -benchtime=2s -benchmem ./tests
```

---

## 2. Ядро мультиплексора, `uTLS + HTTP/2` (Chrome 155 Framer) и `XMINE`

![xwall v2.1.0 — Сравнение транспортных режимов](./assets/bench-transports.svg)

### 2.1 Ядро мультиплексора (`newTCPFrameLink`, пул из 3 линков)

| Шифр | 1 поток (8 MiB echo) | 4 параллельных потока (16 MiB echo) |
|---|---:|---:|
| `AES-256-GCM` (по умолч.) | `137.3 MiB/s` (`1.151 Gbps`) | `272.0 MiB/s` (`2.282 Gbps`) |
| `AES-128-GCM` | `165.0 MiB/s` (`1.384 Gbps`) | `258.0 MiB/s` (`2.165 Gbps`) |
| `ChaCha20-Poly1305` | `141.7 MiB/s` (`1.189 Gbps`) | `239.5 MiB/s` (`2.009 Gbps`) |

### 2.2 Реальные loopback-транспорты (`AES-256-GCM`, 1 поток 8 MiB echo)

| Транспортный режим | Конфигурация | 1 поток (8 MiB echo) | Warm TTFB p50 | Warm TTFB p95 |
|---|---|---:|---:|---:|
| **`xmine`** (Minecraft Java TCP) | `pool_size=1`, `max_upload_mbps=0` | **`151.4 MiB/s` (`1.270 Gbps`)** | **`< 0.50 ms`** | **`0.50 ms`** |
| `h2 / stream` (`chromeH2Conn` gRPC) | `pool_size=2`, `h2_streams=1` | `117.0 MiB/s` (`0.981 Gbps`) | `< 0.50 ms` | `0.78 ms` |
| `h2 / split` (`chromeH2Conn` GET+POST) | `pool_size=2`, `h2_streams=1` | `113.9 MiB/s` (`0.955 Gbps`) | `< 0.50 ms` | `0.50 ms` |
| `h2 / packet-up` (`chromeH2Conn` POST 256 KiB) | `pool_size=2`, `h2_streams=1` | `55.7 MiB/s` (`0.468 Gbps`) | `0.25 ms` | `0.78 ms` |

> **Примечания по `chromeH2Conn` и `XMINE`:**
> - Замена `x/net/http2.Transport` на собственный фреймер `chromeH2Conn` ускорила `h2 / stream` на loopback с `79.4 MiB/s` (`v2.0.0`) до **`117.0 MiB/s`** (`+47%`) при полном wire-паритете с Chrome 155 (4 `SETTINGS` и `15 MiB` окно соединения).
> - `XMINE` исключает накладные расходы TLS + HTTP/2 на горячем пути (`uint32BE || Envelope` поверх `AES-128-CTR`), достигая **`151.4 MiB/s`** (`1.270 Gbps`) на одном линке. При включении `max_upload_mbps > 0` шейпинг через token-bucket ограничивает только bulk-трафик `Lane-2`, тогда как управляющие кадры `Lane-0` и интерактивный TCP/UDP `Lane-1` идут без задержки.

### 2.3 Задержки, 3-уровневый QoS, Chaos-миграция и память

| Сценарий | Метрика | Результат |
|---|---|---|
| **Эмулируемый RTT 50 мс — TTFB открытия потока** | Холодный vs тёплый пул (p50) | `113.0 ms` vs **`50.60 ms`** (**в `2.23×` быстрее**) |
| **Эмулируемый RTT 50 мс — 3-уровневый QoS** | 64 Б Lane-1 TCP RTT (простой vs 4 bulk-потока Lane-2) | `50.60 ms` -> **`56.37 ms`** (дельта **`+5.77 ms`**) |
| **Chaos: принудительный TCP RST** | 4 MiB echo с обрывом линка по RST | **`0%` потерь**, совпадение SHA-256, восстановление **`1.00 ms`** (`3.14 ms` макс. пауза) |
| **Chaos: проактивная ротация** | 8 MiB echo через 8 пересозданий линка | **`0%` потерь**, совпадение SHA-256 |
| **Масштабирование буферов (`max_memory_mb=64`)** | Пиковая память при `1 / 10 / 50 / 100` потоках | `178 / 1 780 / 8 900 / 17 800 KiB` (`178.0 KiB/поток`, линейно) |

> **Примечания по режимам работы:** 3-уровневый QoS обеспечивает строгий приоритет внутри планировщика `xwall` (`+5.77 ms` p50 под 4 bulk-потоками); при 100% насыщении внешнего физического TCP-канала интерактивный трафик всё равно разделяет очередь TCP на уровне ОС/маршрутизатора. Проактивная ротация линков под непрерывной bulk-нагрузкой создаёт типичный оверхед ~2–3% ретрансмитов на незавершённых кадрах во время дренирования.

**Воспроизведение:**

```bash
go test -run '^$' -bench='^(BenchmarkReportStreamOpenRTT50ms|BenchmarkReportQoSUnderBulkRTT50ms|BenchmarkReportThroughputAndMemory|BenchmarkReportChaosMigration|BenchmarkReportH2Transports|BenchmarkReportXMineTransport|BenchmarkReportXDropEconomics)$' -benchtime=1x -timeout 300s ./tests
```

---

## 3. Экономика S3-запросов `XDrop`

> **Область действия:** Data plane с `0 LIST` и расчёт API-запросов ниже относятся строго к **S3**-бэкенду (`backend: "s3"`). Бэкенд Google Drive API v3 (`backend: "gdrive"`) выполняет запросы `files.list` для поиска некэшированных сегментов и позиционируется как высоколатентный аварийный whitelist fallback.

![xwall v2.1.0 — Экономика S3-запросов XDrop](./assets/bench-xdrop-economics.svg)

### 3.1 Плоскость данных: `4 MiB Download + 2 MiB Upload` (`preset="balanced"`, `discovery_mode="auto"`)

| Операция S3 | Измеренное число | Примечание |
|---|---:|---|
| `LIST` (`ListObjectsV2`) | **`0`** | Детерминированные ключи на data plane без `LIST` |
| `PUT` (`PutObject`) | **`34`** | `15` клиент + `19` сервер (коалесцинг ACK: `256 KiB` / `250 ms`) |
| `GET` (`GetObject`) | **`71`** | Последовательная выборка сегментов (`concurrency=2`) |
| `DELETE` (`DeleteObjects`) | **`4`** | Серверное пакетное удаление с `Content-MD5` |
| **Итого запросов** | **`109`** | На `6 MiB` двустороннего трафика (`1.60 MiB/s`) |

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
