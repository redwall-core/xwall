# xwall v2.1.1 — Бенчмарки производительности

[English](BENCHMARKS.md) | [Русский](BENCHMARKS.ru.md)

Все приведённые ниже результаты воспроизводимы и сняты на **Go 1.27.5** в тихой среде без параллельной компиляции.

## Тестовый стенд

| Параметр | Значение |
|---|---|
| Процессор | AMD Ryzen 5 5600 6-Core Processor (`12` логических потоков, AES-NI / AVX2) |
| ОС / Архитектура | `windows/amd64` |
| Компилятор | `go1.27.5` |
| Микробенчмарки | `-benchtime=2s -benchmem` |
| Интеграционные / отчётные бенчмарки | `-benchtime=1x` (медиана `-count=5` для `H2`, `XMINE` и `3-Lane QoS`) |

---

## 1. Микробенчмарки криптографии и фрейминга (горячий путь)

![xwall v2.1.1 — Производительность криптографии и фрейминга](./assets/bench-crypto-wire.svg)

| Бенчмарк | Операция / размер | Задержка | Скорость | Аллокации |
|---|---|---:|---:|---:|
| `BenchmarkFrameEncodeDecode` | 1 300 Б внутренний фрейм (encode + decode) | `27.91 ns/op` | **`46 573.2 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkEnvelope16KiB` | 16 000 Б Envelope AES-128-GCM | `7 180 ns/op` | **`2 228.6 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES128GCM` | 16 358 Б Envelope (seal + open) | `7 394 ns/op` | **`2 212.3 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/AES256GCM` | 16 358 Б Envelope (seal + open, **по умолч.**) | `8 687 ns/op` | **`1 883.0 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkSealOpenRecord` | 1 400 Б Envelope AES-256-GCM | `954.9 ns/op` | **`1 466.1 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkReportRecord16KiB/ChaCha20Poly1305` | 16 358 Б Envelope (seal + open) | `11 804 ns/op` | **`1 385.9 MB/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkPQHandshake` | `internal/crypto` 3-msg PQ рукопожатие | `681.4 µs/op` | **`1 468 hs/s`** | `59 962 B/op · 265 allocs/op` |
| `BenchmarkReportHandshakePQ` | Полное рукопожатие `ML-KEM-1024 + X25519 + PSK` | `683.3 µs/op` | **`1 464 hs/s`** | `59 923 B/op · 265 allocs/op` |
| `BenchmarkXMineGate/users_1` | `O(1)` `VerifyXMineGate` (1 пользователь) | `2.38 µs/op` | **`419 800 ops/s`** | `0 B/op · 0 allocs/op` |
| `BenchmarkXMineGate/users_5000` | `O(1)` `VerifyXMineGate` (5 000 пользователей) | `2.41 µs/op` | **`414 900 ops/s`** | `0 B/op · 0 allocs/op` |

> **Масштабирование pre-auth гейта `XMINE`:** `VerifyXMineGate` снимает маску с 8-байтного `maskedUID` за `O(1)` по хэш-таблице и проверяет 32-байтный тег HMAC-SHA256 до выделения RSA/PQ-состояния: `2.38 µs/op` при 1 пользователе против `2.41 µs/op` при 5 000 пользователей (`0 B/op · 0 allocs/op`).

**Воспроизведение:**

```bash
go test -run '^$' -bench='^(BenchmarkEnvelope16KiB|BenchmarkPQHandshake|BenchmarkXMineGate)' -benchtime=2s -benchmem ./internal/crypto
go test -run '^$' -bench='^(BenchmarkSealOpenRecord|BenchmarkFrameEncodeDecode|BenchmarkReportRecord16KiB|BenchmarkReportHandshakePQ)$' -benchtime=2s -benchmem ./tests
```

---

## 2. Ядро мультиплексора, `uTLS + HTTP/2` (Chrome 155 Framer) и `XMINE`

![xwall v2.1.1 — Сравнение транспортных режимов](./assets/bench-transports.svg)

### 2.1 Ядро мультиплексора (`newTCPFrameLink`, пул из 3 линков)

| Шифр | 1 поток (8 MiB echo) | 4 параллельных потока (16 MiB echo) |
|---|---:|---:|
| `AES-256-GCM` (по умолч.) | `152.7 MiB/s` (`1.281 Gbps`) | **`284.5 MiB/s` (`2.387 Gbps`)** |
| `AES-128-GCM` | `142.4 MiB/s` (`1.194 Gbps`) | `274.5 MiB/s` (`2.303 Gbps`) |
| `ChaCha20-Poly1305` | `125.1 MiB/s` (`1.050 Gbps`) | `273.8 MiB/s` (`2.296 Gbps`) |

### 2.2 Реальные loopback-транспорты (`AES-256-GCM`, 1 поток 8 MiB echo, медиана 5 прогонов)

| Транспортный режим | Конфигурация | 1 поток (8 MiB echo, медиана 5 прогонов) | Warm TTFB p50 | Warm TTFB p95 |
|---|---|---:|---:|---:|
| **`xmine`** (Minecraft Java TCP) | `pool_size=1`, `max_upload_mbps=0` | **`149.4 MiB/s` (`1.253 Gbps`, пик `160.9 MiB/s`)** | **`< 0.50 ms`** | **`0.50 ms`** |
| `h2 / stream` (`chromeH2Conn` gRPC) | `pool_size=2`, `h2_streams=1` | `75.8 MiB/s` (`0.636 Gbps`, пик `85.8 MiB/s`) | `< 0.50 ms` | `0.50 ms` |
| `h2 / packet-up` (`chromeH2Conn` POST 256 KiB) | `pool_size=2`, `h2_streams=1` | `62.3 MiB/s` (`0.523 Gbps`, до `91.8–103.0 MiB/s` warm) | `0.25 ms` | `0.50 ms` |
| `h2 / split` (`chromeH2Conn` GET+POST) | `pool_size=2`, `h2_streams=1` | `60.7 MiB/s` (`0.509 Gbps`, пик `93.7 MiB/s`) | `< 0.50 ms` | `0.55 ms` |

> **Примечания по `chromeH2Conn` и `XMINE` (`v2.1.1`):**
> - `XMINE` исключает накладные расходы TLS + HTTP/2 на горячем пути (`uint32BE || Envelope` поверх `AES-128-CTR` с 64 KiB буферизованным ридером), достигая медианы **`149.4 MiB/s`** (пик **`160.9 MiB/s`**, `1.350 Gbps`) на одном TCP-линке. При включении `max_upload_mbps > 0` шейпинг через token-bucket ограничивает только bulk-трафик `Lane-2`, тогда как управляющие кадры `Lane-0` и интерактивный TCP/UDP `Lane-1` идут без задержки.
> - `chromeH2Conn` батчит до `4 × 16 375 Б` HTTP/2 `DATA`-кадров в одном 64 KiB буфере записи (сохраняя точные записи TLS 1.3 `16 401 Б` без split-tail), переиспользует приёмные чанки (`chromeRecvChunkPool`) и буферы `packetUpBufPool` с подсчётом ссылок для `packet-up` — разгоняя прогретые пакеты `packet-up` до `91.8–103.0 MiB/s` при полном wire-паритете с Chrome 155.

### 2.3 Задержки, 3-уровневый QoS, Chaos-миграция и память

| Сценарий | Метрика | Результат |
|---|---|---|
| **Эмулируемый RTT 50 мс — TTFB открытия потока** | Холодный vs тёплый пул (p50) | `112.1 ms` vs **`50.61 ms`** (**в `2.22×` быстрее**) |
| **Эмулируемый RTT 50 мс — 3-уровневый QoS** | 64 Б Lane-1 TCP RTT (простой vs 4 bulk-потока Lane-2, медиана 5 прогонов) | `50.58 ms` -> **`50.66 ms`** (дельта **`+0.08 ms`**) |
| **Chaos: принудительный TCP RST** | 4 MiB echo с обрывом линка по RST | **`0%` потерь**, совпадение SHA-256, восстановление **`0.50 ms`** (`3.50 ms` макс. пауза) |
| **Chaos: проактивная ротация** | 8 MiB echo через 10 пересозданий линка | **`0%` потерь**, совпадение SHA-256 |
| **Масштабирование буферов (`max_memory_mb=64`)** | Пиковая память при `1 / 10 / 50 / 100` потоках | `178 / 1 780 / 8 926 / 17 800 KiB` (`178.0 KiB/поток`, линейно) |

> **Примечания по режимам работы:** 3-уровневый QoS обеспечивает строгий приоритет внутри планировщика `xwall` (медианная дельта `+0.08 ms` p50 под 4 bulk-потоками); при 100% насыщении внешнего физического TCP-канала интерактивный трафик всё равно разделяет очередь TCP на уровне ОС/маршрутизатора. Проактивная ротация линков под непрерывной bulk-нагрузкой создаёт типичный оверхед ~2–3% ретрансмитов на незавершённых кадрах во время дренирования.

**Воспроизведение:**

```bash
go test -run '^$' -bench='^(BenchmarkReportStreamOpenRTT50ms|BenchmarkReportThroughputAndMemory|BenchmarkReportChaosMigration|BenchmarkReportXMineTransport|BenchmarkReportXDropEconomics)$' -benchtime=1x -timeout 300s ./tests
go test -run '^$' -bench='^(BenchmarkReportH2Transports|BenchmarkReportQoSUnderBulkRTT50ms)$' -benchtime=1x -count=5 -timeout 300s ./tests
```

---

## 3. Экономика S3-запросов `XDrop`

> **Область действия:** Data plane с `0 LIST` и расчёт API-запросов ниже относятся строго к **S3**-бэкенду (`backend: "s3"`). Бэкенд Google Drive API v3 (`backend: "gdrive"`) выполняет запросы `files.list` для поиска некэшированных сегментов и позиционируется как высоколатентный аварийный whitelist fallback.

![xwall v2.1.1 — Экономика S3-запросов XDrop](./assets/bench-xdrop-economics.svg)

### 3.1 Плоскость данных: `4 MiB Download + 2 MiB Upload` (`preset="balanced"`, `discovery_mode="auto"`)

| Операция S3 | Измеренное число | Примечание |
|---|---:|---|
| `LIST` (`ListObjectsV2`) | **`0`** | Детерминированные ключи на data plane без `LIST` |
| `PUT` (`PutObject`) | **`35`** | `16` клиент + `19` сервер (коалесцинг ACK: `256 KiB` / `250 ms`) |
| `GET` (`GetObject`) | **`69`** | Последовательная выборка сегментов (`concurrency=2`) |
| `DELETE` (`DeleteObjects`) | **`4`** | Серверное пакетное удаление с `Content-MD5` |
| **Итого запросов** | **`108`** | На `6 MiB` двустороннего трафика (`1.52 MiB/s`) |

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
