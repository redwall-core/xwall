# xwall v2.1.1 — Нормативная спецификация протокола

[English](PROTOCOL.md) | [Русский](PROTOCOL.ru.md)

Настоящий документ является нормативной спецификацией проводного формата и поведения протокола **xwall v2.1.1**.

---

## 1. Слоистая архитектура

`xwall` разделяет транспортный носитель, сквозную постквантовую криптографию и мультиплексирование потоков на три независимых слоя:

1. **Носитель (`internal/carrier`):** Абстрактные пакетно-батчевые каналы `carrier.Link` с явным объявлением `Capabilities`: `Direction`, `MaxBatchBytes`, `CoalesceWindow`, `NativeKeepalive`, `AsyncStorage` и `BufferedDownlink`.
2. **E2E-криптография (`internal/crypto`):** Работает внутри потока носителя: предаутентификационный шлюз `Cookie: _sid`, взаимно аутентифицированное 3-сообщенное постквантовое рукопожатие, 2-фазный anti-replay кэш и zero-alloc AEAD-фрейминг `Envelope`.
3. **Мультиплексор (`internal/mux` + `internal/wire`):** Объединяет один или несколько линков под 64-битным `SessionID`, распределяет 9 типов внутренних фреймов (`0x01..0x09`) по 3 полосам QoS, выполняет миграцию потоков с 0% потерь и ретрансляцию FullCone UDP-over-TCP.

---

## 2. Криптографическое рукопожатие и шлюз `_sid`

### 2.1 Предаутентификация (`Cookie: _sid` и паддинг `_p`)

До чтения `r.Body` и выдачи `HTTP 200 OK` сервер HTTP/2 проверяет per-IP token-bucket лимиты (`allowPreGate`, `maxPreGateBuckets = 16 384` бакета с агрегацией IPv6 `/64` и LRU-вытеснением) и аутентифицирует `Cookie: _sid`:

- **Основной токен шлюза (`72 Б`, 96 символов raw base64url):**
  `Ver(1 Б) || TS(8 Б BE) || PairID(11 Б) || EphPub(32 Б) || MaskedUID(4 Б) || HMAC-SHA384[:16]`
  - `Ver` (`GateRole`): `0x02` (`GateRoleDefault`: `stream`, `split` и `xdrop` knock), `0x12` (`GateRolePacketUpGET`: `GET`-рукопожатие downlink в `packet-up`), `0x13` (`GateRolePacketUpPOST`: `POST`-рукопожатие `seq=0` uplink в `packet-up`; также выводит `UplinkID` и `macKey` через `HKDF-SHA384(gateKey, PairID)` с info `"xwall-v2-packetup-id"` / `"xwall-v2-packetup-mac"`).
  - Привязан к `r.URL.Path` в окне `MaxClockSkew = 90 с`.
  - Одноразовый (`gateUsed`, либо 1 GET + 1 POST в `split`/`packet-up`), до `2 048` активных записей на пользователя и `maxPreGateBuckets = 16 384` глобально.
  - Сопровождается случайной padding-кукой `_p` (`16..96` символов) для скрытия фиксированной длины заголовка `Cookie`.
- **Токен чанка `packet-up` (`40 Б`, 54 символа raw base64url):**
  `UplinkID(16 Б) || Seq(8 Б BE) || HMAC-SHA384(macKey, UplinkID || Seq)[:16]`
  Аутентифицирует каждый последующий конечный POST-чанк (`seq >= 1`) без повторения полного 72-байтного токена. Запросы с неизвестным 40-байтным `_sid` в `handlePacketUpChunkPOST` ограничиваются через `allowPreGate`.
- Любой сбой возвращает единообразный `404` / decoy-ответ (`decoy_root` с изоляцией через `os.OpenRoot` от symlink/junction escape; `decoy_url` с `ResponseHeaderTimeout`, лимитом тела и полными IPv6/IPv4-mapped SSRF-префиксами; либо Nginx) без изменения состояния сервера.

### 2.2 Ключевой материал и проверка энтропии

- Статический ключ сервера: 32-байтный `X25519` (`S_priv`, `S_pub`).
- Предварительный ключ: 256-битный (`32 Б`) `PSK` на пользователя (до `10 000` пользователей).
- Усиленные `validateKeyEntropy` и `validateAPIToken` отклоняют нулевые, вырожденные и слабоэнтропийные ключи/токены при загрузке конфигурации и через Control API; `UserCredential.clearSecrets()` обнуляет секреты удалённых или заменённых пользователей в памяти.
- O(1) поиск пользователя: `UserID = SHA384("xwall-uid" || PSK)[:4]`, маскируется XOR-ом в `ClientNonce[28:32]` через `uid_mask = HKDF-SHA384(ikm = X25519(C_eph_priv, S_pub), salt = nil, info = "xwall-v2-uid-mask")[:4]`. Для неизвестных `UserID` выполняется холостая AEAD-проверка постоянной трудоёмкости.

### 2.3 3-сообщенное постквантовое рукопожатие (`Ver = 0x02`)

Примитивы: `X25519` (static + ephemeral) + `ML-KEM-1024` (`1 568 Б` EK/CT) + `256-bit PSK` + `SHA-384` / `HKDF-SHA384`.

1. **`ClientInit` (`1 683..2 707 Б`):**
   ```text
   Ver(1) || CipherSuite(2) || CarrierMode(1) || SocketRole(1) ||
   SessionID(8) || LinkID(4) || ClientNonce(32) || C_eph_pub(32) ||
   MLKEM_EK(1568) || PadLen(2 BE, P in 0..1024) || RandomPad(P) || AuthBox(32)
   ```
   - `CipherSuite`: `0x1301` (`AES-128-GCM`), `0x1302` (`AES-256-GCM`, по умолчанию), `0x1303` (`ChaCha20-Poly1305`).
   - `CarrierMode`: `0x01` (`h2-stream`), `0x02` (`h2-split` / `packet-up`), `0x03` (`memblob`), `0x04` (`blob-async` / XDrop), `0x05` (`xmine` / TCP-маскировка под Minecraft Java Edition).
   - `SocketRole`: `0x00` (`Bidirectional`), `0x01` (`UplinkOnly`), `0x02` (`DownlinkOnly`).
2. **`ServerResp` (`1 669..2 693 Б`):**
   ```text
   Ver(1) || CipherSuite(2) || ServerNonce(32) || S_eph_pub(32) ||
   MLKEM_CT(1568) || PadLen(2 BE, P2 in 0..1024) || RandomPad(P2) || SrvBox(32)
   ```
   - `ikm = X25519(C_eph_priv, S_pub) || X25519(C_eph_priv, S_eph_pub) || ss_mlkem` (`96 Б`).
   - `trFull = SHA384(ClientInit || ServerResp[0 : 1637+P2])` (`48 Б`).
   - `salt = PSK(32 Б) || trFull(48 Б)` (`80 Б`).
   - `HKDF-SHA384(ikm, salt)` выводит `c2s_key`, `s2c_key`, `cli_fin_key`, `srv_fin_key` (по `32 Б`).
3. **`ClientConfirm` (`34..546 Б`):**
   ```text
   PadLen(2 BE, P3 in 0..512) || RandomPad(P3) || ConfirmBox(32)
   ```
   - Привязан к `trConfirm = SHA384(ClientInit || ServerResp)` с AEAD AAD `SHA384(trConfirm || PadLen(2 BE) || RandomPad(P3))`.

### 2.4 2-фазный Anti-Replay кэш (`ReplayCache`)

- **Фаза Pending:** `BeginPending` регистрирует эфемерный ключ и метку времени с монотонным счётчиком поколений. TTL: **`10 с`** для TCP/HTTP2 и **`35 с`** (`AsyncStoragePendingReplayTTL = 30 с + 5 с`) для `AsyncStorage`. Лимиты: `4 096` глобально / `128` на пользователя. При ошибке вызывается `AbortPending` с проверкой поколения.
- **Фаза Committed:** Переход строго через fail-closed `Commit` после успешной проверки `ClientConfirm`. `ReplayTTL = 2 * MaxClockSkew + 60 с = 240 с` по монотонным часам с защитой от отката NTP. Лимиты: `65 536` глобально / `2 048` на пользователя (изолированные квоты).

---

## 3. Формат `Envelope` и внутренние фреймы

### 3.1 `Envelope` (`EnvelopeOverhead = 26 Б`)

```text
+----------+----------+-------------+------------------------------------------+
| Type(1Б) | Flags(1Б)| BodyLen(4Б) | AEAD_Seal(FramesLen(4Б) || Frames || Pad)|
+----------+----------+-------------+------------------------------------------+
  <------- 6-байтный AAD ---->        <------- BodyLen (вкл. 16Б Tag) ------->
```

- `Type`: `0x01` (`EnvelopeTypeData`) или `0x02` (`EnvelopeTypeCloseNotify`).
- `Flags`: `0x00` для данных/дренажа линка; `0x01` (`EnvelopeFlagSessionClose`) в `EnvelopeTypeCloseNotify` сигнализирует о полном закрытии сессии клиентом.
- Неявный 12-байтный AEAD nonce: `0x00000000 || uint64_be(SeqNum)` начиная с `1`.
- Лимит записей на ключ: `AES-128-GCM` строго ограничивает `SeqNum < 2^23` записей на линк (клиентский drainer запускает ротацию на **`3/4 × 2^23`**, soft-drain на `2^23 - 32`, серверный `CloseNotify` на `7/8 × 2^23`); `AES-256-GCM` и `ChaCha20-Poly1305` — `2^32`. На ротированных и убитых линках вызывается `ClearKeys()` для немедленного обнуления ключей AEAD.
- Паддинг: `[0, 255] Б` через встроенный `ChaCha8` CSPRNG (`0 B/op`); для раннего шейпинга потока (первые `8 KiB`) — `[100, 1200] Б` (отключается при `AsyncStorage == true`).
- `DefaultMaxBatchBytes = 16 384 Б` (`DefaultMaxFramesPerEnvelope = 16 358 Б`). `SealEnvelope` и `OpenEnvelope` работают с **`0 B/op, 0 allocs/op`**.

### 3.2 Внутренние фреймы (`FrameHeaderLen = 7 Б`)

`Type(1 Б) || StreamID(4 Б BE) || PayloadLen(2 Б BE) || Payload`

| Код | Название | StreamID | Формат Payload |
|---|---|---|---|
| `0x01` | `OPEN_STREAM` | `> 0` | `AddrType(1) \|\| Addr \|\| Port(2 BE) \|\| InitialData` |
| `0x02` | `STREAM_DATA` | `> 0` | `Offset(8 BE) \|\| Data` (`1..65 527 Б`; по умолч. `<= 16 330 Б`) |
| `0x03` | `STREAM_ACK` | `> 0` | `AckOffset(8 BE)` |
| `0x04` | `RESUME_STREAM` | `> 0` | `ResumeOffset(8 BE)` |
| `0x05` | `CLOSE_STREAM` | `> 0` | `Reason(1)` |
| `0x06` | `PING` | `0` | `TimestampNs(8 BE)` |
| `0x07` | `PONG` | `0` | `TimestampNs(8 BE)` |
| `0x08` | `UDP_DATA` | `FlowID > 0` | `AddrType(1) \|\| Addr \|\| Port(2 BE) \|\| Datagram` (`<= 8 192 Б`) |
| `0x09` | `UDP_CLOSE` | `FlowID > 0` | `Reason(1)` |

---

## 4. Транспортные режимы

### 4.0 Клиентский wire-паритет HTTP/2 (`chromeH2Conn`) и защита RFC 9113
Все клиентские режимы HTTP/2 (`stream`, `split`, `packet-up`) работают поверх собственного мультиплексора `chromeH2Conn` на базе `golang.org/x/net/http2.Framer` + `hpack` и `uTLS` (`HelloChrome_155`, JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`, `OmitEmptyPsk: true`):
- **Паритет префейса и flow-control с Chrome 155:** отправляются ровно 4 начальных `SETTINGS` (`1:65536; 2:0; 4:6291456; 6:262144` — без явного `MAX_FRAME_SIZE`, используя значение по умолч. RFC `16 384 Б`), затем начальный `WINDOW_UPDATE = 15 663 105` (`15 MiB` окно соединения) и пополнение на половине окна (`3 MiB` поток / `7.5 MiB` соединение, `~0.4 WU/MiB`).
- **Отсутствие split-tail записей TLS 1.3 и пулинг:** максимальный батч ограничен `16 370 Б` (`stream`, 5 Б gRPC-префикс) или `16 371 Б` (`split`/`packet-up`, 4 Б длина) с burst-батчингом до `4 × 16 375 Б` кадров HTTP/2 `DATA` в 64 KiB буфере записи (`16 384 Б` с 9-байтным заголовком), формируя точные записи TLS 1.3 по `16 401 Б` без «хвостов». Приёмные чанки пулируются через `chromeRecvChunkPool`, а чанки `packet-up` используют refcounted-буферы `packetUpBufPool`.
- **Строгая проверка входящего трафика (RFC 9113):** `SetMaxReadFrameSize(16384)`, строгий учёт входящего flow-control с коалесирующим 16-KiB буфером потока (защита от memory DoS мелкими кадрами), лимит `<= 5` `1xx`-ответов, защита от флуда 0-байтными `CONTINUATION` (`h2MaxContinuations = 64`), write-deadline `2 с` на control-ответы в `readLoop`, запрет тела `forbidBody` для `HEAD`/`204`/`304`, а также отклонение `PUSH_PROMISE`, кадров на idle-потоках, некорректных заголовков ответа, `101 Switching Protocols`, невалидного `:status` и расхождений `Content-Length`.

### 4.1 `stream` (Полнодуплексный HTTP/2 gRPC)
Один полнодуплексный `POST <path>` с `Content-Type: application/grpc`, `TE: trailers` и 5-байтным gRPC-префиксом (`0x00 || uint32_be(len)`). Работает за Nginx `grpc_pass` через `unix:/dev/shm/xwall.sock` (`h2c`) или встроенный TLS 1.3.

### 4.2 `split` (Потоковый HTTP/2 GET + POST)
Независимые от порядка прихода `GET <path>` (downlink) + потоковый `POST <split_path>` (uplink), связываемые 11-байтным `PairID`, с фреймингом `uint32_be(len) || payload`. Поддерживает асимметричный `downlink_addr` / `downlink_sni` / `downlink_tls_cert_sha256`.

### 4.3 `packet-up` (Режим для буферизующих CDN / WAF)
- Downlink: долгоживущий `GET <path>` с `BufferedDownlink: true` и адаптивным ACK-гейтированным `FlushPad` (`SealEnvelopeFlushPad`, стартовый порог `4 KiB` с эскалацией до `16 KiB` через `600 мс` при отсутствии E2E ACK) для проталкивания коротких интерактивных ответов через `4 KiB` и `16 KiB` буферизующие CDN/прокси без изменения wire-формата v2, а также чистое закрытие без ложных `upstream prematurely closed` в Nginx.
- Uplink: конечные `POST <split_path>` чанки (`max_each_post_bytes` по умолч. `256 KiB`, `packet_up_concurrency` по умолч. `2`); сервер отвечает **`204 No Content`** после приёма. `chromeH2Conn` мгновенно завершает `204`-ответы без ожидания тела и соблюдает `WaitStreamSlot` по лимиту `MAX_CONCURRENT_STREAMS` сервера.
- Серверный буфер переупорядочивания: ограниченный `8..16 MiB` на uplink.
- Клиентская отказоустойчивость: таймаут чанка `packetUpPostTimeout = 6 с` с `forceCloseConn`, автоматический ретрай на транзиентных `5xx`, `429` (`Retry-After <= 1 с`) и `408` (до 3 попыток), а также бесшовный rollover соединения при `GOAWAY`.
- Защита от активного зондирования: единообразные `404` / decoy-ответы без body-length и timing-оракулов (включая незавершённые `POST`).

### 4.4 `XDrop` (Асинхронное облачное хранилище: `s3` / `gdrive`)
- **Бэкенды:** Чистый Go AWS SigV4 (`s3`) и Google Drive API v3 (`gdrive`, OAuth2 refresh) поверх uTLS с опциональным domain fronting (`fronting_addr`/`fronting_port`) и раздельным пиннингом сертификатов (`tls_cert_sha256` + `token_tls_cert_sha256`).
- **3-фазный автомат поллинга:**
  - `Active`: опрос раз в `active_poll` (`200 мс` в `balanced`) с параллельной предвыборкой (`concurrency: 1..4`).
  - `Wake`: экспоненциальный откат до `wake_max_poll` (`2.5 с` в `balanced`).
  - `Sleep`: после `sleep_after` (`45 с`) сервер и простаивающие линки `xdrop.Link` переходят в фазу `Sleep` (`sleep_poll = 10 с`, с немедленным пробуждением при отправке), умножаемую на `night_scale` (`1..6`) в окне `night_hours` (`night_utc_offset`). Все интервалы рандомизируются криптографическим процентным джиттером (`poll_jitter_pct`, по умолч. `25%`).
- **Нулевой `LIST` на data plane (S3) и профили бэкендов:**
  - **S3 (`backend: "s3"`):** Активные линки используют детерминированные ключи (`<prefix>/u/<userTag>/<linkID>/{c2s,s2c}/%012d`) — **`0 LIST` на плоскости данных**. Обнаружение knock-объектов (`discovery_mode: "auto"`) использует прямой `GET <prefix>/k/<userTag>` (`0 LIST`) при `<= 10` пользователях (с targeted wake burst и адаптивным retry `knock` для стабильного параллельного старта нескольких устройств) и автоматически переключается на 1 `ListObjectsV2` за цикл при `> 10` пользователях. Клиентские IAM-ключи обходятся без `s3:ListBucket` и `s3:DeleteObject`; ответ S3 `403 AccessDenied` на `GET` несуществующего `s2c`-ключа корректно трактуется как `not-found`, тогда как `403` на `PUT` остаётся фатальной ошибкой.
  - **Google Drive (`backend: "gdrive"`):** Позиционируется как **низкоскоростной / аварийный whitelist fallback** с повышенной задержкой. Поскольку Google Drive API v3 адресует файлы по непрозрачному file ID, а не по детерминированному пути, `GDriveBackend.Get` выполняет запросы `files.list` для поиска некэшированных сегментов перед скачиванием (`alt=media`), что увеличивает задержку и количество API-вызовов по сравнению с S3. Постоянные ошибки Drive API/авторизации оборачиваются в `ErrPermanentStorage` / `carrier.ErrPermanent`.
  - **Fail-Fast пиннинг и постоянные ошибки:** `isTransientNetErr` и `isPermanentStorageErr` немедленно завершают подключение за 1 dial при несовпадении `tls_cert_sha256` или ошибке `carrier.ErrPermanent` без лишних ретраев.
  - **Доставка закрытия под нагрузкой:** `EnvelopeFlagSessionClose` доставляется приоритетно даже под плотным bulk-трафиком, гарантируя чистое завершение отключённых сессий на обеих сторонах.
- **Анти-abuse защита бакета, 2-эшелонная очистка и контроль полосы:**
  - **Проверка размера до скачивания (`ErrObjectTooLarge`):** `S3Backend.Get` отклоняет объекты с `Content-Length > SegmentBytes` до чтения тела (и дополнительно ограничивает чтение через `io.LimitReader(maxBytes+1)`); `GDriveBackend.Get` проверяет метаданные `size > SegmentBytes` до скачивания `alt=media` (плюс `Content-Length` и `io.LimitReader`).
  - **Немедленное удаление мусора и битых объектов:** При `ErrObjectTooLarge`, невалидных/потреблённых `knock`-объектах или чужих ключах в `k/` (в режиме `LIST`) сервер немедленно удаляет объект (`deleteKnockImmediate` / `onDelete`) и закрывает линк при oversized `c2s`. При ошибке серверного `PUT` для `s2c` потенциально записанный in-flight объект ставится на удаление через `onDelete`.
  - **Эшелон 1:** Серверный пакетный `DeleteObjects` с обязательным заголовком `Content-MD5` удаляет обработанные `c2s` и устаревшие `s2c` сегменты с ограниченной очередью повторных попыток `flushDeletes` (`maxDeletePending = 4096`, `maxDeleteRetries = 6`).
  - **Эшелон 2:** 1-дневное S3 Lifecycle Rule на префиксе бакета.
  - **Защита транспорта и контроль полосы:** В `S3Backend` и `GDriveBackend` отключены авто-редиректы (`CheckRedirect` возвращает `http.ErrUseLastResponse`); `S3Backend.Put` выполняет до 3 попыток при транзиентных сбоях; опциональный token-bucket `max_rate_mbps` (`0..1000`) ограничивает скорость исходящих `PUT` с авто-клампингом `segment_bytes`.

### 4.5 `XMINE` (TCP-маскировка под Minecraft Java Edition Online Mode, `CarrierMode = 0x05`)
- **Проводные примитивы (Minecraft Java `1.20.5–26.3`, `protocol_version >= 766`, по умолч. `777` / `26.3`, проверено против vanilla `1.21.11` / `774`):**
  - `VarInt`: знаковый 32-битный LEB128 без ZigZag, строго `1..5` байт для полей полезной нагрузки; длина кадра пакета строго соответствует `VarInt21FrameDecoder` Netty (`1..3` байта, 21 бит; 4–5-байтовые overlong длины отклоняются).
  - `String`: `VarInt(byteLen) || UTF-8 bytes` со строгим ограничением длины (`maxPreAuthPacket = 4 096 Б`).
  - Кадр пакета до шифрования: `VarInt21(packetLen) || VarInt(packetID) || Payload`.
  - **Legacy Ping (`0xFE`):** различает голый `0xFE` (короткий формат 1.4/1.5), `0xFE 0x01` (полный формат 1.6) и `0xFE 0x01 0xFA` (`MC|PingHost` с таймаут-паритетом ванильного сервера, молча отклоняя невалидные кадры), либо пробрасывает в `fallback_addr`.
- **Состояние 1 — `Handshake (0x00)` → `Status (nextState = 1)` и `Transfer (nextState = 3)`:**
  - Клиент отправляет `Handshake (0x00)`: `VarInt(protocolVersion) || String(serverAddress) || Uint16BE(serverPort) || VarInt(nextState)`.
  - При `nextState == 3` (Transfer, `1.20.5+`) сервер проксирует соединение на `fallback_addr` (если задан), либо отвечает plaintext `Login Disconnect (0x00)` (`{"translate":"multiplayer.disconnect.transfers_disabled"}`) и чисто закрывает TCP.
  - При заданном `fallback_addr` сервер подключается к `fallback_addr` (таймаут `5 с`, ограничен семафором `fallbackSem = 128`), пересылает сырые байты `Handshake` и запускает двунаправленный проброс с настоящим TCP half-close (`CloseWrite`) и раздельными таймаутами: **`10 с`** для status/начального ответа и **`60 с`** двунаправленный `Play` idle-таймаут для AFK-игроков.
  - Без `fallback_addr` встроенный SLP-декой принимает как `Status Request (0x00)` (с опциональным `Ping Request (0x01)`), так и прямой `Ping Request (0x01)` без `Status Request`. `Status Response (0x00)` соблюдает точный порядок полей vanilla (`description`, `players`, `version`, `enforcesSecureChat` через `*bool` `enforces_secure_chat` по умолч. `true`, опционально `favicon` с полной проверкой `png.Decode`), строку `description` для plain MOTD, опускает пустой `sample`, поддерживает явный `max_players: 0` и по умолчанию возвращает честный `online: 0` (либо плавный онлайн с валидными UUIDv4 в `sample` при `fake_online_players: true`).
- **Состояние 2 — `Login (nextState = 2)` и `O(1)` скрытый предаутентификационный шлюз:**
  - Клиент отправляет ванильные `Handshake (nextState = 2)` + `Login Start (0x00)` (`Name`: `1..16` печатных ASCII `[0x21..0x7E]`, `UUID`: детерминированный RFC 4122 UUIDv4 через `HKDF-SHA256(PSK, username, "xmine-uuid-v4")`, строго 16 байт для `proto >= 764` без лишних байт). Битый `Login Start` или неожиданные пакеты логина получают побайтово точные ванильные ответы `Login Disconnect (0x00)` (`DecoderException`, `found N bytes extra`, `IllegalStateException: Protocol error`). При несовпадении версии протокола (без `fallback_addr`) сервер немедленно отвечает сразу после `Handshake` plaintext-пакетом `Login Disconnect (0x00)` (`{"translate":"multiplayer.disconnect.incompatible","with":["<version_name>"]}`). При подключении клиента к offline-mode серверу Minecraft (получении `Login Success` вместо `Encryption Request`) клиент немедленно возвращает `carrier.ErrPermanent`.
  - Сервер отправляет `Encryption Request (0x01)` с пустым `ServerID`, 1024-битным RSA SPKI ключом (`pubKeyDER`, `162 Б`), свежим 4-байтным `verify_token` и `Bool(true)` (`should_authenticate` при `protocolVersion >= 766`).
  - Клиент извлекает модуль `N` (`128 Б`) из `pubKeyDER`, вычисляет `gateKey = HKDF-SHA256(PSK, nil, "xmine-gate-key-v1", 32)` и `userID = SHA384("xwall-uid" || PSK)[:8]`. Методом полного 128-байтового rejection sampling (`0 < Field1 < N` и `0 < Field2 < N`, сохраняя равномерность `Field2[0] == N[0]`) клиент вычисляет `mask = HKDF-SHA256(serverPubKey, pubKeyDER || verify_token || Field1, "xmine-uid-mask-v1", 8)`, `maskedUID = userID XOR mask`, `tag = HMAC-SHA256(gateKey, "xmine-gate-v1" || pubKeyDER || verify_token || Field1 || maskedUID)` и `Field2 = tag(32 Б) || maskedUID(8 Б) || rand_pad(88 Б)`, отправляя `Encryption Response (0x01)`.
  - Сервер применяет pre-auth/DoS семафоры (`globalPreAuthSem = 512`, `maxPreAuthPerIP = 16`, `rsaDecryptSem`, `fallbackSem = 128`), per-IP лимитер (по умолч. `100/s`, burst `200`) и монотонный replay-кэш (`recordGateReplay`) по `Field1[:16]`, затем выполняет zero-alloc `VerifyXMineGate` (`0 B/op`, `~2.4 µs/op` на 1–5 000 пользователях): восстанавливает `candidateUID = Field2[32:40] XOR mask`, выполняет 1 `O(1)` поиск под коротким `RLock` (не держа лок во время криптографии) и ровно 1 HMAC (или 1 фиктивный HMAC при промахе).
  - **Несовпадение HMAC (обычный игрок / зонд):** сервер безусловно выполняет оба RSA-1024 PKCS#1 v1.5 расшифрования (`Field1` и `Field2`, устраняя 1-vs-2 RSA timing oracle). При валидном `shared_secret` (`16 Б`) и `verify_token` включается стандартный Mojang **`AES-128-CFB8`** (`key = IV = shared_secret`), после чего выполняется либо мост на `fallback_addr` (с `60 с` двунаправленным `Play` idle-таймаутом), либо реалистичная задержка `120..260 мс` (имитация Mojang sessionserver) перед отправкой шифрованного `Login Disconnect (0x00)` (`kick_message`, по умолч. `{"translate":"multiplayer.disconnect.unverified_username"}`).
- **Серверный пост-гейт пролог, `AES-128-CTR` и фрейминг:**
  - Авторизованное соединение `xwall` мгновенно переводит оба направления на `AES-128-CTR` с ключами `HKDF-SHA256(PSK, salt = verify_token || Field1 || Field2[:32], info = "xmine-ctr-v1", len=64)` → `c2s_key(16) || c2s_iv(16) || s2c_key(16) || s2c_iv(16)`.
  - **Server-First пролог и Fail-Fast авторизация:** сразу после перехода на `AES-128-CTR` сервер первым отправляет компактный зашифрованный `s2c`-пролог (`"XMP\x01" || uint16BE(padLen) || randPad(96..288 Б)`, итого `102..294 Б`). Клиент ожидает пролог (таймаут `5 с`); чистый EOF или несовпадающий заголовок (напр., ванильный `AES-CFB8` кик) немедленно возвращают `carrier.ErrPermanent` + `carrier.ErrAuthRejected` для fail-fast (`< 200 мс`) при неверном PSK или удалённом пользователе.
  - **Чанкированный PQ `ClientInit`:** после получения серверного пролога клиент отправляет первый фрейм (PQ `ClientInit`) чанками `320..640 Б` с микро-паузами `2..8 мс`, устраняя монолитный многокилобайтный client-first burst. Последующие сообщения используют `uint32BE(len) || payload` (`len <= 256 KiB`) с пулированными буферами (`pool_size` по умолч. `1`).
  - **Область действия `max_upload_mbps`:** опция `max_upload_mbps` (`0` = без ограничений, либо `0.5..1000`, burst `128 KiB`) применяет общий для транспорта клиентский лимит в `SendBatch` (с обходом control/close и пробуждением на `BeginClose`) и **серверный per-session агрегированный лимит исключительно для Lane-2 bulk TCP** внутри `internal/mux` (после расшифровки/демультиплексирования, так что Lane-0 control/close и Lane-1 UDP полностью обходят лимит). Интерактивные TCP-потоки (`<= 4 KiB` накопленного чтения) с короткими кадрами (`< 512 Б`) обходят bulk-долг через `tryInteractive` (burst `16 KiB` со скоростью пополнения `uploadInteractiveMaxRateBPS = 8 KiB/s`, списанный из общего бакета сессии), потоки свыше `4 KiB` эскалируются на bulk-шейпинг, `SetReadDeadline` пробуждает ожидающий `uploadPacer`, а непогашенный долг корректно переносится при истечении read deadline.
  - Опция `proxy_protocol: true` (при доверенных пирах / `trust_proxy_headers: true`) строго валидирует заголовки `PROXY v1` и `PROXY v2` для per-IP rate limiting за `nginx stream{}`. При отсутствии порта клиент резолвит DNS SRV `_minecraft._tcp.<host>` в режиме fail-closed (отклоняя loopback, приватные и CGNAT-цели без `allow_private_targets`) с откатом к порту `25565`.

---

## 5. Мультиплексор, 3-уровневый QoS, отказоустойчивость и безопасность

### 5.1 Строгий 3-уровневый планировщик (`schedQueue`)
Лимит на линк: `maxQueuedFrames = 2 048` (`maxQueuedLane0Frames = 1 024`, `maxQueuedLane1Frames = 1 024`; для пассивных non-fatal ответов применяется запас `nonFatalQueueHeadroom = 64`):
- **Lane 0 (Control):** `STREAM_ACK`, `OPEN_STREAM`, `RESUME_STREAM`, `CLOSE_STREAM`, `PING`, `PONG`, `UDP_CLOSE` и принудительные ретрансмиссии `< 512 Б`. Резервирует **`128`** слотов (`lane0ReservedSlots = 128`) и учитывается отдельно в `controlRingBytes` с выделенным бюджетом `max(4 MiB, maxMemoryBytes / 4)` (лимит на пользователя `max(1 MiB, maxMemoryBytes / 8)`), исключая голодание управляющих сигналов при насыщении bulk-трафиком.
- **Lane 1 (Realtime):** Короткий TCP `STREAM_DATA` (`< 512 Б`, `lane1TCP` до `768` = `limitL1 - maxQueuedUDPFrames`) и квотированный `UDP_DATA` (`lane1UDP` до `maxQueuedUDPFrames = 256`, квота UDP `max(maxBatchBytes/2, 1500)` на батч, `maxUDPFramesPerFairBatch = 8` при наличии короткого TCP). При `killLink` невыгруженные UDP-фреймы спасаются (salvage) на живой линк.
- **Lane 2 (Bulk):** Объёмный TCP `STREAM_DATA` (`>= 512 Б`, ограничен `1 536` слотами за счёт `lane01ReservedSlots = 512`).

### 5.2 Адаптация под `AsyncStorage`
При `caps.AsyncStorage == true`:
- Ранний шейпинг потоков отключается.
- Коалесцинг `STREAM_ACK` объединяет подтверждения каждые **`256 KiB`** или **`250 мс`**.
- Минимальный таймаут зависания повышается до `defaultAsyncMinStallTimeout = 15 с`, а дедлайн рукопожатия — до `AsyncStorageHandshakeTTL = 30 с`.

### 5.3 Watchdog, Drainer, Tombstones и SSRF
- **Watchdog:** Различает штатный backpressure TCP/H2 (медленные каналы или паузы чтения получателя) и мёртвые/замороженные соединения за счёт активного пробирования через HTTP/2 `PING` (`carrier.Pinger`, таймаут `1.2–2 с` — нижняя граница `1 200 мс` из `adaptiveBlackholeProbeTimeout` и верхний предел `2 с` в `probeTxLink`; при явной настройке `FrozenSocketSilence` допускаются меньшие значения вплоть до `200 мс`) в дополнение к E2E `FramePing`. На линке с поддержкой `Pinger` успешный HTTP/2 `PING` ACK продлевает активные TX-окна (`firstUnackedWriteNs` и `writeInFlightSinceNs`), тогда как таймаут или ошибка `PING` немедленно завершает линк (`killLink`) и бесшовно мигрирует потоки через `RESUME_STREAM` (восстановление `< 5 с` при 16-KiB заморозке). Лимит продлений (`maxTxH2PingDeferrals = 12` подряд без E2E RX-прогресса) применяется строго на ветке `unackedWrite` при отсутствии заблокированной записи (`isWriteInFlight == false && writeInFlightSinceNs == 0`), чтобы мёртвый бэкенд за живым edge-прокси всё равно выявлялся; на пути активного `writeInFlightSinceNs` (`asymmetricSendStallTimeout = 5 с`, `isWriteInFlight == true`) или пока `writeInFlightSinceNs != 0`, успешные `PING` ACK продолжают продлевать окно ожидания, а общая длительность записи ограничена `linkWriteTimeout` (`30 с`). Свежие кадры `STREAM_ACK`/`FramePong` всегда сбрасывают `firstUnackedWriteNs`. Защита от ложного закрытия при длительной паузе чтения приложения гарантируется на носителях с поддержкой `carrier.Pinger` (все продакшн-режимы HTTP/2); для абстрактных/тестовых носителей без `carrier.Pinger` полная остановка чтения сокета `> 2.5 с` неотличима от замороженного TCP-соединения и штатно вызывает бесшовную миграцию потока без потери данных. В асимметричном `packet-up` (`upSameAsDn == false`) метод `Pinger.Ping` параллельно проверяет и `upConn`, и `dnConn` (а `packetUpPostTimeout = 6 с` с `forceCloseConn` независимо выявляет мёртвый uplink за `< 10 с`). Замолчавшие после миграции линки помечаются `suspectFrozen` и оперативно проверяются.
- **Drainer:** Проактивно ротирует линки с джиттером (с типичным оверхедом ~2–3% ретрансмитов на незавершённых чанках при дренировании) и при достижении **`3/4 × 2^23`** записей на клиенте для `AES-128-GCM` (soft-drain на `2^23 - 32`, серверный `CloseNotify` на `7/8 × 2^23`); сворачивает простаивающий пул в 0-линковый standby по `idle_pool_timeout`.
- **Fail-Fast постоянных ошибок и распространение `SessionClose`:** `Session.Start()` немедленно завершается на неповторяемых ошибках носителя (`carrier.ErrPermanent`, напр. несовпадение `tls_cert_sha256`, и `carrier.ErrAuthRejected`, напр. отказ HTTP `404`). Серверный `KickUser` / `DELETE /api/v1/users/{name}` отправляет `EnvelopeFlagSessionClose`, мгновенно закрывая клиентскую `mux.Session` и локальные проксируемые TCP-сокеты.
- **Надгробия закрытых сессий/UDP-потоков (`closedSessions` / `closedUDPFlows`), динамическое квотирование и лимит потоков:** `closedSessions` блокирует повторное прикрепление запоздалых линков после `Session.Close`, срабатывания `reaper` или `KickUser` с FIFO-обновлением при дублировании; `closedUDPFlows` (TTL `30 с`, лимит `4096`) не допускает воскрешения закрытых UDP-потоков запоздалыми пакетами. Серверное распределение буферов динамически масштабируется через `perUserRingLimit()`, а одновременные FullCone UDP-потоки жёстко ограничены лимитом **`MaxUDPFlowsPerSession = 128`** на сессию для защиты от исчерпания сокетов и памяти.
- **Pre-KEM квотирование сессий (`SetUserQuotaChecker`):** Проверяет лимит активных сессий пользователя до декапсуляции ML-KEM-1024, защищая CPU от перегрузки.
- **Singleflight инициализация сессии:** В `xwallclient` сериализует холодный запуск с таймаутами по типу транспорта: `15 с` для `h2` / `xmine` и `45 с` для `xdrop`.
- **Безусловный запрет IPv4-mapped IPv6 и SSRF-защита (`allow_private_targets: false`):** Адреса IPv4-mapped IPv6 (`::ffff:0:0:0/96`, с безусловной проверкой `Is4In6()` до вызова `Unmap()`) **безусловно отклоняются** на всех локальных входных интерфейсах (`SOCKS5 TCP`, `SOCKS5 UDP` и `HTTP CONNECT`), в wire-кодеке адресов и в серверных исходящих резолверах — независимо от значения `allow_private_targets`. При `allow_private_targets: false` дополнительно блокируются loopback, RFC1918, link-local/metadata (`168.63.129.16/32`), CGNAT, benchmark, `0.0.0.0/8`, `240.0.0.0/4`, хосты `decoy_url` и расширенные неглобальные IPv6-префиксы для TCP и UDP (а также для пользовательских диалеров через `wrapSafeCustomDial`).

### 5.4 Иерархия блокировок
Строгий порядок (инверсия запрещена):
`ServerRegistry.mu -> Session.mu -> Stream.mu -> schedQueue.mu`
Листовые мьютексы: `Session.retxMu`, `linkConn.rttMu`, `UDPFlow.rxMu`.

### 5.5 Share URI, строгость конфигов, CLI и Control API
- **Канонический `xwall://` URI (`config.ParseURI` / `xwallclient.ValidateURI`):** поддерживает режимы HTTP/2 (`stream`, `split`, `packet-up`) и `XMINE` (`xwall://<psk>@<host>:<port>?mode=xmine&pbk=<b64url>[&mc_ver=777&mc_host=<host>&mc_user=<name>&ul_mbps=<n>&pool=1&idle=120s&cipher=aes-256-gcm]#<name>`). Литеральные IPv6-адреса в authority обязаны быть в квадратных скобках (`[ipv6]:port`); неэкранированный IPv6, символы Unicode Bidi/zero-width (`unicode.Cf`) и управляющие символы в `#fragment` (`> 128` рун или C0/C1/DEL) отклоняются с `ErrInvalidURI`.
- **Строгий JSON и гигиена логов:** `LoadServerConfig` и `LoadClientConfig` (включая блок `xmine`) применяют `DisallowUnknownFields`, отклоняют хвостовые JSON-токены и символы `unicode.Cf`, проверяют энтропию ключей/API-токена и скрывают секретные `Path`/`Prefix` из лога запуска.
- **CLI-утилиты:** `xwall check -c <config.json> [-type auto|server|client]` проверяет конфиги без открытия сокетов; `xwall ctl -c <server.json> <status|users|useradd <name> [-psk <base64url>]|userdel <name>|kick <name>>` читает `api_listen`/`api_token` из `server.json` и управляет loopback Control API с явно отключёнными HTTP-редиректами (`CheckRedirect` возвращает `http.ErrUseLastResponse`) для защиты Bearer-токена от утечки.
- **Эфемерные изменения Control API:** `POST /api/v1/users` (с отклонением case-insensitive дубликатов JSON-ключей) и `DELETE /api/v1/users/{name}` применяются мгновенно в памяти и явно возвращают `"persistent": false`, напоминая оператору обновить `server.json` (или выполнить `SIGHUP`) для сохранения после перезапуска.
