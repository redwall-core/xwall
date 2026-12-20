# xwall v2.1.1

[English](README.md) | [Русский](README.ru.md)

**xwall** — высокопроизводительный **TCP-only** транспортный и мультиплексирующий VPN-движок для сетей с жёсткой цензурой (ТСПУ / DPI), спроектированный с фокусом на **сверхнизкую задержку** (мессенджеры, веб-сёрфинг и интерактивные приложения), **бесшовную миграцию потоков без потерь** и **постквантовое сквозное шифрование**.

![xwall v2.1.1 — Пропускная способность режимов транспорта](docs/assets/bench-transports.svg)

---

## Архитектура

`xwall v2.1.1` построен на модульном 3-слойном стеке:

```text
+-----------------------------------------------------------------------------+
|  Вход (Клиент: SOCKS5 TCP+UDP + HTTP CONNECT) / Выход (Сервер: SSRF-защита) |
+-----------------------------------------------------------------------------+
|  Слой 3: Отказоустойчивый мультиплексор (internal/mux)                      |
|    - 3-уровневый QoS: Lane 0 Control | Lane 1 Realtime | Lane 2 Bulk       |
|    - Миграция потоков с 0% потерь (кольца 16 KiB -> 4 MiB, max_memory_mb)  |
|    - FullCone UDP-over-TCP + проактивная ротация линков с джиттером         |
+-----------------------------------------------------------------------------+
|  Слой 2: E2E постквантовое рукопожатие и Envelope (internal/crypto)         |
|    - X25519 (static + ephemeral) + ML-KEM-1024 + 256-bit PSK (HKDF-SHA384) |
|    - Zero-Alloc AEAD Envelope (AES-256-GCM по умолчанию, ChaCha20, AES-128)|
|    - Предаутентификация (Cookie: _sid в H2 / O(1) RSA-1024 HMAC в XMINE)   |
+-----------------------------------------------------------------------------+
|  Слой 1: Подключаемые транспорты-носители (internal/carrier)                |
|    - HTTP/2 поверх uTLS TLS 1.3 (Chrome 155 chromeH2Conn: stream/split/pkt)|
|    - XMINE — TCP-маскировка под Minecraft Java Edition Online Mode (:25565)|
|    - XDrop — асинхронное облачное хранилище (S3 SigV4 / Google Drive v3)    |
+-----------------------------------------------------------------------------+
```

### Таблица выбора режима транспорта

| Режим | Носитель | Для чего лучше всего подходит | CDN / буферизующий WAF | Сети с белыми списками / только облака | Бюджет TCP-сокетов клиента (по умолчанию) |
|---|---|---|---|---|---|
| **`stream`** (по умолчанию) | Полнодуплексный HTTP/2 `POST` (`application/grpc`, Chrome 155 `chromeH2Conn`) | Прямой VPS за Nginx (`grpc_pass`) или встроенный TLS | **Да на Cloudflare** при `gRPC: ON` (нужен небуферизованный full-duplex H2) | Нет | `pool_size=2 × h2_streams=1` = **2 TCP** (пик 3 при ротации) |
| **`split`** | HTTP/2 `GET` downlink + потоковый `POST` uplink (`chromeH2Conn`) | Небуферизующие прокси, раздельные серверы (`dl`) | **Нет на Cloudflare** (блокируется буферизацией POST; требует `proxy_request_buffering off`) | Нет | **2–4 TCP** (поддержка раздельного `dl`) |
| **`packet-up`** | HTTP/2 `GET` downlink + конечные `POST`-чанки (`chromeH2Conn`) | **Cloudflare CDN**, буферизующие WAF, строгие прокси | **Да** (работает за любым буферизующим CDN/WAF без `gRPC`) | Нет | **2 TCP** (конечные POST `256 KiB`, ответ `204 No Content`) |
| **`xmine`** | Прямой TCP `:25565`, маскировка под Minecraft Java Online Mode (`AES-128-CTR`) | Прямой VPS без домена, Nginx и TLS; встроенный SLP-декой или `fallback_addr` на реальный Minecraft; опц. `max_upload_mbps` | Нет (прямой TCP `:25565`) | Нет (не для жёстких облачных белых списков) | `pool_size=1` = **1 TCP** |
| **`xdrop` (`s3`)** | S3-совместимое объектное хранилище (SigV4 поверх uTLS, `0 LIST` на data plane) | Сети, где доступны только облачные S3-эндпоинты | Неприменимо (S3 API) | **Да** (Yandex Cloud, VK Cloud, AWS, R2 и др.) | `pool_size=1` (обычный HTTPS к S3) |
| **`xdrop` (`gdrive`)** | Google Drive API v3 (OAuth2 поверх uTLS, использует `files.list`) | Низкоскоростной / аварийный whitelist fallback при доступных API Google | Неприменимо (Drive API) | **Да** (выше задержка, чем у S3) | `pool_size=1` (обычный HTTPS к Drive) |

---

## Быстрый старт

### 1. Сборка (требуется Go 1.27.5+)

```bash
git clone https://github.com/redwall-core/xwall.git
cd xwall
make build
# Бинарник: bin/xwall (или bin/xwall.exe на Windows)
```

### 2. Генерация ключей, токенов и проверка конфигов

```bash
./bin/xwall keygen                         # Генерирует X25519 private_key, server_pub_key и 256-битный PSK
./bin/xwall gentoken                       # Генерирует 43-символьный base64url api_token для Control API
./bin/xwall adduser alice                  # Генерирует JSON-запись пользователя и шаблоны URI H2 + XMINE (-transport=all|h2|xmine)
./bin/xwall adduser -transport=xmine bob   # Генерирует JSON-запись пользователя XMINE и шаблон mode=xmine
./bin/xwall check -c server.json           # Офлайн-проверка серверного или клиентского JSON-конфига (-type auto|server|client)
```

### 3. Запуск сервера за Nginx (`h2c` через Unix-сокет)

1. Скопируйте [examples/server.example.json](examples/server.example.json) в `/etc/xwall/server.json` и укажите `private_key`, `users`, `path` и `api_token`.
2. Настройте Nginx по шаблону [examples/nginx-stream.example.conf](examples/nginx-stream.example.conf) (`proxy_protocol` SNI-роутер + TLS 1.3 `X25519MLKEM768` + `grpc_pass` для `stream` и `proxy_pass` для `split`/`packet-up`) и разместите реальный статический сайт в `/var/www/decoy`.
3. Проверьте конфиг через `./bin/xwall check -c /etc/xwall/server.json` и установите systemd-юнит [examples/xwall.service](examples/xwall.service):

```bash
sudo systemctl enable --now xwall
```

### 4. Развёртывание `XMINE` (прямой TCP `:25565`, без домена, Nginx и TLS)

1. Скопируйте [examples/server-xmine.example.json](examples/server-xmine.example.json) в `/etc/xwall/server.json`, заполните `private_key` и `users` (через `xwall keygen` / `xwall adduser -transport=xmine`), при желании задайте `xmine.fallback_addr` на локальный Minecraft-сервер или `xmine.max_upload_mbps`.
2. Проверьте и запустите:

```bash
./bin/xwall check -c /etc/xwall/server.json
./bin/xwall server -c /etc/xwall/server.json
```

3. На клиенте используйте [examples/client-xmine.example.json](examples/client-xmine.example.json) или ссылку `xwall://...?mode=xmine`, а управление сервером выполняйте через `xwall ctl`:

```bash
./bin/xwall ctl -c /etc/xwall/server.json status
```

### 5. Работа за Cloudflare CDN (`packet-up`)

На сервере остаётся стандартный `transport: "h2c"` за Nginx (`packet-up` не требует отключения буферизации запросов на CDN). На клиенте:

```json
{
  "socks5_listen": "127.0.0.1:10808",
  "server_addr": "edge.example.com:443",
  "server_pub_key": "<server_pub_key>",
  "psk": "<user_psk>",
  "sni": "edge.example.com",
  "path": "/cdn/replace-with-random-path",
  "split_path": "/cdn/replace-with-random-post",
  "h2_mode": "packet-up",
  "max_each_post_bytes": 262144,
  "packet_up_concurrency": 2,
  "h2_streams": 1,
  "pool_size": 2
}
```

### 6. Развёртывание `XDrop` через S3 (раздельные IAM-ключи + Lifecycle Rule)

1. Создайте приватный S3-бакет и включите **Lifecycle Rule** на автоматическое удаление объектов в префиксе (например, `sync/`) через **1 день** (второй эшелон защиты от накопления мусора).
2. Создайте **два раздельных IAM-ключа**:
   - **Ключ сервера:** `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject`, `s3:ListBucket` в `sync/*`.
   - **Ключ клиента (минимальные права):** используйте [examples/xdrop-s3-iam-policy.example.json](examples/xdrop-s3-iam-policy.example.json) — только `PutObject` в `k/<tag>*` + `u/<tag>/*/c2s/*` и `GetObject` в `u/<tag>/*/s2c/*` (**без `s3:ListBucket`**, **без `s3:DeleteObject`**).
3. Запустите сервер с [examples/xdrop-server.example.json](examples/xdrop-server.example.json) и клиент с [examples/xdrop-client.example.json](examples/xdrop-client.example.json).

### 7. Запуск клиента (JSON-конфиг или `xwall://` URI)

```bash
./bin/xwall client -c client.json
# Или напрямую по ссылке-подписке (H2 или XMINE):
./bin/xwall client -u "xwall://<psk>@edge.example.com:443?pbk=<pub>&path=/api/secret&mode=packet-up#Edge-01"
./bin/xwall client -u "xwall://<psk>@play.example.com:25565?mode=xmine&pbk=<pub>&mc_host=play.example.com#SMP-01"
```

Для десктопных прокси-клиентов с поддержкой TUN используйте сопутствующий форк **xwall-meta**.

---

## Справочник конфигурации

### `server.json`

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `listen` | `string` | обязат. (`h2c`/`tls`/`xmine`) | `"unix:/dev/shm/xwall.sock"` или `"host:port"` (напр. `"0.0.0.0:25565"` для `xmine`). Не используется при `transport: "xdrop"`. |
| `transport` | `string` | `"h2c"` | `"h2c"` (за reverse proxy), `"tls"` (встроенный TLS 1.3 + H2), `"xmine"` (Minecraft Java TCP) или `"xdrop"`. |
| `path` | `string` | обязат. (`h2c`/`tls`) | Секретный путь HTTP/2 (`2..128` симв., начинается с `/`, без `//` и `..`). |
| `split_path` | `string` | `""` | Опциональный отдельный путь для POST uplink в режимах `split` и `packet-up`. |
| `tls_cert`, `tls_key` | `string` | `""` | Пути к PEM-сертификату и ключу (обязательны при `transport: "tls"`). |
| `decoy_root`, `decoy_url` | `string` | `""` | Каталог статического decoy-сайта (изолирован через `os.OpenRoot` от symlink/junction escape) или URL апстрима с лимитами SSRF/таймаутов/размера тела (взаимоисключающие). |
| `private_key` | `string` | обязат. | 32-байтный статический X25519-ключ сервера (raw base64url). |
| `psk` | `string` | `""` | 32-байтный PSK для однопользовательского режима (`"default"`). Взаимоисключающее с `users`; оба поля можно опустить при заданном `api_listen`. |
| `users` | `[]object` | `[]` | Список именованных пользователей `[{"name": "...", "psk": "..."}]` (до `10 000`). Взаимоисключающее с `psk`; оба поля можно опустить при заданном `api_listen`. |
| `stats_listen` | `string` | `""` | Loopback-адрес (напр. `"127.0.0.1:9090"`) для `GET /stats`. |
| `api_listen`, `api_token` | `string` | `""` | Loopback-адрес Control API (`/api/v1/*`) и Bearer-токен (`32..256` ASCII). |
| `allow_private_targets` | `bool` | `false` | Разрешить исходящие соединения в приватные/loopback сети. В продакшене всегда `false`. |
| `split_h1_early_response` | `bool` | `false` | Ранний HTTP 200 на HTTP/1.1 split POST. За Nginx `proxy_pass` оставлять `false`. |
| `trust_proxy_headers` | `bool` | `false` | Доверять `X-Real-IP` на TCP-листенере (`unix:` доверяет всегда) и `PROXY v1/v2` пирам в `xmine`. |
| `session_idle_timeout_sec` | `int` | `300` | Таймаут удаления неактивной сессии в секундах (`<= 2592000`). |
| `max_memory_mb` | `*int` | `256` | Глобальный бюджет кольцевых буферов сервера в МиБ (`0` — без лимита; `<= 1048576`). |
| `xdrop` | `object` | `null` | Обязателен при `transport: "xdrop"`. |
| `xmine` | `object` | `null` | Опциональный блок настроек при `transport: "xmine"` (см. таблицу ниже). |

### `client.json`

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `socks5_listen` | `string` | `"127.0.0.1:10808"` | Локальный прокси SOCKS5 (TCP + UDP ASSOCIATE) и HTTP CONNECT. |
| `allow_insecure_bind` | `bool` | `false` | Разрешить бинд `socks5_listen` на не-loopback интерфейс без авторизации. |
| `transport` | `string` | `"h2"` | `"h2"`, `"xmine"` или `"xdrop"`. |
| `server_addr` | `string` | обязат. (`h2`/`xmine`) | Основной адрес сервера `host:port` (или `host` в `xmine` с DNS SRV `_minecraft._tcp` → `:25565`). |
| `downlink_addr` | `string` | `""` | Опциональный отдельный адрес для downlink (`split` / `packet-up`). |
| `downlink_sni` | `string` | `""` | Опциональный SNI для `downlink_addr`. |
| `server_pub_key`, `psk` | `string` | обязат. | Публичный X25519-ключ сервера и 32-байтный PSK (raw base64url). |
| `sni` | `string` | из `server_addr` | TLS ClientHello SNI (обязателен, если `server_addr` — IP-адрес в `h2`). |
| `path`, `split_path` | `string` | обязат. (`h2`) / `""` | Секретный путь HTTP/2 и опциональный путь POST uplink. |
| `h2_mode` | `string` | `"stream"` | `"stream"`, `"split"` или `"packet-up"`. |
| `max_each_post_bytes` | `int` | `262144` | Макс. размер одного POST-чанка в `packet-up` (`65536..4194304`). |
| `packet_up_concurrency` | `int` | `2` | Число одновременных POST-запросов на линк в `packet-up` (`1..4`). |
| `fingerprint` | `string` | `"chrome"` | uTLS-профиль: `"chrome"` (`HelloChrome_155`), `"firefox"`, `"safari"` или `"randomized"`. |
| `h2_streams` | `int` | `1` | Число HTTP/2-потоков на одно TLS-соединение (`1..4`). |
| `cipher` | `string` | `"aes-256-gcm"` | AEAD-шифр: `"aes-256-gcm"`, `"chacha20-poly1305"` или `"aes-128-gcm"`. |
| `pool_size` | `int` | `2` (`1` для `xmine`/`xdrop`) | Число логических линков в пуле на направление (`1..16`). |
| `bind_addr` | `string` | `""` | Локальный IP для исходящих сокетов. |
| `tls_cert_sha256` | `string` | `""` | Опциональный 64-hex SHA-256 пин сертификата или SPKI для `server_addr` (`h2`). |
| `downlink_tls_cert_sha256` | `string` | `""` | Опциональный SHA-256 пин для `downlink_addr` (наследует `tls_cert_sha256`). |
| `idle_pool_timeout` | `string` | `"120s"` (`h2`/`xmine`) / `xdrop.sleep_after_sec` | Таймаут сворачивания пула в простое (`"0s"` отключает). |
| `xdrop` | `object` | `null` | Обязателен при `transport: "xdrop"`. |
| `xmine` | `object` | `null` | Опциональный блок настроек при `transport: "xmine"`. |

### Блок `xmine` (`server.json` и `client.json`)

| Поле | Где | Тип | По умолчанию | Описание |
|---|---|---|---|---|
| `protocol_version` | Сервер и клиент | `int` | `777` (`26.3`) | Версия протокола Minecraft Java (`>= 766`; проверено против vanilla `1.21.11` / `774`). |
| `version_name` | Сервер | `string` | `"26.3"` | Строка версии в ответе Server List Ping. |
| `motd` | Сервер | `string` | `"A Minecraft Server"` | Описание сервера в SLP (обычная строка или JSON chat component). |
| `max_players` | Сервер | `*int` | `20` | Максимальное число игроков в SLP (явный `0` сохраняется). |
| `fake_online_players` | Сервер | `bool` | `false` | Имитировать плавный онлайн с валидными UUIDv4 в `sample` вместо честного `0`. |
| `enforces_secure_chat` | Сервер | `*bool` | `true` | Поле `enforcesSecureChat` в SLP (как у ванильного Online Mode сервера). |
| `favicon_path` | Сервер | `string` | `""` | Опциональный путь к PNG-иконке `64×64` (`<= 128 KiB`). |
| `kick_message` | Сервер | `string` | unverified username | JSON-сообщение шифрованного `AES-128-CFB8` `Login Disconnect` для обычных клиентов. |
| `fallback_addr` | Сервер | `string` | `""` | Опциональный адрес реального Minecraft-сервера `host:port` для проброса SLP/Login/Play (`10 с` status / `60 с` Play idle). |
| `proxy_protocol` | Сервер | `bool` | `false` | Разбор заголовков `PROXY v1/v2` для per-IP rate limiting за `nginx stream{}` (требует доверенных пиров / `trust_proxy_headers: true`). |
| `server_address` | Клиент | `string` | из `server_addr` | Имя хоста, передаваемое в пакете Minecraft `Handshake`. |
| `username` | Клиент | `string` | детермин. | Опциональный ник игрока (`3..16` `[A-Za-z0-9_]`); если не задан, генерируется правдоподобный детерминированный ник. |
| `max_upload_mbps` | Сервер и клиент | `float64` | `0` | Опциональный лимит аплоада (`0` — без лимита, либо `0.5..1000`). Ограничивает клиентский `SendBatch` и серверный per-session Lane-2 bulk TCP, не затрагивая Lane-0 control и Lane-1 UDP/интерактивный TCP. |

### Блок `xdrop` (`server.json` и `client.json`)

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `backend` | `string` | `"s3"` | `"s3"` (AWS SigV4) или `"gdrive"` (Google Drive API v3). |
| `endpoint`, `region`, `bucket` | `string` | обязат. (`s3`) | HTTPS URL S3-эндпоинта, регион подписи и имя бакета. |
| `access_key`, `secret_key`, `session_token` | `string` | обязат. (`s3`) | Ключи доступа S3 (и опциональный STS-токен). |
| `path_style` | `bool` | `false` | Формат URL `https://endpoint/bucket/key` вместо virtual-hosted. |
| `folder_id`, `client_id`, `client_secret`, `refresh_token` | `string` | обязат. (`gdrive`) | ID папки Google Drive и учётные данные OAuth2. |
| `token_url`, `api_base_url` | `string` | по умолчанию Google | Опциональные HTTPS-переопределения эндпоинтов `gdrive`. |
| `prefix` | `string` | `"xdrop"` | Префикс ключей объектов в хранилище: только `[A-Za-z0-9._/-]` (без `..`, `//`, пробелов и управляющих символов). |
| `fronting_addr`, `fronting_port` | `string` / `int` | `""` / `0` | Адрес/порт для domain fronting (`0..65535`). |
| `fingerprint` | `string` | `"chrome"` | uTLS-профиль (`chrome`, `firefox`, `safari`, `randomized`). |
| `tls_cert_sha256` | `string` | `""` | 64-hex SHA-256 пин для S3 или Drive API. |
| `token_tls_cert_sha256` | `string` | `""` | 64-hex SHA-256 пин для OAuth2 `token_url` (только `gdrive`). |
| `bind_addr` | `string` | `""` | Локальный IP для исходящих подключений. |
| `preset` | `string` | `"balanced"` | Пресет таймингов: `"eco"` (`1 MiB` / `15s`), `"balanced"` (`512 KiB` / `10s`), `"fast"` (`256 KiB` / `5s`). |
| `segment_bytes` | `int` | пресет | Макс. размер объекта-сегмента (`65536..4194304`). |
| `send_interval_ms`, `active_poll_ms`, `wake_max_poll_ms`, `sleep_poll_ms`, `sleep_after_sec` | `int` | пресет | Тонкая настройка 3-фазного поллинга. |
| `concurrency` | `int` | пресет (`1..4`) | Параллельные воркеры предвыборки сегментов. |
| `missing_segment_timeout_ms`, `session_ttl_sec` | `int` | `30000` / `120` | Таймаут пропуска сегмента и TTL неактивного линка на сервере. |
| `discovery_mode` | `string` | `"auto"` | `"auto"` (`GET` при `<= 10` юзерах, `LIST` при `> 10`), `"get"` или `"list"`. |
| `poll_jitter_pct` | `*int` | `25` | Криптографический процентный джиттер поллинга (`0..50`%). |
| `night_hours`, `night_utc_offset`, `night_scale` | `string` / `int` | `""` / `0` / `1` | Ночное окно фазы Sleep (`"HH:MM-HH:MM"`), сдвиг UTC (`-12..+14`), множитель (`1..6`). |
| `max_rate_mbps` | `int` | `0` | Ограничение скорости исходящих `PUT` в Мбит/с (`0..1000`, `0` — без лимита). |

### Каноничный формат `xwall://` URI

HTTP/2 (`stream`, `split`, `packet-up`):

```text
xwall://<base64url_psk>@<host>:<port>?pbk=<base64url_pub>&path=<secret_path>[&split_path=<path>][&sni=<domain>][&mode=stream|split|packet-up][&fp=chrome|firefox|safari|randomized][&pool=2][&idle=120s][&h2_streams=1][&dl=<host:port>][&dl_sni=<domain>][&pcs=<64hex>][&dl_pcs=<64hex>][&cipher=aes-256-gcm]#<NodeName>
```

`XMINE` (`mode=xmine`):

```text
xwall://<base64url_psk>@<host>:<port>?mode=xmine&pbk=<base64url_pub>[&mc_ver=777][&mc_host=<domain>][&mc_user=<name>][&ul_mbps=<n>][&pool=1][&idle=120s][&cipher=aes-256-gcm]#<NodeName>
```

Литеральные IPv6-адреса обязаны быть в квадратных скобках (`[2001:db8::1]:443`). Приложения на базе `pkg/xwallclient` могут заранее проверять URI через `xwallclient.ValidateURI(uri)`.

### CLI-утилиты и Control API (только loopback)

- **`xwall check -c <config.json> [-type auto|server|client]`**: офлайн-проверка синтаксиса, энтропии ключей и строгой JSON-схемы (`DisallowUnknownFields`, проверка конфликтующих транспортных полей и запрет Unicode Bidi/`Cf`).
- **`xwall ctl -c <server.json> <status|users|useradd <name> [-psk <base64url>]|userdel <name>|kick <name>>`**: консольный клиент loopback Control API (читает `api_listen` и `api_token` напрямую из `server.json`, с отключёнными авто-редиректами HTTP через `http.ErrUseLastResponse`).
- **`GET /stats`** (на `stats_listen`): JSON со счётчиками активных сессий, потоков, UDP-потоков, памяти кольцевых буферов, трафика по пользователям и `total_retx_bytes`.
- **Аутентифицированный Control API** (на `api_listen`, требует `Authorization: Bearer <api_token>` и loopback `Host`):
  - `GET /api/v1/health` — проверка работоспособности.
  - `GET /api/v1/stats` — полные метрики.
  - `POST /api/v1/stats/reset` — сброс счётчиков глобально или для `{"user": "alice"}`.
  - `GET /api/v1/users` — возвращает массив `{"users": [...]}` из объектов `UserStatsSnapshot` (`name`, `bytes_in`, `bytes_out`, `active_sessions` и др., без раскрытия PSK).
  - `POST /api/v1/users` — горячее добавление пользователя `{"name": "bob", "psk": "..."}` (возвращает `"persistent": false` — изменение только в памяти до записи в `server.json`).
  - `DELETE /api/v1/users/{name}` — горячее удаление пользователя и отключение его сессий (возвращает `"persistent": false`).
  - `POST /api/v1/users/{name}/kick` — немедленный разрыв всех активных сессий `{name}`.
- **Горячая перезагрузка (`SIGHUP` на Unix):** обновляет `users[]` и TLS-сертификаты без разрыва активных сессий других пользователей.

---

## Модель угроз и инженерные компромиссы

- **Только TCP-транспорт, пределы QoS и лимиты UDP:** Прикладной UDP передаётся внутри TCP (FullCone UDP-over-TCP с жёстким лимитом `MaxUDPFlowsPerSession = 128` одновременных UDP-потоков на сессию). Это полностью исключает блокировку и троттлинг UDP со стороны ТСПУ/DPI, но при сильных потерях пакетов или 100% насыщении физического канала трафик наследует congestion control и head-of-line blocking TCP; проактивная ротация линков под плотным bulk-трафиком даёт типичный оверхед ~2–3% ретрансмитов.
- **Безусловный запрет IPv4-mapped IPv6:** Адреса IPv4-mapped IPv6 (`::ffff:0:0:0/96`) безусловно отклоняются на всех входных интерфейсах (`SOCKS5 TCP` `REP=0x08`, `SOCKS5 UDP` и `HTTP CONNECT` `400 Bad Request`) и на уровне wire/outbound независимо от настройки `allow_private_targets`.
- **Тёплый пул вместо TLS 1.3 0-RTT:** Вместо уязвимого к replay-атакам TLS 1.3 0-RTT используется компактный тёплый пул (`pool_size=2` для H2, `pool_size=1` для XMINE) с TLS PSK resumption, обеспечивающий открытие новых потоков за 1 RTT (`50.6 мс` при 50 мс RTT против `112.1 мс` на холодном старте). Постоянные ошибки (`tls_cert_sha256` pin mismatch, отказ `404`, отказ пролога `XMINE`) завершаются fail-fast в `Session.Start()`.
- **Wire-паритет HTTP/2 с Chrome 155 (`chromeH2Conn`) и CDN-посредники:** Клиентский c2s-трафик HTTP/2 формируется собственным фреймером `chromeH2Conn` поверх `uTLS HelloChrome_155` (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`), воспроизводя 4 начальных `SETTINGS` Chrome 155, окно соединения `15 MiB`, частоту `WINDOW_UPDATE` на половине окна и burst-батчинг точных записей TLS 1.3 по `16 401 Б` без split-tail хвостов (прогретые пакеты `packet-up` достигают `91.8–103.0 MiB/s`). TLS-терминирующий CDN или reverse proxy (например, Cloudflare в режиме `packet-up`) по-прежнему видит HTTP/2-пути, тайминги запросов и метаданные `Cookie: _sid`, но все прикладные данные и целевые адреса остаются E2E-зашифрованными внутри `Envelope`.
- **Границы маскировки `XMINE`:** `XMINE` маскирует прямой TCP-трафик `:25565` под ванильный сервер Minecraft Java Edition Online Mode (включая Legacy Ping, SLP с точным порядком ключей, `0 B/op` `O(1)` RSA-1024-неотличимый шлюз и константный путь 2× RSA + Mojang `AES-128-CFB8`), достигая медианы `149.4 MiB/s` (пик `160.9 MiB/s`) на одном TCP-линке loopback. Связка с `fallback_addr` на реальный Minecraft-сервер обеспечивает полную неотличимость при активном зондировании, а `max_upload_mbps` сглаживает длительные bulk-загрузки (только Lane-2) для соответствия профилю игрового порта. Как и любой прямой TCP-транспорт к VPS, `XMINE` не обходит жёсткие сети с белыми списками только облачных провайдеров (для них предназначен `XDrop`).
- **Активное зондирование и Decoy:** В режимах HTTP/2 любые запросы без валидного `_sid`, с неверным путём, истёкшей меткой времени, незавершённым `POST` или повтором получают единообразный `404` / decoy-ответ без body-length и timing-оракулов до выдачи `HTTP 200 OK`. Всегда размещайте реалистичный статический сайт в `decoy_root` (изолирован через `os.OpenRoot`, либо Nginx с `proxy_intercept_errors on`, `grpc_intercept_errors on`, `msie_padding off` и `@decoy_404`).
- **Криптографические оговорки:** Шифрование данных и PQ-обмен ключами соответствуют уровню CNSA 2.0 (`ML-KEM-1024`, 256-битный `PSK`, `HKDF-SHA384`, `AES-256-GCM`) в гибриде с `X25519`. Статическая аутентификация сервера опирается на `X25519 + PSK` (без PQ-подписей). Компрометация приватного ключа сервера `S_priv` позволяет пассивному наблюдателю коррелировать 4-байтный маскированный `UserID` (H2) или 8-байтный маскированный `UID` (XMINE) между рукопожатиями.
- **Эксплуатационная безопасность XDrop:** Всегда используйте раздельные IAM-ключи с минимальными правами для клиентов (без `ListBucket` и `DeleteObject`) и настраивайте 1-дневное Lifecycle Rule на бакете.

---

## Документация

- [Спецификация протокола (RU)](docs/PROTOCOL.ru.md) | [Protocol Specification (EN)](docs/PROTOCOL.md)
- [Бенчмарки и графики (RU)](docs/BENCHMARKS.ru.md) | [Benchmarks & Charts (EN)](docs/BENCHMARKS.md)
- [История изменений](CHANGELOG.md) · [Политика безопасности](SECURITY.md) · [Участие в разработке](CONTRIBUTING.md)

## Лицензия

См. [LICENSE](LICENSE).
