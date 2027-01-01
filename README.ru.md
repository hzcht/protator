# Protator

[![CI](https://github.com/hzcht/protator/actions/workflows/ci.yml/badge.svg)](https://github.com/hzcht/protator/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/hzcht/protator)](https://github.com/hzcht/protator/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/hzcht/protator)](go.mod)
[![License](https://img.shields.io/github/license/hzcht/protator)](LICENSE)
[![Docker image](https://img.shields.io/badge/ghcr.io-hzcht%2Fprotator-2496ED?logo=docker&logoColor=white)](https://github.com/hzcht/protator/pkgs/container/protator)
[![Security policy](https://img.shields.io/badge/security-policy-2ea44f?logo=github&logoColor=white)](SECURITY.md)
[![Go Reference](https://pkg.go.dev/badge/github.com/hzcht/protator/proxy.svg)](https://pkg.go.dev/github.com/hzcht/protator/proxy)
[![Coverage](https://img.shields.io/codecov/c/github/hzcht/protator)](https://app.codecov.io/gh/hzcht/protator)
[![Live proxies](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhzcht%2Fprotator%2Fproxies%2Fstats.json&query=%24.total&label=live%20proxies&color=brightgreen)](https://github.com/hzcht/protator/tree/proxies)

Protator обеспечивает **стабильный ротируемый прокси-канал** целиком: собирает открытые списки и подписки, проверяет каждого кандидата, непрерывно контролирует рабочий пул и выдаёт его клиентам через HTTP-, HTTPS/CONNECT- и SOCKS5-прокси.

![Панель управления Protator](docs/assets/dashboard.gif)

Основные свойства:

- Каждое соединение закрепляется за одним вышестоящим прокси до простоя.
- Заголовок `X-Sticky-Session` закрепляет прокси между соединениями.
- При ошибке `dial` запрос автоматически повторяется через другой прокси.
- Нерабочие записи вытесняются из очереди.
- Проверка кандидатов включает TCP-преддиал, проверку выходного IP, анонимности, утечек, содержимого и, при необходимости, честности TLS и GeoIP.

```mermaid
flowchart LR
    subgraph CHANNEL["Стабильный прокси-канал"]
        S["1. Сбор<br/>sites.txt, подписки,<br/>regexp, JS/статические страницы"]
        V["2. Проверка<br/>TCP-преддиал, IP/анонимность/утечки,<br/>контент, честность TLS, GeoIP"]
        C["3. Контроль<br/>слои hot/proven, ревалидация,<br/>SLO-приток, вытеснение"]
        D["4. Доступ<br/>HTTP, HTTPS/CONNECT, SOCKS5,<br/>sticky-закрепление, failover"]
        S --> V --> C --> D
    end
    C --> OPS["Админка · API · WebSocket · метрики · /health"]
    C --> EXP["Export / stable gate"]
    D --> CLIENTS["Клиенты → цель"]
```

## Быстрый старт

Скачанный релизный бинарник самодостаточен: `config.toml`, `sites.txt`, `regexp.txt` и `checkers.toml` встроены и используются, если файлов `config/*` нет рядом, поэтому он запускается из любого пустого каталога (данные создаются в `./data`). Свои файлы кладите в `./config` или передайте `-config path`.

**Установка релизного бинарника (рекомендуется, Linux/macOS):**

```bash
curl -fsSL https://raw.githubusercontent.com/hzcht/protator/master/scripts/install.sh | bash
protator -check && protator
```

Скрипт находит последний стабильный GitHub-релиз, скачивает нужный ассет и сверяет SHA-256 по `SHA256SUMS`; бинарник самодостаточен за счёт встроенных дефолтных `config.toml`, `sites.txt`, `regexp.txt`, `checkers.toml`.

**Go install** (закреплено на текущем rc до публикации v0.5.0, затем можно `@latest`):

```bash
go install github.com/hzcht/protator/cmd/protator@v0.5.0-rc.3
```

**Из исходников:**

```powershell
go run -tags with_utls ./cmd/protator -config config/config.toml
```

### Ключи запуска

| Ключ | Назначение |
|---|---|
| `-tags with_utls` | Включает поддержку VLESS Vision (`xtls-rprx-vision`). Без этого тега VLESS/REALITY собирается без Vision. |
| `-debug` | Подробные логи по сайтам, кандидатам и `dial`. То же самое даёт `scripts\start.ps1 -Debug`. |
| `-check` | Проверяет конфигурацию и обязательные файлы, не поднимая слушатели. |
| `-version` | Печатает версию в формате `X.Y.Z (commit, date[, dirty])`. Эндпоинт `/health` возвращает те же поля: `version`, `commit`, `build_date`, `dirty`. |

При успешном старте в журнале появляется строка вида:

```text
all listeners ready: http=... https=... socks5=... (queue=N)
```

### Go API

Пакет `proxy` можно импортировать отдельно от демона (пример — [`examples/validate/main.go`](examples/validate/main.go)):

```go
for _, res := range proxy.Validate(ctx, nil, []string{"http://user:pass@proxy.example:8080"}) {
	if res.Err == nil {
		fmt.Println("OK", res.Proxy.Schema, res.Proxy.Host, res.Proxy.Port)
	}
}
conn, err := proxy.DialThrough(ctx, "socks5://203.0.113.10:1080", "tcp", "example.com:443")
```

`proxy.Validate` принимает URL, `host:port` или поддерживаемые share-ссылки (`cfg == nil` — встроенные настройки по умолчанию); `proxy.DialThrough` открывает одно соединение через любой поддерживаемый тип upstream. Полный справочник — [`pkg.go.dev/github.com/hzcht/protator/proxy`](https://pkg.go.dev/github.com/hzcht/protator/proxy).

## Порты по умолчанию

| Адрес | Протокол | Назначение |
|---|---|---|
| `127.0.0.1:8888` | HTTP | Обычные HTTP-запросы и HTTPS через CONNECT. |
| `127.0.0.1:8443` | HTTPS | TLS-прокси. Если не заданы `tls_cert_file` и `tls_key_file`, при старте создаётся самоподписанный сертификат. |
| `127.0.0.1:1080` | SOCKS5 | CONNECT и UDP ASSOCIATE по RFC 1928. UDP передаётся через вышестоящий прокси с поддержкой SOCKS5. Авторизация по RFC 1929, если настроена. |
| `127.0.0.1:9090` | Панель управления | Веб-интерфейс, `/health`, `/ready`, JSON API, WebSocket `/ws`. Один порт отвечает и по HTTP, и по HTTPS. |
| `127.0.0.1:8899` | Раздача списка | Раздел `[export]`, только чтение: `GET /?count=N&format=txt\|json\|singbox\|clash\|xray\|v2rayn&schema=socks5&stable=1` |

## Приватные и платные прокси

Секция `[private]` загружает операторские прокси из `config/private.txt` (те же форматы share-ссылок/подписок, что и `collector.static_links_file`) с источником `private://<path>`. Они проверяются и ревалидируются как обычные, но никогда не попадают в export/stable/publish (класс липкий по ключу прокси: одинаковый URL в публичном и приватном списке считается приватным), сохраняются между рестартами в `data/private.lst`, не вытесняются по `max_proxies` и обходят SLO-паузу plain-притока. `mode = "fallback"` включает приватные при публичном proven ниже `min_public_proven` и возвращает публичные при `resume_public_proven`; `"priority"` пробует приватные первыми. `monthly_serve_quota` и `monthly_check_quota` (0 — без лимита) независимо ограничивают попытки обслуживания и проверки/ревалидацию приватных прокси за календарный месяц UTC, чтобы health-проверки не выедали бюджет обслуживания: исчерпание serve исключает приватные из выдачи (fallback на публичные) с алертом `private_quota`, исчерпание check ставит проверки на паузу без удаления записей и без влияния на обслуживание с алертом `private_check_quota`; использование хранится в `data/private_quota.json`. Счётчики (`private_served_total`/`public_served_total`, `private_checks_total`, `private_quota_blocked_total`, гейджи `private_quota_exhausted`/`private_quota_checks_exhausted`) видны в `/api/metrics`.

```toml
[private]
enabled = true
file = "config/private.txt"
list_file = "data/private.lst"
mode = "fallback"
min_public_proven = 40
resume_public_proven = 80
monthly_serve_quota = 0
monthly_check_quota = 0
quota_file = "data/private_quota.json"
```

## 🛡 Безопасность и внешний доступ

[![Security policy](https://img.shields.io/badge/security-policy-2ea44f?logo=github&logoColor=white)](SECURITY.md)

- Все три прокси-порта, админка и export по умолчанию слушают только `127.0.0.1`.
- В поставляемом `config/config.toml` включено `server.require_proxy_auth = true`: открытый внешний прокси без авторизации — ошибка старта.
- `server.admin_token` закрывает API, WebSocket и pprof; `server.deny_destinations` блокирует приватные и bogon-цели.
- Секреты (пароли прокси, подписки, токены админки и webhook) не попадают в логи; `/api/config` их редактирует.
- Export-листенер отдаёт живые прокси с учётными данными и не имеет токена — держите его на loopback или за firewall.
- Публикация в ветку `proxies` включает только анонимные записи без учётных данных из публичных источников `sites.txt`; share-ссылки и импорт подписок исключены.
- Об уязвимостях сообщайте приватно по [SECURITY.md](SECURITY.md), без реальных секретов и без раскрытия в публичный issue.

Если слушатель прокси привязан к внешнему адресу, а авторизация не настроена, программа не запускается.

Чтобы принимать клиентов с других машин:

1. Явно задайте внешний адрес, например:

   ```toml
   listen = "0.0.0.0:8888"
   ```

2. Настройте авторизацию:

   ```toml
   server.proxy_auth = ["user:pass"]
   ```

Тип авторизации:

- HTTP Basic (`Proxy-Authorization`) для HTTP/HTTPS/CONNECT.
- RFC 1929 для SOCKS5.

Если `server.require_proxy_auth = false` и `server.proxy_auth` пуст, программа запустится на внешнем адресе, но выведет предупреждение в журнал.

### Дополнительные ограничения

| Параметр | Назначение |
|---|---|
| `server.deny_destinations` | Запрещает туннели на адреса из списка и на `localhost`. По умолчанию — private/bogon CIDR. Явный пустой список отключает проверку. |
| `server.serve_countries` | Разрешает выдавать только прокси, страна выхода которых по GeoIP входит в список, например `["NL", "DE"]`. Пустой список — любая страна. |
| `server.serve_asns` | Разрешает выдавать только прокси, ASN выхода которых входит в список, например `["AS24940"]` (можно без префикса `AS`); комбинируется с `serve_countries` по И. Пустой список — любой ASN. |
| `server.chain_proxy` | Предварительно пропускает соединения через один фиксированный HTTP/HTTPS/SOCKS5-прокси. Схема: клиент → Protator → `chain_proxy` → прокси из пула → цель. |
| `server.smoke_interval` | Раз в интервал, по умолчанию каждые 6 часов, отправляет небольшой запрос через каждый локальный прокси на `server.smoke_url`. Значение `"off"` отключает проверку. Нужно, чтобы метрики обслуживания не простаивали на тихом сервере. |

## Раздача списка прокси

Эндпоинт раздачи:

```text
http://127.0.0.1:8899/
```

### Параметры запроса

| Параметр | Значения | Описание |
|---|---|---|
| `count` | число | Количество возвращаемых прокси. |
| `format` | `txt`, `json`, `singbox`, `clash`, `xray`, `v2rayn` | Формат выдачи. |
| `schema` | `http`, `https`, `socks4`, `socks5`, `vless`, `trojan`, `ss`, `hy2`, `tuic` | Схема возвращаемых прокси. `hy2` — псевдоним `hysteria2`. |
| `stable` | `1` | Переключает выдачу со случайной выборки прошедших проверку прокси на отобранный stable-список. |

### Stable-список

Stable-список формируется по параметру `export.stable_size`, по умолчанию 12 записей.

В stable-список попадают только зашифрованные протоколы:

- `vless`
- `trojan`
- `ss`
- `hy2`
- `tuic`

Дополнительные условия:

- Не менее двух успешных проверок.
- Без серий провалов ревалидации и обслуживания.
- Не медленные.
- Без поддельного TLS.
- Подтверждение не старше 30 минут.
- Без plaintext, no-TLS и insecure Hysteria2/TUIC.

Сортировка:

- По числу успешных проверок.
- Затем по задержке.
- Затем по свежести подтверждения.

### Форматы выдачи

| Формат | Описание |
|---|---|
| `singbox` | Требует `stable=1`. Возвращает массив outbound-объектов sing-box с постоянными тегами `pt-<10 hex>`. Учётные данные не включаются. |
| `clash` | YAML-фрагмент `proxies:` для Clash/Mihomo. |
| `xray` | JSON вида `{"outbounds":[...]}` для Xray-core. Hysteria2 и TUIC пропускаются. |
| `v2rayn` | Base64-подписка из share-ссылок. |

Форматы раздачи могут содержать учётные данные, поэтому слушатель экспорта по умолчанию остаётся привязанным к localhost.

## Синхронизатор домашнего шлюза

Каталог:

```text
deploy/gate/
```

Это синхронизатор для домашнего шлюза на sing-box.

Как работает:

1. Таймер `protator-gate-sync.timer` запускает `protator-gate-sync.py`:
   - через 30 секунд после загрузки системы;
   - далее каждые 2 минуты.
2. Скрипт забирает список с localhost-раздачи Protator.
3. Записывает отдельный конфиг sing-box и отдельный файл подписки.
4. Основной конфиг sing-box/Xray и основная подписка не изменяются.
5. Если stable-список временно пуст, например во время перезапуска Protator, скрипт оставляет последний рабочий конфиг шлюза и пишет `state=hold`, а не переводит шлюз в fail-closed.
6. Снимок для раздачи пересобирается каждые `export.refresh_minutes`, по умолчанию 5 минут.
7. Сервис `protator-gate.service` перезапускается только если конфиг изменился.
8. При ошибке загрузки, проверки или перезапуска остаётся предыдущий конфиг.

## Панель управления

Откройте:

```text
http://127.0.0.1:9090/
```

или HTTPS на том же порту.

Если задан `server.admin_token`, то API, WebSocket и pprof требуют:

- заголовок `Authorization: Bearer <token>`;
- либо параметр `?token=<token>`.

Без токена открыты только:

- `/`
- `/static/*`
- `/health`
- `/ready`

### Разделы панели

| Раздел | Описание |
|---|---|
| Live proxies | Показывает прокси в областях видимости: `hot` — недавно подтверждённые, выбираются первыми; `served` — недавно обслуживали трафик; `checked` — недавно прошли проверку; `all` — вся очередь. Доступны фильтры `?country=US&asn=AS12345`, выгрузка в `text`, `csv` или `jsonl`, перепроверка выбранных строк и удаление записи из очереди. |
| Sources | Отдача каждого источника, число рабочих прокси, ошибки, время следующего опроса и cooldown из `sites.txt`. Можно сбросить cooldown или удалить источник. |
| 24h history | Один замер в минуту: размер очереди и интенсивность запросов, проверок и ошибок dial. |
| sites.txt | Правка источников на месте: с проверкой, нормализацией, атомарной записью и копией `.bak`. Файл перечитывается на следующем цикле. |
| Logs | Последние строки журналов `collector`, `checker`, `serve`, `system`. |
| Шапка | Кнопка `Collect now` запускает внеочередной цикл сбора. Кнопка `Shutdown` выполняет корректную остановку. |

## Поддерживаемые вышестоящие прокси

### HTTP/HTTPS, SOCKS4, SOCKS5

- Поддерживается авторизация: HTTP/HTTPS Basic, SOCKS5 по RFC 1929.
- Логин и пароль входят в идентичность прокси.

### VLESS

- Поддерживаются TLS и REALITY: `pbk`, `sid`, `sni`, `fp`.
- Используется uTLS.
- `flow=xtls-rprx-vision` требует сборки с тегом `-tags with_utls`.
- Поддерживается `security=none`, то есть работа без TLS.
- Транспорты: raw TCP или WebSocket (`type=ws`, `path`, `host`); Vision — только TCP.

### Trojan

- Поддерживается TLS и работа без TLS.
- Рукопожатие по паролю SHA-224.
- Транспорты: raw TCP или WebSocket (`type=ws`, `path`, `host`).

### VMess

- Схема `vmess://<base64(json)>` (v2rayN), outbounds `vmess` в Xray/sing-box/Clash.
- Протокол VMess AEAD через `sing-vmess`; шифры `auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, опциональный `aid`.
- Транспорты: raw TCP или WebSocket (`net=ws`, `path`, `host`); TLS или без него; `grpc`/`xhttp` не поддерживаются.

### Shadowsocks

Поддерживаются:

- AEAD 2017: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
- SS2022: `2022-blake3-*`.

Не поддерживаются:

- плагины;
- UDP.

### Hysteria2

- Схемы: `hy2://`, `hysteria2://`.
- UDP/QUIC с авторизацией HTTP/3.
- Поддерживаемые параметры: `auth`, `sni`, `peer`, `insecure`, серверы без авторизации.

Не поддерживаются:

- Salamander;
- port hopping;
- `pinSHA256`.

### TUIC v5

- Схема:

  ```text
  tuic://uuid:password@host:port
  ```

- UDP/QUIC с авторизацией по TLS keying material.
- Поддерживаемые параметры: `sni`, `alpn`, `insecure`, `congestion_control`, `udp_relay_mode`, `zero_rtt`, `heartbeat`.

Не предоставляется:

- UDP relay.

## Источники и подписки

Источником может быть не только список `IP:port`, но и подписка с клиентскими конфигами.

Поддерживаются:

- JSON Xray/V2Ray: один конфиг или массив конфигов по устройствам.
- JSON sing-box.
- Clash JSON/YAML с секцией `proxies:`.

Поддерживаемые outbound-записи становятся обычными кандидатами.

Пропускаются:

- неизвестные протоколы;
- транспорты grpc/xhttp;
- ws для неподдерживаемых протоколов (VLESS/Trojan с `path`/`host` поддерживаются).

Локальный файл share-ссылок или подписки задаётся параметром:

```toml
collector.static_links_file
```

Файл перечитывается каждый цикл с источником вида:

```text
static://<path>
```

## Как это работает

### 1. Сбор

Коллектор скачивает адреса из `sites.txt`:

- напрямую;
- при неудаче — через рабочие прокси;
- если включён `use_browser` — через headless-браузер.

Извлечение адресов использует:

- общие шаблоны `IP:port`;
- шаблоны share-ссылок;
- дополнительные регулярные выражения из `regexp.txt`;
- XOR-декодирование в стиле spys;
- восстановление `document.write`;
- разбор подписок.

Страница детерминированно ограничивается 20 000 уникальных кандидатов. После этого из них берётся выборка по лимиту сайта.

#### Предварительная загрузка очереди

Перед первым циклом сбора при старте очередь заполняется из сохранённого состояния. Это занимает не более 35 секунд и нужно, чтобы холодный цикл не оставил ревалидацию без работы.

#### Планирование источников

Источники планируются по:

- времени следующего опроса;
- свежему качеству отдачи.

Если тело ответа не изменилось:

- совпал SHA-256;
- или сервер ответил 304,

оно отбрасывается до извлечения.

Если тело изменилось, но набор кандидатов тот же, включая логины и пароли, данные отбрасываются до отправки в канал.

Неизменённые источники уходят в backoff:

- 2x от базового интервала;
- затем 4x;
- затем 8x;
- максимум 6 часов.

Низкоотдачные и мёртвые источники ранжируются ниже exploration и опрашиваются в четыре раза реже.

#### Сохранение состояния источников

В `data/sites.idx` атомарно сохраняются:

- валидаторы источников;
- отпечатки содержимого;
- окно свежего качества;
- расписание следующего опроса;
- отпечаток экстрактора.

При смене экстрактора сохранённые отпечатки и валидаторы сбрасываются.

#### Реакция на ошибки

Тип ошибки определяет расписание:

| Ошибка | Поведение |
|---|---|
| 404 / 410 | Источник немедленно паркуется на 24 часа. |
| captcha / blocked | Источник паркуется после 3 провалов подряд. |
| сетевые ошибки | Экспоненциальный backoff. |
| 429 | Учитывается `Retry-After`. |
| 5 провалов подряд | Источник исключается на 7 дней. Повторные 404/410 — после 3 провалов. |

Исключение снимается автоматически. Источник не удаляется из `sites.txt`.

Серия провалов сбрасывается только успешным запросом.

Если источник не дал ни одного кандидата за 6 запросов, он паркуется. У низкоотдачных источников лимит снижается до 100 кандидатов за цикл вместо `max_candidates_per_site`.

#### Ограничение цикла сбора

Параметр `max_sites_per_cycle` ограничивает число источников за цикл.

- `source_explore_percent` слотов зарезервировано для ещё не опрошенных и непроверенных источников.
- Остальные слоты распределяются по срочности:
  - сначала самые просроченные;
  - при равенстве — по приоритету.

Принудительный запуск `Collect now` обходит расписание.

#### Контроль притока по SLO

Когда число подтверждённых прокси достигает `proven_high_water` и выше, обычные кандидаты не пропускаются в проверку сразу. Они складываются в пул кандидатов, чтобы не тратить бюджет проверок на объём.

Зашифрованные протоколы продолжают проходить дальше:

- `vless`
- `trojan`
- `ss`
- `hy2`
- `tuic`

Это нужно для stable-списка и шлюза.

Пока действует пауза ниже верхнего порога, фиксированная доля обычных кандидатов всё равно пропускается:

```toml
plain_intake_trickle_percent = 15
```

Это нужно, чтобы длинная пауза не оставила обслуживаемый слой без пополнения.

Условие паузы перепроверяется во время отправки. Обычные кандидаты складываются в пул. Если канал проверки заполняется до 1/8 ёмкости, возобновлённый цикл не блокируется на полном канале.

Когда число подтверждённых прокси падает до `proven_low_water` и ниже, по умолчанию до 220, приток возобновляется.

Отложенные кандидаты учитываются в метрике:

```text
collector_intake_deferred_total
```

### 2. Проверка

Для каждого кандидата выполняются:

- Фильтр bogon.
- Один TCP-преддиал.
  - Для UDP-протоколов `hy2` и `tuic` преддиал пропускается.
- Туннель выбранного протокола.
- Проверка анонимности по нескольким сервисам из `self_ip_urls`.
- Проверки утечек и end-to-end.
- Контентные тесты из `checkers.toml`.
- При необходимости:
  - проверка честности TLS на выходе;
  - GeoIP.

Общая длительность проверки одного кандидата ограничивается параметром `check_budget`.

### 3. Очередь

Рабочие прокси хранятся:

- в памяти;
- в файле `data/proxy.lst`.

Атомарная запись выполняется раз в минуту при наличии изменений.

Данные тёплого слоя, включая подтверждения, сохраняются в `data/proven.idx`.

Ревалидация запускается каждые 15 минут:

- Сначала проверяются горячие записи.
- Затем проверяются самые старые холодные записи в количестве `revalidate_cold_per_pass`.

Кандидаты, не прошедшие проверку, попадают в `data/candidates.lst` с указанием источника. Они периодически перепроверяются в пределах SLO-полосы и нижней четверти канала.

### 4. Обслуживание

Выбор прокси выполняется в порядке:

1. `hot`
2. пул proven
3. вся очередь

Внутри слоя сортировка идёт по:

- свежести подтверждения;
- серии провалов;
- EMA задержки;
- числу запросов в работе.

Транспорт открывает новую цепочку на каждый запрос, следит за первым байтом ответа и при ошибке повторяет CONNECT через другой прокси, воспроизводя уже полученные от клиента байты.

## Файлы и состояние

| Путь | Назначение |
|---|---|
| `config/config.toml` | Основная конфигурация. Все параметры снабжены комментариями. |
| `config/checkers.toml` | Контентные тесты: секции `[[tests]]` с полями `url` и `must_contain`. |
| `config/sites.txt` | Список источников. Редактируется в панели управления. |
| `config/regexp.txt` | Дополнительные регулярные выражения извлечения. Подробнее — в `docs/REGEX.md`. |
| `data/proxy.lst` | Сохранённая очередь рабочих прокси. |
| `data/proven.idx` | Данные тёплого слоя: подтверждения, задержки, источники, география. |
| `data/good_proxies.last` | Журнал принятых прокси. Размер ограничен параметром `storage.good_file_max_lines`. |
| `data/candidates.lst` | Пул кандидатов, не прошедших проверку, с суффиксом источника. |
| `data/sites.idx` | Валидаторы источников, отпечатки содержимого, отпечаток экстрактора, окно свежего качества и расписание. Записывается атомарно каждый цикл. Без файла используется холодный старт. |
| `data/debug_proxies.txt` | Последние N свежепроверенных прокси. |
| `data/logs/` | Журналы `collector`, `checker`, `serve`, `system` с ротацией. |
| `GeoIP2-City.mmdb` | База MaxMind для определения страны. Не входит в поставку. Указывается в `checker.geoip_db_path`. |
| `GeoLite2-ASN.mmdb` | База MaxMind для определения ASN. Не входит в поставку. Указывается в `checker.geoip_asn_db_path`. |

## Сборка и тесты

```bash
go build ./...
go vet ./...
go test ./... -count=1
go test -tags with_utls ./... -count=1
gofumpt -l cmd internal proxy
```

### Тесты

- `proxy/pipeline_test.go` проверяет полный путь:

  ```text
  сайт -> кандидат -> проверка через тестовый CONNECT-прокси -> очередь -> запись и чтение с диска
  ```

  Тест работает без доступа в интернет.

- `proxy/pick_bench_test.go` содержит бенчмарки горячих путей.

### Деплой

В каталоге `deploy/` находятся:

- systemd-юнит;
- скрипт развёртывания.

## Документация

Подробности — в документации проекта:

- [Архитектура](docs/ARCHITECTURE.md) — компоненты, поток данных, справочник по конфигурации.
- [Руководство разработчика](docs/DEVELOPER.md) — структура проекта, тесты, стенд, протоколы.
- [Извлечение и регулярные выражения](docs/REGEX.md) — входные форматы и контракт шаблонов.
- [Руководство по эксплуатации](docs/OPS.md) — запуск, порты, конфигурация, диагностика.
- [Журнал изменений](CHANGELOG.md) — релизы и изменения.
- [Политика безопасности](SECURITY.md) · [Участие в разработке](CONTRIBUTING.md)

## Docker и готовые интеграции

Образ публикуется в GHCR для `linux/amd64`, `linux/arm64` и `linux/arm/v7` без браузера/Playwright (`use_browser` выключен):

```bash
docker run --rm -p 127.0.0.1:8888:8888 -p 127.0.0.1:1080:1080 -p 127.0.0.1:9090:9090 \
  -e PROTATOR_HTTP_LISTEN=0.0.0.0:8888 \
  -e PROTATOR_SOCKS5_LISTEN=0.0.0.0:1080 \
  -e PROTATOR_ADMIN_LISTEN=0.0.0.0:9090 \
  -e PROTATOR_PROXY_AUTH=user:pass \
  -e PROTATOR_ADMIN_TOKEN=change-me \
  -v protator-data:/app/data \
  ghcr.io/hzcht/protator:latest
```

Или через `deploy/docker-compose.yml`: создайте рядом `.env` с `PROTATOR_PROXY_AUTH=user:pass` и `PROTATOR_ADMIN_TOKEN=change-me`, затем `docker compose up -d`. Узкий набор env-переопределений: `PROTATOR_HTTP_LISTEN`, `PROTATOR_HTTPS_LISTEN`, `PROTATOR_SOCKS5_LISTEN`, `PROTATOR_ADMIN_LISTEN`, `PROTATOR_EXPORT_LISTEN`, `PROTATOR_PROXY_AUTH` (через запятую `user:pass`), `PROTATOR_ADMIN_TOKEN`, `PROTATOR_GEOIP_DB`, `PROTATOR_GEOIP_ASN_DB`; остальное — в `config/config.toml`. Для country/ASN-фильтров смонтируйте GeoIP-базы в `/geoip` и укажите пути в env; данные лежат в `/app/data`. `GET /proxy.pac` на export-листенере отдаёт PAC-файл для HTTP-прокси (`export.pac_proxy` задаёт адрес явно, иначе берётся `server.listen` и host запроса). `deploy/grafana-dashboard.json` — готовый дашборд Grafana для `deploy/prometheus.yml`.

## Публикация анонимных прокси (опционально)

[![Validated proxies](https://img.shields.io/badge/validated_proxies-updated%20every%2010%20min-brightgreen)](protator-proxies/README.md)

Публикация полностью вынесена из бинарника во внешний скрипт `deploy/publish_proxies.py`: по таймеру `protator-publish.timer` раз в 10 минут он читает `/api/proxies?scope=checked&format=jsonl` у запущенного процесса, оставляет только анонимные `http`/`https`/`socks4`/`socks5` из публичных источников `sites.txt` (без `static://`, `PUBLISH_EXCLUDE_SOURCES` и ручных записей) с `ok_total >= 1` (`PUBLISH_MIN_OK`), без серий ошибок, свежие за 30 минут и `latency_ms <= 10000` (`PUBLISH_MAX_LATENCY_MS`, до 500 на схему через `PUBLISH_MAX_PER_SCHEMA`), пишет снимок (`http.txt`, `https.txt`, `socks4.txt`, `socks5.txt`, `all.txt`, `fast.txt` — ≥1 успешная проверка и latency ≤ 3 с (настраивается через `PUBLISH_FAST_MIN_OK`/`PUBLISH_FAST_MAX_LATENCY_MS`), `proxies.json` без источников, `badge.json` для shields.io, `README.md`, `stats.json`, `LICENSE`) и коммитит его в orphan-ветку `proxies` того же репозитория (`hzcht/protator`, файлы в корне ветки, `[skip ci]`) с токеном из `/etc/protator/publish.env`; в `master` остаётся только заглушка [`protator-proxies/`](protator-proxies/README.md) со ссылкой на ветку. После 6 часов без свежих записей README и `stats.json` помечаются как устаревшие и отправляется алерт `publish_hold`.
