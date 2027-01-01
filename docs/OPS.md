# Эксплуатация protator

Protator собирает открытые списки прокси, проверяет кандидатов и отдаёт живые прокси через ротирующий прокси-сервер (HTTP, HTTPS/CONNECT, SOCKS5). Пути `config/` и `data/` в конфигурации относительные: запускать программу нужно из корня репозитория или из каталога, где лежат эти два каталога.

## 1. Порты и безопасность

| Порт по умолчанию | Назначение |
|---|---|
| `127.0.0.1:8888` | HTTP-прокси: обычные запросы и CONNECT для HTTPS |
| `127.0.0.1:8443` | HTTPS-прокси (TLS); самоподписанный сертификат создаётся при старте, если не заданы `tls_cert_file`/`tls_key_file` |
| `127.0.0.1:1080` | SOCKS5 (CONNECT) |
| `127.0.0.1:9090` | Панель управления: веб-интерфейс, `/health`, `/ready`, JSON API, WebSocket `/ws`; один порт отвечает и по HTTP, и по HTTPS |
| `127.0.0.1:8899` | Раздача списка (`[export]`): `GET /?count=N&format=txt\|json\|singbox\|clash\|xray\|v2rayn&schema=socks5&stable=1`; `format=singbox` требует `stable=1` |

Все три прокси-порта по умолчанию слушают только localhost. В поставляемом `config/config.toml` включено `server.require_proxy_auth = true`: если слушатель привязан к внешнему адресу и авторизация клиентов не настроена, программа не запускается. Чтобы принимать клиентов с других машин, явно задайте `listen = "0.0.0.0:..."` и `server.proxy_auth`. Если `require_proxy_auth = false` и `proxy_auth` пуст, программа запустится на внешнем адресе, но выведет предупреждение в журнал.

- `server.proxy_auth = ["user:pass"]` — HTTP Basic (`Proxy-Authorization`) для HTTP/HTTPS/CONNECT и RFC 1929 для SOCKS5.
- `server.deny_destinations` запрещает цели по литеральному IP/CIDR и `localhost` (по умолчанию private/bogon; явный пустой список `[]` отключает ACL). Отказы учитываются в `destination_denied_total`, ошибки авторизации — в `front_auth_failures_total`.
- `server.admin_token` закрывает все маршруты панели управления, кроме `/`, `/static/*`, `/health` и `/ready` (заголовок `Authorization: Bearer` или параметр `?token=`). Не открывайте панель управления без токена на внешнем адресе.
- `server.admin_rate_per_minute` (60) ограничивает изменяющие запросы с одного IP; тело запроса ограничено 64 KiB.
- Сертификат TLS-портов прокси и панели управления самоподписанный, если не указаны файлы. Клиентам `https://`-прокси нужен `-k` или отключение проверки сертификата; браузеры и скраперы обычно пользуются HTTP-портом с CONNECT.

## 2. Запуск и остановка

### Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start.ps1 -Check   # проверка конфига
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\stop.ps1           # корректная остановка
```

`start.ps1` останавливает предыдущий экземпляр, при необходимости собирает бинарник (с `-tags with_utls`) и запускает его в фоне. Не запускайте скрипт через конвейер (`| Out-File`, `Tee-Object`) или фоновую оболочку с таймаутом: процесс унаследует stdout и завершится вместе с ней. Для фонового запуска используйте `Start-Process` — так и поступает сам `start.ps1`.

`data/instance_err.log` — перенаправленный stderr демона; в него дублируются все файловые журналы. Перед запуском `start.ps1` вызывает `scripts/rotate-log.ps1`: файл больше 32 MB (`-MaxErrLogMB`) переименовывается в `.1`, хранятся два поколения (`-KeepErrLogs`).

### Ручной запуск (отладка)

```powershell
go run -tags with_utls ./cmd/protator -config config/config.toml
go run ./cmd/protator -config config/config.toml -check
```

`-debug` включает подробные строки по сайтам, кандидатам и dial. При старте в журнале появляется `all listeners ready: http=... https=... socks5=... (queue=N)`.

### Linux / systemd

В репозитории лежат `deploy/protator.service` и `deploy/deploy.sh`. Установка:

```bash
sudo install -m 0644 deploy/protator.service /etc/systemd/system/protator.service
sudo systemctl daemon-reload
sudo systemctl enable --now protator
```

Обновление: `REPO=/opt/proj READY_URL=http://127.0.0.1:9090/ready ./deploy/deploy.sh`. Скрипт отказывается собирать из грязного дерева (`ALLOW_DIRTY=1` снимает запрет для отладочной сборки), собирает `bin/protator` через временный файл, проверяет, что установленный бинарник сообщает HEAD (`-version`), проверяет конфиг (`-check`), перезапускает юнит (если он включён) и ждёт `/ready`.

Проверка после старта:

```bash
curl -fsS http://127.0.0.1:9090/health
```

`/ready` возвращает 200 только тогда, когда в очереди есть proven-прокси (`Bucket.ProvenCount`), иначе 503.

## 3. Конфигурация

Все параметры с комментариями — в `config/config.toml`. Значения по умолчанию для отсутствующих ключей задаёт `proxy/config_defaults.go`; при изменении значений по умолчанию меняйте и `config/config.toml`.

Основные секции:

- `[server]` — порты, аутентификация и ACL, таймауты, повторы и вытеснение, pinning, параметры панели управления. `pick_fresh_window` должен быть больше `storage.revalidate_interval`.
- `[checker]` — воркеры проверки, таймауты, `probe_order`, `self_ip_urls`, `tests_file`, `check_budget`, GeoIP.
- `[collector]` — источники, `state_file`, воркеры, таймауты, лимиты на сайты и кандидатов, `static_links_file`, Playwright (`use_browser=false` по умолчанию).
- `[storage]` — файлы очереди, пула и proven-индекса, интервалы сохранения и ревалидации, `demote_after_fails`, лимиты.
- `[logging]` — каталог и ротация журналов.
- `[alerts]` — webhook для событий watchdog и cooldown.
- `[export]` — раздача списка только для чтения.

## 4. Источники (`sites.txt`) и шаблоны (`regexp.txt`)

`sites.txt`: по одной URL-подписи на строку, `#` — комментарий. Строки нормализуются (github blob → raw), дубликаты убираются. Панель управления редактирует файл атомарно, оставляя копию `.bak`; коллектор перечитывает его в начале каждого цикла.

- Источники планируются по времени следующего опроса и свежему качеству; базовый интервал — `cycle_sleep`. Неизменённые источники (ответ 304, совпавший SHA-256 тела до извлечения или совпавший отпечаток набора кандидатов с учётными данными) не отправляют кандидатов и уходят в backoff 2x/4x/8x (не более 6 ч); изменившиеся остаются на базовом интервале. Низкоотдачные и мёртвые источники ранжируются ниже exploration и опрашиваются в четыре раза реже.
- За цикл берётся не более `max_sites_per_cycle` источников: `source_explore_percent` мест зарезервировано за exploration (ещё не опрошенные или непроверенные), остальные идут в порядке срочности (сначала сильнее просроченные, при равенстве — по приоритету источника), с добором из оставшихся due-источников. Принудительное пробуждение (`Collect now`) обходит расписание.
- SLO-контроллер притока: при `proven_high_water` и выше обычные кандидаты не идут в проверку, а складываются в пул кандидатов — так сбор не расходует бюджет проверок ради объёма; зашифрованные протоколы (`vless/trojan/ss/hy2/tuic`) идут дальше для stable-списка и шлюза. Пока действует пауза ниже верхнего порога, пропускается фиксированная доля `plain_intake_trickle_percent` (15%) обычных кандидатов, чтобы длинная пауза между низким и высоким порогом не обнуляла приток; на верхнем пороге и выше пауза для обычных кандидатов полная. Условие паузы перепроверяется во время отправки, а обычные кандидаты складываются в пул и при заполнении общего канала проверки на 1/8 ёмкости — возобновлённый цикл не блокируется на полном канале. При `proven_low_water` (по умолчанию 220) и ниже приток возобновляется. Отложенные учитываются в `collector_intake_deferred_total`.
- Извлечение одной страницы детерминированно ограничено 20 тыс. уникальных кандидатов (`maxExtractCandidates`), после чего из них берётся выборка по лимиту `max_candidates_per_site`. Начальное заполнение очереди выполняется раньше первого цикла сбора (пауза до 35 с), чтобы перезапуск не оставлял stable-список и шлюз пустыми.
- Состояние источников (ETag/Last-Modified, отпечаток, окно качества, `NextDue` и отпечаток экстрактора — версия алгоритма плюс хэш `regexp.txt`) атомарно сохраняется в `collector.state_file` (по умолчанию `data/sites.idx`) каждый цикл. Отсутствие файла означает холодный старт; удаление файла в простое сбрасывает валидаторы и backoff.
- При смене `regexp.txt` или алгоритма экстрактора сохранённые ETag/Last-Modified и отпечатки содержимого сбрасываются, `NextDue` обнуляется (источники один раз перепроверяются), телеметрия качества сохраняется.
- После перезапуска свежие подтверждения из `proven.idx` возвращаются в горячий хвост (`/ready` снова 200). Начальное заполнение идёт первым (зашифрованные и подтверждённые — в начале очереди), а пауза до 35 с не даёт новому циклу занять `candidate_channel` раньше них.
- Новая успешная проверка уже известного прокси засчитывается как ещё одно подтверждение (`okTotal`), поэтому восстановленный прокси попадает в stable-выдачу после первой же ревалидации.
- Ошибки скачивания классифицируются: 404/410 сразу паркует источник на `site_park_duration` (24 ч); captcha/blocked — на столько же после `site_max_fails`; сетевые ошибки дают экспоненциальный backoff от `site_cooldown` до `site_park_duration`; 429 уважает `Retry-After`. Серия ошибок переживает истечение cooldown и сбрасывается только успешным запросом. После `site_exclude_after` (5) ошибок подряд источник исключается из обработки на `site_exclude_duration` (7 дней): пропускается даже принудительным пробуждением, автоматически возвращается по истечении срока и никогда не удаляется из `sites.txt`. Для 404/410 действует более короткий порог `site_not_found_exclude_after` (3). В `/api/sources` видны `fail_kind` и `excluded_until`; сбросить состояние можно в панели управления или через `/api/sources/cooldown`. Классификация captcha/blocked срабатывает только на HTML-ответах: текстовые, JSON- и YAML-подписки со словом «captcha» внутри не паркуются. Источники, не давшие ни одного кандидата за `site_zero_yield_park_cycles` (6) скачиваний, паркуются на `site_park_duration`; для низкоотдачных источников действует лимит `low_yield_candidates_per_site` (100) кандидатов за цикл. Значение по умолчанию `storage.demote_after_fails` — 3.
- Периодическая ревалидация горячая: бюджет прохода сначала выделяется на весь горячий хвост, затем на `revalidate_cold_per_pass` (256) самых старых по проверке холодных записей (не более `revalidate_max_per_pass`); повторная проверка пула идёт только внутри SLO-полосы и только в нижней четверти канала (верхние 75% зарезервированы под свежих кандидатов). Недавний успешный serve внутри `pick_fresh_window` тоже считается подтверждением.
- Во время `probe_outage` понижение качества источников заморожено, а время простоя вычитается из окон trial/live при восстановлении.
- Источники, которые не дают кандидатов после `site_zero_yield_cycles` циклов и опрашиваются сейчас (due now, не cooling и не запаркованы), попадают в gauge `collector_zero_yield_sources` и в журнал (раз в 10 минут). Запаркованные по `site_zero_yield_park_cycles` в gauge не входят до следующего срока.
- Автоматического удаления из `sites.txt` нет: исключённые и запаркованные источники — это только состояние расписания. Для периодической чистки владельцу: `./bin/protator -sources | grep -E 'excluded|failing|cooling'` (URL выводятся без userinfo) даёт список `not_found`/`captcha`/`network` для решения; удаление — только после явного решения и резервной копии файла (панель управления сохраняет `.bak`), затем при необходимости `/api/sources/cooldown` для сброса оставшихся.
- Поддерживаются HTML- и текстовые списки, share-ссылки (`vless://`, `trojan://`, `ss://`, `hy2://`, `tuic://`), base64-подписки и клиентские конфиги (Xray/V2Ray JSON, sing-box JSON, Clash JSON/YAML).
- `collector.static_links_file` — локальный файл share-ссылок или подписки; перечитывается каждый цикл с источником `static://<path>`.

`regexp.txt`: по одному регулярному выражению на строку, `#` — комментарий. Нужны 1–2 группы захвата: две (ip и port в любом порядке) или одна, если IP и порт стоят в предшествующем тексте; группы определяются автоматически. Универсальные шаблоны и декодеры (`document.write`, spys XOR, base64) встроены в код. Формат и ограничения описаны в `docs/REGEX.md`.

## 5. Панель управления и API

Основные маршруты (без токена открыты `/`, `/static/*`, `/health` и `/ready`; остальные требуют `admin_token`, если он задан):

| Маршрут | Назначение |
|---|---|
| `GET /` | Интерфейс: Live proxies, Sources, 24h history, sites.txt, Logs |
| `GET /health` | Состояние (включая `version`, `commit`, `build_date`, `dirty`), heartbeat-и, метрики, сертификат панели управления |
| `GET /ready` | 200 при наличии proven-прокси, иначе 503 |
| `GET /api/metrics` | Счётчики, rates, gauges (`?format=prometheus` — Prometheus, `?format=text` — плоские текстовые строки) |
| `GET /api/logs?category=...` | Хвост журналов `collector`/`checker`/`serve`/`system` |
| `GET /api/config` | Действующий конфиг (секреты скрыты) |
| `GET /api/sources` | Телеметрия источников |
| `GET /api/proxies?scope=hot\|served\|checked\|all&format=text\|csv\|jsonl` | Выборка прокси, фильтры `country`, `asn` |
| `POST /api/proxies/revalidate` | Перепроверить выбранные прокси |
| `POST /api/proxies/drop` | Удалить выбранные из очереди |
| `GET/POST/DELETE /api/sites` | Чтение, правка и удаление источников |
| `POST /api/sources/cooldown` | Сбросить cooldown источника |
| `POST /api/collector/wake` | Внеочередной цикл коллектора |
| `POST /api/shutdown` | Корректная остановка (слить соединения, сохранить состояние, сбросить буферы) |
| `GET /api/stats/history` | 1440 поминутных замеров для графиков |
| `GET /ws` | Обновления WebSocket (state/delta) |

Профилирование: `/debug/pprof/...` на порту панели управления (за токеном).

## 6. Метрики и наблюдаемость

`GET /api/metrics` отдаёт счётчики `proxy.Stats`, rates и gauges. Раз в минуту в журнал пишется строка `queue:` с размерами очереди и интенсивностью операций.

- **Обслуживание (serve)**: `dial_ok_total`, `tunnels_established_total`, `first_byte_ok_total`, `served_ok_total`; ошибки `dial_fail_*_total`, вытеснения `evictions_dial_total`/`evictions_serve_total`; задержки `serve_dial_le_*`/`serve_ttfb_le_*`, попытки `serve_attempts_*`, ожидание очереди `serve_queue_waits_total`.
- **Проверка (check)**: `check_fail_predial_total`, `check_fail_ip_total`, `check_fail_leak_total`, `check_fail_e2e_total`, `check_fail_content_total`, `check_fail_connect_total`, `check_fail_budget_total`; длительности `check_duration_*` и `check_pass_duration_*`; TCP-счётчики `check_tcp_*`.
- **Честность TLS**: `check_tls_honest_total`, `check_tls_forged_total`, `check_tls_inconclusive_total`; причины `check_tls_inconclusive_dial_total`, `check_tls_inconclusive_timeout_total`, `check_tls_handshake_failed_total`.
- **Ревалидация**: `reval_checked_total`, `reval_dropped_total`, `reval_doubt_total` (провал засчитан как замечание, запись не удалена).
- **Свежие проверки и повторные**: `fresh_checks_total`/`fresh_checks_passed_total` и `reprobe_checks_total`/`reprobe_checks_passed_total` — разбиение `checks_total` на свежие кандидаты и повторные проверки пула.
- **Пул и очередь**: `reval_*`, `pool_*`, `collector_*` (включая `collector_sites_unchanged_total` и `collector_sites_skipped_not_due_total`), `credentials_*`, `protocol_client_*`, `front_auth_failures_total`, `destination_denied_total`, `export_*`, `webhook_*`, `admin_rate_limited_total`. `cert_alerts_total` считает переходы алертов срока сертификата.

Watchdog-события из цикла статистики: `empty_queue`, `dial_failures`, `queue_shrink`, `zero_yield`, `reval_doubt`, `probe_outage` (и однократный `probe_recovered`, когда после простоя снова прошла проверка; счётчик `probe_outages_total`), `cert_expiry` (`warning` за 30 дней до истечения, `critical` после истечения; однократно на уровень, счётчик `cert_alerts_total`). При заданном `[alerts].webhook_url` они отправляются POST-запросом JSON `{kind,severity,message,time}` с cooldown на вид события. Тем же форматом шлют алерты скрипты вне процесса: `load-smoke.sh` при любом FAIL шлёт `kind=load_smoke` (`severity=critical`; URL берётся из `PROTATOR_ALERT_WEBHOOK` или `[alerts].webhook_url` конфига), а `protator-gate-sync.py` при удержании `state=hold` дольше `PROTATOR_HOLD_ALERT_SECONDS` (по умолчанию 600 с) шлёт один `kind=gate_hold` (`severity=warning`) на эпизод удержания (`PROTATOR_ALERT_WEBHOOK`; состояние хранится в `PROTATOR_HOLD_STATE`). Если URL не задан, алерты только пишутся в журнал.

Журналы: `data/logs/{collector,checker,serve,system}.log` с ротацией (`logging.max_bytes`, `logging.keep`); всё дублируется в stderr. Повторяющиеся строки ревалидации (`suspect`/`dropped`) выводятся не все: до 5 строк в минуту на категорию и одна итоговая о подавленных.

## 7. Типовые проблемы

| Симптом | Причина и действие |
|---|---|
| Очередь пуста, `/ready` 503 | Проверьте `/api/sources`, cooldown-ы и журнал коллектора; нажмите `Collect now`; если список источников пуст, добавьте рабочие URL в `sites.txt`. |
| Много `dial_fail_*_total` или частое событие `dial_failures` | Умирает пул или есть проблемы с сетью; проверьте `check_fail_*` и `reval_dropped_total`; при необходимости уменьшите `serve_max_fails`/`serve_retries`. |
| `reval_doubt_total` растёт, `reval_dropped_total` стоит | Нестабильны проверки (тормозят тестовые сервисы или uplink), а не пул: проверьте `self_ip_urls`/`checkers.toml`, при необходимости увеличьте `demote_after_fails`. |
| `cert_alerts_total` растёт или `/health` показывает `certificate.expired` | Сертификат TLS-прокси (тот же файл использует панель управления) вошёл в 30-дневное окно или истёк: клиенты HTTPS-прокси начнут получать TLS-ошибку, похожую на смерть пула. Замените `tls_cert_file`/`tls_key_file` и перезапустите процесс (горячей перезагрузки сертификата нет) или удалите пару для самоподписанного; `-check` отклоняет истёкшую пару. Для экспортного TLS-листенера тот же watchdog шлёт `export_cert_expiry` — обновите `export.tls_cert_file`/`export.tls_key_file` и CA на gate (см. раздел 14). |
| Очередь быстро сокращается | Смотрите `queue_shrink` и `collector_*`: коллектор не успевает или источники умерли; проверьте `max_sites_per_cycle`, `max_candidates_per_site`, `collector.log`. |
| Все запросы отдают 502 или ошибку CONNECT | Проверьте `/health` (`queue_live`, `hot`, `proven`), наличие `proxy_auth` у клиента (407), ACL `deny_destinations`, свободные порты и firewall. |
| `front_auth_failures_total` растёт | Клиент не передаёт или неверно передаёт `Proxy-Authorization` (HTTP/HTTPS) либо RFC 1929 (SOCKS5). |
| `destination_denied_total` растёт | Клиент пытается ходить на приватный или localhost-адрес либо в `deny_destinations`; при необходимости скорректируйте список. |
| Строки ревалидации в журнале идут не подряд | Действует ограничение вывода (5 строк в минуту и итоговая о подавленных); подробности — с `-debug`. |
| HTTPS-клиенты ругаются на сертификат `8443` | Сертификат самоподписанный: используйте HTTP-порт с CONNECT или задайте `tls_cert_file`/`tls_key_file`. |

## 8. Обслуживание

- Не удаляйте `data/proxy.lst`, `data/candidates.lst`, `data/good_proxies.last`, `data/proven.idx`, `data/logs/` — это состояние и журналы.
- Очередь сохраняется атомарно при изменении (по умолчанию раз в минуту) и при корректной остановке. Аварийное завершение процесса теряет до минуты изменений очереди.
- `good_proxies.last` растёт до `storage.good_file_max_lines`, затем атомарно обрезается до новой половины.
- Резервные копии конфигов (`*.bak`) и `config/sites_legacy.txt` коллектору не подаются; `sites_legacy.txt` — исторический дамп.
- На Linux-сервере секреты (ссылки прокси, `data/`, `config/config.toml`, `.live/`) должны быть доступны только владельцу процесса (права 600/700); systemd-юнит ограничивает запись каталогами `data/` и `config/`.
- Перед обновлением бинарника на сервере: `REPO=/opt/proj ./deploy/deploy.sh` (сборка, замена, проверка конфига, перезапуск).

## 9. FAQ

**Где менять список источников?** В панели управления (вкладка `sites.txt`) или вручную в `config/sites.txt`; изменения подхватываются на следующем цикле без перезапуска.

**Как проверить один прокси вручную?** Возьмите URL из `data/debug_proxies.txt` или `/api/proxies?scope=served` и выполните `curl -x <scheme>://<host>:<port> https://httpbin.org/ip`.

**Как подключить свои прокси или подписку?** Поддерживаются share-ссылки и подписки в `sites.txt` (включая Xray JSON и Clash YAML) и локальный файл `collector.static_links_file`. Локальные и private-адреса отклоняются проверкой bogon; интеграционные и live-тесты отключают фильтр полем `allowBogon` у `Checker`, в рабочем конфиге его нет.

**Как сменить порты?** Поменяйте их в `config/config.toml` (`[server] listen/listen_https`, `[socks5] listen`, `server.admin_listen`, `[export] listen`) и перезапустите процесс.

**Как остановить без потери очереди?** `stop.ps1` в Windows, `POST /api/shutdown` или SIGTERM/systemd stop в Linux.

## 10. Отдельная подписка для домашнего шлюза

`[export] stable_size = 12` задаёт размер отобранного stable-списка. `?stable=1` отдаёт только зашифрованные протоколы (`vless`, `trojan`, `ss`, `hy2`, `tuic`) с двумя успешными проверками, без серий провалов ревалидации и обслуживания, не медленные, без поддельного TLS и с подтверждением не старше 30 минут; для VLESS и Trojan обязателен TLS, для Hysteria2 и TUIC запрещён `insecure`.

Сортировка: число успешных проверок, затем задержка, свежесть, честность TLS и ключ.

`format=singbox` возвращает готовые outbound-объекты sing-box с тегами `pt-<10 hex>`; `format=clash` — YAML-фрагмент `proxies:` для Clash/Mihomo, `format=xray` — JSON `{"outbounds":[...]}` для Xray-core (Hysteria2 и TUIC пропускаются), `format=v2rayn` — base64-подписку из share-ссылок. Ответ содержит учётные данные, поэтому слушатель раздачи должен оставаться на localhost.

Туннели обновляются автоматически. `protator-gate-sync.timer` запускает синхронизацию через 30 с после загрузки и затем каждые 2 минуты (`OnBootSec=30s`, `OnUnitActiveSec=2min`, `AccuracySec=15s`); она забирает свежий снимок из локальной раздачи, который пересобирается каждые `export.refresh_minutes` (по умолчанию 5 минут). `deploy/deploy.sh` также запускает `protator-gate-sync` сразу после перезапуска protator (если скрипт доступен), так что шлюз получает свежий снимок сразу после готовности сервиса, не дожидаясь таймера; синхронизация не критична — таймер повторит её по расписанию. Если stable-список временно пуст (например, в момент перезапуска protator), gate-sync оставляет последний рабочий конфиг шлюза и пишет `state=hold` вместо fail-closed; fail-closed применяется, только если рабочего конфига ещё не было. Новый стабильный туннель появляется в шлюзе после ближайшей пересборки списка и срабатывания таймера (в худшем случае примерно через 5–7 минут, если синхронизацию не запустить вручную). Между синхронизациями `/etc/protator-gate/config.json` — последний удачный снимок; `sing-box` не обращается к раздаче на каждое соединение.

При изменении конфига выполняются `sing-box check`, атомарная замена с `config.json.bak` и перезапуск `protator-gate.service`; без изменений перезапуска нет. Ошибка загрузки, валидации или перезапуска сохраняет или откатывает прошлый конфиг. `/var/www/sub/protator.json` перегенерируется автоматически при изменении набора пользователей.

Изолированный шлюз разворачивается из `deploy/gate/` на хосте с основным `sing-box` (`/etc/sing-box/config.json`, `192.168.31.137`):

- `protator-gate-sync.py` опрашивает `http://127.0.0.1:18899/?stable=1&format=singbox&count=1000`, валидирует outbound-объекты, копирует пользователей из основного VLESS inbound и рендерит отдельный `/etc/protator-gate/config.json` (права 0600) для `protator-gate.service`: собственный VLESS inbound на `0.0.0.0:8444`, `urltest` `protator-auto` поверх stable-точек, те же direct-правила (`geosite-ru`, `geoip-ru`, private) и DNS. При пустом stable-списке финальный outbound — `block` (fail-closed).
- Отдельная подписка генерируется в `/var/www/sub/protator.json` (права 0644, профили `protator-<name>`) и не меняет `/var/www/sub/vpn1.json`, основной `sing-box`, Xray, `Auto_Balancer` и провайдерский refresh.
- `protator-gate.service` запускает отдельный `sing-box` с `AF_NETLINK` и `CAP_NET_ADMIN`/`CAP_NET_RAW` (без `CAP_NET_BIND_SERVICE`: порт 8444 > 1024); `vpn-agent` в `inet vpnctl` дропает заблокированные источники также на TCP 8444.

Сервис периодически (по умолчанию раз в `server.smoke_interval = "6h"`) сам проверяет обслуживание: отправляет два запроса через локальные HTTP-, HTTPS- и SOCKS5-прокси на `server.smoke_url` (по умолчанию `http://checkip.amazonaws.com/`, значение `"off"` отключает). В журнал пишется строка `smoke: http=2/2 https=2/2 socks5=2/2`; это же обновляет `requests_total`/`served_ok_total`, чтобы метрики обслуживания не застаивались в тихие часы.

Для периодической нагрузочной проверки в `deploy/` лежат `load-smoke.sh`, `protator-load-smoke.service` и `protator-load-smoke.timer` (каждые 12 ч, 200 запросов на каждый прокси-порт через `servertest/stress.sh`). Установка на сервере: скопировать `load-smoke.sh` (или указать `ExecStart` на `/opt/proj/deploy/load-smoke.sh`), `protator-load-smoke.service` и `.timer` в `/etc/systemd/system/`, выполнить `systemctl daemon-reload && systemctl enable --now protator-load-smoke.timer`. Результат каждого прогона дописывается в `data/load-smoke.log` (порт, доля успешных запросов, задержка, PASS/FAIL); токен и пароль читаются из `config.toml` и не печатаются. Любой FAIL дополнительно отправляется в вебхук алертов (`kind=load_smoke`, `severity=critical`), если он настроен через `PROTATOR_ALERT_WEBHOOK` или `[alerts].webhook_url`. Метрики `check_pass_duration_*` показывают распределение длительности успешных проверок по тем же корзинам, что и `check_duration_*`; хвост 60–230 с стоит отслеживать перед изменением `check_budget` и таймаутов стадий.

Установка (после `rsync` репозитория в `/opt/proj`):

```bash
sudo install -d -m 0700 /etc/protator-gate
sudo install -m 0755 deploy/gate/protator-gate-sync.py /usr/local/sbin/protator-gate-sync
sudo install -m 0644 deploy/gate/protator-gate.service deploy/gate/protator-gate-sync.service deploy/gate/protator-gate-sync.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo /usr/local/sbin/protator-gate-sync --dry-run
sudo systemctl enable --now protator-gate-sync.timer
sudo systemctl start protator-gate-sync.service
```

Проверка:

- `systemctl is-active protator-gate.service`; `systemctl list-timers protator-gate-sync.timer`; открыть подписку `http://192.168.31.137:8080/protator.json` в Happ.
- Число элементов stable-списка в раздаче (тело ответа не выводится): `curl -fsS 'http://127.0.0.1:18899/?stable=1&format=singbox&count=1000' | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'`.
- История автообновлений: `journalctl -u protator-gate-sync.service -n 5 --no-pager`. Синхронизация пишет только `stable`, `profiles`, `state` и факт изменения конфига или подписки, без UUID, паролей и outbound-ссылок.

## 11. Мониторинг (Prometheus)

`GET /api/metrics?format=prometheus` отдаёт плоские счётчики (имена совпадают с JSON `/api/metrics`), размеченные семейства `protator_client_requests_total{front}`, `protator_check_failures_total{stage}`, `protator_dial_failures_by_class_total{class}`, гистограммы `protator_serve_dial_seconds`/`protator_serve_ttfb_seconds` и показатели `protator_queue_live`/`protator_queue_hot`/`protator_queue_proven`/`protator_pool_candidates`/`protator_goroutines`. API панели управления слушает только localhost и требует токен: пример scrape-задачи лежит в `deploy/prometheus.yml`, токен — в файле с правами `0600` (`credentials_file`), в URL и конфиг его не кладут. Без Prometheus те же данные можно снимать `curl -sS -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:19090/api/metrics?format=prometheus'` по расписанию. Полезные запросы: `protator_queue_proven`, скорость роста `checks_passed_total`/`checks_total`, `reval_dropped_total`/`reval_checked_total`, `collector_sites_failed_total`, `save_failures_total`, `recovered_panics_total`, `probe_outages_total`; `GET /health` (без токена) отдаёт heartbeat-и и признаки `*_stale`, `GET /ready` — 200 или 503 по proven-слою.

## 12. Резервное копирование состояния и восстановление

`deploy/backup.sh` снимает согласованный снимок состояния (`data/proxy.lst`, `good_proxies.last`, `proven.idx`, `sites.idx`, `candidates.lst` и `config.toml`) в `PROTATOR_BACKUP_DIR` (по умолчанию `/var/backups/protator`) архивом `protator-<UTC>.tar.gz` с правами `0600`; хранятся последние `PROTATOR_BACKUP_KEEP` (7) архивов. Если задан `PROTATOR_BACKUP_REMOTE` (`user@host:/path/`), архив после записи копируется туда через `rsync`. Установка на сервере: скопировать `deploy/backup.sh`, `protator-backup.service` и `protator-backup.timer` в `/etc/systemd/system/` (или указать `ExecStart` на `/opt/proj/deploy/backup.sh`), выполнить `systemctl daemon-reload && systemctl enable --now protator-backup.timer` (ежедневно, `Persistent=true`). Целевой каталог создаётся скриптом; архив содержит секреты из `config.toml`, поэтому каталог и архив должны оставаться недоступными другим пользователям.

Восстановление (проверять на свободной машине или в отдельном каталоге, не поверх работающего сервиса): остановить `protator-soak.service`; распаковать архив во временный каталог; скопировать `proxy.lst`, `good_proxies.last`, `proven.idx`, `sites.idx`, `candidates.lst` в `data/` (при необходимости `sites.idx` можно не восстанавливать — он пересоберётся), `config.toml` — в каталог конфигурации; выставить владельца и права; запустить сервис и проверить `/health` (`queue_live`, `queue_proven`), `/ready=200`, свежие heartbeat-и и число `stable` в раздаче.

## 13. Чек-лист перед открытием портов для реальных клиентов

- Слушатели: `server.listen`/`listen_https`/`socks5.listen` по умолчанию на localhost; для выхода наружу осознанно меняйте на `0.0.0.0:port`.
- Аутентификация: `server.proxy_auth` непустой (`user:pass`), `server.require_proxy_auth = true` (открытый старт на внешнем адресе — ошибка; так и оставьте).
- Лимит клиентов: `server.client_rate_limit_per_min` (0 — выключен; перед раскрытием задайте ненулевое значение — счётчик `front_rate_limited_total`).
- Назначения: `server.deny_destinations` (по умолчанию приватные и bogon CIDR; не отключайте без причины).
- TLS прокси-портов: либо `tls_cert_file`/`tls_key_file` (оба вместе), либо автогенерируемый самоподписанный сертификат; ACME/Let's Encrypt в коде отсутствует.
- Цепочка: `chain_proxy` работает только по TCP, socks4/hy2/tuic не чейнятся; для UDP-исходящих — без цепочки.
- Панель управления и раздача: `server.admin_listen` и `[export].listen` остаются на localhost; `admin_token` задан (иначе при привязке к внешнему адресу выводится предупреждение); `alerts.webhook_url` заполнен, иначе алерты только в журнале.
- Проверка: `protator -status`, `load-smoke.sh` до и после смены привязок, затем наблюдать `requests_total`/`served_ok_total`/`serve_failures_total` и `/ready`.

## 13a. Приватные/платные прокси

Положите ссылки/подписку в `config/private.txt` (права `0600`), включите `private.enabled = true`, выберите `mode = "fallback"` (порог `min_public_proven`/`resume_public_proven`) или `"priority"`. Класс сохраняется в `data/private.lst`; такие прокси не выгружаются в export/stable/publish, не вытесняются по `max_proxies` и обходят SLO-паузу. Файл не удаляется автоматически; при ошибке проверки запись остаётся в источнике и перепроверяется.

## 14. Публикация анонимных прокси в GitHub

Публикация вынесена из бинарника во внешний скрипт `deploy/publish_proxies.py` (таймер `protator-publish.timer`, каждые 10 минут). Скрипт читает `http://<admin_listen>/api/proxies?scope=checked&format=jsonl` (токен и адрес берёт из `PROTATOR_CONFIG`, по умолчанию `/opt/protator-soak/config.toml`), оставляет только анонимные `http`/`https`/`socks4`/`socks5` из публичных источников `sites.txt` (без `static://`, `PUBLISH_EXCLUDE_SOURCES` и ручных записей), `ok_total >= PUBLISH_MIN_OK` (по умолчанию 1), без серий ошибок, свежие за 30 минут и с `latency_ms <= PUBLISH_MAX_LATENCY_MS` (10000), до `PUBLISH_MAX_PER_SCHEMA` (500) на схему, пишет снимок (`http.txt`, `https.txt`, `socks4.txt`, `socks5.txt`, `all.txt`, `fast.txt` ≥2 проверок и latency ≤ 2 с, `proxies.json`, `badge.json`, `README.md`, `stats.json`, `LICENSE`) в `PUBLISH_DIR` (по умолчанию `/opt/protator-soak/data/publish/protator-proxies`) и коммитит его в корень orphan-ветки `proxies` того же репозитория `hzcht/protator` (сообщение с `[skip ci]`; переопределяется `LIST_REPO_SLUG`/`LIST_BRANCH`/`LIST_FOLDER`/`LIST_REMOTE`; в `master` остаётся только заглушка `protator-proxies/README.md`). Пустая выборка до 6 часов сохраняет прошлые файлы, после 6 часов README/`stats.json` помечаются stale и один раз отправляется `publish_hold` (webhook из `PROTATOR_ALERT_WEBHOOK` или `[alerts].webhook_url`). Если содержимое не изменилось, коммит не создаётся.

Для удалённого шлюза включите TLS на export (`export.tls_cert_file`/`export.tls_key_file`, оба файла вместе; сертификат должен покрывать имя/IP VPS), `export.token` и в юните gate-sync задайте `PROTATOR_EXPORT_URL=https://vps:8899/`, `PROTATOR_EXPORT_TOKEN` и `PROTATOR_EXPORT_CA=/etc/protator-gate/export-ca.pem` (или системный CA); PAC на этом листенере остаётся для LAN, браузер не отправляет Bearer. При ошибке TLS gate уходит в hold и после порога отправляет отдельный алерт `gate_tls` (а не общий `gate_hold`); app также следит за сроком пары `export.tls_cert_file`/`export.tls_key_file` и шлёт `export_cert_expiry`. Ротация: положите новый сертификат/ключ на VPS, перезапустите protator, обновите `PROTATOR_EXPORT_CA` на хосте gate на новый корневой/промежуточный сертификат (или системный CA), затем `systemctl start protator-gate-sync.service` и проверьте `journalctl -u protator-gate-sync` — состояние должно вернуться в `active`.

Установка на сервере: создать `/etc/protator/publish.env` с правами `0600` и строкой `GITHUB_TOKEN=...` (fine-grained PAT с `contents: write` на репозиторий `hzcht/protator` либо deploy key с write-доступом), скопировать `deploy/protator-publish.service` и `deploy/protator-publish.timer` в `/etc/systemd/system/`, выполнить `systemctl daemon-reload && systemctl enable --now protator-publish.timer`. Без файла токена юнит пропускается (`ConditionPathExists`). Проверка: `python3 /opt/proj/deploy/publish_proxies.py --dry-run`, затем `systemctl start protator-publish.service`, `journalctl -u protator-publish.service -n 5`, на GitHub — ветка `proxies`, файлы в корне ветки; в `master` — заглушка `protator-proxies/README.md`.
