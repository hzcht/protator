# Эксплуатация protator

Protator собирает открытые списки прокси, проверяет кандидатов и отдаёт живые прокси как ротирующий forward-прокси (HTTP, HTTPS/CONNECT, SOCKS5). Все пути в конфиге (`config/`, `data/`) относительные: запускать нужно из корня репозитория или из каталога, где лежат `config/` и `data/`.

## 1. Порты и безопасность

| Порт по умолчанию | Назначение |
|---|---|
| `127.0.0.1:8888` | HTTP forward-прокси (обычные HTTP-запросы и CONNECT для HTTPS) |
| `127.0.0.1:8443` | HTTPS forward-прокси (TLS); самоподписанный сертификат создаётся при старте, если не заданы `tls_cert_file`/`tls_key_file` |
| `127.0.0.1:1080` | SOCKS5 (CONNECT) |
| `127.0.0.1:9090` | Админка: UI, `/health`, `/ready`, JSON API, WebSocket `/ws`; один порт отвечает и по HTTP, и по HTTPS |
| `127.0.0.1:8899` | Раздача списка (`[export]`): `GET /?count=N&format=txt\|json\|singbox\|clash\|xray\|v2rayn&schema=socks5&stable=1`; `format=singbox` требует `stable=1` |

Forward-фронты по умолчанию слушают только loopback. В поставляемом `config/config.toml` включён `server.require_proxy_auth = true`: неаутентифицированный listener на non-loopback адресе — ошибка запуска. Чтобы отдать прокси другим хостам, явно пропишите `listen = "0.0.0.0:..."` и задайте `server.proxy_auth`. При `require_proxy_auth = false` и пустом `proxy_auth` non-loopback bind только пишет предупреждение в лог.

- `server.proxy_auth = ["user:pass"]` — HTTP Basic (`Proxy-Authorization`) для HTTP/HTTPS/CONNECT и RFC 1929 для SOCKS5.
- `server.deny_destinations` — запрет целей по literal IP/CIDR и `localhost` (по умолчанию private/bogon; явный пустой список `[]` отключает ACL). Отказы видны в `destination_denied_total`, ошибки авторизации — в `front_auth_failures_total`.
- `server.admin_token` закрывает все маршруты админки, кроме `/`, `/static/*`, `/health` и `/ready` (заголовок `Authorization: Bearer` или `?token=`). Не публикуйте админку без токена на внешний адрес.
- `server.admin_rate_per_minute` (60) ограничивает изменяющие запросы с одного IP; тело запроса ограничено 64 KiB.
- TLS-сертификат front-порта и админки самоподписанный, если не указаны файлы. Для клиентов `https://`-фронта нужен `-k`/отключение проверки сертификата; браузеры и скраперы обычно используют HTTP-порт с CONNECT.

## 2. Запуск и остановка

### Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\main\start.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\main\start.ps1 -Check   # проверка конфига
powershell -NoProfile -ExecutionPolicy Bypass -File .\main\stop.ps1           # graceful stop
```

`start.ps1` убивает предыдущий экземпляр, при необходимости собирает бинарник (с `-tags with_utls`) и запускает его в фоне. Не запускайте скрипт через пайп (`| Out-File`, `Tee-Object`) или фоновую оболочку с таймаутом: процесс унаследует stdout и умрёт вместе с оболочкой. Для фона используйте `Start-Process` (так делает сам `start.ps1`).

`data/instance_err.log` — stderr-редирект демона, в него дублируются все файловые логи. Перед запуском `start.ps1` вызывает `main/rotate-log.ps1`: файл больше 32 MB (`-MaxErrLogMB`) переименовывается в `.1`, хранятся 2 поколения (`-KeepErrLogs`).

### Ручной запуск (отладка)

```powershell
go run -tags with_utls ./main -config config/config.toml
go run ./main -config config/config.toml -check
```

`-debug` включает подробные строки по сайтам, кандидатам и диалам. При старте в логе появляется `all listeners ready: http=... https=... socks5=... (queue=N)`.

### Linux / systemd

В репозитории лежат `deploy/protator.service` и `deploy/deploy.sh`. Установка:

```bash
sudo install -m 0644 deploy/protator.service /etc/systemd/system/protator.service
sudo systemctl daemon-reload
sudo systemctl enable --now protator
```

Обновление: `REPO=/opt/proj READY_URL=http://127.0.0.1:9090/ready ./deploy/deploy.sh`. Скрипт отказывается собирать из грязного дерева (`ALLOW_DIRTY=1` снимает запрет для отладочной сборки), собирает `bin/protator` через временный файл, проверяет, что установленный бинарник сообщает HEAD (`-version`), проверяет конфиг (`-check`), перезапускает unit (если включён) и ждёт `/ready`.

Проверка после старта:

```bash
curl -fsS http://127.0.0.1:9090/health
```

`/ready` возвращает 200 только при наличии proven-прокси в очереди (`Bucket.ProvenCount`), иначе 503.

## 3. Конфигурация

Все параметры с комментариями — в `config/config.toml`. Значения по умолчанию для отсутствующих ключей задаёт `proxy/config_defaults.go`; при изменении дефолтов меняйте и `config/config.toml`.

Основные секции:

- `[server]` — порты, auth/ACL, таймауты, retries/eviction, pinning, параметры админки. `pick_fresh_window` должен быть больше `storage.revalidate_interval`.
- `[checker]` — воркеры проверки, таймауты, `probe_order`, `self_ip_urls`, `tests_file`, `check_budget`, GeoIP.
- `[collector]` — источники, `state_file`, воркеры, таймауты, лимиты сайтов/кандидатов, `static_links_file`, Playwright (`use_browser=false` по умолчанию).
- `[storage]` — файлы очереди/пула/proven-индекса, интервалы сохранения и ревалидации, `demote_after_fails`, лимиты.
- `[logging]` — каталог и ротация логов.
- `[alerts]` — webhook для watchdog-событий и cooldown.
- `[export]` — read-only раздача списка.

## 4. Источники (`sites.txt`) и шаблоны (`regexp.txt`)

`sites.txt`: одна URL-подпись на строку, `#` — комментарий. Строки нормализуются (github blob → raw), дубликаты убираются. Админка редактирует файл атомарно с `.bak`; коллектор перечитывает его в начале каждого цикла.

- Источники планируются по due-времени и свежему качеству: база — `cycle_sleep`. Неизменённые (304, совпавший SHA-256 тела до извлечения или совпавший fingerprint набора кандидатов с кредами) не эмитятся и уходят в backoff 2x/4x/8x (максимум 6ч); изменённые остаются на базе. Низко-выходные/мёртвые источники ранжируются ниже exploration и опрашиваются в 4 раза реже.
- За цикл берётся не больше `max_sites_per_cycle` источников: `source_explore_percent` слотов зарезервировано за exploration (ещё не опрошенные или непроверенные), остальные идут в порядке срочности due (сильнее просроченные первыми, приоритет источника решает ничьи), с добором из оставшихся due-источников; принудительный wake (`Collect now`) обходит расписание.
- SLO-контроллер притока: при `proven_high_water` (и выше) обычные кандидаты не идут в чекер, а архивируются в candidate pool, поэтому сбор не жжёт проверочный бюджет ради объёма; зашифрованные протоколы (`vless/trojan/ss/hy2/tuic`) продолжают идти для stable-среза и гейта. В паузе ниже высокого порога пропускается детерминированная доля `plain_intake_trickle_percent` (15%) обычных кандидатов, чтобы длинная пауза между low и high не обнуляла приток; на/выше high пауза для обычных кандидатов полная. Латч перепроверяется во время эмита, а обычные кандидаты архивируются и при заполнении общего канала чекера на 1/8 ёмкости — возобновлённый цикл не блокируется на полном канале. При `proven_low_water` (по умолчанию 220) и ниже приток возобновляется. Отложенные считаются в `collector_intake_deferred_total`.
- Извлечение одной страницы детерминированно ограничено 20k уникальных кандидатов (`maxExtractCandidates`) до сэмплирования `max_candidates_per_site`. Стартовые seed'ы ставятся в очередь раньше первого цикла сбора (барьер до 35с), чтобы рестарт не оставлял stable/gate пустыми.
- Состояние источников (ETag/Last-Modified, fingerprint, окно качества, `NextDue` и fingerprint экстрактора — версия алгоритма + хэш `regexp.txt`) атомарно сохраняется в `collector.state_file` (по умолчанию `data/sites.idx`) каждый цикл. Отсутствие файла — холодный старт; удаление файла в простое сбрасывает валидаторы и backoff.
- При смене `regexp.txt` или алгоритма экстрактора сохранённые ETag/Last-Modified и content-fingerprint сбрасываются, `NextDue` обнуляется (источники перепроверяются один раз), телеметрия качества сохраняется.
- После рестарта свежие proofs из `proven.idx` возвращаются в hot-tail (`/ready` снова 200). Startup seed'ы идут первыми (encrypted+proven в начале очереди), а барьер до 35с не даёт fresh-циклу занять `candidate_channel` раньше них.
- Новая успешная проверка существующего прокси засчитывается как ещё один proof (`okTotal`), поэтому восстановленный прокси попадает в stable-выдачу после первой же ревалидации.
- Ошибки фетча классифицируются: 404/410 сразу паркует источник на `site_park_duration` (24ч); captcha/blocked — на столько же после `site_max_fails`; сетевые ошибки дают экспоненциальный backoff от `site_cooldown` до `site_park_duration`; 429 уважает `Retry-After`. Серия фейлов переживает истечение cooldown и сбрасывается только успешным фетчем. После `site_exclude_after` (5) подряд источник исключается из обработки на `site_exclude_duration` (7 дней): пропускается даже принудительным wake, автоматически возвращается по истечении окна; из `sites.txt` не удаляется. Для 404/410 действует более короткий порог `site_not_found_exclude_after` (3). В `/api/sources` видны `fail_kind` и `excluded_until`; сбросить состояние можно в админке или через `/api/sources/cooldown`. Классификация captcha/blocked срабатывает только на HTML-ответах: текстовые/JSON/YAML-подписки со словом «captcha» внутри не паркуются. Источники без единого кандидата за `site_zero_yield_park_cycles` (6) фетчей паркуются на `site_park_duration`; для low-yield источников действует лимит `low_yield_candidates_per_site` (100) кандидатов за цикл. Дефолт `storage.demote_after_fails` — 3.
- Периодическая ревалидация горячая: бюджет прохода сначала выделяется на весь hot-tail, затем на `revalidate_cold_per_pass` (256) самых старых по проверке холодных записей (не более `revalidate_max_per_pass`); re-probe пула идёт только внутри SLO-полосы и только в нижней четверти канала (верхние 75% зарезервированы под свежих кандидатов). Недавний успешный serve внутри `pick_fresh_window` тоже считается proof of life.
- Во время `probe_outage` понижение качества источников заморожено, а время простоя вычитается из trial/live-окон при восстановлении.
- Источники, которые не дают кандидатов после `site_zero_yield_cycles` циклов и опрашиваются сейчас (due now, не cooling и не запаркованы), попадают в gauge `collector_zero_yield_sources` и в лог (раз в 10 минут). Запаркованные по `site_zero_yield_park_cycles` в gauge не входят до следующего срока.
- Автоудаления из `sites.txt` нет: исключённые и запаркованные источники — только состояние расписания. Для периодической чистки владельцу: `./bin/protator -sources | grep -E 'excluded|failing|cooling'` (URL выводятся без userinfo) даёт список `not_found`/`captcha`/`network` для решения; удаление — только после явного решения и бэкапа файла (админка пишет `.bak`), затем опционально `/api/sources/cooldown` для сброса оставшихся.
- Поддерживаются HTML/текстовые списки, share-links (`vless://`, `trojan://`, `ss://`, `hy2://`, `tuic://`), base64-подписки и клиентские конфиги (Xray/V2Ray JSON, sing-box JSON, Clash JSON/YAML).
- `collector.static_links_file` — локальный файл share-links или подписки; перечитывается каждый цикл с source `static://<path>`.

`regexp.txt`: по одному regex на строку, `#` — комментарий. Нужны 1–2 capture groups: две (ip и port в любом порядке) или одна с IP и портом в предшествующем тексте; группы определяются автоматически. Универсальные шаблоны и декодеры (`document.write`, spys XOR, base64) встроены в код. Формат и ограничения описаны в `docs/REGEX.md`.

## 5. Админка и API

Основные маршруты (без токена открыты `/`, `/static/*`, `/health` и `/ready`; остальные требуют `admin_token`, если он задан):

| Маршрут | Назначение |
|---|---|
| `GET /` | UI: Live proxies, Sources, 24h history, sites.txt, Logs |
| `GET /health` | состояние (включая `version`, `commit`, `build_date`, `dirty`), heartbeat-и, метрики, сертификат админки |
| `GET /ready` | 200 при proven-прокси, иначе 503 |
| `GET /api/metrics` | счётчики, rates, gauges (`?format=text` — Prometheus) |
| `GET /api/logs?category=...` | хвост логов `collector`/`checker`/`serve`/`system` |
| `GET /api/config` | действующий конфиг (секреты скрыты) |
| `GET /api/sources` | телеметрия источников |
| `GET /api/proxies?scope=hot\|served\|checked\|all&format=text\|csv\|jsonl` | выборка прокси, фильтры `country`, `asn` |
| `POST /api/proxies/revalidate` | перепроверить выбранные прокси |
| `POST /api/proxies/drop` | удалить выбранные из очереди |
| `GET/POST/DELETE /api/sites` | чтение/правка/удаление источников |
| `POST /api/sources/cooldown` | сбросить cooldown источника |
| `POST /api/collector/wake` | внеочередной цикл коллектора |
| `POST /api/shutdown` | graceful stop (drain, save, flush) |
| `GET /api/stats/history` | 1440 минутных сэмплов для графиков |
| `GET /ws` | WebSocket-обновления (state/delta) |

Профилирование: `/debug/pprof/...` на админ-порту (за токеном).

## 6. Метрики и наблюдаемость

`GET /api/metrics` отдаёт счётчики `proxy.Stats`, rates и gauges. Раз в минуту в лог пишется строка `queue:` с размерами и rate-показателями.

- **Serve funnel**: `dial_ok_total`, `tunnels_established_total`, `first_byte_ok_total`, `served_ok_total`; ошибки `dial_fail_*_total`, вытеснения `evictions_dial_total`/`evictions_serve_total`; задержки `serve_dial_le_*`/`serve_ttfb_le_*`, попытки `serve_attempts_*`, ожидание очереди `serve_queue_waits_total`.
- **Check funnel**: `check_fail_predial_total`, `check_fail_ip_total`, `check_fail_leak_total`, `check_fail_e2e_total`, `check_fail_content_total`, `check_fail_connect_total`, `check_fail_budget_total`; длительности `check_duration_*`; TCP `check_tcp_*`.
- **TLS honesty**: `check_tls_honest_total`, `check_tls_forged_total`, `check_tls_inconclusive_total`; причины `check_tls_inconclusive_dial_total`, `check_tls_inconclusive_timeout_total`, `check_tls_handshake_failed_total`.
- **Ревалидация**: `reval_checked_total`, `reval_dropped_total`, `reval_doubt_total` (провал засчитан как strike, запись не удалена).
- **Проверки**: `fresh_checks_total`/`fresh_checks_passed_total` и `reprobe_checks_total`/`reprobe_checks_passed_total` — разбивка `checks_total` на свежие кандидаты и повторные проверки пула.
- **Пул/очередь**: `reval_*`, `pool_*`, `collector_*` (включая `collector_sites_unchanged_total` и `collector_sites_skipped_not_due_total`), `credentials_*`, `protocol_client_*`, `front_auth_failures_total`, `destination_denied_total`, `export_*`, `webhook_*`, `admin_rate_limited_total`. `cert_alerts_total` считает переходы алертов срока сертификата.

Watchdog-события из stats loop: `empty_queue`, `dial_failures`, `queue_shrink`, `zero_yield`, `reval_doubt`, `probe_outage` (+ однократный `probe_recovered`, когда после простоя снова прошла проверка; счётчик `probe_outages_total`), `cert_expiry` (`warning` за 30 дней до истечения, `critical` после истечения; однократно на уровень, счётчик `cert_alerts_total`). При заданном `[alerts].webhook_url` они отправляются POST-ом JSON `{kind,severity,message,time}` с cooldown на вид события. Тем же форматом шлют алерты скрипты вне процесса: `load-smoke.sh` при любом FAIL шлёт `kind=load_smoke` (`severity=critical`; URL берётся из `PROTATOR_ALERT_WEBHOOK` или `[alerts].webhook_url` конфига), а `protator-gate-sync.py` при удержании `state=hold` дольше `PROTATOR_HOLD_ALERT_SECONDS` (по умолчанию 600 с) шлёт один `kind=gate_hold` (`severity=warning`) на эпизод удержания (`PROTATOR_ALERT_WEBHOOK`; состояние хранится в `PROTATOR_HOLD_STATE`). Без заданного URL алерты только пишутся в журнал.

Логи: `data/logs/{collector,checker,serve,system}.log` с ротацией (`logging.max_bytes`, `logging.keep`); всё дублируется в stderr. Повторяющиеся строки ревалидации (`suspect`/`dropped`) сэмплируются (до 5 в минуту на категорию + итог о подавленных).

## 7. Типовые проблемы

| Симптом | Причина / действие |
|---|---|
| Очередь пуста, `/ready` 503 | Проверьте `/api/sources`, cooldown-ы и лог коллектора; нажмите `Collect now`; при пустом списке источников добавьте рабочие URL в `sites.txt`. |
| Много `dial_fail_*_total` или частое событие `dial_failures` | Умирает пул или проблемы с сетью; проверьте `check_fail_*` и `reval_dropped_total`; при необходимости уменьшите `serve_max_fails`/`serve_retries`. |
| `reval_doubt_total` растёт, `reval_dropped_total` стоит | Проверки нестабильны (тормозят test-сервисы или uplink), а не пул: проверьте `self_ip_urls`/`checkers.toml`, при необходимости увеличьте `demote_after_fails`. |
| `cert_alerts_total` растёт или `/health` показывает `certificate.expired` | Сертификат TLS-фронта (тот же файл использует админка) вошёл в 30-дневное окно или истёк: клиенты HTTPS-фронта начнут получать TLS-ошибку, похожую на смерть пула. Замените `tls_cert_file`/`tls_key_file` и перезапустите (hot-reload нет) или удалите пару для самоподписанного; `-check` отклоняет истёкшую пару. |
| Очередь быстро сокращается | Смотрите `queue_shrink` и `collector_*`: коллектор не успевает или источники умерли; проверьте `max_sites_per_cycle`, `max_candidates_per_site`, `collector.log`. |
| Все запросы 502/ошибка CONNECT | Проверьте `/health` (`queue_live`, `hot`, `proven`), наличие `proxy_auth` у клиента (407), ACL `deny_destinations`, свободные порты и firewall. |
| `front_auth_failures_total` растёт | Клиент не передаёт или неверно передаёт `Proxy-Authorization` (HTTP/HTTPS) / RFC 1929 (SOCKS5). |
| `destination_denied_total` растёт | Клиент пытается ходить на private/loopback адрес или в `deny_destinations`; при необходимости скорректируйте список. |
| Логи ревалидации не пишутся построчно | Это сэмплирование (5 строк/мин + summary); подробности — `-debug`. |
| HTTPS-клиенты ругаются на сертификат `8443` | Самоподписанный сертификат: используйте HTTP-порт с CONNECT или задайте `tls_cert_file`/`tls_key_file`. |

## 8. Обслуживание

- Не удаляйте `data/proxy.lst`, `data/candidates.lst`, `data/good_proxies.last`, `data/proven.idx`, `data/logs/` — это состояние и логи.
- Очередь сохраняется атомарно при изменении (по умолчанию раз в минуту) и при graceful shutdown. Жёсткое убийство процесса теряет до минуты изменений очереди.
- `good_proxies.last` растёт до `storage.good_file_max_lines`, затем атомарно обрезается до новой половины.
- Резервные копии конфигов (`*.bak`) и `config/sites_legacy.txt` не подаются коллектору; `sites_legacy.txt` — исторический дамп.
- На Linux/сервере секреты (proxy-ссылки, `data/`, `config/config.toml`, `.live/`) должны быть доступны только владельцу процесса (права 600/700); systemd-unit ограничивает запись каталогами `data/` и `config/`.
- Перед обновлением бинарника на сервере: `REPO=/opt/proj ./deploy/deploy.sh` (сборка, замена, проверка конфига, рестарт).

## 9. FAQ

**Где менять список источников?** В админке (вкладка `sites.txt`) или вручную в `config/sites.txt`; изменения подхватываются на следующем цикле без перезапуска.

**Как проверить один прокси вручную?** Взять URL из `data/debug_proxies.txt` или `/api/proxies?scope=served` и выполнить `curl -x <scheme>://<host>:<port> https://httpbin.org/ip`.

**Как подключить свои прокси или подписку?** Поддерживаются share-links/подписки в `sites.txt` (включая Xray JSON/Clash YAML) и локальный файл `collector.static_links_file`. Локальные и private-адреса отклоняются checker-ом (bogon filter); интеграционные и live-тесты отключают фильтр полем `allowBogon` у `Checker`, в рабочем конфиге его нет.

**Как сменить порты?** В `config/config.toml` (`[server] listen/listen_https`, `[socks5] listen`, `server.admin_listen`, `[export] listen`) и перезапустить процесс.

**Как остановить без потери очереди?** `stop.ps1` на Windows, `POST /api/shutdown` или SIGTERM/systemd stop на Linux.

## 10. Отдельная подписка для домашнего шлюза

`[export] stable_size = 12` задаёт размер курируемой stable-выборки. `?stable=1` отдаёт только зашифрованные протоколы (`vless`, `trojan`, `ss`, `hy2`, `tuic`) с двумя успешными проверками, без страйков ревалидации/обслуживания, не медленные, без поддельного TLS и с доказательством не старше 30 минут; для VLESS/Trojan обязателен TLS, для Hysteria2/TUIC запрещён `insecure`.

Сортировка: число успешных проверок, затем задержка, свежесть, TLS-honesty и ключ.

`format=singbox` возвращает готовые outbound-объекты sing-box с тегами `pt-<10 hex>`; `format=clash` — YAML-фрагмент `proxies:` для Clash/Mihomo, `format=xray` — JSON `{"outbounds":[...]}` для Xray-core (Hysteria2/TUIC пропускаются), `format=v2rayn` — base64-подписку из share-ссылок. Ответ содержит учётные данные, поэтому слушатель экспорта должен оставаться на loopback.

Туннели обновляются автоматически. `protator-gate-sync.timer` запускает синхронизацию через 30 с после загрузки и затем каждые 2 минуты (`OnBootSec=30s`, `OnUnitActiveSec=2min`, `AccuracySec=15s`); она забирает свежий срез loopback-экспорта, который пересобирается каждые `export.refresh_minutes` (по умолчанию 5 минут). `deploy/deploy.sh` также запускает `protator-gate-sync` сразу после перезапуска протатора (когда скрипт доступен), так что шлюз получает свежий срез не по таймеру, а сразу после готовности сервиса; синхронизация не критична — таймер повторит её по расписанию. Если stable-срез временно пуст (например, рестарт протатора), gate-sync оставляет последний активный конфиг шлюза и пишет `state=hold` вместо fail-closed; fail-closed применяется, только если активного конфига ещё не было. Новый стабильный туннель появляется в шлюзе после ближайшей пересборки экспорта и тика таймера (в худшем случае примерно через 5–7 минут без быстрого запуска). Между синхронизациями `/etc/protator-gate/config.json` — последний удачный снимок; `sing-box` не обращается к экспорту на каждое соединение.

При изменении конфига выполняются `sing-box check`, атомарная замена с `config.json.bak` и перезапуск `protator-gate.service`; без изменений перезапуска нет. Ошибка загрузки, валидации или рестарта сохраняет/откатывает прошлый конфиг. `/var/www/sub/protator.json` перегенерируется автоматически при изменении набора пользователей.

Изолированный шлюз разворачивается из `deploy/gate/` на хосте с основным `sing-box` (`/etc/sing-box/config.json`, `192.168.31.137`):

- `protator-gate-sync.py` опрашивает `http://127.0.0.1:18899/?stable=1&format=singbox&count=1000`, валидирует outbound-объекты, копирует пользователей из основного VLESS inbound и рендерит отдельный `/etc/protator-gate/config.json` (права 0600) для `protator-gate.service`: собственный VLESS inbound на `0.0.0.0:8444`, `urltest` `protator-auto` поверх stable-точек, те же direct-правила (`geosite-ru`, `geoip-ru`, private) и DNS. При пустом stable-списке финальный outbound — `block` (fail-closed).
- Отдельная подписка генерируется в `/var/www/sub/protator.json` (права 0644, профили `protator-<name>`) и не меняет `/var/www/sub/vpn1.json`, основной `sing-box`, Xray, `Auto_Balancer` и провайдерский refresh.
- `protator-gate.service` запускает отдельный `sing-box` с `AF_NETLINK` и `CAP_NET_ADMIN`/`CAP_NET_RAW` (без `CAP_NET_BIND_SERVICE`: порт 8444 > 1024); `vpn-agent` в `inet vpnctl` дропает заблокированные источники также на TCP 8444.

Сервис периодически (по умолчанию раз в `server.smoke_interval = "6h"`) сам проверяет serving-путь: два запроса через локальные HTTP, HTTPS и SOCKS5 фронты на `server.smoke_url` (по умолчанию `http://checkip.amazonaws.com/`, `"off"` отключает). В лог пишется строка `smoke: http=2/2 https=2/2 socks5=2/2`; это же обновляет `requests_total`/`served_ok_total`, чтобы метрики не простаивали в тихие ночи.

Для периодического нагрузочного смоука в `deploy/` лежат `load-smoke.sh`, `protator-load-smoke.service` и `protator-load-smoke.timer` (каждые 12 ч, 200 запросов на фронт через `servertest/stress.sh`). Установка на сервере: скопировать `load-smoke.sh` (или указать `ExecStart` на `/opt/proj/deploy/load-smoke.sh`), `protator-load-smoke.service` и `.timer` в `/etc/systemd/system/`, выполнить `systemctl daemon-reload && systemctl enable --now protator-load-smoke.timer`. Результат каждого прогона дописывается в `data/load-smoke.log` (front, success%, latency, PASS/FAIL); токен и пароль читаются из `config.toml` и не печатаются. Любой FAIL дополнительно отправляется в вебхук алертов (`kind=load_smoke`, `severity=critical`), если он настроен через `PROTATOR_ALERT_WEBHOOK` или `[alerts].webhook_url`. Метрики `check_pass_duration_*` показывают распределение длительности успешных проверок по тем же корзинам, что и `check_duration_*`; хвост 60–230 с стоит мониторить перед изменением `check_budget`/таймаутов стадий.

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
- Число элементов stable-экспорта (тело ответа не выводится): `curl -fsS 'http://127.0.0.1:18899/?stable=1&format=singbox&count=1000' | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'`.
- История автообновлений: `journalctl -u protator-gate-sync.service -n 5 --no-pager`. Синхронизация пишет только `stable`, `profiles`, `state` и факт изменения конфига/подписки, без UUID, паролей и outbound-ссылок.

## 11. Мониторинг (Prometheus)

`GET /api/metrics?format=prometheus` отдаёт плоские счётчики (имена совпадают с JSON `/api/metrics`), размеченные семейства `protator_client_requests_total{front}`, `protator_check_failures_total{stage}`, `protator_dial_failures_by_class_total{class}`, гистограммы `protator_serve_dial_seconds`/`protator_serve_ttfb_seconds` и гейджи `protator_queue_live`/`protator_queue_hot`/`protator_queue_proven`/`protator_pool_candidates`/`protator_goroutines`. Админ-API слушает только loopback и требует токен: пример scrape-задачи лежит в `deploy/prometheus.yml`, токен — в файле с правами `0600` (`credentials_file`), в URL и конфиг его не кладут. Без Prometheus то же можно снимать `curl -sS -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:19090/api/metrics?format=prometheus'` по расписанию. Полезные запросы: `protator_queue_proven`, скорость роста `checks_passed_total`/`checks_total`, `reval_dropped_total`/`reval_checked_total`, `collector_sites_failed_total`, `save_failures_total`, `recovered_panics_total`, `probe_outages_total`; `GET /health` (без токена) даёт beat'ы и `*_stale`, `GET /ready` — 200/503 по proven-слою.

## 12. Бэкап состояния и восстановление

`deploy/backup.sh` снимает согласованный снимок состояния (`data/proxy.lst`, `good_proxies.last`, `proven.idx`, `sites.idx`, `candidates.lst` и `config.toml`) в `PROTATOR_BACKUP_DIR` (по умолчанию `/var/backups/protator`) архивом `protator-<UTC>.tar.gz` с правами `0600`; хранятся последние `PROTATOR_BACKUP_KEEP` (7) архивов. Если задан `PROTATOR_BACKUP_REMOTE` (`user@host:/path/`), архив после записи копируется туда `rsync`. Установка на сервере: скопировать `deploy/backup.sh`, `protator-backup.service` и `protator-backup.timer` в `/etc/systemd/system/` (или указать `ExecStart` на `/opt/proj/deploy/backup.sh`), выполнить `systemctl daemon-reload && systemctl enable --now protator-backup.timer` (ежедневно, `Persistent=true`). Целевой каталог создаётся скриптом; архив содержит секреты из `config.toml`, поэтому каталог и архив должны оставаться недоступными другим пользователям.

Восстановление (проверять на свободной машине/каталоге, не поверх работающего сервиса): остановить `protator-soak.service`; распаковать архив во временный каталог; скопировать `proxy.lst`, `good_proxies.last`, `proven.idx`, `sites.idx`, `candidates.lst` в `data/` (при необходимости `sites.idx` можно не восстанавливать — он пересоберётся), `config.toml` — в каталог конфига; выставить владельца/права; запустить сервис и проверить `/health` (`queue_live`, `queue_proven`), `/ready=200`, свежие beat'ы и `stable` в экспорте.

## 13. Чек-лист раскрытия фронтов (перед реальными клиентами)

- Слушатели: `server.listen`/`listen_https`/`socks5.listen` по умолчанию на loopback; для выхода наружу осознанно менять на `0.0.0.0:port`.
- Аутентификация: `server.proxy_auth` непустой (`user:pass`), `server.require_proxy_auth = true` (открытый не-loopback старт — ошибка, так и оставить).
- Лимит клиентов: `server.client_rate_limit_per_min` (0 выключено; перед раскрытием задать ненулевое значение — счётчик `front_rate_limited_total`).
- Назначения: `server.deny_destinations` (по умолчанию приватные/bogon CIDR; не отключать без причины).
- TLS фронта: либо `tls_cert_file`/`tls_key_file` (оба вместе), либо автогенерируемый self-signed; ACME/Let's Encrypt в коде отсутствует.
- Цепочка: `chain_proxy` только TCP, socks4/hy2/tuic не чейнятся; для UDP-исходящих — без цепочки.
- Админка и экспорт: `server.admin_listen` и `[export].listen` остаются на loopback; `admin_token` задан (иначе предупреждение при не-loopback привязке); `alerts.webhook_url` заполнен, иначе алерты только в логе.
- Проверка: `protator -status`, `load-smoke.sh` до/после смены биндов, затем наблюдать `requests_total`/`served_ok_total`/`serve_failures_total` и `/ready`.
