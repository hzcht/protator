# Эксплуатация protator

Protator собирает открытые списки прокси, проверяет кандидатов и отдаёт живые прокси как ротирующий forward-прокси (HTTP, HTTPS/CONNECT, SOCKS5). Все пути в конфиге (`config/`, `data/`) относительные: запускать нужно из корня репозитория или из каталога, где лежат `config/` и `data/`.

## 1. Порты и безопасность

| Порт по умолчанию | Назначение |
|---|---|
| `0.0.0.0:8888` | HTTP forward-прокси (обычные HTTP-запросы и CONNECT для HTTPS) |
| `0.0.0.0:8443` | HTTPS forward-прокси (TLS); самоподписанный сертификат создаётся при старте, если не заданы `tls_cert_file`/`tls_key_file` |
| `0.0.0.0:1080` | SOCKS5 (CONNECT) |
| `127.0.0.1:9090` | Админка: UI, `/health`, `/ready`, JSON API, WebSocket `/ws`; один порт отвечает и по HTTP, и по HTTPS |
| `127.0.0.1:8899` | Раздача списка (`[export]`): `GET /?count=N&format=txt\|json&schema=socks5` |

Forward-фронты по умолчанию открыты. При запуске без `server.proxy_auth` на non-loopback адресе в лог пишется предупреждение; `server.require_proxy_auth = true` превращает такую конфигурацию в ошибку запуска.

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

`start.ps1` убивает предыдущий экземпляр, собирает бинарник (с `-tags with_utls`) при необходимости и запускает его в фоне. Не запускайте скрипт через пайп (`| Out-File`, `Tee-Object`) или фоновую оболочку с таймаутом: процесс унаследует stdout и будет убит вместе с оболочкой. Для фонового запуска используйте `Start-Process` (как это делает сам `start.ps1`).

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

Обновление: `REPO=/opt/proj READY_URL=http://127.0.0.1:9090/ready ./deploy/deploy.sh`. Скрипт собирает `bin/protator`, атомарно заменяет бинарник, проверяет конфиг (`-check`), перезапускает unit (если включён) и ждёт `/ready`.

Проверка после старта:

```powershell
Invoke-RestMethod http://127.0.0.1:9090/health
```

`/ready` возвращает 200 только при наличии proven-прокси в очереди (`Bucket.ProvenCount`), иначе 503.

## 3. Конфигурация

Все параметры с комментариями — в `config/config.toml`. Значения по умолчанию для отсутствующих ключей задаёт `proxy/config_defaults.go`; при изменении дефолтов меняйте и `config/config.toml`.

Основные секции:

- `[server]` — порты, auth/ACL, таймауты, retries/eviction, pinning, параметры админки. `pick_fresh_window` должен быть больше `storage.revalidate_interval`.
- `[checker]` — воркеры проверки, таймауты, `probe_order`, `self_ip_urls`, `tests_file`, `check_budget`, GeoIP.
- `[collector]` — источники, воркеры, таймауты, лимиты сайтов/кандидатов, `static_links_file`, Playwright (`use_browser=false` по умолчанию).
- `[storage]` — файлы очереди/пула/proven-индекса, интервалы сохранения и ревалидации, `demote_after_fails`, лимиты.
- `[logging]` — каталог и ротация логов.
- `[alerts]` — webhook для watchdog-событий и cooldown.
- `[export]` — read-only раздача списка.

## 4. Источники (`sites.txt`) и шаблоны (`regexp.txt`)

`sites.txt`: одна URL-подпись на строку, `#` — комментарий. Строки нормализуются (github blob → raw), дубликаты убираются. Админка редактирует файл атомарно с `.bak`; коллектор перечитывает его в начале каждого цикла.

- Источники обходятся в порядке приоритета по телеметрии; за цикл берётся не больше `max_sites_per_cycle`.
- Ошибки фетча переводят источник в cooldown (`site_cooldown`) после `site_max_fails`; сбросить cooldown можно в админке или через `/api/sources/cooldown`.
- Источники, которые не дают кандидатов после `site_zero_yield_cycles` циклов, попадают в gauge `collector_zero_yield_sources` и в лог (раз в 10 минут).
- Поддерживаются HTML/текстовые списки, share-links (`vless://`, `trojan://`, `ss://`, `hy2://`, `tuic://`), base64-подписки и клиентские конфиги (Xray/V2Ray JSON, sing-box JSON, Clash JSON/YAML).
- `collector.static_links_file` — локальный файл share-links или подписки; перечитывается каждый цикл с source `static://<path>`.

`regexp.txt`: по одному regex на строку, `#` — комментарий. Нужны 1–2 capture groups (ip+port в любом порядке). Универсальные шаблоны и декодеры (`document.write`, spys XOR, base64) встроены в код. Формат и ограничения описаны в `docs/REGEX.md`.

## 5. Админка и API

Основные маршруты (кроме `/health` и `/ready` требуют `admin_token`, если он задан):

| Маршрут | Назначение |
|---|---|
| `GET /` | UI: Live proxies, Sources, 24h history, sites.txt, Logs |
| `GET /health` | состояние, heartbeat-и, метрики, сертификат админки |
| `GET /ready` | 200 при proven-прокси, иначе 503 |
| `GET /api/metrics` | счётчики, rates, gauges (`?format=text` — Prometheus) |
| `GET /api/logs?category=...` | хвост логов `collector`/`checker`/`serve`/`system` |
| `GET /api/config` | действующий конфиг (секреты скрыты) |
| `GET /api/sources` | телеметрия источников |
| `GET /api/proxies?scope=hot\|served\|checked\|all&format=txt\|csv\|jsonl` | выборка прокси, фильтры `country`, `asn` |
| `POST /api/proxies/revalidate` | перепроверить выбранные прокси |
| `POST /api/proxies/drop` | удалить выбранные из очереди |
| `GET/POST/DELETE /api/sites` | чтение/правка/удаление источников |
| `POST /api/sources/cooldown` | сбросить cooldown источника |
| `POST /api/collector/wake` | внеочередной цикл коллектора |
| `POST /api/shutdown` | graceful stop (drain, save, flush) |
| `GET /api/stats/history` | 1440 минутных сэмплов для графиков |
| `GET /ws` | WebSocket-обновления (state/update) |

Профилирование: `/debug/pprof/...` на админ-порту (за токеном).

## 6. Метрики и наблюдаемость

`GET /api/metrics` отдаёт счётчики `proxy.Stats`, rates и gauges. Раз в минуту в лог пишется строка `queue:` с размерами и rate-показателями.

- **Serve funnel**: `dial_ok_total`, `tunnels_established_total`, `first_byte_ok_total`, `served_ok_total`; ошибки `dial_fail_*_total`, вытеснения `evictions_dial_total`/`evictions_serve_total`; задержки `serve_dial_le_*`/`serve_ttfb_le_*`, попытки `serve_attempts_*`, ожидание очереди `serve_queue_waits_total`.
- **Check funnel**: `check_fail_predial_total`, `check_fail_ip_total`, `check_fail_leak_total`, `check_fail_e2e_total`, `check_fail_content_total`, `check_fail_connect_total`, `check_fail_budget_total`; длительности `check_duration_*`; TCP `check_tcp_*`.
- **Ревалидация**: `reval_checked_total`, `reval_dropped_total`, `reval_doubt_total` (провал засчитан как strike, запись не удалена).
- **Проверки**: `fresh_checks_total`/`fresh_checks_passed_total` и `reprobe_checks_total`/`reprobe_checks_passed_total` — разбивка `checks_total` на свежие кандидаты и повторные проверки пула.
- **Пул/очередь**: `reval_*`, `pool_*`, `collector_*`, `credentials_*`, `protocol_client_*`, `front_auth_failures_total`, `destination_denied_total`, `export_*`, `webhook_*`, `admin_rate_limited_total`. `cert_alerts_total` считает переходы алертов срока сертификата.

Watchdog-события из stats loop: `empty_queue`, `dial_failures`, `queue_shrink`, `zero_yield`, `reval_doubt`, `probe_outage` (+ однократный `probe_recovered`, когда после простоя снова прошла проверка; счётчик `probe_outages_total`), `cert_expiry` (`warning` за 30 дней до истечения, `critical` после истечения; однократно на уровень, счётчик `cert_alerts_total`). При заданном `[alerts].webhook_url` они отправляются POST-ом JSON `{kind,severity,message,time}` с cooldown на вид события.

Логи: `data/logs/{collector,checker,serve,system}.log` с ротацией (`logging.max_bytes`, `logging.keep`); всё дублируется в stderr. Повторяющиеся строки ревалидации (`suspect`/`dropped`) сэмплируются (до 5 в минуту на категорию + итог о подавленных).

## 7. Типовые проблемы

| Симптом | Причина / действие |
|---|---|
| Очередь пуста, `/ready` 503 | Проверьте `/api/sources`, cooldown-ы и лог коллектора; нажмите `Collect now`; при пустом списке источников добавьте рабочие URL в `sites.txt`. |
| Много `dial_fail_failures`/`dial_fail_*` | Умирает пул или проблемы с сетью; проверьте `check_fail_*` и `reval_dropped_total`; при необходимости уменьшите `serve_max_fails`/`serve_retries`. |
| `reval_doubt_total` растёт, `reval_dropped_total` стоит | Проверки нестабильны (тормозят test-сервисы или uplink), а не пул: проверьте `self_ip_urls`/`checkers.toml`, при необходимости увеличьте `demote_after_fails`. |
| `cert_alerts_total` растёт или `/health` показывает `certificate.expired` | Сертификат TLS-фронта вошёл в 30-дневное окно или истёк: HTTPS-апы начнут падать с TLS-ошибкой, похожей на смерть пула. Замените `tls_cert_file`/`tls_key_file` и перезапустите (hot-reload нет) или удалите пару для самоподписанного; `-check` отклоняет истёкшую пару. |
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

**Как подключить свои прокси или подписку?** Поддерживаются share-links/подписки в `sites.txt` (включая Xray JSON/Clash YAML) и локальный файл `collector.static_links_file`. Локальные и private-адреса отклоняются checker-ом (bogon filter); для тестов используется `allowed / live` harness.

**Как сменить порты?** В `config/config.toml` (`[server] listen/listen_https`, `[socks5] listen`, `server.admin_listen`, `[export] listen`) и перезапустить процесс.

**Как остановить без потери очереди?** `stop.ps1` на Windows, `POST /api/shutdown` или SIGTERM/systemd stop на Linux.
