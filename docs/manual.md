# Справочник ARGUS

Установка за одну команду и обзор — в [README](../README.ru.md).

Единый журнал событий и корреляция на ClickHouse. Коллекторы снимают события с NGFW,
EDR/XDR, Kubernetes, CI/CD, NetFlow, syslog и телеметрии хостов, нормализуют их в одну
схему события (субъект · объект · действие · узел · сеанс · значение) и коррелируют
правилами из git. Правило безопасности и правило эксплуатации пишутся одинаково:
«20 отказов SSH на узле за полчаса» и «диск занят больше 90 % три замера подряд» —
один язык, одна лента инцидентов, одна отработка. Каждый инцидент может получить разбор
языковой модели (локальной, с редакцией ПДн); внешний агент подключается через подписанные
вебхуки и API. Wazuh подключается как модуль, а не как центр системы. Комплаенс — Policy-as-Code
на OPA/Rego.

Поток данных: источники → `collector` (Go) → `argus.events` → `engine` (Go): правила →
инциденты → уведомления, вебхуки, LLM-разбор → консоль `web` (Next.js) за Caddy `:8443`.
Внешние агенты получают подписанные вебхуки и читают журнал через `argus-mcp` или
`GET /api/v1/log`. Поверх журнала строится паспорт сотрудника: срез по человеку
за период с учётом времени действия его алиасов (`/actors`). Схема — в [docs/architecture.svg](architecture.svg).

## Компоненты

- `collector/` — Go. Приёмник событий: syslog RFC 5424/3164 с разбором CEF
  (Check Point, PAN-OS, Kaspersky, CrowdStrike…) и LEEF (UserGate, Ideco), NetFlow v9 /
  IPFIX с кэшем шаблонов, вебхуки Kubernetes audit и GitLab (audit streaming,
  system hooks, pipeline). Всё нормализуется в единую схему `argus.events`
  (субъект · объект · действие · узел · сеанс), источник классифицируется по вендору
  (`collector.yml`), события с e-mail/телефонами и источники с `pii: true`
  помечаются флагом ПДн. Что ClickHouse не принял — в `argus.ingest_rejects` (30 дней).
  Перед отправкой в ClickHouse батчи сохраняются в дисковую очередь
  `collector-state:/state/spool`; после перезапуска незавершённые батчи
  отправляются повторно. Успешный ответ вебхука означает, что батч уже записан
  на диск. При заполнении очереди HTTP возвращает `503` с `Retry-After`, а
  TCP/TLS-источники получают обратное давление. UDP не подтверждает доставку.
  До записи на диск `SINK_PENDING_ROWS` задаёт вместимость канала в событиях,
  а `SINK_PENDING_BYTES` (по умолчанию 512 МиБ) ограничивает их оценочный размер
  по `Event.ApproxSize()`, включая зарезервированные места и текущий батч.
  При заполнении приём ждёт освобождения места. UDP при этом может потерять
  входящие пакеты. Одно событие крупнее лимита проходит через пустой буфер
  и сразу отправляется на диск. В лимит не входят память слушателей и ожидающих
  отправителей. HTTP пишет сразу в дисковую очередь. Её отдельный лимит
  `SINK_SPOOL_BYTES` должен вмещать самый большой сериализованный батч.
  Оценку загрузки и предел показывают метрики `argus_collector_queue_bytes`
  и `argus_collector_queue_capacity_bytes`.
  После аварии возможен повтор последнего батча, поэтому при анализе сырых
  событий учитывайте семантику «как минимум один раз». Если батч проход за проходом
  возвращается в очередь без прогресса (ClickHouse отвечает, но не принимает),
  коллектор считает это застреванием: `argus_collector_spool_head_stuck_seconds`,
  `argus_collector_sink_stalled_passes_total`, а дольше `SINK_STALL_AFTER` (10m; `0` —
  выключено) — ERROR в журнал и событие `argus.collector` / `collector.sink_stalled`,
  инцидент `a41c-ops-066` (закрывается событием `collector.sink_recovered`). События
  доставляются по одному за такт и по порядку, недоставленные ждут следующего такта. После
  старта коллектор, как только застрявших батчей нет, один раз шлёт `sink_recovered`
  (`attrs.startup=1`): инцидент, открытый до перезапуска, не остаётся висеть. Батчи,
  поднятые из spool при старте, считаются стоящими с момента старта, пока их не запишут
  или не сократят: восстановление после рестарта — только после настоящего прогресса.
- `engine/` — Go. Ядро корреляции: Sigma-подобные правила из `rules/*.yml`
  (selection / filter / threshold с окнами и distinct), инциденты со статусами
  отработки, LLM-аналитик по строгой JSON-схеме за интерфейсом `analyst.Backend`
  (бэкенды `openai-compatible` — Ollama, vLLM, OpenAI и совместимые — и `mock`; профиль
  `on-prem-strict` с `egress: deny` проверяет резолв хоста), редакцией ПДн и порогом
  уверенности, Telegram/e-mail и подписанные вебхуки. Материализует события `identity.alias`
  и `identities.yml` в карту идентичностей для паспорта. `argus rules test` гоняет правила по записанному
  трафику (`fixtures/events/*.ndjson`, ожидания в `rules/tests/`).
- `rules/` — правила корреляции как файлы в git: `rules/*.yml` — нейтральные к вендору,
  `rules/ops/` — эксплуатация (диск, тишина узла), `rules/wazuh/` — на алертах Wazuh;
  `fixtures/` — записанный трафик и телеметрия для `argus rules test`.
  В проде движок берёт эти правила из своего образа (`RULES_DIR=/usr/share/argus/shipped/rules`):
  версия правил всегда равна версии движка, и обновление кода на хосте не меняет их под
  работающим старым движком. Свои правила — каталог `rules.d/` (`ARGUS_USER_RULES_DIR`, роль
  `argus` — `/etc/argus/rules.d`); правило там с `id` поставляемого отвергается
  (`argus.system` / `rules.rejected`, метрика `argus_engine_rules_rejected`). Стенд
  (`make up-dev`) по-прежнему монтирует `./rules` — правки видны без пересборки.
- `shipper/` — Rust, модуль Wazuh. Тейлит `/var/ossec/logs/alerts/alerts.json` (NDJSON),
  переживает ротацию и усечение файла, ведёт чекпоинт (inode+offset), пишет батчами в
  `argus.wazuh_alerts`.
- `policyd/` — Go, модуль Wazuh. Раз в `POLICY_POLL_INTERVAL` (5m) забирает агентов и SCA-результаты из
  API менеджера (JWT через `POST /security/user/authenticate`), прогоняет через встроенный
  OPA, вердикты (с полем `status`) кладёт в `argus.policy_verdicts` и отдаёт на
  `:8080/verdicts` (bearer `POLICYD_TOKEN`, если задан).
- `policies/` — Rego-политики с юнит-тестами; пороги в `config.json`.
- `clickhouse/migrations/` — версионированная схема. SQL-файлы по порядку
  применяются сервисом `migrator` (журнал — `argus.schema_migrations`). `events` и
  `wazuh_alerts` — TTL 180 дней, `policy_verdicts` — 90, почасовой агрегат
  `wazuh_alerts_hourly` (materialized view) — 2 года.
- `dashboards/` — provisioned-дашборды конструктора консоли (JSON-модель):
  «ARGUS Overview», WAF и, в модуле Wazuh, «Источник Wazuh», FIM, SCA. Свои строятся в консоли:
  панели timeseries / bar / stat / table, SQL к ClickHouse с макросами `$__timeFilter`,
  `$__timeInterval`, сетка 24 колонки, экспорт/импорт JSON. Запросы панелей
  выполняются от пользователя `argus_ro` (`readonly=1`, лимиты неизменяемы).
- `web/` — консоль на Next.js + shadcn/ui: вход (пароль + опциональный TOTP 2FA, SSO),
  обзор, «Инциденты» (лента, карта, вердикты движка и агентов, отработка), «Журнал»
  (все источники, live-tail), «Субъекты» (паспорт сотрудника по алиасам с интервалами), «Поиск», «Источники» (живость коллекторов, EPS, доля ПДн),
  «Правила», «Дашборды», настройки; REST API `/api/*` и `/api/v1/log` для агентов.
  В «Источниках» панель коллекторов фильтруется отдельно от ленты: «Есть события» —
  хотя бы одно событие за последний час, «Без событий» — ровно ноль за час. Это не
  статус живости: он по-прежнему определяется ритмом источника. Кнопка «Фильтры»
  открывает последний приём (UTC), события за час и EPS за 60 с; условия применяются
  кнопкой или Enter, «Отмена» и Escape отбрасывают изменения. Пустая граница не
  ограничивает выборку, `0` — действующий порог. Если у последнего приёма задано
  только «До», берутся сутки перед этой датой. Применённые условия можно снять
  по одному или сбросить все; выбранный источник и окно ленты сохраняются.
  Состояние хранится в URL (`seen_from/to`, `events_min/max`, `eps_min/max`),
  поэтому работают закладки и кнопка браузера «Назад».
  Разделы модуля Wazuh (алерты, CVE, MITRE ATT&CK, политики, агенты, управление
  менеджером) появляются при `ARGUS_INTEGRATION_WAZUH=1`.
- `mcp/` — `argus-mcp`: MCP-сервер для агентов (Claude Code, Cursor) поверх API консоли,
  профили `full` и `triage` (редакция, псевдонимы, только точные фильтры).
- `caddy/` — TLS-терминация (своя сборка Caddy на текущем Go): консоль `:8443`, вебхуки коллектора `:8089`.

## Запуск

```sh
./scripts/argus init        # .env (права 600) со всеми секретами + make up
./scripts/argus init --with-wazuh   # то же плюс модуль Wazuh (shipper, policyd, разделы консоли); --without-wazuh — выключить
make demo                   # записанный трафик и неделя субъектов → инциденты и паспорта за полминуты
```

Посмотреть продукт на демо-данных — `./scripts/argus quickstart`: готовые образы версии из
реестра, `CONSOLE_HOST=localhost`, запись трафика и пароль консоли в конце. На каталог с уже
настроенным `.env` команда не действует. Если порт 8443 занят, выберите другой:
`ARGUS_CONSOLE_PORT=18443 ./scripts/argus quickstart` — порт запишется в `.env` и сохранится при
повторном запуске.

`install.sh` в корне репозитория скачивает последний выпуск в `./argus` и ставит ARGUS на готовых
образах, без `make` и сборки; `--host ИМЯ` задаёт адрес консоли. С `--demo` вместо этого запускает
`quickstart`. Готовую установку не обновляет (раздел «Обновление»), а повторный запуск сохраняет её
настройки. Скрипт останавливается, ничего не меняя, если имя проекта compose занято установкой из
другого каталога, если есть тома, которые не принадлежат этому каталогу, если заняты нужные порты или
если этот проект уже устанавливает другой процесс. Проверяется каждый существующий том итоговой
конфигурации, в том числе внешний из `docker-compose.override.yml`: он должен быть подключён к
контейнеру, запущенному из этого каталога, или записан в `.argus-install` (имена и время создания томов,
путь каталога и случайный номер установки, без секретов). Недостающие тома команда создаёт сама с меткой
этого номера, поэтому сорванный запуск (нет места, процесс убит) можно просто повторить; так же создаёт
недостающий том `backup.sh`. Если ни того ни другого нет — установка старая, контейнеры удалены, тома
перенесены, — или каталог переместили (`mv`), один раз подтвердите ключом `--adopt`, что данные её. У
копии каталога (`cp -r`) данные чужие. Если `driver` или `driver_opts` в конфигурации не те, что у
готового тома, запуск останавливается: Docker их не применит; с `--adopt` можно запустить как есть, пока
они расходятся — каждый раз. Имя проекта не должно зависеть от версии и других настроек, которые меняет
сама установка. Так же проверяют тома `argus init` (без `--no-up`), `argus quickstart` и `argus
upgrade`; `make up`, `make deploy` и `docker compose up` — нет.

«Готово» — когда ответили движок, коллектор, консоль и Caddy (`ARGUS_WAIT` — сколько секунд ждать,
180). Нужен Docker Compose 2.18 или новее. Версия образов записывается в `.env` (`APP_VERSION`), поэтому простые
команды `docker compose` берут установленные образы; переменная окружения важнее.

`argus init` генерирует пароли семи пользователей ClickHouse, `ENGINE_TOKEN`,
`ARGUS_INGEST_TOKEN`, `ARGUS_API_TOKEN`, `ARGUS_MCP_HTTP_TOKEN`,
`ARGUS_PSEUDONYM_KEY`, `POLICYD_TOKEN`,
`BACKUP_KEY` (`openssl rand -hex 24`), существующие значения не трогает — его можно
повторять при апгрейде, чтобы дописать новые переменные. Пароль API менеджера Wazuh
(`WAZUH_API_PASSWORD`) при включённом модуле впишите руками. Без секретов compose не стартует
(`${VAR:?}` с подсказкой), а `migrator` отказывает на паролях `argus`, `argus-*`,
`change-me*`. `make up` больше не генерирует демо-данные — это `make demo`.

Консоль: <https://localhost:8443> (Caddy, внутренний CA; без TLS — <http://127.0.0.1:3001>
с `SESSION_SECURE=false`). Открывать по имени или адресу сервера — задайте его в `CONSOLE_HOST`
(`.env`): Caddy выпустит на него сертификат и будет отдавать его клиентам без SNI (`default_sni`),
иначе обращение по IP завершится ошибкой TLS. Пароль пользователя `admin` генерируется при первом старте
и лежит в томе `web-auth`:

```sh
docker compose exec web cat /data/admin-password.txt
```

Смените его на странице «Настройки» — файл после этого удаляется (политика паролей как
у wazuh-passwords-tool: 8–64 символа, заглавная, строчная, цифра и один из `.*+?-`).
Если стартовый пароль утерян, остановите консоль и сбросьте только пароль `admin`
(пользователи и 2FA сохранятся):

```sh
docker compose stop web
docker compose run --rm --no-deps --entrypoint node web /app/reset-admin-password.cjs
docker compose up -d web
docker compose exec web cat /data/admin-password.txt
```

Новый пароль снова потребуется сменить при первом входе. В консоли код 2FA
запрашивается только после верного пароля, если она включена у этого пользователя.

Развёртывание на сервер через Ansible — роль `deploy/ansible/roles/argus` и плейбук
`deploy/ansible/argus.yml` ([описание](../deploy/ansible/README.md)): код, тома данных, `.env` с
секретами на хосте, `make up`, ожидание готовности, cron бэкапа.

Стенд без секретов — `make up-dev`: дефолты из `.env.dev` и `docker-compose.dev.yml`
(`ARGUS_DEV=1`: приём без токена, слабые пароли только предупреждение). В бою этот
режим не используется.

Демо-данные — `fixtures/events/*.ndjson` и, для модуля Wazuh, `./sample/alerts.json`; в бою
укажите в `.env` `WAZUH_ALERTS_DIR=/var/ossec/logs/alerts` (каталог, не файл — bind-mount файла
пришпиливает inode и прячет ротацию) и доступ до API менеджера для policyd.
Без живого менеджера policyd просто логирует ошибку и ждёт.

## Пользователи ClickHouse, сети, порты

Админ ClickHouse (`CLICKHOUSE_USER`/`CLICKHOUSE_PASSWORD`) нужен только `migrator`'у.
Он применяет миграции и заводит служебных пользователей (пароли уходят в ClickHouse
как `sha256(password + salt)`, в SQL и argv не попадают; гранты декларативны —
`REVOKE ALL`, затем ровно перечисленное):

| Пользователь | Кто | Права |
|---|---|---|
| `argus_ro` | панели дашбордов | `SELECT argus.*` кроме пометок IP и контактов сотрудников (`console_user_contacts`); `readonly=1`, `max_execution_time=20`, `max_memory_usage=2G`, `max_rows_to_read=500M`, `max_result_rows=5000` + `result_overflow_mode=break`, не больше 4 запросов разом — всё в профиле и неизменяемо; консоль настроек в запросе не передаёт и пускает не больше 3 панелей разом — на один процесс, несколько экземпляров консоли делят лимит 4 |
| `argus_console` | консоль | `SELECT argus.*` + `INSERT` в `incidents`, `console_rule_mutes`, `rule_exceptions`, `console_audit`, `console_dashboards`, `console_settings`, `console_user_contacts`; DDL закрыт |
| `argus_collector` | коллектор | `INSERT` в `events`, `collector_health` (+ цель MV `collector_health_log`), `ingest_rejects` |
| `argus_shipper` | шиппер | `INSERT` в `wazuh_alerts` (+ цели MV `wazuh_alerts_hourly`, `events`) |
| `argus_policyd` | policyd | `INSERT` в `policy_verdicts` |
| `argus_engine` | движок | `SELECT argus.*`, `INSERT` в `incidents`, `incident_state_events`, `rule_exceptions`, `incident_verdicts`, `response_log`; `SELECT system.disks` |

У пишущих сервисов `allow_ddl=0` и потолки времени/памяти (`MAX`), у которых сервис
может ужесточить, но не снять. `SOURCES`/`HOST` не ограничиваются — подсеть compose
динамическая.

Сети compose: `data` (`internal: true` — ClickHouse и все, кто к нему ходит; наружу
трафика нет), `edge` (Caddy ↔ web / collector), `egress` (движок — Wazuh API,
облачный профиль LLM, Telegram; policyd и web — Wazuh API; collector — pull-источники;
mcp → web). Все сервисы: `cap_drop ALL`, `no-new-privileges`, read-only ФС (кроме
ClickHouse), `tmpfs` под `/tmp`, лимиты pid и памяти. ClickHouse наружу не публикуется —
с хоста к нему `docker compose exec clickhouse clickhouse-client`.

| Порт | Что | Кому |
|---|---|---|
| `8443/tcp` | консоль, TLS (Caddy); порт на хосте меняет `ARGUS_CONSOLE_PORT` | операторы, MCP по `ARGUS_API_TOKEN` |
| `8089/tcp` | `https://…/ingest/*` — вебхуки коллектора, TLS (Caddy → collector:8088) | k8s audit, GitLab, Harbor, Argo CD, NDJSON |
| `5514/udp+tcp` | syslog CEF/LEEF | NGFW, EDR, Jenkins |
| `6514/tcp` | syslog TLS (RFC 5425); включается `SYSLOG_TLS_ADDR=:6514` + сертификат в `./collector/certs` | NGFW с TLS, NXLog/Winlogbeat |
| `2055/udp` | NetFlow v9 / IPFIX (`NETFLOW_EXPORTERS` — allow-list) | роутеры |
| `127.0.0.1:8088` | HTTP коллектора: `/metrics`, `/healthz`, replay | только localhost |
| `127.0.0.1:8090`, `:8080` | `/metrics`/`/healthz` движка, policyd | только localhost |
| `127.0.0.1:3001` | консоль без TLS | только localhost |
| `127.0.0.1:18095` | MCP по HTTP (профиль `mcp`) | только localhost |

`INGEST_BIND` ограничивает интерфейс для 6514/8089 (по умолчанию `0.0.0.0`).

## Коллекторы и правила

### ARGUS и конвейеры доставки: Vector, Fluent Bit, Filebeat

ARGUS не заменяет конвейер доставки логов. Vector, Fluent Bit или Filebeat решают задачу
«собрать с хостов, разобрать, доставить»; ARGUS начинается там, где они заканчивают: единая
схема события, хранение в ClickHouse, корреляция правилами, инциденты с отработкой, паспорт
сотрудника и API для агентов. В контуре, где конвейер уже стоит, правильная связка — он
собирает и приводит события к схеме ARGUS, а в коллектор ARGUS идут только протоколы, которые
конвейер не разбирает: CEF/LEEF от NGFW, NetFlow, вебхуки Kubernetes и CI.

Пример для Vector: `sshd` из journald → схема ARGUS → `POST /ingest/events` (NDJSON, токен приёма).

```toml
[sources.journal]
type = "journald"
include_units = ["ssh"]

[transforms.argus]
type = "remap"
inputs = ["journal"]
source = '''
  . = {
    "ts": format_timestamp!(.timestamp, "%Y-%m-%d %H:%M:%S%.3f"),
    "source": "vector.sshd",
    "source_class": "syslog",
    "vendor": "openssh", "product": "sshd",
    "node": .host,
    "raw": .message,
    "attrs": {}
  }
  m, err = parse_regex(.raw, r'^(?P<outcome>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)')
  if err == null {
    .action = "auth.ssh"
    .outcome = if m.outcome == "Accepted" { "success" } else { "failure" }
    .actor_name = m.user
    .actor_kind = "user"
    .src_ip = m.ip
    .src_port = to_int!(m.port)
    .attrs.method = m.method
    .severity = if .outcome == "failure" { 5 } else { 2 }
  } else {
    .action = "syslog.sshd"
    .object = .raw
  }
'''

[sinks.argus]
type = "http"
inputs = ["argus"]
uri = "https://argus.example.org:8089/ingest/events"
method = "post"
encoding.codec = "json"
framing.method = "newline_delimited"
batch.max_events = 500
request.headers.X-Argus-Token = "${ARGUS_INGEST_TOKEN}"
tls.ca_file = "/etc/vector/argus-ca.crt"
```

Поля схемы: `ts` (`YYYY-MM-DD HH:MM:SS.mmm`, UTC), `source`, `source_class`, `action`, `outcome`,
`severity` 0–10, `actor_name`/`actor_kind`, `object`, `node`, `session_id`, `src_ip`/`dst_ip`,
`src_port`/`dst_port`, `proto`, `bytes`, `packets`, `value`/`unit`, `pii`, `attrs` (строки), `raw`.
Отсутствующие поля заполняются умолчаниями; телеметрия (`disk.usage` с `value`) и алиасы
(`identity.alias`) идут тем же путём — Vector с источником `host_metrics` или `exec` закрывает
и это без отдельного агента.

```sh
make replay                                   # залить записанный трафик → инциденты за полминуты
./scripts/argus rules test                    # тесты правил (rules/tests/*.yml)
./scripts/argus rules test --replay fixtures/events/august.ndjson
./scripts/argus rules test --replay fixtures/events/telemetry.ndjson
./scripts/argus rules test --replay fixtures/events/listed-service-access.ndjson --decisions
./scripts/argus rules test --replay fixtures/events/artex.ndjson --summary
```

Флаг `--decisions` выводит в JSONL обезличенные входы локального классификатора по
сработавшим правилам. Команда не вызывает модель и не записывает инциденты в ClickHouse.
[Как проверить ARGUS на записях Atomic Red Team и Caldera](security-replay.md).

Для [защитной проверки ARTEX](artex.md) есть отдельные правила по метке учений
из BaaRai/ARTEX, заголовку HTTP, сериям отказов и операциям с файлами.
Флаг `--summary` считает отдельные события и окна до объединения в инциденты.
В учебном примере с журналом WAF можно независимо сверить запросы с планом работ.

**Правила Sigma** исполняются без конвертации: `./scripts/argus rules sigma` ставит набор
[SigmaHQ](https://github.com/SigmaHQ/sigma), свои `.yml` кладите в `rules.d/`. Что нужно от
источников и что не поддержано — [docs/sigma.md](sigma.md).

Поведение вендоров на стыках (RouterOS, Huawei VRP, Vector, NetBird, Authentik, nftables, PBS) —
в [docs/integrations.md](integrations.md).

Куда направлять источники:

| Источник | Как | Куда |
|---|---|---|
| NGFW / прокси: Check Point (Log Exporter), PAN-OS, UserGate, Ideco, Fortinet | syslog CEF / LEEF, формат объявить в `SYSLOG_PEER_FORMAT` | `:5514` UDP/TCP, `:6514` TLS |
| Squid | native access.log через syslog | `:5514` |
| EDR: Kaspersky, Cortex XDR | syslog CEF, `SYSLOG_PEER_FORMAT=<адрес>=cef` | `:5514` |
| CrowdStrike Falcon | Streaming API (OAuth2) | `collector.yml → falcon`, `FALCON_*` |
| Sysmon, FIM, SCA, rootcheck | агент Wazuh → менеджер (модуль Wazuh) | `WAZUH_ALERTS_DIR` |
| Windows: Sysmon, Security, PowerShell, Defender | Winlogbeat, Vector `windows_event_log`, NXLog в JSON — [примеры](sigma.md#события-windows) | `POST …:8089/ingest/winlog` |
| телеметрия хостов: диск, load, очереди | NDJSON с `value`/`unit` (`scripts/telemetry-sample.sh`) | `POST …:8089/ingest/events` |
| Kubernetes audit | webhook | `POST https://<host>:8089/ingest/k8s-audit` |
| GitLab (audit streaming, system hooks, pipeline) | webhook | `POST https://<host>:8089/ingest/gitlab` |
| Harbor, Argo CD | webhook | `…:8089/ingest/harbor`, `/ingest/argocd` |
| Jenkins Audit Trail | syslog | `:5514` |
| MikroTik RouterOS (вход/выход, firewall с `log=yes`, DHCP, изменения конфигурации) | `/system logging action … target=remote` (7.16: `bsd-syslog=yes`; 7.21: `remote-log-format=syslog`), топики `system,account,firewall,dhcp,error,warning,critical` c `!debug` | `:5514`; потоки — `/ip traffic-flow` v9 на `:2055` |
| Huawei VRP / CloudEngine (вход/выход, команды, конфигурация, линки) | `info-center enable`, `info-center loghost <argus> port 5514 source-ip <mgmt>` | `:5514` |
| Proxmox VE (вход в веб-интерфейс, задачи UPID, изменения ВМ, отказы API) | агент Vector: journald `pvedaemon`/`pveproxy`/`qm`/`pct` + `/var/log/pveproxy/access.log` (каталог 0700 `www-data` — ACL на `vector`) → `auth.login`, `pve.task.*`, `pve.api.write` | `POST …:8089/ingest/events` |
| Caddy, другой reverse proxy в контейнере | агент Vector, источник `docker_logs`: JSON access-лог (`logger: http.log.access`) → `proxy.access` (`src_ip` = `client_ip`), ошибки → `proxy.error`; статика с ответом < 400 отбрасывается | `POST …:8089/ingest/events` |
| Платформа agent-sandbox (песочницы AI-агентов): выход агентов наружу, API, статусы песочниц | агент Vector на шлюзах: журналы подов CRI `/var/log/pods/…/sandboxd/*.log` (slog JSON) → `sandbox.egress` (verdict allow/deny, агент, арендатор, хост), `sandbox.api`, `sandbox.dns`, `sandbox.status`; правила `rules/sandbox-*.yml` | `POST …:8089/ingest/events` |
| Forgejo runner, OpenBao (служебные журналы) | агент Vector: journald `forgejo-runner` (старт задач `ci.task.start`, ошибки), `bao` (seal/unseal, предупреждения) | `POST …:8089/ingest/events` |
| Access-логи reverse proxy (NetBird, любой другой с журналом запросов) | NDJSON `action: proxy.access`, `src_ip` — клиент, `node` — хост сервиса, `object` — хост+путь, `attrs.status`/`country`; правила `rules/proxy-*.yml` | `POST …:8089/ingest/events` |
| Yandex Cloud Audit Trails, VK Cloud | S3-бакет | `collector.yml → s3`, `YC_*` |
| NetFlow v9 / IPFIX | UDP; `INTERNAL_NETS` — свои сети для `attrs.scope` (inbound/outbound/internal/external) и `attrs.syn_only` у TCP-попыток без ответа; `attrs.avg_pkt` — средний размер пакета; `FLOW_NAT_ADDRS` — адреса NAT, их потоки помечаются `attrs.post_nat=1` | `:2055` |
| QNAP QTS / QuTS hero (журнал доступа: входы и действия с файлами по SMB/AFP/FTP/NFS/HTTP; журнал событий: администрирование, диски, RAID) | QuLog Center → «Отправитель журналов» → «Отправить серверу Syslog», TCP, «Журналы событий и доступа»; формат RFC 3164 без пояса — адрес NAS в `SYSLOG_PEER_TZ`. Источник `nas.qnap`: `auth.login`/`auth.logout`, `file.read/write/delete/rename/move`, `system.config`, `storage.event`; правила `rules/nas-*.yml`, `rules/ops/nas-storage-failure.yml` | `:5514` |
| всё остальное (RFC 5424/3164, в том числе ISO-время в заголовке BSD как у rsyslog, сырой текст) | syslog | `:5514` |
| свои события единой схемы | NDJSON | `POST …:8089/ingest/events` |


**Часы источника в будущем.** Если `ts` события дальше `COLLECTOR_CLOCK_SKEW_MAX` (по
умолчанию `10m`, `0` — выключено) от момента приёма, коллектор ставит `ts` = время приёма, а
исходное значение кладёт в `attrs.ts_original`. Так событие не выпадает на часы из окон
правил: на argus1 QNAP без пояса писал время на 3 ч вперёд, пока не задали `SYSLOG_PEER_TZ`.
Присланный в событии `ts_original` не принимается никогда. Сводка по отправителям — событие
`argus.collector` / `collector.clock_skew` раз в минуту (`attrs.peer`, `attrs.source`,
`attrs.count`, `value` — наибольшее расхождение в секундах) и счётчик
`argus_collector_clock_skew_total`. Пояс для RFC 3164 по-прежнему лучше задать в
`SYSLOG_PEER_TZ`: замена ставит время приёма, а не настоящее.
По этой сводке правило `a41c-ops-067` (`rules/ops/collector-clock-skew.yml`, low) заводит
один инцидент на пару «отправитель, источник» за сутки: за одним посредником (Vector на
loopback, обратный прокси) — разные устройства со своими часами. RFC 3164 без пояса — задать
`SYSLOG_PEER_TZ`, иначе настроить NTP на устройстве.
Адрес устройства и источник — в объекте события («172.16.0.10 (net.vrp)») и цепочке инцидента. Блокировать его консоль не
предлагает: у инцидентов эксплуатации (теги `ops.*` без `attack.*`) кандидатов на блок нет. `attrs.peer` у событий по HTTP
(`/ingest/*`) — всегда адрес соединения: присланный в событии не принимается.
Вебхуки требуют заголовок `X-Argus-Token: $ARGUS_INGEST_TOKEN` (стенд `ARGUS_DEV=1` — без
него). Запись tcpdump: `docker compose exec collector /collector replay-pcap file.pcap`.
Пропускная способность: `./scripts/bench-ingest.sh 200000` (см. CHANGELOG).

**ASN публичных адресов.** Коллектор ставит `attrs.src_asn` / `src_as_org` и `attrs.dst_asn` /
`dst_as_org` (номер AS — число строкой, без «AS») у каждого события с публичным `src_ip` /
`dst_ip`. По `src_asn` движок склеивает сканы из облаков. Таблица — локальный файл
[iptoasn.com](https://iptoasn.com) (`ip2asn-combined.tsv.gz`, PDDL), коллектор внешних запросов
не делает. Включение: `ASN_DB_FILE=/asn/ip2asn-combined.tsv.gz`, каталог хоста `ASN_DB_DIR`
монтируется в `/asn`. Обновление — `scripts/asn-update.sh <ASN_DB_DIR>` по cron; в роли argus —
`argus_asn: true`, ежедневно. Скрипт проверяет файл тем же разбором, что и коллектор
(`collector asn-check FILE`: `ASN_CHECK`, `collector` из PATH или образ запущенного контейнера
без сети) с порогом `ASN_DB_MIN_ROWS` из `.env` стека, тем же, что у коллектора, и только
годную таблицу атомарно ставит на место прежней. Обычный файл на месте
таблицы обязателен: симлинк отклоняется. Коллектор перечитывает файл по mtime (`ASN_DB_RELOAD`, по умолчанию 1m) и
проверяет его ещё раз: пять полей, адреса, диапазоны по возрастанию без пересечений, не меньше
`ASN_DB_MIN_ROWS` строк. Битая таблица не заменяет прежнюю, в журнал коллектора уходит
предупреждение. Поля ASN, присланные в теле события (`/ingest/events`, syslog), не принимаются
никогда: коллектор удаляет их всегда, даже без таблицы. У частных и зарезервированных адресов
(блоки реестров IANA Special-Purpose с Globally Reachable = False: RFC 1918, 100.64/10,
loopback, документационные, 3fff::/20, 5f00::/16 и т. п.; публичные AS112, AMT и ORCHIDv2
внутри них обогащаются) и у AS 0 («Not routed») полей нет.

### IP и сервисы

В консоли `/network` группирует записи прокси и WAF по сервису из поля `node`.
Укажите в источнике стабильное имя сервиса. В таблице видны страны сетей с числом
записей, охват проверки репутации и исходы совпадений. Одна операция может попасть
в оба журнала. Фильтры работают по сервису, IP клиента, стране сети, периоду и совпадению.
В «Проверено» входят записи со свежим ответом списка, положительным или отрицательным.
Для остальных отдельно видны устаревшая база и отсутствие данных. Число совпадений
у сервиса открывает его адреса. «События с IP» показывает в журнале записи адреса
и сервиса за тот же период, включая другие результаты проверки и страны.
Страна из IPtoASN хранится в `attrs.src_as_country` и `attrs.dst_as_country`.
Отдельно показана отметка прокси `attrs.country`. По ним нельзя установить, где
физически находится человек.

**Карточки IP.** Введите любой IPv4 или IPv6, в том числе внутренний адрес без событий.
Администратор выбирает «Добавить пометку» и задаёт имя, иконку, до шести меток и заметку.
В одном процессе `web` правки одного адреса сохраняются по очереди. Если другой
администратор уже изменил карточку, обновите страницу и сверьте свои правки.
Между несколькими процессами `web` эта очередь не синхронизируется.
Аналитику и администратору доступны обсуждение и поиск по имени, метке или части IP
в разделе «Пометки команды». При удалении пометки
комментарии сохраняются. Имя и иконка видны этим ролям в журнале, паспорте субъекта
и карточке инцидента с адресом в поле «Кто». Из комментария к IP или досье инцидента
можно открыть упомянутый адрес. В журнале `clientip:192.0.2.1` находит и эквивалентную
запись `::ffff:192.0.2.1`. Для этого фильтра допустим один IP. Обычный фильтр
`src` сохраняет сравнение по записи в журнале и поддержку масок.
Привязка относится к адресу и сохраняется при смене его владельца. Она не влияет на
правила, модель и блокировки. При обновлении выполните штатный `make migrate`
с миграцией `0043_ip_profiles.sql` и обновлением прав консоли и `argus_ro`.
В карточке адреса администратор также указывает хост и ответственного — персону из
паспорта субъектов. Раздел «Инциденты» не хранится: консоль показывает инциденты, где
адрес записан субъектом или узлом, со ссылками на их карточки; полный список — в очереди
с точным фильтром `/incidents?ip=<адрес>`. Для полей нужна
миграция `0045_ip_profile_fields.sql`; права не меняются.

**Репутация.** По умолчанию выключена. В каталоге `ASN_DB_DIR` разместите обычный
текстовый файл с публичными IP или каноническими CIDR по одному на строку
(`#` начинает комментарий). Укажите `IP_REPUTATION_FILE=/asn/local.txt` в `.env`.
Для списка [DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) ознакомьтесь с
[условиями использования](https://www.spamhaus.org/blocklists/drop-fair-use-policy/).
Следующие команды вручную обновляют два отдельных снимка в стандартном каталоге
при наличии запущенного коллектора этой версии или его бинарного файла в PATH.

```sh
./scripts/asn-update.sh ./collector/asn
./scripts/ip-reputation-update.sh ./collector/asn
```

Для этих снимков задайте `ASN_DB_FILE=/asn/ip2asn-combined.tsv.gz` и
`IP_REPUTATION_FILE=/asn/drop.jsonl`. После изменения переменных пересоздайте
контейнер коллектора. Файлы при последующих обновлениях перечитываются без перезапуска.
Внешним сервисам адреса запросов не передаются. Старые события остаются без изменений.
Частота проверки файла `IP_REPUTATION_RELOAD=1m`, срок действия
`IP_REPUTATION_MAX_AGE=72h`. Для DROP учитывается время публикации по каждому
семейству, для локального списка — время изменения файла. Проверить файл вручную
можно командой `collector reputation-check FILE` (добавьте `--drop` для полного
снимка DROP). При сбое обновления действует последний принятый снимок до его истечения.
Перед заменой `drop.jsonl` скрипт сравнивает даты для IPv4 и IPv6 отдельно.
Если хотя бы одна из них раньше сохранённой, файл остаётся прежним. Такую проверку
можно выполнить вручную командой `collector reputation-check NEW --drop --current OLD`.
Если прежний файл повреждён или содержит другой список, сохраните его под другим
именем перед восстановлением. Если процесс принудительно завершили во время замены,
убедитесь, что обновление не идёт, и удалите оставшийся пустой каталог `.iprep.lock`.

Состояние локальных снимков видно в `/healthz` коллектора (`asn_status` и
`ip_reputation_status`) и в метрике `argus_collector_ip_context_info`.
`disabled` означает, что файл не настроен, `missing` — снимок не загружен,
`ready` — доступен, `stale` — список репутации истёк хотя бы для одного
из загруженных семейств. Коллектор продолжает принимать события во всех четырёх случаях.

Для `src` и `dst` коллектор заново заполняет атрибуты `*_ip_reputation`,
`*_ip_rep_source` и `*_ip_rep_updated`. Значения статуса — `listed`,
`not_listed`, `stale`. Отсутствие статуса означает, что данных нет. Отсутствие адреса
в списке не гарантирует безопасность. Правило `a41c-net-078` создаёт инцидент при
совпадении и успешном ответе прокси либо пропуске WAF. Само правило ничего не блокирует.

### Разбор инцидентов

Утечка секрета в CI (`ci-secret-echo`) автоматикой закрывается только отзывом доказанно того
же токена: у утечки и у события `*_revoked` из аудита (`source` `*.audit`) совпадают
неизменяемый `attrs.token_id`, провайдер (`vendor`/`product`) и экземпляр (`attrs.instance`).
Имя секрета (`attrs.secret_id`) выбирает пользователь — оно только находит инцидент. Ротация
(`*_rotated`) не закрывает: GitLab заводит при ней новый токен. Утечка из лога CI знает лишь имя
переменной, поэтому сейчас такие инциденты по ротации или отзыву **не закрываются**, а
эскалируются с пометкой «закрыт автоматикой, нужна проверка» (тег `argus.needs_review`) — это
осознанное решение: однофамилец любого возраста иначе закрыл бы утечку действующего секрета.

LLM-аналитик: профили в `engine/argus.analyst.yml`, ключи только через окружение
(`ARGUS_LLM_LOCAL_ENDPOINT`, `ARGUS_LLM_LOCAL_MODEL`, `ARGUS_LLM_LOCAL_API_KEY`); бэкенд —
любой сервер с API OpenAI (`/chat/completions`): Ollama, vLLM, LM Studio, OpenAI, совместимые
шлюзы. Умолчания для адреса нет: если профиль `on-prem-strict` выбран, а
`ARGUS_LLM_LOCAL_ENDPOINT` пуст, движок не стартует с понятной ошибкой. Новый бэкенд добавляется реализацией интерфейса `analyst.Backend` в
`engine/internal/analyst`, без правок в маршрутизации, редакции и проверке ответа.
Инцидент с ПДн уходит исключительно в `ARGUS_ANALYST_PII_PROFILE`; профиль с
`egress: deny` не отправит запрос на публичный адрес. Параллелизм и суточный потолок —
`ANALYST_CONCURRENCY`, `ANALYST_DAILY_LIMIT` (сверх лимита инциденты создаются без
вердикта). На стенде без модели `ARGUS_ANALYST_FORCE_PROFILE=mock`.

**Локальная Laya.** Профиль `laya` запрашивает у внутреннего сервера System One
оценку необходимости эскалации или срочного вмешательства в работу сервиса.
Выбор профиля и показ рекомендаций независимы. Укажите полный
`ARGUS_LAYA_ENDPOINT=https://laya.internal/v1/systemone`, `ARGUS_LAYA_MODEL`,
при необходимости `ARGUS_LAYA_TOKEN` и `ARGUS_ANALYST_FORCE_PROFILE=laya`.
Для ПДн отдельно выбирается `ARGUS_ANALYST_PII_PROFILE` (по умолчанию `mock`).
Без TLS на изолированном стенде требуется `ARGUS_LAYA_PLAIN_HTTP=true`.
Публичные адреса и переадресации запрещены. Сервер должен сообщать ревизию весов в
`model`. Ответ с одним лишь названием бэкенда `laya-rl-agent` отклоняется.

По умолчанию `ARGUS_LAYA_SHOW_HINTS=false` сохраняет результат с `shown=0`.
При явном включении показывается только положительная рекомендация, прошедшая
порог и проверку подтверждения событиями. Текст формирует ARGUS. Статус инцидента
и действия реагирования от оценки не зависят. [Формат входа и ограничения](security-replay.md).

В локальной сводке `Duration` измеряется в миллисекундах от первого до последнего
события всего инцидента (`FirstTS` и `LastTS`), включая предыдущие группы событий.

Вопросы и план обучения ведутся [отдельно](https://huggingface.co/k1dory/laya-argus).
`engine dataset export` берёт инциденты, завершённые человеком с меткой, и при
`--models laya,jev` задаёт им те же вопросы через протокол System One; `engine dataset eval`
считает точность и калибровку по слепой отложенной части. Jev — облако: инциденты с ПДн ему
не отправляются.

Для сравнения с Jev передайте процессу экспорта `ARGUS_JEV_ENABLED=1` и ключ
OpenRouter в `ARGUS_JEV_API_KEY`, затем выберите `--models jev` или `--models laya,jev`.
По умолчанию клиент вызывает `typesafe/jev-1.13` через
[OpenRouter Decisions v1](https://openrouter.ai/typesafe/jev-1.13?view=api)
по адресу `https://openrouter.ai/api/v1/decisions`. Явные `ARGUS_JEV_MODEL`
и `ARGUS_JEV_ENDPOINT` имеют приоритет. Указывайте только доверенный адрес,
поскольку клиент передаёт ему ключ и обезличенное описание инцидента.
Выбор Jev при экспорте не меняет профиль рабочего аналитика.

Для оценки Jev на новых инцидентах есть [отдельный теневой клиент](../ops/jev-shadow/README.md).
Он работает на доверенном рабочем месте, пропускает записи с ПДн, передаёт в облако
только категориальные признаки и хранит оценки локально. Профиль рабочего аналитика
и действия в Argus остаются без изменений.

## Хранилище: отдельный диск

Данные ClickHouse держите на отдельном разделе — так же, как `/var/ossec` у
менеджера Wazuh. Переполненный корневой диск кладёт не только ARGUS: ClickHouse
перестаёт принимать вставки, а с ним и приём событий. До первого запуска:

```sh
./scripts/init-storage.sh /srv/argus          # тома compose → /srv/argus/clickhouse, /srv/argus/backups
./scripts/init-storage.sh /srv/argus /mnt/bkp # бэкапы на другой диск
./scripts/argus init
```

Скрипт создаёт именованные тома `argus_clickhouse-data` и `argus_clickhouse-backups`
поверх каталогов на нужном диске и записывает их в `.argus-install`; compose использует их как обычно.
Тома, созданные своими командами, запишите сами: `./scripts/argus claim ИМЯ_ТОМА…`. Если стек
уже поднимали на томах по умолчанию, сделайте бэкап через `./scripts/backup.sh`.
Подготовьте отдельный проект Compose с новыми томами на нужном диске,
восстановите набор по инструкции ниже и проверьте его до удаления старых томов.

Оценка места: событие в `events` после сжатия занимает порядка 100–200 байт, то есть
1 000 EPS — это 86,4 млн событий в сутки и **260–520 ГБ за 30 дней** (плюс индексы, merge,
spool и копия сырого события в `raw`; измерьте на своих данных за первую неделю). TTL
`events` и `wazuh_alerts` — 180 дней, кроме NetFlow (`source_class = 'netflow'`) — 30 дней
(меняется в миграциях). Служебные журналы ClickHouse (`system.query_log`, `part_log`,
`text_log` уровня warning и выше и др.) — 7 дней, `trace_log` и `processors_profile_log`
отключены (`clickhouse/config.d/system-logs.xml`): без TTL они растут наравне с событиями. Оставляйте запас: ClickHouse держит свободными
`keep_free_space_bytes` и при нехватке места отклоняет вставки, а не тихо
затирает старое. Движок читает `events` с отставанием в 3 с от текущего времени (устоявшиеся
секунды), последнюю секунду — включительно с дедупликацией по хешу строки, поэтому поздние
вставки той же секунды не теряются; при более 200 000 событий в секунду страницы дочитываются
в том же опросе. Память: лимит контейнера `CLICKHOUSE_MEM_LIMIT` (4g по умолчанию),
ClickHouse берёт 80 % от него (`clickhouse/config.d/memory.xml`).

## Роли, TLS, бэкапы

Консоль публикуется Caddy по TLS на `:8443` (внутренний CA, как у Wazuh dashboard;
свой сертификат — файлы в `./caddy/certs`, `CONSOLE_TLS` в `.env`). Caddy ставит
HSTS (`includeSubDomains`), CSP (та же политика продублирована в `next.config.ts`),
`Permissions-Policy`, лимит тела 16 МБ, access-лог в томе `caddy-data` (ротация 5×50 МБ).
Консоль доверяет `X-Forwarded-For` только за Caddy (`TRUSTED_PROXY=1`).

Роли: наблюдатель (чтение), аналитик (отработка инцидентов, мьюты, управление Wazuh),
администратор (пользователи, 2FA). Пользователей создаёт `admin` в «Настройках»,
пароль показывается один раз. Каждое действие оператора — в `argus.console_audit`.

SSO: при заданных `OIDC_*` на странице входа появляется «Войти через SSO» — OIDC
authorization code + PKCE (Authentik, Keycloak). Роль берётся из групп IdP на
каждом входе (`OIDC_GROUP_ADMIN/ANALYST/VIEWER`), локальная запись не нужна;
без совпавшей группы — отказ (или `OIDC_DEFAULT_ROLE`). Пользователи SSO хранятся
с префиксом `sso:` (`sso:<subject>`), с локальными не пересекаются: локальный `admin`
и `sso:admin` — разные учётки, а локальные правила паролей и TOTP к SSO не применяются.
После первого входа сотрудник SSO появляется в списке пользователей (пометка «SSO», роль
обновляется каждым входом) — ему можно назначать инциденты, как и локальным аналитикам
и администраторам.
Карточка инцидента содержит Markdown-досье: проверенный анализ модели, журнал
переходов и записи аналитиков с автором и временем. Досье можно скачать как
`INC-12.md` через `GET /api/incidents/INC-12/markdown`; JSON остаётся на
`GET /api/incidents/INC-12`. Записи команды хранятся отдельно от вывода модели.

Очередь инцидентов: «Открытые», «Мои», «Без ответственного», «Просрочены».
Лента обновляется кнопкой, чтобы таймер не сбивал прокрутку и ввод. Целевой срок
первичной реакции считается от создания, круглосуточно: critical 15 минут,
high 1 час, medium 4 часа, low 24 часа. Просрочка показывается у инцидентов
со статусом `new`; первое назначение оставляет статус `new` до принятия
аналитиком. Карточка сохраняет время первого `take` из журнала и показывает,
была ли реакция в срок; для инцидентов, обработанных до появления журнала,
историческое время реакции неизвестно.
Сканы снаружи (правила `a41c-net-070`/`071`/`072`: скан портов, обход хостов, долбёжка
сервиса) в ленте свёрнуты по подсети источника — `/24` у IPv4, `/48` у IPv6, адрес
`::ffff:` считается IPv4. Строка группы: подсеть, число адресов и инцидентов, правила,
первое и последнее появление, старший уровень, сколько без ответственного. Раскрытие
показывает инциденты подсети как есть, у каждого — статус блока по последней записи
журнала реагирования; вердикты модели в группе не показываются (слепой разбор не
затронут). Групповые действия — взять в работу, назначить (администратор), завершить с
меткой — применяются к каждому инциденту подсети тем же путём, что в карточке, только
после отметки «подтверждаю: N инцидентов». Форма передаёт показанный состав (номера
инцидентов) и условия очереди; сервер пересчитывает группу при тех же условиях и, если
состав другой, ничего не делает («группа изменилась»). Групповые действия — для группы до
500 инцидентов; группы и раскрытие листаются страницами (100 групп, 500 инцидентов). Чужие
инциденты групповое действие не трогает. Адрес считается в каноническом виде: IPv4 в
любой записи IPv6 (`::ffff:a.b.c.d`, `::ffff:cb00:7107`) — IPv4. Это только представление:
движок по-прежнему заводит инцидент на адрес и блокирует его как обычно; «показать
списком» возвращает сканы в очередь по одному. Подсеть считается в запросе, миграции нет.
Аналитик может взять свободный или назначенный ему инцидент в работу. Статус
меняет только текущий ответственный; администратор назначает и передаёт
инциденты локальным аналитикам. Комментарий может добавить любой аналитик в
любой момент, включая завершённый инцидент. Комментарии хранятся отдельно в
`incident_comments` и не переписываются при смене статуса. Для них нужна
миграция `0013_incident_comments.sql` перед запуском новой консоли.
Ручное закрытие и отметка ложного срабатывания требуют причину от 10 до 2000
символов. Автор, время, итоговый статус и причина записываются вместе в
`incident_state_events` (миграция `0016_incident_closure_reason.sql`); для
старых закрытий без такой записи интерфейс показывает, что автор неизвестен.
Переходы статуса и ответственного записываются в `incident_state_events` с
последовательной ревизией через один экземпляр `engine`; `incidents_current`
соединяет их с версиями детекции. Для нескольких реплик `engine` потребуется
транзакционный координатор ревизий. Поле `incidents.updated_at` по-прежнему
имеет секундную точность и описывает снимки детекции, поэтому при совпадении
времени их версия может быть неоднозначной; операторские переходы от него не
зависят. Если запись автоматического закрытия в журнал сбоит после записи
снимка, финальный статус остаётся видимым, но в истории будет пропуск;
`ArgusIncidentStateWriteFailed` требует проверки оператором. Для новых установок
нужны миграции 0013 и 0014 до запуска сервисов.

Движок повторяет запись неподтверждённых снимков в следующих циклах.
Число снимков в памяти показывает `argus_engine_pending_incident_writes`.
Если между опросами накопилось 10 000 снимков или они удерживают
`ENGINE_BUFFER_MAX` ссылок на события (при ненулевом лимите), движок
сначала повторяет запись. Пока очередь остаётся выше порога, чтение
новых событий приостановлено, курсор не сдвигается. Проверьте доступность
записи в ClickHouse. При долгом простое события могут выйти из окна правил,
при перезапуске процесса неподтверждённые снимки теряются.

При ошибке чтения исключений из правил движок использует подтверждённые
записи не дольше пяти минут с момента последнего подтверждения. Успешное
чтение сразу заменяет этот список, в том числе при отзыве исключений.

Регулярный почтовый отчёт по открытым рискам, владельцам и срокам включается
`RISK_REPORT_INTERVAL=24h` (или, например, `168h`) при настроенных
`SMTP_HOST`, `SMTP_FROM`, `SMTP_TO`. После первого включения письмо уходит сразу;
следующий срок считается от подтверждённой отправки, записанной в
`risk_report_deliveries` (миграция 0015), поэтому перезапуск движка не сдвигает
расписание. При ошибке SMTP или ClickHouse повтор — через 5 минут. Если письмо
принято SMTP, а запись о доставке не сохранилась, возможна повторная отправка.
Сводка считает все открытые инциденты, перечисляет до 50 владельцев и 30
приоритетных карточек.

Ответственный получает личное письмо, когда его инцидент меняет кто-то другой:
назначение, передача, снятие, автозакрытие и автоэскалация, новые события от
корреляции. Снятому и новому ответственному при передаче — каждому своё.
Адрес задаёт администратор в «Настройки → Пользователи» (таблица
`console_user_contacts`, миграция 0044; без адреса писем нет). Письмо уходит
через тот же SMTP (`SMTP_HOST`, `SMTP_FROM`; `SMTP_TO` не нужен) со своим
лимитом 10 писем в минуту; письмо, не ушедшее из-за лимита или ошибки SMTP,
остаётся в очереди и уходит позже. Изменения копятся по получателю: после действия
человека письмо уходит в течение минуты, если только новые события — не чаще
раза в 15 минут, несколько инцидентов — одним письмом. Тема письма — одна
строка в RFC 2047, многострочный `title` правила не мешает доставке. В письме только номер,
заголовок правила, статус, суть изменения, кто изменил и ссылка
(`ARGUS_CONSOLE_URL`); текст событий, причины и заметки в него не попадают.

Снять ответственного может администратор (с карточки или группой сканов) или
сам ответственный — «Отказаться от инцидента». Инцидент возвращается в очередь
без владельца: «в работе», «ждёт ответственного» и «наблюдение» становятся
«новым», эскалация сохраняется. Реакцией считается только взятие в работу после
последнего снятия, поэтому срок реакции снова идёт от создания инцидента и
снятый инцидент может сразу оказаться просроченным. Таймер тишины для
автозакрытия и автоэскалации после снятия начинается заново: снятый инцидент
ждёт в очереди полный интервал правила.

Одна установка ARGUS сейчас рассчитана на одного клиента: роли и SSO
разграничивают действия, но не данные разных клиентов. Для подрядчика с
несколькими клиентами нужны отдельные установки до появления сквозной модели
арендаторов в событиях, инцидентах, поиске, экспортах и управляющих API.

Бэкап: `./scripts/backup.sh` — `BACKUP DATABASE` + тома `web-auth` (пользователи, TOTP —
шифруется), `shipper-state` и `collector-state` (очередь сырых событий — шифруется)
в `BACKUP_DIR` (по умолчанию `/var/backups/argus`, вне
дерева проекта), ротация `BACKUP_KEEP_DAYS` (14); признак полного набора —
`argus-<UTC>.complete`. Место: перед `BACKUP`, копированием архива и каждым томом на
диске должно остаться `BACKUP_RESERVE_MB` (10240) сверх нужного; не хватает — удаляются
неполные, затем самые старые полные наборы (последний полный не удаляется никогда, и
ротацией тоже), иначе отказ до записи с причиной в syslog (`argus-backup`). При сбое
файлы запуска и копия на диске `backups` ClickHouse удаляются. В роли —
`argus_backup_keep_days` / `argus_backup_reserve_mb` (сильнее `.env`). Шифрование: `age`
(`BACKUP_AGE_RECIPIENT`, восстановление — `BACKUP_AGE_IDENTITY`) или, если `age` нет,
`openssl enc -aes-256-cbc -pbkdf2` с `BACKUP_KEY`; без ключа скрипт отказывает. Ключ
храните отдельно от бэкапов. Пароль ClickHouse берётся из окружения контейнера.

Во время бэкапа приём продолжается. В штатной конфигурации Compose скрипт
сохраняет позиции чтения, затем очередь `/state/spool` и только потом базу.
При другом пути очереди или размещении курсоров внутри неё остановите
коллектор перед копированием. Если запись завершилась между снимками, при
восстановлении возможен повтор события. Для точного среза заранее остановите
подачу данных, дождитесь опустошения очередей и остановите пишущие сервисы.

**Восстановление выполняйте на чистой установке.** Сохраните прежний стек
до проверки результата. В целевой базе `argus` не должно быть таблиц, тома
`web-auth`, `shipper-state` и `collector-state` должны быть пустыми.
Укажите `BACKUP_DIR` и ключ расшифровки. Понадобится место под распакованные
данные томов и их временную копию.

1. Запустите только ClickHouse командой `docker compose up -d --wait clickhouse`.
2. Выполните `./scripts/restore.sh argus-20260906T100000Z`, подставив имя
   своего набора без расширения. Нужны zip и все три архива томов. Набор старого
   формата без `.complete` поддерживается при наличии всех частей.
3. После успешного восстановления запустите стек через `make up` или `make deploy`.
   Проверьте данные и состояние очереди, прежде чем переключать источники.

Скрипт расшифровывает и распаковывает архивы во временный том до записи базы.
Если сбой произошёл при RESTORE или установке томов, не запускайте сервисы
на частично восстановленных данных. Для повтора используйте чистую цель.

## Реагирование: IPS / IDS

Три режима движка (`ARGUS_RESPOND_MODE`, переключается администратором в «Настройки → Реагирование»,
каждое переключение в аудите): **ids** — только детект, кнопка «Заблокировать» в карточке работает;
**simulate** (по умолчанию) — движок пишет в `argus.response_log`, кого заблокировал бы, исполнителей
не вызывает; **ips** — правила с блоком `respond` блокируют адреса через active-response Wazuh и/или
HTTP-шаблон NGFW на `ttl` (снятие: у NGFW шаблон `unblock`, у Wazuh — таймаут команды на менеджере).
В правиле:

```yaml
respond: { action: block_ip, target: src.ip, min_level: high, ttl: 2h }
```

Ограничители, все — в `.env` движка:

- `ARGUS_RESPOND_NEVER_BLOCK_1..3` — никогда не блокировать: свои внешние адреса,
  балансировщик/прокси перед WAF (иначе в `client_ip` будет он), мониторинг, VPN админов.
  Приватные сети и loopback не блокируются всегда. Старый `ARGUS_RESPOND_ALLOWLIST_*` —
  то же самое.
- `ARGUS_RESPOND_TRUSTED_1..3` — доверенные отправители syslog (CIDR). В режиме `ips`
  автоблокировка выполняется только для событий с доверенным транспортом (файл, HTTP с
  токеном, TLS, pull-источники) или от отправителей из этих сетей: адрес из подделанного
  UDP-syslog с чужого хоста блокировку не вызовет. Правило `waf-rce-critical` требует два
  события подряд.
- `ARGUS_RESPOND_MANUAL_TTL` (24h) — срок ручной блокировки из карточки; `0` — бессрочно.
  Снять раньше — кнопка «Разблокировать» (`POST /respond/unblock` движка, в аудите).
- `ARGUS_RESPOND_TTL` (1h) — срок автоблокировки. Если все исполнители отказали,
  автоблокировка повторяется трижды, с паузами 1, 5 и 15 минут. Каждый повтор идёт тем же
  путём, что первая попытка, с записью резерва (см. ниже).
- `respond.block_cap` / `respond.block_cap_window` в правиле (по умолчанию 32 за `1h`) —
  сколько новых адресов одной подсети (/24 IPv4, /48 IPv6) правило блокирует за окно.
  Адреса сверх этого числа не блокируются, решение остаётся за аналитиком: скан с сотни
  соседних адресов не превращается в сотню блокировок. Это дополнительно к `max_targets`
  на инцидент.
- `WAZUH_AR_AGENTS` — на каких агентах выполнять active-response (пусто — исполнитель
  Wazuh выключен, `all` — все с предупреждением); `WAZUH_AR_TIMEOUT` равен `<timeout>`
  команды в `ossec.conf`, `WAZUH_AR_UNBLOCK_COMMAND` — команда снятия.
- `ARGUS_MAX_NEW_INCIDENTS` (200) — потолок новых инцидентов за цикл (шторм правил),
  `NOTIFY_*_PER_MINUTE` (20) — rate-limit уведомлений, сверх — одно агрегированное сообщение.

### Автоответ: потолок и запись вперёд

Каждый адрес инцидента (ключ `incident_id|адрес`, адрес канонический: IPv4 из `::ffff:…` и
без зоны) проходит автомат. У ключа один владелец: пока по нему идёт попытка, соседний
цикл или повтор ничего не трогает.

Любая попытка идёт одним путём:
1. снимок режима — один на всю попытку;
2. место в потолке;
3. **запись-резерв** в `response_log` (`step=reserve`) до вызова исполнителей;
4. исполнитель;
5. строка итога.

Если резерв не записался, исполнитель не вызывается: блока нет, новая попытка — через минуту.

Шаг автомата хранится в `response_log.step` (миграция 0037). Значения: `reserve`,
`blocked`, `noop`, `simulated`, `failed`, `exhausted`, `capped`, `refused`, `ids`, `manual`.

**После рестарта** движок восстанавливает решение по каждому ключу и его место в потолке.
Используется только **последняя** строка ключа с шагом и её время; если строк в одной
секунде несколько, итог главнее резерва, а блок главнее отказа:
- резерв без итога — блок считается поставленным (исполнитель мог успеть), в журнал движка
  уходит предупреждение «проверьте NGFW»;
- `failed` — повторяется на своём месте в потолке;

- `failed` — число попыток берётся из журнала, следующая попытка — по прежнему расписанию.

Пока журнал не прочитан, новых блокировок нет: инциденты ждут в очереди, а чтение
повторяется на каждом цикле. После чтения отложенные инциденты решаются заново, даже
без новых событий. Восстановление одно на движок, и ключи, уже известные в памяти,
журнал не перезаписывает. Журнал читается на `max(48 ч, самое длинное block_cap_window)`.

Ручной блок или снятие адреса оператором — решение **по инцидентам этого адреса**,
которые есть в момент решения: их попытки, в том числе та, что ещё идёт, больше не
повторяются. Новый инцидент по тому же адресу блокируется как обычно — одно снятие ложной
сработки не отключает защиту от того же адреса по другим правилам. Решение хранится
строкой `step=manual` на каждый ключ (`incident_id|адрес`) и переживает рестарт. Снятие
сначала читает журнал (при старте) и пишет решение: если чтение или запись не удались,
снятие не выполняется, оператор получает 503 и повторяет позже. Снять можно и ожидающую
автоблокировку, у которой блока ещё нет. Ручной блок, который не поставил ни один
исполнитель, решением не считается. Ручной блок при сбое журнала остаётся в силе, ответ —
200 с предупреждением `warning`, консоль его показывает.

Не трогать адрес вообще — отдельное явное действие: **исключение из автоблокировки на
срок**, `POST /respond/exclude {ip, ttl, user, reason}` (ttl от 1m до 720h) и отзыв
`POST /respond/exclude/revoke {ip, user, reason}`. Исключение действует на все инциденты
адреса, в том числе будущие, до срока или отзыва; активный блок оно не снимает. Список —
`excluded` в `GET /respond/status`. Инцидент, отложенный исключением, не закрывается:
после срока или отзыва его свежие события блокируют адрес. Исключение хранится строкой
`step=exclude` (срок — колонка `until`, миграция 0038; отзыв — `until` не позже `ts`),
журнал читает их за 30 дней.
Таблица переходов — в описании PR, `engine/cmd/engine/respond_key.go`.

Начинайте с `simulate`: неделю смотрите журнал реагирования в «Настройках» и витрине «WAF», затем
включайте `ips`. Режим, выставленный в консоли, хранится в `console_settings`, переживает рестарт
движка и перекрывает `ARGUS_RESPOND_MODE` до кнопки «Вернуть режим из конфига».
Метрики: `argus_engine_respond_mode`, `argus_engine_auto_blocks_total`,
`argus_engine_simulated_blocks_total`, `argus_engine_active_blocks`.

## WAF: ModSecurity и Coraza

Источники WAF:

| WAF | Источник событий WAF | Как подключить |
|---|---|---|
| ModSecurity v3 (nginx/Apache) | **только audit-лог JSON** (`SecAuditLogFormat JSON`) | файл `WAF_AUDIT_LOG` (`files[].format: waf-audit`) или `POST /ingest/modsecurity` |
| Coraza (Caddy/nginx) | audit-лог JSON, **или** строки `Coraza: …` JSON-лога Caddy | audit — как у ModSecurity; JSON-лог Caddy — файл `WAF_ERROR_LOG` (`files[].format: waf-coraza`) или агент с `[argus format="waf-coraza"]` в заголовке RFC 5424 |

**Error-лог ModSecurity (`ModSecurity: …` в nginx/Apache) событием WAF не является**: `msg` и
`uri` в нём не экранированы, и данные запроса подделывают метаданные правила и решение. Такие
строки принимаются как обычный syslog с `attrs.waf_unparsed=1` — по ним есть поиск, но правила WAF
они не кормят. Включите `SecAuditLogFormat JSON` и отправляйте audit-лог.

Формат строк определяет **объявление источника**, а не содержимое строки: `SYSLOG_PEER_FORMAT`
(«адрес|CIDR=`cef`|`leef`|`waf-coraza`» через запятую), `files[].format` или SD-параметр агента
`[argus format="…"]`. Конфигурация главнее: SD учитывается, только если для отправителя формат не
задан и отправитель доверенный — агент через HTTP-приём с токеном или по TLS с проверенным
клиентским сертификатом; от UDP/TCP/TLS без сертификата SD-параметр — просто данные.
Объявленный формат — только его разборщик, без проверок маркеров в тексте. `cef`/`leef`
принимается ровно в трёх формах строки: RFC 5424, у которой MSG начинается с `CEF:`/`LEEF:`
(BOM и пробелы допустимы); строка или строка после PRI, начинающаяся прямо с маркера; строгий
заголовок RFC 3164 — `<PRI>Mmm dd hh:mm:ss host [tag[pid]: ]CEF:…` (дата обязательна, имя
хоста без пробелов, кавычек и `{`; так пишут FortiGate и Check Point). Остальное — syslog
(`waf_unparsed=1` у строки WAF) и предупреждение «объявлен cef, запись не распознана»,
счётчик `argus_collector_unrecognized_record_total`. ISO-дата в заголовке 3164 и строки файла
без PRI под формы не подходят. `waf-coraza` — только JSON-объект лога Caddy
(`logger: http.handlers.waf`). Без объявления строки в тех же трёх формах CEF/LEEF и строки
WAF разбираются как syslog раньше вендорных разборщиков; на переходный релиз коллектор пишет
предупреждение «необъявленный формат» (раз в минуту на отправителя, не больше 1024
отправителей — сверх того одно сводное в минуту) и считает их в
`argus_collector_undeclared_format_total`.

Файлы с хоста монтируются каталогом `WAF_LOG_DIR` → `/logs/waf`, пути задаются `WAF_AUDIT_LOG` и
`WAF_ERROR_LOG`; для агентов без файлового доступа — `POST /ingest/modsecurity` (JSON, NDJSON или
массив). В единой схеме: `source_class=waf`, `action=http.attack`, `outcome=deny|allow` (заблокировано
или только замечено: DetectionOnly, либо score не набран), атрибуты `category` (sqli, xss, rce, lfi…),
`rule_ids`, `anomaly_score`, `status`, `engine_mode`, `host` (заголовок Host из audit-лога), `http_host`
(`[hostname]` строки Coraza, если там имя), `server_addr`, `method`,
`user_agent`. `host` и `http_host` присылает клиент: это справка, не узел, не адрес сервера и не
основание для автоблокировки.
Правила `rules/waf-*.yml`: серия атак с адреса, сканер по нескольким хостам, критичный RCE/LFI
с высоким score — эти три с `respond`; «атака дошла до приложения» (детект + 5xx) — без автоответа,
её разбирает человек. Из JSON-лога Caddy (Coraza) событием считается итоговая строка транзакции
(Access denied или оценка anomaly score 949110/980130), промежуточные Warning не считаются.
Витрина — дашборд «WAF · ModSecurity / Coraza». Coraza для Caddy: модуль `coraza-caddy`,
директива `SecAuditLogFormat JSON` и `SecAuditLog /var/log/caddy/coraza_audit.log`.

Узел события WAF коллектор выбирает одинаково для error-лога, файла audit и
`POST /ingest/modsecurity`: имя хоста из заголовка syslog (агент на хосте WAF) → `node:` источника
(`WAF_NODE`) → `server_id` audit-лога → адрес сервера (`host_ip` audit-лога или, только у Coraza,
IP из `[hostname]`) → адрес отправителя. Происхождение `[hostname "…"]` у двух WAF разное:

- у ModSecurity под Apache/nginx это заголовок Host запроса, его подставляет клиент. Он
  недоверенный в любом виде, даже как IP, IPv6 или IP с портом: только `attrs.http_host`, ни
  узлом, ни `dst_ip`/`attrs.server_addr` не становится — иначе атакующий тремя разными Host
  «создал бы» три сервера для правила «сканер по нескольким хостам»;
- Coraza пишет туда сама локальный адрес сокета (внутри Docker — адрес контейнера): IP уходит
  в `dst_ip` и `attrs.server_addr`, узлом напрямую не бывает.

Разные серверы без `server_id` дают разные узлы по доверенному адресу (`host_ip` audit-лога,
адрес отправителя) — на этом держится правило «сканер по нескольким хостам».

Имени контейнера в логе нет: для файла — `attrs: {container: …}` (`WAF_CONTAINER`), для агента на
хосте — SD-элемент RFC 5424 `[argus container="caddy"]` в заголовке строки. Из SD-элемента `argus`
принимаются только `container`, `pod`, `namespace`, `service` (не длиннее 253 байт, с очисткой
управляющих символов); происхождение — `peer`, `peer_cn`, `transport`, `scope`, `server_addr` —
ставит только коллектор, `peer_cn` — только из проверенного клиентского сертификата.

## Вебхуки и подключение агента разбора

ARGUS не знает, какой агент или трекер стоит снаружи. Любой раннер — Claude Code,
Codex, n8n, cron-скрипт — подключается через три нейтральных контракта:

1. **Выход: подписанный вебхук.** Движок отправляет `incident.created` (новый инцидент)
   и `incident.escalated` (аналитик перевёл инцидент в «Эскалирован») во все цели
   `notify.webhooks` из `engine/argus.analyst.yml`. Для `incident.created` уровень должен быть
   не ниже `min_level` цели (по умолчанию `high`). **Ручная эскалация уходит независимо от
   `min_level`**. В конфиге хранятся только **имена** переменных окружения (`url_env`,
   `secret_env`, `token_env`); цель с пустым адресом выключена.
   Запрос: JSON POST, заголовки `X-Argus-Event`, `X-Argus-Delivery` (стабильный id для дедупа),
   `X-Argus-Signature: sha256=<hex HMAC-SHA256 тела>` (секрет ≥32 символов), необязательный
   `Authorization: Bearer`. Тело — `{event, delivery_id, sent_at, incident: {id, level, status,
   rule_id, rule_title, tags, actor, node, sources, event_count, first_ts, last_ts, created_at,
   pii, url, chain?}}`. Субъект, узел и источники пишет атакующий (логин, hostname, User-Agent):
   они уходят как есть в структурированном JSON, приёмник сам отвечает за экранирование.
   Адрес — только `https`; `http` — с `ARGUS_WEBHOOK_ALLOW_HTTP=true`. Редиректы не выполняются. Ответы 5xx,
   408, 429 и сетевые ошибки повторяются (8 попыток, пауза от 2 с с удвоением и джиттером,
   максимум 5 мин), прочие 4xx — окончательный отказ. Очередь — 1000 событий, сверх неё событие
   отбрасывается с метрикой `dropped`. Дедуп по ключу `инцидент|событие` в
   `argus.webhook_deliveries` (180 дней) переживает перезапуск; семантика — «хотя бы один раз».
2. **Чтение: API консоли или `argus-mcp`.** Приёмник вебхука читает карточку инцидента
   (`GET /api/incidents/INC-12`) и журнал (`GET /api/search`, `GET /api/v1/log`,
   `GET /api/sources`) с bearer `ARGUS_API_TOKEN` или через `argus-mcp`. Для агента с облачной
   моделью — `argus-mcp` в профиле `triage` (отдельный `ARGUS_MCP_TRIAGE_TOKEN` или
   `ARGUS_MCP_PROFILE=triage`): редакция до модели, псевдонимы, только точные фильтры
   (раздел «Поиск и MCP для агентов» ниже).

3. **Возврат: вывод агента в карточку.** `submit_verdict` в `argus-mcp` или
   `POST /api/incidents/INC-12/triage` с bearer `ARGUS_AGENT_TOKEN` (отдельный токен, кроме
   вывода ничего не открывает; `argus init` создаёт его в новых установках, пусто — запись
   выключена). Вывод виден в карточке как подсказка, статус меняет только человек.

### Инструкции к правилам

Как разбирать срабатывание, пишется в самом правиле обычным текстом:

```yaml
analyst:
  profile: on-prem-strict
  instruction: |
    1. Проверь, был ли с этого адреса успешный вход в течение часа.
    Норма: свой мониторинг со старым паролем, один и тот же логин.
    Угроза: успешный вход после подбора.
  instruction_en: |   # для ARGUS_LANG=en, необязательно
    ...
```

До 8 КБ: более длинная инструкция не применяется, движок пишет предупреждение в журнал, а само правило
работает. Инструкцию видит человек в карточке и читает агент (`get_instruction`,
`GET /api/incidents/{id}/triage`). Версия — хеш текста: вывод по устаревшей версии консоль
отклоняет (409 `instruction_changed`). Инструкции есть у `lsass-access`, `lateral-smb`,
`rbac-escalation`, `dns-tunnel` и `host-ssh-bruteforce`. В файле формата Sigma блока `analyst` нет,
поэтому инструкцию можно задать только в правиле ARGUS.

Порядок работы агента: вебхук → `get_instruction` → `get_incident`, `get_log`, `get_actor`,
поиск → `submit_verdict`. Встроенная модель (`ARGUS_ANALYST_PROFILE`) журнал не
запрашивает и инструкций не использует.

### Проверка инструкции на прошлых инцидентах

Прежде чем доверять инструкции, прогоните её на инцидентах, которые уже закрыли люди.

В каталоге ARGUS создайте настройку сервера MCP; токенов в файле нет, они берутся из окружения:

```sh
mkdir -p ~/argus-trial/empty
cat > ~/argus-trial/mcp.json <<EOF
{"mcpServers": {"argus-trial": {"command": "$PWD/bin/argus-mcp", "env": {
  "ARGUS_URL": "https://localhost:8443", "ARGUS_INSECURE_TLS": "1", "ARGUS_MCP_TRIAL": "1",
  "ARGUS_API_TOKEN": "\${ARGUS_API_TOKEN}", "ARGUS_AGENT_TOKEN": "\${ARGUS_AGENT_TOKEN}"}}}}
EOF
```

Введите по очереди `ARGUS_API_TOKEN` и `ARGUS_AGENT_TOKEN`:

```sh
read -rs ARGUS_API_TOKEN && read -rs ARGUS_AGENT_TOKEN && export ARGUS_API_TOKEN ARGUS_AGENT_TOKEN
```

Запустите прогон из пустого каталога (Claude Code 2.1.248 или новее):

```sh
cd ~/argus-trial/empty && claude -p "Возьми trial_queue для правила a41c-auth-031 и разбери каждый инцидент по инструкции" \
  --restricted --strict-mcp-config --mcp-config ~/argus-trial/mcp.json --no-session-persistence \
  --permission-mode dontAsk --tools "" --allowedTools "mcp__argus-trial"
```

`--tools ""` убирает все встроенные инструменты, `--strict-mcp-config` — остальные серверы MCP,
`--restricted` — ваши настройки. Один `--allowedTools` этого не делает: агент смог бы прочитать `.env`
и увидеть ответы людей.

С `ARGUS_MCP_TRIAL=1` сервер MCP убирает из ответов статус, владельца, заметку, историю,
комментарии, анализ модели и похожие инциденты. Это честно, только если у агента нет другого
доступа к ARGUS: не давайте ему рядом обычный `argus-mcp` и `ARGUS_API_TOKEN`.

Попытка одна на инцидент и версию инструкции, как бы агент себя ни назвал: сравнить двух агентов на
одной версии нельзя. Изменили текст — очередь начинается заново.

Результат — только в консоли, на странице `/rules/agreement`: совпадения с людьми, **пропущенные угрозы**
(человек признал атаку, агент нет), лишние тревоги и список расхождений. Если человек при закрытии уже видел вывод агента, совпадение может быть завышено.
Автоматического закрытия по выводу агента нет. `GET /api/incidents/trial?rule=…` отдаёт лишь очередь:
номера ещё не разобранных инцидентов, сколько их всего и сколько разобрано.

### Отчёт об атаке и постмортем: скилл `argus-incident`

Скилл для Claude Code и других агентов, понимающих `SKILL.md`: агент разбирает инцидент через
`argus-mcp` и собирает `incident.html` (путь атаки, шаги с записями журнала, проверки) и
`postmortem.md`.

```sh
cp -r skills/argus-incident ~/.claude/skills/
claude "Разбери INC-12: отчёт по атаке и постмортем"
```

Факты агент пишет в `report.json`, оба документа собирает `render.py` (только `python3`, без
зависимостей): строки из журналов экранируются, шаг без записи журнала нельзя пометить
подтверждённым. HTML — один файл, ничего не загружает из сети. Это черновик: проверяет его человек.
Каждый запуск создаёт рядом с `report.json` новый каталог с временем в имени и больше его не меняет; ссылка
`current` ведёт на самый новый. Старые каталоги не удаляются: лишние уберите сами.

Перед сборкой `render.py` сам спрашивает у ARGUS через `argus-mcp` о каждом инциденте, номер которого есть в
любом тексте отчёта: адрес берёт из `~/argus-agent/mcp.json` (файл из следующего раздела, другой —
`--mcp-config`), токен — из окружения. Если
хоть один инцидент в слепом разборе, сервер его не знает, не ответил за 20 секунд или `argus-mcp` старше rc48,
отчёта не будет: в `current/` появится `STATUS.txt` с причиной и командой на потом, которая спросит ещё раз. Цель
проверки — не повлиять на решение аналитика, а не скрыть вывод от владельца машины: `report.json` лежит там же
открыто, до закрытия инцидента его не открывайте. Если агент описал другой инцидент, не назвав номера,
проверка этого не заметит.

Доступа к `argus-mcp` по HTTP нет — соберите отчёт сами, в терминале: `render.py --without-server report.json`
попросит подтвердить, что инциденты закрыты. Так же собирается отложенный отчёт: `current/report.json`. Без
терминала, то есть из агента или скрипта, этот ключ не работает.

### Страница «MCP» и приёмник вебхука

Страница `/mcp` консоли показывает, отвечает ли `argus-mcp`, задан ли токен агента и доходят ли
вебхуки, и даёт готовые команды для Claude Code, Codex и Cursor. Значений токенов на ней нет.

Готовый приёмник — `webhook.py` в каталоге скилла: проверяет `X-Argus-Signature`, отбрасывает
повторы по `delivery_id` и запускает команду, подставив вместо `{id}` номер инцидента. Остальное из
тела в команду не попадает. Разборы идут по одному, а по одному инциденту — строго в порядке вебхуков: пока
первый не закончен, второй ждёт, остальные инциденты он не держит.

Задание сохраняется в `argus-spool/` до ответа 202, поэтому долгий разбор не зависит от повторов движка
(8 попыток, около 4 минут), а перезапуск ничего не теряет: прерванный разбор начинается заново, всего до 3 раз.
Больше 100 заданий в очереди — ответ 503, движок повторит. Второй приёмник на том же каталоге не запустится.
Запрос с `sent_at` дальше 24 часов от часов приёмника отклоняется. Ошибка диска не теряет задание и не тратит
попытку: приёмник повторяет шаг с растущей паузой, готовый разбор заново не запускается.

По SIGTERM, SIGINT и SIGHUP, а также если приёмник убит (`kill -9`), агент и его группа процессов завершаются;
новый приёмник не начнёт тот же разбор, пока прежний агент жив. Процесс, который сам вышел из группы (`setsid`,
демон), так не остановить. У Claude Code с командой ниже нет командной строки, и он этого не делает; свой агент не
должен запускать демонов. В Linux надёжнее запускать приёмник под systemd: он завершает всё, что осталось в
группе cgroup сервиса, это его режим по умолчанию (`KillMode=control-group`). Пример — ниже.

```sh
mkdir -p ~/argus-agent
cat > ~/argus-agent/mcp.json <<'EOF'
{"mcpServers": {"argus": {"type": "http", "url": "https://argus.example.org:8445/",
  "headers": {"Authorization": "Bearer ${ARGUS_MCP_TOKEN}"}}}}
EOF
```

Введите по очереди токен MCP и секрет вебхука — тот же, что в `.env` ARGUS:

```sh
read -rs ARGUS_MCP_TOKEN && read -rs ARGUS_WEBHOOK_SECRET && export ARGUS_MCP_TOKEN ARGUS_WEBHOOK_SECRET
```

```sh
python3 ~/.claude/skills/argus-incident/webhook.py --dir ~/argus-agent --listen 0.0.0.0:8787 \
  --cert /etc/argus-agent/agent.crt --key /etc/argus-agent/agent.key -- \
  claude -p "Разбери {id} скиллом argus-incident и запиши вывод" \
  --restricted --strict-mcp-config --mcp-config ~/argus-agent/mcp.json \
  --plugin-dir ~/.claude/skills/argus-incident --no-session-persistence \
  --permission-mode dontAsk --tools "Skill,Write" \
  --allowedTools "mcp__argus" "Skill(argus-incident:argus-incident)" "Edit(/report.json)"
```

Агент без присмотра читает журнал, куда пишет и атакующий, поэтому права в команде узкие: инструменты
ARGUS и запись одного файла `report.json` в пустом каталоге, который приёмник создаёт на каждый запуск.
Командной строки и чтения файлов у агента нет; `--restricted` и `--strict-mcp-config` не пускают ваши
настройки и другие серверы MCP, поэтому скилл подключён явно, через `--plugin-dir`. Нужен Claude Code
2.1.248 или новее. Не добавляйте `Bash(python3:*)`: это выполнение любого кода.

`report.json` приёмник забирает и сам, проверив слепой разбор через `~/argus-agent/mcp.json`, собирает отчёт,
куда агент не пишет: `argus-reports/INC-12/current/`. Чем кончился разбор, если отчёта нет, сказано там же в
`STATUS.txt`; прежние отчёты лежат рядом, в каталогах с временем. Если команда агента не запускается (нет файла
или прав), там будет причина, а задание подождёт: исправьте команду и перезапустите приёмник. Вывод
агента на экран не показывается, потому что повторяет вердикт; для настройки есть `--show-agent-output`. Свой
агент вместо Claude Code должен оставить `report.json` в текущем каталоге.

Если агент — `claude`, приёмник не запустится без `--restricted`, `--strict-mcp-config` и списка в `--tools`
или с отключённой проверкой прав. Это защита от устаревшей команды, а не песочница: скрипт-обёртку и других
агентов приёмник не проверяет, их права — на вас. `ARGUS_ALLOW_UNSAFE_AGENT_COMMAND=1` снимает
запрет, о чём приёмник предупреждает при каждом запуске.

**Обновление с rc48.** Дождитесь, пока старый приёмник закончит разборы: его очередь была в памяти. Скопируйте
каталог скилла заново целиком, создайте `mcp.json`, задайте `ARGUS_MCP_TOKEN` и возьмите команду выше. Свой агент
или обёртка со старой командой запустится, но отчёта не будет: `report.json` нужен в текущем каталоге, а он
теперь новый и пустой на каждый запуск. Относительные пути в аргументах замените полными.

Сервис systemd: команду выше положите в скрипт с `exec` в начале, оба секрета — в файл с правами 0600.

```ini
[Service]
User=argus-agent
EnvironmentFile=/etc/argus-agent/env
ExecStart=/usr/local/bin/argus-agent-receiver
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Запускайте приёмник отдельным пользователем без своих ключей и файлов, порт откройте только серверу ARGUS. Агент,
который сам завершился с ошибкой, не запускается повторно: это видно в выводе приёмника.

Приёмник на одной машине с ARGUS может работать по http: `ARGUS_WEBHOOK_ALLOW_HTTP=true` и адрес
машины, видимый из контейнера (`http://host.docker.internal:8787/` в Docker Desktop, адрес шлюза
сети Docker в Linux — его же укажите в `--listen`).

Минимальный приёмник на `curl`:

```sh
# 1. вебхук пришёл: проверить подпись, взять incident.id
# 2. прочитать карточку и журнал источника за сутки
curl -sS -H "Authorization: Bearer $ARGUS_API_TOKEN" https://argus/api/incidents/INC-12
curl -sS -H "Authorization: Bearer $ARGUS_API_TOKEN" 'https://argus/api/v1/log?log=ci&level=high&since=24h'
```

Изоляция раннера (сеть, файловая система, набор инструментов модели) — ответственность того,
кто его запускает.

### Журнал для агентов: `GET /api/v1/log`

Простой REST поверх `argus.events`, чтобы агент мог спросить «что было в CI критичного за сутки»
одним запросом без языка поиска:

```
GET /api/v1/log?log=ci&level=critical&since=24h
GET /api/v1/log?log=telemetry&node=db-01&action=disk.usage&since=7d&limit=500
GET /api/v1/log?actor=i.petrov&since=30d&format=ndjson
```

| Параметр | Значение |
|---|---|
| `log` | `source` или `source_class` события: `ci`, `k8s`, `ngfw`, `telemetry`, `argus.system`… |
| `level` | нижняя граница: `info` (0–2), `low` (3–4), `medium` (5–6), `high` (7–8), `critical` (9–10) |
| `actor`, `node`, `src_ip`, `action` | точное равенство |
| `since` / `until` | длительность (`15m`, `24h`, `7d`, не больше 30 дней) и верхняя граница RFC 3339 |
| `q` | подстрока по `object` и `raw`, без учёта регистра |
| `limit` | по умолчанию 200, не больше 1000 |
| `format` | `json` (`{"items":[…],"count":n}`) или `ndjson` |

Авторизация — сессия консоли или `ARGUS_API_TOKEN`. В ответе каждое событие несёт `value` и `unit` — числовое измерение,
если источник его передал (см. «Телеметрия хостов»).

## Поиск и MCP для агентов

Страница «Поиск» — аналог Discover: строка запроса по событиям всех источников (и по
алертам Wazuh при включённом модуле), гистограмма, фасеты по полям, раскрытие записи до исходного JSON,
выгрузка CSV/JSON. Синтаксис: `root 203.0.113.5 agent:web-01 level>=10 -group:syscheck
desc:"brute force" srcip:10.0.*`; для событий — `source:k8s.audit actor:oidc:i.petrov attr.rule_groups:sshd`.
То же через API: `GET /api/search?index=events&q=...&range=24h[&format=csv|export&limit=N]`
(`index=alerts` — только с модулем Wazuh); простые выборки без языка запросов — `GET /api/v1/log`.

Свободный текст (слово или фраза без поля) — подстрока без учёта регистра в любом поле
записи: `raw`, субъект, объект, узел, адреса, действие, атрибуты (вместе с ключами). Слова
от 4 байт ускоряет n-граммный индекс `idx_text` (миграция 0030): гранулы, где такой
подстроки заведомо нет, не читаются, поэтому редкое слово или адрес находится за доли
секунды на любом окне. Частое слово (`sshd`) и слова короче 4 байт индекс не сужает —
нужное время задают поля (`source:`, `node:`) и интервал. Страница результатов
показывается сразу; распределение с итогом и поля догружаются отдельно, у каждого свой
бюджет (15 и 10 с): не уложились — страница остаётся, вместо блока причина, пейджер
предлагает следующую страницу, только когда она подтверждена: страница читает на одну
строку больше (51-я строка — `has_more`), а `total` считает лишь доказанные строки. Ссылка
на предыдущую страницу остаётся и на пустой дальней странице. Поля (фасеты) считаются по
последним 10 000 совпадениям. В API то же: `total_exact`, `incomplete`, `notice`,
`facets_sample` в ответе `GET /api/search`.

Индекс получают новые куски таблицы; старые читаются как раньше, пока для них индекс не
построен вручную (тяжёлая мутация, запускать в спокойное время; ~6,5 байт на событие,
~800 МиБ на 120 млн событий):

```sh
docker compose exec clickhouse clickhouse-client --query "ALTER TABLE argus.events MATERIALIZE INDEX idx_text"
docker compose exec clickhouse clickhouse-client --query "ALTER TABLE argus.wazuh_alerts MATERIALIZE INDEX idx_text"
```

«Журнал» (`/events`) — лента событий всех источников с фильтрами по источнику, хосту,
серьёзности и правилу, гистограммой, раскрытием до сырого события, связью с инцидентом
и live-tail (`GET /api/events/tail`, курсор `received_at|id`, только закрытые секунды
`received_at < now() − 2`). Поле `rule` в запросе событий: `rule:5763` — правило Wazuh,
`rule:a41c-auth-030` — события источника и узла его инцидентов внутри окна инцидента.
Ограничения `rule:<правило корреляции>`: берутся 5000 последних инцидентов правила, у
шумного правила старые окна не попадут; на окне 7–30 дней проверка окон идёт по
каждому событию диапазона и может упереться в `max_execution_time` (20 с) — тогда
консоль предложит сузить интервал, добавьте `source:`/`node:` или выберите меньший диапазон.

MCP-сервер `mcp/` отдаёт агентам (Claude Code, Cursor) инструменты `search_alerts`,
`search_events`, `get_log`, `list_incidents`, `get_incident`, `get_actor`, `sources_health`,
`get_instruction` (и `submit_verdict` при заданном `ARGUS_AGENT_TOKEN`) и ресурс
`argus://search-syntax`. Это мост к API консоли по bearer-токену `ARGUS_API_TOKEN`
(`.env`, только чтение, ≥32 символов). Локально:

```sh
make mcp                                   # → bin/argus-mcp
ARGUS_URL=https://localhost:8443 ARGUS_INSECURE_TLS=1 ARGUS_API_TOKEN=... bin/argus-mcp   # stdio
APP_VERSION=$(cat VERSION) docker compose --profile mcp up -d mcp     # Streamable HTTP на 127.0.0.1:18095
```

`ARGUS_URL` — конечный адрес консоли: перенаправления (например, с http на https) `argus-mcp` не выполняет.
Прокси с единым входом перед консолью должен пропускать `/api/*` с заголовком `Authorization`.

По HTTP сервер требует `Authorization: Bearer <ARGUS_MCP_HTTP_TOKEN>` — отдельный токен
(≥32 символов, не равный `ARGUS_API_TOKEN`; без него в режиме `-http` сервер не стартует)
и отклоняет запросы с браузерным `Origin`, кроме перечисленных в `ARGUS_MCP_ALLOWED_ORIGINS`.
Лимит — `ARGUS_MCP_RATE_PER_MIN` (300) запросов в минуту на сессию (`Mcp-Session-Id`) или токен,
считается после проверки bearer. Инструменты с `limit` отдают до 500 строк без `raw`.

Наружу MCP публикует Caddy на `:8445` (TLS как у консоли): `MCP_BIND=0.0.0.0` открывает порт,
`MCP_ALLOWED_NETS` — сети клиентов (остальным 403). Клиенты с самого хоста приходят в
контейнер с адреса шлюза Docker; шлюз разрешает `MCP_ALLOW_HOST=1`, по умолчанию — только при
`MCP_BIND` на loopback. В rootless Docker, при userland-proxy и на Docker Desktop с адреса
шлюза приходят все клиенты: там при `MCP_BIND=0.0.0.0` включённый `MCP_ALLOW_HOST` пустил бы
всех, и остался бы только bearer.

Значения из событий (субъект, узел, IP, домен, хеш) передаются точными фильтрами
инструментов поиска (`actor`, `node`, `src_ip`, `dst_ip`, `action`, `source`, `domain`,
`hash`, `rule_id`): каждое валидируется и уходит литералом в кавычках, где ни операторы,
ни `*` не действуют. Подстановка в `query` превратила бы `svc-backup -action:secret_read`
в отрицание.

В строке поиска `*` в кавычках — литерал (`actor:"svc-\*"`), маска — без кавычек
(`srcip:10.0.*`) или, если в маске есть пробелы, `~"…"` (`desc:~"*brute force*"`). Старая
форма маски в кавычках (`desc:"*foo*"`) отклоняется с подсказкой, а не даёт пустую выдачу.

Ответы консоли проходят редакцию (`triage/redact`, общий код с движком). Профиль `full` (по умолчанию) вырезает секреты и канарейки. Профиль `triage` —
для агента разбора с облачной моделью: запросы с `ARGUS_MCP_TRIAGE_TOKEN` (или все при
`ARGUS_MCP_PROFILE=triage`) получают только разрешённые поля, субъекты, владельцы, авторы,
локальные части e-mail, телефоны и имена в домашних каталогах — псевдонимами `subj-…`
(ключ `ARGUS_PSEUDONYM_KEY` сервера argus-mcp; один ключ — одинаковые псевдонимы между сессиями;
псевдоним принимается фильтром `actor`), ссылки обезврежены (`hxxps://`), у строк с `pii=1`
свободный текст скрыт; свободный `query` и `include_raw` сервер отклоняет. Чтобы поиск
не стал оракулом по нередактированным данным, в triage `actor` принимает только псевдоним
`subj-…` из ответов MCP, `node` — только имя, которое MCP уже выдал открытым, или псевдоним
`host-…` (узел `ws-ivanov` или `srv-<фамилия из логина>` в ответе — псевдоним), `domain` ищется
равенством `attr.domain` (полное имя с буквенным TLD), а не подстрокой по записи, `hash`
отклоняется (поля хеша в схеме нет), `list_incidents.q` — только `INC-N`; в текстах ошибок
консоли процитированное скрыто. Псевдонимы разрешает только тот процесс argus-mcp, который
их выдал: псевдоним из внешней задачи агент сначала получает заново через `get_incident`. Редакция по
шаблонам — не гарантия: имена людей в тексте ловит только словарь `ARGUS_REDACT_NAMES_FILE`,
флаг `pii` — дополнительный сигнал. Запись словаря заменяется целиком и каждым своим словом
длиннее трёх букв («Сидорова Анна» ловит «Анна Сидорова» и «Сидорова»), но словоформы
(«Сидоровой», «Анне») — только отдельными записями. Что шаблоны сознательно не ловят —
в `triage/redact/doc.go`.

Claude Code: `claude mcp add argus -e ARGUS_URL=https://localhost:8443 -e ARGUS_INSECURE_TLS=1 -e ARGUS_API_TOKEN=... -- ./bin/argus-mcp`
(для агента с облачной моделью — `-e ARGUS_MCP_PROFILE=triage` и `-e ARGUS_PSEUDONYM_KEY=...`).

## Телеметрия хостов и единые правила

Правило ИБ и правило эксплуатации пишутся одинаково: событие с полями, `selection`,
`threshold` с окном и `group_by`. Разница только в источнике. Чтобы числовые измерения
(заполнение диска, load, очередь) жили в том же журнале, у события есть `value` (Float64) и
`unit`. Любой экспортер шлёт их NDJSON в `POST /ingest/events`:

```json
{"ts":"2026-10-24 18:00:00.000","source":"telemetry.node","source_class":"telemetry",
 "action":"disk.usage","node":"db-01","object":"/var/lib/clickhouse","value":91.4,"unit":"percent"}
```

`scripts/telemetry-sample.sh` — образец на `df`/`uptime` для cron раз в минуту
(`ARGUS_INGEST_URL`, `ARGUS_INGEST_TOKEN`, `ARGUS_TELEMETRY_SOURCE`). Рядом лежат два правила,
которые читаются одинаково:

```yaml
# rules/wazuh/ssh-bruteforce.yml            # rules/ops/disk-usage-high.yml
detection:                                   detection:
  selection:                                   selection:
    source: wazuh.agents                         source.class: telemetry
    event.action: rule.5763                      action: disk.usage
  threshold:                                     value: '>= 90'
    count: 20                                  reset:
    window: 30m                                  action: disk.usage
    group_by: node                               value: '< 90'
                                               threshold:
                                                 kind: consecutive
                                                 count: 3
                                                 window: 15m
                                                 group_by: node
                                               close_on:
                                                 action: disk.usage
                                                 value: '< 85'
```

Собственный сторож диска ClickHouse устроен так же: движок раз в минуту пишет событие
`source: argus.system, action: disk.usage, value: <занято, %>` и инцидент
`argus-disk-low` создаёт обычное правило `rules/ops/argus-disk-low.yml`, которое можно
править или отключить. `rules/ops/host-silence.yml` — узел перестал присылать телеметрию
(`threshold.kind: absence`). `threshold.kind: consecutive` — N нарушений подряд, а не любые N
за окно: серию обрывает событие `detection.reset` (тот же синтаксис, что `selection`), для
диска это замер ниже порога, поэтому 91 → 89 → 92 → 89 → 93 инцидента не даёт, а 91 → 92 → 93 —
даёт. `close_on` (`value: '< 85'`, гистерезис) закрывает инцидент только замером позже последнего
нарушения: старый нормальный замер перед серией инцидент не закрывает. Агрегаций по значению
(среднее, максимум за окно) в движке нет.

Свой перезапуск движок тоже видит сам. При старте он пишет `engine.started`, при штатной
остановке — `engine.stopped`. Если прошлый запуск не дошёл до `engine.stopped`, следующий
старт пишет `engine.restarted` (`attrs.reason`: `oom`, если cgroup насчитала `oom_kill`,
иначе `unclean`) и увеличивает метрику `argus_engine_unclean_restarts_total`. Два таких
старта за полчаса — инцидент `a41c-ops-069` (`rules/ops/engine-restart-loop.yml`, high):
на argus1 цикл OOM 02.11–04.11 почти двое суток был виден только в журнале Docker.
Разбирать его помогает профиль Go: `ENGINE_PPROF_ADDR=:6060` в `.env` поднимает pprof на
отдельном порту (`127.0.0.1:6060`, за `METRICS_TOKEN`), например
`curl -H "Authorization: Bearer $METRICS_TOKEN" 127.0.0.1:6060/debug/pprof/heap > heap.pb.gz`.

**Смена `group_by` у правила с открытыми инцидентами.** Ключ склейки пишется в инцидент
(`group_key`), поэтому после смены `group_by` новые группы заводят новые инциденты, а старые
остаются открытыми рядом. Чтобы открытый инцидент продолжился, в `detection` правила укажите
прежнее значение: `group_by_previous: attrs.peer` (у `rules/ops/collector-clock-skew.yml` —
переход с `attrs.peer` на `attrs.peer, attrs.source`). Тогда группа нового ключа забирает
открытый инцидент того же правила, субъекта и узла, если его `group_key` равен ключу её
событий по прежнему `group_by` (той же функцией, что и движок, с резервом на субъект) и сам
инцидент заведён по прежнему `group_by`: движок записывает в инцидент `group_by`, по которому
он заведён (миграция 0039), поэтому заведённые или уже перенесённые по новому `group_by`
инциденты не подхватываются и после рестарта. Номер, статус, владелец и заметка сохраняются;
переход к группировке по субъекту, узлу или адресу тоже поддержан. У строк до 0039 `group_by`
пуст — по какому ключу они заведены, неизвестно; их подхватывает только явная граница
`group_by_previous_before: "2026-11-01 17:56:44"` (UTC; инциденты, созданные раньше, — по
прежнему ключу; удобно брать время слияния смены `group_by`). Закрытые инциденты не
продолжаются. Поля проверяются при загрузке; когда старых открытых инцидентов не осталось, их
можно убрать.

Схема полей правила явная. Метаданные (`description`, `author`, `references`, `status`, `date`,
`modified`, `falsepositives`, `license`, `fields` и т. п.) разрешены. Неизвестное поле верхнего
уровня — предупреждение в журнале с файлом и строкой, правило загружается. Неизвестное поле
внутри `detection`, `threshold`, `respond` или `analyst` — отказ **этого** правила: остальные
загружаются, а при перечитывании для отвергнутого файла остаётся прежняя версия. `POST /reload`
в этом случае отвечает 422 со списком отвергнутых файлов и причин, а в `/metrics` растут
`argus_engine_rules_reload_failures_total` и `argus_engine_rules_rejected`. Так движок старой
версии не применяет правило частично: правила монтируются с хоста и перечитываются на лету,
поэтому при выкатке новый файл приходит раньше нового образа. 1 ноября на argus1 rc33
перечитал `collector-clock-skew.yml` с новым `group_by`, но без понятого им `group_by_previous`,
и завёл INC-5370 рядом с открытым INC-5312 до того, как стартовал rc34. Защита действует с
версии, где она появилась; до неё — обновлять образ раньше правил. `rules test` и `rules list`
по-прежнему отвергают весь каталог с ошибочным правилом.

Схема проверяется по развёрнутому дереву: YAML-алиасы и `<<` уже применены, поэтому
`detection: *options` с неизвестным полем внутри так же отвергается, а корректный `<<`
внутри `detection` работает. `id` у правил уникален: второй файл с тем же `id` подменил бы
политику первого (`respond`, `analyst`, уровень). При перечитывании остаётся правило того
файла, что был активен с этим `id` (в том числе сохранённая прежняя версия отвергнутого
файла), новичок отвергается; если активного нет (старт), остаётся файл, первый по пути в
лексикографическом порядке, остальные отвергаются — подброшенный `zz-*.yml` с `id` штатного
правила его не выключает. Отображение с нестроковым ключом (`7: …`) в `detection`,
`threshold`, `respond` или `analyst` — тоже отказ правила.
Каждый отказ движок пишет событием `source: argus.system`, `action: rules.rejected`
(`object` — файл, `attrs.rule_id`, `attrs.reason` — `schema_unknown_field`,
`duplicate_id`, `parse_error` или `invalid_value`; текст ошибки — только в журнале), а
`rules.recovered` — когда файл загружен и по нему открыт инцидент отказа: движок смотрит
открытые инциденты реестра, поэтому восстановление доходит и после рестарта, и после
временного удаления файла. Инцидент заводит правило
`rules/ops/rules-rejected.yml` (`a41c-ops-068`, high, по файлу), закрывает — восстановление.

### Метка закрытия и справочник ATT&CK

При завершении инцидента человек отвечает на фиксированные вопросы. Из ответов
считаются доля ложных срабатываний правила и согласие с агентом (`/rules/agreement`), они же
идут в датасет (`GET /api/incidents/labels`).

- **ИБ:**
  - исход — `disposition`;
  - нужна ли эскалация — `escalate`;
  - какой уровень правильный — `severity_level` 1–4; `severity_correct` движок вычисляет сам;
  - тактика `attack_tactic` и техника `attack_technique` ATT&CK, у каждой есть вариант «другое».
- **DevOps** (теги `ops.*`):
  - причина — `ops_cause`;
  - действовать ли сейчас — `ops_act_now`;
  - срочность 1–4 — `ops_urgency`;
  - необязательное «что сделали» — `ops_action`.

Справочник — **MITRE ATT&CK Enterprise v20.0** (attack-stix-data, выпуск 13.10.2026): 15
тактик, Defense Evasion в нём разделена на Stealth и Defense Impairment. Он лежит в
`engine/internal/attack/enterprise.json`, копия — в `web/src/lib/shared/attack-enterprise.json`;
источник, дата и sha256 исходного STIX записаны в шапке файла. Обновление:
`python3 -I scripts/attack-enterprise.py <enterprise-attack-X.Y.json> X.Y <url> <дата>`. Тест
движка требует, чтобы обе копии совпадали. Тактика по умолчанию берётся из тега правила
`attack.<tactic>`, например `attack.credential_access`. Кандидатов техники не больше 20:
сначала техники из тегов `attack.tNNNN[.NNN]`, затем соседние по тактике.

## Паспорт сотрудника

Паспорт — представление над журналом, а не отдельная база: срез по человеку за период — входы,
хосты и сеансы, сеть, приложения, изменения, инциденты. Ключ — идентичность с учётом времени
действия: «кто сидел на 10.77.0.42 пятнадцатого числа» восстанавливается из истории алиасов, а не
из текущего снимка.

Для сводки активности и поиска непривязанных учётных записей консоль
загружает справочник алиасов целиком. Если записей больше 100 000,
консоль сообщает об ошибке и не показывает неполный расчёт.

**Откуда ARGUS знает, кто есть кто.** Три источника, все пишут в `argus.identities` и
`argus.identity_aliases` (миграция 0026; алиас действует при `valid_from ≤ ts < valid_to`):

1. **События `identity.alias`** от любого экспортера — IdP, VPN-контроллер, каталог — обычным
   NDJSON в `POST /ingest/events`; движок материализует их в таблицу и оставляет в журнале как
   факт «кто когда получил адрес». Снимок раз в пять минут — просто повтор того же события:
   без `valid_from` при уже действующем таком же алиасе новый интервал не открывается, явный
   `valid_from` — новая выдача с известным началом; `identity.alias.revoke` закрывает алиас. Не записанные из-за недоступного хранилища события
   движок повторяет на следующих циклах; очередь повтора живёт в памяти (до 10 000 событий, при
   рестарте теряется) — это не фатально: экспортеры повторяют снимки, дубли схлопывает
   ReplacingMergeTree.
   ```json
   {"ts":"2026-10-24 10:00:00.000","source":"vpn.example","source_class":"identity",
    "action":"identity.alias","actor_name":"i.petrov","outcome":"success",
    "attrs":{"alias_kind":"ip","alias_value":"10.77.0.42","confidence":"1"}}
   ```
2. **`identities.yml`** (`IDENTITIES_FILE`, монтируется как `cmdb.yml`) — ручная карта: персоны, их
   e-mail, логины, uid, адреса с интервалами `from`/`to`. Файл перечитывается при изменении,
   удалённые из файла алиасы помечаются удалёнными.
3. **`PUT /api/v1/identities`** — тот же документ в JSON от внешнего скрипта синхронизации;
   `DELETE /api/v1/identities/{person}/aliases?kind=&value=` закрывает алиас.

Виды алиасов: `email`, `login`, `uid`, `phone`, `ip`, `host`, `sid`, `peer`; `ip` сопоставляется с
`src_ip`, `host` — с `node`, остальные — с `actor_name`. `email`, `login` и `host` сравниваются без
учёта регистра, `uid`, `sid`, `peer`, `ip` — точно. `phone` — номер в E.164: пробелы, дефисы и скобки
убираются, обязателен ведущий `+` и 8–15 цифр («+7 (999) 123-45-67» → «+79991234567»); им
представляются субъекты OTP-шлюзов и телефонии. Алиас, который в одном окне принадлежит двум
персонам, показывается как «неоднозначно», а не приписывается первому попавшемуся; субъект без
действующего алиаса — «не привязан» и виден в списке на `/actors` с действием «Привязать» (admin).

**Политики алиасов: чему доверять и как часто можно меняться.** Блок `policies` в `identities.yml`
ограничивает алиасы, которые приходят событиями `identity.alias` (источник `event:*`); файл и API
пишет администратор, к ним политики не применяются. Ключ — вид алиаса, вид без политики не ограничен:

```yaml
policies:
  ip:    { sources: ["event:vpn.*"], max_open: 3, churn: { max: 20, window: 24h }, on_violation: flag }
  host:  { sources: ["event:mdm.*"], max_open: 1, churn: { max: 1, window: 30d }, on_violation: hold }
  email: { sources: ["event:idp.*"], churn: { max: 1, window: 90d }, on_violation: reject }
  phone: { sources: ["event:idp.*", "event:otp.*"], max_open: 2, on_violation: flag }
```

`sources` — глобы допустимых источников (пустой список запрещает события для вида),
`max_open` — не больше одновременно действующих алиасов вида у персоны, `churn: {max, window}` —
не больше новых интервалов за окно (`24h`, `30d`, `2w`). `on_violation`: `flag` — записать с
пометкой `policy:<rule>` (по умолчанию); `hold` — записать с `confidence: 0.3`: консоль показывает
алиас «на удержании», но не использует его для склейки событий и резолва, пока admin не подтвердит;
`reject` — не записывать. Повтор уже известного интервала нарушением не считается: экспортеры
повторяют снимки. Так выражается «доверять смене IP, но не устройства»: разные источники и пороги
на разные виды, без отдельного механизма.

Каждое нарушение — обычное событие в журнале: `source: argus.identity`,
`action: identity.policy.violation`, `actor_name` — персона, `object` — `вид:значение`,
`attrs.rule` — `sources | max_open | churn`, `attrs.action_taken`, `value` — наблюдённое число.
По нему работают те же правила, что и для ИБ: `rules/ops/identity-device-churn.yml` (medium) и
`rules/ops/identity-untrusted-source.yml` (high); счётчик — `argus_engine_identity_policy_total{rule,action}`.
Проверить: `REPLAY_REBASE=0 ./scripts/argus rules test --replay fixtures/events/identity-policy.ndjson`.

**Консоль.** «Субъекты» (`/actors`) — персоны с активностью за период и не привязанные субъекты;
`/actors/<person>` — паспорт с переключателем периода (24h / 7d / 30d, не больше 30 дней за
запрос) и экспортом в Markdown (`GET /api/v1/actors/<person>/report`). Ссылка на субъект в карточке
инцидента, поиске и источниках ведёт в паспорт через `/actors/by-alias?v=…`. «Кому принадлежит»
(`/actors/lookup?v=…`, форма на странице «Субъекты») — по почте, логину, телефону, IP, хосту или id
персоны: кому значение принадлежит сейчас, все прошлые интервалы владения (включая закрытые и
удержанные), где оно встречалось в журнале за период; для IP — ещё и какие клиенты VPN подключались
с этого внешнего адреса (`attrs.connection_ip`). Каждый поиск — `actor.lookup` в журнале действий. Доступ — роли `analyst`
и `admin`; каждый показ и экспорт пишется в журнал действий (`actor.view`, `actor.export`), и без
записи в журнал данные не отдаются.

**Для агентов.** `GET /api/v1/actors?alias=<значение>&at=<время>` — резолв алиаса в персону
(`resolved | unbound | ambiguous`), `GET /api/v1/actors/<person>?range=7d` — паспорт в JSON, в
`argus-mcp` — инструмент `get_actor` (в профиле `triage` — с той же редакцией, что у
`search_events`). Алиас, который в окне делят две персоны, попадает в поле
`ambiguous`, а не приписывается одной из них.

Чего паспорт не покрывает: что приложение прочитало внутри себя (какая запись открыта) — это уровень
логов самого приложения; SSO и сеть этого не видят. Выборки паспорта отсекают гранулы bloom-индексом
`idx_actor_keys` (миграция 0032) по массиву всех ключей поиска — `actor_name`, `lowerUTF8(actor_name)`,
`src_ip`, `lowerUTF8(node)`: предфильтр `hasAny(…)` работает для любой смеси видов алиасов, в том
числе login ИЛИ адрес, где отдельные индексы `idx_actor`/`idx_src_ip` бессильны. Так работает, пока
значений немного (до 32 — паспорт одного человека). При сотнях значений — например, список «Субъекты»
по всем персонам — bloom почти ничего не отсекает: группа гранул «может содержать» одно из n значений с
вероятностью 1 − 0,99ⁿ. А `hasAny` сравнивает каждую строку с каждым значением. Поэтому там предфильтр —
`IN` по колонке каждого вида алиаса (хеш-множество), а подсчёт персон — поиск ключей строки
(`transform`) без OR по алиасам: на стенде 2 с на 180 млн строк вместо таймаута. Индекс получают новые
куски таблицы; по старым его строят один раз вручную — фоновая мутация по всей `events`, запускать в
спокойное время (повтор миграции её не ставит). Сначала проверьте, не поставила ли её прежняя 0032 (до
PR #28 миграция материализовала индекс сама): строка с `is_done = 1` — индекс уже построен, шаг не
нужен; `is_done = 0` — мутация ещё идёт, ждать; пусто — запустить. Засчитывается только команда
целиком: `… IN PARTITION …` строит индекс по одной партиции, а похожее имя (`idx_actor_keys_v2`) —
другой индекс. ClickHouse хранит лишь последние завершённые мутации, поэтому пусто бывает и после
очень старой материализации — повтор тогда только лишняя работа, не ошибка:

```sh
docker compose exec clickhouse clickhouse-client --query "SELECT command, create_time, parts_to_do, is_done, latest_fail_reason FROM system.mutations WHERE database = 'argus' AND table = 'events' AND trimBoth(command) = 'MATERIALIZE INDEX idx_actor_keys' ORDER BY create_time"
docker compose exec clickhouse clickhouse-client --query "ALTER TABLE argus.events MATERIALIZE INDEX idx_actor_keys"
```

Ход — тем же первым запросом (`parts_to_do`, `is_done`).

## Модуль Wazuh

Wazuh — популярный open-source HIDS, поэтому его поддержка остаётся, но как модуль, а не
центр системы. Включение: `./scripts/argus init --with-wazuh` или в `.env`
`ARGUS_INTEGRATION_WAZUH=1` и `COMPOSE_PROFILES=wazuh`. Модуль добавляет:

- `shipper/` (Rust) — тейлит `/var/ossec/logs/alerts/alerts.json`, пишет в `argus.wazuh_alerts`,
  откуда MV копирует алерты в `argus.events` как `source: wazuh.agents`, `action: rule.<id>`;
- `policyd/` (Go + OPA) — агенты и SCA из REST API менеджера → `argus.policy_verdicts`;
- в консоли — «Алерты Wazuh», «Уязвимости» (CVE), «MITRE ATT&CK», «Политики», «Агенты»,
  «Управление» (группы, `agent.conf`, кастомные правила менеджера через `WAZUH_API_*`),
  индекс `alerts` в поиске, дашборды `wazuh-*`; пути — `/wazuh/*`;
- правила корреляции на алертах Wazuh — `rules/wazuh/`.

Без модуля ничего из этого не поднимается и не показывается; таблицы в ClickHouse создаются
миграциями в любом случае и остаются пустыми. `./scripts/argus init --without-wazuh` (или ответ
«нет» на вопрос) ставит `ARGUS_INTEGRATION_WAZUH=0`, убирает профиль `wazuh` и комментирует
`WAZUH_API_URL` и заглушку `WAZUH_API_PASSWORD`: без модуля движку не нужны ни адрес менеджера,
ни пароль — исполнитель active-response не настраивается, переменные `WAZUH_*` не проверяются.
С `--with-wazuh` движок отказывается стартовать с паролем-заглушкой `change-me` (кроме стенда
`ARGUS_DEV=1`). Включить модуль позже: `./scripts/argus init --with-wazuh --no-up`, затем вписать
`WAZUH_API_URL`, `WAZUH_API_PASSWORD`, `WAZUH_ALERTS_DIR`. Механика Wazuh не меняется: регистрация агентов,
доставка `agent.conf` и применение правил — штатные. Для разработки без менеджера:
`node scripts/mock-wazuh-api.mjs` и `WAZUH_API_URL=http://localhost:55001`.

## Прод: чек-лист перед выкаткой

1. **Диск** — данные ClickHouse на отдельном разделе (`scripts/init-storage.sh`, раздел выше).
   Движок раз в минуту пишет событие `argus.system / disk.usage` с процентом занятого места,
   а правило `rules/ops/argus-disk-low.yml` заводит инцидент при 90 % и закрывает его, когда
   место вернётся; порог меняется в правиле.
2. **Секреты** — `./scripts/argus init`: семь паролей ClickHouse, `ENGINE_TOKEN`,
   `ARGUS_INGEST_TOKEN`, `ARGUS_API_TOKEN`, `ARGUS_MCP_HTTP_TOKEN`,
   `ARGUS_PSEUDONYM_KEY`, `POLICYD_TOKEN`, `BACKUP_KEY`; `WAZUH_API_PASSWORD` — руками. `.env` с правами `600`, в git не попадает.
   `ARGUS_DEV` в бою не задаётся. Пароль `admin` — из `/data/admin-password.txt`, сменить
   в «Настройках», включить TOTP или SSO.
3. **Память** — `CLICKHOUSE_MEM_LIMIT` под машину (4g по умолчанию; ClickHouse берёт
   80 % от лимита), остальным сервисам лимиты заданы в compose.
4. **Сертификаты** — свой вместо внутреннего CA: файлы в `./caddy/certs`,
   `CONSOLE_TLS="/certs/console.crt /certs/console.key"`; syslog TLS — `SYSLOG_TLS_ADDR=:6514`
   и сертификат в `./collector/certs`; менеджер Wazuh — `WAZUH_CA_FILE` или
   `WAZUH_CERT_SHA256` вместо `WAZUH_INSECURE_TLS`.
5. **Сеть** — syslog/NetFlow по UDP не аутентифицируются: закрывайте файрволом по адресам
   источников, `NETFLOW_EXPORTERS` — allow-list экспортеров, `INGEST_BIND` — интерфейс
   для TLS-портов. Вебхуки — только через `:8089` (TLS + `X-Argus-Token`).
6. **Бэкап** — `./scripts/backup.sh` по cron (`0 3 * * * cd /opt/argus && ./scripts/backup.sh`),
   `BACKUP_DIR` на другом диске, ключ (`BACKUP_KEY` / `BACKUP_AGE_RECIPIENT`) — отдельно
   от бэкапов; раз в квартал — тестовое `restore.sh` на стенде.
7. **Реагирование** — `ARGUS_RESPOND_NEVER_BLOCK_*` (свои адреса, балансировщик),
   `ARGUS_RESPOND_TRUSTED_*` (адреса коллекторов), неделя в `simulate` перед `ips`.
8. **Мониторинг** — `/metrics` коллектора (8088) и движка (8090, Bearer `METRICS_TOKEN`), готовые алерты
   `ops/prometheus-alerts.yml`, scrape — `ops/prometheus-scrape.yml`; `docker compose ps`
   показывает healthcheck'и всех сервисов, включая шиппер (`/healthz` на `shipper:9101` —
   503, если файл алертов недоступен или ClickHouse не принимает батч дольше 5 минут;
   `/metrics` там же доступен только из internal-сети `data`). Разбор типовых отказов —
   ниже, «Раннбук дежурного».
9. **Образы** — `make deploy` проверяет подписи cosign (`COSIGN_PUBKEY` в `.env`);
   базовые образы пришпилены по digest, релиз не выходит с HIGH/CRITICAL в trivy.
10. **Windows-хосты** — через агент Wazuh (модуль Wazuh, мастер «Добавить агента» на
    странице «Управление») либо Vector/NXLog/Winlogbeat → `/ingest/winlog`
    ([docs/sigma.md](sigma.md#события-windows)).
11. **Агенты разбора** — приёмник вебхука проверяет `X-Argus-Signature`; агенту с облачной
    моделью — `argus-mcp` в профиле `triage` (`ARGUS_MCP_TRIAGE_TOKEN`); изоляция самого
    раннера (сеть, файлы, инструменты модели) — на стороне раннера.

## Раннбук дежурного

| Симптом | Что проверить | Что сделать |
|---|---|---|
| Событий нет, источники «молчат» на `/sources` | `docker compose logs collector`, `curl -s localhost:8088/metrics \| grep spool` | переполнен spool → место на диске `collector-state`; источник не доходит → файрвол, `INGEST_BIND`, токен `X-Argus-Token` |
| Инциденты не появляются при живом потоке | `docker compose logs engine`, `GET :8090/rules` (ошибки загрузки правил) | `./scripts/argus rules test`; `POST :8090/reload` с `ENGINE_TOKEN` после правки правил |
| Инцидент `a41c-ops-066` (коллектор не пишет) | `curl -s localhost:8088/metrics \| grep stuck`, `docker compose logs collector \| grep "запись в ClickHouse стоит"`, `system.errors` и `system.query_log` ClickHouse | данные ждут в spool; чинить ClickHouse (память, диск, `max_*` профиля `argus_collector`), коллектор допишет сам |
| Инцидент `a41c-ops-062` (диск ClickHouse) | `df -h` на томе `clickhouse-data`, `SELECT * FROM system.disks` | расширить раздел или снизить TTL в миграции; ClickHouse при нехватке места отклоняет вставки, не затирает старое |
| Консоль отвечает 503 «хранилище недоступно» | `docker compose ps clickhouse`, `docker compose logs migrator` | `migrator` отказывает на слабых паролях; после восстановления ClickHouse консоль поднимается сама |
| Паспорт не открывается, «журнал действий недоступен» | таблица `argus.console_audit` и права `argus_console` | без записи в журнал ПДн не отдаются намеренно; восстановить ClickHouse, затем повторить |
| Не доставляются вебхуки | `argus_engine_webhook_*` в `/metrics`, лог `webhook:` движка | 4xx — окончательный отказ (проверить подпись у приёмника), 5xx/сеть — ретраи до 5 мин; очередь 1000 |
| Пароль `admin` утерян | — | `docker compose stop web && docker compose run --rm --no-deps --entrypoint node web /app/reset-admin-password.cjs` |
| Восстановление из бэкапа | список архивов в `BACKUP_DIR` | `./scripts/restore.sh <имя-архива>`; прогон на стенде раз в квартал; при `down -v` сначала `backup.sh` |

## Обновление

Сначала резервная копия: миграции базы необратимы, вернуться на прежнюю версию можно только с ней.

**Установка на образах выпуска** (`install.sh`, `make deploy`) — в каталоге ARGUS:

```sh
./scripts/backup.sh              # каталог — BACKUP_DIR, по умолчанию /var/backups/argus
./scripts/argus upgrade vX.Y.Z   # тег из https://github.com/k1dory/argus/releases
```

Команда скачивает тег, дописывает в `.env` новые секреты (остальное не трогает), проверяет подписи
(если задан `COSIGN_PUBKEY=./cosign.pub`, нужен `cosign`), скачивает образы, пересоздаёт контейнеры и
ждёт ответа сервисов. Она спрашивает, есть ли копия (без терминала — ключ `--yes`), и отказывает, если
в файлах репозитория есть свои правки, выпуск старше установленного, контейнеры или тома принадлежат
другой установке (`--adopt` — как у `install.sh`), имя проекта compose зависит от версии или уже идёт
другое обновление. Свои `cmdb.yml` и
`identities.yml` держите в отдельных файлах: пути — `ARGUS_CMDB_FILE` и `ARGUS_IDENTITIES_FILE`. Не
скачались образы — возвращает прежний код и `.env`, контейнеры остаются прежними. Обновление прервалось позже —
повторите ту же команду.

В выпусках по 1.0.0-rc48 этой команды ещё нет: один раз перейдите на новый тег руками
(`git pull` в копии от `install.sh` ничего не меняет — она стоит на теге).

```sh
./scripts/backup.sh
git fetch origin refs/tags/vX.Y.Z:refs/tags/vX.Y.Z && (umask 022; git checkout vX.Y.Z)
./scripts/argus upgrade vX.Y.Z
```

**Из исходников** (`make up`, сборка на хосте):

```sh
./scripts/backup.sh
git pull                          # ветка main; или git checkout нужного тега
./scripts/argus init --no-up      # допишет новые секреты в .env, если появились
make up
```

Образы собирает релизный конвейер `.github/workflows/release.yml` по тегу `vX.Y.Z`.

Версия стека — в `VERSION` (показывается в шапке консоли), изменения — в `CHANGELOG.md`.

**При переходе на 0042** остановите старые экземпляры `web`, затем запустите
обычное обновление. Перед стартом новой консоли `migrator` должен применить
`0042_triage_reopen.sql`. Миграция добавляет в `triage_verdicts` идентификатор
запроса и включает дедупликацию вставок. История и действующие вердикты
сохраняются. Обновите открытые карточки перед повторным разбором (сам повторный разбор агентом позже
удалён вместе с `/api/triage/*`; таблицы остаются).
Если в ClickHouse ограничен доступ к системным таблицам, для проверки
дедупликации консоли нужен доступ на чтение полей `database`, `name`
и `engine_full` таблицы `system.tables`.
Если отдельно импортируете старую историю без токенов, для этой вставки
задайте `insert_deduplicate=0`, чтобы сохранить совпадающие строки.

При каждом запуске `migrator` сверяет пароли и гранты служебных пользователей.
Для новой установки и обновления он применяет только файлы, которых ещё нет
в `argus.schema_migrations`. Сохраняйте журнал вместе с данными.

**Не запускайте старые SQL-файлы вручную.** Например, `0010_respond_indexes.sql`
пересоздаёт `console_settings`. Если отметки о миграции нет, а таблица
уже обновлена или непуста, `migrator` остановится до её пересоздания.
При обновлении с 0009 остановите запись настроек до миграции. Проверьте версию
схемы и полноту журнала по согласованной резервной копии. Возврат к предыдущему
тегу не отменяет изменения схемы. Перед откатом проверьте совместимость версий
и сохраните резервную копию.

## CI

Статус `health-check` объединяет результаты CI. В конце сквозного теста,
после проверок API, `scripts/health-check.sh` проверяет через Docker Compose
состояния `running` и `healthy` у ClickHouse, коллектора, движка и веб-консоли.
Скрипт ждёт завершения начальных проб до 90 секунд. Для локальной проверки
из корня запущенного стека нужны Docker Compose и `jq`.

`.github/workflows/ci.yml` запускается на каждом PR и при push в `main`.
CI проверяет Go-модули (`gofmt`, `vet`, `test -race`), правила на записанном
трафике, шиппер (`cargo fmt/clippy/test`), консоль (ESLint, тесты и сборку),
политики OPA, Compose и скрипты. Также собирает образы и проверяет весь путь
от воспроизведения событий до появления инцидентов и запросов к API консоли.

`govulncheck`, `cargo audit` и `npm audit --omit=dev --audit-level=high`
блокируют CI при ошибке. Результат полного `npm audit` с инструментами
разработки виден в журнале задания `web` и не влияет на статус PR.
Версии Actions закреплены по SHA коммита, базовые образы Dockerfile — по digest.
Локально `make lint` запускает линтеры, `make check` проверяет Compose и скрипты.

Релиз — `release.yml` по тегу: проверка `VERSION`/`CHANGELOG`, сборка образов,
`trivy` (любая HIGH/CRITICAL — стоп, без исключений), push в `ghcr.io`, подпись `cosign` (секрет
`COSIGN_PRIVATE_KEY`), бинарники `argus-mcp` под все ОС, заметки релиза из CHANGELOG.

Ревью PR: `.github/workflows/claude-review.yml` на каждый PR в `main` (кроме черновиков и
форков) запускает Claude Code с inline-комментариями P1/P2. Нужен секрет `ANTHROPIC_API_KEY`
или `CLAUDE_CODE_OAUTH_TOKEN` и установленное Claude GitHub App. Изменения попадают в `main`
только через PR.

## Тесты

Пять слоёв, от быстрых к медленным. Цифры — число тестов на момент rc28.

| Слой | Сколько | Что проверяет | Как запустить |
|---|---|---|---|
| юнит | Go 531, консоль 354, шиппер 26, OPA 20 | Go-модули (`collector`, `engine`, `policyd`, `mcp`, `triage`): парсеры и нормализация, приёмники на реальных сокетах, правила корреляции (каждый оператор и ветка валидации), жизненный цикл инцидентов, реагирование, уведомления и шторм через httptest и мини-SMTP, pull-коллекторы Falcon/S3 на имитации API, обогащение; `main()` коллектора и policyd запускаются в процессе целиком (конфиг с `${ENV}`, приёмники, spool, `/healthz`, `/metrics`, SIGTERM), раунд policyd — на имитации Wazuh API с настоящим Rego; шиппер на Rust; Rego-политики; консоль — чистые модули `web/src/lib/shared/*`, все маршруты `web/src/app/api/*` с подменённым ClickHouse по схемам OpenAPI, OIDC-вход с проверкой `id_token` по JWKS, аутентификация и RBAC на реальном файле `auth.json`, каждая страница и компонент консоли с ролями, пустыми состояниями, 404 и недоступным хранилищем | `make test`; `cd web && npm test` |
| правила | 31 сценарий | правила корреляции на записанном трафике `fixtures/events/*.ndjson`, ожидания (число инцидентов, субъект, в том числе отрицательные) в `rules/tests/` | `./scripts/argus rules test` |
| Повтор миграций | 1 скрипт | На отдельном ClickHouse запускает `migrate.sh` дважды с контрольной настройкой, затем проверяет отказ при потере записи 0010 в журнале | `bash scripts/migrate_rerun_test.sh` (нужен Docker) |
| интеграция | Go и Web | живой ClickHouse: подготовка тестовой схемы по порядку файлов, затем каждый SQL консоли (`web/tests/queries-ch.test.ts`) и каждый запрос хранилища движка — события и курсор, инциденты и журнал состояний, ответы, исключения, отчёт о рисках, паспорт, доставки вебхуков (`engine/internal/store/live_test.go`). Без `ARGUS_TEST_CLICKHOUSE_URL` пропускаются; в CI сервис `clickhouse` у job `go` и `web` | `docker run -d -p 8123:8123 -e CLICKHOUSE_DB=argus -e CLICKHOUSE_PASSWORD=x -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 clickhouse/clickhouse-server:24.8` (управление доступом — для пользователя MV свёртков из 0046), затем `ARGUS_TEST_CLICKHOUSE_URL=http://localhost:8123 ARGUS_TEST_CLICKHOUSE_PASSWORD=x npm test` (консоль) и то же окружение для `go test ./internal/store/` в `engine` |
| API-смоук | 9 шагов | живой стенд: `GET /api/version`, приём NDJSON коллектором (`value`/`unit`, `identity.alias`), событие в `GET /api/v1/log`, список инцидентов и карточка демо-инцидента, резолв алиаса и паспорт субъекта, живость источников `GET /api/sources` (статус по ритму), MCP за Caddy `:8445` (при `ARGUS_MCP_URL`) | `make up-dev && make demo && ./scripts/api-smoke.sh` (параметры `ARGUS_URL`, `ARGUS_API_TOKEN`, `ARGUS_INGEST_URL`, `ARGUS_INGEST_TOKEN`, `ARGUS_MCP_URL`; по умолчанию — `.env.dev`) |
| e2e | 1 сценарий | стек с нуля в compose (`argus-e2e`): replay → ≥ 7 инцидентов и вердиктов движка, `argus_ro` только читает, затем API-смоук; с плагином buildx поднимаются и `mcp` + `caddy` (шаг 9 — MCP за TLS); в CI — на push в `main` | `./scripts/e2e.sh` (`E2E_TIMEOUT`, сек) |

```sh
make test          # cargo test + go vet/test (Rego-политики гоняются через встроенный OPA)
make policy-test   # то же через бинарник opa, если установлен
make check         # compose config, bash -n, shellcheck
cd web && npm test && npm run lint && npm run typecheck   # консоль
./scripts/api-smoke.sh                                    # API консоли на живом стенде
```

Покрытие на rc28: движок — `rules` 99,7 %, `incidents` 99 %, `store` 89 %, `cmd/engine` 74 %
(без покрытия только циклы `run`/`loop`/`pollEvents` — их проверяет e2e); коллектор — `pull` 98 %,
`listen` 94 %, `sink` 91 %, `cmd/collector` 79 %; policyd — 84–98 %; `mcp` 90 %; консоль —
88 % операторов, страницы 88–100 %, компоненты 87 %. Слабее прочих: обработчики кликов в
клиентских компонентах (`event-feed.tsx`, `download-button.tsx` — их чистая логика вынесена в
`lib/shared/tail-poll.ts` и `download.ts` и покрыта), корневой `app/layout.tsx` (`next/font`),
`main()` движка. Посмотреть: `go test -cover ./...` в модуле, `cd web && npx c8 --include 'src/**' npm test`.

Спецификация REST API консоли — OpenAPI 3.1 в `api/openapi.yaml` (валидна по официальной
схеме: swagger-parser, Redocly); консоль отдаёт её же как `/openapi.yaml`. Тест
`web/tests/openapi.test.ts` следит, что каждый маршрут описан и копия совпадает с источником;
смоук и тесты маршрутов проверяют описанное в ней поведение.

## Участие и безопасность

Исходный код ARGUS распространяется по [GNU AGPL-3.0](../LICENSE). Условия участия —
в [CONTRIBUTING.md](../CONTRIBUTING.md), порядок передачи сведений об уязвимостях —
в [SECURITY.ru.md](../SECURITY.ru.md).
