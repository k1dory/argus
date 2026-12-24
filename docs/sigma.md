# Правила Sigma

[English version](sigma.en.md)

ARGUS исполняет правила [Sigma](https://sigmahq.io) как есть. Файл с `logsource` в `rules.d/`
загружается вместе с правилами ARGUS: инциденты, исключения, уведомления и вебхуки общие.

```sh
./scripts/argus rules sigma          # core: высокая точность, мало ложных
./scripts/argus rules sigma all      # весь выпуск, 3300+ правил
./scripts/argus rules list           # что загружено
```

Набор скачивается с GitHub, архив сверяется с контрольной суммой. Правила распространяются по
лицензии [DRL 1.1](https://github.com/SigmaHQ/Detection-Rule-License), в репозиторий ARGUS они не входят.
Шумное правило отключают исключением в карточке инцидента или удалением файла.

## События Windows

`POST :8089/ingest/winlog`, заголовок `X-Argus-Token`. Тело — NDJSON или массив в формате
Winlogbeat, Vector, NXLog либо выгрузки EVTX. Имена полей (`Image`, `CommandLine`, …)
сохраняются в `attrs`.

Vector на Windows-хосте:

```yaml
sources:
  win:
    type: windows_event_log
    channels: [Security, System, Microsoft-Windows-Sysmon/Operational, Microsoft-Windows-PowerShell/Operational]
sinks:
  argus:
    type: http
    inputs: [win]
    uri: https://argus.example.org:8089/ingest/winlog
    encoding: { codec: json }
    framing: { method: newline_delimited }
    request: { headers: { X-Argus-Token: "<ARGUS_INGEST_TOKEN>" } }
    tls: { ca_file: 'C:\vector\argus-ca.crt' }
```

Больше всего правил SigmaHQ — о запуске процессов: нужен Sysmon либо аудит 4688 с командной строкой.

## Откуда берётся logsource

| logsource | Событие ARGUS |
|---|---|
| `product: windows` + категория или служба | `/ingest/winlog`: журнал и номер события (Sysmon, 4688, 4103/4104) |
| `category: webserver` | access-логи и WAF: `proxy.access`, `http.request`, `http.attack` |
| `category: proxy` | Squid |
| `category: firewall` | источники класса `ngfw` |
| `product: linux`, `service: sshd` и т. п. | `product` события равен имени службы |
| остальное (`aws`, `azure`, `okta`, …) | источник ставит `product` и `attrs.category` / `attrs.service` именами Sigma, поля — в `attrs` под исходными именами |

Правило без подходящих событий загружается, но молчит.

Файл с `logsource`, где есть поля ARGUS (`src.ip`, `attrs.*`, `outcome`, `threshold`, …), остаётся
правилом ARGUS. Синтаксически битый YAML отклоняет, как и раньше, все пользовательские правила сразу.

## Что не поддержано

Такое правило отвергается с причиной `sigma_unsupported`, остальные работают: `correlation`,
несколько документов в одном файле, `timeframe` и `| count()` (вместо них — `detection.threshold` в правиле ARGUS), модификаторы `expand` и
времени, регулярные выражения с lookaround и обратными ссылками.

## Проверка на записях SigmaHQ

```sh
git clone --depth 1 -b r2026-07-01 https://github.com/SigmaHQ/sigma /tmp/sigma
cd engine
ARGUS_SIGMA_REPO=/tmp/sigma go test ./internal/rules -run SigmaCorpus -v
ARGUS_SIGMA_REPO=/tmp/sigma go test ./internal/rules -run xxx -bench SigmaCorpus
```

Для выпуска r2026-07-01 загружаются все 3752 правила репозитория (кроме шаблонных), а на всех
197 записях атак из `regression_data` срабатывает нужное. Полный набор стоит около 1 мкс на
событие NetFlow и 0,7 мс на запуск процесса (Apple M-серия, одно ядро).
