# ARGUS

[English](README.md) · [Справочник](docs/manual.md) · [Правила Sigma](docs/sigma.md) · [Изменения](CHANGELOG.md)

**SIEM, который помещается на одну виртуалку.** Собирает журналы серверов, Windows, файрволов,
Kubernetes и CI в ClickHouse, находит в них атаки и сбои по правилам из git и ведёт инцидент
до закрытия.

![Демо: четыре тревоги, оценки System One, расследование Claude Code через MCP, путь атаки и отчёт](docs/img/demo.gif)

[Ролик в полном размере, 43 с, на английском](https://github.com/k1dory/argus/releases/download/v1.0.0-rc47/argus-demo-v1.0.0-rc47.mp4). Атака вымышленная и входит в демо ниже. Тревоги, оценки,
запросы агента и отчёт — из настоящего прогона. Схема пути нарисована по отчёту агента, в консоли такого экрана пока
нет. Для оценок нужна отдельно запущенная модель System One, `quickstart` её не поднимает.

![Обзор ARGUS](docs/img/overview.png)

## Попробовать

Нужны Docker с Compose, 8 ГБ памяти, git и python3. Занятые порты команда назовёт сама.

```sh
# Демо с вымышленной атакой из ролика
curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash -s -- --demo

# Пустой ARGUS для своих логов
curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash -s -- --host siem.example.org
```

Скрипт скачает последний выпуск в `./argus`. Он не просит sudo, не ставит Docker и не трогает другой ARGUS на той же машине.
Демо руками: `git clone https://github.com/k1dory/argus && cd argus && ./scripts/argus quickstart`.

Демо скачает готовые образы (если их нет для этого кода или процессора — соберёт за несколько минут), зальёт вымышленную атаку из ролика и напечатает адрес и пароль.
Через минуту в консоли будут инциденты.

## Чем отличается

- **3300+ правил Sigma без конвертации.** `./scripts/argus rules sigma all` — и набор
  [SigmaHQ](https://github.com/SigmaHQ/sigma) работает. На 197 записях реальных атак из этого
  набора срабатывает нужное правило. [Как устроено](docs/sigma.md)
- **Безопасность и эксплуатация — один язык.** «20 отказов SSH за полчаса» и «диск занят на 90 %
  три замера подряд» пишутся одинаково и попадают в одну ленту. У правил есть тесты на
  записанных событиях.
- **Паспорт сотрудника.** Всё, что человек делал за период, по всем его учётным записям сразу.
- **Готов к ИИ-агентам.** Разбор инцидента локальной моделью с редакцией персональных данных,
  MCP-сервер и подписанные вебхуки для своего агента. Скилл
  [`argus-incident`](skills/argus-incident/SKILL.md) собирает по инциденту HTML-отчёт об атаке и
  постмортем в Markdown.
- **Без внешних сервисов.** Никакой телеметрии и обязательных облаков. Образы подписаны cosign,
  релиз с уязвимостью HIGH или CRITICAL не выходит.

![Карточка инцидента](docs/img/incident.png)

## Подключить своё

| Источник | Куда |
|---|---|
| Windows: Sysmon, Security, PowerShell | [Vector, Winlogbeat или NXLog](docs/sigma.md#события-windows) → `:8089/ingest/winlog` |
| Linux, контейнеры, приложения | [Vector](docs/manual.md#argus-и-конвейеры-доставки-vector-fluent-bit-filebeat) → `:8089/ingest/events` |
| Check Point, PAN-OS, UserGate, MikroTik, Huawei, любой syslog | `:5514`, TLS — `:6514` |
| NetFlow v9 / IPFIX | `:2055` |
| Kubernetes audit, GitLab, Harbor, Argo CD | вебхуки на `:8089` |
| Wazuh | [отдельный модуль](docs/manual.md#модуль-wazuh) |

Полный список — [в справочнике](docs/manual.md#коллекторы-и-правила).

Своё правило — файл в `rules.d/`:

```yaml
title: "Host: SSH brute force from one address"
id: my-ssh-001
level: high
detection:
  selection:
    action: auth.ssh
    outcome: failure
  threshold:
    count: 10
    window: 10m
    group_by: src.ip
  condition: selection and threshold
```

Проверить его на записи событий: `./scripts/argus rules test --replay events.ndjson`.

## Устройство

![Архитектура](docs/architecture.svg)

Коллектор и движок написаны на Go, консоль — на Next.js, хранилище — ClickHouse, TLS — Caddy.

## В работу

Возьмите последний выпуск, создайте `.env` со своими секретами и поставьте образы выпуска. `make deploy` сначала
проверяет их подписи; нужны [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) и make.

```sh
git clone https://github.com/k1dory/argus && cd argus
git checkout "$(git describe --tags --abbrev=0)"
./scripts/argus init --no-up
printf '%s\n' ARGUS_IMAGE_PREFIX=ghcr.io/k1dory/argus COSIGN_PUBKEY=./cosign.pub "APP_VERSION=$(cat VERSION)" >>.env
# впишите в .env CONSOLE_HOST — имя, по которому будете открывать консоль
make deploy
```

`install.sh` ставит те же образы, но подписи не проверяет. Обновить любую из этих установок: сделайте резервную копию и
запустите `./scripts/argus upgrade vX.Y.Z`; для выпусков по 1.0.0-rc48 нужен [ещё один шаг](docs/manual.md#обновление).

Перед выкаткой пройдите [чек-лист](docs/manual.md#прод-чек-лист-перед-выкаткой); для сервера есть
[роль Ansible](deploy/ansible/README.md).

Сейчас это релиз-кандидат 1.0. Консоль — на русском или английском (`ARGUS_LANG`), справочник пока только на русском.

[Участие](CONTRIBUTING.ru.md) · [Сообщить об уязвимости](SECURITY.ru.md) · Лицензия [AGPL-3.0](LICENSE)
