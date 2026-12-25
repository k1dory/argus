#!/usr/bin/env bash
# install.sh: выбор выпуска и каталога, защита чужой установки, порты, готовность, версия.
# Docker, curl, sleep и git clone подменены, сети нет; порты проверяются настоящими сокетами.
#   ./scripts/install_test.sh [имя_теста…]
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
tmp="$(cd "$(mktemp -d)" && pwd -P)"
export DOCKER_ID="install-test-$$"
trap 'rm -rf "$tmp"; rm -f "/tmp/argus-$DOCKER_ID"-*.lock' EXIT
mkdir -p "$tmp/bin" "$tmp/src/scripts"
REAL_GIT="$(command -v git)"; REAL_AWK="$(command -v awk)"
REAL_DOCKER="$(command -v docker || true)"
export LOG="$tmp/log" SRC="$tmp/src" STATE="$tmp/state" REAL_GIT REAL_AWK
echo 1.2.3 >"$SRC/VERSION"
printf 'CONSOLE_HOST=argus.local\n#ARGUS_IMAGE_PREFIX=example\nARGUS_INTEGRATION_WAZUH=0\n' >"$SRC/.env.example"
# shellcheck disable=SC2016  # подстановка compose, не оболочки
echo 'x: ${CLICKHOUSE_PASSWORD:?нужен}' >"$SRC/docker-compose.yml"
cat >"$SRC/scripts/argus" <<'STUB'
#!/bin/sh
echo "argus $*" >>"$LOG"
case "$1" in init|quickstart) [ -f .env ] || (umask 077; cp .env.example .env) ;; esac
STUB

# Свободные порты вместо настоящих: на машине разработчика 8443 может быть занят.
read -r P_ENGINE P_COLLECTOR P_WEB P_CADDY P_UDP <<<"$(python3 -I -c '
import socket
s = [socket.socket(socket.AF_INET, k) for k in [socket.SOCK_STREAM] * 4 + [socket.SOCK_DGRAM]]
[x.bind(("127.0.0.1", 0)) for x in s]
print(*[x.getsockname()[1] for x in s])')"
export P_ENGINE P_COLLECTOR P_WEB P_CADDY P_UDP

cat >"$tmp/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $* APP_VERSION=${APP_VERSION:-}" >>"$LOG"
# Барьер: пока есть файл hold (но не дольше 20 с), команда стоит на этом месте.
hold() { if [ -e "$STATE/hold-$1" ]; then : >"$STATE/hold"; fi; if [ -e "$STATE/hold" ]; then : >"$STATE/held"; i=0; while [ -e "$STATE/hold" ] && [ $i -lt 200 ]; do /bin/sleep 0.1; i=$((i + 1)); done; fi; }
# Том, как его видит docker: строка в volumes_labelled, метка установки и время создания.
make_volume() { # имя [метка]
  if cat "$STATE/volumes_labelled" "$STATE/volumes_other" 2>/dev/null | grep -qx "$1"; then return; fi
  echo "$1" >>"$STATE/volumes_labelled"; echo "$2" >"$STATE/label-$1"; cp "$STATE/now" "$STATE/created-$1" 2>/dev/null
}
show() { [ ! -f "$STATE/$1" ] || cat "$STATE/$1"; }
case "$*" in
  info) exit "${DOCKER_DOWN:-0}" ;;
  "info --format"*) [ -z "${ID_EMPTY:-}" ] || exit 0; echo "$DOCKER_ID"; exit "${ID_FAIL:-0}" ;;
  "volume inspect --format {{json .}} "*)
    shift 4; for v; do cat "$STATE/json-$v" 2>/dev/null || echo "{\"Name\": \"$v\", \"Driver\": \"local\", \"Options\": null, \"Labels\": null}"; done ;;
  "volume inspect "*)
    if [ -e "$STATE/made" ]; then hold record; fi
    shift 4
    for v; do echo "$v $(cat "$STATE/created-$v" 2>/dev/null || echo 2026-01-01T00:00:00Z) $(cat "$STATE/label-$v" 2>/dev/null)"; done ;;
  "volume create "*)
    id="$*"; id="${id#*argus.installation=}"; for v; do :; done
    grep -qx "$v" "$STATE/volumes_labelled" "$STATE/volumes_other" 2>/dev/null || python3 -I -c '
import json, sys
a = sys.argv[2:]
pick = lambda flag: dict(a[i + 1].split("=", 1) for i, x in enumerate(a) if x == flag)
print(json.dumps({"Name": a[-1], "Driver": "local", "Options": pick("--opt") or None, "Labels": pick("--label") or None}), file=open(sys.argv[1], "w"))' "$STATE/json-$v" "$@"
    make_volume "$v" "${id%% *}"; : >"$STATE/made"; hold create ;;
  "ps -q "*) echo running ;;   # quickstart выпуска: демо уже запущено, порты не проверять
  "version "*) echo arm64 ;;
  "ps -aq "*) [ ! -s "$STATE/containers" ] || echo id1; exit "${PS_FAIL:-0}" ;;
  "container inspect "*) show containers ;;
  "ps "*) show published ;;
  "volume ls "*--filter*) show volumes_labelled; exit "${VOLUME_FAIL:-0}" ;;
  "volume ls "*) show volumes_labelled; show volumes_other; exit "${VOLUME_FAIL:-0}" ;;
  "compose "*"config --no-interpolate --format json") echo '{"volumes": {"web-auth": {"name": "x-${ARGUS_LANG}"}}}' ;;
  "compose "*"config --format json")
    [ -z "${CONFIG_FAIL:-}" ] || { echo "bad config" >&2; exit 1; }
    [ -n "${CLICKHOUSE_PASSWORD:-$(sed -n 's/^CLICKHOUSE_PASSWORD=//p' .env 2>/dev/null)}" ] || { echo "required variable is missing" >&2; exit 1; }
    name="${COMPOSE_PROJECT_NAME:-$(basename "$PWD")}"
    [ ! -e "$STATE/name-by-version" ] || name="$name-$APP_VERSION"
    cat <<JSON
{"name": "$name", "volumes": {"clickhouse-data": {"name": "${name}_clickhouse-data"}, "web-auth": {"name": "$(cat "$STATE/web-auth" 2>/dev/null || echo "${name}_web-auth")"},
 "shipper-state": {"name": "${name}_shipper-state"}, "idle": {"name": "idle-data"},
 "new": {"name": "${name}_new"}, "ext": {"name": "ext-data", "external": true},
 "data": {"name": "custom-data", "driver": "local", "driver_opts": $(cat "$STATE/opts" 2>/dev/null || echo '{"device": "/srv/a b"}'), "labels": {"mine": "x y"}}}, "services": {
 "volume-init": {"restart": "no", "volumes": [{"type": "volume", "source": "shipper-state"}, {"type": "volume", "source": "new"}]},
 "app": {"volumes": [{"type": "bind", "source": "/etc"}, {"type": "volume", "source": "clickhouse-data"}, {"type": "volume", "source": "web-auth"},
   {"type": "volume", "source": "new"}, {"type": "volume", "source": "data"}, {"type": "volume", "source": "ext"}$([ ! -e "$STATE/wazuh" ] || echo ', {"type": "volume", "source": "shipper-state"}')]},
 "engine": {"ports": [{"host_ip": "127.0.0.1", "target": 8090, "published": "$P_ENGINE", "protocol": "tcp"}]},
 "collector": {"ports": [{"host_ip": "127.0.0.1", "target": 8088, "published": "$P_COLLECTOR", "protocol": "tcp"},
   {"target": 2055, "published": "$P_UDP", "protocol": "udp"}]},
 "web": {"ports": [{"host_ip": "127.0.0.1", "target": 3000, "published": "$P_WEB", "protocol": "tcp"}]},
 "caddy": {"ports": [{"target": 8443, "published": "$P_CADDY", "protocol": "tcp"}]}, "clickhouse": {}}}
JSON
    ;;
  "compose port engine 8090") echo "127.0.0.1:$P_ENGINE" ;;
  "compose port collector 8088") echo "127.0.0.1:$P_COLLECTOR" ;;
  "compose port web 3000") echo "127.0.0.1:$P_WEB" ;;
  "compose port caddy 8443") echo "0.0.0.0:$P_CADDY" ;;
  "compose pull"*) hold pull; exit "${PULL_FAIL:-0}" ;;
  "compose up"*)
    name="${COMPOSE_PROJECT_NAME:-$(basename "$PWD")}"
    for v in clickhouse-data web-auth new shipper-state; do make_volume "${name}_$v"; done   # как compose: без нашей метки
    hold up
    exit "${UP_FAIL:-0}" ;;
  *admin-password*) echo secret-pass ;;
esac
STUB
cat >"$tmp/bin/git" <<'STUB'
#!/bin/sh
echo "git $*" >>"$LOG"
case "$*" in *" clone "*) ;; *) exec "$REAL_GIT" "$@" ;; esac
[ -z "${CLONE_FAIL:-}" ] || exit 128
for last; do :; done
mkdir -p "$(dirname "$last")"
cp -R "$SRC" "$last"
STUB
# DOWN — порты, которые не отвечают; DOWN_FIRST — сколько первых проверок не отвечает никто.
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
for url; do :; done
echo "curl $url" >>"$LOG"
case "$*" in */ingest/events*) cat >/dev/null; echo '{"accepted":1}'; exit 0 ;; esac
case "$url" in
  */releases/latest) printf 'https://github.com/k1dory/argus/releases/tag/v1.2.3'; exit 0 ;;
  */login) exit 0 ;;
esac
if [ -n "${DOWN_FIRST:-}" ] && [ "$(grep -c '^curl http' "$LOG")" -le "$DOWN_FIRST" ]; then exit 7; fi
for p in ${DOWN:-}; do case "$url" in *":$p/"*) exit 7 ;; esac; done
STUB
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/sleep"
# Права временных файлов с секретами — в тот миг, когда в них пишут.
cat >"$tmp/bin/awk" <<'STUB'
#!/bin/sh
for f in .env.tmp*; do [ ! -e "$f" ] || ls -l "$f" | cut -c1-10 >>"$STATE/modes"; done
[ ! -e "$STATE/watch-git" ] || [ ! -e .git ] || { "$REAL_GIT" status --porcelain; "$REAL_GIT" add -A -n; ls -d .env.tmp* >>"$STATE/seen" 2>/dev/null; } >>"$STATE/leaks"
exec "$REAL_AWK" "$@"
STUB
printf '#!/bin/sh\necho "cosign $*" >>"$LOG"\n' >"$tmp/bin/cosign"
chmod +x "$tmp/bin/"* "$SRC/scripts/argus"
export PATH="$tmp/bin:$PATH" ARGUS_LANG=en ARGUS_WAIT=0
unset ARGUS_REPO APP_VERSION COMPOSE_PROJECT_NAME COMPOSE_PROFILES CLICKHOUSE_PASSWORD
umask 022

out=""
fail() { printf '%s\n%s\n--- log\n' "$1" "$out" >&2; cat "$LOG" >&2; exit 1; }
# Как в README: скрипт приходит в bash через stdin.
run() { : >"$LOG"; out="$(cd "$work" && bash -s -- "$@" <"$root/install.sh" 2>&1)"; }
refused() { if run "$@"; then return 1; fi; }
fresh() { work="$(mktemp -d "$tmp/work.XXXXXX")"; rm -rf "$STATE"; mkdir "$STATE"; }
logged() { grep -qF -- "$1" "$LOG" || fail "$2"; }
not_logged() { if grep -qF -- "$1" "$LOG"; then fail "$2"; fi; }
said() { grep -qF -- "$1" <<<"$out" || fail "нет сообщения: $1"; }
env_is() { grep -qxF -- "$1" "$work/argus/.env" || fail "в .env нет $1"; }
untouched() { [ ! -e "$work/argus/.env" ] || fail "$1: создан .env"; not_logged 'compose up' "$1: запущены контейнеры"; }
# listen tcp|udp PORT — занять порт настоящим сокетом.
listen() {
  python3 -I -c '
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if sys.argv[1] == "udp" else socket.SOCK_STREAM)
s.bind(("127.0.0.1" if sys.argv[1] == "tcp" else "0.0.0.0", int(sys.argv[2])))
if sys.argv[1] == "tcp": s.listen()
open(sys.argv[3], "w").close()
time.sleep(60)' "$1" "$2" "$STATE/listening" &
  listener=$!
  # shellcheck disable=SC2064  # номер процесса подставляется сейчас
  trap "kill $listener 2>/dev/null" EXIT
  for _ in $(seq 1 100); do [ ! -e "$STATE/listening" ] || return 0; /bin/sleep 0.1; done
  fail "порт не занят"
}

t_demo() {
  fresh; run --demo || fail "демо не поставлено"
  logged "--branch v1.2.3 -- https://github.com/k1dory/argus " "взят не последний выпуск"
  logged 'argus quickstart' "демо не запущено"
  run --demo || fail "повторный запуск не прошёл"
  not_logged ' clone ' "готовый каталог скачан заново"
  env_is 'APP_VERSION=1.2.3'
  refused --demo --version v9.9.9 || fail "готовая установка молча сменила версию"
}
t_install() {
  fresh; run --host siem.example.org || fail "обычная установка не прошла"
  # Тома создаём мы, с метками compose; внешние и неподключаемые — нет.
  logged 'com.docker.compose.project=argus --label com.docker.compose.volume=web-auth argus_web-auth' "том web-auth создан не так"
  logged 'volume create --label io.github.k1dory.argus.installation=' "том без метки установки"
  logged '--driver local --opt device=/srv/a b --label mine=x y --label' "потеряны настройки тома"
  not_logged 'compose.volume=ext' "создан внешний том"; not_logged 'compose.volume=idle' "создан лишний том"
  logged 'argus init --no-up' "нет init"
  logged 'compose pull --quiet APP_VERSION=1.2.3' "скачаны образы не той версии"
  logged 'compose up -d --no-build APP_VERSION=1.2.3' "образы не той версии"
  not_logged quickstart "вместе с обычной установкой запущено демо"
  env_is 'CONSOLE_HOST=siem.example.org'
  env_is 'ARGUS_IMAGE_PREFIX=ghcr.io/k1dory/argus'
  said "https://siem.example.org:$P_CADDY "; said 'secret-pass'
  sed -i.bak 's|^ARGUS_IMAGE_PREFIX=.*|ARGUS_IMAGE_PREFIX=registry.example/argus|' "$work/argus/.env"
  run || fail "повтор обычной установки не прошёл"
  env_is 'CONSOLE_HOST=siem.example.org'
  env_is 'ARGUS_IMAGE_PREFIX=registry.example/argus'
}
t_localhost_and_demo_dir() {
  fresh; run || fail "установка не прошла"; cp "$work/argus/.env" "$STATE/before"
  refused --demo || fail "демо встало поверх обычной установки"
  cmp -s "$STATE/before" "$work/argus/.env" || fail ".env изменён"; not_logged 'volume create' "созданы тома"
  fresh; run || fail "обычная установка без --host не прошла"
  env_is 'CONSOLE_HOST=localhost'
  echo 'ARGUS_QUICKSTART=1' >>"$work/argus/.env"
  refused || fail "обычная установка встала поверх демо"
}
t_foreign_directory() {
  fresh; mkdir "$work/argus"; echo mine >"$work/argus/file"
  refused || fail "занят чужой каталог"
  [ "$(cat "$work/argus/file")" = mine ] || fail "чужой каталог изменён"
}
t_arguments() {
  fresh
  refused --host 'a b;c' || fail "принято неверное имя"
  refused --demo --host siem.example.org || fail "--host принят вместе с --demo"
  local key
  for key in --host --dir --version; do
    refused "$key" --demo || fail "$key принял --demo как значение"
    said 'install.sh [--host NAME'
  done
  refused --host || fail "--host без значения"
  [ -z "$(ls "$work")" ] || fail "после неверных ключей что-то создано"
}
t_from_checkout() {
  fresh; cp -R "$SRC" "$work/copy"; cp install.sh "$work/copy/install.sh"; : >"$LOG"
  out="$("$work/copy/install.sh" --demo 2>&1)" || fail "запуск из копии не прошёл"
  not_logged ' clone ' "из копии репозитория пошло скачивание"
  logged 'argus quickstart' "из копии демо не запущено"
}

# Находка 1: чужие контейнеры и тома.
t_inside_argus() {
  fresh; run || fail "установка не прошла"
  work="$work/argus"; run || fail "запуск внутри ARGUS не прошёл"
  not_logged ' clone ' "внутри ARGUS скачан второй"
  [ ! -e "$work/argus" ] || fail "внутри ARGUS создан ./argus"
  refused --version v9.9.9 || fail "внутри ARGUS молча взята другая версия"
}
t_other_containers() {
  fresh; mkdir "$work/first"; echo "dir False $work/first" >"$STATE/containers"
  refused || fail "установка захватила контейнеры соседней"
  said "$work/first"; [ ! -e "$work/argus" ] || fail "каталог создан до проверки"
  # Код уже скачан: проверка обязана сработать и здесь.
  cp -R "$SRC" "$work/argus"
  refused || fail "готовый каталог захватил чужие контейнеры"
  said "$work/first"; untouched "чужие контейнеры"
  # Даже со своим .env.
  cp "$SRC/.env.example" "$work/argus/.env"; cp "$work/argus/.env" "$STATE/before"
  refused || fail "каталог с .env захватил чужие контейнеры"
  cmp -s "$STATE/before" "$work/argus/.env" || fail ".env изменён до отказа"
  not_logged 'compose up' "контейнеры запущены"
  # Каталога больше нет, метки нет — всё равно не наше.
  echo "dir False /no/such/dir" >"$STATE/containers"; refused || fail "захвачены контейнеры удалённого каталога"
  echo "dir False " >"$STATE/containers"; refused || fail "захвачены контейнеры без каталога"
}
t_own_containers() {
  fresh; run || fail "установка не прошла"
  ln -s "$work/argus" "$work/link"
  printf 'dir False %s\n' "$work/argus" "$work/link" >"$STATE/containers"; echo argus_clickhouse-data >"$STATE/volumes_labelled"
  echo 'volume argus_clickhouse-data' >>"$STATE/containers"
  run || fail "повтор над своей же установкой отклонён"
}
t_other_volumes() {
  fresh; echo argus_clickhouse-data >"$STATE/volumes_labelled"
  refused || fail "установка поверх томов без .env"
  said argus_clickhouse-data; [ ! -e "$work/argus" ] || fail "каталог создан до проверки томов"
  # Имя тома задано в docker-compose.yml, метки проекта нет.
  fresh; echo custom-data >"$STATE/volumes_other"
  refused || fail "том с явным именем не замечен"
  said custom-data; untouched "том с явным именем"
}
t_docker_unclear() {
  fresh; if DOCKER_DOWN=1 run; then fail "Docker не отвечает, а установка пошла"; fi
  [ ! -e "$work/argus" ] || fail "каталог создан до проверки Docker"
  if PS_FAIL=1 run; then fail "отказ docker ps принят за «контейнеров нет»"; fi
  if VOLUME_FAIL=1 run; then fail "отказ docker volume ls принят за «томов нет»"; fi
  [ ! -e "$work/argus" ] || fail "каталог создан при отказе Docker"
  if CONFIG_FAIL=1 run; then fail "отказ compose config не замечен"; fi
  untouched "отказ compose config"
}
t_other_demo() {
  fresh; mkdir "$work/first"; echo "dir False $work/first" >"$STATE/containers"
  refused --demo || fail "демо захватило соседнее"
  said "$work/first"; not_logged 'argus quickstart' "демо запущено"
}

# Тома есть, контейнеров нет, .env есть: чьи это данные?
t_volumes_with_env() {
  # B настроен, но ещё не запускался; A остановлена через docker compose down.
  fresh; cp -R "$SRC" "$work/argus"; cp "$SRC/.env.example" "$work/argus/.env"; cp "$work/argus/.env" "$STATE/before"
  echo argus_clickhouse-data >"$STATE/volumes_labelled"
  refused || fail "установка со своим .env захватила чужие тома"
  said argus_clickhouse-data; said '--adopt'; not_logged 'compose up' "контейнеры запущены"
  cmp -s "$STATE/before" "$work/argus/.env" || fail ".env изменён до отказа"
  # Разовый контейнер из этого каталога ничего не доказывает.
  echo "dir True $work/argus" >"$STATE/containers"
  refused || fail "docker compose run принят за установку"
  rm "$STATE/containers"
  run --adopt || fail "--adopt не сработал"
  # Отметка записана: дальше ключ не нужен, даже без контейнеров.
  run || fail "своя установка после down не узнана"
  # Тома пересозданы другой установкой.
  echo 2026-02-02T00:00:00Z >"$STATE/created-argus_clickhouse-data"
  refused || fail "пересозданный том принят за свой"
  echo 2026-01-01T03:00:00+03:00 >"$STATE/created-argus_clickhouse-data"
  run || fail "то же время в другом поясе принято за другой том"
  # Подключён том, которого в отметке нет.
  rm "$STATE/label-argus_new"; refused || fail "незнакомый том не замечен"
  echo "dir False /elsewhere" >"$STATE/containers"
  refused --adopt || fail "--adopt отнимает контейнеры другого каталога"
}
t_marker_by_containers() {
  fresh; cp -R "$SRC" "$work/argus"; cp "$SRC/.env.example" "$work/argus/.env"
  printf 'argus_clickhouse-data\nargus_web-auth\n' >"$STATE/volumes_labelled"
  # Контейнеры двух сервисов, один остановлен — docker ps -a видит оба. Тома argus_new ещё нет: его добавил выпуск.
  printf '%s\n' "dir False $work/argus" 'volume argus_clickhouse-data' "dir False $work/argus" 'volume argus_web-auth' >"$STATE/containers"
  run || fail "старая установка с контейнерами не узнана"
  rm "$STATE/containers"; run || fail "отметка не записана"
}

# Свой контейнер есть, а override подключает чужой том.
t_own_container_foreign_volume() {
  fresh; cp -R "$SRC" "$work/argus"; cp "$SRC/.env.example" "$work/argus/.env"
  printf 'argus_clickhouse-data\n' >"$STATE/volumes_labelled"; echo other_web-auth >"$STATE/volumes_other"; echo other_web-auth >"$STATE/web-auth"
  printf '%s\n' "dir False $work/argus" 'volume argus_clickhouse-data' >"$STATE/containers"
  refused || fail "чужой том прошёл вместе со своим контейнером"
  said other_web-auth; if grep -q 'volumes: argus_clickhouse-data' <<<"$out"; then fail "свой том назван чужим"; fi
  not_logged 'compose up' "контейнеры запущены"
  # Том разового контейнера своим не становится.
  printf '%s\n' "dir True $work/argus" 'volume other_web-auth' >>"$STATE/containers"
  refused || fail "том docker compose run принят за свой"
  run --adopt || fail "--adopt не сработал"
}
# Тома созданы, а контейнеры — нет: диск полон или процесс убит.
t_up_interrupted() {
  fresh; if UP_FAIL=1 run; then fail "ошибка up не замечена"; fi
  grep -qx argus_new "$STATE/volumes_labelled" || fail "томов нет"
  run || fail "повтор после сорванного запуска отклонён"
  rm "$STATE/label-argus_web-auth"; echo 2026-02-02T00:00:00Z >"$STATE/created-argus_web-auth"
  refused || fail "чужой том принят после сорванного запуска"
  said 'volumes: argus_web-auth'; not_logged 'compose up' "контейнеры запущены"
}
# start_and_kill POINT — установка в $work убита (kill -9) в этой точке: create — создан первый том,
# record — тома созданы, но не записаны, up — запускаются контейнеры.
start_and_kill() {
  : >"$STATE/hold-$1"
  (cd "$work" && exec bash -s <"$root/install.sh" >"$STATE/first.out" 2>&1) & pid=$!
  wait_held; kill -9 "$pid"; wait "$pid" 2>/dev/null || true
  rm "$STATE/hold-$1" "$STATE/hold"; /bin/sleep 1; rm -f "$STATE/held" "$STATE/made"
}
# Установка A прервана, её тома удалены, в другом каталоге с тем же именем проекта поставлена B и
# остановлена через docker compose down. Повтор в A не должен получить данные B — ни через месяц,
# ни если часы Docker переведены назад.
t_interrupted_then_other_installation() {
  local point now top
  for point in up create record; do
    fresh; top="$work"; mkdir "$top/a" "$top/b"
    work="$top/a"; start_and_kill "$point"
    [ -s "$STATE/volumes_labelled" ] || fail "$point: томов нет"
    run || fail "$point: повтор прерванной установки отклонён"
    for now in 2026-02-01T00:00:00Z 2025-06-01T00:00:00Z 2026-01-01T00:00:00Z; do
      rm -rf "$STATE" "$top/a/argus" "$top/b/argus"; mkdir "$STATE"
      work="$top/a"; start_and_kill "$point"
      rm -f "$STATE"/label-* "$STATE"/created-* "$STATE/volumes_labelled"; echo "$now" >"$STATE/now"
      work="$top/b"; run || fail "$point: вторая установка не прошла"
      work="$top/a"; refused || fail "$point, $now: повтор A принял тома B"
      said 'argus_clickhouse-data'; not_logged 'compose up' "контейнеры запущены"
      work="$top/b"; run || fail "$point: B не узнала свои тома"
    done
  done
}
# Каталог скопировали вместе с .argus-install: номер установки у копии тот же, а данные — другие.
t_copied_directory() {
  fresh; local top="$work"; mkdir "$top/a" "$top/b"
  work="$top/a"; run || fail "установка не прошла"
  cp -Rp "$top/a/argus" "$top/b/argus"
  work="$top/b"; refused || fail "копия приняла тома оригинала"; said "copied from $top/a/argus"
  rm "$STATE"/label-* "$STATE/volumes_labelled"; echo 2026-02-01T00:00:00Z >"$STATE/now"
  run || fail "копия без прежних томов не поставлена"
  work="$top/a"; refused || fail "оригинал принял тома копии"; said argus_clickhouse-data
  not_logged 'compose up' "контейнеры запущены"
  work="$top/b"; run || fail "копия не узнала свои тома"
}
t_moved_directory() {
  fresh; local top="$work" id; mkdir "$top/a" "$top/b"
  work="$top/a"; run || fail "установка не прошла"
  id="$(grep '^installation' "$top/a/argus/.argus-install")"
  mv "$top/a/argus" "$top/b/argus"; work="$top/b"
  refused || fail "отметка действует в другом каталоге"; said "moved or copied from $top/a/argus"; said '--adopt'
  run --adopt || fail "--adopt не сработал"
  if grep -qxF -- "$id" "$top/b/argus/.argus-install"; then fail "номер установки прежний"; fi
  run || fail "перенесённая установка не узнана"
  # Наша метка не заменяет запись: время создания записанного тома другое.
  sed "s/^installation //;q" <(grep '^installation' "$top/b/argus/.argus-install") >"$STATE/label-argus_web-auth"
  echo 2026-05-05T00:00:00Z >"$STATE/created-argus_web-auth"
  refused || fail "подменённый том принят по метке"; said 'volumes: argus_web-auth'
}
# driver_opts в конфигурации не те, что у тома: Docker их не применит, а compose промолчит.
t_driver_opts() {
  fresh; run || fail "установка не прошла"; run || fail "те же настройки приняты за другие"
  echo '{"device": "/srv/new", "o": "password=hunter2"}' >"$STATE/opts"
  refused || fail "смена driver_opts не замечена"; said 'custom-data (device, o)'; not_logged 'compose up' "контейнеры запущены"
  if grep -q 'hunter2\|/srv' <<<"$out$(cat "$work/argus/.argus-install")"; then fail "значения driver_opts видны"; fi
  run --adopt || fail "--adopt не сработал"
  refused || fail "--adopt запомнен навсегда"; said 'at every run'
  # Override убрали, а у тома настройки есть.
  echo '{}' >"$STATE/opts"; refused || fail "исчезнувшие driver_opts не замечены"; said 'custom-data (device)'
  rm "$STATE/opts"; run || fail "прежние настройки не приняты"
}
# Установка до .argus-install: каталог сменили в конфигурации, а том остался на старом.
t_driver_opts_legacy() {
  fresh; cp -R "$SRC" "$work/argus"; cp "$SRC/.env.example" "$work/argus/.env"; echo custom-data >"$STATE/volumes_other"
  echo '{"Name": "custom-data", "Driver": "local", "Options": {"device": "/srv/old", "o": "bind"}, "Labels": null}' >"$STATE/json-custom-data"
  printf '%s\n' "dir False $work/argus" 'volume custom-data' >"$STATE/containers"
  refused || fail "старый том принят с чужими настройками"; said 'custom-data (device, o)'
  echo '{"device": "/srv/old", "o": "bind"}' >"$STATE/opts"; run || fail "совпадающие настройки отклонены"
}
t_driver_opts_after_interrupt() {
  local point
  for point in record up; do
    fresh; start_and_kill "$point"; echo '{"device": "/srv/new"}' >"$STATE/opts"
    refused || fail "$point: настройки сменились после прерванного запуска"; said 'custom-data (device)'
    rm "$STATE/opts"; run || fail "$point: повтор с прежними настройками отклонён"
  done
}
# Том появился между проверкой и созданием: docker volume create отвечает успехом, но метка не наша.
t_volume_appears_during_create() {
  fresh; : >"$LOG"; : >"$STATE/hold-create"
  (cd "$work" && exec bash -s <"$root/install.sh" >"$STATE/first.out" 2>&1) & pid=$!
  wait_held; printf 'argus_new\nargus_web-auth\nargus_shipper-state\ncustom-data\n' >"$STATE/volumes_other"
  rm "$STATE/hold-create" "$STATE/hold"
  if wait "$pid"; then fail "принят том, созданный не нами"; fi
  out="$(cat "$STATE/first.out")"; said 'could not create the volumes'; not_logged 'compose up' "контейнеры запущены"
}
# Контейнер volume-init завершён, docker container prune его убрал: том shipper-state ничем не подключён.
t_one_shot_volume() {
  local mark
  for mark in "" old; do
    fresh; run || fail "установка не прошла"
    printf 'argus_clickhouse-data\nargus_shipper-state\n' >"$STATE/volumes_labelled"
    printf '%s\n' "dir False $work/argus" 'volume argus_clickhouse-data' >"$STATE/containers"
    [ -n "$mark" ] || rm "$work/argus/.argus-install"
    run || fail "своя установка без контейнера volume-init отклонена (отметка: ${mark:-нет})"
    # Модуль Wazuh включили позже, контейнеров уже нет.
    : >"$STATE/wazuh"; rm "$STATE/containers"
    run || fail "том shipper-state забыт к включению Wazuh"
  done
  # Рядом с чужим томом или без своих контейнеров — не доказательство.
  fresh; cp -R "$SRC" "$work/argus"; cp "$SRC/.env.example" "$work/argus/.env"
  echo argus_shipper-state >"$STATE/volumes_labelled"
  refused || fail "том разовой службы принят без своих контейнеров"; said argus_shipper-state
  echo argus_web-auth >>"$STATE/volumes_labelled"
  printf '%s\n' "dir False $work/argus" >"$STATE/containers"
  refused || fail "чужой том принят"; said argus_web-auth; said argus_shipper-state
}
# Том, который не подключает ни одна запускаемая служба, запуску не мешает.
t_unused_volume() {
  fresh; echo idle-data >"$STATE/volumes_other"; run || fail "помешал неподключаемый том"
}
# Демо и обычная установка — разные проекты compose.
t_demo_beside_install() {
  fresh; echo argus-demo_clickhouse-data >"$STATE/volumes_other"
  run || fail "тома демо помешали установке"
  fresh; echo argus_clickhouse-data >"$STATE/volumes_other"
  run --demo || fail "тома установки помешали демо"
}
t_demo_foreign_volume() {
  fresh; cp -R "$SRC" "$work/argus"; echo other_web-auth >"$STATE/volumes_other"; echo other_web-auth >"$STATE/web-auth"
  refused --demo || fail "демо подключило чужой том"
  said other_web-auth; not_logged 'argus quickstart' "демо запущено"
  if grep -q 'down -v' <<<"$out"; then fail "предложено удалить чужой том"; fi
}
# quickstart ещё допишет .env, и имя тома из переменной станет другим уже после проверки.
t_demo_floating_volume_name() {
  local f
  for f in docker-compose.override.yml compose.override.yaml; do
    fresh; cp -R "$SRC" "$work/argus"; echo '{}' >"$work/argus/$f"
    refused --demo || fail "демо запущено, а имя тома зависит от .env ($f)"
    said 'volume names depend on variables'; not_logged 'argus quickstart' "демо запущено"
  done
}
# Имя проекта зависит от настроек: замок и проверка были на другое имя.
t_final_project_name() {
  fresh; cp -R "$SRC" "$work/argus"; cat >"$work/argus/scripts/argus" <<'STUB'
#!/bin/sh
echo "argus $*" >>"$LOG"
[ "$1" != init ] || { cp .env.example .env; : >"$STATE/name-by-version"; }
STUB
  refused || fail "запущен проект, который не проверяли"
  said 'final project name'; not_logged 'compose up' "контейнеры запущены"
}
t_daemon_id() {
  fresh; if ID_FAIL=1 run; then fail "отказ docker info принят"; fi
  [ ! -e "$work/argus" ] || fail "каталог создан без замка"
  if ID_EMPTY=1 run; then fail "пустой идентификатор принят"; fi
  [ ! -e "$work/argus" ] || fail "каталог создан без замка"
}
# Настоящие docker и плагин compose; ненастоящий только демон: на pull он молчит. Скрипт убит
# посреди pull — замок держится, пока живы docker и плагин.
t_real_compose_lock() {
  fresh
  if [ -z "$REAL_DOCKER" ] || ! "$REAL_DOCKER" compose version >/dev/null 2>&1; then
    [ -z "${CI:-}" ] || fail "в CI нет docker compose"
    echo "SKIP: нет docker compose — замок с настоящим плагином НЕ ПРОВЕРЕН" >&2; return 0
  fi
  local sock="/tmp/argus-test-$$.sock" pid kids k alive
  mkdir "$STATE/real"; ln -s "$REAL_DOCKER" "$STATE/real/docker"; export PATH="$STATE/real:$PATH"
  python3 -I -c '
import http.server, json, os, socketserver, sys, threading, time
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def address_string(self): return "test"
    def log_message(self, *a): pass
    def answer(self):
        path = self.path.split("?")[0]
        if path.endswith("/images/create"):
            open(sys.argv[2], "w").close()
            time.sleep(60)
            return
        body, code = {}, 200
        if path.endswith("/info"): body = {"ID": sys.argv[3], "ServerVersion": "29.0.0", "OSType": "linux"}
        elif path.endswith("/version"): body = {"Version": "29.0.0", "ApiVersion": "1.47", "MinAPIVersion": "1.24", "Os": "linux", "Arch": "arm64"}
        elif path.endswith("/containers/json"): body = []
        elif path.endswith("/volumes"): body = {"Volumes": [], "Warnings": []}
        elif "/images/" in path: body, code = {"message": "No such image"}, 404
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Api-Version", "1.47"); self.send_header("Ostype", "linux")
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(data)
    do_GET = do_POST = do_HEAD = answer
class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): daemon_threads = True
threading.Timer(120, lambda: os._exit(0)).start()
Server(sys.argv[1], Handler).serve_forever()' "$sock" "$STATE/pulling" "$DOCKER_ID" &
  # shellcheck disable=SC2064  # номер процесса подставляется сейчас
  trap "kill $! 2>/dev/null; rm -f '$sock'" EXIT
  for _ in $(seq 1 100); do [ ! -S "$sock" ] || break; /bin/sleep 0.1; done
  export DOCKER_HOST="unix://$sock"; unset DOCKER_CONTEXT
  cp -R "$SRC" "$work/argus"; cd "$work/argus"
  printf 'services:\n  web:\n    image: registry.example/argus-lock-test:1\n' >docker-compose.yml
  bash -s <"$root/install.sh" >"$STATE/first.out" 2>&1 & pid=$!
  for _ in $(seq 1 200); do [ ! -e "$STATE/pulling" ] || break; /bin/sleep 0.1; done
  out="$(cat "$STATE/first.out")"; [ -e "$STATE/pulling" ] || fail "настоящий compose pull не начался"
  kids="$(ps -A -o pid=,ppid= | "$REAL_AWK" -v p="$pid" '{ up[$1] = $2 } END { for (x in up) for (y = x; y in up; y = up[y]) if (up[y] == p) { print x; break } }')"
  [ "$(wc -l <<<"$kids")" -ge 2 ] || fail "нет процессов docker и плагина: $kids"
  kill -9 "$pid"; wait "$pid" 2>/dev/null || true
  for k in $kids; do kill -0 "$k" 2>/dev/null || fail "pull завершился раньше проверки"; done
  if out="$(bash -s <"$root/install.sh" 2>&1)"; then fail "вторая установка прошла"; fi
  said 'another process'
  # shellcheck disable=SC2086  # список номеров процессов
  kill -9 $kids 2>/dev/null || true
  for _ in $(seq 1 50); do
    alive=0; for k in $kids; do if kill -0 "$k" 2>/dev/null; then alive=1; fi; done
    [ "$alive" = 1 ] || break; /bin/sleep 0.1
  done
  # Замок свободен: следующий запуск проходит дальше и отказывает уже по другой причине.
  echo 'ARGUS_QUICKSTART=1' >>.env
  if out="$(bash -s <"$root/install.sh" 2>&1)"; then fail "установка поверх демо"; fi
  said 'already holds the demo'
}

wait_held() {
  for _ in $(seq 1 300); do [ ! -e "$STATE/held" ] || return 0; /bin/sleep 0.1; done
  fail "первая установка не дошла до барьера"
}
t_concurrent_installs() {
  fresh; first="$work"; mkdir "$work/other"; : >"$STATE/hold"
  (cd "$first" && exec bash -s <"$root/install.sh" >"$STATE/first.out" 2>&1) & pid=$!
  wait_held
  work="$first/other"; refused || fail "вторая установка пошла одновременно с первой"
  said 'another process'; [ ! -e "$work/argus" ] || fail "вторая успела скачать каталог"
  work="$first"; cp "$work/argus/.env" "$STATE/before"
  refused || fail "вторая установка в том же каталоге"
  cmp -s "$STATE/before" "$work/argus/.env" || fail ".env изменён второй установкой"
  # Процесс убит, а его docker ещё работает: замок держится.
  kill -9 "$pid"; wait "$pid" 2>/dev/null || true
  refused || fail "замок снят раньше, чем завершился docker"
  rm "$STATE/hold"; /bin/sleep 1
  run || fail "замок мёртвого процесса не снят"
}

# Находка 2: выбор модуля Wazuh — с настоящим scripts/argus.
t_wazuh_choice() {
  fresh; cp -R "$SRC" "$work/argus"; cp scripts/argus "$work/argus/scripts/argus"
  run || fail "установка не прошла"
  env_is 'ARGUS_INTEGRATION_WAZUH=0'
  (cd "$work/argus" && ./scripts/argus init --no-up --with-wazuh >/dev/null)
  run || fail "повтор не прошёл"
  env_is 'ARGUS_INTEGRATION_WAZUH=1'; env_is 'COMPOSE_PROFILES=wazuh'
  sed -i.bak -e 's/^ARGUS_INTEGRATION_WAZUH=.*/ARGUS_INTEGRATION_WAZUH="1"/' -e 's/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=mcp,wazuh/' "$work/argus/.env"
  run || fail "повтор не прошёл"
  env_is 'ARGUS_INTEGRATION_WAZUH="1"'; env_is 'COMPOSE_PROFILES=mcp,wazuh'
}

# Находка 22: готовность всех четырёх сервисов, ошибки pull и up.
t_readiness() {
  local pair
  for pair in "engine $P_ENGINE" "collector $P_COLLECTOR" "web $P_WEB" "caddy $P_CADDY"; do
    fresh; if DOWN="${pair#* }" run; then fail "${pair% *} не отвечает, а установка успешна"; fi
    said "not responding: ${pair% *}."
    if grep -q '^Ready' <<<"$out"; then fail "напечатано Ready без ${pair% *}"; fi
  done
  fresh; ARGUS_WAIT=60 DOWN_FIRST=8 run || fail "не дождался медленного запуска"
  said "Ready: https://localhost:$P_CADDY "
}
t_pull_and_up_fail() {
  fresh; if PULL_FAIL=1 run; then fail "ошибка pull не замечена"; fi
  not_logged 'compose up' "после неудачного pull запущены контейнеры"
  if grep -q '^APP_VERSION=' "$work/argus/.env"; then fail "записана версия, образов которой нет"; fi
  fresh; if UP_FAIL=1 run; then fail "ошибка up не замечена"; fi
  if grep -q '^Ready' <<<"$out"; then fail "напечатано Ready после ошибки up"; fi
  fresh; if CLONE_FAIL=1 run; then fail "ошибка скачивания не замечена"; fi
}

# Находка 23: порты — с учётом переопределений и своих контейнеров.
t_ports_tcp() {
  fresh; listen tcp "$P_WEB"
  refused || fail "занятый порт не замечен"
  said "ports in use: $P_WEB/tcp"; untouched "занятый порт"
  # Тот же порт держит эта же установка.
  cp "$SRC/.env.example" "$work/argus/.env"
  echo "127.0.0.1:$P_WEB->3000/tcp" >"$STATE/published"
  run || fail "свой же порт принят за чужой"
}
t_ports_udp() {
  fresh; listen udp "$P_UDP"
  refused || fail "занятый порт UDP не замечен"
  said "ports in use: $P_UDP/udp"; untouched "занятый порт UDP"
}

# Находка 24: версия в .env.
t_version_saved() {
  fresh; run || fail "установка не прошла"; env_is 'APP_VERSION=1.2.3'
  # Код в каталоге сменили руками: сам скрипт версию не меняет.
  echo 1.2.4 >"$work/argus/VERSION"
  refused || fail "установка молча обновлена"
  env_is 'APP_VERSION=1.2.3'; not_logged 'compose up' "контейнеры пересозданы"
  fresh; APP_VERSION=custom run || fail "версия из окружения не принята"
  logged 'compose up -d --no-build APP_VERSION=custom' "версия из окружения не сильнее"
  if grep -q '^APP_VERSION=' "$work/argus/.env"; then fail "разовая версия записана в .env"; fi
}
t_version_source_checkout() {
  fresh; cp -R "$SRC" "$work/argus"
  g() { "$REAL_GIT" -C "$work/argus" -c user.name=t -c user.email=t@example.org "$@"; }
  printf '.env\n.argus-install\n' >"$work/argus/.gitignore"
  g init -q; g add .; g commit -qm 1; g tag v1.2.3
  not_pinned() {
    run || fail "установка не прошла: $1"
    if grep -q '^APP_VERSION=' "$work/argus/.env"; then fail "закреплена за выпуском: $1"; fi
  }
  not_pinned "ветка на теге"
  g commit -q --allow-empty -m 2; not_pinned "ветка новее тега"
  g checkout -q --detach; not_pinned "коммит новее тега"
  g checkout -q v1.2.3; echo '# правка' >>"$work/argus/docker-compose.yml"; not_pinned "правки поверх тега"
  g checkout -q -- docker-compose.yml
  run || fail "установка из копии на теге не прошла"
  env_is 'APP_VERSION=1.2.3'
}

# Находки 27 и 29: права.
t_secret_modes() {
  fresh; run --host siem.example.org || fail "установка не прошла"
  [ -s "$STATE/modes" ] || fail "права временного файла не проверены"
  if grep -vq '^-rw-------' "$STATE/modes"; then fail "временный файл с секретами открыт: $(sort -u "$STATE/modes")"; fi
  case "$(ls -l "$work/argus/.env")" in -rw-------*) ;; *) fail ".env открыт" ;; esac
  [ -z "$(find "$work/argus" -name '.env.tmp*')" ] || fail "остался временный файл"
}
t_umask() {
  fresh; umask 077; run || fail "установка не прошла"
  case "$(ls -ld "$work/argus")" in drwxr-xr-x*) ;; *) fail "каталог не прочтут контейнеры" ;; esac
  case "$(ls -l "$work/argus/docker-compose.yml")" in -rw-r--r--*) ;; *) fail "файлы не прочтут контейнеры" ;; esac
  case "$(ls -l "$work/argus/.env")" in -rw-------*) ;; *) fail ".env открыт" ;; esac
}

# install.sh раздаётся из main, а ставит последний выпуск: проверяем с настоящими файлами rc48.
LEGACY=v1.0.0-rc48
legacy() {
  "$REAL_GIT" -C "$root" rev-parse -q --verify "refs/tags/$LEGACY^{commit}" >/dev/null || return 1
  fresh; SRC="$tmp/legacy"; export SRC
  [ -d "$SRC" ] || { mkdir "$SRC"; "$REAL_GIT" -C "$root" archive "$LEGACY" | tar -x -C "$SRC"; }
}
no_legacy() {
  [ -z "${CI:-}" ] || fail "в CI нет тега $LEGACY"
  echo "SKIP: нет тега $LEGACY (git fetch origin tag $LEGACY) — старый выпуск НЕ ПРОВЕРЕН" >&2
}
t_legacy_demo_modes() {
  legacy || { no_legacy; return 0; }
  run --demo --version "$LEGACY" || fail "демо $LEGACY не поставлено"
  [ -s "$STATE/modes" ] || fail "права временного файла не проверены"
  if grep -vq '^-rw-------' "$STATE/modes"; then fail "временный файл с секретами открыт: $(sort -u "$STATE/modes")"; fi
  case "$(ls -l "$work/argus/docker-compose.yml")" in -rw-r--r--*) ;; *) fail "файлы не прочтут контейнеры" ;; esac
  env_is APP_VERSION=1.0.0-rc48
}
t_legacy_demo_foreign_volume() {
  legacy || { no_legacy; return 0; }
  # Внешний том соседней установки в override; каталог скачан, .env ещё нет — и с готовым .env демо.
  cp -R "$SRC" "$work/argus"; echo other_web-auth >"$STATE/volumes_other"; echo other_web-auth >"$STATE/web-auth"
  refused --demo || fail "демо $LEGACY подключило чужой том"
  said other_web-auth; not_logged 'compose up' "контейнеры запущены"; [ ! -e "$work/argus/.env" ] || fail "создан .env"
  sed 's/^#*ARGUS_QUICKSTART=.*//' "$SRC/.env.example" >"$work/argus/.env"; echo ARGUS_QUICKSTART=1 >>"$work/argus/.env"
  refused --demo || fail "демо $LEGACY с .env подключило чужой том"
  said other_web-auth; not_logged 'compose up' "контейнеры запущены"
}
t_legacy_wazuh_kept() {
  legacy || { no_legacy; return 0; }
  run --version "$LEGACY" || fail "$LEGACY не поставлен"
  # Модуль выключен, но профиль и адрес менеджера заданы; одного секрета ещё нет.
  sed -i.bak -e '/^#*COMPOSE_PROFILES=/d' -e '/^#*WAZUH_API_/d' -e '/^BACKUP_KEY=/d' "$work/argus/.env"
  printf 'COMPOSE_PROFILES=mcp,wazuh\nWAZUH_API_URL=https://wazuh.example:55000\nWAZUH_API_PASSWORD=change-me\n' >>"$work/argus/.env"
  cp "$work/argus/.env" "$STATE/before"
  run || fail "повтор не прошёл"
  [ -n "$(sed -n 's/^BACKUP_KEY=//p' "$work/argus/.env")" ] || fail "недостающий секрет не дописан"
  grep -v '^BACKUP_KEY=' "$work/argus/.env" >"$STATE/after"
  cmp -s "$STATE/before" "$STATE/after" || fail "init $LEGACY изменил настройки: $(diff "$STATE/before" "$STATE/after")"
  [ -z "$(find "$work/argus" -name '.env.tmp*')" ] || fail "осталась временная копия"
}
# .gitignore прежнего выпуска не знает наших файлов, а git add -A унёс бы секреты.
t_legacy_git_clean() {
  legacy || { no_legacy; return 0; }
  cp -R "$SRC" "$STATE/repo"; SRC="$STATE/repo"; local repo exclude
  (cd "$SRC" && "$REAL_GIT" init -q && "$REAL_GIT" add -A -f && "$REAL_GIT" -c user.name=t -c user.email=t@example.org commit -qm 1 &&
    "$REAL_GIT" -c user.name=t -c user.email=t@example.org tag "$LEGACY" && "$REAL_GIT" checkout -q --detach)
  printf '# моё\n/private' >"$SRC/.git/info/exclude"   # без перевода строки в конце
  : >"$STATE/watch-git"
  run --version "$LEGACY" || fail "$LEGACY не поставлен"
  repo="$work/argus"; exclude="$repo/.git/info/exclude"
  [ -s "$STATE/seen" ] || fail "перезапись .env не проверена"
  [ ! -s "$STATE/leaks" ] || fail "git видит наши файлы: $(sort -u "$STATE/leaks")"
  [ -z "$("$REAL_GIT" -C "$repo" status --porcelain)$("$REAL_GIT" -C "$repo" add -A -n)" ] || fail "git видит наши файлы после установки"
  # Прерванная перезапись: временные файлы остались.
  echo x >"$repo/.env.tmp.abc"; echo x >"$repo/.env.tmp"; mkdir "$repo/.env.tmp.dir"; echo x >"$repo/.env.tmp.dir/.env"; echo x >"$repo/.argus-install.abc"
  [ -z "$("$REAL_GIT" -C "$repo" status --porcelain)$("$REAL_GIT" -C "$repo" add -A -n)" ] || fail "git видит временные файлы"
  grep -qx '/private' "$exclude" || fail "свои записи в exclude испорчены"
  cp "$exclude" "$STATE/exclude"; run || fail "повтор не прошёл"
  cmp -s "$STATE/exclude" "$exclude" || fail "строки в exclude повторяются"
}
# Команды из README с Makefile этого выпуска: версия должна попасть в .env.
t_legacy_readme() {
  legacy || { no_legacy; return 0; }
  command -v make >/dev/null || { echo "SKIP: нет make" >&2; return 0; }
  local readme repo="$STATE/repo"
  cp -R "$SRC" "$repo"
  (cd "$repo" && "$REAL_GIT" init -q && "$REAL_GIT" add -A -f && "$REAL_GIT" -c user.name=t -c user.email=t@example.org commit -qm 1 &&
    "$REAL_GIT" -c user.name=t -c user.email=t@example.org tag -a -m 1 "$LEGACY")
  for readme in README.md README.ru.md; do
    work="$(mktemp -d "$tmp/work.XXXXXX")"
    awk '/^## (Run it for real|В работу)/ { on = 1 } on && /^```$/ { exit } on && code { print } on && /^```sh/ { code = 1 }' "$root/$readme" >"$STATE/commands"
    grep -q 'make deploy' "$STATE/commands" || fail "$readme: команды не найдены"
    : >"$LOG"
    out="$(cd "$work" && GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.file://$repo.insteadOf" GIT_CONFIG_VALUE_0=https://github.com/k1dory/argus \
      bash -e "$STATE/commands" 2>&1 </dev/null)" || fail "$readme: команды не прошли"
    logged "cosign verify --key ./cosign.pub ghcr.io/k1dory/argus/engine:1.0.0-rc48" "$readme: подпись не проверена"
    env_is APP_VERSION=1.0.0-rc48
    if [ -n "$REAL_DOCKER" ] && "$REAL_DOCKER" compose version >/dev/null 2>&1; then
      out="$(cd "$work/argus" && "$REAL_DOCKER" compose --profile mcp config --images 2>&1)" || fail "$readme: compose config"
      grep -qx 'ghcr.io/k1dory/argus/mcp:1.0.0-rc48' <<<"$out" || fail "$readme: простая команда compose берёт не те образы"
      if grep -q ':dev$' <<<"$out"; then fail "$readme: простая команда compose ищет :dev"; fi
    else echo "SKIP: нет docker compose — образы не сверены" >&2; fi
  done
}

# Общий код лежит в двух файлах: install.sh запускают и без копии репозитория.
t_shared_code() {
  out=""; : >"$LOG"
  sed -n '/^# >>> общий код/,/^# <<< общий код/p' install.sh >"$tmp/shared-a"
  sed -n '/^# >>> общий код/,/^# <<< общий код/p' scripts/argus >"$tmp/shared-b"
  [ -s "$tmp/shared-a" ] || fail "общий код не найден"
  cmp -s "$tmp/shared-a" "$tmp/shared-b" || fail "общий код install.sh и scripts/argus разошёлся"
}

[ -x "$root/install.sh" ] || { echo "install.sh не исполняемый" >&2; exit 1; }
[ $# -gt 0 ] || while read -r _ _ t; do case "$t" in t_*) set -- "$@" "$t" ;; esac; done < <(declare -F)
failed=""
for t in "$@"; do
  set +e; (set -e; "$t"); rc=$?; set -e   # внутри if set -e не действует
  if [ "$rc" = 0 ]; then echo "ok   $t"; else echo "FAIL $t"; failed="$failed $t"; fi
done
[ -z "$failed" ] || { echo "FAIL install:$failed" >&2; exit 1; }
echo "PASS install"
