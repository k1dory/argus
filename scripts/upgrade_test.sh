#!/usr/bin/env bash
# argus upgrade, pin, init и образ движка в rules list. Git настоящий (локальный origin),
# docker, curl и cosign подменены, сети нет.
#   ./scripts/upgrade_test.sh [имя_теста…]
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
tmp="$(cd "$(mktemp -d)" && pwd -P)"
export DOCKER_ID="upgrade-test-$$"
trap 'rm -rf "$tmp"; rm -f "/tmp/argus-$DOCKER_ID"-*.lock' EXIT
mkdir -p "$tmp/bin" "$tmp/origin/scripts"
REAL_AWK="$(command -v awk)"
export LOG="$tmp/log" STATE="$tmp/state" REAL_AWK
cat >"$tmp/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $* APP_VERSION=${APP_VERSION:-}" >>"$LOG"
case "$*" in
  "compose config --images") printf '%s\n' "reg/argus/engine:$APP_VERSION" "reg/argus/web:$APP_VERSION" clickhouse/x:1 ;;
  "ps -q "*) echo running ;;   # демо уже запущено — quickstart не проверяет порты
  "info --format"*) echo "$DOCKER_ID" ;;
  "ps -aq "*) if [ -s "$STATE/containers" ]; then echo id1; fi ;;
  "container inspect "*) cat "$STATE/containers" ;;
  "volume ls "*) cat "$STATE/volumes" 2>/dev/null || true ;;
  "volume inspect --format {{json .}} "*)
    shift 4; for v; do cat "$STATE/json-$v" 2>/dev/null || echo "{\"Name\": \"$v\", \"Driver\": \"local\", \"Options\": null, \"Labels\": null}"; done ;;
  "volume inspect argus_"*) grep -qx "$3" "$STATE/volumes" 2>/dev/null ;;
  "volume create "*)
    id="$*"; id="${id#*argus.installation=}"; for v; do :; done
    if ! grep -qx "$v" "$STATE/volumes" 2>/dev/null; then echo "$v" >>"$STATE/volumes"; echo "${id%% *}" >"$STATE/label-$v"
      python3 -I -c '
import json, sys
a = sys.argv[2:]
pick = lambda flag: dict(a[i + 1].split("=", 1) for i, x in enumerate(a) if x == flag)
print(json.dumps({"Name": a[-1], "Driver": "local", "Options": pick("--opt") or None, "Labels": pick("--label") or None}), file=open(sys.argv[1], "w"))' "$STATE/json-$v" "$@"
    fi ;;
  "volume inspect "*)
    shift 4
    for v; do echo "$v $(cat "$STATE/created" 2>/dev/null || echo 2026-01-01T00:00:00Z) $(cat "$STATE/label-$v" 2>/dev/null)"; done ;;
  *"config --format json")
    name="${COMPOSE_PROJECT_NAME:-argus}"
    [ ! -e "$STATE/name-by-version" ] || name="argus-${APP_VERSION:-$(sed -n 's/^APP_VERSION=//p' .env | tail -n 1)}"
    web="$(cat "$STATE/web-auth" 2>/dev/null || echo "${name}_web-auth")"
    [ ! -e "$STATE/web-by-version" ] || web="web-${APP_VERSION:-old}"
    echo '{"name": "'"$name"'", "volumes": {"clickhouse-data": {"name": "'"$name"'_clickhouse-data"}, "clickhouse-backups": {"name": "'"$name"'_clickhouse-backups"}, "web-auth": {"name": "'"$web"'"}, "shipper-state": {"name": "'"$name"'_shipper-state"}},
      "services": {"volume-init": {"restart": "no", "volumes": [{"type": "volume", "source": "shipper-state"}]}, "app": {"volumes": [
      {"type": "volume", "source": "clickhouse-data"}, {"type": "volume", "source": "clickhouse-backups"}, {"type": "volume", "source": "web-auth"}'"$(
      ! grep -q '^COMPOSE_PROFILES=.*wazuh' .env 2>/dev/null || echo ', {"type": "volume", "source": "shipper-state"}')"']}}}' ;;
  "compose pull"*)
    if [ -e "$STATE/hold" ]; then : >"$STATE/held"; i=0; while [ -e "$STATE/hold" ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done; fi
    exit "${PULL_FAIL:-0}" ;;
  "compose up"*)
    for v in clickhouse-data clickhouse-backups web-auth shipper-state; do   # как compose: без нашей метки
      grep -qx "argus_$v" "$STATE/volumes" 2>/dev/null || echo "argus_$v" >>"$STATE/volumes"
    done
    exit "${UP_FAIL:-0}" ;;
  "compose port "*) echo "127.0.0.1:$4" ;;
esac
STUB
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
for url; do :; done
case "$url" in *":${DOWN:-none}/"*) exit 7 ;; esac
STUB
printf '#!/bin/sh\necho "cosign $*" >>"$LOG"\nexit "${COSIGN_FAIL:-0}"\n' >"$tmp/bin/cosign"
cat >"$tmp/bin/awk" <<'STUB'
#!/bin/sh
for f in .env.tmp*; do [ ! -e "$f" ] || ls -l "$f" | cut -c1-10 >>"$STATE/modes"; done
[ ! -e "$STATE/watch-git" ] || [ ! -e .git ] || { git status --porcelain; git add -A -n; ls -d .env.tmp* >>"$STATE/seen" 2>/dev/null; } >>"$STATE/leaks"
exec "$REAL_AWK" "$@"
STUB
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" ARGUS_LANG=en ARGUS_WAIT=0
unset APP_VERSION ARGUS_IMAGE_PREFIX COSIGN_PUBKEY COMPOSE_PROFILES
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
umask 022

# origin: выпуски rc9, rc10, 1.0.0 и тег с чужой VERSION.
commit() { git -c user.name=t -c user.email=t@example.org commit -qam "$1"; git tag "$1"; }
(
  cd "$tmp/origin"
  git init -q
  cp "$root/scripts/argus" scripts/argus
  printf 'CONSOLE_HOST=localhost\nCLICKHOUSE_PASSWORD=\nARGUS_INTEGRATION_WAZUH=0\n#APP_VERSION=\n' >.env.example
  printf '.env\n.env.tmp*\n.argus-install*\n' >.gitignore
  echo 'services: {}' >docker-compose.yml
  echo 'dev: {}' >cmdb.yml
  echo 1.0.0-rc9 >VERSION; git add .; commit v1.0.0-rc9
  echo 1.0.0-rc10 >VERSION; echo new >config; git add config; commit v1.0.0-rc10
  echo 1.0.0 >VERSION; commit v1.0.0
  git tag v2.0.0
)

out=""
fail() { printf '%s\n%s\n--- log\n' "$1" "$out" >&2; cat "$LOG" >&2; exit 1; }
argus() { : >"$LOG"; out="$(cd "$work" && ./scripts/argus "$@" </dev/null 2>&1)"; }
refused() { if argus "$@"; then return 1; fi; }
# setup TAG — установка выпуска, как её делает install.sh: неполный клон тега.
setup() {
  rm -rf "$STATE"; mkdir "$STATE"; : >"$LOG"
  work="$(mktemp -d "$tmp/work.XXXXXX")/argus"
  git clone -q --depth 1 --branch "$1" "file://$tmp/origin" "$work" 2>/dev/null
  (cd "$work" && ./scripts/argus init --no-up >/dev/null </dev/null)
  printf 'ARGUS_IMAGE_PREFIX=reg/argus\nAPP_VERSION=%s\n' "${1#v}" >>"$work/.env"
}
env_is() { grep -qxF -- "$1" "$work/.env" || fail "в .env нет $1"; }
version_is() { [ "$(cat "$work/VERSION")" = "$1" ] || fail "код версии $(cat "$work/VERSION"), а не $1"; }
logged() { grep -qF -- "$1" "$LOG" || fail "$2"; }
not_logged() { if grep -qF -- "$1" "$LOG"; then fail "$2"; fi; }
said() { grep -qF -- "$1" <<<"$out" || fail "нет сообщения: $1"; }

t_upgrade() {
  setup v1.0.0-rc9; echo mine >"$work/my-rule.yml"
  secret="$(grep '^CLICKHOUSE_PASSWORD=' "$work/.env")"
  umask 077
  argus upgrade v1.0.0-rc10 --yes || fail "обновление не прошло"
  version_is 1.0.0-rc10; env_is APP_VERSION=1.0.0-rc10; env_is "$secret"
  said ./scripts/backup.sh; said 'cannot be undone'
  logged 'compose pull --quiet APP_VERSION=1.0.0-rc10' "скачаны образы не той версии"
  logged 'compose up -d --no-build --force-recreate APP_VERSION=1.0.0-rc10' "подняты образы не той версии"
  [ "$(cat "$work/my-rule.yml")" = mine ] || fail "свой файл потерян"
  case "$(ls -l "$work/config")" in -rw-r--r--*) ;; *) fail "новые файлы не прочтут контейнеры" ;; esac
  # Повтор той же командой завершает прерванное обновление.
  argus upgrade v1.0.0-rc10 --yes || fail "повтор не прошёл"
  # Из rc10 в 1.0.0 — выпуск новее предварительного.
  argus upgrade v1.0.0 --yes || fail "1.0.0 принята за старую"
  version_is 1.0.0
}
# Выпуск, .gitignore которого не знает наших файлов: git их не видит, и обновлению они не мешают.
t_git_clean() {
  setup v1.0.0-rc9
  (cd "$work" && printf '.env\n' >.gitignore && git -c user.name=t -c user.email=t@example.org commit -qam old && rm -f .git/info/exclude)
  : >"$STATE/watch-git"
  argus init --no-up || fail "init не прошёл"; argus pin 1.0.0-rc9 || fail "pin не прошёл"
  [ -s "$STATE/seen" ] || fail "перезапись .env не проверена"
  [ ! -s "$STATE/leaks" ] || fail "git видит наши файлы: $(cat "$STATE/leaks")"
  argus claim || fail "claim не прошёл"
  [ -z "$(cd "$work" && git status --porcelain && git add -A -n)" ] || fail "git видит .argus-install"
  argus upgrade v1.0.0-rc10 --yes || fail "обновление не прошло"
}
t_backup_confirmed() {
  setup v1.0.0-rc9
  refused upgrade v1.0.0-rc10 || fail "обновление без подтверждения копии"
  said ./scripts/backup.sh; version_is 1.0.0-rc9; not_logged 'compose pull' "контейнеры тронуты"
}
t_dirty() {
  setup v1.0.0-rc9; echo 'mine: {}' >"$work/cmdb.yml"
  refused upgrade v1.0.0-rc10 --yes || fail "обновление поверх своих правок"
  said cmdb.yml; version_is 1.0.0-rc9
  [ "$(cat "$work/cmdb.yml")" = 'mine: {}' ] || fail "свои правки потеряны"
}
t_no_downgrade() {
  setup v1.0.0-rc10
  refused upgrade v1.0.0-rc9 --yes || fail "откат прошёл как обновление"
  said 'going back needs a backup'; version_is 1.0.0-rc10; env_is APP_VERSION=1.0.0-rc10
}
t_wrong_target() {
  setup v1.0.0-rc9
  refused upgrade v9.9.9 --yes || fail "нет выпуска, а обновление прошло"
  refused upgrade v2.0.0 --yes || fail "принят тег с чужой VERSION"
  refused upgrade main --yes || fail "принята ветка"
  refused upgrade || fail "принят пустой тег"
  version_is 1.0.0-rc9; not_logged 'compose pull' "контейнеры тронуты"
  sed -i.bak '/^ARGUS_IMAGE_PREFIX=/d' "$work/.env"
  refused upgrade v1.0.0-rc10 --yes || fail "сборка из исходников обновлена образами"
  rm "$work/.env"; refused upgrade v1.0.0-rc10 --yes || fail "обновление без .env"
}
t_images_unavailable() {
  setup v1.0.0-rc9
  # Повторы ключа и секрет, которого ещё нет: init нового выпуска меняет .env, отказ его возвращает.
  sed -i.bak '/^BACKUP_KEY=/d' "$work/.env"; printf 'CLICKHOUSE_PASSWORD=\nCLICKHOUSE_PASSWORD=real\n' >>"$work/.env"
  cp -p "$work/.env" "$STATE/before"
  if PULL_FAIL=1 argus upgrade v1.0.0-rc10 --yes; then fail "ошибка pull не замечена"; fi
  cmp -s "$STATE/before" "$work/.env" || fail ".env изменён после отказа"
  case "$(ls -l "$work/.env")" in -rw-------*) ;; *) fail ".env открыт" ;; esac
  [ -z "$(find "$work" -name '.env.tmp*')" ] || fail "осталась копия .env"
  version_is 1.0.0-rc9; env_is APP_VERSION=1.0.0-rc9; not_logged 'compose up' "контейнеры тронуты"
}
t_duplicate_keys() {
  setup v1.0.0-rc9
  printf 'CLICKHOUSE_PASSWORD=\nCLICKHOUSE_PASSWORD=real # свой\n' >"$work/.env"
  argus init --no-up || fail "init не прошёл"
  [ "$(grep '^CLICKHOUSE_PASSWORD=' "$work/.env" | tail -1)" = 'CLICKHOUSE_PASSWORD=real # свой' ] || fail "действующий пароль потерян"
  # Действующее значение пустое: меняется только оно, прежние строки на месте.
  printf 'CLICKHOUSE_PASSWORD=first\nCLICKHOUSE_PASSWORD=\n' >"$work/.env"
  argus init --no-up || fail "init не прошёл"
  env_is CLICKHOUSE_PASSWORD=first
  [ -n "$(grep '^CLICKHOUSE_PASSWORD=' "$work/.env" | tail -1 | cut -d= -f2)" ] || fail "пароль не создан"
}
t_foreign_installation() {
  local kind
  for kind in containers volumes; do
    setup v1.0.0-rc9; mkdir -p "$STATE/first"
    if [ "$kind" = containers ]; then echo "dir False $STATE/first" >"$STATE/containers"; else echo argus_clickhouse-data >"$STATE/volumes"; fi
    cp "$work/.env" "$STATE/before"
    refused upgrade v1.0.0-rc10 --yes || fail "обновление захватило чужие $kind"
    if [ "$kind" = containers ]; then said "$STATE/first"; else said argus_clickhouse-data; said '--adopt'; fi
    version_is 1.0.0-rc9; cmp -s "$STATE/before" "$work/.env" || fail ".env изменён"
    not_logged 'compose pull' "скачаны образы"; not_logged 'compose up' "контейнеры тронуты"
  done
  if (cd "$work" && git rev-parse -q --verify refs/tags/v1.0.0-rc10 >/dev/null); then fail "git тронут до проверки"; fi
  argus upgrade v1.0.0-rc10 --yes --adopt || fail "--adopt не сработал"
  argus upgrade v1.0.0 --yes || fail "после обновления тома не узнаны"
  # restore.sh: тома новые, ClickHouse запущен отсюда; после claim установку узнают и без контейнеров.
  echo 2026-03-03T00:00:00Z >"$STATE/created"; rm "$STATE"/label-*
  argus claim || fail "claim без контейнеров"
  refused upgrade v1.0.0 --yes || fail "claim без контейнеров признал пересозданный том"
  printf '%s\n' "dir False $work" 'volume argus_clickhouse-data' >"$STATE/containers"; echo argus_web-auth >>"$STATE/volumes"
  argus claim || fail "claim не сработал"
  rm "$STATE/containers"; refused upgrade v1.0.0 --yes || fail "claim записал том, который не называли"; said argus_web-auth
  argus claim argus_web-auth argus_clickhouse-backups argus_shipper-state || fail "claim с именем тома не сработал"
  refused claim other_volume || fail "claim принял том не из конфигурации"
  argus upgrade v1.0.0 --yes || fail "после восстановления установка не узнана"
}
t_own_container_foreign_volume() {
  setup v1.0.0-rc9; echo other_web-auth >"$STATE/web-auth"; printf 'argus_clickhouse-data\nother_web-auth\n' >"$STATE/volumes"
  printf '%s\n' "dir False $work" 'volume argus_clickhouse-data' >"$STATE/containers"
  refused upgrade v1.0.0-rc10 --yes || fail "чужой том прошёл вместе со своим контейнером"
  said other_web-auth; version_is 1.0.0-rc9; not_logged 'compose up' "контейнеры тронуты"
}
# Новый выпуск добавил том, compose его создал, а контейнеры — нет.
t_up_interrupted() {
  setup v1.0.0-rc9; echo argus_clickhouse-data >"$STATE/volumes"
  printf '%s\n' "dir False $work" 'volume argus_clickhouse-data' >"$STATE/containers"
  if UP_FAIL=1 argus upgrade v1.0.0-rc10 --yes; then fail "ошибка up не замечена"; fi
  argus upgrade v1.0.0-rc10 --yes || fail "повтор обновления отклонён"
}
# backup.sh → upgrade с выключенным Wazuh → docker compose down → Wazuh включён.
t_backup_then_upgrade() {
  local mark kind
  for mark in "" old; do for kind in prune backup; do
    setup v1.0.0-rc9; echo argus_clickhouse-data >"$STATE/volumes"
    printf '%s\n' "dir False $work" 'volume argus_clickhouse-data' >"$STATE/containers"
    if [ -n "$mark" ]; then argus claim || fail "claim не прошёл"; fi
    if [ "$kind" = backup ]; then argus claim --create argus_shipper-state || fail "backup.sh не записал созданный том"
    else echo argus_shipper-state >>"$STATE/volumes"; fi
    grep -qx argus_shipper-state "$STATE/volumes" || fail "том не создан"
    argus upgrade v1.0.0-rc10 --yes || fail "обновление после копии отклонено (отметка: ${mark:-нет}, $kind)"
    rm "$STATE/containers"
    argus init --no-up --with-wazuh || fail "init не прошёл"
    argus upgrade v1.0.0-rc10 --yes || fail "том shipper-state не узнан после включения Wazuh ($kind)"
  done; done
  rm "$STATE/label-argus_web-auth"
  refused claim --create argus_web-auth || fail "чужой том записан как созданный"; said 'exist and are not ours'
}
# argus init --with-wazuh на старой установке без отметки, контейнер volume-init убран: том
# shipper-state признан до смены профиля и остаётся своим после неё.
t_wazuh_enabled_directly() {
  local how
  for how in "" --no-up; do
    setup v1.0.0-rc9; cp Makefile "$work/"; rm -f "$work/.argus-install"
    printf 'argus_clickhouse-data\nargus_shipper-state\n' >"$STATE/volumes"
    printf '%s\n' "dir False $work" 'volume argus_clickhouse-data' >"$STATE/containers"
    argus init --with-wazuh $how || fail "init --with-wazuh $how отклонён"
    env_is COMPOSE_PROFILES=wazuh
    [ -n "$how" ] || logged 'compose up' "init ничего не запустил"
    argus upgrade v1.0.0-rc10 --yes || fail "обновление после init --with-wazuh $how отклонено"
  done
  setup v1.0.0-rc9; cp Makefile "$work/"; rm -f "$work/.argus-install"
  printf 'argus_shipper-state\n' >"$STATE/volumes"
  refused init --with-wazuh || fail "чужой том принят"; said argus_shipper-state
}
# Имя проекта или тома зависит от версии: проверка до смены кода смотрела на другое.
t_version_dependent_names() {
  local busy
  for busy in 0 1; do
    setup v1.0.0-rc9; : >"$STATE/name-by-version"; cp "$work/.env" "$STATE/before"
    if [ "$busy" = 1 ]; then echo argus-1.0.0-rc10_clickhouse-data >"$STATE/volumes"; fi
    refused upgrade v1.0.0-rc10 --yes || fail "запущен проект, который не проверяли (занят: $busy)"
    said 'final project name'; not_logged 'compose up' "контейнеры тронуты"
    version_is 1.0.0-rc9; cmp -s "$STATE/before" "$work/.env" || fail ".env не возвращён"
  done
  setup v1.0.0-rc9; : >"$STATE/web-by-version"; echo web-1.0.0-rc10 >"$STATE/volumes"
  refused upgrade v1.0.0-rc10 --yes || fail "новая версия подключила чужой том"
  said web-1.0.0-rc10; not_logged 'compose up' "контейнеры тронуты"; version_is 1.0.0-rc9
}
# init без --no-up и quickstart запускают контейнеры сами.
t_init_and_quickstart_guarded() {
  local cmd
  for cmd in init quickstart; do
    setup v1.0.0-rc9; cp Makefile "$work/"; rm "$work/.env"; mkdir "$STATE/first"
    echo "dir False $STATE/first" >"$STATE/containers"
    refused "$cmd" || fail "$cmd захватил чужие контейнеры"
    said "$STATE/first"; [ ! -e "$work/.env" ] || fail "$cmd: создан .env"; not_logged 'compose up' "$cmd: контейнеры тронуты"
  done
  # init-storage.sh создаёт тома до первого запуска: init их узнаёт, чужие — нет.
  setup v1.0.0-rc9; cp Makefile "$work/"; cp scripts/init-storage.sh "$work/scripts/"; rm "$work/.env"; echo argus_clickhouse-data >"$STATE/volumes"
  refused init || fail "init поверх чужого тома"; said argus_clickhouse-data; [ ! -e "$work/.env" ] || fail "создан .env"
  rm "$STATE/volumes"; "$work/scripts/init-storage.sh" "$STATE/data" >/dev/null || fail "init-storage.sh не прошёл"
  grep -qx argus_clickhouse-data "$STATE/volumes" || fail "том не создан"
  grep -q '"device"' "$STATE/json-argus_clickhouse-data" || fail "у тома init-storage.sh нет настроек"
  argus init || fail "init после init-storage.sh отклонён"; logged 'compose up' "init ничего не запустил"
  # После запуска .env обязателен.
  rm "$work/.env"; refused init || fail "утерянный .env не замечен"; said 'has no .env'
}
wait_held() {
  for _ in $(seq 1 300); do [ ! -e "$STATE/held" ] || return 0; sleep 0.1; done
  fail "первое обновление не дошло до барьера"
}
t_concurrent() {
  setup v1.0.0-rc9; : >"$STATE/hold"
  (cd "$work" && exec ./scripts/argus upgrade v1.0.0 --yes </dev/null >"$STATE/first.out" 2>&1) & pid=$!
  wait_held
  refused upgrade v1.0.0-rc10 --yes || fail "более старый выпуск ставится одновременно с новым"
  said 'another process'; version_is 1.0.0
  : >"$LOG"
  if out="$(cd "$work" && bash -s <"$root/install.sh" 2>&1)"; then fail "install.sh пошёл во время обновления"; fi
  said 'another process'; not_logged 'compose up' "контейнеры тронуты"
  rm "$STATE/hold"; wait "$pid" || { out="$(cat "$STATE/first.out")"; fail "первое обновление не завершилось"; }
  version_is 1.0.0; env_is APP_VERSION=1.0.0
  refused upgrade v1.0.0-rc10 --yes || fail "после нового поставлен старый"; said 'going back needs a backup'
}
t_signal() {
  local sig
  for sig in TERM HUP; do
    setup v1.0.0-rc9; cp "$work/.env" "$STATE/before"; : >"$STATE/hold"
    (cd "$work" && exec ./scripts/argus upgrade v1.0.0-rc10 --yes </dev/null >"$STATE/first.out" 2>&1) & pid=$!
    wait_held; version_is 1.0.0-rc10
    kill -"$sig" "$pid"; rm "$STATE/hold"
    if wait "$pid"; then fail "$sig не прервал обновление"; fi
    version_is 1.0.0-rc9; cmp -s "$STATE/before" "$work/.env" || fail "$sig: .env не возвращён"
    not_logged 'compose up' "$sig: контейнеры тронуты"
    argus upgrade v1.0.0-rc10 --yes || fail "$sig: замок не снят"
  done
}
t_signatures() {
  setup v1.0.0-rc9; echo 'COSIGN_PUBKEY=./cosign.pub' >>"$work/.env"
  if COSIGN_FAIL=1 argus upgrade v1.0.0-rc10 --yes; then fail "неверная подпись принята"; fi
  version_is 1.0.0-rc9; not_logged 'compose pull' "скачаны образы без подписи"
  argus upgrade v1.0.0-rc10 --yes || fail "обновление с подписями не прошло"
  logged 'cosign verify --key ./cosign.pub reg/argus/engine:1.0.0-rc10' "подпись engine не проверена"
  logged 'cosign verify --key ./cosign.pub reg/argus/web:1.0.0-rc10' "подпись web не проверена"
  not_logged 'clickhouse/x' "проверяется чужой образ"
}
t_upgrade_not_ready() {
  local pair
  for pair in engine:8090 collector:8088 web:3000 caddy:8443; do
    setup v1.0.0-rc9
    if DOWN="${pair#*:}" argus upgrade v1.0.0-rc10 --yes; then fail "${pair%:*} не отвечает, а обновление успешно"; fi
    said "not responding: ${pair%:*}."
  done
  setup v1.0.0-rc9
  if UP_FAIL=1 argus upgrade v1.0.0-rc10 --yes; then fail "ошибка up не замечена"; fi
  version_is 1.0.0-rc10   # миграции могли примениться — код назад не возвращается
}
t_pin() {
  setup v1.0.0-rc9
  argus pin 5.0.0 || fail "pin не сработал"; env_is APP_VERSION=5.0.0
  [ "$(grep -c '^APP_VERSION=' "$work/.env")" = 1 ] || fail "версия записана дважды"
  rm "$work/.env"; argus pin 5.0.0 || fail "pin без .env"
  [ ! -e "$work/.env" ] || fail "pin создал .env"
}
t_makefile() {
  command -v make >/dev/null || { echo "make не установлен — пропуск"; return 0; }
  setup v1.0.0-rc9; cp Makefile "$work/Makefile"; : >"$LOG"
  echo 1.0.0-rc10 >"$work/VERSION"
  out="$(make -C "$work" deploy 2>&1)" || fail "make deploy не прошёл"
  env_is APP_VERSION=1.0.0-rc10
  echo 1.0.0 >"$work/VERSION"
  out="$(make -C "$work" up 2>&1)" || fail "make up не прошёл"
  env_is APP_VERSION=1.0.0
  sed -i.bak '/^APP_VERSION=/d' "$work/.env"
  out="$(make -C "$work" up 2>&1)" || fail "make up не прошёл"
  if grep -q '^APP_VERSION=' "$work/.env"; then fail "сборка из исходников закреплена за версией"; fi
}
# Без go команда берёт образ движка: он называется по VERSION, а не :dev.
t_rules_image() {
  local cmd
  setup v1.0.0-rc9; mkdir "$STATE/nogo"
  for cmd in bash cat dirname sed tail head grep; do ln -s "$(command -v "$cmd")" "$STATE/nogo/$cmd"; done
  ln -s "$tmp/bin/docker" "$STATE/nogo/docker"
  bash_path="$(command -v bash)"
  rules_list() { : >"$LOG"; out="$(cd "$work" && PATH="$STATE/nogo" "$bash_path" ./scripts/argus rules list 2>&1)" || fail "rules list не прошёл"; }
  rules_list; logged 'engine rules list APP_VERSION=' "образ не запрошен"
  not_logged 'APP_VERSION=1.0.0-rc9' "версия из .env перекрыта окружением"
  sed -i.bak '/^APP_VERSION=/d' "$work/.env"
  rules_list; logged 'APP_VERSION=1.0.0-rc9' "взят образ :dev"
  export APP_VERSION=mine; rules_list; logged 'APP_VERSION=mine' "версия из окружения не сильнее"
}
t_wazuh_kept() {
  setup v1.0.0-rc9
  env_is ARGUS_INTEGRATION_WAZUH=0
  printf 'COMPOSE_PROFILES=mcp,wazuh\nWAZUH_API_URL=https://wazuh.example:55000\n' >>"$work/.env"
  cp "$work/.env" "$STATE/before"
  argus init --no-up || fail "init не прошёл"
  cmp -s "$STATE/before" "$work/.env" || fail "повторный init изменил настройки"
  argus init --no-up --with-wazuh || fail "init не прошёл"; env_is ARGUS_INTEGRATION_WAZUH=1
  argus init --no-up || fail "init не прошёл"; env_is ARGUS_INTEGRATION_WAZUH=1; env_is COMPOSE_PROFILES=mcp,wazuh
  argus init --no-up --without-wazuh || fail "init не прошёл"
  env_is ARGUS_INTEGRATION_WAZUH=0; env_is COMPOSE_PROFILES=mcp; env_is '#WAZUH_API_URL=https://wazuh.example:55000'
}
t_secret_modes() {
  setup v1.0.0-rc9; rm -f "$STATE/modes"
  argus pin 5.0.0 || fail "pin не сработал"
  [ -s "$STATE/modes" ] || fail "права временного файла не проверены"
  if grep -vq '^-rw-------' "$STATE/modes"; then fail "временный файл с секретами открыт: $(sort -u "$STATE/modes")"; fi
  case "$(ls -l "$work/.env")" in -rw-------*) ;; *) fail ".env открыт" ;; esac
}
# set_var в quickstart идёт без umask 077..
t_quickstart_secret_modes() {
  setup v1.0.0-rc9; rm -f "$STATE/modes"; echo ARGUS_QUICKSTART=1 >>"$work/.env"
  argus quickstart || true
  [ -s "$STATE/modes" ] || fail "права временного файла не проверены"
  if grep -vq '^-rw-------' "$STATE/modes"; then fail "временный файл с секретами открыт: $(sort -u "$STATE/modes")"; fi
}

[ $# -gt 0 ] || while read -r _ _ t; do case "$t" in t_*) set -- "$@" "$t" ;; esac; done < <(declare -F)
failed=""
for t in "$@"; do
  set +e; (set -e; "$t"); rc=$?; set -e   # внутри if set -e не действует
  if [ "$rc" = 0 ]; then echo "ok   $t"; else echo "FAIL $t"; failed="$failed $t"; fi
done
[ -z "$failed" ] || { echo "FAIL upgrade:$failed" >&2; exit 1; }
echo "PASS upgrade"
