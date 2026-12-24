#!/usr/bin/env bash
# argus upgrade, pin, init и образ движка в rules list. Git настоящий (локальный origin),
# docker, curl и cosign подменены, сети нет.
#   ./scripts/upgrade_test.sh [имя_теста…]
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
tmp="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/origin/scripts"
REAL_AWK="$(command -v awk)"
export LOG="$tmp/log" STATE="$tmp/state" REAL_AWK
cat >"$tmp/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $* APP_VERSION=${APP_VERSION:-}" >>"$LOG"
case "$*" in
  "compose config --images") printf '%s\n' "reg/argus/engine:$APP_VERSION" "reg/argus/web:$APP_VERSION" clickhouse/x:1 ;;
  "ps -q "*) echo running ;;   # демо уже запущено — quickstart не проверяет порты
  "compose pull"*) exit "${PULL_FAIL:-0}" ;;
  "compose up"*) exit "${UP_FAIL:-0}" ;;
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
  printf '.env\n.env.tmp*\n' >.gitignore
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
t_backup_confirmed() {
  setup v1.0.0-rc9
  refused upgrade v1.0.0-rc10 || fail "обновление без подтверждения копии"
  said ./scripts/backup.sh; version_is 1.0.0-rc9; not_logged 'compose' "контейнеры тронуты"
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
  version_is 1.0.0-rc9; not_logged 'compose' "контейнеры тронуты"
  sed -i.bak '/^ARGUS_IMAGE_PREFIX=/d' "$work/.env"
  refused upgrade v1.0.0-rc10 --yes || fail "сборка из исходников обновлена образами"
  rm "$work/.env"; refused upgrade v1.0.0-rc10 --yes || fail "обновление без .env"
}
t_images_unavailable() {
  setup v1.0.0-rc9
  if PULL_FAIL=1 argus upgrade v1.0.0-rc10 --yes; then fail "ошибка pull не замечена"; fi
  version_is 1.0.0-rc9; env_is APP_VERSION=1.0.0-rc9; not_logged 'compose up' "контейнеры тронуты"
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
