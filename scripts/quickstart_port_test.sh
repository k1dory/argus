#!/usr/bin/env bash
# argus quickstart: порт консоли из ARGUS_CONSOLE_PORT. Docker, curl и sleep подменены, сети нет.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
tmp="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$tmp"; rm -f "/tmp/argus-quickstart-test-$$"-*.lock' EXIT
mkdir -p "$tmp/bin"
export LOG="$tmp/log" DOCKER_ID="quickstart-test-$$"

cat >"$tmp/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $* CONSOLE=${ARGUS_CONSOLE_PORT:-}" >>"$LOG"
case "$*" in
  "info --format"*) echo "$DOCKER_ID" ;;
  "context inspect"*) echo unix:///var/run/docker.sock ;;
  "ps -q "*) [ -z "${RUNNING:-}" ] || echo id1 ;;
  "version "*) echo amd64 ;;
  "compose "*"config --format json") echo '{"name": "argus-demo", "volumes": {}, "services": {}}' ;;
  "compose "*"config --no-interpolate --format json") echo '{"volumes": {}}' ;;
  *admin-password*) echo secret-pass ;;
esac
STUB
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
for a; do case "$a" in http*) echo "curl $a" >>"$LOG" ;; esac; done
case "$*" in */ingest/events*) cat >/dev/null; echo '{"accepted":1}' ;; esac
STUB
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/sleep"
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" ARGUS_LANG=en RUNNING=1
unset ARGUS_CONSOLE_PORT APP_VERSION COMPOSE_PROJECT_NAME COMPOSE_PROFILES DOCKER_HOST

fail() { printf 'FAIL %s\n%s\n' "$1" "${out:-}" >&2; exit 1; }
# fresh — чистая копия без .env и истории git.
fresh() {
  rm -rf "$tmp/repo"; mkdir -p "$tmp/repo"
  cp -R scripts fixtures docker-compose.yml VERSION .env.example "$tmp/repo/"
}
quickstart() { : >"$LOG"; bash "$tmp/repo/scripts/argus" quickstart 2>&1; }
# works_on PORT ЧТО — готово, все обращения к консоли идут на PORT, compose получил его же.
works_on() {
  out="$(quickstart)" || fail "$2: код возврата"
  grep -qx "Ready: https://localhost:$1 (self-signed certificate)" <<<"$out" || fail "$2: напечатан не тот адрес"
  grep -qx "curl https://localhost:$1/api/version" "$LOG" || fail "$2: готовность проверена не там"
  grep -qx "curl https://localhost:$1/login" "$LOG" || fail "$2: вход не там"
  if grep -q '^curl https:' <(grep -v "localhost:$1/" "$LOG"); then fail "$2: обращение к другому порту"; fi
  grep -q "^docker compose up -d.* CONSOLE=$1\$" "$LOG" || fail "$2: compose получил другой порт"
}
refuses() { # ТЕКСТ ЧТО
  if out="$(quickstart)"; then fail "$2: не отказал"; fi
  grep -qF -- "$1" <<<"$out" || fail "$2: не то сообщение"
  if grep -q 'compose up' "$LOG"; then fail "$2: контейнеры запущены"; fi
}
saved() { sed -n 's/^ARGUS_CONSOLE_PORT=//p' "$tmp/repo/.env"; }

fresh
works_on 8443 "без переменной"
[ -z "$(saved)" ] || fail "без переменной порт записан в .env"
ARGUS_CONSOLE_PORT="" works_on 8443 "пустая переменная"

fresh
ARGUS_CONSOLE_PORT=18443 works_on 18443 "выбранный порт"
[ "$(saved)" = 18443 ] || fail "порт не записан в .env"
works_on 18443 "второй запуск без переменной"
ARGUS_CONSOLE_PORT="" works_on 18443 "пустая переменная не сбрасывает .env"
ARGUS_CONSOLE_PORT=19443 works_on 19443 "другой порт"
[ "$(saved)" = 19443 ] || fail "новый порт не записан в .env"
out="$(bash "$tmp/repo/scripts/argus" status 2>&1)"
grep -q '^https://localhost:19443/api/version ' <<<"$out" || fail "status проверяет другой порт"

fresh
for bad in abc 0 65536 08443 '18443:1' 127.0.0.1:18443; do
  ARGUS_CONSOLE_PORT="$bad" refuses "ARGUS_CONSOLE_PORT=$bad is not a port number" "порт $bad"
done
ARGUS_CONSOLE_PORT=8089 refuses "ARGUS itself uses port 8089" "порт вебхуков"
[ ! -e "$tmp/repo/.env" ] || fail "отказ оставил .env"

# Занятый порт: слушает настоящий сокет, демо не запущено.
exec 9< <(exec python3 -I -c '
import socket, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(8)
print(s.getsockname()[1], flush=True); time.sleep(60)')
listener=$!
read -r taken <&9
RUNNING="" ARGUS_CONSOLE_PORT="$taken" refuses "To use another console port: ARGUS_CONSOLE_PORT=" "занятый порт"
grep -q "ports in use:.* $taken" <<<"$out" || fail "занятый порт не назван"
kill "$listener"

# Настоящий docker-compose.yml: меняется только порт хоста.
cd "$root"
# shellcheck disable=SC2016  # подстановка compose, не оболочки
grep -qF -- '- "${ARGUS_CONSOLE_PORT:-8443}:8443"' docker-compose.yml || fail "порт в docker-compose.yml"
echo "PASS quickstart port"
