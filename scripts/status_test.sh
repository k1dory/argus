#!/usr/bin/env bash
# argus status проверяет policyd (:8080) только с профилем wazuh. Docker и curl подменены.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/repo/scripts"
cp scripts/argus "$tmp/repo/scripts/argus"
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/docker"
# Отвечают все сервисы, кроме policyd.
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
for u; do :; done
case "$u" in *:8080/*) exit 7 ;; esac
echo ok
STUB
chmod +x "$tmp/bin/docker" "$tmp/bin/curl"
export PATH="$tmp/bin:$PATH"
unset COMPOSE_PROFILES

status() { bash "$tmp/repo/scripts/argus" status 2>&1; }
fail() { printf '%s\n%s\n' "$1" "$out" >&2; exit 1; }
expect_policyd() {
  out="$(status)"
  grep -q ':8080/healthz .*DOWN' <<<"$out" || fail "$1: policyd не проверен"
  [ "$(grep -c '://localhost' <<<"$out")" = 4 ] || fail "$1: проверены не все адреса"
}
expect_no_policyd() {
  out="$(status)"
  if grep -q -e ':8080' -e DOWN <<<"$out"; then fail "$1: лишняя проверка policyd"; fi
  [ "$(grep -c '://localhost' <<<"$out")" = 3 ] || fail "$1: проверены не все адреса"
}
env_file() { printf '%s\n' "$1" >"$tmp/repo/.env"; }

expect_no_policyd "нет .env"
env_file 'ARGUS_INTEGRATION_WAZUH=0'
expect_no_policyd "профили не заданы"
env_file '#COMPOSE_PROFILES=wazuh,mcp'
expect_no_policyd "профили закомментированы"
env_file 'COMPOSE_PROFILES=mcp'
expect_no_policyd "только mcp"
env_file 'COMPOSE_PROFILES=mcp,wazuh # модуль Wazuh'
expect_policyd "wazuh в .env"
COMPOSE_PROFILES=mcp expect_no_policyd "окружение важнее .env"
env_file 'COMPOSE_PROFILES=mcp'
COMPOSE_PROFILES=wazuh expect_policyd "wazuh в окружении"
echo "PASS status"
