#!/usr/bin/env bash
# install.sh: выбор выпуска, каталога и режима. Docker, git и curl подменены, сети нет.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/src/scripts"
export LOG="$tmp/log" SRC="$tmp/src"
echo 1.2.3 >"$SRC/VERSION"
printf 'CONSOLE_HOST=argus.local\n#ARGUS_IMAGE_PREFIX=example\n' >"$SRC/.env.example"
cat >"$SRC/scripts/argus" <<'STUB'
#!/bin/sh
echo "argus $*" >>"$LOG"
[ "$1" != init ] || [ -f .env ] || cp .env.example .env
STUB
cat >"$tmp/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $* APP_VERSION=${APP_VERSION:-}" >>"$LOG"
case "$*" in info) exit "${DOCKER_DOWN:-0}" ;; *admin-password*) echo secret-pass ;; esac
STUB
cat >"$tmp/bin/git" <<'STUB'
#!/bin/sh
echo "git $*" >>"$LOG"
for last; do :; done
cp -R "$SRC" "$last"
STUB
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
case "$*" in *releases/latest*) printf 'https://github.com/k1dory/argus/releases/tag/v1.2.3' ;; esac
STUB
chmod +x "$tmp/bin/"* "$SRC/scripts/argus"
export PATH="$tmp/bin:$PATH" ARGUS_LANG=en
unset ARGUS_REPO APP_VERSION

out=""
fail() { printf '%s\n%s\n--- log\n' "$1" "$out" >&2; cat "$LOG" >&2; exit 1; }
# Как в README: скрипт приходит в bash через stdin.
run() { : >"$LOG"; out="$(cd "$work" && bash -s -- "$@" <"$root/install.sh" 2>&1)"; }
fresh() { work="$(mktemp -d "$tmp/work.XXXXXX")"; }
logged() { grep -qF -- "$1" "$LOG" || fail "$2"; }

[ -x "$root/install.sh" ] || { echo "install.sh не исполняемый" >&2; exit 1; }

fresh; run --demo || fail "демо не поставлено"
logged '--branch v1.2.3 -- https://github.com/k1dory/argus argus' "взят не последний выпуск"
logged 'argus quickstart' "демо не запущено"
run --demo || fail "повторный запуск не прошёл"
if grep -q '^git' "$LOG"; then fail "готовый каталог скачан заново"; fi
if run --demo --version v9.9.9; then fail "готовая установка молча сменила версию"; fi

fresh; run --host siem.example.org || fail "обычная установка не прошла"
logged 'argus init --no-up --without-wazuh' "нет init"
logged 'compose up -d --no-build APP_VERSION=1.2.3' "образы не той версии"
if grep -q quickstart "$LOG"; then fail "вместе с обычной установкой запущено демо"; fi
grep -qx 'CONSOLE_HOST=siem.example.org' "$work/argus/.env" || fail "имя консоли не записано"
grep -qx 'ARGUS_IMAGE_PREFIX=ghcr.io/k1dory/argus' "$work/argus/.env" || fail "реестр не записан"
grep -q 'secret-pass' <<<"$out" || fail "пароль не показан"
run || fail "повтор обычной установки не прошёл"
grep -qx 'CONSOLE_HOST=siem.example.org' "$work/argus/.env" || fail "повтор затёр имя консоли"

fresh; run || fail "обычная установка без --host не прошла"
grep -qx 'CONSOLE_HOST=localhost' "$work/argus/.env" || fail "по умолчанию не localhost"
echo 'ARGUS_QUICKSTART=1' >>"$work/argus/.env"
if run; then fail "обычная установка встала поверх демо"; fi

fresh; mkdir "$work/argus"; echo mine >"$work/argus/file"
if run; then fail "занят чужой каталог"; fi
[ "$(cat "$work/argus/file")" = mine ] || fail "чужой каталог изменён"
fresh; if DOCKER_DOWN=1 run; then fail "Docker не отвечает, а установка пошла"; fi
[ ! -e "$work/argus" ] || fail "каталог создан до проверки Docker"
if run --host 'a b;c'; then fail "принято неверное имя"; fi
if run --demo --host siem.example.org; then fail "--host принят вместе с --demo"; fi

# Из копии репозитория — без скачивания.
cp install.sh "$SRC/install.sh"; : >"$LOG"
out="$("$SRC/install.sh" --demo 2>&1)" || fail "запуск из копии не прошёл"
if grep -q '^git' "$LOG"; then fail "из копии репозитория пошло скачивание"; fi
logged 'argus quickstart' "из копии демо не запущено"
echo "PASS install"
