#!/usr/bin/env bash
# Установка ARGUS одной командой / one-command install:
#   curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash -s -- --host siem.example.org
#   curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash -s -- --demo
#
#   --host NAME     name or address you will open the console at (default localhost)
#   --demo          demo with a simulated attack instead of an empty ARGUS
#   --dir DIR       where to put ARGUS (default ./argus)
#   --version TAG   release to install (default: the latest one)
#
# Скачивает выпуск в новый каталог и запускает его. Docker не ставит, sudo не просит,
# готовую установку не обновляет. Из копии репозитория (./install.sh) запускает её саму.
set -euo pipefail

say() { if [ "$lang" = ru ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }
die() { say "install: $1" "install: $2" >&2; exit 1; }

usage() {
  cat >&2 <<'TXT'
install.sh [--host NAME | --demo] [--dir DIR] [--version TAG]
  --host NAME     name or address you will open the console at (default localhost)
  --demo          demo with a simulated attack instead of an empty ARGUS
  --dir DIR       where to put ARGUS (default ./argus)
  --version TAG   release to install (default: the latest one)
TXT
  exit 2
}

check_tools() {
  local c
  for c in git curl openssl python3; do
    command -v "$c" >/dev/null || die "нужен $c — поставьте его и повторите" "$c is required; install it and try again"
  done
  command -v docker >/dev/null ||
    die "нужен Docker: https://docs.docker.com/engine/install/" "Docker is required: https://docs.docker.com/engine/install/"
  docker compose version >/dev/null 2>&1 ||
    die "нужен Docker Compose v2: https://docs.docker.com/compose/install/" "Docker Compose v2 is required: https://docs.docker.com/compose/install/"
  docker info >/dev/null 2>&1 ||
    die "Docker не запущен или этому пользователю нельзя к нему обращаться (группа docker)" \
      "Docker is not running, or this user may not access it (docker group)"
}

# Последний выпуск — по перенаправлению releases/latest: без API и его лимитов.
latest_release() {
  local url
  url="$(curl -fsSLI --retry 3 -o /dev/null -w '%{url_effective}' "$repo/releases/latest")" || return 1
  case "$url" in */tag/v*) printf '%s' "${url##*/}" ;; *) return 1 ;; esac
}

# Обычная установка на готовых образах выпуска: без make и сборки.
start_install() {
  local pass="" ready=0 prefix fresh=0
  [ -f .env ] || fresh=1
  if [ -f .env ] && grep -q '^ARGUS_QUICKSTART=1' .env; then
    die "в $PWD уже стоит демо; для своих логов возьмите другой каталог (--dir)" \
      "$PWD already holds the demo; use another directory for your own logs (--dir)"
  fi
  ./scripts/argus init --no-up --without-wazuh </dev/null >/dev/null
  # Готовые значения не трогаем: их мог задать человек.
  prefix="$(sed -n 's/^ARGUS_IMAGE_PREFIX=//p' .env | head -1)"
  [ -n "$prefix" ] || put_env ARGUS_IMAGE_PREFIX ghcr.io/k1dory/argus
  if [ -n "$host" ]; then put_env CONSOLE_HOST "$host"
  elif [ "$fresh" = 1 ]; then put_env CONSOLE_HOST localhost; fi
  host="$(sed -n 's/^CONSOLE_HOST=//p' .env | head -1 | sed 's/[[:space:]]*#.*$//')"
  APP_VERSION="$(cat VERSION)"; export APP_VERSION
  say "→ образы $APP_VERSION" "→ images $APP_VERSION"
  docker compose pull --quiet </dev/null
  docker compose up -d --no-build </dev/null
  say "→ жду консоль" "→ waiting for the console"
  for _ in $(seq 1 90); do
    if curl -fsS --max-time 3 http://127.0.0.1:3001/api/version >/dev/null 2>&1; then ready=1; break; fi
    sleep 2
  done
  [ "$ready" = 1 ] || die "консоль не ответила за 3 минуты: cd $PWD && docker compose logs" \
    "the console did not respond within 3 minutes: cd $PWD && docker compose logs"
  # Учётку admin консоль создаёт при первом обращении к странице входа.
  for _ in $(seq 1 15); do
    curl -sSo /dev/null --max-time 10 http://127.0.0.1:3001/login 2>/dev/null || true
    pass="$(docker compose exec -T web cat /data/admin-password.txt </dev/null 2>/dev/null || true)"
    [ -z "$pass" ] || break
    sleep 1
  done
  say "
Готово: https://$host:8443 (сертификат самоподписанный)
  логин:   admin
  пароль:  ${pass:-тот, что вы задали}
  каталог: $PWD
Секреты — в $PWD/.env, сохраните копию. Подключение источников: docs/integrations.md" "
Ready: https://$host:8443 (self-signed certificate)
  user:      admin
  password:  ${pass:-the one you set}
  directory: $PWD
The secrets are in $PWD/.env; keep a copy. Connecting log sources: docs/integrations.md (in Russian)"
  if [ "$host" = localhost ]; then
    say "Консоль открывается только с этой машины. Для доступа по сети запустите ещё раз с --host ИМЯ." \
      "The console opens on this machine only. For access over the network, run this again with --host NAME."
  fi
}

# put_env KEY VALUE — первая строка KEY= или #KEY= в .env, иначе новая. Значения — имена
# узлов и путь реестра, проверены или заданы здесь.
put_env() {
  awk -v k="$1" -v v="$2" '!d && $0 ~ "^#?" k "=" { print k "=" v; d = 1; next } { print } END { if (!d) print k "=" v }' .env >.env.tmp
  chmod 600 .env.tmp
  mv .env.tmp .env
}

# Всё в функции: оборванная загрузка через curl | bash ничего не выполнит.
main() {
  local demo=0 host="" dir="" version="" self="" here=""
  repo="${ARGUS_REPO:-https://github.com/k1dory/argus}"
  case "${ARGUS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in ru*) lang=ru ;; *) lang=en ;; esac
  while [ $# -gt 0 ]; do
    case "$1" in
      --demo) demo=1; shift ;;
      --host|--dir|--version)
        [ -n "${2:-}" ] || usage
        case "$1" in --host) host="$2" ;; --dir) dir="$2" ;; --version) version="$2" ;; esac
        shift 2 ;;
      *) usage ;;
    esac
  done
  [ "$demo" = 0 ] || [ -z "$host" ] || die "--host не сочетается с --demo: демо открывается на localhost" "--host cannot be used with --demo: the demo opens on localhost"
  case "$host" in *[!A-Za-z0-9.-]*) die "--host: имя или адрес IPv4 без порта" "--host: a name or an IPv4 address, without a port" ;; esac
  check_tools

  self="${BASH_SOURCE[0]:-}"
  if [ -n "$self" ] && [ -f "$self" ]; then here="$(cd "$(dirname "$self")" && pwd)"; fi
  if [ -z "$dir$version" ] && [ -n "$here" ] && [ -f "$here/scripts/argus" ]; then
    cd "$here"
  else
    dir="${dir:-argus}"
    if [ -f "$dir/scripts/argus" ] && [ -f "$dir/VERSION" ]; then
      [ -z "$version" ] || [ "$version" = "v$(cat "$dir/VERSION")" ] ||
        die "в $dir уже стоит $(cat "$dir/VERSION"); обновление — docs/manual.md, «Обновление»" \
          "$dir already holds $(cat "$dir/VERSION"); to upgrade, see docs/manual.md"
      say "→ $dir уже скачан, версия $(cat "$dir/VERSION")" "→ $dir is already here, version $(cat "$dir/VERSION")"
    elif [ -e "$dir" ]; then
      die "$dir уже существует и это не ARGUS; задайте другой каталог (--dir)" "$dir exists and is not ARGUS; choose another directory (--dir)"
    else
      [ -n "$version" ] || version="$(latest_release)" || die "не удалось узнать последний выпуск; задайте --version" "could not find the latest release; pass --version"
      say "→ ARGUS $version → $dir" "→ ARGUS $version → $dir"
      git -c advice.detachedHead=false clone -q --depth 1 --branch "$version" -- "$repo" "$dir" </dev/null
    fi
    cd "$dir"
  fi

  if [ "$demo" = 1 ]; then ./scripts/argus quickstart </dev/null; else start_install; fi
}

main "$@"
