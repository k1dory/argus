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
# готовую установку не обновляет. Из копии репозитория (./install.sh или текущий каталог)
# запускает её саму. ARGUS_WAIT — сколько секунд ждать сервисы (180).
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

is_argus() { [ -f "$1/scripts/argus" ] && [ -f "$1/VERSION" ]; }

docker_unclear() {
  die "Docker не ответил на запрос; не зная, что уже установлено, продолжать нельзя. Ничего не изменено" \
    "Docker did not answer a query; it is not safe to go on without knowing what is already installed. Nothing was changed"
}

# check_owner DIR PROJECT [VOLUME...] — проект compose свободен или принадлежит DIR.
# Имя проекта берётся из имени каталога: второй ./argus иначе пересоздал бы контейнеры
# первого на его же томах, но с новыми паролями. Здесь ничего не удаляется.
check_owner() {
  local target="$1" project="$2" dirs d real all found="" v
  shift 2
  dirs="$(docker ps -a --filter "label=com.docker.compose.project=$project" \
    --format 'dir={{.Label "com.docker.compose.project.working_dir"}}' </dev/null)" || docker_unclear
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    d="${d#dir=}"
    real="$(cd "${d:-/nonexistent}" 2>/dev/null && pwd -P)" || real="$d"
    [ "$real" != "$target" ] || continue
    d="${d:-?}"
    if [ "$demo" = 1 ]; then
      die "демо уже запущено из $d. Продолжайте там или удалите его: docker compose -p $project down -v" \
        "the demo already runs from $d. Use it there, or remove it: docker compose -p $project down -v"
    fi
    die "проект compose «$project» уже занят установкой из $d, а не $target. Ничего не изменено.
  Работать с ней: cd $d && docker compose ps
  Отдельная установка: --dir с другим именем каталога (порты не должны пересекаться)
  Если вы перенесли каталог сюда: docker compose -p $project down (без -v, данные останутся) и повторите" \
      "the compose project \"$project\" already belongs to the installation in $d, not $target. Nothing was changed.
  To use that one: cd $d && docker compose ps
  For a separate one: pass --dir with a different directory name (the ports must not overlap)
  If you moved that directory here: docker compose -p $project down (without -v, the data stays), then try again"
  done <<<"$dirs"
  [ ! -f "$target/.env" ] || return 0
  found="$(docker volume ls -q --filter "label=com.docker.compose.project=$project" </dev/null)" || docker_unclear
  all="$(docker volume ls -q </dev/null)" || docker_unclear
  # Имена из docker-compose.yml: том могли назвать явно, и метки проекта на нём нет.
  for v in "$@"; do
    if grep -qxF -- "$v" <<<"$all" && ! grep -qxF -- "$v" <<<"$found"; then found="${found:+$found }$v"; fi
  done
  [ -n "$found" ] || return 0
  found="$(tr '\n' ' ' <<<"$found")"
  if [ "$demo" = 1 ]; then
    die "остались данные прежнего демо, а его .env в $target нет. Удалить их: docker compose -p $project down -v" \
      "data from a previous demo is still here, but its .env is not in $target. Remove it: docker compose -p $project down -v"
  fi
  die "остались тома прежней установки «$project»: $found
а файла .env с их паролями в $target нет. Ничего не изменено.
  Продолжить прежнюю: запустите из её каталога или верните её .env в $target
  Отдельная установка: --dir с другим именем каталога" \
    "volumes of an earlier installation \"$project\" exist: $found
but $target has no .env with their passwords. Nothing was changed.
  To continue the earlier one: run this in its directory, or put its .env back into $target
  For a separate one: pass --dir with a different directory name"
}

# Имя проекта, как его выводит compose из имени каталога: нужно до скачивания.
project_of() {
  if [ "$demo" = 1 ]; then echo argus-demo; return; fi
  if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then echo "$COMPOSE_PROJECT_NAME"; return; fi
  basename "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9_-]//g' -e 's/^[_-]*//'
}

# Итоговая конфигурация compose со всеми переопределениями: строки «project ИМЯ»,
# «volume ИМЯ», «port ПРОТОКОЛ АДРЕС ПОРТ». До init секретов нет — подставляем заглушки.
compose_info() {
  local v vars=()
  [ -f .env ] || set -- --env-file .env.example
  while IFS= read -r v; do vars+=("$v=x"); done < <(grep -oE '\$\{[A-Z0-9_]+:\?' docker-compose.yml | tr -d '${:?' | sort -u)
  env ${vars[@]+"${vars[@]}"} docker compose "$@" config --format json </dev/null | python3 -I -c '
import json, sys
c = json.load(sys.stdin)
print("project", c["name"])
for key, v in (c.get("volumes") or {}).items():
    print("volume", (v or {}).get("name") or c["name"] + "_" + key)
for s in c["services"].values():
    for p in s.get("ports") or []:
        first, _, last = str(p.get("published") or "").partition("-")
        for n in range(int(first or 0), int(last or first or 0) + 1):
            if n:
                print("port", p.get("protocol") or "tcp", p.get("host_ip") or "0.0.0.0", n)'
}

# busy_ports PUBLISHED — читает строки «port …», печатает занятые. PUBLISHED — вывод
# docker ps {{.Ports}} своих же контейнеров: их порты заняты нами.
busy_ports() {
  python3 -I -c '
import errno, re, socket, sys
own = set()
for a, b, proto in re.findall(r":(\d+)(?:-(\d+))?->[\d-]+/(\w+)", sys.argv[1]):
    own.update((proto, n) for n in range(int(a), int(b or a) + 1))
busy = []
for line in sys.stdin:
    kind, proto, ip, port = (line.split() + [""] * 4)[:4]
    if kind != "port" or (proto, int(port)) in own:
        continue
    port, family, taken = int(port), socket.AF_INET6 if ":" in ip else socket.AF_INET, False
    with socket.socket(family, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM) as s:
        if proto != "udp":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((ip, port))
        except OSError as e:  # нет прав или такого адреса — решит сам Docker
            taken = e.errno == errno.EADDRINUSE
    # macOS даёт занять 0.0.0.0 поверх чужого 127.0.0.1.
    if not taken and proto != "udp" and (ip == "0.0.0.0" or ip.startswith("127.")):
        with socket.socket() as s:
            s.settimeout(1)
            taken = s.connect_ex(("127.0.0.1", port)) == 0
    name = "%d/%s" % (port, proto)
    if taken and name not in busy:
        busy.append(name)
print(" ".join(busy))' "$1"
}

# not_ready — через пробел сервисы, которые не отвечают на своём опубликованном порту.
not_ready() {
  local name port scheme path addr ip out=""
  while read -r name port scheme path; do
    addr="$(docker compose port "$name" "$port" </dev/null 2>/dev/null | head -1)" || addr=""
    ip="${addr%:*}"; port="${addr##*:}"
    case "$ip" in ""|0.0.0.0|::|"[::]") ip=127.0.0.1 ;; esac
    if [ -z "$port" ] || ! curl -kfsS --noproxy '*' --max-time 3 --resolve "localhost:$port:$ip" \
      -o /dev/null "$scheme://localhost:$port$path" </dev/null 2>/dev/null; then out="$out $name"; fi
  done <<'TXT'
engine 8090 http /healthz
collector 8088 http /healthz
web 3000 http /api/version
caddy 8443 https /api/version
TXT
  printf '%s' "${out# }"
}

# Копия выпуска, а не рабочее дерево разработчика: HEAD стоит на теге своей версии.
is_release() {
  local tag
  [ -e .git ] || return 0
  tag="$(git rev-parse -q --verify "refs/tags/v$(cat VERSION)^{commit}" 2>/dev/null)" || return 1
  [ "$tag" = "$(git rev-parse HEAD)" ]
}

# save_version — запомнить версию в .env: без неё docker compose ищет образы :dev.
save_version() { if is_release; then put_env APP_VERSION "$(cat VERSION)"; fi; }

# Обычная установка на готовых образах выпуска: без make и сборки.
start_install() {
  local pass="" fresh=0 info project volumes=() v busy own pinned profiles="" wazuh=() down end port
  [ -f .env ] || fresh=1
  if [ "$fresh" = 0 ] && [ "$(env_get ARGUS_QUICKSTART)" = 1 ]; then
    die "в $PWD уже стоит демо; для своих логов возьмите другой каталог (--dir)" \
      "$PWD already holds the demo; use another directory for your own logs (--dir)"
  fi
  if [ "$fresh" = 0 ] && [ -z "${APP_VERSION:-}" ]; then
    pinned="$(env_get APP_VERSION)"
    [ -z "$pinned" ] || [ "$pinned" = "$(cat VERSION)" ] ||
      die "установлена версия $pinned, а код в $PWD — $(cat VERSION). Этот скрипт не обновляет; как обновить: $manual" \
        "version $pinned is installed, but the code in $PWD is $(cat VERSION). This script does not upgrade; see $manual"
  fi

  info="$(compose_info)" || die "docker compose не прочитал конфигурацию (сообщение выше). Ничего не изменено" \
    "docker compose could not read the configuration (see the message above). Nothing was changed"
  project="$(sed -n 's/^project //p' <<<"$info")"
  while IFS= read -r v; do [ -z "$v" ] || volumes+=("$v"); done < <(sed -n 's/^volume //p' <<<"$info")
  check_owner "$(pwd -P)" "$project" ${volumes[@]+"${volumes[@]}"}
  own="$(docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Ports}}' </dev/null)" || docker_unclear
  busy="$(busy_ports "$own" <<<"$info")" || die "не удалось проверить порты" "could not check the ports"
  [ -z "$busy" ] || die "заняты порты: $busy. Освободите их и повторите" "ports in use: $busy. Free them and try again"

  # Выбор модуля Wazuh в готовом .env не меняем (init прежних выпусков мог его поправить).
  if [ "$fresh" = 0 ]; then
    profiles="$(env_get COMPOSE_PROFILES)"
    case "$(env_get ARGUS_INTEGRATION_WAZUH)" in 1|true) wazuh=(--with-wazuh) ;; esac
  fi
  ./scripts/argus init --no-up ${wazuh[@]+"${wazuh[@]}"} </dev/null >/dev/null ||
    die "не удалось создать .env" "could not create .env"
  if [ "$fresh" = 0 ] && [ "$(env_get COMPOSE_PROFILES)" != "$profiles" ]; then put_env COMPOSE_PROFILES "$profiles"; fi
  # Готовые значения не трогаем: их мог задать человек.
  [ -n "$(env_get ARGUS_IMAGE_PREFIX)" ] || put_env ARGUS_IMAGE_PREFIX ghcr.io/k1dory/argus
  if [ -n "$host" ]; then put_env CONSOLE_HOST "$host"
  elif [ "$fresh" = 1 ]; then put_env CONSOLE_HOST localhost; fi
  host="$(env_get CONSOLE_HOST)"
  # Версия из окружения действует на этот запуск и в .env не попадает.
  if [ -n "${APP_VERSION:-}" ]; then v=""; else APP_VERSION="$(cat VERSION)"; v=1; fi
  export APP_VERSION
  say "→ образы $APP_VERSION" "→ images $APP_VERSION"
  docker compose pull --quiet </dev/null || die "образы $APP_VERSION не скачаны" "could not download the $APP_VERSION images"
  [ -z "$v" ] || save_version
  docker compose up -d --no-build </dev/null ||
    die "контейнеры не запустились: cd $PWD && docker compose ps -a && docker compose logs" \
      "the containers did not start: cd $PWD && docker compose ps -a && docker compose logs"
  say "→ жду консоль, движок и коллектор" "→ waiting for the console, the engine and the collector"
  end=$((SECONDS + ${ARGUS_WAIT:-180}))
  while down="$(not_ready)"; [ -n "$down" ]; do
    [ "$SECONDS" -lt "$end" ] || die "не отвечают: $down. Смотрите: cd $PWD && docker compose logs $down" \
      "not responding: $down. See: cd $PWD && docker compose logs $down"
    sleep 2
  done
  # Учётку admin консоль создаёт при первом обращении к странице входа.
  port="$(docker compose port caddy 8443 </dev/null 2>/dev/null | head -1)" || port=""
  port="${port##*:}"
  v="$(docker compose port web 3000 </dev/null 2>/dev/null | head -1)" || v=""
  for _ in $(seq 1 15); do
    curl -sSo /dev/null --noproxy '*' --max-time 10 "http://${v/#0.0.0.0:/127.0.0.1:}/login" </dev/null 2>/dev/null || true
    pass="$(docker compose exec -T web cat /data/admin-password.txt </dev/null 2>/dev/null || true)"
    [ -z "$pass" ] || break
    sleep 1
  done
  say "
Готово: https://$host:${port:-8443} (сертификат самоподписанный)
  логин:   admin
  пароль:  ${pass:-тот, что вы задали}
  каталог: $PWD
Секреты — в $PWD/.env, сохраните копию. Подключение источников: docs/integrations.md" "
Ready: https://$host:${port:-8443} (self-signed certificate)
  user:      admin
  password:  ${pass:-the one you set}
  directory: $PWD
The secrets are in $PWD/.env; keep a copy. Connecting log sources: docs/integrations.md (in Russian)"
  if [ "$host" = localhost ]; then
    say "Консоль открывается только с этой машины. Для доступа по сети запустите ещё раз с --host ИМЯ." \
      "The console opens on this machine only. For access over the network, run this again with --host NAME."
  fi
}

# env_get KEY — значение из .env без комментария и кавычек; при повторах — последнее, как у compose.
env_get() {
  sed -n "s/^$1=//p" .env | tail -1 | sed -e 's/[[:space:]]#.*$//' -e 's/^#.*$//' -e 's/[[:space:]]*$//' -e "s/^[\"']//" -e "s/[\"']\$//"
}

# put_env KEY VALUE — заменить KEY= в .env, иначе первую строку #KEY=, иначе дописать.
# Временный файл с секретами — сразу 0600 (mktemp).
put_env() {
  local tmp
  tmp="$(mktemp .env.tmp.XXXXXX)"
  if V="$2" awk -v k="$1" '
    BEGIN { v = ENVIRON["V"] }
    NR == FNR { if (index($0, k "=") == 1) live = 1; next }
    index($0, (live ? "" : "#") k "=") == 1 { if (!d) print k "=" v; else if (!live) print; d = 1; next }
    { print }
    END { if (!d) print k "=" v }' .env .env >"$tmp" && mv -f "$tmp" .env; then return 0; fi
  rm -f "$tmp"
  return 1
}

# Всё в функции: оборванная загрузка через curl | bash ничего не выполнит.
main() {
  local demo=0 host="" dir="" version="" self="" here=""
  manual="https://github.com/k1dory/argus/blob/main/docs/manual.md#обновление"
  repo="${ARGUS_REPO:-https://github.com/k1dory/argus}"
  case "${ARGUS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in ru*) lang=ru ;; *) lang=en ;; esac
  while [ $# -gt 0 ]; do
    case "$1" in
      --demo) demo=1; shift ;;
      --host|--dir|--version)
        # Следующий ключ — не значение: «--host --demo» значит, что имя забыли.
        case "${2:-}" in ""|-*) usage ;; esac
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
    # Запуск внутри ARGUS работает с ним, а не ставит второй в ./argus.
    if [ -z "$dir" ] && is_argus .; then dir="$PWD"; fi
    dir="${dir:-argus}"
    case "$dir" in /*) ;; *) dir="$(pwd -P)/$dir" ;; esac
    if is_argus "$dir"; then
      [ -z "$version" ] || [ "$version" = "v$(cat "$dir/VERSION")" ] ||
        die "в $dir уже стоит $(cat "$dir/VERSION"); как обновить: $manual" \
          "$dir already holds $(cat "$dir/VERSION"); to upgrade, see $manual"
      say "→ $dir уже скачан, версия $(cat "$dir/VERSION")" "→ $dir is already here, version $(cat "$dir/VERSION")"
    elif [ -e "$dir" ]; then
      die "$dir уже существует и это не ARGUS; задайте другой каталог (--dir)" "$dir exists and is not ARGUS; choose another directory (--dir)"
    else
      check_owner "$dir" "$(project_of "$dir")"
      [ -n "$version" ] || version="$(latest_release)" || die "не удалось узнать последний выпуск; задайте --version" "could not find the latest release; pass --version"
      say "→ ARGUS $version → $dir" "→ ARGUS $version → $dir"
      # Конфигурацию из копии читают контейнеры под другими пользователями: umask 077 им мешает.
      (umask 022; git -c advice.detachedHead=false clone -q --depth 1 --branch "$version" -- "$repo" "$dir" </dev/null) ||
        die "не удалось скачать $version из $repo" "could not download $version from $repo"
    fi
    cd "$dir"
  fi

  if [ "$demo" = 1 ]; then
    check_owner "$(pwd -P)" argus-demo
    ./scripts/argus quickstart </dev/null
    save_version
  else
    start_install
  fi
}

main "$@"
