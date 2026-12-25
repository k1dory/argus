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
#   --adopt         the existing volumes are this installation's own data
#
# Скачивает выпуск в новый каталог и запускает его. Docker не ставит, sudo не просит,
# готовую установку не обновляет. Из копии репозитория (./install.sh или текущий каталог)
# запускает её саму. ARGUS_WAIT — сколько секунд ждать сервисы (180).
set -euo pipefail

say() { if [ "$lang" = ru ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }
die() { say "install: $1" "install: $2" >&2; exit 1; }

usage() {
  cat >&2 <<'TXT'
install.sh [--host NAME | --demo] [--dir DIR] [--version TAG] [--adopt]
  --host NAME     name or address you will open the console at (default localhost)
  --demo          demo with a simulated attack instead of an empty ARGUS
  --dir DIR       where to put ARGUS (default ./argus)
  --version TAG   release to install (default: the latest one)
  --adopt         the existing volumes are this installation's own data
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

# >>> общий код install.sh и scripts/argus: install.sh работает и без копии репозитория.
# Правьте в обоих файлах одинаково — сверяет scripts/install_test.sh.

docker_unclear() {
  die "Docker не ответил на запрос; не зная, что уже установлено, продолжать нельзя. Ничего не изменено" \
    "Docker did not answer a query; it is not safe to go on without knowing what is already installed. Nothing was changed"
}

# env_get KEY [FILE] — значение из .env без комментария и кавычек; при повторах — последнее, как у compose.
env_get() {
  [ -f "${2:-.env}" ] || return 0
  sed -n "s/^$1=//p" "${2:-.env}" | tail -n 1 |
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]#.*$//' -e 's/^#.*$//' -e 's/[[:space:]]*$//' -e "s/^[\"']//" -e "s/[\"']\$//"
}

# hide_files — наши временные копии .env (в них секреты) и .argus-install не должны попасть в git add -A,
# а .gitignore прежних выпусков их не знает. Записываем в .git/info/exclude, до первого такого файла.
hidden=0
hide_files() {
  local file p
  if [ "$hidden" = 1 ] || [ ! -e .git ]; then return 0; fi
  file="$(git rev-parse --git-path info/exclude)" && mkdir -p "$(dirname "$file")" || return 1
  if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then echo >>"$file" || return 1; fi
  for p in '/.argus-install*' '/.env.tmp*' '/.env.bak'; do
    grep -qxF -- "$p" "$file" 2>/dev/null || printf '%s\n' "$p" >>"$file" || return 1
  done
  hidden=1
}

# rewrite_env AWK… — прогнать .env через awk и заменить. Временный файл с секретами — сразу 0600 (mktemp).
rewrite_env() {
  local tmp
  hide_files && tmp="$(mktemp .env.tmp.XXXXXX)" || return 1
  if awk "$@" >"$tmp" && mv -f "$tmp" .env; then return 0; fi
  rm -f "$tmp"
  return 1
}

# set_var KEY VALUE — заменить действующую (последнюю) строку KEY= в .env, иначе первую #KEY=,
# иначе дописать; остальные строки не меняются. Значение идёт через окружение, а не argv: там бывают секреты.
set_var() {
  V="$2" rewrite_env -v k="$1" '
    BEGIN { v = ENVIRON["V"] }
    NR == FNR { if (index($0, k "=") == 1) live = FNR; else if (!off && index($0, "#" k "=") == 1) off = FNR; next }
    FNR == (live ? live : off) { print k "=" v; d = 1; next }
    { print }
    END { if (!d) print k "=" v }' .env .env
}

# Итоговая конфигурация compose со всеми переопределениями: строки «project ИМЯ»,
# «volume ИМЯ» — тома служб, которые запустит up (с учётом профилей), «port ПРОТОКОЛ АДРЕС ПОРТ»;
# «once ИМЯ» — том, который подключают только разовые службы (restart: "no");
# «spec ИМЯ JSON» — как создать том (внешний создаёт не ARGUS).
# Чего ещё нет в .env (до init) — заглушки.
compose_info() {
  local v vars=()
  [ -f .env ] || set -- --env-file .env.example
  while IFS= read -r v; do
    if [ -z "${!v:-}" ] && [ -z "$(env_get "$v")" ]; then vars+=("$v=x"); fi
  done < <(grep -oE '\$\{[A-Z0-9_]+:\?' docker-compose.yml | tr -d '${:?' | sort -u)
  env ${vars[@]+"${vars[@]}"} docker compose "$@" config --format json </dev/null | python3 -I -c '
import json, sys
try:
    c = json.load(sys.stdin)
except ValueError:  # причину уже напечатал compose
    sys.exit(1)
print("project", c["name"])
users = {}
for s in c["services"].values():
    for v in s.get("volumes") or []:
        if v.get("type") == "volume" and v.get("source"):
            users.setdefault(v["source"], []).append(s.get("restart") == "no")
for key, once in users.items():
    default = c["name"] + "_" + key
    spec = (c.get("volumes") or {}).get(key) or {}
    name = spec.get("name") or default
    print("volume", name)
    if not spec.get("external"):
        print("spec", name, json.dumps(dict(spec, key=key)))
    if all(once) and name == default:
        print("once", name)
for s in c["services"].values():
    for p in s.get("ports") or []:
        first, _, last = str(p.get("published") or "").partition("-")
        for n in range(int(first or 0), int(last or first or 0) + 1):
            if n:
                print("port", p.get("protocol") or "tcp", p.get("host_ip") or "0.0.0.0", n)'
}

# read_compose [КЛЮЧ…] — compose_info в переменные project, volumes и info.
# shellcheck disable=SC2120  # ключ передаёт только argus claim
read_compose() {
  local v
  info="$(compose_info "$@")" || die "docker compose не прочитал конфигурацию (сообщение выше). Ничего не изменено" \
    "docker compose could not read the configuration (see the message above). Nothing was changed"
  project="$(sed -n 's/^project //p' <<<"$info")"
  volumes=()
  while IFS= read -r v; do [ -z "$v" ] || volumes+=("$v"); done < <(sed -n 's/^volume //p' <<<"$info")
}

# take_lock PROJECT — одна установка или обновление проекта на один Docker. Замок ядра (flock через
# python3: команды flock на macOS нет) держит открытый файл: он снимается сам, когда завершились этот
# процесс и запущенный им docker, поэтому устаревшего замка не бывает. Файл не удаляется намеренно.
# Если замок уже держит вызвавший нас install.sh, файл открыт у нас от него — берём тот же.
locked=""
take_lock() {
  local id file fd rc=0
  case " $locked " in *" $1 "*) return 0 ;; esac
  id="$(docker info --format '{{.ID}}' </dev/null)" || docker_unclear
  [ -n "$id" ] || docker_unclear
  file="/tmp/argus-$(printf '%s-%s' "$id" "$1" | tr -c 'A-Za-z0-9_.-' _).lock"
  [ -e "$file" ] || (umask 022; set -C; : >"$file") 2>/dev/null || true
  { [ -f "$file" ] && [ -r "$file" ]; } || die "нет доступа к файлу блокировки $file" "cannot use the lock file $file"
  if [ -z "$locked" ] && python3 -I -c '
import fcntl, os, sys
for fd in (9, 8):
    try:
        if os.path.samestat(os.fstat(fd), os.stat(sys.argv[1])):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sys.exit(0)
    except OSError:
        pass
sys.exit(1)' "$file"; then locked=" $1"; return 0; fi
  # Второй замок — если настоящее имя проекта отличается от имени каталога.
  if [ -z "$locked" ]; then fd=9; exec 9<"$file"; else fd=8; exec 8<"$file"; fi
  python3 -I -c '
import fcntl, sys
try:
    fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(3)' "$fd" || rc=$?
  case "$rc" in
    0) locked="$locked $1" ;;
    3) die "проект «$1» сейчас устанавливает или обновляет другой процесс. Дождитесь его и повторите" \
      "another process is installing or upgrading the project \"$1\". Wait for it to finish and try again" ;;
    *) die "не удалось заблокировать $file" "could not lock $file" ;;
  esac
}

# existing_volumes VOLUME… — какие из названных томов уже есть.
existing_volumes() {
  local all v
  all="$(docker volume ls -q </dev/null)" || return 1
  for v in "$@"; do
    if [ -n "$v" ] && grep -qxF -- "$v" <<<"$all"; then printf '%s\n' "$v"; fi
  done | sort -u
}

# volume_ids — имена томов из stdin → «volume ИМЯ ВРЕМЯ_СОЗДАНИЯ [МЕТКА]»: пересозданный том — уже другой.
volume_ids() {
  local v names=()
  while IFS= read -r v; do [ -z "$v" ] || names+=("$v"); done
  [ "${#names[@]}" -gt 0 ] || return 0
  docker volume inspect --format '{{.Name}} {{.CreatedAt}} {{index .Labels "'"$own_label"'"}}' "${names[@]}" </dev/null | python3 -I -c '
import datetime, sys
for line in sys.stdin:
    name, at, *label = line.split()
    try:
        at = int(datetime.datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp())
    except ValueError:
        pass
    print("volume", name, at, *label)'
}

# marked DIR PROJECT LINE — есть ли строка в .argus-install этого проекта. Отметка действует только в
# том каталоге, где записана: у перенесённого и скопированного она ничего не доказывает.
marked() {
  local mark="$1/.argus-install" dir
  [ -r "$mark" ] && dir="$(cd "$1" && pwd -P)" && grep -qxF -- "path $dir" "$mark" &&
    grep -qxF -- "project $2" "$mark" && grep -qxF -- "$3" "$mark"
}

# remembered DIR PROJECT — из строк volume_ids в stdin оставить свои тома: записанные в .argus-install
# (те же имя, время создания и метка) и ещё не записанные, но с меткой этой установки.
own_label=io.github.k1dory.argus.installation
remembered() {
  marked "$1" "$2" "project $2" || return 0
  awk 'NR == FNR { known[$0] = 1; if ($1 == "volume") named[$2] = 1; if ($1 == "installation") id = $2; next }
    $0 in known || (!($2 in named) && id != "" && $4 == id)' "$1/.argus-install" -
}

# mark_owner PROJECT STARTED LINES — записать в .argus-install каталог, номер установки (случайный) и
# тома LINES (строки volume_ids); прежние верные записи остаются. STARTED=1 — установка
# уже запускалась, и без её .env эти тома не открыть.
mark_owner() {
  local label="$1" started="$2" dir id="" old="" tmp
  dir="$(pwd -P)"
  if [ -r .argus-install ] && grep -qxF -- "path $dir" .argus-install; then id="$(sed -n 's/^installation //p' .argus-install)"; fi
  [ -n "$id" ] || id="$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')" || return 1
  if marked . "$label" "project $label"; then old="$(sed -nE 's/^volume ([^ ]+) .*/\1/p' .argus-install)"; fi
  if marked . "$label" started; then started=1; fi
  # shellcheck disable=SC2086  # имена томов без пробелов
  old="$(existing_volumes $old | volume_ids | remembered . "$label")" && hide_files && tmp="$(mktemp .argus-install.XXXXXX)" || return 1
  if {
    printf 'path %s\nproject %s\ninstallation %s\n' "$dir" "$label" "$id"
    printf '%s\n' "$old" "$3" | sed '/^$/d' | sort -u
    if [ "$started" = 1 ]; then echo started; fi
  } >"$tmp" && chmod 644 "$tmp" && mv -f "$tmp" .argus-install; then return 0; fi
  rm -f "$tmp"
  return 1
}

# changed_volumes — готовые тома, у которых driver или driver_opts в конфигурации не те, что у Docker:
# «ИМЯ (ключи)», без значений — в них бывают пароли. Том без метки compose создан руками
# (init-storage.sh): если в конфигурации о нём ничего не сказано, его настройки — выбор владельца.
changed_volumes() {
  local v names=()
  for v in ${volumes[@]+"${volumes[@]}"}; do
    case $'\n'"$accepted" in *$'\n'"volume $v "*) names+=("$v") ;; esac
  done
  [ "${#names[@]}" -gt 0 ] || return 0
  docker volume inspect --format '{{json .}}' "${names[@]}" </dev/null | python3 -I -c '
import json, sys
specs = {}
for line in open(sys.argv[1]):
    name, spec = line.split(" ", 1)
    specs[name] = json.loads(spec)
for have in map(json.loads, sys.stdin):
    spec = specs.get(have["Name"])
    if spec is None:
        continue
    want = {k: str(v) for k, v in (spec.get("driver_opts") or {}).items()}
    if not want and not spec.get("driver") and "com.docker.compose.project" not in (have.get("Labels") or {}):
        continue
    real = have.get("Options") or {}
    keys = sorted(k for k in set(want) | set(real) if want.get(k) != real.get(k))
    if (spec.get("driver") or "local") != have["Driver"]:
        keys.insert(0, "driver")
    if keys:
        print("%s (%s)" % (have["Name"], ", ".join(keys)))' <(sed -n 's/^spec //p' <<<"$info")
}

# create_volumes VOLUME… — создать тома, как их создал бы compose, но с меткой этой установки: по ней
# том узнаётся, даже если нас убили сразу после создания. Docker на готовый том отвечает успехом,
# поэтому метка сверяется: том, появившийся между проверкой и созданием, — не наш. Строки созданных
# томов добавляются в accepted.
create_volumes() {
  local id ids
  [ $# -gt 0 ] || return 0
  id="$(sed -n 's/^installation //p' .argus-install)"
  sed -n 's/^spec [^ ]* //p' <<<"$info" | python3 -I -c '
import json, subprocess, sys
project, label, names = sys.argv[1], sys.argv[2], sys.argv[3:]
for spec in map(json.loads, sys.stdin):
    name = spec.get("name") or project + "_" + spec["key"]
    if name not in names:
        continue
    labels = dict(spec.get("labels") or {}, **{"com.docker.compose.project": project, "com.docker.compose.volume": spec["key"]})
    cmd = ["docker", "volume", "create", "--label", label]
    if spec.get("driver"):
        cmd += ["--driver", spec["driver"]]
    for flag, values in ("--opt", spec.get("driver_opts") or {}), ("--label", labels):
        for k, v in values.items():
            cmd += [flag, "%s=%s" % (k, v)]
    if subprocess.run(cmd + [name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL).returncode:
        sys.exit(1)' "$project" "$own_label=$id" "$@" || return 1
  ids="$(printf '%s\n' "$@" | volume_ids)" && awk -v id="$id" '$4 != id { exit 1 }' <<<"$ids" || return 1
  accepted="$accepted"$'\n'"$ids"
}

# scan_containers DIR PROJECT — контейнеры проекта: есть чужие — отказ, для своих own=1 и список
# их томов в mounted. Разовый docker compose run ничего не доказывает.
own=0 mounted=""
scan_containers() {
  local target="$1" label="$2" ids rows row d real mine=0
  own=0 mounted=""
  ids="$(docker ps -aq --filter "label=com.docker.compose.project=$label" </dev/null)" || docker_unclear
  [ -n "$ids" ] || return 0
  # shellcheck disable=SC2086  # список идентификаторов
  rows="$(docker container inspect --format 'dir {{index .Config.Labels "com.docker.compose.oneoff"}} {{index .Config.Labels "com.docker.compose.project.working_dir"}}{{range .Mounts}}{{if eq .Type "volume"}}{{"\n"}}volume {{.Name}}{{end}}{{end}}' $ids </dev/null)" || docker_unclear
  while IFS= read -r row; do
    case "$row" in
      "volume "*) if [ "$mine" = 1 ]; then mounted="$mounted${row#volume }"$'\n'; fi; continue ;;
      "dir "*) row="${row#dir }" ;;
      *) continue ;;
    esac
    d="${row#* }"
    real="$(cd "${d:-/nonexistent}" 2>/dev/null && pwd -P)" || real="$d"
    if [ "$real" = "$target" ]; then
      case "$row" in True\ *) mine=0 ;; *) mine=1; own=1 ;; esac
      continue
    fi
    d="${d:-?}"
    if [ "${demo:-0}" = 1 ]; then
      die "демо уже запущено из $d. Продолжайте там или удалите его: docker compose -p $label down -v" \
        "the demo already runs from $d. Use it there, or remove it: docker compose -p $label down -v"
    fi
    die "проект compose «$label» уже занят установкой из $d, а не $target. Контейнеры не тронуты.
  Работать с ней: cd $d && docker compose ps
  Отдельной установке нужен каталог с другим именем (install.sh --dir); порты не должны пересекаться
  Если вы перенесли каталог сюда: docker compose -p $label down (без -v, данные останутся) и повторите с --adopt" \
      "the compose project \"$label\" already belongs to the installation in $d, not $target. No containers were touched.
  To use that one: cd $d && docker compose ps
  A separate installation needs a directory with a different name (install.sh --dir); the ports must not overlap
  If you moved that directory here: docker compose -p $label down (without -v, the data stays), then try again with --adopt"
  done <<<"$rows"
}

# check_owner DIR PROJECT [VOLUME…] — проект compose свободен или принадлежит DIR, и каждый уже
# существующий том конфигурации — его: подключён к контейнеру из этого каталога, записан в
# .argus-install или подтверждён ключом --adopt ($adopt). Здесь ничего не удаляется.
# Том разовой службы: её контейнер завершён, и docker container prune его убирает. Есть другие свои
# контейнеры и все остальные тома свои — свой и он. Признанные тома — в accepted (строки volume_ids).
accepted=""
check_owner() {
  local target="$1" label="$2" found labelled="" ids known line name foreign="" other="" once="" was
  shift 2
  accepted=""
  scan_containers "$target" "$label"
  found="$(existing_volumes "$@")" || docker_unclear
  if [ ! -f "$target/.env" ]; then
    labelled="$(docker volume ls -q --filter "label=com.docker.compose.project=$label" </dev/null)" || docker_unclear
    found="$(printf '%s\n%s\n' "$found" "$labelled" | sed '/^$/d' | sort -u)"
  fi
  [ -n "$found" ] || return 0
  ids="$(volume_ids <<<"$found")" || docker_unclear
  known="$(remembered "$target" "$label" <<<"$ids")" || docker_unclear
  while IFS= read -r line; do
    name="${line#volume }"; name="${name%% *}"
    if grep -qxF -- "$name" <<<"$mounted" || grep -qxF -- "$line" <<<"$known"; then continue; fi
    if [ "$own" = 1 ] && grep -qxF -- "once $name" <<<"${info:-}"; then once="$once$name "; continue; fi
    foreign="$foreign$name "
    grep -qxF -- "$name" <<<"$labelled" || other="$other$name "
  done <<<"$ids"
  accepted="$ids"
  [ -z "$foreign" ] || foreign="$foreign$once"
  # Том без метки этого проекта — не остаток прежней установки, а чужой: об этом сообщение ниже.
  if [ ! -f "$target/.env" ] && [ -z "$other" ]; then
    # Тома, заранее созданные init-storage.sh, отмечены, но ещё не запускались — .env им не нужен.
    if [ -z "$foreign" ] && [ "$own" = 0 ] && ! marked "$target" "$label" started; then return 0; fi
    found="$(tr '\n' ' ' <<<"$found")"
    if [ "${demo:-0}" = 1 ]; then
      die "остались данные прежнего демо ($found), а его .env в $target нет. Удалить их: docker compose -p $label down -v" \
        "data from a previous demo is still here ($found), but its .env is not in $target. Remove it: docker compose -p $label down -v"
    fi
    die "остались тома прежней установки «$label»: $found
а файла .env с их паролями в $target нет. Контейнеры не тронуты.
  Продолжить прежнюю: запустите из её каталога или верните её .env в $target
  Отдельной установке нужен каталог с другим именем (install.sh --dir)" \
      "volumes of an earlier installation \"$label\" exist: $found
but $target has no .env with their passwords. No containers were touched.
  To continue the earlier one: run this in its directory, or put its .env back into $target
  A separate installation needs a directory with a different name (install.sh --dir)"
  fi
  if [ -z "$foreign" ] || { [ "${adopt:-0}" = 1 ] && [ -f "$target/.env" ]; }; then return 0; fi
  was="$(sed -n 's/^path //p' "$target/.argus-install" 2>/dev/null)" || was=""
  if [ -n "$was" ] && [ "$was" != "$target" ]; then
    say "Каталог перенесён или скопирован из $was: его прежняя отметка о томах здесь не действует. Перенесли — повторите с --adopt; это копия — данные чужие" \
      "This directory was moved or copied from $was, so its record of volumes does not count here. If you moved it, try again with --adopt; if it is a copy, the data is not its own" >&2
  fi
  die "конфигурация проекта «$label» подключает существующие тома: $foreign
но не видно, что они принадлежат установке в $target. Контейнеры не тронуты.
  Это её данные (установка старая, тома перенесены или восстановлены): повторите с --adopt
  Данные другой установки: работайте из её каталога, а этой дайте другое имя (install.sh --dir) и свои тома" \
    "the configuration of the project \"$label\" uses existing volumes: $foreign
but nothing shows that they belong to the installation in $target. No containers were touched.
  If this is its data (an older installation, moved or restored volumes): try again with --adopt
  If the data belongs to another installation: work from its directory, and give this one another name (install.sh --dir) and its own volumes"
}

# Инвариант: ничего не запускается, пока под замком проекта не доказано, что итоговое имя проекта и
# каждый уже существующий том итоговой конфигурации — наши.
# start_stack КОМАНДА… — единственное место, где установка, демо и обновление запускают контейнеры:
# читает конфигурацию с тем же окружением, что получит КОМАНДА, проверяет и сразу запускает.
# Недостающие тома создаём сами: запуск может сорваться между томами и контейнерами, а том с нашей
# меткой при повторе узнаётся.
on_start=:
start_stack() {
  local v missing=()
  read_compose
  case " $locked " in
    *" $project "*) ;;
    *) die "итоговое имя проекта — «$project», а проверено было другое:$locked. Имя не должно зависеть от версии и настроек. Контейнеры не тронуты" \
      "the final project name is \"$project\", but a different one was checked:$locked. The name must not depend on the version or settings. No containers were touched" ;;
  esac
  check_owner "$(pwd -P)" "$project" ${volumes[@]+"${volumes[@]}"}
  remember
  for v in ${volumes[@]+"${volumes[@]}"}; do
    case $'\n'"$accepted" in *$'\n'"volume $v "*) continue ;; esac
    case $'\n'"$info" in *$'\n'"spec $v "*) missing+=("$v") ;; esac
  done
  create_volumes ${missing[@]+"${missing[@]}"} ||
    die "не удалось создать тома: ${missing[*]}. Контейнеры не тронуты" "could not create the volumes: ${missing[*]}. No containers were touched"
  remember
  "$on_start"
  "$@" </dev/null
}

# remember — записать признанные тома. Пока .env нет, установка не запускалась.
remember() {
  local started=0 changed
  changed="$(changed_volumes)" || docker_unclear
  [ -z "$changed" ] || [ "${adopt:-0}" = 1 ] ||
    die "настройки существующих томов отличаются от конфигурации (driver, driver_opts):
$changed
Docker их не применит: данные останутся на прежнем месте. Контейнеры не тронуты.
  Верните в конфигурацию настройки тома или перенесите данные: backup.sh, новый том, restore.sh
  Запустить как есть — --adopt; пока настройки расходятся, он нужен при каждом запуске" \
      "existing volumes differ from the configuration (driver, driver_opts):
$changed
Docker will not apply the settings: the data stays where it is. No containers were touched.
  Put the volume's settings back into the configuration, or move the data: backup.sh, a new volume, restore.sh
  To start as is, use --adopt; it is needed at every run while the settings differ"
  if [ -f .env ]; then started=1; fi
  mark_owner "$project" "$started" "$accepted" ||
    die "не удалось записать $PWD/.argus-install. Контейнеры не тронуты" "could not write $PWD/.argus-install. No containers were touched"
}

# lock_project — прочитать конфигурацию, взять замок её проекта, проверить владельца и
# записать признанные тома: дальше меняются .env и версия, и прежнее доказательство может пропасть.
lock_project() {
  read_compose
  take_lock "$project"
  read_compose   # под замком: до него .env и код мог менять другой процесс
  take_lock "$project"
  check_owner "$(pwd -P)" "$project" ${volumes[@]+"${volumes[@]}"}
  remember
}

# demo_env — отметить каталог как демо, до секретов и томов: прерванный первый запуск можно повторить.
demo_env() {
  if [ ! -f .env ]; then
    (umask 077; cp .env.example .env)
    set_var ARGUS_LANG "$lang"
    if [ "$lang" = en ] && [ -f fixtures/demo/cmdb.en.yml ]; then
      set_var ARGUS_CMDB_FILE ./fixtures/demo/cmdb.en.yml
      set_var ARGUS_IDENTITIES_FILE ./fixtures/demo/identities.en.yml
    fi
  fi
  set_var ARGUS_QUICKSTART 1
  set_var COMPOSE_PROJECT_NAME argus-demo
}

# not_ready — через пробел сервисы, которые не отвечают на своём опубликованном порту.
not_ready() {
  local name port scheme path addr ip out=""
  while read -r name port scheme path; do
    addr="$(docker compose port "$name" "$port" </dev/null 2>/dev/null | head -n 1)" || addr=""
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
# <<< общий код

# Имя проекта, как его выводит compose из имени каталога: нужно до скачивания.
project_of() {
  if [ "$demo" = 1 ]; then echo argus-demo; return; fi
  if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then echo "$COMPOSE_PROJECT_NAME"; return; fi
  basename "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9_-]//g' -e 's/^[_-]*//'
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

# Копия выпуска, а не рабочее дерево разработчика: только что скачана этим запуском либо
# стоит на теге своей версии без ветки и без правок.
is_release() {
  local tag changes
  if [ "$cloned" = 1 ]; then return 0; fi
  [ -e .git ] || return 1
  if git symbolic-ref -q HEAD >/dev/null; then return 1; fi
  changes="$(git status --porcelain --untracked-files=no 2>/dev/null)" || return 1
  [ -z "$changes" ] || return 1
  tag="$(git rev-parse -q --verify "refs/tags/v$(cat VERSION)^{commit}" 2>/dev/null)" || return 1
  [ "$tag" = "$(git rev-parse HEAD)" ]
}

# save_version — запомнить версию в .env: без неё docker compose ищет образы :dev.
save_version() { if is_release; then set_var APP_VERSION "$(cat VERSION)"; fi; }

# released … — scripts/argus скачанного выпуска. Выпуски по 1.0.0-rc48 пишут временные копии .env
# с правами по umask, поэтому 077; файлы копии для контейнеров они не создают.
released() { (umask 077; ./scripts/argus "$@" </dev/null); }

# add_new_settings — дописать в готовый .env секреты, которых в нём ещё нет. init прежних выпусков
# правит и настройки Wazuh, поэтому работает на копии, а сюда переносится только недостающее.
box=""
add_new_settings() {
  local key old new
  hide_files && box="$(mktemp -d "$PWD/.env.tmp.XXXXXX")" || return 1
  trap 'rm -rf "$box"' EXIT
  mkdir "$box/scripts" && cp -p scripts/argus "$box/scripts/argus" && cp -p .env .env.example "$box/" || return 1
  (umask 077; "$box/scripts/argus" init --no-up </dev/null >/dev/null) || return 1
  while IFS= read -r key; do
    case "$key" in WAZUH_*|ARGUS_INTEGRATION_WAZUH|COMPOSE_PROFILES) continue ;; esac
    old="$(env_get "$key")"; new="$(env_get "$key" "$box/.env")"
    case "$old" in ""|change-me*) [ -z "$new" ] || [ "$new" = "$old" ] || set_var "$key" "$new" || return 1 ;; esac
  done < <(sed -nE 's/^([A-Za-z_][A-Za-z0-9_]*)=.*/\1/p' "$box/.env" | sort -u)
  rm -rf "$box"
}

# Обычная установка на готовых образах выпуска: без make и сборки.
start_install() {
  local pass="" fresh=0 info project volumes v busy published pinned down end port given="${APP_VERSION:-}"
  # Версия из окружения действует на этот запуск и в .env не попадает.
  APP_VERSION="${given:-$(cat VERSION)}"; export APP_VERSION
  lock_project
  [ -f .env ] || fresh=1
  if [ "$(env_get ARGUS_QUICKSTART)" = 1 ]; then
    die "в $PWD уже стоит демо; для своих логов возьмите другой каталог (--dir)" \
      "$PWD already holds the demo; use another directory for your own logs (--dir)"
  fi
  if [ -z "$given" ]; then
    pinned="$(env_get APP_VERSION)"
    [ -z "$pinned" ] || [ "$pinned" = "$(cat VERSION)" ] ||
      die "установлена версия $pinned, а код в $PWD — $(cat VERSION). Этот скрипт не обновляет; как обновить: $manual" \
        "version $pinned is installed, but the code in $PWD is $(cat VERSION). This script does not upgrade; see $manual"
  fi
  published="$(docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Ports}}' </dev/null)" || docker_unclear
  busy="$(busy_ports "$published" <<<"$info")" || die "не удалось проверить порты" "could not check the ports"
  [ -z "$busy" ] || die "заняты порты: $busy. Освободите их и повторите" "ports in use: $busy. Free them and try again"

  if [ "$fresh" = 1 ]; then released init --no-up >/dev/null; else add_new_settings; fi ||
    die "не удалось подготовить .env" "could not prepare .env"
  # Готовые значения не трогаем: их мог задать человек.
  [ -n "$(env_get ARGUS_IMAGE_PREFIX)" ] || set_var ARGUS_IMAGE_PREFIX ghcr.io/k1dory/argus
  if [ -n "$host" ]; then set_var CONSOLE_HOST "$host"
  elif [ "$fresh" = 1 ]; then set_var CONSOLE_HOST localhost; fi
  host="$(env_get CONSOLE_HOST)"
  say "→ образы $APP_VERSION" "→ images $APP_VERSION"
  docker compose pull --quiet </dev/null || die "образы $APP_VERSION не скачаны" "could not download the $APP_VERSION images"
  [ -n "$given" ] || save_version
  start_stack docker compose up -d --no-build ||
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

# Демо запускает quickstart скачанного выпуска, и прежние выпуски сами владельца не проверяют.
start_demo() {
  local info project volumes args=() raw=() f own_files
  [ ! -f .env ] || [ "$(env_get ARGUS_QUICKSTART)" = 1 ] ||
    die "в $PWD уже настроена установка, это не демо; для демо возьмите другой каталог (--dir)" \
      "$PWD already holds a real installation, not a demo; use another directory for the demo (--dir)"
  export COMPOSE_PROJECT_NAME=argus-demo
  APP_VERSION="$(cat VERSION)"; export APP_VERSION
  # quickstart ещё допишет .env: имена томов не должны от него зависеть.
  own_files="${COMPOSE_FILE:-$(env_get COMPOSE_FILE)}"
  for f in docker-compose.override.yml docker-compose.override.yaml compose.override.yml compose.override.yaml; do
    if [ -e "$f" ]; then own_files="$f"; fi
  done
  if [ -n "$own_files" ]; then
    [ -f .env ] || raw=(--env-file .env.example)
    docker compose ${raw[@]+"${raw[@]}"} config --no-interpolate --format json </dev/null | python3 -I -c '
import json, sys
sys.exit(any("$" in ((v or {}).get("name") or "") for v in (json.load(sys.stdin).get("volumes") or {}).values()))' ||
      die "демо со своими файлами compose, где имена томов зависят от переменных, не запускается" \
        "the demo does not start with your own compose files where volume names depend on variables"
  fi
  lock_project
  demo_env   # quickstart прежних выпусков не признаёт готовые тома без .env
  if [ "$adopt" = 1 ]; then args=(--adopt); fi
  start_stack released quickstart ${args[@]+"${args[@]}"} || exit 1
  save_version
}

# Всё в функции: оборванная загрузка через curl | bash ничего не выполнит.
main() {
  local demo=0 adopt=0 cloned=0 host="" dir="" version="" self="" here=""
  manual="https://github.com/k1dory/argus/blob/main/docs/manual.md#обновление"
  repo="${ARGUS_REPO:-https://github.com/k1dory/argus}"
  case "${ARGUS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in ru*) lang=ru ;; *) lang=en ;; esac
  while [ $# -gt 0 ]; do
    case "$1" in
      --demo) demo=1; shift ;;
      --adopt) adopt=1; shift ;;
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
      take_lock "$(project_of "$dir")"
      check_owner "$dir" "$(project_of "$dir")"
      [ -n "$version" ] || version="$(latest_release)" || die "не удалось узнать последний выпуск; задайте --version" "could not find the latest release; pass --version"
      say "→ ARGUS $version → $dir" "→ ARGUS $version → $dir"
      # Конфигурацию из копии читают контейнеры под другими пользователями: umask 077 им мешает.
      (umask 022; git -c advice.detachedHead=false clone -q --depth 1 --branch "$version" -- "$repo" "$dir" </dev/null) ||
        die "не удалось скачать $version из $repo" "could not download $version from $repo"
      cloned=1
    fi
    cd "$dir"
  fi

  if [ "$demo" = 1 ]; then
    start_demo
  else
    start_install
  fi
}

main "$@"
