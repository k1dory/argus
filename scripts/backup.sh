#!/usr/bin/env bash
# Резервная копия: BACKUP DATABASE argus на диск backups + тома web-auth
# (единственная копия пользователей/паролей/TOTP консоли — шифруется),
# shipper-state и collector-state (содержит сырые события — шифруется).
# Каталог — BACKUP_DIR (по умолчанию /var/backups/argus, вне
# дерева проекта), ротация — BACKUP_KEEP_DAYS (14).
#   ./scripts/backup.sh            → $BACKUP_DIR/argus-<UTC>.zip, *-web-auth.tar.gz.{age|enc}, *-shipper-state.tar.gz,
#                                    *-collector-state.tar.gz.{age|enc}, argus-<UTC>.complete — признак полного набора
#   ./scripts/restore.sh <name>    → восстановление
# Шифрование web-auth: age (BACKUP_AGE_RECIPIENT=age1…) или, если age нет,
# openssl enc -aes-256-cbc -pbkdf2 с ключом BACKUP_KEY. Без ключа — отказ.
# Пароль ClickHouse в URL/argv не попадает: clickhouse-client внутри контейнера
# читает CLICKHOUSE_PASSWORD из окружения (порт 8123 наружу не публикуется).
#
# Место (11.11.2026 полные копии за 14 дней заполнили диск argus1, ClickHouse
# встал): перед каждой записью — BACKUP, копированием архива и каждым томом —
# на диске должно остаться BACKUP_RESERVE_MB (10240) сверх нужного. Не хватает —
# удаляются сначала неполные наборы, затем самые старые полные; последний полный
# не удаляется никогда, в том числе ротацией. Всё ещё не хватает — отказ до
# записи, причина в stderr и syslog (тег argus-backup). Наборы удаляются только
# на том диске, место на котором нужно освободить.
# При любом сбое файлы этого запуска и копия на диске backups ClickHouse
# удаляются: копия — по пути тома на хосте (unlink места не требует, а
# `docker compose exec` на полном диске не запускается), затем через exec.
# Удаляются только файлы со строгим именем набора argus-<UTC>…; признак полноты —
# argus-<UTC>.complete (у наборов до него — все четыре файла).
# Непустые BACKUP_KEEP_DAYS / BACKUP_RESERVE_MB / BACKUP_DIR из окружения сильнее
# .env (так роль задаёт их из инвентаря); пустое значение = не задано.
set -euo pipefail
shopt -s inherit_errexit
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
ENV_KEEP="${BACKUP_KEEP_DAYS-}" ENV_RESERVE="${BACKUP_RESERVE_MB-}" ENV_DIR="${BACKUP_DIR-}"
[ -f .env ] && set -a && . ./.env && set +a
[ -n "$ENV_KEEP" ] && BACKUP_KEEP_DAYS="$ENV_KEEP"
[ -n "$ENV_RESERVE" ] && BACKUP_RESERVE_MB="$ENV_RESERVE"
[ -n "$ENV_DIR" ] && BACKUP_DIR="$ENV_DIR"

num() { # имя, значение, минимум, максимум → десятичное число (ведущие нули — не восьмеричные)
  local v="$2"
  if [[ ! $v =~ ^[0-9]{1,9}$ ]] || (( 10#$v < $3 || 10#$v > $4 )); then
    echo "backup: $1=$v — нужно целое число $3…$4" >&2
    return 1
  fi
  echo $((10#$v))
}
BACKUP_DIR="${BACKUP_DIR:-/var/backups/argus}"
KEEP="$(num BACKUP_KEEP_DAYS "${BACKUP_KEEP_DAYS:-14}" 1 9999)"
RESERVE_MB="$(num BACKUP_RESERVE_MB "${BACKUP_RESERVE_MB:-10240}" 0 9999999)"
RESERVE=$((RESERVE_MB * 1048576))
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="argus-$STAMP"
HELPER="${REGISTRY_MIRROR:-docker.io}/library/busybox:1.37-musl@sha256:fc6dddc4c44b1bfe37f41cae8e67d1693828e8f42a91862816d7953e2c9d3f23"
# Файлы набора — только такие имена; всё прочее в каталоге скрипт не трогает.
# Пока набор пишется, его файлы называются *.part: оборванный запуск (в т.ч. kill -9)
# не оставит набор, похожий на полный старого формата.
SET_RE='^(argus-[0-9]{8}T[0-9]{6}Z)(\.zip|\.complete|-web-auth\.tar\.gz(\.enc|\.age)?|-shipper-state\.tar\.gz|-collector-state\.tar\.gz\.(enc|age))(\.part)?$'
SET_SUFFIXES=".zip .complete -web-auth.tar.gz -web-auth.tar.gz.enc -web-auth.tar.gz.age -shipper-state.tar.gz -collector-state.tar.gz.enc -collector-state.tar.gz.age"

# Способ шифрования выбираем до начала работы, чтобы не оставить открытый архив.
if command -v age >/dev/null 2>&1 && [ -n "${BACKUP_AGE_RECIPIENT:-}" ]; then
  enc() { age -r "$BACKUP_AGE_RECIPIENT" -o "$1"; }
  EXT=age
elif [ -n "${BACKUP_KEY:-}" ]; then
  enc() { openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:BACKUP_KEY -out "$1"; }
  EXT=enc
else
  echo "backup: нет ключа шифрования — задайте BACKUP_AGE_RECIPIENT (age) или BACKUP_KEY (openssl) в .env" >&2
  exit 1
fi

# Права 700 — только на каталог, созданный нами: чужой (например, общий
# /var/backups с другими владельцами) не трогаем.
if [ ! -d "$BACKUP_DIR" ]; then
  mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
fi
# Один запуск за раз: параллельный увидел бы чужой незавершённый набор как мусор.
LOCKED=0
if command -v flock >/dev/null 2>&1; then
  LOCKED=1
  exec 9<"$BACKUP_DIR"
  flock -n 9 || { echo "backup: уже идёт другой запуск ($BACKUP_DIR)" >&2; exit 1; }
fi
export CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD:?CLICKHOUSE_PASSWORD не задан (.env)}"
q() { docker compose exec -T -e CLICKHOUSE_PASSWORD clickhouse clickhouse-client --user "${CLICKHOUSE_USER:-argus}" --query "$1"; }

PROJECT="$(docker compose config --format json | python3 -c "import json,sys;print(json.load(sys.stdin)['name'])")"

say_err() {
  echo "backup: $*" >&2
  if command -v logger >/dev/null 2>&1; then logger -t argus-backup -p user.err -- "$*" || true; fi
}

# Каталог тома clickhouse-backups на хосте: каталог-источник (init-storage.sh) или
# точка монтирования тома. Узнаём до записи — при сбое docker может уже не ответить.
STAGING_HOST="$(docker volume inspect -f '{{with .Options}}{{index . "device"}}{{end}}' "${PROJECT}_clickhouse-backups" 2>/dev/null || true)"
[ -n "$STAGING_HOST" ] || STAGING_HOST="$(docker volume inspect -f '{{.Mountpoint}}' "${PROJECT}_clickhouse-backups" 2>/dev/null || true)"
[ -n "$STAGING_HOST" ] && [ -d "$STAGING_HOST" ] || STAGING_HOST=""

# Запуск в ту же секунду получил бы то же имя, и его уборка удалила бы чужие файлы.
for f in "$BACKUP_DIR/$NAME".* "$BACKUP_DIR/$NAME"-* ${STAGING_HOST:+"$STAGING_HOST/$NAME.zip"}; do
  if [ -e "$f" ]; then echo "backup: $f уже существует — повторный запуск в ту же секунду, отказ" >&2; exit 1; fi
done

# Уборка при любом выходе до признака полноты: только то, что создал этот запуск.
CH_ARCHIVE="/var/lib/clickhouse/backups/$NAME.zip"
CREATED=()
STAGE=""   # закрытый каталог внутри BACKUP_DIR: архив базы лежит в нём, пока права не сужены
STAGED=0
DONE=0
rm_staging() {
  if [ -n "$STAGING_HOST" ]; then rm -f -- "$STAGING_HOST/$NAME.zip" || true; fi
  docker compose exec -T clickhouse rm -f "$CH_ARCHIVE" >/dev/null 2>&1 || true
  if [ -n "$STAGING_HOST" ] && [ -e "$STAGING_HOST/$NAME.zip" ]; then
    say_err "не удалось удалить $STAGING_HOST/$NAME.zip — уберите вручную"
  fi
}
on_exit() {
  local rc=$? f
  set +e
  [ "$STAGED" = 1 ] && rm_staging
  if [ -n "$STAGE" ]; then rm -rf -- "$STAGE" || say_err "не удалось удалить $STAGE"; fi
  if [ "$DONE" != 1 ]; then
    for f in ${CREATED[@]+"${CREATED[@]}"}; do
      rm -f -- "$f" || say_err "не удалось удалить $f"
    done
    say_err "сбой (код $rc): набор $NAME не создан, файлы этого запуска удалены"
    [ "$rc" = 0 ] && rc=1
  fi
  exit "$rc"
}
trap on_exit EXIT

# Каталоги запусков, оборванных kill -9: .staging-argus-<UTC>.<pid>. Блокировка наша —
# другого запуска нет; без flock не трогаем каталог, чей процесс ещё жив.
for f in "$BACKUP_DIR"/.staging-argus-*; do
  [[ ${f##*/} =~ ^\.staging-argus-[0-9]{8}T[0-9]{6}Z\.([0-9]+)$ ]] || continue
  [ -d "$f" ] && [ ! -L "$f" ] || continue
  if [ "$LOCKED" = 0 ] && ps -p "${BASH_REMATCH[1]}" >/dev/null 2>&1; then continue; fi
  rm -rf -- "$f" || say_err "не удалось удалить $f"
done

# ── Место ────────────────────────────────────────────────────────────────────
avail_dir() { # свободно в каталоге, байт; KiB из df без арифметики awk (mawk печатает 1e+11)
  local kb
  kb="$(df -Pk -- "$1" | awk 'NR==2 {print $4}')"
  [[ $kb =~ ^[0-9]+$ ]] || return 1
  echo $((kb * 1024))
}
avail_staging() { # свободно на диске backups ClickHouse за вычетом его резервирований, байт
  q "SELECT unreserved_space FROM system.disks WHERE name = 'backups'"
}
# -L: BACKUP_DIR может быть ссылкой на другой диск — нужен диск цели, а не ссылки.
dev_of() { stat -L -c %d -- "$1" 2>/dev/null || stat -L -f %d -- "$1"; }
SAME_FS=0
if [ -n "$STAGING_HOST" ]; then
  D1="$(dev_of "$STAGING_HOST")" || { say_err "не удалось определить диск $STAGING_HOST"; exit 1; }
  D2="$(dev_of "$BACKUP_DIR")" || { say_err "не удалось определить диск $BACKUP_DIR"; exit 1; }
  [ "$D1" = "$D2" ] && SAME_FS=1
fi

is_complete() { # набор: признак или (старый формат, без *.part) все четыре файла
  local b="$BACKUP_DIR/$1" x
  [ -e "$b.complete" ] && return 0
  for x in $SET_SUFFIXES; do [ -e "$b$x.part" ] && return 1; done
  [ -e "$b.zip" ] && [ -e "$b-shipper-state.tar.gz" ] &&
    { [ -e "$b-web-auth.tar.gz.enc" ] || [ -e "$b-web-auth.tar.gz.age" ] || [ -e "$b-web-auth.tar.gz" ]; } &&
    { [ -e "$b-collector-state.tar.gz.enc" ] || [ -e "$b-collector-state.tar.gz.age" ]; }
}
scan_sets() { # → ALL_SETS, COMPLETE_SETS по возрастанию времени, без текущего запуска
  local f b s seen=" "
  ALL_SETS=(); COMPLETE_SETS=()
  for f in "$BACKUP_DIR"/argus-*; do
    b="${f##*/}"
    [[ $b =~ $SET_RE ]] || continue
    s="${BASH_REMATCH[1]}"
    [ "$s" = "$NAME" ] && continue
    case "$seen" in *" $s "*) continue ;; esac
    seen="$seen$s "
    ALL_SETS+=("$s")
    if is_complete "$s"; then COMPLETE_SETS+=("$s"); fi
  done
}
delete_set() {
  local x
  for x in $SET_SUFFIXES; do rm -f -- "$BACKUP_DIR/$1$x" "$BACKUP_DIR/$1$x.part"; done
}
# Кого удалить ради места: сначала неполные наборы, затем старейший полный — но не последний полный.
prune_victim() {
  local s n
  scan_sets
  for s in ${ALL_SETS[@]+"${ALL_SETS[@]}"}; do
    if ! is_complete "$s"; then echo "$s"; return; fi
  done
  n=${#COMPLETE_SETS[@]}
  if [ "$n" -gt 1 ]; then echo "${COMPLETE_SETS[0]}"; fi
}
ensure_space() { # нужно байт, измеритель, его аргумент, что пишем, можно ли удалять наборы (0/1)
  local need=$1 probe=$2 arg=$3 what=$4 prune=$5 have victim
  while :; do
    have="$($probe "$arg" || true)"
    if [[ ! $have =~ ^[0-9]+$ ]]; then say_err "$what: не удалось узнать свободное место ($have)"; return 1; fi
    if (( have >= need + RESERVE )); then return 0; fi
    victim=""
    if [ "$prune" = 1 ]; then victim="$(prune_victim)"; fi
    if [ -z "$victim" ]; then
      say_err "$what: нужно $((need / 1048576)) МБ + резерв $RESERVE_MB МБ, свободно $((have / 1048576)) МБ; $( [ "$prune" = 1 ] && echo 'удалять больше нечего (последний полный набор оставлен)' || echo 'наборы лежат на другом диске, их удаление не поможет')"
      return 1
    fi
    echo "мало места ($what): удаляю набор $victim"
    delete_set "$victim"
  done
}
num_or_fail() { [[ $2 =~ ^[0-9]+$ ]] || { say_err "$1: не число ($2)"; return 1; }; echo "$2"; }
vol_bytes() { # оценка архива тома: размер содержимого + 1 МиБ на tar/gzip/шифрование
  local kb
  # du печатает частичный итог и при ошибке обхода — код проверяем явно.
  kb="$(docker run --rm --network none -v "${PROJECT}_$1:/v:ro" "$HELPER" du -sk /v | awk 'NR==1 {print $1}')" ||
    { say_err "оценка тома $1: du завершился с ошибкой"; return 1; }
  num_or_fail "оценка тома $1" "$kb" >/dev/null || return 1
  echo $((kb * 1024 + 1048576))
}

# Модуль Wazuh выключен — тома shipper-state может не быть. Создаём сами и записываем как свой:
# docker run создал бы его молча, и следующее обновление приняло бы его за чужой.
MISSING=()
HAVE="$(docker volume ls -q)"
for v in web-auth shipper-state collector-state; do
  grep -qxF -- "${PROJECT}_$v" <<<"$HAVE" || MISSING+=("${PROJECT}_$v")
done
if [ "${#MISSING[@]}" -gt 0 ] && ! "$ROOT/scripts/argus" claim --create "${MISSING[@]}"; then
  echo "backup: ${MISSING[*]} не записаны в .argus-install; install.sh и argus upgrade могут попросить --adopt" >&2
fi

# Оценка архива: активные куски базы + 10% и 16 МиБ на метаданные бэкапа и
# вставки между оценкой и снимком.
DB="$(num_or_fail "оценка базы" "$(q "SELECT sum(bytes_on_disk) FROM system.parts WHERE database = 'argus' AND active")")"
EST=$((DB + DB / 10 + 16777216))
VOLS=0
for v in web-auth shipper-state collector-state; do
  b="$(vol_bytes "$v")"
  VOLS=$((VOLS + b))
done
if [ "$SAME_FS" = 1 ]; then
  # Один диск: на пике лежат копия на диске backups и её копия в BACKUP_DIR.
  ensure_space $((EST * 2 + VOLS)) avail_dir "$BACKUP_DIR" "$BACKUP_DIR (с диском backups)" 1
else
  ensure_space "$EST" avail_staging - "диск backups ClickHouse" 0
  ensure_space $((EST + VOLS)) avail_dir "$BACKUP_DIR" "$BACKUP_DIR" 1
fi

# ── Запись ───────────────────────────────────────────────────────────────────
FINAL=()
tarvol() { # имя тома → tar.gz в stdout
  if [ "$1" != collector-state ]; then
    docker run --rm --network none -v "${PROJECT}_$1:/v:ro" "$HELPER" tar czf - -C /v .
    return
  fi
  # В Compose очередь лежит в /state/spool. S3 двигает курсор после
  # записи батча. Сначала архивируем все курсоры, затем обходим spool:
  # иначе в середине tar курсор мог бы обогнать уже снятую очередь.
  docker run --rm --network none -v "${PROJECT}_$1:/v:ro" "$HELPER" sh -ec '
    cd "$1"
    set --
    for f in ./* ./.[!.]* ./..?*; do
      [ "$f" != ./spool ] || continue
      [ -e "$f" ] || [ -L "$f" ] || continue
      set -- "$@" "$f"
    done
    if [ -e ./spool ] || [ -L ./spool ]; then set -- "$@" ./spool; fi
    if [ "$#" -eq 0 ]; then
      mkdir /tmp/empty
      cd /tmp/empty
      set -- .
    fi
    tar czf - "$@"
  ' sh /v
}
volume() { # имя тома, шифровать ли (1/0)
  local out="$BACKUP_DIR/$NAME-$1.tar.gz" need
  need="$(vol_bytes "$1")"
  ensure_space "$need" avail_dir "$BACKUP_DIR" "$BACKUP_DIR (том $1)" 1
  if [ "$2" = 1 ]; then
    echo "backup volume $1 (шифрование: $EXT)"
    out="$out.$EXT"
    CREATED+=("$out.part" "$out")
    tarvol "$1" | enc "$out.part"
  else
    echo "backup volume $1"
    CREATED+=("$out.part" "$out")
    tarvol "$1" >"$out.part"
  fi
  FINAL+=("$out")
}
# Пока приём идёт, подтверждение удаляет файл очереди только ПОСЛЕ
# INSERT. Снимаем курсоры и очередь до БД: при переходе между снимками
# событие попадёт в обе части (повтор допустим), а не потеряется в зазоре.
volume web-auth 1
volume shipper-state 0
volume collector-state 1

# Фактический размер томов мог превысить оценку. Проверяем оставшееся
# место заново, теперь только под архив базы и его копию.
if [ "$SAME_FS" = 1 ]; then
  ensure_space $((EST * 2)) avail_dir "$BACKUP_DIR" "$BACKUP_DIR (с диском backups)" 1
else
  ensure_space "$EST" avail_staging - "диск backups ClickHouse" 0
  ensure_space "$EST" avail_dir "$BACKUP_DIR" "$BACKUP_DIR" 1
fi
echo "backup clickhouse → $NAME.zip"
STAGED=1
q "BACKUP DATABASE argus TO Disk('backups', '$NAME.zip')" >/dev/null
SIZE="$(docker compose exec -T clickhouse stat -c %s "$CH_ARCHIVE" || true)"
if [[ ! $SIZE =~ ^[0-9]+$ ]] && [ -n "$STAGING_HOST" ]; then SIZE="$(wc -c <"$STAGING_HOST/$NAME.zip" | tr -d ' ')"; fi
SIZE="$(num_or_fail "размер архива" "$SIZE")"
ensure_space "$SIZE" avail_dir "$BACKUP_DIR" "$BACKUP_DIR" 1
FINAL+=("$BACKUP_DIR/$NAME.zip")
CREATED+=("$BACKUP_DIR/$NAME.zip.part" "$BACKUP_DIR/$NAME.zip")
# compose cp переносит права из контейнера (640) мимо umask, а в архиве весь журнал.
# Копируем в каталог 700 на том же диске и выносим уже с правами 600.
mkdir -m 700 -- "$BACKUP_DIR/.staging-$NAME.$$"
STAGE="$BACKUP_DIR/.staging-$NAME.$$"
docker compose cp "clickhouse:$CH_ARCHIVE" "$STAGE/$NAME.zip"
chmod 600 "$STAGE/$NAME.zip"
mv -f -- "$STAGE/$NAME.zip" "$BACKUP_DIR/$NAME.zip.part"
rmdir -- "$STAGE"
STAGE=""
q "SYSTEM UNFREEZE" >/dev/null 2>&1 || true
rm_staging
STAGED=0

# Набор полон: *.part → окончательные имена, признак — последним; после него
# сбой набор уже не откатывает.
for f in "${FINAL[@]}"; do mv -f -- "$f.part" "$f"; done
CREATED+=("$BACKUP_DIR/$NAME.complete")
: >"$BACKUP_DIR/$NAME.complete"
DONE=1

# ── Ротация ──────────────────────────────────────────────────────────────────
# Текущий набор полон и в ротацию не входит, поэтому последний полный не удаляется.
# Возраст — по первому существующему файлу набора; ошибка ротации набор не трогает.
rotate() {
  local s x f
  scan_sets
  for s in ${ALL_SETS[@]+"${ALL_SETS[@]}"}; do
    for x in $SET_SUFFIXES; do
      f="$BACKUP_DIR/$s$x"
      [ -e "$f" ] && break
      f="$f.part"
      [ -e "$f" ] && break
    done
    if [ -n "$(find "$f" -maxdepth 0 -mtime +"$KEEP" -print)" ]; then
      echo "ротация: удаляю $s"
      delete_set "$s"
    fi
  done
}
echo "ротация: старше $KEEP дней"
rotate || say_err "ротация не удалась — набор $NAME сохранён"
for f in "$BACKUP_DIR/$NAME"*; do ls -la "$f" || true; done
echo "готово: $NAME"
