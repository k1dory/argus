#!/usr/bin/env bash
# Восстановление на чистом стеке с одним запущенным ClickHouse.
#   ./scripts/restore.sh argus-20260906T100000Z
# Для age задайте BACKUP_AGE_IDENTITY, для openssl — BACKUP_KEY.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
ENV_DIR="${BACKUP_DIR-}"
[ -f .env ] && set -a && . ./.env && set +a
BACKUP_DIR="${ENV_DIR:-${BACKUP_DIR:-/var/backups/argus}}"
NAME="${1:?имя бэкапа, например argus-20260906T100000Z}"
HELPER="${REGISTRY_MIRROR:-docker.io}/library/busybox:1.37-musl@sha256:fc6dddc4c44b1bfe37f41cae8e67d1693828e8f42a91862816d7953e2c9d3f23"
die() { echo "restore: $*" >&2; exit 1; }
[[ $NAME =~ ^argus-[0-9]{8}T[0-9]{6}Z$ ]] || die "некорректное имя набора"
base="$BACKUP_DIR/$NAME"
[ -s "$base.zip" ] || die "нет архива $base.zip"
if command -v flock >/dev/null 2>&1; then
  exec 9<"$BACKUP_DIR"
  flock -n 9 || die "идёт резервное копирование или восстановление"
fi

# Старые наборы без .complete допустимы только со всеми частями.
for part in "$base"*.part; do
  [ ! -e "$part" ] || die "незавершённый набор $NAME"
done
VOLUMES=(web-auth shipper-state collector-state)
archive() {
  local prefix="$base-$1.tar.gz" found="" suffix
  for suffix in "" .age .enc; do
    [ -f "$prefix$suffix" ] || continue
    [ -z "$found" ] || die "несколько архивов $1"
    found="$prefix$suffix"
  done
  [ -s "$found" ] || die "нет архива $1"
  case "$found" in
    *.age) [ -n "${BACKUP_AGE_IDENTITY:-}" ] || die "нужен BACKUP_AGE_IDENTITY" ;;
    *.enc) [ -n "${BACKUP_KEY:-}" ] || die "нужен BACKUP_KEY" ;;
    *) [ "$1" != collector-state ] || die "нужен зашифрованный архив $1" ;;
  esac
  echo "$found"
}
archives=()
for vol in "${VOLUMES[@]}"; do
  path="$(archive "$vol")"
  archives+=("$path")
done
decrypt() {
  case "$1" in
    *.age) age -d -i "$BACKUP_AGE_IDENTITY" "$1" ;;
    *.enc) openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_KEY -in "$1" ;;
    *) cat "$1" ;;
  esac
}

export CLICKHOUSE_PASSWORD="${CLICKHOUSE_PASSWORD:?CLICKHOUSE_PASSWORD не задан (.env)}"
q() { docker compose exec -T -e CLICKHOUSE_PASSWORD clickhouse clickhouse-client --user "${CLICKHOUSE_USER:-argus}" --query "$1"; }
PROJECT="$(docker compose config --format json | python3 -c "import json,sys;print(json.load(sys.stdin)['name'])")"
targets=()
for vol in "${VOLUMES[@]}"; do
  targets+=(-v "${PROJECT}_$vol:/dest/$vol")
done
check_empty() {
  local services tables
  services="$(docker compose ps --status running --services)"
  [ "$services" = clickhouse ] || die "должен работать только clickhouse"
  tables="$(q "SELECT count() FROM system.tables WHERE database = 'argus' FORMAT TSVRaw")"
  [ "$tables" = 0 ] || die "для восстановления требуется пустая база argus"
  docker run --rm --network none "${targets[@]}" "$HELPER" sh -ec '
    for dir in /dest/*; do
      entries=$(ls -A "$dir")
      [ -z "$entries" ] || { echo "restore: том ${dir##*/} не пуст" >&2; exit 1; }
    done'
}
check_empty

# Временный том изолирован от рабочих данных. Любая ошибка, включая
# поздний отказ дешифратора после выдачи всех байтов, отменяет установку.
stage=""
staged_zip=""
cleanup() {
  if [ -n "$staged_zip" ]; then
    docker compose exec -T clickhouse rm -f "$staged_zip" || echo "restore: проверьте $staged_zip" >&2
  fi
  if [ -n "$stage" ]; then
    docker volume rm "$stage" >/dev/null || echo "restore: не удалось удалить временный том $stage" >&2
  fi
}
trap cleanup EXIT
stage="$(docker volume create)"
[ -n "$stage" ] || die "не создан временный том"
for i in "${!VOLUMES[@]}"; do
  # Дочитываем gzip до конца, даже если tar остановился на конце архива.
  decrypt "${archives[$i]}" | docker run --rm -i --network none -v "$stage:/stage" "$HELPER" sh -eo pipefail -c '
    mkdir "/stage/$1"
    gzip -dc | { tar xf - -C "/stage/$1" && cat >/dev/null; }
  ' sh "${VOLUMES[$i]}"
done

check_empty
file="restore-$NAME-$$-$RANDOM.zip"
staged_zip="/var/lib/clickhouse/backups/$file"
docker compose cp "$base.zip" "clickhouse:$staged_zip"
# compose cp сохраняет права: архив 0600 сервер (не root) не прочитал бы. Отдаём ему
# только копию в контейнере; архив на хосте остаётся закрытым.
docker compose exec -T -u 0 clickhouse sh -ec 'chown clickhouse:clickhouse "$1"; chmod 400 "$1"' sh "$staged_zip"
echo "restore clickhouse ← $NAME.zip"
q "RESTORE DATABASE argus FROM Disk('backups', '$file')" >/dev/null

docker run --rm --network none -v "$stage:/stage:ro" "${targets[@]}" "$HELPER" sh -ec '
  for dir in /dest/*; do
    entries=$(ls -A "$dir")
    [ -z "$entries" ] || exit 1
    cp -a "/stage/${dir##*/}/." "$dir/"
  done
  chown -R 65532:65532 /dest/shipper-state /dest/collector-state
  chmod 700 /dest/shipper-state /dest/collector-state
'
# Тома новые: без этой записи установка не узнала бы их после docker compose down. Тома ClickHouse
# claim берёт у запущенного отсюда контейнера.
"$ROOT/scripts/argus" claim "${VOLUMES[@]/#/${PROJECT}_}" || echo "restore: .argus-install не обновлён; install.sh и argus upgrade после docker compose down попросят --adopt" >&2
echo "готово; запустите стек обычной командой make up или make deploy"
