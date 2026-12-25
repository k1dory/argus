#!/usr/bin/env bash
# Полный круг на настоящем ClickHouse: backup.sh → удалить тома → restore.sh → сверить
# строки и суммы всех таблиц. Заглушки docker не знают прав на файлы: архив 0600,
# который сервер в контейнере не мог прочитать, увидел только живой прогон.
# Свой проект compose и своя копия файлов: чужой .env и стек рядом не затрагиваются.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
unset COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES BACKUP_AGE_RECIPIENT CLICKHOUSE_USER CLICKHOUSE_PASSWORD
export COMPOSE_PROJECT_NAME="argus-restore-test-$$-$RANDOM"
# Копия в дереве проекта, а не в /tmp: на macOS виртуальная машина docker видит только домашний каталог.
WORK="$(mktemp -d "$ROOT/.restore-test.XXXXXX")"
cleanup() {
  rc=$?
  if [ "$rc" != 0 ]; then docker compose logs --no-color --tail 40 migrator clickhouse >&2 || true; fi
  docker compose down -v --remove-orphans >/dev/null 2>&1 || echo "не удалён проект $COMPOSE_PROJECT_NAME" >&2
  cd "$ROOT"
  rm -rf "$WORK"
  exit "$rc"
}
cd "$WORK"
mkdir -p scripts run/migrator backups
cp -R "$ROOT/clickhouse" "$ROOT/docker-compose.yml" .
cp "$ROOT/scripts/backup.sh" "$ROOT/scripts/restore.sh" "$ROOT/scripts/migrate.sh" scripts/
{ cat "$ROOT/.env.dev"; echo "BACKUP_KEY=$(openssl rand -hex 16)"; } >.env
export BACKUP_DIR="$WORK/backups" BACKUP_RESERVE_MB=0
REGISTRY_MIRROR="$(sed -n 's/^REGISTRY_MIRROR=//p' .env)"
CLICKHOUSE_PASSWORD="$(sed -n 's/^CLICKHOUSE_PASSWORD=//p' .env)"; export CLICKHOUSE_PASSWORD
HELPER="$(sed -n 's/^HELPER="[^}]*}\(.*\)"$/\1/p' scripts/restore.sh)"
HELPER="${REGISTRY_MIRROR:-docker.io}$HELPER"
trap cleanup EXIT

fail() { echo "FAIL $*" >&2; exit 1; }
q() { docker compose exec -T -e CLICKHOUSE_PASSWORD clickhouse clickhouse-client --user argus --query "$1"; }
mode() { stat -c %a -- "$1" 2>/dev/null || stat -f %Lp -- "$1"; }
staged() { docker compose exec -T clickhouse ls -A /var/lib/clickhouse/backups; }
vol() { docker run --rm --network none -v "${COMPOSE_PROJECT_NAME}_$1:/v" "$HELPER" sh -ec "$2"; }
checksums() { # таблица, строк, сумма хешей строк
  local t
  for t in $(q "SELECT name FROM system.tables WHERE database = 'argus' AND engine LIKE '%MergeTree' ORDER BY name"); do
    q "SELECT '$t', count(), sum(cityHash64(*)) FROM argus.\`$t\`"
  done
  q "SELECT name, engine FROM system.tables WHERE database = 'argus' ORDER BY name"
}

docker compose up -d --wait clickhouse
# stdin закрыт: иначе clickhouse-client внутри migrate.sh ждёт его конца.
docker compose run --rm -T migrator </dev/null >/dev/null
q "INSERT INTO argus.events (ts, source, action, outcome, actor_name, node)
   SELECT now64(3) - number, 'test', 'login', 'success', concat('user-', toString(number % 97)), 'host-1' FROM numbers(20000)"
q "INSERT INTO argus.console_settings (key, value, updated_by) VALUES ('restore_test', 'sentinel', 'test')"
for v in web-auth shipper-state collector-state; do vol "$v" "echo $v >/v/state"; done
before="$(checksums)"
grep -Eq '^events[[:space:]]20000[[:space:]]' <<<"$before" || fail "события не записаны: $before"

./scripts/backup.sh
NAME="$(basename "$BACKUP_DIR"/argus-*.complete .complete)"
ZIP="$BACKUP_DIR/$NAME.zip"
[ "$(mode "$ZIP")" = 600 ] || fail "права архива на хосте $(mode "$ZIP"), нужны 600"
[ -z "$(staged)" ] || fail "backup.sh оставил копию в контейнере: $(staged)"
echo "PASS архив на хосте с правами 600"

docker compose down -v >/dev/null 2>&1
for v in web-auth shipper-state collector-state; do
  if docker volume inspect "${COMPOSE_PROJECT_NAME}_$v" >/dev/null 2>&1; then docker volume rm "${COMPOSE_PROJECT_NAME}_$v" >/dev/null; fi
done
docker compose up -d --wait clickhouse
[ "$(q "SELECT count() FROM system.tables WHERE database = 'argus'")" = 0 ] || fail "база не удалена"

# Отказ RESTORE: испорченный архив, остальные части набора целы.
BAD=argus-20000101T000000Z
for f in "$BACKUP_DIR/$NAME"*; do cp "$f" "$BACKUP_DIR/$BAD${f#"$BACKUP_DIR/$NAME"}"; done
echo broken >"$BACKUP_DIR/$BAD.zip"
if out="$(./scripts/restore.sh "$BAD" 2>&1)"; then fail "испорченный архив принят"; fi
grep -q 'Code:' <<<"$out" || fail "отказ не от ClickHouse: $out"
if grep -q 'Permission denied' <<<"$out"; then fail "сервер не может прочитать копию архива: $out"; fi
[ -z "$(staged)" ] || fail "после отказа в контейнере осталась копия: $(staged)"
echo "PASS после отказа копии в контейнере нет"

./scripts/restore.sh "$NAME"
after="$(checksums)"
[ "$before" = "$after" ] || { diff <(echo "$before") <(echo "$after") >&2 || true; fail "данные отличаются"; }
for v in web-auth shipper-state collector-state; do
  [ "$(vol "$v" 'cat /v/state')" = "$v" ] || fail "том $v не восстановлен"
done
[ -z "$(staged)" ] || fail "после восстановления в контейнере осталась копия: $(staged)"
[ "$(mode "$ZIP")" = 600 ] || fail "restore.sh изменил права архива: $(mode "$ZIP")"
echo "PASS данные совпали: таблиц $(grep -Ec '[[:space:]][0-9]+[[:space:]][0-9]+$' <<<"$after"), событий 20000; тома на месте"
