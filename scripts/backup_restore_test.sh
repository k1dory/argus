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
cp "$ROOT/scripts/backup.sh" "$ROOT/scripts/restore.sh" "$ROOT/scripts/migrate.sh" "$ROOT/scripts/argus" scripts/
{ cat "$ROOT/.env.dev"; echo "BACKUP_KEY=$(openssl rand -hex 16)"; } >.env
export BACKUP_DIR="$WORK/backups" BACKUP_RESERVE_MB=0
REGISTRY_MIRROR="$(sed -n 's/^REGISTRY_MIRROR=//p' .env)"
CLICKHOUSE_PASSWORD="$(sed -n 's/^CLICKHOUSE_PASSWORD=//p' .env)"; export CLICKHOUSE_PASSWORD
HELPER="$(sed -n 's/^HELPER="[^}]*}\(.*\)"$/\1/p' scripts/restore.sh)"
HELPER="${REGISTRY_MIRROR:-docker.io}$HELPER"
trap cleanup EXIT

fail() { echo "FAIL $*" >&2; exit 1; }
q() {
  if [ -n "${BREAK_QUERY:-}" ] && [[ $1 == *"$BREAK_QUERY"* ]]; then echo "сбой запроса подставлен тестом" >&2; return 1; fi
  docker compose exec -T -e CLICKHOUSE_PASSWORD clickhouse clickhouse-client --user argus --query "$1" </dev/null
}
mode() { stat -c %a -- "$1" 2>/dev/null || stat -f %Lp -- "$1"; }
staged() { docker compose exec -T clickhouse ls -A /var/lib/clickhouse/backups; }
vol() { docker run --rm --network none -v "${COMPOSE_PROJECT_NAME}_$1:/v" "$HELPER" sh -ec "$2"; }
# Внутри $(...) и в условиях errexit не действует: код каждого запроса проверяем сами.
MIN_TABLES=33 # таблиц с данными в схеме на момент написания; удалили таблицу миграцией — уменьшить
# formatRow: cityHash64(*) от строки с NULL — тоже NULL, и сумма её пропускает.
checksums() { # таблица, строк, сумма хешей строк; затем все объекты базы
  local tables expected t row n=0
  tables="$(q "SELECT name FROM system.tables WHERE database = 'argus' AND engine LIKE '%MergeTree' ORDER BY name")" || return 1
  expected="$(q "SELECT count() FROM system.tables WHERE database = 'argus' AND engine LIKE '%MergeTree'")" || return 1
  for t in $tables; do
    row="$(q "SELECT '$t', count(), sum(cityHash64(formatRow('TSV', *))) FROM argus.\`$t\`")" || { echo "нет суммы таблицы $t" >&2; return 1; }
    [[ $row =~ ^${t}[[:space:]][0-9]+[[:space:]][0-9]+$ ]] || { echo "сумма таблицы $t не разобрана: $row" >&2; return 1; }
    echo "$row"
    n=$((n + 1))
  done
  if [ "$n" != "$expected" ] || [ "$n" -lt "$MIN_TABLES" ]; then
    echo "сумм $n, таблиц $expected, ожидалось не меньше $MIN_TABLES" >&2
    return 1
  fi
  q "SELECT name, engine FROM system.tables WHERE database = 'argus' ORDER BY name" || return 1
}
no_copy() { # когда: на диске backups контейнера пусто; сбой ls — не «пусто»
  local left
  left="$(staged)" || fail "$1: не прочитан каталог backups в контейнере"
  [ -z "$left" ] || fail "$1: в контейнере осталась копия: $left"
}

docker compose up -d --wait clickhouse
# stdin закрыт: иначе clickhouse-client внутри migrate.sh ждёт его конца.
docker compose run --rm -T migrator </dev/null >/dev/null
q "INSERT INTO argus.events (ts, source, action, outcome, actor_name, node)
   SELECT now64(3) - number, 'test', 'login', 'success', concat('user-', toString(number % 97)), 'host-1' FROM numbers(20000)"
q "INSERT INTO argus.console_settings (key, value, updated_by) VALUES ('restore_test', 'sentinel', 'test')"
q "INSERT INTO argus.identity_aliases (valid_to, confidence) VALUES (NULL, 0.5)"
for v in web-auth shipper-state collector-state; do vol "$v" "echo $v >/v/state"; done
before="$(checksums)" || fail "суммы до копии не получены"
# Сбой любого запроса — отказ, а не одинаково неполные списки до и после.
# shellcheck disable=SC2016  # обратные кавычки — часть SQL
for broken in 'FROM argus.`console_settings`' 'SELECT name FROM system.tables' 'SELECT count() FROM system.tables' 'SELECT name, engine'; do
  if (BREAK_QUERY="$broken"; checksums) >/dev/null 2>&1; then fail "сбой запроса не замечен: $broken"; fi
done
if grep -Eq '^identity_aliases[[:space:]]1[[:space:]]0$' <<<"$before" || ! grep -Eq '^identity_aliases[[:space:]]1[[:space:]]' <<<"$before"; then
  fail "строка с NULL не вошла в сумму"
fi
echo "PASS сбой запроса сумм обнаруживается"
grep -Eq '^events[[:space:]]20000[[:space:]]' <<<"$before" || fail "события не записаны: $before"

./scripts/backup.sh
NAME="$(basename "$BACKUP_DIR"/argus-*.complete .complete)"
ZIP="$BACKUP_DIR/$NAME.zip"
[ "$(mode "$ZIP")" = 600 ] || fail "права архива на хосте $(mode "$ZIP"), нужны 600"
no_copy "после backup.sh"
for f in "$BACKUP_DIR"/.staging-*; do [ ! -e "$f" ] || fail "остался временный каталог $f"; done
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
no_copy "после отказа"
echo "PASS после отказа копии в контейнере нет"

./scripts/restore.sh "$NAME"
after="$(checksums)" || fail "суммы после восстановления не получены"
[ "$before" = "$after" ] || { diff <(echo "$before") <(echo "$after") >&2 || true; fail "данные отличаются"; }
for v in web-auth shipper-state collector-state; do
  [ "$(vol "$v" 'cat /v/state')" = "$v" ] || fail "том $v не восстановлен"
done
no_copy "после восстановления"
# Отметка владельца: восстановленные тома и тома запущенного ClickHouse, каждый с нынешним временем создания.
MARK="$(sed -nE 's/^volume ([^ ]+) [0-9]+$/\1/p' .argus-install | sort)" || fail "нет .argus-install"
WANT="$(printf "${COMPOSE_PROJECT_NAME}_%s\n" clickhouse-backups clickhouse-data collector-state shipper-state web-auth)"
[ "$MARK" = "$WANT" ] || fail "в .argus-install не те тома: $(cat .argus-install)"
if grep -q '^creating' .argus-install; then fail "в .argus-install осталась незавершённая запись"; fi
echo "PASS тома записаны в .argus-install"
[ "$(mode "$ZIP")" = 600 ] || fail "restore.sh изменил права архива: $(mode "$ZIP")"
echo "PASS данные совпали: таблиц $(grep -Ec '[[:space:]][0-9]+[[:space:]][0-9]+$' <<<"$after"), событий 20000; тома на месте"
