-- Карточка адреса: хост и ответственный (person_id из паспорта, argus.identities).
-- Поля входят в ту же ревизию строки, что display/tags/note: консоль пишет карточку
-- целиком, ReplacingMergeTree(updated_at) оставляет последнюю версию. Старые строки
-- получают пустые значения. Инциденты адреса не хранятся — консоль считает их
-- по incidents_current. Права: таблица уже в INSERT argus_console и закрыта от
-- argus_ro (scripts/migrate.sh) — новые колонки наследуют это без изменений.
ALTER TABLE argus.console_ip_profiles ADD COLUMN IF NOT EXISTS host String DEFAULT '' AFTER note;
ALTER TABLE argus.console_ip_profiles ADD COLUMN IF NOT EXISTS owner String DEFAULT '' AFTER host;
