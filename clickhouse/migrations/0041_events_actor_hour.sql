-- Полные часы списка субъектов. Состав ключей сохраняет точные совпадения
-- по любому виду алиаса и позволяет отдельно посчитать учётки без владельца.
-- Исторические части также читаются точно до появления проекции при слиянии.
-- ts не Nullable: countIf(ts = ts) считает каждую строку. Отдельное состояние
-- агрегата важно для 24.8: с count() оптимизатор мог выбрать проекцию для
-- SELECT count() WHERE source = ... и вернуть ноль при непустой выборке.
ALTER TABLE argus.events ADD PROJECTION IF NOT EXISTS p_actor_hour
(
    SELECT intDiv(toUnixTimestamp64Milli(ts), 3600000), actor_name, node, src_ip, actor_kind, source,
           countIf(ts = ts), min(ts), max(ts)
    GROUP BY intDiv(toUnixTimestamp64Milli(ts), 3600000), actor_name, node, src_ip, actor_kind, source
);
