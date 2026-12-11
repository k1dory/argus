-- Полные часы списка субъектов. Состав ключей сохраняет точные совпадения
-- по любому виду алиаса и позволяет отдельно посчитать учётки без владельца.
-- Исторические части также читаются точно до появления проекции при слиянии.
ALTER TABLE argus.events ADD PROJECTION IF NOT EXISTS p_actor_hour
(
    SELECT intDiv(toUnixTimestamp64Milli(ts), 3600000), actor_name, node, src_ip, actor_kind, source,
           count(), min(ts), max(ts)
    GROUP BY intDiv(toUnixTimestamp64Milli(ts), 3600000), actor_name, node, src_ip, actor_kind, source
);
