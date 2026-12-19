-- Контакт сотрудника консоли для личных уведомлений по инцидентам, где он
-- ответственный. Пользователи живут в auth.json консоли, движку он недоступен,
-- поэтому адрес, который правит администратор, лежит здесь. Пустой email —
-- контакт снят (удаление пользователя пишет пустую строку).
-- Только консоль пишет, движок читает; argus_ro адрес не видит.
CREATE TABLE IF NOT EXISTS argus.console_user_contacts
(
    name        String,
    email       String,
    updated_at  DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    updated_by  String
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY name;
