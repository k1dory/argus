-- Вывод внешнего агента по инструкции правила (POST /api/incidents/{id}/triage).
--   mode                — live: разбор открытого инцидента; trial: прогон инструкции на
--                         уже закрытом человеком инциденте. Согласие с людьми
--                         (/rules/agreement) считается только по live.
--   rule_id             — правило инцидента: сводка прогона группируется по нему.
--   instruction_version — версия текста инструкции, по которому сделан вывод.
-- Старые строки (прежний разбор через сессии) — live без версии.
ALTER TABLE argus.agent_verdicts
    ADD COLUMN IF NOT EXISTS mode LowCardinality(String) DEFAULT 'live',
    ADD COLUMN IF NOT EXISTS rule_id String DEFAULT '',
    ADD COLUMN IF NOT EXISTS instruction_version String DEFAULT '';
