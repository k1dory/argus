- **В профиле `triage` модель видит, что ответ неполный.** `search_events` и `search_alerts` отдают `total_exact`,
  `has_more`, `facets_sample`, `incomplete` и `notice`, а `sources_health` — `omitted`. Раньше нижняя граница
  выглядела точным итогом, а непосчитанные фасеты — отсутствием данных. В профиле `full` эти поля были и раньше.
