// Шкала важности и цвета состояний — одно место для SQL-гистограммы, бейджей,
// полос строк и графиков: уровень правила Wazuh 0..15, серьёзность события
// 0..10, уровень инцидента и CVE словами, статус инцидента.
//
// Цвет по важности: критический — красный (err), высокий — оранжевый
// (high, syntax-number), средний — жёлтый (warn), низкий/инфо — нейтральный.
// Там, где показано состояние инцидента, конечный статус важнее уровня:
// «ложное» — зелёный (ok), «закрыт» — синий (info). Цвет никогда не
// единственный носитель смысла: у бейджа всегда есть подпись.
import type { Tone } from "@/components/console/tone";

export type SeverityThresholds = { medium: number; high: number; critical: number };
export const SEVERITY: Record<"alerts" | "events", SeverityThresholds> = {
  alerts: { medium: 4, high: 7, critical: 12 },
  events: { medium: 3, high: 5, critical: 8 },
};

/** Ступень шкалы: по ней красятся и бейджи, и сегменты гистограммы. */
export type SeverityBand = "critical" | "high" | "medium" | "low";

export function severityBand(t: SeverityThresholds, v: number): SeverityBand {
  if (v >= t.critical) return "critical";
  if (v >= t.high) return "high";
  if (v >= t.medium) return "medium";
  return "low";
}

/** Ступень → тон. Низкая числовая — приглушённо (это большинство ленты и шум). */
export const BAND_TONE: Record<SeverityBand, Tone> = { critical: "err", high: "high", medium: "warn", low: "muted" };
/** Подпись ступени — женский род: «серьёзность», «важность». */
export const BAND_LABEL: Record<SeverityBand, string> = { critical: "критичная", high: "высокая", medium: "средняя", low: "низкая" };
/** Цвет сегмента графика: те же токены, что у бейджей (низкая — серая серия). */
export const BAND_COLOR: Record<SeverityBand, string> = {
  critical: "var(--status-err)",
  high: "var(--status-high)",
  medium: "var(--status-warn)",
  low: "var(--chart-1)",
};

export const severityTone = (t: SeverityThresholds, v: number): Tone => BAND_TONE[severityBand(t, v)];

/** Уровень инцидента словом. low и info — читаемый нейтральный (plain), не как отключённое. */
export const LEVEL_TONE: Record<string, Tone> = { critical: "err", high: "high", medium: "warn", low: "plain" };
/** Серьёзность CVE (Critical/High/Medium/Low) — та же шкала, ключи в нижнем регистре. */
export const VULN_TONE: Record<string, Tone> = { critical: "err", high: "high", medium: "warn", low: "plain", untriaged: "muted" };

/**
 * Статус инцидента. Синий занят «закрытым», поэтому «новый» — фиолетовый
 * акцент (syntax-keyword): ждёт взгляда, но не тревога.
 */
export const STATUS_TONE: Record<string, Tone> = {
  escalated: "err", new: "accent", in_progress: "neutral", waiting_owner: "warn", observing: "warn", closed: "info", false_positive: "ok",
};

export const toneFor = (map: Record<string, Tone>, key: string): Tone => map[key.toLowerCase()] ?? "muted";

/** Конечные статусы, цвет которых важнее уровня (бейдж уровня у них гаснет). */
export const STATE_OVERRIDE: Record<string, Tone> = { false_positive: "ok", closed: "info" };
/** Открытые статусы, которые тоже важнее уровня: эскалация — всегда тревога. */
const OPEN_OVERRIDE: Record<string, Tone> = { escalated: "err" };

/**
 * Цвет инцидента там, где показано его состояние (строка очереди, лента,
 * иконка): «ложное» — зелёный, «закрыт» — синий, «эскалация» — красный,
 * иначе — уровень. Регистр статуса не важен.
 */
export const incidentStateTone = (level: string, status: string): Tone => {
  const s = status.toLowerCase();
  return STATE_OVERRIDE[s] ?? OPEN_OVERRIDE[s] ?? toneFor(LEVEL_TONE, level);
};

/**
 * Строка ленты инцидентов (обзор): тон бейджа и иконки — по состоянию;
 * подсветка строки — у открытых критических, высоких и эскалированных;
 * статус в подписи — когда он, а не уровень, задаёт цвет.
 */
export function incidentFeedView(level: string, status: string): { tone: Tone; hot: boolean; final: boolean; showStatus: boolean } {
  const s = status.toLowerCase();
  const final = s in STATE_OVERRIDE;
  const escalated = s in OPEN_OVERRIDE;
  const lvl = level.toLowerCase();
  return {
    tone: incidentStateTone(level, s),
    hot: !final && (escalated || lvl === "critical" || lvl === "high"),
    final,
    showStatus: final || escalated,
  };
}

/** Итог витрины CVE: тон по самой тяжёлой активной ступени; активных нет — «в порядке». */
export function worstActiveTone(c: { critical: number; high: number; medium: number; active: number }): Tone {
  if (c.critical > 0) return "err";
  if (c.high > 0) return "high";
  if (c.medium > 0) return "warn";
  return c.active > 0 ? "neutral" : "ok";
}

/** Тон бейджа уровня рядом со статусом: у закрытого и ложного уровень не тревожит. */
export const incidentLevelTone = (level: string, status?: string): Tone =>
  status && STATE_OVERRIDE[status.toLowerCase()] ? "plain" : toneFor(LEVEL_TONE, level);

/** Верх шкалы индекса: уровень правила Wazuh — до 15, серьёзность события — до 10. */
export const SEVERITY_MAX: Record<"alerts" | "events", number> = { alerts: 15, events: 10 };

export type SeverityLegend = { key: SeverityBand; label: string; range: string };

/**
 * Полосы гистограммы по порогам индекса — та же таблица, что у SQL-ряда
 * (low < medium ≤ medium < high ≤ high < critical ≤ critical) и у тонов
 * бейджей. Подписи легенды строятся только отсюда: шкала Wazuh не попадёт
 * на график событий.
 */
export function severityBands(t: SeverityThresholds, max: number): SeverityLegend[] {
  const span = (a: number, b: number) => (a === b ? String(a) : `${a}–${b}`);
  return [
    { key: "critical", label: "критичные", range: span(t.critical, max) },
    { key: "high", label: "высокие", range: span(t.high, t.critical - 1) },
    { key: "medium", label: "средние", range: span(t.medium, t.high - 1) },
    { key: "low", label: "остальные", range: span(0, t.medium - 1) },
  ];
}

/* ===== Ряд гистограммы по ступеням — общий для обзора, поиска и журнала ===== */

/**
 * Точка ряда — контракт GET /api/search: low — всё ниже высокой (как до
 * появления средней ступени), medium — подмножество low (средняя), так что
 * сумма low + high + critical по-прежнему число строк. Рисовать — через
 * seriesBands: «низкая» = low − medium.
 */
export type SeriesPoint = { bucket: string } & Record<SeverityBand, number>;

/**
 * Столбцы ряда по ступеням: те же пороги, что у бейджей. Параметры —
 * {medium}, {high}, {critical} (см. severityParams); col — доверенное имя
 * колонки из определения индекса, не ввод пользователя.
 */
export const severitySeriesColumns = (col: string): string =>
  `countIf(${col} < {high:UInt8}) AS low,
            countIf(${col} >= {medium:UInt8} AND ${col} < {high:UInt8}) AS medium,
            countIf(${col} >= {high:UInt8} AND ${col} < {critical:UInt8}) AS high,
            countIf(${col} >= {critical:UInt8}) AS critical`;

export const severityParams = (t: SeverityThresholds): SeverityThresholds => ({ medium: t.medium, high: t.high, critical: t.critical });

/** Строка ClickHouse (числа приходят строками) → точка ряда; нет столбца — ноль. */
export const toSeriesPoint = (r: { bucket: string; low?: unknown; medium?: unknown; high?: unknown; critical?: unknown }): SeriesPoint => ({
  bucket: r.bucket,
  low: Number(r.low ?? 0),
  medium: Number(r.medium ?? 0),
  high: Number(r.high ?? 0),
  critical: Number(r.critical ?? 0),
});

/** Число строк в точке: medium входит в low и не прибавляется. */
export const pointTotal = (p: Record<SeverityBand, number>): number => p.low + p.high + p.critical;

/** Непересекающиеся ступени для графика и легенды: низкая — low без средней. */
export const seriesBands = (p: Record<SeverityBand, number>): Record<SeverityBand, number> =>
  ({ critical: p.critical, high: p.high, medium: p.medium, low: Math.max(0, p.low - p.medium) });
