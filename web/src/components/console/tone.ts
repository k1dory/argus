// Тона бейджей по семантике дизайн-системы: красный — ошибка/критично,
// оранжевый — высокое, жёлтый — внимание/среднее, синий — сведения/закрыто,
// фиолетовый — новое, зелёный — успех, серый — нейтрально. Только токены.
// Какая важность и какой статус каким тоном — в lib/shared/severity.
import { SEVERITY, severityTone } from "@/lib/shared/severity";

export { LEVEL_TONE, STATUS_TONE, VULN_TONE, toneFor } from "@/lib/shared/severity";

/**
 * err — ошибка/критично; high — высокая важность; warn — внимание, средняя
 * важность; info — сведения, закрыто; accent — новое, ждёт взгляда;
 * ok — успех; neutral — обычное; plain — «низкое», но читаемое (не путать
 * с отключённым); muted — неизвестно/неприменимо.
 */
export type Tone = "err" | "high" | "warn" | "info" | "accent" | "ok" | "neutral" | "plain" | "muted";

/** Контурный бейдж: рамка и текст тона, лёгкая подложка. */
export const TONE_CLASS: Record<Tone, string> = {
  err: "border-[var(--status-err)]/40 bg-[var(--status-err)]/10 text-[var(--status-err)]",
  high: "border-[var(--status-high)]/50 bg-[var(--status-high)]/10 text-[var(--status-high)]",
  warn: "border-[var(--status-warn)]/40 bg-[var(--status-warn)]/10 text-[var(--status-warn)]",
  info: "border-[var(--status-info)]/50 bg-[var(--status-info)]/10 text-[var(--status-info)]",
  accent: "border-[var(--status-new)]/50 bg-[var(--status-new)]/10 text-[var(--status-new)]",
  ok: "border-[var(--status-ok)]/40 bg-[var(--status-ok)]/10 text-[var(--status-ok)]",
  neutral: "border-[var(--fg-2)]/40 bg-[var(--fg-2)]/10 text-[var(--fg-2)]",
  plain: "border-[var(--border-strong)] bg-transparent text-[var(--fg-2)]",
  muted: "border-border bg-transparent text-muted-foreground",
};

/** Статусы — только контур, без подложки: ось «статус» не путается с осью «уровень» (заливка). */
export const TONE_OUTLINE_CLASS: Record<Tone, string> = {
  err: "border-[var(--status-err)]/60 bg-transparent text-[var(--status-err)]",
  high: "border-[var(--status-high)]/60 bg-transparent text-[var(--status-high)]",
  warn: "border-[var(--status-warn)]/60 bg-transparent text-[var(--status-warn)]",
  info: "border-[var(--status-info)]/60 bg-transparent text-[var(--status-info)]",
  accent: "border-[var(--status-new)]/60 bg-transparent text-[var(--status-new)]",
  ok: "border-[var(--status-ok)]/50 bg-transparent text-[var(--status-ok)]",
  neutral: "border-[var(--fg-2)]/40 bg-transparent text-[var(--fg-2)]",
  plain: "border-[var(--border-strong)] bg-transparent text-[var(--fg-2)]",
  muted: "border-border bg-transparent text-muted-foreground",
};

/**
 * Заливка тоном, текст цвета холста — для главного сигнала. Из уровней заливкой
 * идёт только критический: высокий оранжевый рядом с красным различим формой
 * (контур против заливки), а не только оттенком.
 */
export const TONE_SOLID_CLASS: Partial<Record<Tone, string>> = {
  err: "border-[var(--status-err)] bg-[var(--status-err)] text-[var(--background)]",
  warn: "border-[var(--status-warn)] bg-[var(--status-warn)] text-[var(--background)]",
  info: "border-[var(--status-info)] bg-[var(--status-info)] text-[var(--background)]",
  ok: "border-[var(--status-ok)] bg-[var(--status-ok)] text-[var(--background)]",
};

/** Цвет текста/иконки тона (для Led, значений плиток, иконок строк ленты). */
export const TONE_COLOR: Record<Tone, string> = {
  err: "var(--status-err)",
  high: "var(--status-high)",
  warn: "var(--status-warn)",
  info: "var(--status-info)",
  accent: "var(--status-new)",
  ok: "var(--status-ok)",
  neutral: "var(--fg-2)",
  plain: "var(--fg-2)",
  muted: "var(--muted-foreground)",
};

/** Статус агента Wazuh. */
export const AGENT_STATUS_TONE: Record<string, Tone> = { active: "ok", disconnected: "err", never_connected: "muted", pending: "warn" };

/** Уровень правила Wazuh (число) → тон; пороги — в lib/shared/severity. */
export const ruleLevelTone = (level: number): Tone => severityTone(SEVERITY.alerts, level);
