// Вывод внешнего агента по инциденту: документ, который он отправляет через argus-mcp
// (submit_verdict) или POST /api/incidents/{id}/triage. Это мнение, а не действие:
// статус инцидента он не меняет. Текст пишет модель, прочитавшая журналы, куда пишет и
// атакующий, поэтому он показывается только как обычный текст.
import { tr } from "../i18n";
import { VERDICT_DISPOSITION, share, type Share } from "./blind-metrics";

export const AGENT_VERDICTS = {
  true_positive: tr("Угроза"),
  benign_true_positive: tr("Разрешённая активность"),
  false_positive: tr("Ложное срабатывание"),
  undetermined: tr("Данных не хватило"),
} as const;
export type AgentVerdict = keyof typeof AGENT_VERDICTS;

export const AGENT_CONFIDENCE = { high: 0.9, medium: 0.6, low: 0.3 } as const;
export type AgentConfidence = keyof typeof AGENT_CONFIDENCE;

export const TRIAGE_MODES = ["live", "trial"] as const;
export type TriageMode = (typeof TRIAGE_MODES)[number];

export const AGENT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
/** С запасом на вывод, где все поля заполнены до предела кириллицей. */
export const VERDICT_MAX_BYTES = 128 * 1024;
const LIMITS = { summary: 2000, checks: 20, check: 300, finding: 1000, missing: 10, missingItem: 300 };

export type AgentCheck = { check: string; finding: string };
export type AgentVerdictDoc = {
  agent: string;
  mode: TriageMode;
  instruction_version: string;
  verdict: AgentVerdict;
  confidence: AgentConfidence;
  summary: string;
  checks: AgentCheck[];
  missing: string[];
};

// Управляющие символы и смена направления письма: ими текст в карточке можно выдать за
// другой. Показываем их кодом — [U+202E], как argus-mcp, — а не отказываем: символ мог
// прийти с именем из журнала, в профиле triage модель его не видит и исправить не может.
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
const visible = (s: string): string =>
  s.toWellFormed().replaceAll("\r\n", "\n").replace(UNSAFE, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);

/** Разбор тела запроса: документ либо список ошибок «поле: что не так». */
export function parseAgentVerdict(body: unknown): { doc: AgentVerdictDoc; problems?: undefined } | { doc?: undefined; problems: string[] } {
  if (body === null || typeof body !== "object" || Array.isArray(body)) return { problems: [tr("ожидается объект JSON")] };
  const b = body as Record<string, unknown>;
  const problems: string[] = [];
  const known = ["agent", "mode", "instruction_version", "verdict", "confidence", "summary", "checks", "missing"];
  for (const k of Object.keys(b)) if (!known.includes(k)) problems.push(tr("{0}: неизвестное поле", k.slice(0, 64)));
  const text = (path: string, v: unknown, max: number): string => {
    const s = typeof v === "string" ? v.trim() : "";
    if (!s) problems.push(tr("{0}: нужен непустой текст", path));
    else if (s.length > max) problems.push(tr("{0}: не больше {1} символов", path, max));
    return visible(s); // предел — по присланному тексту: код символа длиннее самого символа
  };
  const oneOf = <T extends string>(path: string, v: unknown, allowed: readonly T[]): T => {
    if (!allowed.includes(v as T)) problems.push(tr("{0}: одно из {1}", path, allowed.join(", ")));
    return v as T;
  };
  const list = (path: string, v: unknown, max: number, required: boolean): unknown[] => {
    if (v === undefined && !required) return [];
    if (!Array.isArray(v) || v.length > max || (required && v.length === 0)) {
      problems.push(required ? tr("{0}: нужен список от 1 до {1} пунктов", path, max) : tr("{0}: нужен список не длиннее {1}", path, max));
      return [];
    }
    return v;
  };

  const agent = b.agent === undefined ? "agent" : b.agent;
  const agentOk = typeof agent === "string" && AGENT_NAME_RE.test(agent);
  if (!agentOk) problems.push(tr("agent: латиница, цифры, . _ - (до 64)"));
  const version = b.instruction_version ?? "";
  const versionOk = typeof version === "string" && /^([0-9a-f]{12})?$/.test(version);
  if (!versionOk) problems.push(tr("instruction_version: значение из get_instruction"));
  const doc: AgentVerdictDoc = {
    agent: agentOk ? agent : "",
    mode: oneOf("mode", b.mode ?? "live", TRIAGE_MODES),
    instruction_version: versionOk ? version : "",
    verdict: oneOf("verdict", b.verdict, Object.keys(AGENT_VERDICTS) as AgentVerdict[]),
    confidence: oneOf("confidence", b.confidence, Object.keys(AGENT_CONFIDENCE) as AgentConfidence[]),
    summary: text("summary", b.summary, LIMITS.summary),
    // Вывод без проверок — догадка: хотя бы одна проверка обязательна.
    checks: list("checks", b.checks, LIMITS.checks, true).map((c, i) => {
      const o = (c && typeof c === "object" ? c : {}) as Record<string, unknown>;
      return { check: text(`checks[${i}].check`, o.check, LIMITS.check), finding: text(`checks[${i}].finding`, o.finding, LIMITS.finding) };
    }),
    missing: list("missing", b.missing, LIMITS.missing, false).map((m, i) => text(`missing[${i}]`, m, LIMITS.missingItem)),
  };
  return problems.length ? { problems } : { doc };
}

/** Документ из базы: старые строки (argus-triage/v3) другой формы — без проверок. */
export function storedVerdictDoc(json: string): Pick<AgentVerdictDoc, "summary" | "checks" | "missing"> {
  let v: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(json);
    if (parsed && typeof parsed === "object") v = parsed as Record<string, unknown>;
  } catch { /* старая или повреждённая строка: показываем без подробностей */ }
  const checks = Array.isArray(v.checks) ? v.checks : [];
  return {
    summary: typeof v.summary === "string" ? v.summary : "",
    checks: checks.filter((c): c is AgentCheck => !!c && typeof c === "object" && typeof (c as AgentCheck).check === "string" && typeof (c as AgentCheck).finding === "string"),
    missing: (Array.isArray(v.missing) ? v.missing : []).filter((m): m is string => typeof m === "string"),
  };
}

/* ===== Прогон инструкции на прошлых инцидентах ===== */

/** Один инцидент прогона: вывод агента и ответ человека. */
export type TrialRow = {
  incident_id: string; rule_id: string; rule_title: string; instruction_version: string; agent: string;
  verdict: string; summary: string; disposition: string;
};

export type TrialMistake = { incident_id: string; agent: string; human: string; summary: string };
export type TrialReport = {
  rule_id: string; rule_title: string; instruction_version: string; agent: string;
  /** Разобрано инцидентов. */
  total: number;
  /** Совпало с человеком, из решённых агентом. */
  agreement: Share;
  /** Человек признал угрозой, агент — нет: главное число, при автозакрытии это пропущенная атака. */
  missed: number;
  /** Угроз по ответу человека, включая те, по которым агент не решил. */
  threats: number;
  /** Угрозы, по которым агент ответил «данных не хватило»: не пропущены, но и не найдены. */
  undecided_threats: number;
  /** Агент поднял тревогу, человек угрозы не нашёл. */
  false_alarms: number;
  undetermined: number;
  mistakes: TrialMistake[];
};

/** Сводка по правилу, версии инструкции и агенту. Ошибки — пропущенные угрозы первыми. */
export function assembleTrial(rows: TrialRow[]): TrialReport[] {
  const groups = new Map<string, TrialRow[]>();
  for (const r of rows) {
    const k = JSON.stringify([r.rule_id, r.instruction_version, r.agent]);
    const group = groups.get(k);
    if (group) group.push(r);
    else groups.set(k, [r]);
  }
  const map: Record<string, string> = VERDICT_DISPOSITION;
  const out = [...groups.values()].map((list): TrialReport => {
    const decided = list.filter((r) => Object.hasOwn(map, r.verdict));
    const wrong = decided.filter((r) => map[r.verdict] !== r.disposition);
    const missed = wrong.filter((r) => r.disposition === "malicious");
    const threats = list.filter((r) => r.disposition === "malicious");
    const falseAlarms = wrong.filter((r) => map[r.verdict] === "malicious");
    const rest = wrong.filter((r) => r.disposition !== "malicious" && map[r.verdict] !== "malicious");
    return {
      rule_id: list[0].rule_id, rule_title: list.find((r) => r.rule_title)?.rule_title ?? "",
      instruction_version: list[0].instruction_version, agent: list[0].agent,
      total: list.length, agreement: share(decided.length - wrong.length, decided.length),
      missed: missed.length, threats: threats.length,
      undecided_threats: threats.filter((r) => !Object.hasOwn(map, r.verdict)).length,
      false_alarms: falseAlarms.length, undetermined: list.length - decided.length,
      mistakes: [...missed, ...falseAlarms, ...rest].map((r) => ({ incident_id: r.incident_id, agent: r.verdict, human: r.disposition, summary: r.summary })),
    };
  });
  return out.sort((a, b) => b.missed - a.missed || a.rule_id.localeCompare(b.rule_id) || b.total - a.total);
}
