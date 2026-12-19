// Представление инцидента для списка и карточки: срочность строки, ATT&CK из
// тегов в любом из принятых форматов, срок реакции человеческим языком,
// главное действие по состоянию. Чистые функции, без React и запросов.
import { reactionDeadline } from "./incident-sla";
import { toDate } from "./time";
import { profileIp } from "./ip-profile";

const FINAL = new Set(["closed", "false_positive"]);
/** Конечный статус; регистр не важен — та же нормализация, что у цветов (lib/shared/severity). */
export const isFinalStatus = (status: string): boolean => FINAL.has(status.toLowerCase());

// В правилах с группировкой по http.client_ip «Кто» — клиент, хотя
// actor.name исходных событий может содержать разные логины.
const HTTP_CLIENT_RULES = new Set(["a41c-net-078", "a41c-net-079", "a41c-net-080", "a41c-net-081", "a41c-net-082"]);

export function incidentTargets(inc: { rule_id: string; actor_name: string; node: string }) {
  const http = HTTP_CLIENT_RULES.has(inc.rule_id);
  const actor = http && inc.actor_name === "-" ? "" : inc.actor_name;
  const ip = profileIp(actor);
  // Как httpClientIP в движке, исключаем также неопределённые IPv4 и IPv6.
  const actorIp = http && (ip === "0.0.0.0" || ip === "::") ? null : ip;
  const options = [];
  if (http) {
    if (actorIp) options.push({ field: "src.ip", value: actorIp, label: "IP клиента" });
  } else if (actor) {
    options.push({ field: "actor.name", value: actor, label: "субъект" });
  }
  if (inc.node) options.push({ field: "node", value: inc.node, label: "узел" });
  return { actor, actorIp, http, options };
}

/**
 * Техники ATT&CK из тегов правила. Правила пишут их по-разному: `attack.t1003`,
 * `attack.T1003.001`, просто `T1003` или `t1110` — все дают «T1003». Порядок
 * тегов сохраняется, повторы убираются.
 */
export function incidentTechniques(tags: readonly string[]): string[] {
  const out: string[] = [];
  for (const tag of tags) {
    const m = /^(?:attack\.)?(t\d{4}(?:\.\d{3})?)$/i.exec(tag.trim());
    const id = m?.[1].toUpperCase();
    if (id && !out.includes(id)) out.push(id);
  }
  return out;
}

/** Теги без техник ATT&CK (их показывает своя строка) — чтобы не дублировать. */
export function plainTags(tags: readonly string[]): string[] {
  return tags.filter((t) => !/^(?:attack\.)?t\d{4}(?:\.\d{3})?$/i.test(t.trim()));
}

/** Ссылка на технику в матрице ATT&CK: T1003.001 → /techniques/T1003/001/. */
export const attackHref = (id: string): string => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

/** Длительность «на сколько»: 40 с, 15 мин, 23 ч, 3 дн. */
export function formatSpan(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} с`;
  if (s < 3600) return `${Math.floor(s / 60)} мин`;
  if (s < 86400) return `${Math.floor(s / 3600)} ч`;
  return `${Math.floor(s / 86400)} дн`;
}

/** Склонение: plural(3, ["инцидент", "инцидента", "инцидентов"]) → «инцидента». */
export function plural(n: number, forms: readonly [string, string, string]): string {
  const a = Math.abs(n) % 100;
  const b = a % 10;
  if (a > 10 && a < 20) return forms[2];
  if (b === 1) return forms[0];
  if (b >= 2 && b <= 4) return forms[1];
  return forms[2];
}

type Row = { created_at: string; level: string; status: string; taken?: number };

/**
 * На сколько просрочена первичная реакция; null — не просрочена. Критерий тот же,
 * что OVERDUE_SQL очереди: инцидент ждёт, что его возьмут (new, escalated,
 * waiting_owner), и take ни разу не было (taken строки списка).
 */
export function overdueMs(row: Row, now: Date = new Date()): number | null {
  if (!AWAITING.has(row.status) || row.taken === 1) return null;
  const deadline = reactionDeadline(row.created_at, row.level);
  if (!deadline) return null;
  const late = now.getTime() - deadline.getTime();
  return late > 0 ? late : null;
}

/**
 * Срочность строки очереди — тот же порядок, что ORDER BY списка
 * (lib/argus-queries PRIORITY_ORDER): overdue — реакция просрочена;
 * urgent — открытый критический или высокий; normal — остальное.
 */
export function incidentUrgency(row: Row, now: Date = new Date()): "overdue" | "urgent" | "normal" {
  if (overdueMs(row, now) !== null) return "overdue";
  if (!isFinalStatus(row.status) && (row.level === "critical" || row.level === "high")) return "urgent";
  return "normal";
}

/** Статусы, в которых инцидент ждёт, что его возьмут (take ещё не было). */
const AWAITING = new Set(["new", "escalated", "waiting_owner"]);

export type ReactionView = { text: string; tone: "err" | "warn" | "ok" | "muted" };

/**
 * Строка SLA карточки. Взятие в работу и есть первая реакция: время — по
 * первому take в истории. Если инцидент уже в работе, а записи take нет
 * (старые или импортированные данные), это «нет данных», а не «реакции не было».
 */
export function reactionView(
  inc: { created_at: string; level: string; status: string; owner: string },
  takenAt: string | null,
  now: Date = new Date(),
  fmt: (d: Date | string) => string = (d) => String(d),
): ReactionView | null {
  const deadline = reactionDeadline(inc.created_at, inc.level);
  if (!deadline) return null;
  const due = `Реакция до ${fmt(deadline)}`;
  const taken = takenAt ? toDate(takenAt) : null;
  if (taken) {
    const late = taken.getTime() - deadline.getTime();
    const sla = late > 0 ? `реакция позже срока на ${formatSpan(late)}` : "в срок";
    // Первая реакция уже была, но сейчас инцидент снова ждёт (передан, эскалирован):
    // исторический срок — отдельно, текущее состояние — своими словами.
    if (AWAITING.has(inc.status)) {
      const now_ = inc.status === "waiting_owner" && inc.owner ? `Передан ${inc.owner}, ещё не принят` : inc.status === "escalated" ? "Эскалирован, ждёт, кто возьмёт" : "Ждёт, кто возьмёт";
      return { text: `${now_} · первая реакция ${fmt(taken)} — ${sla}`, tone: late > 0 ? "warn" : "muted" };
    }
    const who = inc.owner ? ` у ${inc.owner}` : "";
    const head = isFinalStatus(inc.status) ? `Взят в работу ${fmt(taken)}` : `В работе${who} с ${fmt(taken)}`;
    return late > 0 ? { text: `${head} — ${sla}`, tone: "warn" } : { text: `${head} — в срок`, tone: "ok" };
  }
  if (inc.status === "new") {
    const late = now.getTime() - deadline.getTime();
    return late > 0
      ? { text: `${due} — просрочено на ${formatSpan(late)}`, tone: "err" }
      : { text: `${due} — осталось ${formatSpan(-late)}`, tone: "warn" };
  }
  if (isFinalStatus(inc.status)) return { text: "Время взятия в работу не записано", tone: "muted" };
  // Эскалация (движок создаёт критические сразу так) и «ждёт владельца» — инцидент
  // ещё никто не взял: это ожидание реакции, а не работа без записи.
  if (AWAITING.has(inc.status)) {
    const late = now.getTime() - deadline.getTime();
    const head = inc.status === "waiting_owner" && inc.owner ? `Ждёт, когда возьмёт ${inc.owner}` : "Ещё никто не взял";
    return late > 0
      ? { text: `${head} · ${due.toLowerCase()} — просрочено на ${formatSpan(late)}`, tone: "err" }
      : { text: `${head} · ${due.toLowerCase()} — осталось ${formatSpan(-late)}`, tone: "warn" };
  }
  // В работе или наблюдении, но take не записан: просрочку утверждать нельзя — сказать честно.
  const state = inc.status === "observing" ? "Под наблюдением" : "В работе";
  const who = inc.owner ? `${state} у ${inc.owner}` : state;
  return { text: `${who} · время взятия не записано, срок реакции был до ${fmt(deadline)}`, tone: "muted" };
}

/** Главное действие карточки по состоянию и роли. */
export type IncidentNextAction = "take" | "finish" | null;

export function nextAction(inc: { status: string; owner: string }, user: string, canEdit: boolean): IncidentNextAction {
  if (!canEdit || isFinalStatus(inc.status)) return null;
  const mine = inc.owner === user;
  if (!inc.owner || (mine && (inc.status === "new" || inc.status === "waiting_owner"))) return "take";
  if (mine) return "finish";
  return null;
}

/** Человеческие подписи переходов истории (kind из incident_state_events). */
export function changeVerb(kind: string, status: string): string {
  if (kind === "take") return "взял в работу";
  if (kind === "assign") return "назначил";
  if (kind === "auto_close") return "закрыто автоматически";
  if (status === "false_positive") return "закрыл как ложное";
  if (status === "closed") return "закрыл";
  if (status === "escalated") return "эскалировал";
  if (status === "observing") return "перевёл в наблюдение";
  if (status === "in_progress") return "вернул в работу";
  return "изменил статус";
}

/** Момент для людей, UTC: «сегодня, 13:09», «вчера, 13:09», «26 ноя, 13:09» (другой год — с годом). */
export function formatWhen(value: string | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(value);
  if (!d) return "—";
  const hm = `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
  const day = Math.floor(d.getTime() / 86_400_000);
  const today = Math.floor(now.getTime() / 86_400_000);
  if (day === today) return `сегодня, ${hm}`;
  if (day === today - 1) return `вчера, ${hm}`;
  const months = ["янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"];
  const year = d.getUTCFullYear() === now.getUTCFullYear() ? "" : ` ${d.getUTCFullYear()}`;
  return `${d.getUTCDate()} ${months[d.getUTCMonth()]}${year}, ${hm}`;
}

/**
 * Подпись режима реагирования в карточке. mode=ips без исполнителей (enabled=false)
 * — движок откажет в блокировке, поэтому это не «автоблокировка включена».
 */
export function respondModeLabel(r: { mode?: string; enabled?: boolean; error?: string } | null | undefined): string {
  if (!r || r.error) return "движок недоступен";
  if (!r.enabled) return "исполнители блокировки не настроены";
  if (r.mode === "ips") return "автоблокировка включена";
  if (r.mode === "simulate") return "имитация: адреса не блокируются";
  return "только наблюдение";
}
