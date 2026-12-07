// Страница «Настройки»: вкладки, человеческие подписи журнала действий и
// заголовки строк журнала реагирования. Чистые функции — их проверяют тесты.
import type { Tone } from "@/components/console/tone";

export const SETTINGS_TABS = [
  { key: "account", label: "Учётная запись" },
  { key: "users", label: "Пользователи" },
  { key: "respond", label: "Реагирование" },
  { key: "exceptions", label: "Исключения" },
  { key: "audit", label: "Журнал действий" },
  { key: "system", label: "Система" },
] as const;
export type SettingsTab = (typeof SETTINGS_TABS)[number]["key"];

export function parseSettingsTab(v: unknown): SettingsTab {
  return SETTINGS_TABS.some((t) => t.key === v) ? (v as SettingsTab) : "account";
}

const AUDIT_LABELS: Record<string, string> = {
  "actor.lookup": "искал субъекта",
  "actor.view": "открыл карточку субъекта",
  "dashboard.create": "создал дашборд",
  "dashboard.delete": "удалил дашборд",
  "dashboard.save": "сохранил дашборд",
  "identity.alias": "связал учётные записи",
  "identity.alias.close": "закрыл связь учётных записей",
  "identity.alias.confirm": "подтвердил связь учётных записей",
  "identity.import": "импортировал справочник сотрудников",
  "incident.assign": "назначил инцидент",
  "incident.comment": "прокомментировал инцидент",
  "incident.group": "сгруппировал инциденты",
  "incident.reanalyze": "запросил повторный разбор",
  "incident.status": "сменил статус инцидента",
  "incident.take": "взял инцидент в работу",
  "respond.mode": "сменил режим реагирования",
  "rule.exception": "добавил исключение из правила",
  "rule.exception.remove": "снял исключение из правила",
  "rule.mute": "заглушил или вернул правило Wazuh",
  "session.login": "вошёл в консоль",
  "session.login.failed": "неудачный вход",
  "session.totp.lock": "вход заблокирован: много неверных кодов 2FA",
  "triage.reopen": "переоткрыл разбор",
  "triage.session": "агент начал сессию разбора",
  "triage.session.revoke": "отозвал сессию агента",
  "triage.verdict": "вердикт агента",
  "triage.verdict_conflict": "вердикт агента расходится с человеком",
  "user.create": "создал пользователя",
  "user.delete": "удалил пользователя",
  "user.password": "сменил пароль",
  "user.password.reset": "сбросил пароль пользователю",
  "user.totp": "настроил 2FA",
  "wazuh.agent.restart": "перезапустил агента Wazuh",
  "wazuh.agent.group.add": "добавил агента Wazuh в группу",
  "wazuh.agent.group.remove": "убрал агента Wazuh из группы",
  "wazuh.group.conf": "изменил конфигурацию группы Wazuh",
  "wazuh.group.create": "создал группу Wazuh",
  "wazuh.group.delete": "удалил группу Wazuh",
  "wazuh.manager.restart": "перезапустил менеджер Wazuh",
  "wazuh.rules.save": "сохранил правила Wazuh",
  "wazuh.rules.validate": "проверил правила Wazuh",
};

/**
 * Действия реагирования пишутся в журнал дважды под одним именем: «запрос · …»
 * до вызова движка и итог после (текст ошибки или результат). Ни запрос, ни
 * итог с ошибкой не доказывают, что операция выполнена, — поэтому подпись
 * называет операцию и стадию, а не «снял/заблокировал»; итог — в «Подробностях».
 */
const RESPOND_OPS: Record<string, string> = {
  "respond.block_ip": "блокировка адреса",
  "respond.unblock_ip": "снятие блокировки адреса",
  "respond.exclude_ip": "исключение адреса из автоблокировки",
  "respond.exclude_revoke": "отзыв исключения из автоблокировки",
};

/**
 * Отказ без суффикса .failed: действия Wazuh (manage-actions) пишут ошибку в
 * подробности — «ошибка: …» в начале или после «группа · ».
 */
const DETAIL_FAILED = /(?:^|·\s*)ошибка:/;

/** Подпись действия журнала; неизвестное — как есть. Отказ — «не удалось: …» и failed. */
export function auditActionLabel(action: string, detail = ""): { label: string; failed: boolean } {
  const op = RESPOND_OPS[action];
  if (op) return /^запрос(?:\s|·|$)/.test(detail.trim()) ? { label: `запрос: ${op}`, failed: false } : { label: `итог: ${op}`, failed: false };
  const suffixFailed = action.endsWith(".failed") && action !== "session.login.failed";
  const base = suffixFailed ? action.slice(0, -".failed".length) : action;
  const failed = suffixFailed || action === "session.login.failed" || DETAIL_FAILED.test(detail.trim());
  if (action === "rule.mute" && (detail === "muted" || detail === "unmuted")) {
    return { label: detail === "muted" ? "заглушил правило Wazuh" : "вернул правило Wazuh в витрины", failed: false };
  }
  // Проверка правил выполнена, но нашла ошибки в XML: это итог проверки, а не сбой действия.
  if (action === "wazuh.rules.validate" && failed) return { label: "проверил правила Wazuh: есть ошибки", failed };
  const label = AUDIT_LABELS[action] ?? AUDIT_LABELS[base];
  if (!label) return { label: action, failed };
  const notDone = suffixFailed || (failed && action !== "session.login.failed");
  return { label: notDone ? `не удалось: ${label}` : label, failed };
}

export type ResponseRowLike = { ip: string; mode: string; executor: string; dry_run: number; ok: number; detail: string };

export type ResponseView = {
  /** Заголовок строки ленты. */
  title: string;
  /** Тон иконки и подсветки. */
  tone: Tone;
  /** Отказ — строка выделяется. */
  flagged: boolean;
  /** Пояснение во второй строке (технический detail без «POST»); пусто, если ушёл в заголовок. */
  note: string;
  kind: "block" | "unblock" | "engine" | "simulate";
};

const HTTP_VERB = /^(GET|POST|PUT|DELETE|PATCH)$/;

/** Строка журнала реагирования человеческим языком: «Заблокирован 203.0.113.7 на ngfw.edge». */
export function responseView(r: ResponseRowLike): ResponseView {
  const ip = r.ip || "адрес";
  const d = r.detail.trim();
  const note = HTTP_VERB.test(d) ? "" : r.detail;
  const simulated = Boolean(r.dry_run) || r.mode === "simulate";
  // Направление операции: снятие — по режиму manual_unblock (в т. ч. записи самого движка)
  // или по исполнителю *.unblock; иначе — блокировка.
  const unblock = r.mode === "manual_unblock" || r.executor.endsWith(".unblock");
  if (r.executor === "argus" || r.executor === "") {
    // Решение самого движка: заголовок коротко, подробности строкой ниже.
    if (unblock) {
      return r.ok
        ? { title: `Снятие блокировки ${ip}`, tone: "neutral", flagged: false, note: d, kind: "unblock" }
        : { title: `Не удалось снять блокировку ${ip}`, tone: "err", flagged: true, note: d, kind: "unblock" };
    }
    if (/^решение оператора: адрес исключён/.test(d)) return { title: `${ip} исключён из автоблокировки`, tone: "neutral", flagged: false, note: d.replace(/^решение оператора: адрес исключён из автоблокировки\s*/, ""), kind: "engine" };
    if (/^решение оператора: исключение .*отозвано/.test(d)) return { title: `Исключение ${ip} из автоблокировки отозвано`, tone: "neutral", flagged: false, note: "", kind: "engine" };
    if (/^ожидание/.test(d)) return { title: r.ip ? `Блокировка ${r.ip} отложена` : "Блокировка отложена", tone: "warn", flagged: false, note: d, kind: "engine" };
    if (/^уже заблокирован/.test(d)) return { title: `${ip} уже заблокирован`, tone: "neutral", flagged: false, note: d.replace(/^уже заблокирован\s*/, ""), kind: "engine" };
    if (!r.ok) return { title: r.ip ? `Не удалось заблокировать ${r.ip}` : "Не удалось заблокировать адрес", tone: "err", flagged: true, note: d, kind: "engine" };
    return { title: r.ip ? `Решение движка по ${r.ip}` : "Решение движка", tone: "neutral", flagged: false, note: d, kind: "engine" };
  }
  if (unblock) {
    const where = r.executor.endsWith(".unblock") ? r.executor.slice(0, -".unblock".length) : r.executor;
    return r.ok
      ? { title: `Разблокирован ${ip} на ${where}`, tone: "ok", flagged: false, note: /^разблокирован/.test(note) ? "" : note, kind: "unblock" }
      : { title: `Не удалось разблокировать ${ip} на ${where}`, tone: "err", flagged: true, note, kind: "unblock" };
  }
  if (simulated) return { title: `Симуляция: заблокировал бы ${ip} на ${r.executor}`, tone: "neutral", flagged: false, note, kind: "simulate" };
  return r.ok
    ? { title: `Заблокирован ${ip} на ${r.executor}`, tone: "ok", flagged: false, note, kind: "block" }
    : { title: `Не удалось заблокировать ${ip} на ${r.executor}`, tone: "err", flagged: true, note, kind: "block" };
}
