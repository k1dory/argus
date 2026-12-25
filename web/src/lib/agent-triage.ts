import "server-only";
import crypto from "node:crypto";

// Разбор внешним агентом: инструкция правила (из движка), вывод агента
// (agent_verdicts) и прогон инструкции на прошлых инцидентах. Агента запускает
// вебхук движка или человек, данные он читает через argus-mcp; здесь — только запись
// вывода. Статус инцидента отсюда не меняется никогда.
import { tr } from "./i18n";
import { engineRuleList } from "./argus-queries";
import { chCommand, chQuery } from "./clickhouse";
import { AGENT_VERDICT_SESSION_ORDER, VERDICT_DISPOSITION } from "./shared/blind-metrics";
import { chTs } from "./shared/log-query";
import { AGENT_CONFIDENCE, assembleTrial, storedVerdictDoc, type AgentVerdictDoc, type TrialReport, type TrialRow, type TriageMode } from "./shared/agent-verdict";

export type Instruction = { text: string; version: string };

/** Инструкция правила; null — действующей нет, problem — почему, если в файле она была
 *  (движок отбросил слишком длинную). Движок недоступен — ошибка: «нет инструкции» и «не
 *  удалось узнать» агент должен различать. */
export type RuleInstruction = { instruction: Instruction | null; problem: string };

export async function ruleInstruction(ruleId: string, timeoutMs?: number): Promise<RuleInstruction> {
  const { rules, error } = await engineRuleList(timeoutMs);
  if (error) throw new Error(error);
  const r = rules.find((x) => x.ID === ruleId);
  if (r?.Instruction && r.InstructionVersion) return { instruction: { text: r.Instruction, version: r.InstructionVersion }, problem: "" };
  return { instruction: null, problem: r?.InstructionProblem ?? "" };
}

export type StoredVerdict = {
  id: string; agent: string; created_at: string; verdict: string; confidence: number; instruction_version: string;
} & ReturnType<typeof storedVerdictDoc>;

/** Потолок выводов по одному инциденту: зациклившийся агент не заполнит карточку. */
export const MAX_VERDICTS_PER_INCIDENT = 20;

/** Выводы агентов по инциденту, новые первыми (без прогонов). */
export async function agentVerdictsFor(incidentId: string, limit = 5): Promise<StoredVerdict[]> {
  const rows = await chQuery<Record<string, string | number>>(
    `SELECT session_id AS id, argMin(agent, ${AGENT_VERDICT_SESSION_ORDER}) AS agent_name, toString(min(created_at)) AS first_created,
            argMin(verdict, ${AGENT_VERDICT_SESSION_ORDER}) AS final_verdict, argMin(confidence, ${AGENT_VERDICT_SESSION_ORDER}) AS final_confidence,
            argMin(instruction_version, ${AGENT_VERDICT_SESSION_ORDER}) AS final_version, argMin(verdict_json, ${AGENT_VERDICT_SESSION_ORDER}) AS doc
     FROM agent_verdicts WHERE incident_id = {inc:String} AND mode = 'live'
     GROUP BY session_id ORDER BY first_created DESC LIMIT {limit:UInt32}`,
    { inc: incidentId, limit },
  );
  return rows.map((r) => ({
    id: String(r.id), agent: String(r.agent_name), created_at: String(r.first_created), verdict: String(r.final_verdict),
    confidence: Number(r.final_confidence), instruction_version: String(r.final_version), ...storedVerdictDoc(String(r.doc)),
  }));
}

export async function agentVerdictCount(incidentId: string, mode: TriageMode): Promise<number> {
  const [r] = await chQuery<{ n: string | number }>(
    `SELECT uniqExact(session_id) AS n FROM agent_verdicts WHERE incident_id = {inc:String} AND mode = {mode:String}`, { inc: incidentId, mode });
  return Number(r?.n ?? 0);
}

/** id вывода — по содержимому: повтор того же запроса (обрыв связи, второй вебхук) не
 *  создаёт второй записи. В прогоне id не зависит ни от содержимого, ни от имени агента:
 *  имя пишет модель, а токен записи у сервера один, поэтому попытка — одна на инцидент и
 *  версию инструкции. Иначе новым именем можно подобрать хороший результат. */
export function verdictId(incidentId: string, doc: AgentVerdictDoc): string {
  const key = doc.mode === "trial" ? ["trial", incidentId, doc.instruction_version] : ["live", incidentId, JSON.stringify(doc)];
  return crypto.createHash("sha256").update(JSON.stringify(key)).digest("hex").slice(0, 32);
}

export async function verdictExists(incidentId: string, id: string): Promise<boolean> {
  const [r] = await chQuery<{ n: string | number }>(
    `SELECT count() AS n FROM agent_verdicts WHERE incident_id = {inc:String} AND session_id = {id:String}`, { inc: incidentId, id });
  return Number(r?.n ?? 0) > 0;
}

/** Попытки прогона по инциденту и версии инструкции. Обычно одна; прежние записи различались
 *  и по имени агента, поэтому ищем по полям, а не по id. */
export async function trialAttempts(incidentId: string, version: string): Promise<string[]> {
  const rows = await chQuery<{ id: string }>(
    `SELECT DISTINCT session_id AS id FROM agent_verdicts
     WHERE incident_id = {inc:String} AND mode = 'trial' AND instruction_version = {version:String}`, { inc: incidentId, version });
  return rows.map((r) => r.id);
}

/** Записан именно этот документ. Из двух одновременных попыток прогона остаётся первая —
 *  вторая должна получить отказ, а не «записано». */
export async function isStored(incidentId: string, id: string, doc: AgentVerdictDoc): Promise<boolean> {
  const [r] = await chQuery<{ doc: string }>(
    `SELECT argMin(verdict_json, ${AGENT_VERDICT_SESSION_ORDER}) AS doc FROM agent_verdicts
     WHERE incident_id = {inc:String} AND session_id = {id:String} GROUP BY session_id`, { inc: incidentId, id });
  return r?.doc === JSON.stringify(doc);
}

export async function saveAgentVerdict(incidentId: string, ruleId: string, id: string, doc: AgentVerdictDoc): Promise<void> {
  const row = {
    incident_id: incidentId, session_id: id, agent: doc.agent, created_at: chTs(Date.now()), verdict: doc.verdict,
    confidence: AGENT_CONFIDENCE[doc.confidence], human_needed: 1, verdict_json: JSON.stringify(doc), markdown: "",
    mode: doc.mode, rule_id: ruleId, instruction_version: doc.instruction_version,
  };
  // JSONEachRow: String-параметр ClickHouse не принимает переводы строк. Токен — от
  // одновременных повторов (окно дедупликации таблицы — миграция 0027).
  await chCommand(`INSERT INTO agent_verdicts FORMAT JSONEachRow\n${JSON.stringify(row)}`, {},
    { insert_deduplicate: 1, insert_deduplication_token: `agent-verdict:${incidentId}:${id}` });
}

/* ===== Прогон на прошлых инцидентах ===== */

/** Глубина прогона по времени закрытия. */
export const TRIAL_DAYS = 180;

const DISPOSITIONS = Object.values(VERDICT_DISPOSITION).map((d) => `'${d}'`).join(", ");

// Ответ последнего закрытия. Закрыла автоматика — ответа человека нет, даже если он был у
// более раннего закрытия (так же метки читает движок, engine/internal/store/labels.go).
const HUMAN_CLOSED = `
  SELECT e.incident_id AS incident_id,
         argMax(if(e.labeled_by_human AND e.kind = 'status', toString(e.disposition), ''), (e.changed_at, e.revision)) AS human,
         max(e.changed_at) AS closed_at
  FROM incident_state_events AS e
  WHERE e.status IN ('closed', 'false_positive')
  GROUP BY e.incident_id
  HAVING human IN (${DISPOSITIONS})`;

/** Можно ли прогонять инструкцию на инциденте: закрыт человеком с ответом по ИБ. */
export async function humanClosed(incidentId: string): Promise<boolean> {
  const rows = await chQuery(
    `SELECT h.incident_id FROM (${HUMAN_CLOSED}) AS h
     WHERE h.incident_id = {inc:String}
       AND h.incident_id IN (SELECT incident_id FROM incidents_current WHERE incident_id = {inc:String} AND status IN ('closed', 'false_positive'))`,
    { inc: incidentId });
  return rows.length > 0;
}

/** Инциденты правила, не разобранные по текущей версии инструкции, свежие первыми.
 *  LIMIT — после отсева разобранных: очередь доходит до каждого инцидента. */
export async function trialQueue(ruleId: string, version: string, limit: number): Promise<{ total: number; done: number; incidents: string[] }> {
  const labeled = `
    SELECT h.incident_id AS id, h.closed_at AS closed_at, h.incident_id IN (
        SELECT incident_id FROM agent_verdicts
        WHERE mode = 'trial' AND rule_id = {rule:String} AND instruction_version = {version:String}) AS done
    FROM (${HUMAN_CLOSED}) AS h
    WHERE h.closed_at >= parseDateTime64BestEffort({from:String}, 3, 'UTC')
      AND h.incident_id IN (SELECT incident_id FROM incidents_current WHERE rule_id = {rule:String} AND status IN ('closed', 'false_positive'))`;
  const params = { rule: ruleId, version, from: chTs(Date.now() - TRIAL_DAYS * 86_400_000) };
  const [[counts], left] = await Promise.all([
    chQuery<{ total: number | string; judged: number | string }>(`SELECT count() AS total, countIf(done) AS judged FROM (${labeled})`, params),
    chQuery<{ id: string }>(`SELECT id FROM (${labeled}) WHERE NOT done ORDER BY closed_at DESC, id LIMIT {limit:UInt32}`, { ...params, limit }),
  ]);
  return { total: Number(counts?.total ?? 0), done: Number(counts?.judged ?? 0), incidents: left.map((r) => r.id) };
}

export const TRIAL_SQL = `
  SELECT t.incident_id AS incident_id, i.rule_id AS rule_id, i.rule_title AS rule_title, t.version AS instruction_version,
         t.agent_name AS agent, t.answer AS verdict, t.note AS summary, h.human AS disposition
  FROM (
    SELECT incident_id, session_id, argMin(instruction_version, ${AGENT_VERDICT_SESSION_ORDER}) AS version,
           argMin(agent, ${AGENT_VERDICT_SESSION_ORDER}) AS agent_name, argMin(verdict, ${AGENT_VERDICT_SESSION_ORDER}) AS answer,
           argMin(JSONExtractString(verdict_json, 'summary'), ${AGENT_VERDICT_SESSION_ORDER}) AS note, min(created_at) AS at
    FROM agent_verdicts
    WHERE mode = 'trial' AND ({rule:String} = '' OR rule_id = {rule:String})
    GROUP BY incident_id, session_id
  ) AS t
  INNER JOIN (${HUMAN_CLOSED}) AS h ON h.incident_id = t.incident_id
  INNER JOIN (SELECT incident_id, rule_id, rule_title FROM incidents_current WHERE status IN ('closed', 'false_positive')) AS i ON i.incident_id = t.incident_id
  ORDER BY t.at DESC LIMIT 10000`;

/** Сводка прогонов; ruleId пуст — по всем правилам. */
export async function trialReports(ruleId = ""): Promise<TrialReport[]> {
  return assembleTrial(await chQuery<TrialRow>(TRIAL_SQL, { rule: ruleId }));
}

/** Текст ошибки «инструкция изменилась» — один для маршрута и тестов. */
export const instructionChanged = () => tr("инструкция правила изменилась — прочитайте её заново и повторите разбор");
