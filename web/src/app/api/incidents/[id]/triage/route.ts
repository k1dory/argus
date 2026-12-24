import { tr } from "@/lib/i18n";
import { agentGuard, apiGuard, renewSessionCookie } from "@/lib/auth";
import { audit, incidentGet } from "@/lib/argus-queries";
import { MAX_VERDICTS_PER_INCIDENT, agentVerdictCount, humanClosed, instructionChanged, isStored, ruleInstruction, saveAgentVerdict, trialAttempts, verdictExists, verdictId } from "@/lib/agent-triage";
import { withKeyLock } from "@/lib/key-lock";
import { readBodyLimited } from "@/lib/request-body";
import { VERDICT_MAX_BYTES, parseAgentVerdict, type AgentVerdictDoc } from "@/lib/shared/agent-verdict";

const ID_RE = /^INC-\d{1,9}$/;
const noStore = { "Cache-Control": "no-store" };
const fail = (status: number, error: string, detail: string, extra: Record<string, unknown> = {}) =>
  Response.json({ error, detail, ...extra }, { status, headers: noStore });

// GET /api/incidents/INC-12/triage — инструкция правила этого инцидента для агента.
// Маршрут идёт мимо proxy (src/proxy.ts), поэтому куку сессии продлевает сам.
export async function GET(req: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const guard = await apiGuard(req);
  if (guard.response) return guard.response;
  await renewSessionCookie();
  const { id } = await ctx.params;
  if (!ID_RE.test(id)) return Response.json({ error: tr("некорректный id") }, { status: 400 });
  try {
    const inc = await incidentGet(id);
    if (!inc) return Response.json({ error: tr("не найден") }, { status: 404 });
    const { instruction, problem } = await ruleInstruction(inc.rule_id);
    return Response.json({ incident_id: id, rule_id: inc.rule_id, rule_title: inc.rule_title, instruction, ...(problem && { instruction_problem: problem }) }, { headers: noStore });
  } catch (err) {
    console.error("api/incidents/triage:", err instanceof Error ? err.message : err);
    return Response.json({ error: tr("инструкция недоступна: не отвечает хранилище или движок") }, { status: 503 });
  }
}

// POST /api/incidents/INC-12/triage — вывод агента. Доступ — только bearer
// ARGUS_AGENT_TOKEN: ни сессия консоли, ни ARGUS_API_TOKEN сюда не пишут, а этот токен
// больше ничего не открывает. Статус инцидента не меняется.
//   live  — инцидент открыт: вывод появляется в карточке;
//   trial — инцидент закрыт человеком: вывод сравнивается с ответом человека.
// Журнал действий — до записи: нет журнала — нет вывода. Запись не подтвердилась — в
// журнале остаётся вторая строка, *.failed.
export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const denied = agentGuard(req);
  if (denied) return denied;
  const { id } = await ctx.params;
  if (!ID_RE.test(id)) return fail(400, "bad_request", tr("некорректный id"));

  let body: unknown;
  try {
    const text = await readBodyLimited(req, VERDICT_MAX_BYTES);
    if (text === null) return fail(413, "payload_too_large", tr("вывод больше {0} байт", VERDICT_MAX_BYTES));
    body = JSON.parse(text);
  } catch {
    return fail(400, "bad_request", tr("ожидается объект JSON"));
  }
  const { doc, problems } = parseAgentVerdict(body);
  if (!doc) return fail(422, "invalid_verdict", tr("вывод не принят: исправьте поля"), { problems });

  try {
    // В ClickHouse нет транзакций: «проверить и записать» неделимо только здесь. Консоль —
    // один процесс (docker-compose.yml, сервис web без реплик), поэтому хватает очереди по
    // инциденту в памяти. Для нескольких процессов web лимит выводов стал бы нестрогим.
    return await withKeyLock(`agent-verdict:${id}`, () => record(id, doc));
  } catch (err) {
    console.error("api/incidents/triage:", err instanceof Error ? err.message : err);
    return fail(503, "unavailable", tr("вывод не записан: не отвечает хранилище или движок"));
  }
}

/** Проверки и запись вывода; вызывается под очередью по инциденту. */
async function record(id: string, doc: AgentVerdictDoc): Promise<Response> {
  const inc = await incidentGet(id);
  if (!inc) return fail(404, "not_found", tr("не найден"));
  const vid = verdictId(id, doc);
  const saved = (stored = vid) => Response.json({ id: stored, incident_id: id, mode: doc.mode }, { status: 201, headers: noStore });
  const alreadyTried = () => fail(409, "already_tried", tr("инцидент уже разобран по этой версии инструкции"));
  if (doc.mode === "trial") {
    // Повтор того же документа (обрыв связи) — успех, другой документ — вторая попытка.
    const attempts = await trialAttempts(id, doc.instruction_version);
    for (const attempt of attempts) if (await isStored(id, attempt, doc)) return saved(attempt);
    if (attempts.length > 0) return alreadyTried();
  } else if (await verdictExists(id, vid)) return saved();
  const closed = inc.status === "closed" || inc.status === "false_positive";
  if (doc.mode === "live" && closed) return fail(409, "incident_closed", tr("инцидент уже завершён"));
  if (doc.mode === "trial" && !(closed && await humanClosed(id))) {
    return fail(409, "not_labeled", tr("прогон — только по инцидентам, которые закрыл человек с ответом"));
  }
  const { instruction, problem } = await ruleInstruction(inc.rule_id);
  const version = instruction?.version ?? "";
  if (doc.instruction_version !== version) return fail(409, "instruction_changed", instructionChanged());
  if (doc.mode === "trial" && !version) {
    return fail(409, "no_instruction", problem ? tr("инструкция правила не применена: {0}", problem) : tr("у правила нет инструкции — проверять нечего"));
  }
  if (doc.mode === "live" && await agentVerdictCount(id, "live") >= MAX_VERDICTS_PER_INCIDENT) {
    return fail(409, "too_many_verdicts", tr("по инциденту уже {0} выводов", MAX_VERDICTS_PER_INCIDENT));
  }
  // Имя действия начинается с triage.verdict: слепой разбор скрывает такие записи (blind.ts).
  const user = `agent:${doc.agent}`, action = doc.mode === "trial" ? "triage.verdict.trial" : "triage.verdict";
  await audit(user, action, id, tr("вывод {0} ({1}), инструкция {2}", doc.verdict, doc.confidence, version || "—"), { strict: true });
  const notSaved = () => audit(user, `${action}.failed`, id, tr("запись вывода не подтверждена"));
  try {
    await saveAgentVerdict(id, inc.rule_id, vid, doc);
    // Второй процесс мог записать другую попытку раньше: действует первая (окно дедупликации).
    if (doc.mode === "live" || await isStored(id, vid, doc)) return saved();
  } catch (err) {
    await notSaved();
    throw err;
  }
  await notSaved();
  return alreadyTried();
}
