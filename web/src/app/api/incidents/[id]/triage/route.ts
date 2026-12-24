import { tr } from "@/lib/i18n";
import { agentGuard, apiGuard } from "@/lib/auth";
import { audit, incidentGet } from "@/lib/argus-queries";
import { MAX_VERDICTS_PER_INCIDENT, agentVerdictCount, humanClosed, instructionChanged, isStored, ruleInstruction, saveAgentVerdict, verdictExists, verdictId } from "@/lib/agent-triage";
import { VERDICT_MAX_BYTES, parseAgentVerdict } from "@/lib/shared/agent-verdict";

const ID_RE = /^INC-\d{1,9}$/;
const noStore = { "Cache-Control": "no-store" };
const fail = (status: number, error: string, detail: string, extra: Record<string, unknown> = {}) =>
  Response.json({ error, detail, ...extra }, { status, headers: noStore });

// GET /api/incidents/INC-12/triage — инструкция правила этого инцидента для агента.
export async function GET(req: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const guard = await apiGuard(req);
  if (guard.response) return guard.response;
  const { id } = await ctx.params;
  if (!ID_RE.test(id)) return Response.json({ error: tr("некорректный id") }, { status: 400 });
  try {
    const inc = await incidentGet(id);
    if (!inc) return Response.json({ error: tr("не найден") }, { status: 404 });
    const instruction = await ruleInstruction(inc.rule_id);
    return Response.json({ incident_id: id, rule_id: inc.rule_id, rule_title: inc.rule_title, instruction }, { headers: noStore });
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
// Журнал действий — до записи: нет журнала — нет вывода.
export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const denied = agentGuard(req);
  if (denied) return denied;
  const { id } = await ctx.params;
  if (!ID_RE.test(id)) return fail(400, "bad_request", tr("некорректный id"));

  const tooLarge = () => fail(413, "payload_too_large", tr("вывод больше {0} байт", VERDICT_MAX_BYTES));
  if (Number(req.headers.get("content-length") ?? 0) > VERDICT_MAX_BYTES) return tooLarge();
  let body: unknown;
  try {
    const text = await req.text();
    if (Buffer.byteLength(text, "utf8") > VERDICT_MAX_BYTES) return tooLarge();
    body = JSON.parse(text);
  } catch {
    return fail(400, "bad_request", tr("ожидается объект JSON"));
  }
  const { doc, problems } = parseAgentVerdict(body);
  if (!doc) return fail(422, "invalid_verdict", tr("вывод не принят: исправьте поля"), { problems });

  try {
    const inc = await incidentGet(id);
    if (!inc) return fail(404, "not_found", tr("не найден"));
    const vid = verdictId(id, doc);
    const saved = () => Response.json({ id: vid, incident_id: id, mode: doc.mode }, { status: 201, headers: noStore });
    const alreadyTried = () => fail(409, "already_tried", tr("этот агент уже разобрал инцидент по этой версии инструкции"));
    if (await verdictExists(id, vid)) return doc.mode === "trial" ? alreadyTried() : saved();
    const closed = inc.status === "closed" || inc.status === "false_positive";
    if (doc.mode === "live" && closed) return fail(409, "incident_closed", tr("инцидент уже завершён"));
    if (doc.mode === "trial" && !(closed && await humanClosed(id))) {
      return fail(409, "not_labeled", tr("прогон — только по инцидентам, которые закрыл человек с ответом"));
    }
    const version = (await ruleInstruction(inc.rule_id))?.version ?? "";
    if (doc.instruction_version !== version) return fail(409, "instruction_changed", instructionChanged());
    if (doc.mode === "trial" && !version) return fail(409, "no_instruction", tr("у правила нет инструкции — проверять нечего"));
    if (doc.mode === "live" && await agentVerdictCount(id, "live") >= MAX_VERDICTS_PER_INCIDENT) {
      return fail(409, "too_many_verdicts", tr("по инциденту уже {0} выводов", MAX_VERDICTS_PER_INCIDENT));
    }
    // Имя действия начинается с triage.verdict: слепой разбор скрывает такие записи (blind.ts).
    await audit(`agent:${doc.agent}`, doc.mode === "trial" ? "triage.verdict.trial" : "triage.verdict", id,
      tr("вывод {0} ({1}), инструкция {2}", doc.verdict, doc.confidence, version || "—"), { strict: true });
    await saveAgentVerdict(id, inc.rule_id, vid, doc);
    return doc.mode === "trial" && !(await isStored(id, vid, doc)) ? alreadyTried() : saved();
  } catch (err) {
    console.error("api/incidents/triage:", err instanceof Error ? err.message : err);
    return fail(503, "unavailable", tr("вывод не записан: не отвечает хранилище или движок"));
  }
}
