import { tr } from "@/lib/i18n";
import { apiGuard } from "@/lib/auth";
import { agreementApiForbidden } from "@/lib/blind-metrics";
import { ruleInstruction, trialQueue, trialReports } from "@/lib/agent-triage";
import { AGENT_NAME_RE } from "@/lib/shared/agent-verdict";

// GET /api/incidents/trial?rule=&agent=&limit= — прогон инструкции правила на прошлых
// инцидентах: queue — что агенту ещё разобрать (только номера, без ответов людей),
// reports — насколько его выводы совпали с людьми и где он ошибся.
export async function GET(req: Request): Promise<Response> {
  const guard = await apiGuard(req);
  if (guard.response) return guard.response;
  const forbidden = agreementApiForbidden(guard.session);
  if (forbidden) return forbidden;
  const p = new URL(req.url).searchParams;
  const rule = p.get("rule") ?? "", agent = p.get("agent") || "agent", limit = Number(p.get("limit") || 20);
  if (!rule || rule.length > 200) return Response.json({ error: tr("rule — идентификатор правила") }, { status: 400 });
  if (!AGENT_NAME_RE.test(agent)) return Response.json({ error: tr("agent: латиница, цифры, . _ - (до 64)") }, { status: 400 });
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) return Response.json({ error: tr("limit — от 1 до 200") }, { status: 400 });
  try {
    const instruction = await ruleInstruction(rule);
    const [queue, reports] = await Promise.all([
      instruction ? trialQueue(rule, instruction.version, agent, limit) : { total: 0, done: 0, incidents: [] },
      trialReports(rule),
    ]);
    return Response.json({ rule_id: rule, agent, instruction_version: instruction?.version ?? "", queue, reports }, { headers: { "Cache-Control": "no-store" } });
  } catch (err) {
    console.error("api/incidents/trial:", err instanceof Error ? err.message : err);
    return Response.json({ error: tr("хранилище недоступно") }, { status: 503 });
  }
}
