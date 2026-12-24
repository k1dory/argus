// Вывод внешнего агента: кто может писать, что принимается и что статус инцидента не
// меняется. Маршрут настоящий, подменены журнал, движок и транспорт ClickHouse.
import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { installNextMocks, loadAuth } from "./_next-mock";
import { assertOpenAPIResponse } from "./_openapi-response";
import { assembleTrial, parseAgentVerdict, storedVerdictDoc, type TrialRow } from "../src/lib/shared/agent-verdict";

const API = "read-" + "a".repeat(40), AGENT = "agent-" + "b".repeat(40), V = "0123456789ab";
const mocks = installNextMocks();
const auth = loadAuth();
/* eslint-disable @typescript-eslint/no-require-imports -- маршруты после подмен */
type Ctx = { params: Promise<{ id: string }> };
const triage = require("../src/app/api/incidents/[id]/triage/route") as { GET: (r: Request, c: Ctx) => Promise<Response>; POST: (r: Request, c: Ctx) => Promise<Response> };
const trial = require("../src/app/api/incidents/trial/route") as { GET: (r: Request) => Promise<Response> };
/* eslint-enable @typescript-eslint/no-require-imports */

const good = (over: Record<string, unknown> = {}) => ({
  agent: "claude", instruction_version: V, verdict: "false_positive", confidence: "high", summary: "Свой мониторинг",
  checks: [{ check: "успешный вход", finding: "не было" }], ...over,
});
let sql: string[] = [];
let answer: (q: string) => Record<string, unknown>[] = () => [];
const post = (body: unknown, token = AGENT, id = "INC-7") => triage.POST(new Request(`http://x/api/incidents/${id}/triage`, {
  method: "POST", headers: token ? { authorization: `Bearer ${token}` } : {}, body: typeof body === "string" ? body : JSON.stringify(body),
}), { params: Promise.resolve({ id }) });
const inserts = () => sql.filter((s) => s.startsWith("INSERT"));

beforeEach(() => {
  process.env.ARGUS_API_TOKEN = API;
  process.env.ARGUS_AGENT_TOKEN = AGENT;
  sql = [];
  answer = () => [];
  mocks.audit.length = 0;
  mocks.jar.clear();
  mocks.queries.incidentGet = async (id) => ({ incident_id: id, rule_id: "r-1", rule_title: "Правило", status: "new" });
  mocks.queries.engineRules = async () => ({ rules: [{ ID: "r-1", Instruction: "Проверь вход", InstructionVersion: V }], health: null, error: null });
  globalThis.fetch = (async (_: unknown, init?: RequestInit) => {
    const q = String(init?.body ?? "");
    sql.push(q);
    return new Response(answer(q).map((r) => JSON.stringify(r)).join("\n") + "\n");
  }) as typeof fetch;
  console.error = () => undefined;
});

test("запись: только ARGUS_AGENT_TOKEN; токен чтения и сессия администратора не подходят", async () => {
  await auth.createSession("sso:boss", "admin", true);
  assert.equal((await post(good(), "")).status, 401);
  assert.equal((await post(good(), API)).status, 401);
  for (const bad of ["", "short", API]) {
    process.env.ARGUS_AGENT_TOKEN = bad;
    assert.equal((await post(good(), bad || AGENT)).status, 403, `ARGUS_AGENT_TOKEN=${bad}`);
  }
  assert.deepEqual([inserts(), mocks.audit], [[], []]);
});

test("токен агента не открывает чтение", async () => {
  const res = await triage.GET(new Request("http://x/", { headers: { authorization: `Bearer ${AGENT}` } }), { params: Promise.resolve({ id: "INC-7" }) });
  assert.equal(res.status, 401);
});

test("вывод записан: одна вставка в agent_verdicts, журнал раньше записи, других изменений нет", async () => {
  const res = await post(good());
  assert.equal(res.status, 201);
  assert.equal(inserts().length, 1);
  assert.match(inserts()[0], /^INSERT INTO agent_verdicts /);
  const row = JSON.parse(inserts()[0].split("\n")[1]) as Record<string, unknown>;
  assert.deepEqual([row.incident_id, row.mode, row.rule_id, row.instruction_version, row.agent, row.verdict], ["INC-7", "live", "r-1", V, "claude", "false_positive"]);
  assert.deepEqual(mocks.audit.map((a) => [a.user, a.action, a.target]), [["agent:claude", "triage.verdict", "INC-7"]]);
});

test("повтор того же вывода — тот же id без второй записи", async () => {
  const { id } = await (await post(good())).json() as { id: string };
  sql = [];
  answer = (q) => (q.includes("session_id = {id:String}") ? [{ n: 1 }] : []);
  const again = await post(good());
  assert.equal(again.status, 201);
  assert.equal((await again.json() as { id: string }).id, id);
  assert.equal(inserts().length, 0);
});

test("отказы: закрытый инцидент, сменившаяся инструкция, прогон без ответа человека, недоступный движок", async () => {
  const code = async (r: Response) => [r.status, (await r.json() as { error: string }).error];
  assert.deepEqual(await code(await post(good({ instruction_version: "ffffffffffff" }))), [409, "instruction_changed"]);
  assert.deepEqual(await code(await post(good({ instruction_version: "" }))), [409, "instruction_changed"]);
  assert.deepEqual(await code(await post(good({ mode: "trial" }))), [409, "not_labeled"]);
  mocks.queries.incidentGet = async (id) => ({ incident_id: id, rule_id: "r-1", status: "closed" });
  assert.deepEqual(await code(await post(good())), [409, "incident_closed"]);
  assert.deepEqual(await code(await post(good({ mode: "trial" }))), [409, "not_labeled"], "закрыт автоматикой, не человеком");
  mocks.queries.incidentGet = async () => null;
  assert.deepEqual(await code(await post(good())), [404, "not_found"]);
  mocks.queries.incidentGet = async (id) => ({ incident_id: id, rule_id: "r-1", status: "new" });
  mocks.queries.engineRules = async () => ({ rules: [], health: null, error: "движок недоступен" });
  assert.deepEqual(await code(await post(good())), [503, "unavailable"], "«инструкции нет» и «не узнали» — разное");
  assert.equal(inserts().length, 0);
});

test("прогон: вторая попытка с другим ответом отклоняется", async () => {
  mocks.queries.incidentGet = async (id) => ({ incident_id: id, rule_id: "r-1", status: "closed" });
  const stored = JSON.stringify(parseAgentVerdict(good({ mode: "trial" })).doc);
  answer = (q) => (q.includes("labeled_by_human") ? [{ incident_id: "INC-7" }] : q.includes("AS doc") ? [{ doc: stored }] : []);
  assert.equal((await post(good({ mode: "trial" }))).status, 201);
  assert.equal((await post(good({ mode: "trial", verdict: "true_positive" }))).status, 409, "одновременная попытка проиграла: записан чужой документ");
  assert.equal(mocks.audit.at(-1)?.action, "triage.verdict.trial");
  answer = (q) => (q.includes("session_id = {id:String}") ? [{ n: 1 }] : [{ incident_id: "INC-7" }]);
  const res = await post(good({ mode: "trial", verdict: "true_positive" }));
  assert.deepEqual([res.status, (await res.json() as { error: string }).error], [409, "already_tried"]);
});

test("журнал недоступен — вывода нет", async () => {
  const audit = mocks.queries.audit;
  mocks.queries.audit = async () => { throw new Error("журнал действий недоступен"); };
  try {
    assert.equal((await post(good())).status, 503);
    assert.equal(inserts().length, 0);
  } finally { mocks.queries.audit = audit; }
});

test("форма вывода: обязательные проверки, перечисления, лимиты, управляющие символы, размер", async () => {
  const problems = (over: Record<string, unknown>) => (parseAgentVerdict(good(over)).problems ?? []).join("|");
  assert.equal(problems({}), "");
  assert.match(problems({ checks: [] }), /checks/);
  assert.match(problems({ checks: [{ check: "x" }] }), /checks\[0\]\.finding/);
  assert.match(problems({ verdict: "close_it" }), /verdict/);
  assert.match(problems({ verdict: "toString" }), /verdict/);
  assert.match(problems({ status: "closed" }), /status/);
  assert.match(problems({ summary: "ok\u202egnp" }), /summary/);
  assert.match(problems({ summary: "x".repeat(2001) }), /summary/);
  assert.match(problems({ agent: "a b" }), /agent/);
  for (const v of [null, [], "x"]) assert.ok(parseAgentVerdict(v).problems);
  assert.equal((await post("{")).status, 400);
  assert.equal((await post(good({ summary: "я".repeat(70_000) }))).status, 413);
  assert.equal((await post(good({ summary: "" }))).status, 422);
});

test("все поля на пределе кириллицей помещаются в лимит запроса", async () => {
  const res = await post(good({ summary: "я".repeat(2000), checks: Array.from({ length: 20 }, () => ({ check: "я".repeat(300), finding: "я".repeat(1000) })), missing: Array(10).fill("я".repeat(300)) }));
  assert.equal(res.status, 201);
});

test("GET: инструкция и её отсутствие — по схеме OpenAPI", async () => {
  const get = () => triage.GET(new Request("http://x/", { headers: { authorization: `Bearer ${API}` } }), { params: Promise.resolve({ id: "INC-7" }) });
  let body = await assertOpenAPIResponse("/api/incidents/{id}/triage", await get());
  assert.deepEqual(body.instruction, { text: "Проверь вход", version: V });
  mocks.queries.engineRules = async () => ({ rules: [{ ID: "r-1", Instruction: "", InstructionVersion: "" }], health: null, error: null });
  body = await assertOpenAPIResponse("/api/incidents/{id}/triage", await get());
  assert.equal(body.instruction, null);
});

test("очередь прогона: только номера, схема OpenAPI, наблюдателю — 403", async () => {
  answer = (q) => (q.includes("AS done") ? [{ id: "INC-9", done: 0 }, { id: "INC-8", done: 1 }]
    : q.includes("mode = 'trial'") ? [{ incident_id: "INC-8", rule_id: "r-1", rule_title: "Правило", instruction_version: V, agent: "agent", verdict: "false_positive", summary: "s", disposition: "malicious" }] : []);
  const get = (q: string, headers: Record<string, string>) => trial.GET(new Request(`http://x/api/incidents/trial${q}`, { headers }));
  const bearer = { authorization: `Bearer ${API}` };
  const body = await assertOpenAPIResponse("/api/incidents/trial", await get("?rule=r-1", bearer)) as { queue: unknown; reports: { missed: number }[] };
  assert.deepEqual(body.queue, { total: 2, done: 1, incidents: ["INC-9"] });
  assert.equal(body.reports[0].missed, 1);
  for (const q of ["", "?rule=r-1&limit=0", "?rule=r-1&agent=a%20b"]) assert.equal((await get(q, bearer)).status, 400, q);
  await auth.createSession("sso:trial-viewer", "viewer", true);
  assert.equal((await get("?rule=r-1", {})).status, 403);
});

test("сводка: пропущенная угроза, лишняя тревога, «не решил» не входит в совпадение", () => {
  const row = (n: number, verdict: string, disposition: string, over: Partial<TrialRow> = {}): TrialRow =>
    ({ incident_id: `INC-${n}`, rule_id: "r", rule_title: "R", instruction_version: V, agent: "a", verdict, summary: "", disposition, ...over });
  const [r, other] = assembleTrial([
    row(1, "true_positive", "malicious"), row(2, "benign_true_positive", "false_positive"), row(3, "true_positive", "benign_authorized"),
    row(4, "false_positive", "malicious"), row(5, "undetermined", "malicious"), row(6, "false_positive", "false_positive"),
    row(7, "false_positive", "false_positive", { instruction_version: "ffffffffffff" }),
  ]);
  assert.deepEqual([r.total, r.agreement.k, r.agreement.n, r.missed, r.threats, r.undecided_threats, r.false_alarms, r.undetermined], [6, 2, 5, 1, 3, 1, 1, 1]);
  assert.deepEqual(r.mistakes.map((m) => m.incident_id), ["INC-4", "INC-3", "INC-2"], "пропущенная угроза первой");
  assert.deepEqual([other.total, other.missed], [1, 0], "версии инструкции не смешиваются");
});

test("старый или повреждённый документ читается без ошибки", () => {
  assert.deepEqual(storedVerdictDoc("{"), { summary: "", checks: [], missing: [] });
  assert.deepEqual(storedVerdictDoc('{"summary":1,"checks":[{"check":1}],"missing":[2]}'), { summary: "", checks: [], missing: [] });
});
