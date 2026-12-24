// Выводы агента на живом ClickHouse: запись и чтение, очередь и сводка прогона,
// прогон не попадает в метрики согласия.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";
import { chTs } from "../src/lib/shared/log-query";
import type { AgentVerdictDoc } from "../src/lib/shared/agent-verdict";

serializeLiveFile({ before, after });
/* eslint-disable @typescript-eslint/no-require-imports -- модуль читает env при загрузке */
const lib = () => require("../src/lib/agent-triage") as typeof import("../src/lib/agent-triage");
const metrics = () => require("../src/lib/blind-metrics") as typeof import("../src/lib/blind-metrics");
/* eslint-enable @typescript-eslint/no-require-imports */

const V = "0123456789ab";
const doc = (over: Partial<AgentVerdictDoc> = {}): AgentVerdictDoc => ({
  agent: "bot", mode: "trial", instruction_version: V, verdict: "false_positive", confidence: "high",
  summary: "строка 1\nстрока 2 'кавычки' \\ {x}", checks: [{ check: "c", finding: "f" }], missing: [], ...over,
});

test("прогон и живой разбор на ClickHouse", { skip }, async () => {
  await applyAllMigrations();
  const run = randomBytes(4).toString("hex"), rule = `trial-${run}`;
  let seq = 500_000_000 + Number.parseInt(run.slice(0, 6), 16);
  const add = async (status: string, disposition: string, human = true): Promise<string> => {
    const id = `INC-${++seq}`, at = chTs(Date.now() - 3_600_000);
    await ch().chCommand(`INSERT INTO incidents (incident_id, created_at, updated_at, rule_id, rule_title, level, tags, status, first_ts, last_ts)
      SELECT {id:String}, parseDateTime64BestEffort({at:String}, 3, 'UTC'), parseDateTime64BestEffort({at:String}, 3, 'UTC'), {rule:String}, 'Trial fixture', 'high', [], 'new',
             parseDateTime64BestEffort({at:String}, 3, 'UTC'), parseDateTime64BestEffort({at:String}, 3, 'UTC')`, { id, rule, at });
    if (status) await ch().chCommand(`INSERT INTO incident_state_events (event_id, incident_id, revision, changed_at, actor, kind, status, owner, reason, disposition, labeled_by_human)
      SELECT {e:String}, {id:String}, 1, parseDateTime64BestEffort({at:String}, 3, 'UTC'), 'anna', {kind:String}, {status:String}, 'anna', '', {d:String}, {human:Bool}`,
    { e: randomUUID(), id, at, kind: human ? "status" : "auto_close", status, d: disposition, human: String(human) });
    return id;
  };
  const threat = await add("closed", "malicious"), noise = await add("false_positive", "false_positive");
  const open = await add("", ""), auto = await add("closed", "", false);
  // Человек закрыл, потом закрыла автоматика: прежний ответ больше не действует.
  const stale = await add("closed", "malicious");
  await ch().chCommand(`INSERT INTO incident_state_events (event_id, incident_id, revision, changed_at, actor, kind, status, owner, reason, disposition, labeled_by_human)
    SELECT {e:String}, {id:String}, 2, now64(3), 'argus', 'auto_close', 'closed', '', '', '', false`, { e: randomUUID(), id: stale });
  const t = lib();

  assert.deepEqual([await t.humanClosed(threat), await t.humanClosed(open), await t.humanClosed(auto), await t.humanClosed(stale)], [true, false, false, false]);
  let q = await t.trialQueue(rule, V, 50);
  assert.deepEqual([q.total, q.done, q.incidents.sort()], [2, 0, [threat, noise].sort()], "открытый и закрытый автоматикой не входят");

  const save = async (id: string, d: AgentVerdictDoc) => t.saveAgentVerdict(id, rule, t.verdictId(id, d), d);
  await save(threat, doc());
  await save(threat, doc({ verdict: "true_positive" })); // гонка двух попыток: остаётся первая
  assert.deepEqual([await t.isStored(threat, t.verdictId(threat, doc()), doc()), await t.isStored(threat, t.verdictId(threat, doc()), doc({ verdict: "true_positive" }))], [true, false]);
  await save(noise, doc());
  q = await t.trialQueue(rule, V, 50);
  assert.deepEqual([q.total, q.done, q.incidents], [2, 2, []]);
  assert.equal((await t.trialQueue(rule, "ffffffffffff", 1)).incidents.length, 1, "новая версия инструкции — очередь заново, limit действует");

  const [r] = await t.trialReports(rule);
  assert.deepEqual([r.total, r.missed, r.threats, r.agreement.k, r.agreement.n, r.agent, r.instruction_version, r.rule_title], [2, 1, 1, 1, 2, "bot", V, "Trial fixture"]);
  assert.deepEqual([r.mistakes[0].incident_id, r.mistakes[0].summary], [threat, doc().summary]);
  assert.ok((await t.trialReports()).some((x) => x.rule_id === rule));

  const m = (await metrics().agreementMetrics("30d")).rules.find((x) => x.rule_id === rule);
  assert.ok(m);
  assert.equal(m.blind.agreement.n + m.sighted.agreement.n, 0, "прогон не считается согласием живого разбора");
  assert.deepEqual(await t.agentVerdictsFor(threat), [], "прогон не показывается в карточке");

  const live = doc({ mode: "live", verdict: "undetermined", confidence: "low", missing: ["журнал узла"] });
  await save(open, live);
  await save(open, live);
  assert.equal(await t.agentVerdictCount(open, "live"), 1);
  const [v] = await t.agentVerdictsFor(open);
  assert.deepEqual([v.agent, v.verdict, v.summary, v.checks, v.missing, v.instruction_version], ["bot", "undetermined", live.summary, live.checks, live.missing, V]);
  assert.ok(Math.abs(v.confidence - 0.3) < 1e-6);
  assert.equal(await t.verdictExists(open, v.id), true);
});

/** Закрытые человеком инциденты правила, n штук; at — время закрытия первого, дальше на секунду раньше. */
async function closedByHuman(rule: string, first: number, n: number): Promise<void> {
  const params = { rule, first, n, at: chTs(Date.now() - 3_600_000) };
  const at = "parseDateTime64BestEffort({at:String}, 3, 'UTC') - toIntervalSecond(number)";
  await ch().chCommand(`INSERT INTO incidents (incident_id, created_at, updated_at, rule_id, rule_title, level, tags, status, first_ts, last_ts)
    SELECT concat('INC-', toString({first:UInt64} + number)), ${at}, ${at}, {rule:String}, 'Trial fixture', 'high', [], 'new', ${at}, ${at} FROM numbers({n:UInt64})`, params);
  await ch().chCommand(`INSERT INTO incident_state_events (event_id, incident_id, revision, changed_at, actor, kind, status, owner, reason, disposition, labeled_by_human)
    SELECT toString(generateUUIDv4()), concat('INC-', toString({first:UInt64} + number)), 1, ${at}, 'anna', 'status', 'closed', 'anna', '', 'malicious', true FROM numbers({n:UInt64})`, params);
}

test("очередь прогона доходит до инцидентов за первыми 5000", { skip }, async () => {
  await applyAllMigrations();
  const rule = `trial-deep-${randomBytes(4).toString("hex")}`, first = 600_000_000 + randomBytes(3).readUIntBE(0, 3), n = 5003;
  await closedByHuman(rule, first, n);
  // Разобраны все, кроме трёх самых старых.
  await ch().chCommand(`INSERT INTO agent_verdicts (incident_id, session_id, agent, created_at, verdict, confidence, human_needed, verdict_json, markdown, mode, rule_id, instruction_version)
    SELECT concat('INC-', toString({first:UInt64} + number)), concat('deep-', {rule:String}, toString(number)), 'bot', now64(3), 'false_positive', 0.9, 1, '{}', '', 'trial', {rule:String}, {v:String} FROM numbers({n:UInt64})`,
  { rule, first, n: n - 3, v: V });
  const oldest = [n - 3, n - 2, n - 1].map((i) => `INC-${first + i}`);
  assert.deepEqual(await lib().trialQueue(rule, V, 2), { total: n, done: n - 3, incidents: oldest.slice(0, 2) }, "свежие первыми, не больше limit");
  assert.deepEqual((await lib().trialQueue(rule, V, 200)).incidents, oldest);
});

test("запись через маршрут: одна попытка прогона под любым именем, лимит 20 при одновременных запросах", { skip }, async () => {
  await applyAllMigrations();
  const rule = `trial-post-${randomBytes(4).toString("hex")}`, first = 700_000_000 + randomBytes(3).readUIntBE(0, 3);
  const engine = createServer((_, res) => res.end(JSON.stringify([{ ID: rule, Instruction: "Проверь вход", InstructionVersion: V }])));
  await new Promise<void>((r) => engine.listen(0, "127.0.0.1", r));
  process.env.ENGINE_URL = `http://127.0.0.1:${(engine.address() as AddressInfo).port}`;
  process.env.ARGUS_AGENT_TOKEN = "agent-" + "b".repeat(40);
  /* eslint-disable-next-line @typescript-eslint/no-require-imports -- маршрут читает env */
  const { POST } = require("../src/app/api/incidents/[id]/triage/route") as { POST: (r: Request, c: { params: Promise<{ id: string }> }) => Promise<Response> };
  const post = async (id: string, d: AgentVerdictDoc) => {
    const res = await POST(new Request("http://x/", { method: "POST", headers: { authorization: `Bearer ${process.env.ARGUS_AGENT_TOKEN}` }, body: JSON.stringify(d) }), { params: Promise.resolve({ id }) });
    return { status: res.status, ...await res.json() as { id?: string; error?: string } };
  };
  try {
    await closedByHuman(rule, first, 2);
    const id = `INC-${first}`, old = `INC-${first + 1}`;
    const tries = await Promise.all(["a", "b", "c", "d"].map((agent) => post(id, doc({ agent }))));
    assert.deepEqual(tries.map((r) => r.status).sort(), [201, 409, 409, 409], "новое имя — не новая попытка");
    const won = tries.findIndex((r) => r.status === 201);
    assert.deepEqual(await post(id, doc({ agent: "abcd"[won] })), { status: 201, id: tries[won].id, incident_id: id, mode: "trial" }, "повтор того же документа — тот же id");
    assert.equal(await lib().agentVerdictCount(id, "trial"), 1);

    // Запись прежней версии: id зависел от имени агента.
    await lib().saveAgentVerdict(old, rule, "legacy-id", doc());
    assert.equal((await post(old, doc())).id, "legacy-id");
    assert.equal((await post(old, doc({ agent: "other" }))).error, "already_tried");

    const open = `INC-${first + 2}`;
    await ch().chCommand(`INSERT INTO incidents (incident_id, created_at, updated_at, rule_id, rule_title, level, tags, status, first_ts, last_ts)
      SELECT {id:String}, now64(3), now64(3), {rule:String}, 'Trial fixture', 'high', [], 'new', now64(3), now64(3)`, { id: open, rule });
    const live = (i: number) => doc({ mode: "live", summary: `вывод ${i}` });
    for (let i = 0; i < 19; i++) await lib().saveAgentVerdict(open, rule, lib().verdictId(open, live(i)), live(i));
    const last = await Promise.all([20, 21, 22, 23].map((i) => post(open, live(i))));
    assert.deepEqual(last.map((r) => r.error ?? "ok").sort(), ["ok", "too_many_verdicts", "too_many_verdicts", "too_many_verdicts"]);
    assert.equal(await lib().agentVerdictCount(open, "live"), 20);
  } finally { engine.close(); }
});
