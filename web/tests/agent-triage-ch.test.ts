// Выводы агента на живом ClickHouse: запись и чтение, очередь и сводка прогона,
// прогон не попадает в метрики согласия.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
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
  let q = await t.trialQueue(rule, V, "bot", 50);
  assert.deepEqual([q.total, q.done, q.incidents.sort()], [2, 0, [threat, noise].sort()], "открытый и закрытый автоматикой не входят");

  const save = async (id: string, d: AgentVerdictDoc) => t.saveAgentVerdict(id, rule, t.verdictId(id, d), d);
  await save(threat, doc());
  await save(threat, doc({ verdict: "true_positive" })); // гонка двух попыток: остаётся первая
  assert.deepEqual([await t.isStored(threat, t.verdictId(threat, doc()), doc()), await t.isStored(threat, t.verdictId(threat, doc()), doc({ verdict: "true_positive" }))], [true, false]);
  await save(noise, doc());
  q = await t.trialQueue(rule, V, "bot", 50);
  assert.deepEqual([q.total, q.done, q.incidents], [2, 2, []]);
  assert.equal((await t.trialQueue(rule, "ffffffffffff", "bot", 1)).incidents.length, 1, "новая версия инструкции — очередь заново, limit действует");
  assert.equal((await t.trialQueue(rule, V, "other", 50)).done, 0);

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
