// Очередь и обзор консоли: краткие строки инцидентов (без заметки, цепочки,
// обогащения, похожих) и список без count(), когда итог известен из incidentStats.
// API /api/incidents по-прежнему получает полные строки (SELECT *).
import { test } from "node:test";
import assert from "node:assert/strict";
import { incidentBriefs, incidentsList, incidentStats } from "../src/lib/argus-queries";

function capture(t: import("node:test").TestContext, reply: (sql: string) => string): string[] {
  const sent: string[] = [];
  t.mock.method(globalThis, "fetch", async (_url: URL, options: RequestInit) => {
    const sql = String(options.body);
    sent.push(sql);
    return new Response(reply(sql));
  });
  return sent;
}

test("incidentBriefs: только столбцы строки очереди, без note/chain/enrichment/similar/tags", async (t) => {
  const sent = capture(t, (sql) => (sql.includes("count() AS c") ? '{"c":"1"}\n' : '{"incident_id":"INC-1","event_count":"3","pii":"0","taken":"1"}\n'));
  const r = await incidentBriefs({ queue: "open" });
  assert.equal(r.total, 1);
  assert.deepEqual(r.rows[0], { incident_id: "INC-1", event_count: 3, pii: 0, taken: 1 });
  const list = sent.find((s) => s.includes("FROM incidents_current") && !s.includes("count()")) ?? "";
  assert.match(list, /^SELECT incident_id, created_at, updated_at, rule_id, rule_title, level, status, owner, actor_name, node, sources, event_count, first_ts, last_ts, pii, toUInt8\(/);
  for (const col of ["note", "chain", "enrichment", "similar", "tags"]) assert.doesNotMatch(list.split(" FROM ")[0], new RegExp(`\\b${col}\\b`), col);
});

test("incidentBriefs count: false — один запрос, без count() по представлению", async (t) => {
  const sent = capture(t, () => '{"incident_id":"INC-1","event_count":"1","pii":"0"}\n');
  const r = await incidentBriefs({ pageSize: 10 }, { count: false });
  assert.equal(sent.length, 1);
  assert.doesNotMatch(sent[0], /count\(\)/);
  assert.equal(r.rows.length, 1);
  assert.equal(r.total, -1);
});

test("incidentsList (API) — полные строки, как раньше", async (t) => {
  const sent = capture(t, (sql) => (sql.includes("count() AS c") ? '{"c":"0"}\n' : ""));
  await incidentsList();
  assert.ok(sent.some((s) => /^SELECT \*, toUInt8\(/.test(s)));
});

test("incidentStats: открытые критические в том же проходе (итог «Требует внимания» на обзоре)", async (t) => {
  const sent = capture(t, () => '{"total":"9","open":"4","escalated":"1","pii":"0","critical_open":"2"}\n');
  const s = await incidentStats();
  assert.equal(sent.length, 1);
  assert.match(sent[0], /countIf\(level = 'critical' AND status NOT IN \('closed', 'false_positive'\)\) AS critical_open/);
  assert.deepEqual(s, { total: 9, open: 4, escalated: 1, pii: 0, criticalOpen: 2 });
});
