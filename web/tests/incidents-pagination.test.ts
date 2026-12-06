import { test } from "node:test";
import assert from "node:assert/strict";
import { incidentsList } from "../src/lib/argus-queries";

test("incident pagination recovers after the last page disappears", async (t) => {
  const offsets: number[] = [];
  t.mock.method(globalThis, "fetch", async (url: URL, options: RequestInit) => {
    const sql = String(options.body);
    if (sql.includes("SELECT count() AS c")) return new Response('{"c":"12"}\n');
    // Очередь по умолчанию — срочное наверху (просроченные и открытые критические/высокие), затем по времени.
    assert.match(sql, /ORDER BY if\(.*status IN \('new', 'escalated', 'waiting_owner'\) AND NOT \(incident_id IN \(SELECT incident_id FROM incident_state_events WHERE kind = 'take'\)\).*level IN \('critical', 'high'\).*\), 0, 1\) ASC,[\s\S]*created_at DESC, incident_id DESC/);
    assert.match(sql, /positionCaseInsensitiveUTF8/);
    assert.equal(url.searchParams.get("param_q"), "ПРОВЕРКА");
    const offset = Number(url.searchParams.get("param_offset"));
    offsets.push(offset);
    return new Response(offset === 0 ? '{"incident_id":"INC-12","event_count":"3","pii":"0"}\n' : "");
  });
  const result = await incidentsList({ page: 9, q: "ПРОВЕРКА", sort: "priority" });
  assert.equal(result.page, 1);
  assert.equal(result.total, 12);
  assert.equal(result.rows[0].incident_id, "INC-12");
  assert.deepEqual(offsets, [400, 0]);
});

test("empty incident results reset pagination without another list request", async (t) => {
  let calls = 0;
  t.mock.method(globalThis, "fetch", async (_url: URL, options: RequestInit) => {
    calls++;
    return new Response(String(options.body).includes("SELECT count() AS c") ? '{"c":"0"}\n' : "");
  });
  const result = await incidentsList({ page: 999 });
  assert.equal(result.page, 1);
  assert.deepEqual(result.rows, []);
  assert.equal(calls, 2);
});

test("по умолчанию (API, MCP) и sort=time — только по времени создания, без приоритета", async (t) => {
  t.mock.method(globalThis, "fetch", async (_url: URL, options: RequestInit) => {
    const sql = String(options.body);
    if (sql.includes("SELECT count() AS c")) return new Response('{"c":"1"}\n');
    assert.match(sql, /ORDER BY created_at DESC, incident_id DESC/);
    return new Response('{"incident_id":"INC-1","event_count":"1","pii":"0"}\n');
  });
  assert.equal((await incidentsList({ sort: "time" })).rows.length, 1);
  assert.equal((await incidentsList()).rows.length, 1);
});
