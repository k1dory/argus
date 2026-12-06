/* eslint-disable @typescript-eslint/no-require-imports -- load queries after test env */
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomInt, randomUUID } from "node:crypto";
import { applyAllMigrations, ch, liveSkip, serializeLiveFile } from "./_ch-live";

serializeLiveFile({ before, after });
const queries = () => require("../src/lib/argus-queries") as
  typeof import("../src/lib/argus-queries");

// Run only against an isolated test ClickHouse via ARGUS_TEST_CLICKHOUSE_URL.
test("PR129: overdue tile and queue include an untouched critical incident",
  { skip: liveSkip }, async () => {
    await applyAllMigrations();
    const q = queries();
    const beforeStats = await q.incidentQueueStats("reviewer");
    const id = `INC-${randomInt(100_000_000, 900_000_000)}`;
    const run = `pr129-sla-${randomUUID()}`;
    // build() creates critical incidents as escalated, without any take event.
    await ch().chCommand(`
      INSERT INTO incidents
        (incident_id, created_at, updated_at, rule_id, rule_title, level,
         status, event_count, first_ts, last_ts)
      VALUES ({id:String}, now() - 3600, now(), 'a41c-lateral-002',
              {run:String}, 'critical', 'escalated', 10,
              now() - 3600, now() - 3600)`, { id, run });
    const [stats, list] = await Promise.all([
      q.incidentQueueStats("reviewer"),
      q.incidentsList({ q: run, queue: "overdue", groupScans: true }),
    ]);
    assert.deepEqual({
      total: stats.total - beforeStats.total,
      overdue: stats.overdue - beforeStats.overdue,
      ids: list.rows.map((r) => r.incident_id),
    }, { total: 1, overdue: 1, ids: [id] });
  });

test("PR129: incidents API retains newest-first ordering",
  { skip: liveSkip }, async () => {
    await applyAllMigrations();
    const run = "pr129-api-order-" + randomUUID();
    const base = randomInt(100_000_000, 900_000_000);
    const older = "INC-" + base;
    const newer = "INC-" + (base + 1);
    await ch().chCommand(`
      INSERT INTO incidents
        (incident_id, created_at, updated_at, rule_id, rule_title,
         level, status, first_ts, last_ts)
      VALUES
        ({older:String}, now() - 3600, now(), 'a41c-lateral-002',
         {run:String}, 'critical', 'escalated', now() - 3600, now() - 3600),
        ({newer:String}, now(), now(), 'a41c-lateral-002',
         {run:String}, 'low', 'new', now(), now())`,
      { older, newer, run });

    const previousToken = process.env.ARGUS_API_TOKEN;
    const token = "pr129-" + randomUUID();
    process.env.ARGUS_API_TOKEN = token;
    try {
      const { GET } = require("../src/app/api/incidents/route") as
        typeof import("../src/app/api/incidents/route");
      const response = await GET(new Request(
        "http://argus.test/api/incidents?q=" + encodeURIComponent(run),
        { headers: { authorization: "Bearer " + token } },
      ));
      assert.equal(response.status, 200);
      const body = await response.json() as { rows: { incident_id: string }[] };
      assert.deepEqual(body.rows.map((r) => r.incident_id), [newer, older]);
    } finally {
      if (previousToken === undefined) delete process.env.ARGUS_API_TOKEN;
      else process.env.ARGUS_API_TOKEN = previousToken;
    }
  });
