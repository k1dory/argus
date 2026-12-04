import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";
import { chTs } from "../src/lib/shared/log-query";
import { sightingTitle } from "../src/lib/shared/actors-ui";

serializeLiveFile({ before, after });

test("PR131: счётчики IP соответствуют узлам в заголовках", { skip }, async () => {
  await applyAllMigrations();
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { aliasSightings } = require("../src/lib/actors") as typeof import("../src/lib/actors");
  const source = "pr131.ssh." + randomBytes(6).toString("hex");
  const now = Date.now();
  try {
    for (const [node, outcome] of [["bastion", "success"], ["db-01", "failure"]]) {
      await ch().chCommand(
        `INSERT INTO events (ts, source, source_class, action, actor_name, node, src_ip, outcome)
         VALUES (parseDateTime64BestEffort({ts:String}, 3, 'UTC'),
           {source:String}, 'syslog', 'auth.ssh', 'pr131.operator',
           {node:String}, '192.0.2.131', {outcome:String})`,
        { ts: chTs(now - 60_000), source, node, outcome },
      );
    }
    const seen = await aliasSightings("192.0.2.131", "24h", now);
    const rows = seen.rows.filter((r) => r.source === source);
    assert.deepEqual(
      Object.fromEntries(rows.map((r) => [sightingTitle(r), { events: r.events, fails: r.fails }])),
      {
        "Вход по SSH на bastion": { events: 1, fails: 0 },
        "Неудачный вход по SSH на db-01": { events: 1, fails: 1 },
      },
      "События другого узла нельзя приписывать узлу из any(node)",
    );
  } finally {
    await ch().chCommand(
      "ALTER TABLE events DELETE WHERE source = {source:String} SETTINGS mutations_sync = 1",
      { source },
    );
  }
});
