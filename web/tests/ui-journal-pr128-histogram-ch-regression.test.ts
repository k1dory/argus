import { test } from "node:test";
import assert from "node:assert/strict";
import { ch, liveSkip as skip } from "./_ch-live";
import { barWindow } from "../src/lib/shared/histogram";
import { parseTimeFilter } from "../src/lib/shared/filters";

// Только SELECT над фикстурой; таблицы и миграции не нужны.
test("PR128: ссылка столбика возвращает ровно события его корзины", { skip, timeout: 10_000 }, async () => {
  const { buildWhere } = await import("../src/lib/search");
  const startMs = Date.parse("2026-11-27T10:00:00Z");
  const endMs = Date.parse("2026-11-27T10:02:00Z");
  const params = new URLSearchParams(barWindow(
    { startMs, endMs }, startMs, endMs + 120_000,
  ));
  const time = parseTimeFilter(params, { defaultRange: "24h" });
  const built = buildWhere({
    index: "events", q: "", page: 1, range: time.range ?? "24h",
    from: time.from, to: time.to,
  });
  assert.equal(built.error, null);

  const settings = { database: "default", max_threads: 1,
    max_execution_time: 2, max_memory_usage: 16 * 1024 * 1024 };
  const fixture = `
    SELECT arrayJoin([
      toDateTime64('2026-11-27 10:00:30.000', 3, 'UTC'),
      toDateTime64('2026-11-27 10:01:59.999', 3, 'UTC'),
      toDateTime64('2026-11-27 10:02:00.000', 3, 'UTC')
    ]) AS ts`;
  const expected = await ch().chQuery<{ stamp: string }>(
    `SELECT toString(ts) AS stamp FROM (${fixture})
     WHERE toStartOfInterval(ts, INTERVAL 2 MINUTE)
       = toDateTime('2026-11-27 10:00:00', 'UTC')
     ORDER BY ts`, {}, settings,
  );
  assert.equal(expected.length, 2);
  const actual = await ch().chQuery<{ stamp: string }>(
    `SELECT toString(ts) AS stamp FROM (${fixture})
     WHERE ${built.where} ORDER BY ts`,
    built.params, settings,
  );
  assert.deepEqual(actual, expected,
    "граница 10:02 относится к следующему столбику; 10:01:59.999 — к этому");
});
