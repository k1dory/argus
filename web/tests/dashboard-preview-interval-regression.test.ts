// PR #127: «Проверить запрос» в редакторе выполнялся за пресет (24 ч), даже когда
// доска открыта на точном интервале from/to. Server action должен отдать границы
// интервала в ClickHouse параметрами argus_from/argus_to, как запросы панелей доски.
import { test } from "node:test";
import assert from "node:assert/strict";
import { formData, installNextMocks, loadAuth } from "./_next-mock";

process.env.CLICKHOUSE_RO_USER = "fixture-ro";
process.env.CLICKHOUSE_RO_PASSWORD = "fixture-password";
installNextMocks();
const auth = loadAuth();
/* eslint-disable @typescript-eslint/no-require-imports -- окружение RO и Next mocks до загрузки клиентов */
const { previewPanelAction } = require("../src/lib/dashboard-actions") as typeof import("../src/lib/dashboard-actions");
/* eslint-enable @typescript-eslint/no-require-imports */

async function run(t: import("node:test").TestContext, fields: Record<string, string>): Promise<URLSearchParams> {
  await auth.createSession("sso:preview-interval", "analyst", true);
  let url: URL | null = null;
  t.mock.method(globalThis, "fetch", async (input: URL | string | Request) => {
    url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    return new Response('{"n":1}\n', { status: 200 });
  });
  const result = await previewPanelAction({ data: null, error: null }, formData({ sql: "SELECT count() AS n FROM events WHERE $__timeFilter(ts)", ...fields }));
  assert.equal(result.error, null);
  assert.ok(url, "запрос ушёл в ClickHouse");
  return (url as URL).searchParams;
}

test("предпросмотр: точный интервал доски уходит границами argus_from/argus_to", async (t) => {
  const p = await run(t, { range: "24h", from: "2026-11-27T08:00", to: "2026-11-27T12:00" });
  assert.match(p.get("param_argus_from") ?? "", /^2026-11-27 08:00/);
  assert.match(p.get("param_argus_to") ?? "", /^2026-11-27 12:00/);
});

test("предпросмотр: без интервала — пресет, без параметров границ", async (t) => {
  const p = await run(t, { range: "7d" });
  assert.equal(p.has("param_argus_from"), false);
  assert.equal(p.has("param_argus_to"), false);
});
