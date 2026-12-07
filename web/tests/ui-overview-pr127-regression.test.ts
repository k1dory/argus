/* eslint-disable @typescript-eslint/no-require-imports -- install Next mocks before pages */
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { installNextMocks, loadAuth } from "./_next-mock";
import { pageText } from "./_render";

const mocks = installNextMocks();
const auth = loadAuth();
const sources = require("../src/app/(console)/sources/page") as typeof import("../src/app/(console)/sources/page");
const overview = require("../src/app/(console)/page") as typeof import("../src/app/(console)/page");
const props = (sp: Record<string, string> = {}) => ({
  params: Promise.resolve({}), searchParams: Promise.resolve(sp),
});
beforeEach(async () => {
  mocks.jar.clear();
  await auth.createSession("sso:pr127", "viewer", true);
});

test("PR127: source feed distinguishes WAF allow from deny", async (t) => {
  t.mock.method(mocks.queries, "sourcesHealthReport", async () => ({ sources: [], omitted: 0 }));
  const event = {
    ts: "2026-11-27 10:00:00", received_at: "2026-11-27 10:00:00",
    source: "waf.coraza", action: "http.attack", severity: 9,
    actor_name: "203.0.113.5", object: "/login", node: "proxy",
    src_ip: "203.0.113.5", dst_ip: "", dst_port: 0, pii: 0,
  };
  let outcome = "allow";
  t.mock.method(mocks.queries, "eventsRecent", async () => [{ ...event, outcome }]);
  const allowed = await pageText(await sources.default(props({ source: event.source })));
  outcome = "deny";
  const denied = await pageText(await sources.default(props({ source: event.source })));
  assert.notEqual(allowed, denied, "passed and blocked attacks must not have identical presentation");
  assert.match(allowed, /allow|разреш|пропущен/i);
  assert.match(denied, /deny|отказ|запрещ|заблокирован/i);
});

test("PR127: omitted sources cannot all be counted as rhythm-silent", async (t) => {
  // 2000 checked daily sources are healthy; the omitted source has unknown status.
  // sourcesHealthReport truncates no-hour candidates before computing alive.
  const rows = Array.from({ length: 2000 }, (_, i) => ({
    source: "daily." + i, source_class: "cicd", alive: 1,
    last_ts: "2026-11-27 08:00:00", events_1h: 0, eps_60s: 0, pii_share: 0,
    events_window: 30, rhythm_sec: 86400, silence_threshold_sec: 259200,
    silent_for_sec: 7200,
  }));
  t.mock.method(mocks.queries, "sourcesHealthReport", async () => ({ sources: rows, omitted: 1 }));
  t.mock.method(globalThis, "fetch", async () => new Response("{}"));
  const sourceText = await pageText(await sources.default(props({ status: "silent" })));
  const overviewText = await pageText(await overview.default(props()));
  assert.doesNotMatch(sourceText, /Молчат\s*(?:→\s*)?1 из 2\s?001/);
  assert.doesNotMatch(overviewText, /Молчат 1 из 2\s?001/);
  assert.doesNotMatch(sourceText, /Молчащих источников нет — все шлют события/,
    "an unchecked source must not produce an unconditional all-clear");
});

test("PR127: future event timestamps are not delivery delays", async (t) => {
  t.mock.method(mocks.queries, "sourcesHealthReport", async () => ({ sources: [], omitted: 0 }));
  const event = {
    received_at: "2026-11-27 10:00:00", source: "linux.auth",
    action: "login", outcome: "success", severity: 3,
    actor_name: "fixture", object: "", node: "host",
    src_ip: "203.0.113.5", dst_ip: "", dst_port: 0, pii: 0,
  };
  let ts = "2026-11-27 09:55:00";
  t.mock.method(mocks.queries, "eventsRecent", async () => [{ ...event, ts }]);
  const selected = {
    source: event.source, from: "2026-11-27T09:00", to: "2026-11-27T11:00",
  };
  const delayed = await pageText(await sources.default(props(selected)));
  assert.match(delayed, /пришло с задержкой 5 мин/);

  // +5 minutes survives the collector's default +10 minute correction threshold.
  ts = "2026-11-27 10:05:00";
  const ahead = await pageText(await sources.default(props(selected)));
  assert.doesNotMatch(ahead, /пришло с задержкой/);
  assert.match(ahead, /10:05/, "the source timestamp must remain visible");
});
