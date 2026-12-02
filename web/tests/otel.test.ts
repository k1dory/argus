// Трассировка консоли: включается только явно, шумные пути не трассируются,
// из спанов перед отправкой вырезаются query (параметры ClickHouse с ПДн),
// SQL, заголовки и секреты в текстах ошибок.
import { test } from "node:test";
import assert from "node:assert/strict";
import { otelEnabled, redactAttributes, redactSpanName, skipRequest, stripQuery } from "../src/lib/otel/policy";
import { RedactingExporter } from "../src/lib/otel/redact-exporter";
import type { ReadableSpan, SpanExporter } from "@opentelemetry/sdk-trace-base";

test("включение: только при заданном адресе OTLP; none / OTEL_SDK_DISABLED выключают", () => {
  assert.equal(otelEnabled({}), false);
  assert.equal(otelEnabled({ OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel:4318" }), true);
  assert.equal(otelEnabled({ OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: "http://otel:4318/v1/traces" }), true);
  assert.equal(otelEnabled({ OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel:4318", OTEL_TRACES_EXPORTER: "none" }), false);
  assert.equal(otelEnabled({ OTEL_EXPORTER_OTLP_ENDPOINT: "http://otel:4318", OTEL_SDK_DISABLED: "TRUE" }), false);
});

test("шумные пути не трассируются, обычные — да", () => {
  for (const p of ["/_next/static/x.js", "/api/events/tail?since=1", "/icon.svg", "/healthz", "/api/version"]) assert.equal(skipRequest({ "http.target": p }), true, p);
  for (const p of ["/incidents", "/actors/i.petrov", "/api/v1/actors/x", "/api/versions-x"]) assert.equal(skipRequest({ "url.path": p }), false, p);
  assert.equal(skipRequest({}), false, "без пути — трассируем");
});

test("URL: query и fragment убираются, путь остаётся", () => {
  assert.equal(stripQuery("http://clickhouse:8123/?query=SELECT&param_a=Иванов"), "http://clickhouse:8123/");
  assert.equal(stripQuery("/actors/x?range=7d#activity"), "/actors/x");
  assert.equal(stripQuery("/incidents"), "/incidents");
});

test("атрибуты: SQL, заголовки, личность — не уходят; URL без query; секрет в ошибке скрыт", () => {
  const out = redactAttributes({
    "http.url": "http://clickhouse:8123/?param_login=i.petrov",
    "url.full": "https://argus/actors/lookup?v=79991234567",
    "http.target": "/search?q=actor:i.petrov",
    "url.query": "v=1",
    "db.statement": "SELECT * FROM events WHERE actor_name = 'i.petrov'",
    "db.query.text": "SELECT 1",
    "http.request.header.cookie": ["wazuh_console_session=abc"],
    "http.response.header.set-cookie": ["x"],
    "enduser.id": "i.petrov",
    "exception.message": "jwt session token expired",
    "http.method": "GET",
    "http.status_code": 200,
  });
  assert.deepEqual(out, {
    "http.url": "http://clickhouse:8123/",
    "url.full": "https://argus/actors/lookup",
    "http.target": "/search",
    "exception.message": "[скрыто: в тексте ошибки похоже на секрет]",
    "http.method": "GET",
    "http.status_code": 200,
  });
  assert.equal(redactAttributes({ "exception.message": "fetch failed" })["exception.message"], "fetch failed");
});

test("имя спана fetch без query", () => {
  assert.equal(redactSpanName("fetch POST http://clickhouse:8123/?database=argus&param_v=79991234567"), "fetch POST http://clickhouse:8123/");
  assert.equal(redactSpanName("GET /actors/[id]"), "GET /actors/[id]");
});

test("экспортёр отдаёт вырезанные копии, исходный спан не меняется", async () => {
  const original = {
    name: "fetch GET http://clickhouse:8123/?param_x=secret",
    attributes: { "http.url": "http://clickhouse:8123/?param_x=secret", "db.statement": "SELECT secret" },
    events: [{ name: "exception", attributes: { "exception.message": "password=hunter2" }, time: [0, 0] }],
    spanContext: () => ({ traceId: "t", spanId: "s", traceFlags: 1 }),
  } as unknown as ReadableSpan;
  let got: ReadableSpan[] = [];
  const inner: SpanExporter = { export: (spans, done) => { got = spans; done({ code: 0 }); }, shutdown: async () => {} };
  await new Promise<void>((resolve) => new RedactingExporter(inner).export([original], () => resolve()));
  assert.equal(got[0].name, "fetch GET http://clickhouse:8123/");
  assert.deepEqual(got[0].attributes, { "http.url": "http://clickhouse:8123/" });
  assert.equal(got[0].events[0].attributes?.["exception.message"], "[скрыто: в тексте ошибки похоже на секрет]");
  assert.equal(got[0].spanContext().traceId, "t", "остальное — от исходного спана");
  assert.equal(original.attributes["db.statement"], "SELECT secret", "исходный не тронут");
});

test("ClickHouse: в имени спана — операция и таблица, без литералов и комментариев", async () => {
  const { sqlSummary } = await import("../src/lib/otel/db-span");
  assert.deepEqual(sqlSummary("SELECT count() FROM argus.events WHERE actor_name = 'i.petrov'"), { op: "SELECT", table: "events" });
  assert.deepEqual(sqlSummary("INSERT INTO console_audit (user) VALUES ('admin')"), { op: "INSERT", table: "console_audit" });
  assert.deepEqual(sqlSummary("/* FROM secret_table */ WITH x AS (SELECT 1) SELECT * FROM incidents_current"), { op: "SELECT", table: "incidents_current" });
  assert.deepEqual(sqlSummary("SELECT 'FROM pii' AS x"), { op: "SELECT", table: null });
  assert.deepEqual(sqlSummary("ALTER TABLE events DELETE WHERE 1"), { op: "ALTER", table: null });
});

test("URL с параметрами в любом атрибуте (next.span_name) — без query", () => {
  const out = redactAttributes({
    "next.span_name": "fetch POST http://localhost:18123/?database=argus&param_user=admin&param_detail=неверный",
    "tags": ["see http://x/a?token=1", 5],
  });
  assert.equal(out["next.span_name"], "fetch POST http://localhost:18123/");
  assert.deepEqual(out["tags"], ["see http://x/a", 5]);
});
