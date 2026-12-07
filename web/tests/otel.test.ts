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
    "http.method": "GET",
    "http.status_code": 200,
  });
  // Текст ошибки не уходит никакой (email, SQL, секреты); тип — остаётся.
  assert.deepEqual(redactAttributes({ "exception.message": "fetch failed", "exception.stacktrace": "at x", "exception.type": "TypeError" }), { "exception.type": "TypeError" });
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
    status: { code: 2, message: "password=hunter2" },
    links: [],
    spanContext: () => ({ traceId: "t", spanId: "s", traceFlags: 1 }),
  } as unknown as ReadableSpan;
  let got: ReadableSpan[] = [];
  const inner: SpanExporter = { export: (spans, done) => { got = spans; done({ code: 0 }); }, shutdown: async () => {} };
  await new Promise<void>((resolve) => new RedactingExporter(inner).export([original], () => resolve()));
  assert.equal(got[0].name, "fetch GET http://clickhouse:8123/");
  assert.deepEqual(got[0].attributes, { "http.url": "http://clickhouse:8123/" });
  assert.equal(got[0].events[0].attributes?.["exception.message"], undefined, "текст ошибки не уходит");
  assert.equal(got[0].spanContext().traceId, "t", "остальное — от исходного спана");
  assert.deepEqual(got[0].status, { code: 2 }, "текст ошибки из status тоже прочь");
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
  assert.deepEqual(out["tags"], ["see http://x/:id", 5], "значение в пути тоже маскируется");
});

test("пути без значений: известный маршрут — его шаблон, прочее — :id", async () => {
  const { maskPath, maskUrl } = await import("../src/lib/otel/policy");
  assert.equal(maskPath("/actors/i.petrov?range=7d"), "/actors/[id]");
  assert.equal(maskPath("/actors/lookup"), "/actors/lookup");
  assert.equal(maskPath("/actors/settings"), "/actors/[id]", "слово-маршрут в позиции значения — значение");
  assert.equal(maskPath("/incidents/INC-42"), "/incidents/[id]");
  assert.equal(maskPath("/api/v1/actors/i.petrov/report"), "/api/v1/actors/[id]/report");
  assert.equal(maskPath("/unknown/x/y"), "/:id/:id/:id");
  assert.equal(maskPath("/incidents/a/b/c"), "/incidents/:id/:id/:id");
  assert.equal(maskUrl("https://u:p@argus:8443/actors/i.petrov?x=1"), "https://argus:8443/actors/[id]");
  assert.equal(maskUrl("http://gateway/team's/?param_user=PERSON"), "http://gateway/:id/");
});

test("список маршрутов совпадает с деревом app/ (page.tsx и route.ts)", async () => {
  const { ROUTES } = await import("../src/lib/otel/policy");
  const fs = await import("node:fs");
  const path = await import("node:path");
  const root = path.join(__dirname, "../src/app");
  const found = new Set<string>();
  const walk = (dir: string, rel: string[]) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.isDirectory()) {
        if (e.name.startsWith("_")) continue;
        walk(path.join(dir, e.name), e.name.startsWith("(") ? rel : [...rel, e.name]);
      } else if (e.name === "page.tsx" || e.name === "route.ts") found.add("/" + rel.join("/"));
    }
  };
  walk(root, []);
  assert.deepEqual([...found].sort(), [...ROUTES].sort(), "обновите ROUTES в lib/otel/policy.ts");
});

test("traceparent к движку: только при активном спане, без baggage; выключено — пусто", async () => {
  const { traceHeaders } = await import("../src/lib/otel/propagate");
  const api = await import("@opentelemetry/api");
  const { W3CTraceContextPropagator, W3CBaggagePropagator, CompositePropagator } = await import("@opentelemetry/core");
  assert.deepEqual(traceHeaders(), {}, "без пропагатора — ничего");
  const { AsyncLocalStorageContextManager } = await import("@opentelemetry/context-async-hooks");
  api.context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
  api.propagation.setGlobalPropagator(new CompositePropagator({ propagators: [new W3CTraceContextPropagator(), new W3CBaggagePropagator()] }));
  try {
    const sc = { traceId: "4bf92f3577b34da6a3ce929d0e0e4736", spanId: "00f067aa0ba902b7", traceFlags: 1, traceState: new (await import("@opentelemetry/core")).TraceState("vendor=ivan") };
    let ctx = api.trace.setSpanContext(api.context.active(), sc);
    ctx = api.propagation.setBaggage(ctx, api.propagation.createBaggage({ user: { value: "i.petrov" } }));
    const h = api.context.with(ctx, () => traceHeaders());
    assert.equal(h.traceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    assert.deepEqual(Object.keys(h), ["traceparent"], "ни baggage, ни tracestate");
  } finally {
    api.propagation.disable();
    api.context.disable();
  }
});
