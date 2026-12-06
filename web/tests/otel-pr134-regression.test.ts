import { after, before, beforeEach, mock, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { AsyncLocalStorage } from "node:async_hooks";
import { context, propagation, trace, SpanKind } from "@opentelemetry/api";
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
import type { ReadableSpan, SpanExporter } from "@opentelemetry/sdk-trace-base";
import { getTracer } from "next/dist/server/lib/trace/tracer";
import { BaseServerSpan, AppRouteRouteHandlersSpan } from "next/dist/server/lib/trace/constants";
import { createPatchedFetcher } from "next/dist/server/lib/patch-fetch";
import type { WorkStore } from "next/dist/server/app-render/work-async-storage.external";
import type { WorkUnitStore } from "next/dist/server/app-render/work-unit-async-storage.external";
import { register } from "../src/instrumentation";

const configured = {
  NEXT_RUNTIME: "nodejs",
  NEXT_OTEL_FETCH_DISABLED: "0",
  OTEL_SDK_DISABLED: "false",
  OTEL_TRACES_EXPORTER: "otlp",
  OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector.invalid:4318",
  OTEL_EXPORTER_OTLP_TRACES_ENDPOINT:
    "http://review:OTLP_PASSWORD_CANARY@collector.invalid:4318/v1/traces?token=OTLP_TOKEN_CANARY",
  OTEL_BSP_SCHEDULE_DELAY: "60000",
};
const saved = new Map(Object.keys(configured).map((key) => [key, process.env[key]]));
const bootLog: string[] = [];
let provider: NodeTracerProvider;
let sent: ReadableSpan[] = [];

before(async () => {
  Object.assign(process.env, configured);
  const originalRegister = NodeTracerProvider.prototype.register;
  mock.method(NodeTracerProvider.prototype, "register", function (this: NodeTracerProvider) {
    // eslint-disable-next-line @typescript-eslint/no-this-alias -- тесту нужен экземпляр, созданный модулем
    provider = this;
    originalRegister.call(this);
  });
  mock.method(OTLPTraceExporter.prototype, "export",
    (spans: ReadableSpan[], done: Parameters<SpanExporter["export"]>[1]) => {
      sent.push(...spans);
      done({ code: 0 });
    });
  mock.method(console, "log", (...args: unknown[]) => bootLog.push(args.join(" ")));
  await register();
  assert.ok(provider);
});

beforeEach(async () => {
  await provider.forceFlush();
  sent = [];
});

after(async () => {
  try {
    await provider?.shutdown();
  } finally {
    trace.disable();
    context.disable();
    propagation.disable();
    mock.restoreAll();
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

// Project inherited fields explicitly: JSON.stringify(span) would miss them.
function exportedText(): string {
  return JSON.stringify(sent.map((span) => ({
    name: span.name,
    attributes: span.attributes,
    status: span.status,
    events: span.events,
    links: span.links.map((link) => ({
      attributes: link.attributes,
      traceState: link.context.traceState?.serialize(),
    })),
    resource: span.resource.attributes,
    traceState: span.spanContext().traceState?.serialize(),
  })));
}

test("PR134: person_id must not survive in the request target", async () => {
  getTracer().trace(BaseServerSpan.handleRequest, {
    spanName: "GET /actors/[id]",
    kind: SpanKind.SERVER,
    attributes: {
      "http.target": "/actors/i.petrov?range=7d",
      "http.route": "/actors/[id]",
      "next.route": "/actors/[id]",
    },
  }, () => {});
  await provider.forceFlush();
  assert.equal(sent.length, 1);
  assert.doesNotMatch(exportedText(), /i\.petrov/);
});

for (const message of ["password=ERROR_CANARY", "invalid email PERSON_CANARY@example.invalid"]) {
  test("PR134: Next error export removes data: " + message, async () => {
    const error = new Error(message);
    await assert.rejects(getTracer().trace(AppRouteRouteHandlersSpan.runHandler,
      async () => { throw error; }), (caught) => caught === error);
    await provider.forceFlush();
    assert.equal(sent.length, 1);
    assert.doesNotMatch(exportedText(), /ERROR_CANARY|PERSON_CANARY/);
  });
}

const incoming = {
  traceparent: "00-11111111111111111111111111111111-2222222222222222-01",
  tracestate: "vendor=TRACESTATE_CANARY",
};

test("PR134: incoming tracestate must not cross the export boundary", async () => {
  getTracer().withPropagatedContext(incoming, () =>
    getTracer().trace(BaseServerSpan.handleRequest, {
      kind: SpanKind.SERVER, attributes: { "http.target": "/login" },
    }, () => {}));
  await provider.forceFlush();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].spanContext().traceId, "11111111111111111111111111111111");
  assert.doesNotMatch(exportedText(), /TRACESTATE_CANARY/);
});

for (const path of ["/api/version", "/api/events/tail?since=1"]) {
  test("PR134: sampled remote parent must not override exclusion: " + path, async () => {
    let recording = false;
    getTracer().withPropagatedContext(incoming, () =>
      getTracer().trace(BaseServerSpan.handleRequest, {
        kind: SpanKind.SERVER, attributes: { "http.target": path },
      }, (span) => { recording = span?.isRecording() ?? false; }));
    await provider.forceFlush();
    assert.equal(recording, false);
    assert.equal(sent.length, 0);
  });
}

test("PR134: collector credentials must not reach startup logs", () => {
  assert.doesNotMatch(bootLog.join("\n"), /OTLP_PASSWORD_CANARY|OTLP_TOKEN_CANARY/);
});

test("PR134: compose exposes the enable/disable controls used by otelEnabled", () => {
  const compose = readFileSync(new URL("../../docker-compose.yml", import.meta.url), "utf8");
  const web = compose.split(/^  web:\r?\n/m)[1]?.split(/^  [\w-]+:\s*$/m)[0] ?? "";
  for (const key of ["OTEL_SDK_DISABLED", "OTEL_TRACES_EXPORTER", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"]) {
    assert.match(web, new RegExp("^      " + key + ":.*\\$\\{" + key + "(?::[-?][^}]*)?\\}", "m"), key);
  }
});

test("PR134: SIGTERM flushes the pending batch", () => {
  const child = [
    'import { trace } from "@opentelemetry/api";',
    'import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";',
    'OTLPTraceExporter.prototype.export = function (spans, done) {',
    '  for (const span of spans) console.log("EXPORTED:" + span.name);',
    '  done({ code: 0 });',
    '};',
    'const { register } = await import("./src/instrumentation.ts");',
    'await register();',
    'trace.getTracer("review").startSpan("shutdown-canary").end();',
    'process.kill(process.pid, "SIGTERM");',
    'setTimeout(() => process.exit(0), 500);',
  ].join("\n");
  const result = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", child], {
    cwd: new URL("../", import.meta.url),
    env: {
      NODE_ENV: "test", NEXT_RUNTIME: "nodejs", TSX_DISABLE_CACHE: "1",
      OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector.invalid:4318",
      OTEL_BSP_SCHEDULE_DELAY: "60000",
    },
    encoding: "utf8", timeout: 5000,
  });
  assert.ifError(result.error);
  assert.match(result.stdout, /EXPORTED:shutdown-canary/, result.stderr);
});

test("PR134 R2: engine fetch paths are redacted in every exported field", async () => {
  const fetcher = createPatchedFetcher(async () => new Response(null, { status: 204 }), {
    workAsyncStorage: new AsyncLocalStorage<WorkStore>(),
    workUnitAsyncStorage: new AsyncLocalStorage<WorkUnitStore>(),
  });
  await fetcher("http://engine.invalid/incidents/INC_CANARY/workflow", { method: "POST" });
  await provider.forceFlush();
  assert.equal(sent.length, 1);
  assert.doesNotMatch(exportedText(), /INC_CANARY/);
});

test("PR134 R2: verbose rendering must not export the raw next.route", async () => {
  const previous = process.env.NEXT_OTEL_VERBOSE;
  try {
    process.env.NEXT_OTEL_VERBOSE = "1";
    // BaseServer.renderToResponse records pathname before matching the route.
    getTracer().trace(BaseServerSpan.renderToResponse, {
      spanName: "rendering page",
      attributes: { "next.route": "/actors/PERSON_CANARY" },
    }, () => {});
  } finally {
    if (previous === undefined) delete process.env.NEXT_OTEL_VERBOSE;
    else process.env.NEXT_OTEL_VERBOSE = previous;
  }
  await provider.forceFlush();
  assert.equal(sent.length, 1);
  assert.doesNotMatch(exportedText(), /PERSON_CANARY/);
});

for (const drainMs of [0, 200]) {
  test(`PR134 R2: Next shutdown preserves queued and active spans (drain=${drainMs})`, () => {
    // Exercise Next startServer/cleanup; replace sockets and application loading.
    const child = String.raw`
      import { createRequire } from "node:module";
      import { EventEmitter } from "node:events";
      import { writeSync } from "node:fs";
      import http from "node:http";
      import { trace } from "@opentelemetry/api";
      import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";
      const require = createRequire(import.meta.url);
      let active;
      const server = new EventEmitter();
      server.address = () => ({ address: "127.0.0.1", port: 3000 });
      server.listen = () => { queueMicrotask(() => server.emit("listening")); return server; };
      server.close = (done) => {
        setTimeout(() => { active.end(); done(); }, ${drainMs});
        return server;
      };
      http.createServer = () => server;
      const routerPath = require.resolve("next/dist/server/lib/router-server");
      require.cache[routerPath] = {
        id: routerPath, filename: routerPath, loaded: true,
        exports: { initialize: async () => ({
          distDir: ".next",
          requestHandler: async () => {}, upgradeHandler: async () => {},
          server: { close: async () => {} },
        }) },
      };
      OTLPTraceExporter.prototype.export = function (spans, done) {
        setTimeout(() => {
          for (const span of spans) writeSync(1, "EXPORTED:" + span.name + "\n");
          done({ code: 0 });
        }, 50);
      };
      const { startServer } = require("next/dist/server/lib/start-server");
      await startServer({ dir: process.cwd(), port: 3000, hostname: "127.0.0.1", isDev: false });
      const { register } = await import("./src/instrumentation.ts");
      await register();
      trace.getTracer("review").startSpan("queued-canary").end();
      active = trace.getTracer("review").startSpan("active-canary");
      setTimeout(() => process.exit(99), 4000);
      process.kill(process.pid, "SIGTERM");
    `;
    const result = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", child], {
      cwd: new URL("../", import.meta.url),
      env: {
        NODE_ENV: "production", NEXT_RUNTIME: "nodejs", TSX_DISABLE_CACHE: "1",
        NEXT_TELEMETRY_DISABLED: "1",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector.invalid:4318",
        OTEL_BSP_SCHEDULE_DELAY: "60000",
      },
      encoding: "utf8", timeout: 5000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 143, result.stderr);
    assert.match(result.stdout, /EXPORTED:queued-canary/, result.stderr);
    assert.match(result.stdout, /EXPORTED:active-canary/, result.stderr);
  });
}

test("PR134 R3: apostrophes in fetch paths cannot expose query data", async () => {
  const fetcher = createPatchedFetcher(async () => new Response(null, { status: 204 }), {
    workAsyncStorage: new AsyncLocalStorage<WorkStore>(),
    workUnitAsyncStorage: new AsyncLocalStorage<WorkUnitStore>(),
  });
  const url = new URL("http://clickhouse.invalid/team's/");
  url.searchParams.set("param_user", "PERSON_CANARY");
  await fetcher(url, { method: "POST" });
  await provider.forceFlush();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].attributes["http.url"], "http://clickhouse.invalid/:id/");
  assert.doesNotMatch(exportedText(), /PERSON_CANARY/);
});

for (const path of ["/actors/[PERSON_CANARY]", "/actors/settings"]) {
  test("PR134 R3: raw pathname is not a trusted route template: " + path, async () => {
    const previous = process.env.NEXT_OTEL_VERBOSE;
    try {
      process.env.NEXT_OTEL_VERBOSE = "1";
      getTracer().trace(BaseServerSpan.renderToResponse, {
        spanName: "rendering page",
        attributes: { "next.route": path },
      }, () => {});
    } finally {
      if (previous === undefined) delete process.env.NEXT_OTEL_VERBOSE;
      else process.env.NEXT_OTEL_VERBOSE = previous;
    }
    await provider.forceFlush();
    assert.equal(sent.length, 1);
    assert.doesNotMatch(exportedText(), /PERSON_CANARY|\/actors\/settings/);
  });
}

function shutdownChild(child: string, extraEnv: Record<string, string> = {}) {
  const result = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", child], {
    cwd: new URL("../", import.meta.url),
    env: {
      NODE_ENV: "production", NEXT_RUNTIME: "nodejs", TSX_DISABLE_CACHE: "1",
      NEXT_TELEMETRY_DISABLED: "1",
      OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector.invalid:4318",
      OTEL_BSP_SCHEDULE_DELAY: "60000",
      ...extraEnv,
    },
    encoding: "utf8", timeout: 5000,
  });
  assert.ifError(result.error);
  return result;
}

test("PR134 R3: Next shutdown waits for a batch already being exported", () => {
  const child = [
    'import { createRequire } from "node:module";',
    'import { EventEmitter } from "node:events";',
    'import { writeSync } from "node:fs";',
    'import http from "node:http";',
    'import { trace } from "@opentelemetry/api";',
    'import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";',
    'const nativeExit = process.exit.bind(process);',
    'const require = createRequire(import.meta.url);',
    'const server = new EventEmitter();',
    'server.address = () => ({ address: "127.0.0.1", port: 3000 });',
    'server.listen = () => { queueMicrotask(() => server.emit("listening")); return server; };',
    'server.close = (done) => { queueMicrotask(done); return server; };',
    'http.createServer = () => server;',
    'const routerPath = require.resolve("next/dist/server/lib/router-server");',
    'require.cache[routerPath] = {',
    '  id: routerPath, filename: routerPath, loaded: true,',
    '  exports: { initialize: async () => ({',
    '    distDir: ".next", requestHandler: async () => {}, upgradeHandler: async () => {},',
    '    server: { close: async () => {} },',
    '  }) },',
    '};',
    'const pending = new Set();',
    'OTLPTraceExporter.prototype.export = function (spans, done) {',
    '  let finish;',
    '  const task = new Promise((resolve) => { finish = resolve; });',
    '  pending.add(task);',
    '  writeSync(1, "EXPORT_STARTED\\n");',
    '  setTimeout(() => {',
    '    for (const span of spans) writeSync(1, "EXPORTED:" + span.name + "\\n");',
    '    pending.delete(task); finish(); done({ code: 0 });',
    '  }, 200);',
    '};',
    // Model the real OTLP exporter: shutdown/forceFlush await pending transport.
    'OTLPTraceExporter.prototype.forceFlush = function () {',
    '  return Promise.all([...pending]).then(() => undefined);',
    '};',
    'OTLPTraceExporter.prototype.shutdown = function () { return this.forceFlush(); };',
    'const { startServer } = require("next/dist/server/lib/start-server");',
    'await startServer({ dir: process.cwd(), port: 3000, hostname: "127.0.0.1", isDev: false });',
    'const { register } = await import("./src/instrumentation.ts");',
    'await register();',
    'trace.getTracer("review").startSpan("in-flight-canary").end();',
    'setTimeout(() => nativeExit(99), 4000);',
    'process.kill(process.pid, "SIGTERM");',
  ].join("\n");
  const result = shutdownChild(child, { OTEL_BSP_MAX_EXPORT_BATCH_SIZE: "1" });
  assert.equal(result.status, 143, result.stderr);
  assert.match(result.stdout, /EXPORT_STARTED/, result.stderr);
  assert.match(result.stdout, /EXPORTED:in-flight-canary/, result.stderr);
});

for (const [label, statement, expected] of [
  ["default", "process.exit();", 0],
  ["exitCode", "process.exitCode = 7; process.exit();", 7],
  ["string", 'process.exit("0");', 0],
  ["number", "process.exit(7);", 7],
] as const) {
  test("PR134 R3: signal hook preserves process.exit status: " + label, () => {
    const child = [
      'const nativeExit = process.exit.bind(process);',
      'const { register } = await import("./src/instrumentation.ts");',
      'await register();',
      'process.on("SIGTERM", () => setImmediate(() => { ' + statement + ' }));',
      'setTimeout(() => nativeExit(99), 4000);',
      'process.kill(process.pid, "SIGTERM");',
    ].join("\n");
    const result = shutdownChild(child);
    assert.equal(result.status, expected, result.stderr);
  });
}
