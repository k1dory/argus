// Запись вывода агента: повтор, одновременные запросы, размер тела, неверные типы, имена
// из журнала; каталог правил без /healthz. Таблица agent_verdicts — в памяти.
import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { installNextMocks, loadAuth } from "./_next-mock";
import { assertOpenAPIResponse } from "./_openapi-response";
import { html } from "./_render";
import { AGENT_VERDICTS, assembleTrial, parseAgentVerdict, VERDICT_MAX_BYTES, type TrialRow } from "../src/lib/shared/agent-verdict";

const AGENT = "agent-" + "b".repeat(40), V = "0123456789ab";
const mocks = installNextMocks();
const auth = loadAuth();
/* eslint-disable @typescript-eslint/no-require-imports -- после подмен */
type Handler = (r: Request, c: { params: Promise<{ id: string }> }) => Promise<Response>;
const { GET, POST } = require("../src/app/api/incidents/[id]/triage/route") as { GET: Handler; POST: Handler };
const { GET: trialGET } = require("../src/app/api/incidents/trial/route") as { GET: (r: Request) => Promise<Response> };
const { TrialReports } = require("../src/components/console/trial-reports") as typeof import("../src/components/console/trial-reports");
const { AgentVerdictPanel } = require("../src/components/console/incidents/agent-verdict") as typeof import("../src/components/console/incidents/agent-verdict");
/* eslint-enable @typescript-eslint/no-require-imports */

type Row = { session_id: string; mode: string; instruction_version: string; verdict_json: string };
let rows: Row[] = [];
let failInsert = false;

/** Ответы ClickHouse по таблице в памяти; каждый запрос — отдельный ход цикла событий. */
function clickhouse(sql: string, p: URLSearchParams): object[] {
  const has = (r: Row) => (!p.has("param_id") || r.session_id === p.get("param_id"))
    && (!p.has("param_mode") || r.mode === p.get("param_mode")) && (!p.has("param_version") || r.instruction_version === p.get("param_version"));
  if (sql.includes("labeled_by_human")) return [{ incident_id: "INC-7" }];
  const found = rows.filter(has);
  if (sql.includes("AS doc")) return found.slice(0, 1).map((r) => ({ doc: r.verdict_json }));
  if (sql.includes("AS n")) return [{ n: new Set(found.map((r) => r.session_id)).size }];
  return sql.includes("AS id") ? found.filter((r) => r.mode === "trial").map((r) => ({ id: r.session_id })) : [];
}

const good = (over: Record<string, unknown> = {}) => ({
  agent: "claude", instruction_version: V, verdict: "false_positive", confidence: "high", summary: "Свой мониторинг",
  checks: [{ check: "успешный вход", finding: "не было" }], ...over,
});
const send = (init: RequestInit & { duplex?: "half" }) => POST(new Request("http://x/api/incidents/INC-7/triage", {
  method: "POST", ...init, headers: { authorization: `Bearer ${AGENT}`, ...init.headers },
}), { params: Promise.resolve({ id: "INC-7" }) });
const post = async (over: Record<string, unknown> = {}) => {
  const res = await send({ body: JSON.stringify(good(over)) });
  const body = await res.json() as { id?: string; error?: string; problems?: string[]; detail?: string };
  return { status: res.status, ...body };
};
const status = (s: string) => { mocks.queries.incidentGet = async (id) => ({ incident_id: id, rule_id: "r-1", rule_title: "Правило", status: s }); };

beforeEach(() => {
  process.env.ARGUS_AGENT_TOKEN = AGENT;
  rows = [];
  failInsert = false;
  mocks.audit.length = 0;
  status("new");
  mocks.queries.engineRules = async () => ({ rules: [{ ID: "r-1", Instruction: "Проверь вход", InstructionVersion: V }], health: null, error: null });
  globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
    const sql = String(init?.body ?? "");
    await new Promise((r) => setTimeout(r, 1));
    if (sql.startsWith("INSERT INTO agent_verdicts")) {
      if (failInsert) return new Response("Code: 252. DB::Exception: x", { status: 500 });
      const row = JSON.parse(sql.split("\n")[1]) as Row;
      if (!rows.some((r) => r.session_id === row.session_id)) rows.push(row); // окно дедупликации
      return new Response("");
    }
    return new Response(clickhouse(sql, new URL(String(url)).searchParams).map((r) => JSON.stringify(r)).join("\n"));
  }) as typeof fetch;
  console.error = () => undefined;
});

test("прогон: повтор того же документа — успех с тем же id, без второй записи и строки журнала", async () => {
  status("closed");
  const first = await post({ mode: "trial" });
  assert.equal(first.status, 201);
  // argus-mcp считает успехом только 201 с id, incident_id и mode — и для повтора тоже.
  assert.deepEqual(await post({ mode: "trial" }), { status: 201, id: first.id, incident_id: "INC-7", mode: "trial" });
  assert.ok(first.id);
  assert.deepEqual([rows.length, mocks.audit.length], [1, 1]);
  const other = await post({ mode: "trial", verdict: "true_positive" });
  assert.deepEqual([other.status, other.error], [409, "already_tried"]);
  assert.equal(mocks.audit.length, 1, "отклонённая попытка не выглядит в журнале записанной");
});

test("прогон: другое имя агента не даёт второй попытки, имя первой сохранено", async () => {
  status("closed");
  assert.equal((await post({ mode: "trial" })).status, 201);
  assert.equal((await post({ mode: "trial", agent: "claude-2" })).error, "already_tried");
  assert.deepEqual(rows.map((r) => (JSON.parse(r.verdict_json) as { agent: string }).agent), ["claude"]);
});

test("прогон: одновременно записывается один вывод, проигравшие не попадают в журнал", async () => {
  status("closed");
  const got = await Promise.all(["a", "b", "c"].map((agent) => post({ mode: "trial", agent })));
  assert.deepEqual(got.map((r) => r.status).sort(), [201, 409, 409]);
  assert.deepEqual([rows.length, mocks.audit.length], [1, 1]);
});

test("прогон без инструкции у правила — no_instruction", async () => {
  status("closed");
  mocks.queries.engineRules = async () => ({ rules: [{ ID: "r-1", Instruction: "", InstructionVersion: "" }], health: null, error: null });
  const r = await post({ mode: "trial", instruction_version: "" });
  assert.deepEqual([r.status, r.error, rows.length], [409, "no_instruction", 0]);
});

const PROBLEM = "analyst.instruction: 9000 байт, не больше 8192 — инструкция не применена";
const dropped = async () => ({ rules: [{ ID: "r-1", Instruction: "", InstructionVersion: "", InstructionProblem: PROBLEM }], health: null, error: null });

test("отброшенная движком инструкция: агент и человек видят причину, а не «инструкции нет»", async () => {
  mocks.queries.engineRules = dropped;
  const headers = { authorization: `Bearer ${process.env.ARGUS_API_TOKEN = "read-" + "a".repeat(40)}` };
  const one = await assertOpenAPIResponse("/api/incidents/{id}/triage", await GET(new Request("http://x/", { headers }), { params: Promise.resolve({ id: "INC-7" }) }));
  assert.deepEqual([one.instruction, one.instruction_problem], [null, PROBLEM]);
  const queue = await assertOpenAPIResponse("/api/incidents/trial", await trialGET(new Request("http://x/api/incidents/trial?rule=r-1", { headers })));
  assert.deepEqual([queue.instruction_version, queue.instruction_problem], ["", PROBLEM]);
  status("closed");
  const r = await post({ mode: "trial", instruction_version: "" });
  assert.equal(r.error, "no_instruction");
  assert.ok(r.detail?.includes(PROBLEM));
  const card = html(React.createElement(AgentVerdictPanel, { verdicts: [], instruction: null, problem: PROBLEM, now: new Date() }));
  assert.ok(card.includes(PROBLEM));
  assert.equal(html(React.createElement(AgentVerdictPanel, { verdicts: [], instruction: null, now: new Date() })), "", "прежний движок поля не присылает");
});

test("GET мимо proxy сам продлевает куку сессии", async () => {
  process.env.ARGUS_SESSION_IDLE_HOURS = "2"; // иначе потолок SSO-сессии (12 ч) продлевать не даёт
  const t0 = Math.floor(Date.now() / 1000) - 3600;
  const old = await auth.signSessionToken("sso:slide", "analyst", true, t0, t0);
  mocks.jar.set(auth.SESSION_COOKIE, old);
  try {
    assert.equal((await GET(new Request("http://x/"), { params: Promise.resolve({ id: "INC-7" }) })).status, 200);
    assert.notEqual(mocks.jar.get(auth.SESSION_COOKIE), old);
  } finally {
    mocks.jar.clear();
    delete process.env.ARGUS_SESSION_IDLE_HOURS;
  }
});

test("20 выводов на инцидент: предел держится и при одновременных запросах, повтор записанного проходит", async () => {
  for (let i = 0; i < 19; i++) assert.equal((await post({ summary: `вывод ${i}` })).status, 201);
  const got = await Promise.all([19, 20, 21].map((i) => post({ summary: `вывод ${i}` })));
  assert.deepEqual(got.map((r) => r.error ?? "ok").sort(), ["ok", "too_many_verdicts", "too_many_verdicts"]);
  assert.equal(rows.length, 20);
  const again = await post({ summary: "вывод 0" });
  assert.deepEqual(again, { status: 201, id: rows[0].session_id, incident_id: "INC-7", mode: "live" });
  assert.equal(rows.length, 20);
});

test("запись не удалась — 503 и строка .failed в журнале; очередь инцидента не застревает", async () => {
  failInsert = true;
  assert.equal((await post()).status, 503);
  assert.deepEqual(mocks.audit.map((a) => a.action), ["triage.verdict", "triage.verdict.failed"]);
  failInsert = false;
  assert.equal((await post()).status, 201);
});

test("тело больше предела: чтение прекращается сразу, что бы ни говорил Content-Length", async () => {
  for (const headers of [{}, { "content-length": "10" }] as Record<string, string>[]) {
    let sent = 0, cancelled = false;
    const chunk = new Uint8Array(16 * 1024).fill(32);
    const body = new ReadableStream<Uint8Array>({
      pull(c) {
        // Конец есть, чтобы код без предела дочитал и упал на проверке, а не завис.
        if (sent >= 8 * 1024 * 1024) return c.close();
        sent += chunk.length;
        c.enqueue(chunk);
      },
      cancel() { cancelled = true; },
    });
    assert.equal((await send({ body, duplex: "half", headers })).status, 413);
    assert.ok(cancelled && sent <= VERDICT_MAX_BYTES + 4 * chunk.length, `прочитано ${sent}`);
  }
});

test("неверный тип agent или instruction_version — 422, а не исключение", async () => {
  const noPrimitive = { toString: 1, valueOf: 1 };
  for (const over of [{ agent: noPrimitive }, { instruction_version: noPrimitive }, { agent: 5 }, { instruction_version: [V] }]) {
    const r = await post(over);
    assert.deepEqual([r.status, r.error], [422, "invalid_verdict"], JSON.stringify(over));
    assert.match(r.problems!.join(), new RegExp(`^${Object.keys(over)[0]}:`));
  }
});

test("управляющие символы из имени в журнале показаны кодом и не мешают записать вывод", async () => {
  assert.equal((await post({ summary: "вход ok\u202egnp\r\nдалее\u0000", checks: [{ check: "имя\u200b", finding: "x" }], missing: ["\ud800"] })).status, 201);
  const doc = JSON.parse(rows[0].verdict_json) as { summary: string; checks: { check: string }[]; missing: string[] };
  assert.deepEqual([doc.summary, doc.checks[0].check, doc.missing], ["вход ok[U+202E]gnp\nдалее[U+0000]", "имя[U+200B]", ["\ufffd"]]);
  assert.ok(parseAgentVerdict(good({ summary: "\u202e" + "x".repeat(1999) })).doc, "предел считается по присланному тексту");
  assert.ok(parseAgentVerdict(good({ summary: "x".repeat(2001) })).problems);
});

test("инструкция правила: один запрос каталога, без /healthz", async () => {
  // Настоящий модуль запросов, а не подмена из _next-mock.
  const { spawnSync } = await import("node:child_process");
  const script = `
    const urls = [];
    globalThis.fetch = async (u) => { urls.push(new URL(u).pathname); if (String(u).endsWith("/healthz")) throw new Error("healthz"); return Response.json([{ ID: "r-1", Instruction: "Проверь", InstructionVersion: "${V}" }]); };
    require("./src/lib/agent-triage").ruleInstruction("r-1").then((i) => console.log(JSON.stringify({ urls, i })), (e) => console.log(JSON.stringify({ urls, error: String(e) })));`;
  const r = spawnSync(process.execPath, ["--require", "tsx/cjs", "--require", "./tests/_server-only-hook.cjs", "-e", script], { cwd: `${__dirname}/..`, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout.trim().split("\n").at(-1)!), { urls: ["/rules"], i: { instruction: { text: "Проверь", version: V }, problem: "" } });
});

const trialRow = (n: number, verdict: string, disposition: string): TrialRow =>
  ({ incident_id: `INC-${n}`, rule_id: "r", rule_title: "R", instruction_version: V, agent: "a", verdict, summary: "", disposition });

test("сводка 40 000 инцидентов считается линейно", () => {
  const n = 40_000;
  const rows = Array.from({ length: n }, (_, i) => trialRow(i, ["false_positive", "true_positive", "undetermined"][i % 3], "malicious"));
  const started = process.cpuUsage();
  const [r] = assembleTrial(rows);
  const { user, system } = process.cpuUsage(started);
  assert.deepEqual([r.total, r.missed + r.agreement.k + r.undecided_threats], [n, n]);
  assert.ok(user + system < 1_000_000, `${(user + system) / 1000} мс процессора`);
});

test("раскрывающиеся блоки: видимый маркер внутри <summary>, поворачивается вместе с <details>", () => {
  const reports = assembleTrial([trialRow(1, "false_positive", "malicious")]);
  const pages = [
    html(React.createElement(TrialReports, { reports })),
    html(React.createElement(AgentVerdictPanel, { verdicts: [], instruction: { text: "Проверь", version: V }, now: new Date() })),
    html(React.createElement(AgentVerdictPanel, {
      verdicts: [{ id: "1", agent: "a", created_at: "2026-01-01 00:00:00", verdict: Object.keys(AGENT_VERDICTS)[0], confidence: 0.9, instruction_version: V, summary: "s", checks: [], missing: [] }],
      instruction: { text: "Проверь", version: V }, now: new Date() })),
  ];
  for (const page of pages) {
    const [, details, summary] = /<details([^>]*)><summary[^>]*>(.*?)<\/summary>/.exec(page) ?? [];
    assert.match(details, /class="(?:[^"]* )?group[ "]/);
    assert.match(summary, /^<span aria-hidden="true" class="[^"]*group-open:rotate-90[^"]*">›<\/span>/, "маркер не читается вслух, <summary> нативный — фокус и Enter работают");
  }
});
