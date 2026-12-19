// Повторные запросы консоли (fix/web-request-storm): предзагрузка ссылок только по
// намерению, автообновление без лишних перерисовок, пауза опроса tail после ошибок
// и на скрытой вкладке, краткие строки журнала (сырое событие — по раскрытию) и
// краткие строки очереди инцидентов без лишних count().
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { installNextMocks, loadAuth } from "./_next-mock";
import { intentPrefetch } from "../src/lib/shared/link-prefetch";
import { refreshOnReturn, refreshOnTick } from "../src/lib/shared/auto-refresh";
import { errorStatus, nextStatus, retryDelayMs, RETRY_MAX_MS, TAIL_EVERY_MS, tailStatusText, tailUrl } from "../src/lib/shared/tail-poll";
import { parseRawRef, rawDeferred, rawUrl } from "../src/lib/shared/journal";
import { loadRaw } from "../src/lib/shared/raw-loader";

loadAuth();
installNextMocks();
const API = "a".repeat(40);
process.env.ARGUS_API_TOKEN = API;

/* eslint-disable @typescript-eslint/no-require-imports -- маршруты и запросы грузятся после моков */
const rawRoute = require("../src/app/api/events/raw/route") as { GET: (req: Request) => Promise<Response> };
const tailRoute = require("../src/app/api/events/tail/route") as { GET: (req: Request) => Promise<Response> };
const journal = require("../src/lib/journal") as typeof import("../src/lib/journal");
/* eslint-enable @typescript-eslint/no-require-imports */

test("ссылки: без явного prefetch — не предзагружать до намерения, после — поведение Next; явные true/false не меняются", () => {
  assert.equal(intentPrefetch(undefined, false), false);
  assert.equal(intentPrefetch(null, false), false);
  assert.equal(intentPrefetch("auto", false), false);
  assert.equal(intentPrefetch(undefined, true), null);
  assert.equal(intentPrefetch(false, true), false, "prefetch={false} со страницы не включается наведением");
  assert.equal(intentPrefetch(true, false), true);
});

test("ссылки: next/link напрямую импортирует только обёртка components/console/link", () => {
  const src = path.join(__dirname, "../src");
  const offenders: string[] = [];
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.tsx?$/.test(e.name) && /from "next\/link"/.test(fs.readFileSync(p, "utf8"))) offenders.push(path.relative(src, p));
    }
  };
  walk(src);
  assert.deepEqual(offenders, [path.join("components", "console", "link.tsx")]);
});

test("автообновление: возврат во вкладку обновляет только после полного интервала; ноль отсчёта — не поверх идущего обновления", () => {
  assert.equal(refreshOnReturn(1_000, 20_000, 30), false, "19 с из 30 — продолжаем отсчёт");
  assert.equal(refreshOnReturn(1_000, 31_000, 30), true);
  assert.equal(refreshOnTick(0, true, false), true);
  assert.equal(refreshOnTick(0, true, true), false, "предыдущее обновление ещё идёт");
  assert.equal(refreshOnTick(0, false, false), false, "пауза или фоновая вкладка");
  assert.equal(refreshOnTick(3, true, false), false);
});

test("tail: пауза после ошибок подряд растёт 5 → 10 → 20 → 40 → 60 с и сбрасывается успешным тактом; подпись говорит реальную паузу", () => {
  assert.equal(retryDelayMs(0), TAIL_EVERY_MS);
  assert.deepEqual([1, 2, 3, 4, 5, 9].map(retryDelayMs), [5_000, 10_000, 20_000, 40_000, RETRY_MAX_MS, RETRY_MAX_MS]);
  const e1 = errorStatus(null, new Error("HTTP 503"));
  const e3 = errorStatus(errorStatus(e1, new Error("HTTP 503")), new Error("HTTP 503"));
  assert.equal(e1.failures, 1);
  assert.equal(e3.failures, 3);
  assert.match(tailStatusText(e3, true, true), /повторим через 20 с/);
  const ok = nextStatus(e3, { added: [], trimmed: 0, pending: 0, throttled: 0 });
  assert.equal(ok.failures, 0);
  assert.equal(ok.error, null);
});

test("tail: лента консоли просит краткие строки (brief=1)", () => {
  const u = new URL(tailUrl({ q: "", range: "24h" }, "2026-10-24 12:00:00|0"), "http://x");
  assert.equal(u.searchParams.get("brief"), "1");
});

test("сырое событие: ключ строки разбирается строго, URL обратим, догружать — только пустой raw при raw_len > 0", () => {
  const ref = { time: "2026-10-24 12:00:00.123", received: "2026-10-24 12:00:01", id: "18446744073709551615" };
  assert.deepEqual(parseRawRef(new URL(rawUrl(ref), "http://x").searchParams), ref);
  assert.deepEqual(parseRawRef(new URLSearchParams({ time: "2026-10-24 12:00:00", received: "2026-10-24 12:00:01", id: "7" })), { time: "2026-10-24 12:00:00", received: "2026-10-24 12:00:01", id: "7" });
  for (const bad of [
    { time: "2026-10-24T12:00:00", received: "2026-10-24 12:00:01", id: "7" },
    { time: "2026-10-24 12:00:00", received: "2026-10-24 12:00:01.5", id: "7" },
    { time: "2026-10-24 12:00:00", received: "2026-10-24 12:00:01", id: "x" },
    { time: "2026-10-24 12:00:00", received: "2026-10-24 12:00:01", id: "99999999999999999999" },
  ]) assert.equal(parseRawRef(new URLSearchParams(bad)), null, JSON.stringify(bad));
  assert.equal(rawDeferred({ raw: "", raw_len: 42 }), true);
  assert.equal(rawDeferred({ raw: "", raw_len: 0 }), false, "источник не передал raw — показываем это, не грузим");
  assert.equal(rawDeferred({ raw: "", }), false, "полная строка API без raw_len");
  assert.equal(rawDeferred({ raw: "x", raw_len: 1 }), false);
});

test("loadRaw: параллельные раскрытия — один запрос; ошибка не запоминается, следующее раскрытие спрашивает снова", async () => {
  const ref = { time: "2026-10-24 12:00:00.000", received: "2026-10-24 12:00:01", id: "7" };
  const memo = new Map<string, Promise<string>>();
  let calls = 0;
  const okFetch = (async () => { calls++; return Response.json({ raw: "line" }); }) as unknown as typeof fetch;
  const [a, b] = await Promise.all([loadRaw(ref, okFetch, memo), loadRaw(ref, okFetch, memo)]);
  assert.equal(a, "line"); assert.equal(b, "line");
  assert.equal(calls, 1);
  await loadRaw(ref, okFetch, memo);
  assert.equal(calls, 1, "повторное раскрытие — из памяти");

  const other = { ...ref, id: "8" };
  const failFetch = (async () => { calls++; return Response.json({ error: "хранилище недоступно" }, { status: 503 }); }) as unknown as typeof fetch;
  await assert.rejects(loadRaw(other, failFetch, memo), /хранилище недоступно/);
  await new Promise((r) => setImmediate(r));
  assert.equal(memo.has(rawUrl(other)), false);
  assert.equal(await loadRaw(other, okFetch, memo), "line");
});

const rawReq = (qs: string, token?: string) => new Request(`http://x/api/events/raw?${qs}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
const RAW_QS = new URLSearchParams({ time: "2026-10-24 12:00:00.123", received: "2026-10-24 12:00:01", id: "7" }).toString();

test("GET /api/events/raw: 401 без сессии, 400 на плохой ключ, 200 — raw с private-кэшем, 404 — строки нет, 503 — хранилище", async (t) => {
  assert.equal((await rawRoute.GET(rawReq(RAW_QS))).status, 401);
  assert.equal((await rawRoute.GET(rawReq("time=now&received=x&id=1", API))).status, 400);

  const sent: { sql: string; url: string }[] = [];
  let reply = '{"raw":"<134>sshd: Accepted"}\n';
  t.mock.method(globalThis, "fetch", async (u: unknown, init?: RequestInit) => {
    sent.push({ sql: String(init?.body ?? ""), url: String(u) });
    return new Response(reply, { status: 200 });
  });
  const ok = await rawRoute.GET(rawReq(RAW_QS, API));
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { raw: "<134>sshd: Accepted" });
  const cc = ok.headers.get("cache-control") ?? "";
  assert.match(cc, /^private\b/, "под авторизацией — только частный кэш");
  assert.doesNotMatch(cc, /public/);
  assert.equal(sent.length, 1);
  assert.match(sent[0].sql, /WHERE ts = toDateTime64\(\{time:String\}/, "по первому столбцу ключа сортировки");
  assert.ok(sent[0].url.includes("param_id=7") && !sent[0].sql.includes("12:00:00.123"), "значения — параметрами, не в SQL");

  reply = "";
  const missing = await rawRoute.GET(rawReq(RAW_QS, API));
  assert.equal(missing.status, 404);
  t.mock.restoreAll();
  t.mock.method(globalThis, "fetch", async () => new Response("Code: 159. DB::Exception: Timeout exceeded", { status: 500 }));
  assert.equal((await rawRoute.GET(rawReq(RAW_QS, API))).status, 503);
});

test("журнал: лента и tail с brief выбирают длину raw вместо текста; без brief tail отдаёт raw (контракт API)", async (t) => {
  const sql: string[] = [];
  t.mock.method(globalThis, "fetch", async (_u: unknown, init?: RequestInit) => {
    const s = String(init?.body ?? "");
    sql.push(s);
    if (s.includes("AS n")) return new Response('{"n":"2026-10-24 12:00:00"}\n');
    if (s.includes("ORDER BY ts DESC")) return new Response(JSON.stringify({ time: "2026-10-24 11:59:00.000", received: "2026-10-24 11:59:01", id: "7", severity: 3, source: "s", src_port: 0, dst_port: 0, bytes: 0, packets: 0, pii: 0, raw_len: 120, attrs: {} }) + "\n");
    return new Response("");
  });
  const page = await journal.journalSearch({ q: "", range: "24h" });
  const listSql = sql.find((s) => s.includes("ORDER BY ts DESC")) ?? "";
  assert.match(listSql, /toUInt32\(length\(raw\)\) AS raw_len/);
  assert.doesNotMatch(listSql, /,\s*raw\s+FROM/, "текст raw в ленту не выбирается");
  assert.doesNotMatch(listSql, /AS raw\b/, "алиас raw подменил бы столбец в хеше id");
  assert.equal(page.rows[0].raw, "");
  assert.equal(page.rows[0].raw_len, 120);
  assert.equal(rawDeferred(page.rows[0]), true);

  const CURSOR = encodeURIComponent("2026-10-24 12:00:00|7");
  sql.length = 0;
  await tailRoute.GET(new Request(`http://x/api/events/tail?cursor=${CURSOR}&brief=1`, { headers: { authorization: `Bearer ${API}` } }));
  assert.match(sql.find((s) => s.includes("ORDER BY received_at ASC")) ?? "", /AS raw_len FROM/);
  sql.length = 0;
  await tailRoute.GET(new Request(`http://x/api/events/tail?cursor=${CURSOR}`, { headers: { authorization: `Bearer ${API}` } }));
  const full = sql.find((s) => s.includes("ORDER BY received_at ASC")) ?? "";
  assert.match(full, /, raw FROM/);
  assert.doesNotMatch(full, /raw_len/);
});
