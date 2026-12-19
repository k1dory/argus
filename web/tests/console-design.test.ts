/* eslint-disable @typescript-eslint/no-require-imports -- Next stubs must load before server components */
import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { createElement as h, type ReactNode } from "react";
import { loadAuth } from "./_next-mock";
import { html, resolveServer, stripTags } from "./_render";
import { incidentMarkdown, type WikiIncident, type WikiVerdict } from "../src/lib/shared/incident-wiki";

const auth = loadAuth();
const { default: NetworkPage } = require("../src/app/(console)/network/page") as {
  default: (p: { searchParams: Promise<Record<string, string>> }) => Promise<ReactNode>;
};
const { FeedRow } = require("../src/components/console/feed") as typeof import("../src/components/console/feed");
const { ChainTable } = require("../src/components/console/chain-table") as typeof import("../src/components/console/chain-table");
const { IpEditor } = require("../src/components/console/ip-forms") as typeof import("../src/components/console/ip-forms");
const { IncidentContext } = require("../src/components/console/incident-context") as typeof import("../src/components/console/incident-context");

const counts = { total: "10", checked: "6", listed: "2", passed: "1", stale: "1", proxy: "3", waf: "7", countries: "7" };
const ip = "2001:db8:ffff:ffff:1234:2345:6789:aaaa";
const service = "portal.example";
type Stub = (query: string) => Response | undefined;
async function network(t: TestContext, params: Record<string, string>, role: "viewer" | "analyst" | "admin" = "admin", stub?: Stub) {
  await auth.createSession("sso:design", role, true);
  const sql: string[] = [];
  t.mock.method(globalThis, "fetch", async (_input: unknown, init?: RequestInit) => {
    const query = String(init?.body);
    sql.push(query);
    const stubbed = stub?.(query);
    if (stubbed) return stubbed;
    if (query.includes("console_ip_") || query.includes("incidents_current") || query.includes("FROM identities")) return new Response("");
    if (query.includes("AS regions")) return Response.json({ ...counts, service, ips: 2, regions: [["GB", 7]] });
    if (query.includes("AS last_ts")) return Response.json({
      ...counts, service, ip, latest_ip: ip, last_ts: "2026-12-10 14:31:00", asn: "64501", org: "Сеть Б",
      network_country: "GB", proxy_country: "FR", reputation: "stale", rep_source: "drop", rep_updated: "2026-11-09",
    });
    return Response.json(counts);
  });
  const page = await NetworkPage({ searchParams: Promise.resolve(params) });
  return { markup: html(await resolveServer(page), "/network"), sql };
}

test("ошибочный IP остаётся доступен для исправления, ошибка связана с полем, данные не запрашиваются", async (t) => {
  const { markup, sql } = await network(t, { ip: "192.0.2.1:8080" });
  const field = markup.match(/<input\b[^>]*name="ip"[^>]*>/)?.[0] ?? "";
  assert.match(field, /value="192\.0\.2\.1:8080"/);
  assert.match(field, /aria-invalid="true"/);
  assert.match(field, /aria-describedby="network-error"/);
  assert.ok(markup.includes('id="network-error"'));
  assert.equal(sql.length, 0);
});

test("устаревший список и отсутствие данных учитываются раздельно, охват рассчитан по записям", async (t) => {
  const { markup } = await network(t, { range: "7d" });
  const text = stripTags(markup);
  assert.match(text, /Проверено\s+6 из 10/);
  assert.match(text, /Устаревшая база\s+1.*Без данных\s+3/i);
  assert.match(text, /60\s?%/);
  assert.ok(markup.includes('href="/network?range=7d&amp;listed=1"'));
  assert.ok(markup.includes('href="#addresses"') && markup.includes('id="addresses"'));
  assert.match(text, /Британия.*Франция.*список устарел.*DROP/);
  assert.ok(markup.includes(encodeURIComponent(ip)));
  assert.match(markup, /href="\/events\?[^"]*clientip/);
});

test("при включённом фильтре совпадений обратная ссылка сохраняет сервис, страну и период", async (t) => {
  const { markup, sql } = await network(t, { listed: "1", service, country: "GB", range: "7d" }, "viewer");
  assert.ok(markup.includes('href="/network?range=7d&amp;service=portal.example&amp;country=GB"'));
  assert.doesNotMatch(stripTags(markup), /Пометки команды|карточк[уа] любого IP|Добавить комментарий/i);
  assert.ok(sql.every((s) => !s.includes("console_ip_")));
});

const ndjson = (rows: object[]) => new Response(rows.map((r) => JSON.stringify(r)).join("\n"));
const cardProfile = {
  ip, display: "Шлюз", icon: "server", tags: [], note: "", host: "gw-01.example.local", owner: "i.petrov",
  updated_by: "admin", updated_at: "2026-12-10 14:31:00", revision: "5bb4797a-75ff-4475-ac7b-8cf565e2538a",
};
const cardStub: Stub = (query) => {
  if (query.includes("FROM console_ip_profiles")) return ndjson([cardProfile]);
  if (query.includes("FROM identities")) return ndjson([{ person_id: "i.petrov", display: "Иван Петров", kind: "person", team: "", note: "" }]);
  if (query.includes("count() AS n FROM incidents_current")) return ndjson([{ n: 12 }]);
  if (query.includes("FROM incidents_current")) return ndjson([
    { incident_id: "INC-41", level: "high", status: "new", rule_id: "r-1", rule_title: "Перебор паролей", created_s: "2026-12-10 10:00:00", role: "actor" },
    { incident_id: "INC-40", level: "low", status: "closed", rule_id: "r-2", rule_title: "", created_s: "2026-12-09 10:00:00", role: "node" },
  ]);
};

test("карточка IP: хост, ответственный из паспорта и вычисленные инциденты со ссылками", async (t) => {
  for (const role of ["analyst", "admin"] as const) {
    const { markup, sql } = await network(t, { ip }, role, cardStub);
    const text = stripTags(markup);
    assert.match(text, /Хост\s*gw-01\.example\.local/);
    assert.match(text, /Ответственный\s*Иван Петров\s*i\.petrov/);
    assert.ok(markup.includes('href="/actors/i.petrov"'));
    assert.match(text, /Инциденты · 12/);
    assert.ok(markup.includes('href="/incidents/INC-41"') && markup.includes('href="/incidents/INC-40"'));
    assert.match(text, /Перебор паролей.*субъект.*INC-41/);
    assert.match(text, /r-2.*узел.*INC-40/);
    assert.ok(markup.includes(`href="/incidents?q=${encodeURIComponent(ip)}"`));
    // Комментировать может аналитик, менять поля карточки — только администратор.
    assert.match(markup, /name="body"/);
    assert.equal(/Изменить карточку/.test(text), role === "admin");
    // Справочник персон для выбора ответственного читает только редактор.
    assert.equal(sql.some((q) => q.includes("ORDER BY display, person_id")), role === "admin");
    const incidents = sql.filter((q) => q.includes("incidents_current"));
    assert.equal(incidents.length, 2);
    for (const q of incidents) assert.match(q, /toIPv6OrNull\(actor_name\) = toIPv6\(\{ip:String\}\)/);
  }
});

test("пустая карточка оставляет место трафику и предлагает явное добавление пометки", async (t) => {
  const { markup } = await network(t, { ip });
  assert.match(stripTags(markup), /Добавить пометку/);
  assert.doesNotMatch(markup, /name="(?:tags|display|revision)"/);
  assert.ok(markup.includes('aria-label="Скопировать ip ' + ip + '"'));
  assert.match(markup, /name="body"/);
});

test("ошибка в метках не сбрасывает выбранную иконку при автоматическом reset формы", (t) => {
  const react = require("react") as typeof import("react");
  t.mock.method(react, "useState", (value: unknown) => [value === false ? true : value, () => undefined]);
  t.mock.method(react, "useRef", (current: unknown) => ({ current }));
  t.mock.method(react, "useEffect", () => undefined);
  t.mock.method(react, "useActionState", () => [{ error: "Укажите до 6 меток" }, () => undefined, false]);
  const editor = IpEditor({ ip, profile: null, persons: [] });
  const form = editor.type(editor.props);
  const reset = new Event("reset", { cancelable: true });
  form.props.onReset?.(reset);
  assert.ok(reset.defaultPrevented, "иначе браузер восстановит иконку с первой отрисовки");
});

test("критичное предупреждение и пояснение доступны полностью без наведения", () => {
  const row = html(h(FeedRow, { flagged: true, title: "Движок не отвечает", meta: ["Новые инциденты не создаются"] }));
  assert.doesNotMatch(row, /\btruncate\b/);
  assert.match(stripTags(row), /Движок не отвечает Новые инциденты не создаются/);
});

test("в узкой цепочке сохраняются название действия, длинное значение и копирование", () => {
  const detail = "request-" + "a".repeat(90);
  const chain = [`10:00:00  linux.auth        bastion        login.failed             ${detail}`, "→ проверено"];
  const markup = html(h(ChainTable, { chain, date: "2026-12-10" }));
  assert.match(markup, /data-label="Действие"/);
  assert.ok(markup.includes('aria-label="Скопировать значение ' + detail + '"'));
  assert.ok(markup.includes(detail + "</button>"));
  assert.doesNotMatch(markup, /\btruncate\b/);
  assert.match(markup, /colspan="5"/i);
});

test("одинаковое обогащение не повторяется в досье, отличающееся и экспорт сохраняются", () => {
  const line = "Репутация IP · проверено событий 6 из 10, совпадений 2";
  const incident = { incident_id: "INC-1", rule_title: "Проверка", rule_id: "r", level: "low", status: "new",
    owner: "", created_at: "", note: "", enrichment: [line] } as const;
  const verdict: WikiVerdict = { summary_ru: "Рекомендация", shown: 1, error: "", model: "test", profile: "laya",
    evaluated_at: "", evidence: [line, "Другая запись"], first_action: "Уточнить" };
  const wiki = (inc: WikiIncident, mode: { console?: boolean; blind?: boolean }) => incidentMarkdown(inc, verdict, [], [], mode);
  assert.doesNotMatch(wiki(incident, { console: true }), /совпадений 2/);
  assert.match(wiki(incident, { console: true }), /Другая запись/);
  assert.match(wiki(incident, {}), /совпадений 2/);
  assert.match(wiki({ ...incident, enrichment: [] }, { console: true }), /совпадений 2/);
  assert.doesNotMatch(wiki(incident, { console: true, blind: true }), /Рекомендация|Другая запись/);
});

test("контекст отделяет основания от результатов и сохраняет старые и незнакомые строки", () => {
  const lines = [
    "Основание правила · Проверьте согласованные работы. В текущем окне WAF пропустил 2.",
    "Репутация IP · проверено событий 4 из 6. Среди совпадений WAF пропустил 1.",
    "Репутация IP · проверено событий 1 из 1", "CMDB · <test>",
  ];
  const markup = html(h(IncidentContext, { lines }));
  assert.equal(markup.match(/<details\b/g)?.length, 2);
  assert.match(markup, /Проверьте согласованные работы\.<\/p>.*<details.*В текущем окне WAF пропустил 2\./);
  assert.match(markup, /проверено событий 4 из 6\.<\/p>.*<details.*Среди совпадений WAF пропустил 1\./);
  assert.ok(markup.includes(lines[2]));
  assert.ok(markup.includes("CMDB · &lt;test&gt;"));
});
