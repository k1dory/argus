/* eslint-disable @typescript-eslint/no-require-imports -- моки до импорта страницы */
import { test } from "node:test";
import assert from "node:assert/strict";
import Module from "node:module";
import type { ReactElement } from "react";
import type { JournalEvent } from "../src/lib/shared/journal";
import { installNextMocks } from "./_next-mock";
import { html, stripTags } from "./_render";
import { addQueryTerm } from "../src/lib/shared/query-fields";
import { parseQuery } from "../src/lib/shared/search-query";

installNextMocks();
const React = require("react") as typeof import("react");
const { EventFeed } = require("../src/components/console/journal/event-feed") as typeof import("../src/components/console/journal/event-feed");
const { QuerySyntaxHelp } = require("../src/components/console/query-syntax") as typeof import("../src/components/console/query-syntax");
const { buildWhere } = require("../src/lib/search") as typeof import("../src/lib/search");

const authFile = require.resolve("../src/lib/auth");
const cache = (Module as unknown as { _cache: Record<string, Module> })._cache;
const previousAuth = cache[authFile];
const authMock = new Module(authFile);
authMock.loaded = true;
authMock.exports = { requirePageSession: async () => ({ user: "review", role: "viewer" }) };
cache[authFile] = authMock;
const JournalPage = (require("../src/app/(console)/events/page") as {
  default: (props: { searchParams: Promise<Record<string, string>> }) => Promise<unknown>;
}).default;
if (previousAuth) cache[authFile] = previousAuth;
else delete cache[authFile];

const NOW = "2026-11-27 10:00:00";
const event: JournalEvent = {
  id: "1", time: NOW, received: NOW, severity: 9,
  source: "linux.auth", source_class: "syslog", vendor: "", product: "",
  action: "auth.login", outcome: "failure", actor_name: "root", actor_kind: "user",
  object: "", node: "bastion", session_id: "", src_ip: "", src_port: 0,
  dst_ip: "", dst_port: 0, proto: "", bytes: 0, packets: 0,
  value: 0, unit: "", pii: 0, attrs: {}, raw: "",
};

function renderEvent(overrides: Partial<JournalEvent> = {}): string {
  return html(React.createElement(EventFeed, {
    initial: [{ ...event, ...overrides }], incidents: {},
    filters: { q: "", range: "24h" }, cursor: "",
    liveAllowed: false, engineUp: true,
  }), "/events");
}

function descendants(node: unknown): ReactElement<Record<string, unknown>>[] {
  if (Array.isArray(node)) return node.flatMap(descendants);
  if (!React.isValidElement<Record<string, unknown>>(node)) return [];
  return [node, ...descendants(node.props.children)];
}

test("PR128: произвольный outcome не ломает рендер журнала", () => {
  assert.match(stripTags(renderEvent({ outcome: "__proto__" })), /__proto__/);
});

test("PR128: вкладки считают данные своих целевых фильтров", async (t) => {
  t.mock.method(globalThis, "fetch", async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname === "/healthz") return Response.json({});
    const sql = String(init?.body ?? "");
    let rows: Record<string, unknown>[] = [];
    if (sql.includes("{seal:UInt32}")) rows = [{ n: NOW }];
    if (sql.includes("toStartOfInterval(ts")) {
      const bound = url.searchParams.get("param_p0");
      // В окне три события уровня 2 и два уровня 6.
      const low = bound === "5" || bound === "8" ? 0 : 3;
      const high = bound === "4" || bound === "8" ? 0 : 2;
      rows = [{ bucket: NOW, low, high, critical: 0 }];
    }
    return new Response(rows.map((row) => JSON.stringify(row)).join("\n"));
  });
  const page = await JournalPage({ searchParams: Promise.resolve({
    level_max: "4", from: "2026-11-27T00:00", to: "2026-11-27T23:59",
  }) });
  const tabs = descendants(page).find((node) => node.props.label === "Фильтр ленты");
  assert.ok(tabs);
  const markup = html(tabs, "/events");
  const links = [...markup.matchAll(/<a\b[^>]*href="([^"]+)"/g)]
    .map((match) => new URL(match[1].replace(/&amp;/g, "&"), "http://test.invalid"));
  assert.ok(links.some((url) =>
    url.searchParams.get("level_min") === "5" && !url.searchParams.has("level_max")),
  "два важных события существуют: вкладка должна оставаться ссылкой");
  assert.match(stripTags(markup), /Только важное 2/);
  assert.match(stripTags(markup), /Все 5/);
});

test("PR128: добавление примера сохраняет литералы существующего запроса", () => {
  const q = 'log:"sudo:  pam_unix" agent:web-01';
  const term = "level>=10";
  assert.deepEqual(parseQuery(addQueryTerm(q, term)), [
    ...parseQuery(q), ...parseQuery(term),
  ]);
});

test("PR128: все кликабельные примеры справки валидны для выбранного индекса", (t) => {
  const useState = React.useState;
  // Открываем справку при SSR; остальные хуки и компоненты настоящие.
  t.mock.method(React, "useState",
    ((initial: unknown) => useState(initial === false ? true : initial)) as typeof React.useState);
  for (const index of ["events", "alerts"] as const) {
    const markup = html(React.createElement(QuerySyntaxHelp, {
      index, onPick: () => undefined,
    }));
    const examples = [...markup.matchAll(/<button\b[^>]*>([^<]+)<\/button>/g)]
      .map((match) => stripTags(match[1]));
    assert.ok(examples.length >= 6, "открытая справка содержит примеры");
    for (const q of examples) {
      assert.equal(buildWhere({ index, q, range: "24h", page: 1 }).error, null,
        index + ": " + q);
    }
  }
});

test("PR128: доступное имя строки сохраняет хост, источник и серьёзность", () => {
  const button = /<button\b([^>]*aria-expanded="false"[^>]*)>([\s\S]*?)<\/button>/
    .exec(renderEvent());
  assert.ok(button);
  // aria-label заменяет имя из содержимого кнопки.
  const label = /\baria-label="([^"]*)"/.exec(button[1])?.[1];
  const name = stripTags(label ?? button[2]);
  assert.match(name, /bastion/);
  assert.match(name, /linux\.auth/);
  assert.match(name, /серьёзность\s+9/i);
});
