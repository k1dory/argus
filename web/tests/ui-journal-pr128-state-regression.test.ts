/* eslint-disable @typescript-eslint/no-require-imports -- моки до импорта страниц */
import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import Module from "node:module";
import type { ReactElement, ReactNode } from "react";
import { mergeTail, type JournalEvent } from "../src/lib/shared/journal";
import { html, routerCalls } from "./_render";

const React = require("react") as typeof import("react");
const { SearchForm } = require("../src/components/console/search-form");
const { JournalFilterBar } = require("../src/components/console/journal/filter-bar");
const { RangePicker } = require("../src/components/console/range-picker");
const { EventFeed } = require("../src/components/console/journal/event-feed");
const { FeedDay } = require("../src/components/console/feed");
type Element = ReactElement<Record<string, unknown>>;
type Page = (p: { searchParams: Promise<Record<string, string>> }) => Promise<unknown>;

const authFile = require.resolve("../src/lib/auth");
const cache = (Module as unknown as { _cache: Record<string, Module> })._cache;
const previousAuth = cache[authFile];
const authMock = new Module(authFile);
authMock.loaded = true;
authMock.exports = {
  requirePageSession: async () => ({ user: "review", role: "viewer" }),
  getSession: async () => ({ user: "review", role: "viewer" }),
};
cache[authFile] = authMock;
const JournalPage = require("../src/app/(console)/events/page").default as Page;
const SearchPage = require("../src/app/(console)/search/page").default as Page;
if (previousAuth) cache[authFile] = previousAuth;
else delete cache[authFile];

function nodes(node: unknown): Element[] {
  if (Array.isArray(node)) return node.flatMap(nodes);
  if (!React.isValidElement<Record<string, unknown>>(node)) return [];
  return [node, ...nodes(node.props.children)];
}

function find(node: unknown, predicate: (e: Element) => boolean): Element {
  const result = nodes(node).find(predicate);
  assert.ok(result, "нужный элемент присутствует в настоящем дереве страницы");
  return result;
}

function call(node: Element, handler: string, ...args: unknown[]): void {
  const fn = node.props[handler];
  assert.equal(typeof fn, "function");
  (fn as (...args: unknown[]) => void)(...args);
}

function pushed(): URL {
  const last = routerCalls.at(-1);
  assert.ok(last && last.startsWith("push "), "последний вызов роутера — push");
  return new URL(last.slice(5), "http://test.invalid");
}

function mockData(t: TestContext): void {
  routerCalls.length = 0;
  t.mock.method(globalThis, "fetch", async (_input: unknown, init?: RequestInit) => {
    const sql = String(init?.body ?? "");
    const rows = sql.includes("{seal:UInt32}")
      ? [{ n: "2026-11-27 10:00:00" }]
      : sql.includes("toStartOfInterval")
        ? [{ bucket: "2026-11-27 10:00:00", low: 3, high: 2, critical: 0 }]
        : [];
    return new Response(rows.map((row) => JSON.stringify(row)).join("\n"));
  });
}

/**
 * Как в существующих тестах обработчиков: настоящий компонент и его callbacks,
 * состояние между рендерами сохраняется по type/key. Дочерние компоненты
 * не исполняются; useRouter получает настоящий тестовый контекст из _render.
 */
function renderer(t: TestContext) {
  type Frame = { key: Element["key"]; values: unknown[] };
  const frames = new Map<unknown, Frame>();
  let active: Frame;
  let slot = 0;
  t.mock.method(React, "useState", ((initial: unknown) => {
    const frame = active;
    const i = slot++;
    if (!(i in frame.values)) {
      frame.values[i] = typeof initial === "function" ? initial() : initial;
    }
    return [frame.values[i], (next: unknown) => {
      frame.values[i] = typeof next === "function" ? next(frame.values[i]) : next;
    }];
  }) as typeof React.useState);
  t.mock.method(React, "useTransition",
    (() => [false, (run: () => void) => run()]) as typeof React.useTransition);

  return (element: Element, url: URL): Element => {
    let frame = frames.get(element.type);
    if (!frame || frame.key !== element.key) {
      frame = { key: element.key, values: [] };
      frames.set(element.type, frame);
    }
    active = frame;
    slot = 0;
    let tree!: Element;
    function Capture() {
      tree = (element.type as (props: Element["props"]) => Element)(element.props);
      return null;
    }
    html(React.createElement(Capture), url.pathname, url.search.slice(1));
    return tree;
  };
}

const load = (page: Page, url: URL) =>
  page({ searchParams: Promise.resolve(Object.fromEntries(url.searchParams)) });

test("PR128: вкладка «Только важное» сохраняется после уточнения запроса", async (t) => {
  mockData(t);
  const render = renderer(t);
  const url = new URL("http://test.invalid/events?level_max=4");
  let page = await load(JournalPage, url);
  render(find(page, (n) => n.type === JournalFilterBar), url);
  const tabs = find(page, (n) => n.props.label === "Фильтр ленты");
  const next = new URL((tabs.props.flag as { href: string }).href, url);
  assert.equal(next.searchParams.get("level_min"), "5");
  assert.equal(next.searchParams.get("level_max"), null);

  page = await load(JournalPage, next);
  const element = find(page, (n) => n.type === JournalFilterBar);
  let form = render(element, next);
  call(find(form, (n) => n.props.id === "journal-q"), "onChange",
    { target: { value: "actor:alice" } });
  form = render(element, next);
  call(form, "onSubmit", { preventDefault() {} });

  assert.equal(pushed().searchParams.get("q"), "actor:alice");
  assert.equal(pushed().searchParams.get("level_min"), "5");
  assert.equal(pushed().searchParams.get("level_max"), null);
});

test("PR128: выбор периода поиска сохраняет неотправленный запрос", async (t) => {
  mockData(t);
  const render = renderer(t);
  const url = new URL("http://test.invalid/search?index=events&range=24h&q=sshd");
  let page = await load(SearchPage, url);
  const form = render(find(page, (n) => n.type === SearchForm), url);
  const draft = "sshd actor:alice";
  call(find(form, (n) => n.props.id === "search-q"), "onChange",
    { target: { value: draft } });
  const picker = render(find(page, (n) => n.type === RangePicker), url);
  call(find(picker, (n) => React.Children.toArray(n.props.children as ReactNode)
    .includes("7 дней")), "onClick");
  const next = pushed();
  assert.equal(next.searchParams.get("range"), "7d");

  page = await load(SearchPage, next);
  const updated = render(find(page, (n) => n.type === SearchForm), next);
  assert.equal(find(updated, (n) => n.props.id === "search-q").props.value, draft);
  call(updated, "onSubmit", { preventDefault() {} });
  assert.equal(pushed().searchParams.get("q"), draft);
  assert.equal(pushed().searchParams.get("range"), "7d");
});

test("PR128: позднее событие в live-tail не создаёт одинаковые ключи групп", (t) => {
  const render = renderer(t);
  const event = (id: string, time: string): JournalEvent => ({
    id, time, received: "2026-11-27 00:01:05", severity: 3,
    source: "linux.auth", source_class: "syslog", vendor: "", product: "",
    action: "auth.login", outcome: "success", actor_name: "root", actor_kind: "user",
    object: "", node: "bastion", session_id: "", src_ip: "", src_port: 0,
    dst_ip: "", dst_port: 0, proto: "", bytes: 0, packets: 0,
    value: 0, unit: "", pii: 0, attrs: {}, raw: "",
  });
  const initial = [
    event("1", "2026-11-27 00:00:30"),
    event("2", "2026-11-26 23:58:00"),
  ];
  const merged = mergeTail(
    { rows: initial, seen: new Set(initial.map((e) => e.id)) },
    [event("3", "2026-11-26 23:59:00")], 500,
  );
  const tree = render(React.createElement(EventFeed, {
    initial: merged.rows, incidents: {}, filters: { q: "", range: "24h" },
    cursor: "", liveAllowed: true, engineUp: true,
  }), new URL("http://test.invalid/events"));
  const groups = nodes(tree).filter((n) => n.type === FeedDay);
  assert.deepEqual(groups.flatMap((g) => nodes(g)
    .filter((n) => n.props.e)
    .map((n) => (n.props.e as JournalEvent).id)).sort(), ["1", "2", "3"]);
  assert.equal(new Set(groups.map((g) => g.key)).size, groups.length,
    "вчера / сегодня / вчера — разные соседние группы, key не должен совпадать");
});

for (const path of ["search", "events"] as const) {
  test("PR128: сброс применённого интервала очищает форму /" + path, async (t) => {
    mockData(t);
    const render = renderer(t);
    const pageFn = path === "search" ? SearchPage : JournalPage;
    const formType = path === "search" ? SearchForm : JournalFilterBar;
    const dates = (tree: Element) =>
      nodes(tree).filter((n) => n.props.type === "datetime-local");
    const draft = ["2026-11-27T09:00", "2026-11-27T11:00"];
    let url = new URL("http://test.invalid/" + path + "?index=events");
    let page = await load(pageFn, url);
    let element = find(page, (n) => n.type === formType);
    let form = render(element, url);

    dates(form).forEach((input, i) =>
      call(input, "onChange", { target: { value: draft[i] } }));
    form = render(element, url);
    call(form, "onSubmit", { preventDefault() {} });
    url = pushed();
    assert.equal(url.searchParams.get("from"), draft[0]);
    assert.equal(url.searchParams.get("to"), draft[1]);

    page = await load(pageFn, url);
    form = render(find(page, (n) => n.type === formType), url);
    assert.deepEqual(dates(form).map((n) => n.props.value), draft);
    const reset = find(page, (n) =>
      n.props.children === "сбросить интервал" ||
      String(n.props["aria-label"] ?? "").startsWith("Убрать фильтр: интервал UTC"));
    url = new URL(String(reset.props.href), url);
    assert.equal(url.searchParams.has("from"), false);
    assert.equal(url.searchParams.has("to"), false);

    page = await load(pageFn, url);
    element = find(page, (n) => n.type === formType);
    form = render(element, url);
    assert.deepEqual(dates(form).map((n) => n.props.value), ["", ""]);
    call(form, "onSubmit", { preventDefault() {} });
    assert.equal(pushed().searchParams.has("from"), false);
    assert.equal(pushed().searchParams.has("to"), false);
  });
}

test("PR128: ссылки крайних столбиков не расширяют интервал поиска", async (t) => {
  mockData(t);
  const url = new URL("http://test.invalid/search?index=events&from=2026-11-27T10:01&to=2026-11-27T11:37");
  const page = await load(SearchPage, url);
  const expand = (element: Element) =>
    (element.type as (props: Element["props"]) => unknown)(element.props);
  const results = find(page, (n) => n.props.plan !== undefined && Array.isArray(n.props.rows));
  const series = find(expand(results), (n) =>
    n.props.seriesP !== undefined && n.props.bucketMinutes !== undefined);
  const chart = find(await expand(series), (n) => Array.isArray(n.props.bars));
  const markup = html(chart, url.pathname, url.search.slice(1));
  const links = [...markup.matchAll(/<a\b[^>]*href="([^"]+)"/g)]
    .map((match) => new URL(match[1].replace(/&amp;/g, "&"), url));
  assert.ok(links.length > 1);
  const ms = (u: URL, key: string) => {
    const value = u.searchParams.get(key);
    assert.ok(value);
    return Date.parse(value + "Z");
  };
  assert.ok(ms(links[0], "from") >= ms(url, "from"),
    "первый столбик не должен возвращать события до выбранного начала");
  assert.ok(ms(links.at(-1)!, "to") <= ms(url, "to"),
    "последний столбик не должен возвращать события после выбранного конца");
});
