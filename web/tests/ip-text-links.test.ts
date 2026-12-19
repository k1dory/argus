/* eslint-disable @typescript-eslint/no-require-imports -- компоненты и страницы загружаются после моков Next */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement, isValidElement, type ReactNode } from "react";
import { loadAuth } from "./_next-mock";
import { html, resolveServer } from "./_render";
import { incidentMarkdown } from "../src/lib/shared/incident-wiki";

const auth = loadAuth();
const { MarkdownBody } = require("../src/components/console/markdown-body") as typeof import("../src/components/console/markdown-body");
const { IncidentWiki } = require("../src/components/console/incident-wiki") as typeof import("../src/components/console/incident-wiki");
const network = require("../src/app/(console)/network/page") as { default: (p: { searchParams: Promise<{ ip: string }> }) => Promise<ReactNode> };
const hrefs = (markup: string) => Array.from(markup.matchAll(/<a\b[^>]*\bhref="([^"]*)"/g), (m) => m[1]);
const wiki = (markdown: string) => html(createElement(IncidentWiki, { id: "INC-7", canEdit: false, markdown }));
const addresses = "Сравнить (192.0.2.1), «2001:0DB8::A» и ::ffff:192.0.2.3.";
const links = ["/network?ip=192.0.2.1", "/network?ip=2001%3Adb8%3A%3Aa", "/network?ip=192.0.2.3"];
const invalid = [
  "host192.0.2.1", "узел-192.0.2.1", "192.0.2.1.example", "192.0.2.1_abc", "192.0.2.1/24", "2001:db8::1/64",
  "192.0.2.1:8080", "[2001:db8::1]:443", "010.0.0.1", "999.1.1.1", "1.2.3.4.5", "bad::ip::1", "fe80::1%eth0",
  "https://192.0.2.1/path", "http://[2001:db8::1]/", "https://example.test/a,192.0.2.1", "/path?ip=192.0.2.1",
].join(" ");

test("только видимое досье получает ссылки, исходный Markdown и экспорт остаются прежними", () => {
  const inc = { incident_id: "INC-7", rule_title: "Тест", rule_id: "r", level: "low", status: "new" as const, owner: "", created_at: "", note: "" };
  const comments = [{ author: "user", created_at: "2026-10-12 12:00:00", body: addresses }];
  const md = incidentMarkdown(inc, null, [], comments, { console: true });
  assert.deepEqual(hrefs(html(createElement(MarkdownBody, null, md))), []);
  const markup = wiki(md);
  assert.deepEqual(hrefs(markup), links);
  assert.match(markup, /\(<a [^>]+>192\.0\.2\.1<\/a>\), «<a [^>]+>2001:0DB8::A<\/a>» и <a [^>]+>::ffff:192\.0\.2\.3<\/a>\./);
  assert.equal(comments[0].body, addresses);
  const exported = incidentMarkdown(inc, null, [], comments);
  assert.ok(exported.includes(addresses));
  assert.doesNotMatch(exported, /\/network\?ip=/);
});

test("Markdown сохраняет разметку и ссылки, пропускает код, URL, CIDR и невалидные адреса", () => {
  const markup = wiki([
    "**192.0.2.1** и [**192.0.2.4**](/events) и `192.0.2.5`",
    "```text\n192.0.2.6\n```",
    "- *2001:db8::A*",
    invalid,
  ].join("\n\n"));
  assert.deepEqual(hrefs(markup).filter((h) => h.startsWith("/network?")), links.slice(0, 2));
  assert.match(markup, /<strong><a [^>]*>192\.0\.2\.1<\/a><\/strong>/);
  assert.match(markup, /<a href="\/events"[^>]*><strong>192\.0\.2\.4<\/strong><\/a>/);
  assert.match(markup, /<code[^>]*>192\.0\.2\.5<\/code>/);
  assert.match(markup, /<pre[^>]*><code[^>]*>192\.0\.2\.6\s*<\/code><\/pre>/);
});

test("вставка ссылок сохраняет фильтры HTML и опасных схем Markdown", () => {
  const markup = wiki('Адрес 192.0.2.1 <img src=x onerror="alert(1)"> [192.0.2.4](javascript:alert(1)) ![192.0.2.2](x)');
  assert.deepEqual(hrefs(markup).filter(Boolean), links.slice(0, 1));
  assert.doesNotMatch(markup, /<img|<script|onerror=|javascript:/i);
});

// На странице раскрываем только серверный компонент карточки, таблица трафика не нужна.
function profile(node: ReactNode): ReactNode {
  if (Array.isArray(node)) return node.map(profile).find(Boolean);
  if (!isValidElement<{ ip?: string; children?: ReactNode }>(node)) return null;
  if (node.props.ip && typeof node.type === "function") return (node.type as (props: unknown) => ReactNode)(node.props);
  return profile(node.props.children);
}

test("комментарий /network остаётся обычным текстом, адреса не вызывают дополнительных запросов", async (t) => {
  await auth.createSession("sso:fixture", "analyst", true);
  const body = addresses + '\n<img src=x onerror="alert(1)"> [192.0.2.8](javascript:alert) `192.0.2.7` ' + invalid;
  const db = t.mock.method(globalThis, "fetch", async (_input: unknown, init?: RequestInit) => {
    if (String(init?.body).includes("FROM console_ip_comments")) {
      return Response.json({ comment_id: "c", author: "tester", body, created_at: "2026-12-10 14:31:00" });
    }
    return new Response("");
  });
  const page = await network.default({ searchParams: Promise.resolve({ ip: "192.0.2.10" }) });
  const markup = html(await resolveServer(await profile(page)), "/network");
  const comment = markup.match(/<ol\b[\s\S]*?<\/ol>/)?.[0];
  assert.ok(comment);
  assert.deepEqual(hrefs(comment), links);
  assert.match(comment, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
  assert.doesNotMatch(comment, /<img|<script|href="javascript:/i);
  // Инциденты адреса — отдельная панель карточки (список и счётчик), к тексту комментария не относятся.
  const queries = db.mock.calls.map((c) => String(c.arguments[1]?.body)).filter((q) => !q.includes("FROM incidents_current"));
  assert.equal(queries.length, 2, "только карточка и комментарии");
});

test("выделение части имени или маски не превращает её в отдельный адрес", () => {
  const markup = wiki("узел**192.0.2.1**, **192.0.2.1**.internal, **192.0.2.1**/24, (**192.0.2.2**).");
  assert.deepEqual(hrefs(markup), ["/network?ip=192.0.2.2"]);
});
