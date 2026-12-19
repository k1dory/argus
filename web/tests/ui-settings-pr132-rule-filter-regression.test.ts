/* eslint-disable @typescript-eslint/no-require-imports -- real queries before Next mocks */
import { test } from "node:test";
import assert from "node:assert/strict";
import { installNextMocks, loadAuth } from "./_next-mock";
import { html, stripTags } from "./_render";

// Separate file: loading real queries can also populate tsx's ESM cache.
process.env.CLICKHOUSE_URL = "http://pr132-clickhouse.invalid";
const queries = require("../src/lib/argus-queries") as typeof import("../src/lib/argus-queries");
const mocks = installNextMocks();
const auth = loadAuth();
process.env.ENGINE_URL = "http://pr132-engine.invalid";
Object.assign(mocks.queries, {
  engineRules: queries.engineRules,
  rulesFalsePositives: queries.rulesFalsePositives,
  incidentsList: queries.incidentsList,
});

test("PR132: rule count link reaches both SQL queries as an exact rule filter", async (t) => {
  const id = "ssh.bruteforce";
  const sent: { sql: string; params: URLSearchParams }[] = [];
  t.mock.method(globalThis, "fetch", async (input: URL | string | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.hostname === "pr132-engine.invalid") {
      if (url.pathname === "/rules") return Response.json([{
        ID: id, Title: "SSH", Level: "high", File: "ssh.yml",
        Tags: [], Threshold: true, Profile: "",
      }]);
      if (url.pathname === "/healthz") {
        return Response.json({ last_run: new Date().toISOString(), incidents_created: 1 });
      }
      throw new Error("Unexpected engine request");
    }
    assert.equal(url.hostname, "pr132-clickhouse.invalid");
    const sql = String(init?.body ?? "");
    sent.push({ sql, params: url.searchParams });
    if (sql.includes("AS fp") && sql.includes("GROUP BY rule_id")) {
      return new Response(JSON.stringify({
        rule_id: id, total: "1", fp: "0", closed: "0", title: "SSH", level: "high",
      }) + "\n");
    }
    return new Response(sql.includes("count() AS c") ? '{"c":"0"}\n' : "");
  });
  await auth.createSession("sso:pr132-rule-filter", "analyst", true);
  const rules = require("../src/app/(console)/rules/page") as typeof import("../src/app/(console)/rules/page");
  const incidents = require("../src/app/(console)/incidents/page") as typeof import("../src/app/(console)/incidents/page");

  const markup = html(await rules.default({
    params: Promise.resolve({}), searchParams: Promise.resolve({}),
  }), "/rules");
  const anchor = (markup.match(/<a\b[\s\S]*?<\/a>/g) ?? [])
    .find((a) => a.includes('title="Инциденты этого правила"'));
  assert.ok(anchor);
  assert.equal(stripTags(anchor), "1");
  const href = anchor.match(/\bhref="([^"]+)"/)?.[1];
  assert.ok(href);
  const target = new URL(href.replace(/&amp;/g, "&"), "https://argus.example");
  assert.equal(target.searchParams.get("range"), "30d");

  sent.length = 0;
  await incidents.default({
    params: Promise.resolve({}),
    searchParams: Promise.resolve(Object.fromEntries(target.searchParams)),
  });
  const listQueries = sent.filter(({ sql }) =>
    // Список очереди добавляет столбец taken (PR129: просрочка по истории take);
    // очередь консоли выбирает краткий набор столбцов вместо * (fix/web-request-storm).
    /^SELECT (?:\*|incident_id, [\w, ]+?)(?:, toUInt8\([\s\S]*?\) AS taken)? FROM incidents_current\b/.test(sql) || /^SELECT count\(\) AS c FROM /.test(sql));
  assert.equal(listQueries.length, 2, "exercise the real list and count queries");
  for (const query of listQueries) {
    const exactRule = /\brule_id\s*=\s*\{(\w+):String\}/.exec(query.sql);
    assert.ok(exactRule,
      "the link must exclude ssh.bruteforce.v2 and matches in actor/node/title");
    assert.equal(query.params.get("param_" + exactRule[1]), id);
  }
});
