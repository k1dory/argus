/* eslint-disable @typescript-eslint/no-require-imports -- load pages after Next mocks */
import { after, before, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import type { ReactElement } from "react";
import { installNextMocks, loadAuth } from "./_next-mock";
import { html, pageText, stripTags } from "./_render";
import { journalQuery, parseJournalParams } from "../src/lib/shared/journal";
import { parseQuery } from "../src/lib/shared/search-query";
import { reactionView } from "../src/lib/shared/incident-view";

const mocks = installNextMocks();
const auth = loadAuth();
const defaults = { ...mocks.queries };
const card = require("../src/app/(console)/incidents/[id]/page").default as
  (p: { params: Promise<{ id: string }> }) => Promise<ReactElement>;
const queue = require("../src/app/(console)/incidents/page").default as
  (p: { searchParams: Promise<Record<string, string>> }) => Promise<ReactElement>;

const ts = "2026-10-29 10:00:00";
const incident = {
  incident_id: "INC-7", created_at: ts, updated_at: ts,
  first_ts: ts, last_ts: ts, rule_id: "a41c-auth-031",
  rule_title: "SSH brute force", level: "high", status: "new",
  owner: "", note: "", actor_name: "203.0.113.5", node: "bastion",
  tags: [], sources: ["linux.auth"], event_count: 10, pii: 0,
  chain: [], enrichment: [], similar: [],
};
const renderCard = () => card({ params: Promise.resolve({ id: incident.incident_id }) });
const unescapeHref = (s: string) => s.replace(/&amp;/g, "&");

before(async () => {
  await auth.getAuthState();
  const password = fs.readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", password, "AdminPassw0rd."), null);
  assert.ok("password" in await auth.createUser("reviewer", "analyst"));
});
after(() => fs.rmSync(path.dirname(mocks.authFile), { recursive: true, force: true }));
beforeEach(async () => {
  Object.assign(mocks.queries, defaults);
  mocks.jar.clear();
  mocks.queries.incidentGet = async () => ({ ...incident });
  await auth.createSession("reviewer", "analyst");
});

test("PR129: journal link must retain events of an incident grouped by src.ip", async () => {
  // host-ssh-bruteforce.yml groups by src.ip; build() stores that IP as
  // incident.actor_name, while the source event's actor_name is the login.
  const event = { actor_name: "root", src_ip: "203.0.113.5", node: "bastion" };
  const markup = html(await renderCard(), "/incidents/INC-7");
  const link = /href="(\/events\?[^"]+)"[^>]*>Открыть в журнале/.exec(markup);
  assert.ok(link, "the empty chain must offer a journal link");
  const url = new URL(unescapeHref(link[1]), "http://argus.test");
  const filters = parseJournalParams(url.searchParams);
  // Узел не сужает выборку (у сканера по нескольким хостам он лишь первый, см. тест
  // multihost ниже): если задан — только узлом события.
  if (filters.host !== undefined) assert.equal(filters.host, event.node);
  // Ссылка не сужает выборку ни субъектом, ни узлом, ни ключом группировки (см. тесты
  // multihost и host-grouped ниже): только окно времени и источник.
  assert.equal(parseQuery(journalQuery(filters)).filter((t) => t.field === null || t.field === "actor" || t.field === "node").length, 0);
  assert.equal(filters.from, "2026-10-29T09:55");
  assert.equal(filters.to, "2026-10-29T10:05");
  const terms = parseQuery(journalQuery(filters));
  for (const term of terms.filter((t) => t.field === "actor")) {
    assert.equal(term.value, event.actor_name,
      "actor:<source IP> excludes the original SSH events");
  }
});

test("PR129: queue tiles retain the scans=list scope of their counters", async (t) => {
  mocks.queries.incidentQueueStats = async () => ({
    total: 3, criticalOpen: 1, overdue: 0, unassigned: 0, mine: 0,
    scans: { criticalOpen: 2, overdue: 0, unassigned: 0, mine: 0 },
  });
  const markup = html(
    await queue({ searchParams: Promise.resolve({ scans: "list" }) }),
    "/incidents", "scans=list",
  );
  const links = [...markup.matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g)];
  for (const label of ["Критических открытых", "Просрочено реакций", "Без ответственного", "Мои"]) {
    await t.test(label, () => {
      const link = links.find((m) => stripTags(m[2]).startsWith(label + " "));
      assert.ok(link, label);
      if (label === "Критических открытых") assert.match(stripTags(link[2]), /→ 3 /);
      const url = new URL(unescapeHref(link[1]), "http://argus.test");
      assert.equal(url.searchParams.get("scans"), "list",
        "clicking a counter must not remove grouped scan incidents from its scope");
    });
  }
});

test("PR129: IPS without executors is not advertised as enabled autoblocking", async () => {
  mocks.queries.respondStatus = async () => ({
    mode: "ips", mode_from: "console", enabled: false, ttl: "1h",
    allowlist: [], active: [], excluded: [], config_errors: [],
    pending: 0, requested: "ips",
  });
  const text = await pageText(await renderCard());
  assert.match(text, /Блокировка адреса/);
  assert.doesNotMatch(text, /автоблокировка включена/);
});

test("PR129: escalation or assignment is not evidence that somebody took the incident", async (t) => {
  for (const state of [
    { status: "escalated", owner: "" },
    { status: "waiting_owner", owner: "reviewer" },
  ]) {
    await t.test(state.status, () => {
      const reaction = reactionView(
        { created_at: ts, level: "critical", ...state }, null,
        new Date("2026-10-29T12:00:00Z"),
      );
      assert.ok(reaction);
      assert.doesNotMatch(reaction.text, /^В работе/,
        "there is no take event and the workflow still offers Take");
    });
  }
});

test("PR129: journal retains all hosts of a multihost WAF incident", async () => {
  const events = fs.readFileSync(
    path.resolve(__dirname, "../../fixtures/events/waf.ndjson"), "utf8",
  ).trim().split(/\r?\n/).map((line) => JSON.parse(line) as {
    ts: string; node: string; src_ip: string; action: string;
  }).filter((e) => e.src_ip === "198.51.100.77" && e.action === "http.attack");
  assert.ok(new Set(events.map((e) => e.node)).size >= 3);
  mocks.queries.incidentGet = async () => ({
    ...incident, rule_id: "a41c-waf-051", group_by: "src.ip",
    actor_name: "198.51.100.77", node: events[0].node,
    sources: ["waf.modsecurity"], event_count: events.length,
    first_ts: events[0].ts, last_ts: events.at(-1)!.ts,
  });
  const markup = html(await renderCard(), "/incidents/INC-7");
  const link = /href="(\/events\?[^"]+)"[^>]*>Открыть в журнале/.exec(markup);
  assert.ok(link);
  const filters = parseJournalParams(
    new URL(unescapeHref(link[1]), "http://argus.test").searchParams,
  );
  const hosts = parseQuery(journalQuery(filters)).filter((t) => t.field === "node");
  for (const event of events) {
    for (const host of hosts) {
      assert.equal(host.value, event.node,
        "the link must retain events from every host in the incident");
    }
  }
});

test("PR129: an earlier take does not mean the new owner accepted a transfer", () => {
  // Anna took the incident at 10:05; it was then assigned to reviewer.
  const view = reactionView(
    { created_at: ts, level: "critical", status: "waiting_owner", owner: "reviewer" },
    "2026-10-29 10:05:00", new Date("2026-10-29T12:00:00Z"),
  );
  assert.ok(view);
  assert.doesNotMatch(view.text, /В работе у reviewer/,
    "the new owner has not taken the incident yet");
  assert.match(view.text, /в срок/, "the first-response SLA must remain satisfied");
});

test("PR129: truncated history must not replace the first-response SLA", async () => {
  mocks.queries.incidentGet = async () => ({
    ...incident, level: "critical", status: "observing", owner: "reviewer",
  });
  // Revision 1: Anna took at 10:05, before the 10:15 deadline.
  // Revision 2: assignment to reviewer. Both are outside the latest 200.
  mocks.queries.incidentFirstResponse = async () => "2026-10-29 10:05:00";
  mocks.queries.incidentStateHistory = async () =>
    Array.from({ length: 200 }, (_, i) => ({
      event_id: "state-" + (i + 3),
      revision: i + 3,
      changed_at: new Date(Date.parse("2026-10-29T10:20:00Z") + i * 1000).toISOString(),
      actor: "reviewer", owner: "reviewer", reason: "",
      kind: i === 0 ? "take" : "status",
      status: i % 2 === 0 ? "in_progress" : "observing",
    }));

  const text = stripTags(html(await renderCard(), "/incidents/INC-7"));
  assert.match(text, /— в срок/);
  assert.doesNotMatch(text, /реакция позже срока/);
});

test("PR129: host-grouped SSH journal retains events for other logins", async () => {
  // a41c-auth-030 groups 20 failures by node. build() keeps the first
  // non-empty event actor_name, which is not the common grouping key.
  const events = Array.from({ length: 20 }, (_, i) => ({
    actor_name: i === 0 ? "root" : "deploy",
    node: "bastion", src_ip: "203.0.113.5", action: "rule.5763",
  }));
  mocks.queries.incidentGet = async () => ({
    ...incident, rule_id: "a41c-auth-030", sources: ["wazuh.agents"],
    actor_name: events[0].actor_name, node: events[0].node,
    event_count: events.length,
  });
  const markup = html(await renderCard(), "/incidents/INC-7");
  const link = /href="(\/events\?[^"]+)"[^>]*>Открыть в журнале/.exec(markup);
  assert.ok(link);
  const filters = parseJournalParams(
    new URL(unescapeHref(link[1]), "http://argus.test").searchParams,
  );
  const terms = parseQuery(journalQuery(filters));
  for (const event of events) {
    if (filters.host) assert.equal(filters.host, event.node);
    for (const term of terms.filter((t) => t.field === "actor")) {
      assert.equal(term.value, event.actor_name);
    }
    for (const term of terms.filter((t) => t.field === null)) {
      // The fixture's remaining searchable fields (raw, object, dst_ip,
      // attrs) are empty; every positive free-text predicate must match.
      assert.equal(term.negate, false);
      assert.ok(Object.values(event).join(" ").toLowerCase()
        .includes(term.value.toLowerCase()),
      "journal link excludes a source event for " + event.actor_name);
    }
  }
});

test("PR129: My tile discloses assigned incidents in folded scans", async () => {
  mocks.queries.incidentQueueStats = async () => ({
    total: 2, criticalOpen: 0, overdue: 0, unassigned: 0, mine: 0,
    scans: { criticalOpen: 0, overdue: 0, unassigned: 0, mine: 2 },
  });
  const markup = html(
    await queue({ searchParams: Promise.resolve({}) }), "/incidents",
  );
  const links = [...markup.matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g)];
  const mine = links.find((m) =>
    new URL(unescapeHref(m[1]), "http://argus.test").searchParams.get("queue") === "mine"
    && stripTags(m[2]).startsWith("Мои "));
  assert.ok(mine);
  assert.match(stripTags(mine[2]), /ещё 2 в сканах снаружи/);
});
