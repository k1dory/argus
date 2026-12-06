/* eslint-disable @typescript-eslint/no-require-imports -- Next mocks before pages/actions */
import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { createElement, type ReactNode } from "react";
import { formData, installNextMocks, loadAuth } from "./_next-mock";
import { html, stripTags } from "./_render";
import { inTime } from "../src/lib/shared/filters";
import { parseIncidentRanges } from "../src/lib/shared/page-filters";
import { auditActionLabel, responseView } from "../src/lib/shared/settings-view";

const mocks = installNextMocks();
const auth = loadAuth();
const actions = require("../src/lib/incident-actions") as typeof import("../src/lib/incident-actions");
const { AuditTable } = require("../src/app/(console)/settings/_components/journals") as typeof import("../src/app/(console)/settings/_components/journals");
const rules = require("../src/app/(console)/rules/page") as typeof import("../src/app/(console)/rules/page");
const now = Date.parse("2026-11-27T12:00:00Z");
const ip = "203.0.113.7";

beforeEach(async () => {
  mocks.jar.clear();
  mocks.audit.length = 0;
  await auth.createSession("sso:pr132-review", "analyst", true);
});

test("PR132: failed unblock is not presented as completed in audit", async (t) => {
  t.mock.method(mocks.queries, "requestUnblockIp", async () => ({
    error: "движок недоступен",
  }));
  const result = await actions.unblockIpAction(
    { error: null },
    formData({ ip, reason: "ложное срабатывание" }),
  );
  assert.equal(result.error, "движок недоступен");
  assert.equal(mocks.audit.length, 2, "request and failure must both be audited");

  const rows = mocks.audit.map((entry) => ({
    ...entry, ts: "2026-11-27 12:00:00",
  }));
  const markup = html(createElement(AuditTable, { rows }));
  const body = markup.match(/<tbody\b[^>]*>([\s\S]*?)<\/tbody>/)?.[1];
  assert.ok(body);
  const renderedRows = body.match(/<tr\b[\s\S]*?<\/tr>/g) ?? [];
  assert.equal(renderedRows.length, 2);
  for (const row of renderedRows) {
    const cells = row.match(/<td\b[\s\S]*?<\/td>/g) ?? [];
    const label = stripTags(cells[2] ?? "");
    assert.match(label, /блокиров/);
    assert.notEqual(label, "снял блокировку адреса",
      "neither a request nor a failed result proves that the block was removed");
  }
});

test("PR132: manual_unblock error retains the operation in its headline", () => {
  const view = responseView({
    ip, mode: "manual_unblock", executor: "argus", dry_run: 0, ok: 0,
    detail: "движок перезапускался и не знает исполнителей этого блока",
  });
  assert.equal(view.flagged, true);
  assert.match(view.title, /^Не удалось (?:разблокировать|снять блокировку)/);
  assert.match(view.note, /не знает исполнителей/);
});

test("PR132: 30-day rule count links to a time-filtered incident list", async (t) => {
  const id = "ssh.bruteforce";
  t.mock.method(mocks.queries, "engineRules", async () => ({
    rules: [{
      ID: id, Title: "SSH", Level: "high", File: "ssh.yml",
      Tags: [], Threshold: true, Profile: "",
    }],
    health: { last_run: "2026-11-27T12:00:00Z", incidents_created: 2 },
    error: null,
  }));
  t.mock.method(mocks.queries, "rulesFalsePositives", async () => ({
    [id]: { rule_id: id, total: 1, false_positive: 0, closed: 0 },
  }));
  const node = await rules.default({
    params: Promise.resolve({}), searchParams: Promise.resolve({}),
  });
  const markup = html(node as ReactNode, "/rules");
  const anchor = (markup.match(/<a\b[\s\S]*?<\/a>/g) ?? [])
    .find((a) => a.includes('title="Инциденты этого правила"'));
  assert.ok(anchor);
  assert.equal(stripTags(anchor), "1");
  const href = anchor.match(/\bhref="([^"]+)"/)?.[1];
  assert.ok(href);
  const url = new URL(href.replace(/&amp;/g, "&"), "https://argus.example");
  assert.equal(url.pathname, "/incidents");

  // Use the same parser as /incidents; fixtures have created_at === first_ts.
  const { time } = parseIncidentRanges(url.searchParams, now);
  assert.equal(inTime("2026-11-26 12:00:00", time, now), true);
  assert.equal(inTime("2026-10-01 12:00:00", time, now), false,
    "an incident outside the counted 30 days must not enter the linked list");
});

test("PR132: a failed Wazuh restart must not look completed in audit", async (t) => {
  const manage = require("../src/lib/manage-actions") as typeof import("../src/lib/manage-actions");
  const previous = mocks.wazuh.restartAgent;
  mocks.wazuh.restartAgent = async () => { throw new Error("ECONNREFUSED"); };
  t.after(() => {
    if (previous) mocks.wazuh.restartAgent = previous;
    else delete mocks.wazuh.restartAgent;
  });

  const result = await manage.restartAgentAction(formData({ agent_id: "001" }));
  assert.ok(result.error);
  assert.equal(mocks.audit.length, 1);
  const entry = mocks.audit[0];
  assert.equal(entry.action, "wazuh.agent.restart");
  assert.match(entry.detail, /^ошибка:/);

  const view = auditActionLabel(entry.action, entry.detail);
  assert.equal(view.failed, true, "Wazuh reports failure in detail, without a .failed suffix");
  assert.notEqual(view.label, "перезапустил агента Wazuh");
  assert.equal(auditActionLabel(entry.action, "").failed, false);
});

test("PR132: reset to config must confirm a possible IDS to IPS transition", (t) => {
  const React = require("react") as typeof import("react");
  const { RespondModeForm } = require("../src/components/console/respond-mode-form") as typeof import("../src/components/console/respond-mode-form");
  t.mock.method(React, "useActionState",
    (_action: unknown, state: unknown) => [state, () => undefined, false]);
  t.mock.method(React, "useState",
    (value: unknown) => [value, () => undefined]);
  t.mock.method(React, "useRef", (current: unknown) => ({ current }));

  // The engine may have respond.mode=ips while the console override is ids.
  // The UI does not receive the config mode, so reset cannot assume it is safe.
  const form = RespondModeForm({
    current: "ids", from: "console", requested: "ids",
  });
  let prevented = false;
  form.props.onSubmit({
    nativeEvent: { submitter: { name: "reset", value: "1" } },
    preventDefault: () => { prevented = true; },
  });
  assert.equal(prevented, true,
    "reset must wait for confirmation before it can restore IPS");
});
