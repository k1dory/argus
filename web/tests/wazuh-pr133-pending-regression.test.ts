import { test } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { RangeFilters } from "../src/components/console/range-filters";
import { AlertsExtraFields } from "../src/components/console/alerts-filters";
import { html } from "./_render";

// Учитываем и блокировку самого контрола, и disabled у родительского fieldset.
function blockedControls(markup: string): Map<string, boolean> {
  const fieldsets: boolean[] = [];
  const controls = new Map<string, boolean>();
  for (const [tag] of markup.matchAll(/<\/?(?:fieldset|input|button)\b[^>]*>/g)) {
    if (tag.startsWith("</fieldset")) {
      fieldsets.pop();
      continue;
    }
    const disabled = /\sdisabled(?:\s|=|>)/i.test(tag);
    if (tag.startsWith("<fieldset")) fieldsets.push(disabled);
    const id = /\bid="([^"]+)"/.exec(tag)?.[1];
    if (id === "alerts-q" || id === "alerts-agent") {
      controls.set(id, fieldsets.some(Boolean) || disabled ||
        (id === "alerts-q" && /\sreadonly(?:\s|=|>)/i.test(tag)));
    }
  }
  return controls;
}

test("PR133: во время перехода нельзя вводить правки, которые сотрёт remount формы", (t) => {
  let pending = false;
  t.mock.method(React, "useTransition",
    (): ReturnType<typeof React.useTransition> => [pending, () => undefined]);
  for (const state of [false, true]) {
    pending = state;
    const markup = html(
      React.createElement(RangeFilters, {
        extraKeys: ["q", "agent"],
        extra: React.createElement(AlertsExtraFields, { agents: ["web-01", "db-01"] }),
      }),
      "/wazuh/alerts",
      "q=ssh&agent=web-01",
    );
    assert.deepEqual(Object.fromEntries(blockedControls(markup)), {
      "alerts-q": pending,
      "alerts-agent": pending,
    });
  }
});
