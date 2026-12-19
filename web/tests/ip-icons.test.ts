import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { createElement as h } from "react";
import { IP_ICONS, type IpIconKey, type IpProfile } from "../src/lib/shared/ip-profile";
import { IpMarker } from "../src/components/console/ip-marker";
import { IpEditor } from "../src/components/console/ip-forms";
import { Reputation } from "../src/components/console/reputation";
import { html, stripTags } from "./_render";

const ip = "192.0.2.42";
const profile: IpProfile = {
  ip, display: "Дежурная смена", icon: "vpn", tags: [], note: "", host: "", owner: "", revision: "",
  updated_at: "2026-12-01 07:25:00", updated_by: "admin",
};

function editor(t: TestContext, icon: IpIconKey) {
  // Открываем редактор при серверном рендере. Остальные состояния формы штатные.
  const react = require("react") as typeof import("react"); // eslint-disable-line @typescript-eslint/no-require-imports
  const useState = react.useState;
  t.mock.method(react, "useState", (initial: unknown) => useState(initial === false ? true : initial));
  return html(h(IpEditor, { ip, profile: { ...profile, icon }, persons: [] }));
}

test("в редакторе и карточке IP один и тот же рисунок и подпись для каждого типа", (t) => {
  const markup = editor(t, "vpn");
  const controls = [...markup.matchAll(/<label\b[^>]*for="ip-icon-([^"]+)"[^>]*>([\s\S]*?)<\/label>/g)];
  assert.deepEqual(controls.map(([, key]) => key), Object.keys(IP_ICONS));
  const drawings = new Set<string>();
  for (const [, value, body] of controls) {
    const icon = value as IpIconKey;
    assert.equal(stripTags(body), IP_ICONS[icon]);
    assert.match(body, /<input\b[^>]*type="radio"[^>]*name="icon"/);
    assert.ok(body.includes(`value="${icon}"`));
    const mark = html(h(IpMarker, { mark: { ...profile, icon, display: "" } }));
    assert.equal(stripTags(mark), IP_ICONS[icon]);
    const drawing = mark.match(/<svg\b[^>]*>([\s\S]*?)<\/svg>/)?.[1];
    assert.ok(drawing && body.includes(drawing), icon);
    drawings.add(drawing);
    for (const [svg] of (mark + body).matchAll(/<svg\b[^>]*>/g)) {
      assert.match(svg, /viewBox="0 0 24 24"/);
      assert.match(svg, /fill="none"/);
      assert.match(svg, /stroke="currentColor"/);
      assert.match(svg, /aria-hidden="true"/);
    }
  }
  assert.equal(drawings.size, controls.length);
});

test("выбранная иконка помечена галочкой, которую видно и без цвета", (t) => {
  const markup = editor(t, "monitor");
  const selected = markup.match(/<label\b[^>]*for="ip-icon-monitor"[^>]*>([\s\S]*?)<\/label>/)?.[1] ?? "";
  assert.match(selected, /checked=""/);
  assert.match(selected, /lucide-check\b/);
  assert.equal(markup.match(/\blucide-check\b/g)?.length, 1);
});

test("неизвестный сохранённый ключ открывает тот же вариант «Сеть», что показан в карточке", (t) => {
  const legacy = "constructor" as IpIconKey;
  const markup = editor(t, legacy);
  const selected = markup.match(/<input\b[^>]*type="radio"[^>]*checked=""[^>]*>/g) ?? [];
  assert.equal(selected.length, 1);
  assert.match(selected[0], /value="network"/);
  const mark = html(h(IpMarker, { mark: { ...profile, icon: legacy, display: "" } }));
  assert.equal(stripTags(mark), "Сеть");
  assert.doesNotMatch(mark, /constructor/);
});

test("собственное имя не скрывает назначение значка IP от скринридера", () => {
  for (const full of [true, false]) {
    const markup = html(h(IpMarker, { mark: profile, full }));
    assert.match(markup, /class="sr-only">VPN/);
    assert.match(stripTags(markup), /VPN.*Дежурная смена/);
    const same = html(h(IpMarker, { mark: { ...profile, display: "VPN" }, full }));
    assert.equal(stripTags(same), "VPN");
  }
});

test("длинное имя переносится вместе со значком, метки могут занять следующую строку", () => {
  const display = "Д".repeat(100);
  const markup = html(h(IpMarker, { mark: { ...profile, display, tags: ["Смена"] }, full: true }));
  const label = markup.match(/<span\b[^>]*data-slot="ip-label"[^>]*>[\s\S]*?<\/bdi><\/span>/)?.[0];
  assert.ok(label);
  assert.ok(label.includes("<svg") && label.includes(display));
  assert.doesNotMatch(label, /flex-wrap|Смена/);
  assert.match(markup, /Смена/);
});

test("у совпадения и устаревшего списка разные значки, у отсутствия данных нет знака успеха", () => {
  const status = (value: string) => html(h(Reputation, { value }));
  assert.match(status("listed"), /lucide-triangle-alert.*в списке/);
  assert.match(status("stale"), /lucide-clock-3.*список устарел/);
  for (const value of ["not_listed", "unknown", ""]) assert.doesNotMatch(status(value), /<svg/);
});
