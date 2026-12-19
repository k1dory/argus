// Цвета важности и состояний: одна таблица (lib/shared/severity) для бейджей,
// строк, иконок и графиков. Критический — красный, высокий — оранжевый,
// средний — жёлтый, низкий — нейтральный; закрыт — синий, ложное — зелёный.
// Токены держат WCAG AA текстом на холсте и на подложке бейджа.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { installNextMocks } from "./_next-mock";
import { html } from "./_render";
import {
  BAND_COLOR, BAND_TONE, LEVEL_TONE, SEVERITY, STATUS_TONE, VULN_TONE,
  incidentFeedView, incidentLevelTone, incidentStateTone, worstActiveTone, pointTotal, severityBand, severityParams,
  seriesBands, severitySeriesColumns, severityTone, toSeriesPoint,
} from "../src/lib/shared/severity";
import { INCIDENT_STATUSES } from "../src/lib/shared/incidents";
import { isFinalStatus } from "../src/lib/shared/incident-view";
import * as shared from "../src/lib/shared/actor-trace";

installNextMocks();

/* eslint-disable @typescript-eslint/no-require-imports -- компоненты грузятся после моков next/* */
const React = require("react") as typeof import("react");
const h = React.createElement;
const tone = require("../src/components/console/tone") as typeof import("../src/components/console/tone");
const badges = require("../src/components/console/incident-badges") as typeof import("../src/components/console/incident-badges");
const row = require("../src/components/console/incidents/incident-row") as typeof import("../src/components/console/incidents/incident-row");
const trace = require("../src/components/console/actor-trace") as typeof import("../src/components/console/actor-trace");
/* eslint-enable @typescript-eslint/no-require-imports */

test("шкала: ступени по порогам индекса, у каждой ступени свой тон", () => {
  const ev = SEVERITY.events;
  assert.deepEqual([10, 8, 7, 5, 4, 3, 2, 0].map((v) => severityBand(ev, v)), ["critical", "critical", "high", "high", "medium", "medium", "low", "low"]);
  const al = SEVERITY.alerts;
  assert.deepEqual([15, 12, 11, 7, 6, 4, 3, 0].map((v) => severityTone(al, v)), ["err", "err", "high", "high", "warn", "warn", "muted", "muted"]);
  assert.deepEqual(BAND_TONE, { critical: "err", high: "high", medium: "warn", low: "muted" });
  assert.equal(new Set(Object.values(BAND_COLOR)).size, 4, "четыре ступени — четыре разных цвета на графике");
});

test("уровень словом: критический красный, высокий оранжевый, средний жёлтый, низкий нейтральный", () => {
  assert.deepEqual(LEVEL_TONE, { critical: "err", high: "high", medium: "warn", low: "plain" });
  for (const k of ["critical", "high", "medium", "low"]) assert.equal(VULN_TONE[k], LEVEL_TONE[k], `CVE ${k} — та же шкала`);
  assert.equal(tone.toneFor(LEVEL_TONE, "Medium"), "warn", "регистр не важен");
  assert.equal(tone.toneFor(LEVEL_TONE, "info"), "muted", "неизвестный уровень — приглушённо");
});

test("статус: закрыт — синий, ложное — зелёный, «новый» не совпадает с «закрыт»", () => {
  assert.equal(STATUS_TONE.closed, "info");
  assert.equal(STATUS_TONE.false_positive, "ok");
  assert.equal(STATUS_TONE.escalated, "err");
  assert.notEqual(STATUS_TONE.new, STATUS_TONE.closed);
  assert.deepEqual(Object.keys(STATUS_TONE).sort(), Object.keys(INCIDENT_STATUSES).sort(), "у каждого статуса есть тон");
});

test("состояние инцидента: конечный статус важнее уровня, открытый — по уровню", () => {
  assert.equal(incidentStateTone("critical", "closed"), "info");
  assert.equal(incidentStateTone("critical", "false_positive"), "ok");
  assert.equal(incidentStateTone("high", "FALSE_POSITIVE"), "ok");
  assert.equal(incidentStateTone("critical", "in_progress"), "err");
  assert.equal(incidentStateTone("high", "new"), "high");
  assert.equal(incidentStateTone("medium", "escalated"), "err", "эскалация важнее уровня");
  assert.equal(incidentStateTone("low", "Escalated"), "err");
  assert.equal(incidentLevelTone("critical", "closed"), "plain", "бейдж уровня у закрытого не тревожит");
  assert.equal(incidentLevelTone("critical"), "err", "без статуса — чистая важность");
  assert.equal(incidentLevelTone("medium", "new"), "warn");
  assert.equal(incidentLevelTone("medium", "escalated"), "warn", "бейдж уровня — чистая важность, статус рядом своим бейджем");
});

test("регистр статуса нормализуется одинаково: isFinalStatus и цвета", () => {
  for (const s of ["closed", "Closed", "CLOSED", "False_Positive"]) assert.equal(isFinalStatus(s), true, s);
  assert.equal(isFinalStatus("in_progress"), false);
  assert.equal(incidentStateTone("critical", "Closed"), "info");
  assert.equal(incidentLevelTone("critical", "Closed"), "plain");
});

test("бейдж уровня: со статусом закрыт — нейтральный, без статуса — шкала важности", () => {
  const closed = html(h(badges.LevelBadge, { level: "critical", status: "closed" }));
  assert.doesNotMatch(closed, /status-err/, "закрытый критический — не красный");
  assert.match(closed, /критический/, "слово уровня остаётся");
  assert.match(html(h(badges.LevelBadge, { level: "critical" })), /bg-\[var\(--status-err\)\]/);
  assert.match(html(h(badges.LevelBadge, { level: "medium" })), /data-tone="warn"/);
});

test("строка очереди: закрытый — синяя иконка без красного фона, ложное — зелёная, открытый высокий — оранжевая полоса", () => {
  const now = new Date("2026-12-19T12:00:00Z");
  const base = { incident_id: "INC-1", created_at: "2026-12-19 11:59:00", first_ts: "2026-12-19 11:58:00", rule_id: "r1", rule_title: "Перебор", owner: "", actor_name: "", node: "", sources: [], pii: 0, taken: 1 };
  const closed = html(h(row.IncidentRow, { row: { ...base, level: "critical", status: "closed" }, now }));
  assert.match(closed, /color:var\(--status-info\)/, "иконка закрытого — синяя");
  assert.doesNotMatch(closed, /--status-err/, "закрытый критический — без красного");
  assert.match(closed, /закрыт/);
  const fp = html(h(row.IncidentRow, { row: { ...base, level: "high", status: "false_positive" }, now }));
  assert.match(fp, /color:var\(--status-ok\)/, "иконка ложного — зелёная");
  assert.doesNotMatch(fp, /--status-high/, "ложное высокое — без оранжевого");
  const high = html(h(row.IncidentRow, { row: { ...base, level: "high", status: "in_progress" }, now }));
  assert.match(high, /inset_2px_0_0_var\(--status-high\)/, "открытый высокий — оранжевая полоса");
  const medium = html(h(row.IncidentRow, { row: { ...base, level: "medium", status: "in_progress" }, now }));
  assert.match(medium, /color:var\(--status-warn\)/, "средний — жёлтая иконка");
  assert.doesNotMatch(medium, /inset_2px_0_0/, "средний — без полосы срочности");
});

test("ряд гистограммы: low — всё ниже высокой, medium — его подмножество, пропущенный столбец — ноль", () => {
  const sql = severitySeriesColumns("severity");
  for (const a of ["AS low", "AS medium", "AS high", "AS critical"]) assert.ok(sql.includes(a), a);
  assert.match(sql, /severity < \{high:UInt8\}\) AS low/, "low — всё ниже высокой, как в контракте API");
  assert.match(sql, /severity >= \{medium:UInt8\} AND severity < \{high:UInt8\}\) AS medium/);
  assert.deepEqual(severityParams(SEVERITY.alerts), { medium: 4, high: 7, critical: 12 });
  const p = toSeriesPoint({ bucket: "b", low: "7", high: "2", critical: 1 });
  assert.deepEqual(p, { bucket: "b", low: 7, medium: 0, high: 2, critical: 1 });
  assert.equal(pointTotal({ ...p, medium: 4 }), 10, "medium ⊂ low — в сумму не прибавляется");
  assert.deepEqual(seriesBands({ ...p, medium: 4 }), { critical: 1, high: 2, medium: 4, low: 3 }, "на графике низкая = low − medium");
});

/* ===== Контраст токенов (WCAG AA, текст 4.5:1) ===== */

const css = readFileSync(join(__dirname, "../src/app/globals.css"), "utf8");
const root = css.slice(css.indexOf(":root {"), css.indexOf("}", css.indexOf(":root {")));
const token = (name: string): string => {
  const m = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(root);
  assert.ok(m, `токен --${name} задан в :root`);
  return m[1];
};
const lum = (hex: string): number => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const contrast = (a: string, b: string): number => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};
/** Подложка бейджа: тон 10 % поверх карточки. */
const tint = (fg: string, bg: string, t = 0.1): string =>
  "#" + [1, 3, 5].map((i) => Math.round(parseInt(fg.slice(i, i + 2), 16) * t + parseInt(bg.slice(i, i + 2), 16) * (1 - t)).toString(16).padStart(2, "0")).join("");

test("тона важности и статусов: текст ≥ 4.5:1 на холсте, карточке и подложке бейджа; заливка критического читается", () => {
  const bg = token("background"), card = token("card");
  for (const t of ["status-err", "status-high", "status-warn", "status-info", "status-new", "status-ok", "fg-2"]) {
    const c = token(t);
    assert.ok(contrast(c, bg) >= 4.5, `${t} на холсте: ${contrast(c, bg).toFixed(2)}`);
    assert.ok(contrast(c, tint(c, card)) >= 4.5, `${t} на подложке бейджа: ${contrast(c, tint(c, card)).toFixed(2)}`);
  }
  assert.ok(contrast(bg, token("status-err")) >= 4.5, "текст цвета холста на красной заливке");
  // Каждый тон шкалы отображается в свой токен — нет двух ступеней одного цвета.
  const colors = (["err", "high", "warn", "plain"] as const).map((t) => tone.TONE_COLOR[t]);
  assert.equal(new Set(colors).size, 4);
});

test("трасса сессий паспорта: закрытый критический — без красной заливки и лампы, открытый — с лампой", () => {
  const ts = "2026-11-20 08:00:00.000";
  const rows = [{ section: "login" as const, origin: "10.8.0.5", target: "pve125", target_kind: "node" as const, dst_port: 0, source: "sshd", action: "auth.ssh", count: 1, fails: 0, first_ts: ts, last_ts: ts }];
  const render = (status: string) => {
    const t = shared.buildTrace(rows);
    shared.attachIncidents(t.sessions, [{ id: "INC-7", level: "critical", status, rule_id: "r", rule_title: "t", created_at: ts }], t.gapMs);
    return html(h(trace.ActorTraceView, { trace: t }));
  };
  const closed = render("closed");
  assert.match(closed, /INC-7/);
  assert.doesNotMatch(closed, /В сеансе есть инцидент/, "закрытый инцидент не зажигает лампу");
  assert.doesNotMatch(closed, /bg-\[var\(--status-err\)\]/, "закрытый критический — без красной заливки");
  const open = render("in_progress");
  assert.match(open, /В сеансе есть инцидент/);
  assert.match(open, /bg-\[var\(--status-err\)\]/);
});

test("лента обзора: открытый низкий — читаемый нейтральный, эскалация — красная с подсветкой и статусом, закрытый — синий без подсветки", () => {
  assert.deepEqual(incidentFeedView("low", "new"), { tone: "plain", hot: false, final: false, showStatus: false });
  assert.deepEqual(incidentFeedView("medium", "in_progress"), { tone: "warn", hot: false, final: false, showStatus: false });
  assert.deepEqual(incidentFeedView("medium", "escalated"), { tone: "err", hot: true, final: false, showStatus: true });
  assert.deepEqual(incidentFeedView("high", "new"), { tone: "high", hot: true, final: false, showStatus: false });
  assert.deepEqual(incidentFeedView("critical", "Closed"), { tone: "info", hot: false, final: true, showStatus: true });
  assert.deepEqual(incidentFeedView("critical", "false_positive"), { tone: "ok", hot: false, final: true, showStatus: true });
});

test("итог CVE: тон самой тяжёлой активной ступени, только средние — жёлтый", () => {
  assert.equal(worstActiveTone({ critical: 1, high: 3, medium: 5, active: 9 }), "err");
  assert.equal(worstActiveTone({ critical: 0, high: 1, medium: 5, active: 6 }), "high");
  assert.equal(worstActiveTone({ critical: 0, high: 0, medium: 2, active: 4 }), "warn");
  assert.equal(worstActiveTone({ critical: 0, high: 0, medium: 0, active: 4 }), "neutral");
  assert.equal(worstActiveTone({ critical: 0, high: 0, medium: 0, active: 0 }), "ok");
});
