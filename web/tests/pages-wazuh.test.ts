// Страницы модуля Wazuh: витрины по алертам менеджера (агенты, алерты, MITRE,
// политики, уязвимости — ClickHouse через fetch) и управление менеджером
// (агенты, группы, правила — wazuh-api через делегат _wazuh-delegate).
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { installNextMocks, loadAuth } from "./_next-mock";
import { html, pageText, stripTags } from "./_render";

const auth = loadAuth();
const mocks = installNextMocks();

/* eslint-disable @typescript-eslint/no-require-imports -- страницы грузятся после моков */
type Props = { params: Promise<Record<string, string>>; searchParams: Promise<Record<string, string | string[] | undefined>> };
type Page = { default: (props: Props) => Promise<unknown> };
const agents = require("../src/app/(console)/wazuh/agents/page") as Page;
const alerts = require("../src/app/(console)/wazuh/alerts/page") as Page;
const mitre = require("../src/app/(console)/wazuh/mitre/page") as Page;
const policies = require("../src/app/(console)/wazuh/policies/page") as Page;
const vulns = require("../src/app/(console)/wazuh/vulnerabilities/page") as Page;
const manage = require("../src/app/(console)/wazuh/manage/page") as Page;
const groups = require("../src/app/(console)/wazuh/manage/groups/page") as Page;
const group = require("../src/app/(console)/wazuh/manage/groups/[group]/page") as Page;
const ruleFiles = require("../src/app/(console)/wazuh/manage/rules/page") as Page;
const ruleFile = require("../src/app/(console)/wazuh/manage/rules/[file]/page") as Page;
const { WazuhApiError } = require("../src/lib/wazuh-api") as typeof import("../src/lib/wazuh-api");
/* eslint-enable @typescript-eslint/no-require-imports */

const props = (params: Record<string, string> = {}, sp: Record<string, string> = {}): Props => ({ params: Promise.resolve(params), searchParams: Promise.resolve(sp) });
const isNotFound = (e: unknown): boolean => e instanceof Error && /NEXT_HTTP_ERROR_FALLBACK;404|NEXT_NOT_FOUND/.test(String((e as { digest?: string }).digest ?? e.message));

// rows получает параметры запроса (param_*): фильтры диапазонов проверяются по тому, что дошло до ClickHouse.
type Route = { when: (sql: string) => boolean; rows: (params: URLSearchParams) => Record<string, unknown>[] };
let routes: Route[] = [];
let chDown = false;
globalThis.fetch = (async (input: URL | string | Request, init?: RequestInit) => {
  const sql = String(init?.body ?? "");
  if (chDown) throw Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:9"), { cause: { code: "ECONNREFUSED" } });
  const params = new URL(input instanceof Request ? input.url : String(input)).searchParams;
  for (const r of routes) if (r.when(sql)) return new Response(r.rows(params).map((x) => JSON.stringify(x)).join("\n") + "\n");
  return new Response("");
}) as typeof fetch;

const NOW = "2026-10-29 10:00:00";

before(async () => {
  await auth.getAuthState();
  const pwd = fs.readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", pwd, "AdminPassw0rd."), null);
  for (const [name, role] of [["viewer1", "viewer"], ["analyst1", "analyst"]] as const) assert.ok("password" in (await auth.createUser(name, role)));
  console.error = () => undefined;
  process.env.ARGUS_INTEGRATION_WAZUH = "1";
});

beforeEach(() => {
  routes = [];
  chDown = false;
  mocks.jar.clear();
  for (const k of Object.keys(mocks.wazuh)) delete (mocks.wazuh as Record<string, unknown>)[k];
});

/* ===== Витрины по алертам ===== */

test("агенты Wazuh: таблица с критичными; пусто; без хранилища", async () => {
  await auth.createSession("viewer1", "viewer");
  mocks.wazuh.listAgents = async () => { throw new WazuhApiError("timeout", 0); };
  routes = [{ when: (s) => s.includes("uniqExact(rule_id) AS rules"), rows: () => [{ agent_name: "web-01", alerts: "40", critical: "3", rules: "7", last_alert: NOW }, { agent_name: "db-01", alerts: "2", critical: "0", rules: "1", last_alert: NOW }] }];
  let text = await pageText(await agents.default(props({}, { range: "7d" })));
  assert.match(text, /Агенты · 2/);
  assert.match(text, /web-01/);
  assert.match(text, /40 3 7/, "алерты · критичные · правила");
  assert.match(text, /Статус подключения неизвестен/, "без API — честная плашка, а не пустота");

  routes = [];
  text = await pageText(await agents.default(props()));
  assert.match(text, /Агентов нет/);

  chDown = true;
  assert.match(await pageText(await agents.default(props())), /Хранилище недоступно/);
});

test("алерты Wazuh: журнал с сортировкой, заглушёнными и кнопкой шума для аналитика; пусто", async () => {
  routes = [
    { when: (s) => s.includes("SELECT timestamp, agent_name, rule_id"), rows: () => [
      { timestamp: NOW, agent_name: "web-01", rule_id: 5763, rule_level: 10, rule_description: "sshd: brute force", srcip: "203.0.113.5", location: "/var/log/auth.log" },
      { timestamp: NOW, agent_name: "", rule_id: 5710, rule_level: 5, rule_description: "sshd: attempt", srcip: "", location: "journald" },
    ] },
    { when: (s) => s.includes("count() AS total FROM wazuh_alerts"), rows: () => [{ total: "250" }] },
    { when: (s) => s.includes("SELECT DISTINCT agent_name"), rows: () => [{ agent_name: "web-01" }] },
    // Список алертов тоже содержит подзапрос по console_rule_mutes (NOT_MUTED) — отличаем по началу запроса.
    { when: (s) => s.trimStart().startsWith("SELECT rule_id FROM console_rule_mutes"), rows: () => [{ rule_id: 5710 }] },
  ];
  await auth.createSession("analyst1", "analyst");
  let text = await pageText(await alerts.default(props({}, { sort: "level", dir: "asc", level: "5", agent: "web-01", q: "ssh", page: "2", muted: "1" })));
  assert.match(text, /Алерты · 250/);
  assert.equal((text.match(/Применить/g) ?? []).length, 1, "одна кнопка отправки фильтров");
  assert.doesNotMatch(text, /Найти/);
  assert.match(text, /sshd: attempt заглушено/, "заглушённое правило помечено словом, а не прозрачностью");
  assert.match(text, /заглушено правил: 1/);
  assert.match(text, /Скрыть заглушённые/);
  assert.match(text, /sshd: brute force/);
  assert.match(text, /journald/, "без srcip показывается location");
  assert.match(text, /Включить правило/, "заглушённое правило — кнопка «включить»");
  assert.match(text, /Заглушить правило/);
  assert.match(text, /страница 2 из 3/);

  mocks.jar.clear();
  await auth.createSession("viewer1", "viewer");
  text = await pageText(await alerts.default(props()));
  assert.doesNotMatch(text, /Заглушить правило/, "наблюдателю кнопки шума не показываются");
  assert.match(text, /Показать заглушённые \(1\)/);

  routes = routes.filter((r) => !r.when("SELECT timestamp, agent_name, rule_id"));
  text = await pageText(await alerts.default(props()));
  assert.match(text, /Алертов не найдено/);

  chDown = true;
  assert.match(await pageText(await alerts.default(props())), /Хранилище недоступно/);
});

test("MITRE: тактики и техники с долей; пусто; без хранилища", async () => {
  await auth.createSession("viewer1", "viewer");
  routes = [
    { when: (s) => s.includes("ARRAY JOIN mitre_tactics"), rows: () => [{ tactic: "Credential Access", cnt: "9" }] },
    { when: (s) => s.includes("arrayZip(mitre_ids"), rows: () => [{ id: "T1110.001", technique: "Password Guessing", cnt: "9" }, { id: "T1078", technique: "", cnt: "3" }] },
  ];
  let text = await pageText(await mitre.default(props({}, { range: "30d" })));
  assert.match(text, /Техники · топ 2/);
  assert.match(text, /T1110\.001/);
  assert.match(text, /Password Guessing/);
  assert.match(text, /100 % от максимума/);
  assert.match(text, /33 % от максимума/);

  routes = [];
  text = await pageText(await mitre.default(props()));
  assert.match(text, /Нет данных за период/);
  chDown = true;
  assert.match(await pageText(await mitre.default(props())), /Хранилище недоступно/);
});

test("политики: сводка, статусы pass/fail/unknown и соответствие без «неизвестно»; пусто; без хранилища", async () => {
  await auth.createSession("viewer1", "viewer");
  routes = [
    { when: (s) => s.includes("system.columns"), rows: () => [{ n: "1" }] },
    { when: (s) => s.includes("max(evaluated_at) AS evaluated_max"), rows: () => [{ total: "4", failed: "1", unknown: "1", evaluated_max: NOW }] },
    { when: (s) => s.includes("SELECT evaluated_at, entity_type"), rows: () => [
      { evaluated_at: NOW, entity_type: "agent", entity_id: "001", entity_name: "web-01", policy: "wazuh/agent", compliant: 0, violations: ["версия устарела", "агент отключён"], status: "fail" },
      { evaluated_at: NOW, entity_type: "sca", entity_id: "002", entity_name: "db-01", policy: "wazuh/sca", compliant: 0, violations: ["SCA fetch failed"], status: "unknown" },
      { evaluated_at: NOW, entity_type: "agent", entity_id: "003", entity_name: "app-01", policy: "wazuh/agent", compliant: 1, violations: [], status: "" },
    ] },
  ];
  let text = await pageText(await policies.default(props({}, { page: "1" })));
  assert.match(text, /Проверок 4/);
  assert.match(text, /Нарушений 1/);
  assert.match(text, /Неизвестно 1/);
  assert.match(text, /Соответствие 67 %/, "(3 − 1) / 3 без unknown");
  assert.match(text, /нарушение агент web-01 wazuh\/agent версия устарела агент отключён/, "нарушения — списком, нарушение первым");
  assert.match(text, /SCA fetch failed/);
  assert.match(text, /оценка от 2026-10-29/);

  routes = [{ when: (s) => s.includes("system.columns"), rows: () => [{ n: "1" }] }];
  text = await pageText(await policies.default(props()));
  assert.match(text, /Результатов проверок пока нет/);
  assert.match(text, /Соответствие —/);

  chDown = true;
  assert.match(await pageText(await policies.default(props())), /Хранилище недоступно/);
});

/** Итоги витрины CVE так, как их посчитал бы агрегат vulnSummary. */
const vulnSummaryRow = (rows: { severity: string; status: string }[]) => {
  const active = rows.filter((v) => v.status !== "Solved");
  return [{ total: String(rows.length), active: String(active.length), critical: String(active.filter((v) => v.severity === "Critical").length), high: String(active.filter((v) => v.severity === "High").length), medium: String(active.filter((v) => v.severity === "Medium").length) }];
};
const isVulnSummary = (s: string) => s.includes("AS active") && s.includes("FROM wazuh_alerts");

test("уязвимости: активные отдельно от устранённых, бейджи серьёзности; пусто с реальным периодом; без хранилища", async () => {
  await auth.createSession("viewer1", "viewer");
  const VULNS = [
    { cve: "CVE-2026-0001", severity: "Critical", score: "9.8", pkg: "openssl", pkg_version: "3.0.1", agent_name: "web-01", status: "Active", last_seen: NOW },
    { cve: "CVE-2026-0002", severity: "High", score: "7.5", pkg: "curl", pkg_version: "", agent_name: "", status: "Solved", last_seen: NOW },
    { cve: "CVE-2026-0003", severity: "Low", score: "0", pkg: "vim", pkg_version: "", agent_name: "db-01", status: "", last_seen: NOW },
  ];
  const sqls: string[] = [];
  routes = [
    { when: (s) => s.includes("vuln_cve AS cve"), rows: () => VULNS.filter((v) => (sqls.at(-1)?.includes("status != 'Solved'") ? v.status !== "Solved" : sqls.at(-1)?.includes("status = 'Solved'") ? v.status === "Solved" : true)) },
    { when: isVulnSummary, rows: () => vulnSummaryRow(VULNS) },
  ];
  routes.unshift({ when: (s) => { if (s.includes("vuln_cve AS cve")) sqls.push(s); return false; }, rows: () => [] });
  let text = await pageText(await vulns.default(props()));
  assert.match(text, /Активных CVE 2/);
  assert.match(text, /Критических 1/);
  assert.match(text, /Устранено 1/);
  assert.match(text, /CVE-2026-0001/);
  assert.doesNotMatch(text, /CVE-2026-0002/, "по умолчанию — только активные: устранённая скрыта");
  assert.match(text, /openssl 3\.0\.1/);
  assert.match(text, /9,8|9\.8/);
  assert.match(text, /Активные 2 Устранённые 1 Все 3/);

  text = await pageText(await vulns.default(props({}, { status: "solved" })));
  assert.match(text, /CVE-2026-0002/);
  assert.doesNotMatch(text, /CVE-2026-0001/);

  routes = [];
  text = await pageText(await vulns.default(props({}, { range: "7d" })));
  assert.match(text, /Уязвимостей за 7 дней не найдено/, "период — выбранный, а не «30 дней»");
  assert.match(text, /попросите администратора/, "наблюдателю — без ossec.conf");
  assert.doesNotMatch(text, /ossec\.conf/);
  chDown = true;
  assert.match(await pageText(await vulns.default(props())), /Хранилище недоступно/);
});

test("уязвимости: итоги — по всем записям, а не по обрезанному списку; обрезка помечена", async () => {
  await auth.createSession("viewer1", "viewer");
  const { VULN_LIMIT } = await import("../src/lib/queries");
  const many = Array.from({ length: VULN_LIMIT }, (_, i) => ({ cve: `CVE-2026-${String(i).padStart(5, "0")}`, severity: "Medium", score: "5", pkg: "p", pkg_version: "", agent_name: "a", status: "Active", last_seen: NOW }));
  routes = [
    { when: (s) => s.includes("vuln_cve AS cve"), rows: () => many },
    // В хранилище записей больше, чем влезло в таблицу: 500 активных, 12 критических.
    { when: isVulnSummary, rows: () => [{ total: "520", active: "500", critical: "12", high: "40" }] },
  ];
  const text = await pageText(await vulns.default(props()));
  assert.match(text, /Активных CVE 500/, "плитка — честный итог, а не длина списка");
  assert.match(text, /Критических 12/);
  assert.match(text, /Устранено 20/);
  assert.match(text, new RegExp(`показаны первые ${VULN_LIMIT} из 500`));
});

/* ===== Диапазоны витрин: фильтр сужает выдачу по тому, что дошло до ClickHouse ===== */

/** Пороги из param_<name>_min/_max: так ClickHouse применил бы условие запроса. */
const within = (p: URLSearchParams, name: string, v: number): boolean => {
  const lo = p.get(`param_${name}_min`), hi = p.get(`param_${name}_max`);
  return (lo === null || v >= Number(lo)) && (hi === null || v <= Number(hi));
};

test("алерты: level_min/level_max и точный интервал доходят до запроса и сужают журнал; прежний level=N — «не ниже»", async () => {
  await auth.createSession("viewer1", "viewer");
  const ALERTS = [
    { timestamp: NOW, agent_name: "web-01", rule_id: 5763, rule_level: 10, rule_description: "sshd: brute force", srcip: "203.0.113.5", location: "" },
    { timestamp: NOW, agent_name: "web-01", rule_id: 5710, rule_level: 5, rule_description: "sshd: attempt", srcip: "", location: "journald" },
    { timestamp: NOW, agent_name: "db-01", rule_id: 100100, rule_level: 13, rule_description: "rootkit found", srcip: "", location: "rootcheck" },
  ];
  const seen: URLSearchParams[] = [];
  const pick = (p: URLSearchParams) => ALERTS.filter((a) => within(p, "lvl", a.rule_level));
  routes = [
    { when: (s) => s.includes("SELECT timestamp, agent_name, rule_id"), rows: (p) => { seen.push(p); return pick(p); } },
    { when: (s) => s.includes("count() AS total FROM wazuh_alerts"), rows: (p) => [{ total: String(pick(p).length) }] },
  ];
  let text = await pageText(await alerts.default(props({}, { level_min: "7", level_max: "12" })));
  assert.match(text, /Алерты · 1(?!\d)/);
  assert.match(text, /sshd: brute force/);
  assert.doesNotMatch(text, /rootkit found|sshd: attempt/);
  assert.equal(seen.at(-1)?.get("param_t_hours"), "24", "окно по умолчанию — 24 часа");

  text = await pageText(await alerts.default(props({}, { level: "12" })));
  assert.match(text, /rootkit found/);
  assert.doesNotMatch(text, /sshd/, "прежний level=12 — порог снизу");

  text = await pageText(await alerts.default(props({}, { from: "2026-10-29T00:00", to: "2026-10-28T00:00", level_min: "14" })));
  assert.equal(seen.at(-1)?.get("param_t_from"), "2026-10-28 00:00:00", "перепутанные границы — по порядку");
  assert.equal(seen.at(-1)?.get("param_t_to"), "2026-10-29 00:00:00");
  assert.equal(seen.at(-1)?.get("param_t_hours"), null, "точный интервал главнее пресета");
  assert.match(text, /Алертов не найдено По фильтрам: интервал 2026-10-28 00:00 — 2026-10-29 00:00 UTC, уровень ≥ 14/);

  // Мусор в параметрах не роняет страницу и не доходит до запроса.
  text = await pageText(await alerts.default(props({}, { level_min: "abc", from: "2026-02-31T00:00", range: "1y" })));
  assert.match(text, /Алерты · 3/);
  assert.equal(seen.at(-1)?.get("param_lvl_min"), null);
  assert.equal(seen.at(-1)?.get("param_t_from"), null);
});

test("агенты: пороги алертов/критичных (HAVING) и уровень правила сужают таблицу", async () => {
  await auth.createSession("viewer1", "viewer");
  const AGENTS_ROWS = [
    { agent_name: "web-01", alerts: "40", critical: "3", rules: "7", last_alert: NOW },
    { agent_name: "db-01", alerts: "2", critical: "0", rules: "1", last_alert: NOW },
  ];
  let seen: URLSearchParams | null = null;
  mocks.wazuh.listAgents = async () => { throw new WazuhApiError("timeout", 0); };
  routes = [{ when: (s) => s.includes("uniqExact(rule_id) AS rules"), rows: (p) => { seen = p; return AGENTS_ROWS.filter((a) => within(p, "al", Number(a.alerts)) && within(p, "cr", Number(a.critical))); } }];
  let text = await pageText(await agents.default(props({}, { alerts_min: "10", level_min: "7", range: "7d" })));
  assert.match(text, /Агенты · 1/);
  assert.match(text, /web-01/);
  assert.doesNotMatch(text, /db-01/);
  assert.equal(seen!.get("param_lvl_min"), "7");
  assert.equal(seen!.get("param_t_hours"), "168");
  text = await pageText(await agents.default(props({}, { critical_min: "5" })));
  assert.match(text, /Нет агентов по фильтрам критичных ≥ 5/);
});

test("MITRE: уровень правила и интервал сужают техники", async () => {
  await auth.createSession("viewer1", "viewer");
  // Алерты с техниками и уровнями — фейк считает техники так, как посчитал бы ClickHouse по условиям.
  const RAW = [{ id: "T1110", technique: "Brute Force", level: 10 }, { id: "T1110", technique: "Brute Force", level: 12 }, { id: "T1046", technique: "Network Service Discovery", level: 3 }];
  routes = [
    { when: (s) => s.includes("ARRAY JOIN mitre_tactics"), rows: () => [{ tactic: "Credential Access", cnt: "2" }] },
    { when: (s) => s.includes("arrayZip(mitre_ids"), rows: (p) => {
      const counts = new Map<string, { id: string; technique: string; cnt: number }>();
      for (const r of RAW.filter((x) => within(p, "lvl", x.level))) {
        const c = counts.get(r.id) ?? { id: r.id, technique: r.technique, cnt: 0 };
        c.cnt++;
        counts.set(r.id, c);
      }
      return [...counts.values()].map((c) => ({ ...c, cnt: String(c.cnt) }));
    } },
  ];
  let text = await pageText(await mitre.default(props()));
  assert.match(text, /Техники · топ 2/);
  text = await pageText(await mitre.default(props({}, { level_min: "7" })));
  assert.match(text, /Техники · топ 1/);
  assert.doesNotMatch(text, /T1046/);
  routes = [];
  text = await pageText(await mitre.default(props({}, { level_min: "15" })));
  assert.match(text, /Нет данных по фильтрам: уровень ≥ 15/);
});

test("уязвимости: серьёзность не ниже и CVSS от–до (HAVING), окно не шире 30 дней", async () => {
  await auth.createSession("viewer1", "viewer");
  const VULNS = [
    { cve: "CVE-2026-0001", severity: "Critical", score: "9.8", pkg: "openssl", pkg_version: "3.0.1", agent_name: "web-01", status: "Active", last_seen: NOW },
    { cve: "CVE-2026-0002", severity: "High", score: "7.5", pkg: "curl", pkg_version: "", agent_name: "", status: "Active", last_seen: NOW },
    { cve: "CVE-2026-0003", severity: "Low", score: "2.1", pkg: "vim", pkg_version: "", agent_name: "db-01", status: "", last_seen: NOW },
  ];
  const rank = (p: URLSearchParams, sev: string) => [1, 2, 3, 4].find((i) => p.get(`param_sev_r${i}`) === sev.toLowerCase()) ?? 0;
  let seen: URLSearchParams | null = null;
  routes = [{ when: (s) => s.includes("vuln_cve AS cve"), rows: (p) => {
    seen = p;
    return VULNS.filter((v) => within(p, "cvss", Number(v.score)) && (p.get("param_sev_min") === null || within(p, "sev", rank(p, v.severity))));
  } }, { when: isVulnSummary, rows: (p) => vulnSummaryRow(VULNS.filter((v) => within(p, "cvss", Number(v.score)) && (p.get("param_sev_min") === null || within(p, "sev", rank(p, v.severity))))) }];
  let text = await pageText(await vulns.default(props({}, { level_min: "high" })));
  assert.match(text, /CVE по агентам и пакетам · 2(?!\d)/);
  assert.doesNotMatch(text, /CVE-2026-0003/);
  assert.equal(seen!.get("param_t_hours"), "720", "окно по умолчанию — 30 дней");
  text = await pageText(await vulns.default(props({}, { cvss_min: "8", cvss_max: "10" })));
  assert.match(text, /CVE-2026-0001/);
  assert.doesNotMatch(text, /CVE-2026-0002/);
  text = await pageText(await vulns.default(props({}, { from: "2026-01-01T00:00", to: "2026-10-29T00:00" })));
  assert.equal(seen!.get("param_t_from"), "2026-09-29 00:00:00", "точное окно подтянуто до 30 дней");
  text = await pageText(await vulns.default(props({}, { cvss_min: "9.9" })));
  assert.match(text, /Нет CVE по фильтрам CVSS ≥ 9\.9, за 30 дней/);
});

/* ===== Управление менеджером ===== */

const AGENTS = [
  { id: "000", name: "manager", status: "active", version: "4.9.0", group: [], lastKeepAlive: "9999-12-31T23:59:59Z", ip: "127.0.0.1", os: { name: "Ubuntu" } },
  { id: "001", name: "web-01", status: "active", version: "4.9.0", group: ["default", "web"], lastKeepAlive: "2026-10-29T09:59:00Z", ip: "10.0.0.5", os: { name: "Debian" } },
  { id: "002", name: "db-01", status: "disconnected", version: undefined, group: ["default"], lastKeepAlive: "2026-10-20T09:59:00Z", ip: undefined, os: undefined },
];
const GROUPS = [{ name: "default", count: 2, configSum: "ab12" }, { name: "web", count: 1 }];

test("управление: аналитик — мастер установки и действия; наблюдатель — чтение; API недоступен — подсказка", async () => {
  mocks.wazuh.listAgents = async () => AGENTS as never;
  mocks.wazuh.listGroups = async () => GROUPS;
  mocks.wazuh.managerInfo = async () => ({ version: "4.9.0" });
  process.env.WAZUH_API_URL = "https://wazuh.example:55000";

  await auth.createSession("analyst1", "analyst");
  let text = await pageText(await manage.default(props()));
  assert.match(text, /Добавить агента/);
  assert.match(text, /wazuh\.example/, "адрес менеджера из WAZUH_API_URL в команде установки");
  assert.match(text, /Менеджер 4\.9\.0/);
  assert.match(text, /Управление Wazuh/);
  assert.match(text, /Агентов 3/);
  assert.match(text, /Не на связи 1/, "отключённые посчитаны отдельно");
  assert.match(text, /Групп 2/);
  assert.match(text, /Убрать из группы web/, "группу убирает отдельная кнопка внутри бейджа");
  assert.ok(text.indexOf("db-01") < text.indexOf("web-01"), "отключённый агент — наверху таблицы");
  assert.ok(text.indexOf("db-01") < text.indexOf("Пароль регистрации") || !/Пароль регистрации/.test(text), "мастер установки — после таблицы");
  assert.ok(text.lastIndexOf("Агенты · 3") < text.indexOf("команда установки"), "таблица агентов первой, мастер — ниже");
  assert.match(text, /Перезапустить агента/);
  assert.doesNotMatch(text, /Перезапустить менеджер/, "рестарт менеджера — только администратор");
  assert.match(text, /Debian/);
  assert.match(text, /отключён/, "статус — из словаря, не сырой");
  assert.doesNotMatch(text, /disconnected|never_connected/);

  mocks.jar.clear();
  await auth.createSession("admin", "admin");
  text = await pageText(await manage.default(props()));
  assert.match(text, /Перезапустить менеджер/);

  mocks.jar.clear();
  await auth.createSession("viewer1", "viewer");
  text = await pageText(await manage.default(props()));
  assert.doesNotMatch(text, /Добавить агента/);
  assert.match(text, /только чтение/);
  assert.match(text, /Перезапуск агентов и группы — роль аналитика/);
  assert.doesNotMatch(text, /wazuh\.example/, "адрес менеджера наблюдателю не раскрывается");

  mocks.wazuh.listAgents = async () => { throw new WazuhApiError("timeout", 0); };
  text = await pageText(await manage.default(props()));
  assert.match(text, /Wazuh недоступен/);
  assert.match(text, /менеджер Wazuh не отвечает/);
  assert.doesNotMatch(text, /WAZUH_API_URL/, "переменные окружения — только администратору");
  assert.doesNotMatch(text, /Добавить агента/);

  mocks.jar.clear();
  await auth.createSession("admin", "admin");
  text = await pageText(await manage.default(props()));
  assert.match(text, /WAZUH_API_URL/, "администратору — что проверить");
});

test("группы: список с удалением для администратора; карточка группы с agent.conf и 404; API недоступен", async () => {
  mocks.wazuh.listGroups = async () => GROUPS;
  mocks.wazuh.groupAgents = async () => AGENTS.slice(1, 2) as never;
  mocks.wazuh.getGroupConf = async (name) => { if (name === "web") throw new WazuhApiError("not found", 404); return "<agent_config><localfile/></agent_config>"; };

  await auth.createSession("admin", "admin");
  let text = await pageText(await groups.default(props()));
  assert.match(text, /Группы · 2/);
  assert.match(text, /default 2 заданы/, "вместо контрольной суммы — «заданы / не заданы»");
  assert.match(text, /Удалить группу/, "не default — можно удалить");
  assert.match(text, /Группа|Создать/);

  text = await pageText(await group.default(props({ group: "default" })));
  assert.match(text, /Агенты в группе · 1/);
  assert.match(text, /web-01/);
  assert.match(text, /localfile/, "реальный agent.conf");
  assert.match(text, /Ctrl\+S/);

  text = await pageText(await group.default(props({ group: "web" })));
  assert.match(text, /Настройки группы: применятся/, "404 на agent.conf — шаблон");

  mocks.jar.clear();
  await auth.createSession("viewer1", "viewer");
  text = await pageText(await groups.default(props()));
  assert.match(text, /только чтение/);
  assert.doesNotMatch(text, /Удалить группу/);
  text = await pageText(await group.default(props({ group: "default" })));
  assert.match(text, /только чтение/);

  await assert.rejects(group.default(props({ group: "../etc" })), isNotFound);
  mocks.wazuh.groupAgents = async () => { throw new WazuhApiError("not found", 404); };
  await assert.rejects(group.default(props({ group: "ghost" })), isNotFound);
  mocks.wazuh.groupAgents = async () => { throw new WazuhApiError("boom", 500); };
  text = await pageText(await group.default(props({ group: "default" })));
  assert.match(text, /Wazuh недоступен/);
  mocks.wazuh.listGroups = async () => { throw new Error("ECONNREFUSED"); };
  assert.match(await pageText(await groups.default(props())), /Wazuh недоступен/);
});

test("правила Wazuh: список файлов; редактор файла; новый файл только администратору; API недоступен", async () => {
  mocks.wazuh.listRuleFiles = async () => [{ filename: "local_rules.xml", relative_dirname: "etc/rules", status: "enabled" }];
  mocks.wazuh.getRuleFile = async (name) => { if (name === "new_rules.xml") throw new WazuhApiError("not found", 404); return "<group name=\"local,\"><rule id=\"100500\" level=\"3\"/></group>"; };

  await auth.createSession("admin", "admin");
  let text = await pageText(await ruleFiles.default(props()));
  assert.match(text, /Правила Wazuh/);
  assert.match(text, /Файлы правил · 1/);
  assert.match(text, /local_rules\.xml включён/, "статус файла — словом");
  assert.match(text, /вступают в силу после перезапуска менеджера/);

  text = await pageText(await ruleFile.default(props({ file: "local_rules.xml" })));
  assert.match(text, /Редактор · etc\/rules\/local_rules\.xml/);
  assert.match(text, /100500/);
  assert.match(text, /Перезапустить менеджер/);
  text = await pageText(await ruleFile.default(props({ file: "local_rules.xml" }, { new: "1" })));
  assert.match(text, /Файл с таким именем уже существует/);
  text = await pageText(await ruleFile.default(props({ file: "new_rules.xml" }, { new: "1" })));
  assert.match(text, /Пример: переопределение уровня/, "шаблон нового файла");

  mocks.jar.clear();
  await auth.createSession("analyst1", "analyst");
  text = await pageText(await ruleFiles.default(props()));
  assert.match(text, /только чтение — редактирует администратор/);
  await assert.rejects(ruleFile.default(props({ file: "new_rules.xml" })), isNotFound, "несуществующий файл не администратору — 404");
  await assert.rejects(ruleFile.default(props({ file: "../ossec.conf" })), isNotFound);

  mocks.wazuh.listRuleFiles = async () => [];
  assert.match(await pageText(await ruleFiles.default(props())), /Собственных файлов правил пока нет/);
  mocks.wazuh.listRuleFiles = async () => { throw new Error("ECONNREFUSED"); };
  assert.match(await pageText(await ruleFiles.default(props())), /Wazuh недоступен/);
  mocks.wazuh.getRuleFile = async () => { throw new WazuhApiError("boom", 500); };
  assert.match(await pageText(await ruleFile.default(props({ file: "local_rules.xml" }))), /Wazuh недоступен/);
});


test("PR133: верхние пороги не возвращают активных агентов с нулевыми счётчиками", async () => {
  await auth.createSession("viewer1", "viewer");
  const activity = [
    { agent_name: "busy-host", alerts: "40", critical: "3", rules: "7", last_alert: NOW },
    { agent_name: "quiet-host", alerts: "2", critical: "0", rules: "1", last_alert: NOW },
  ];
  mocks.wazuh.listAgents = async () => [
    { id: "001", name: "busy-host", status: "active" },
    { id: "002", name: "quiet-host", status: "active" },
    { id: "003", name: "silent-host", status: "disconnected" },
  ];
  routes = [{
    when: (sql) => sql.includes("uniqExact(rule_id) AS rules"),
    rows: (p) => activity.filter((a) =>
      within(p, "al", Number(a.alerts)) && within(p, "cr", Number(a.critical))),
  }];
  const scenarios: Record<string, string>[] = [{ alerts_max: "10" }, { critical_max: "0" }];
  for (const sp of scenarios) {
    const text = await pageText(await agents.default(props({}, sp)));
    assert.doesNotMatch(text, /busy-host/, JSON.stringify(sp));
    assert.match(text, /quiet-host/);
    assert.match(text, /silent-host/, "агент действительно без алертов остаётся видимым");
    assert.match(text, /Агенты · 2(?!\d)/);
  }
});

test("PR133: LIMIT активности не превращает 1001-го агента в молчащего", async () => {
  await auth.createSession("viewer1", "viewer");
  const activity = Array.from({ length: 1001 }, (_, i) => ({
    agent_name: "limit-host-" + i, alerts: String(1001 - i),
    critical: "1", rules: "1", last_alert: NOW,
  }));
  mocks.wazuh.listAgents = async () => activity.map((a, i) => ({
    id: String(i + 1), name: a.agent_name, status: "active",
  }));
  routes = [{
    when: (sql) => sql.includes("uniqExact(rule_id) AS rules"),
    rows: (p) => activity.slice(0, Number(p.get("param_limit") ?? activity.length)),
  }];
  const tree = await agents.default(props({}, { sort: "alerts", dir: "desc" }));
  const markup = html(tree as Parameters<typeof html>[0], "/wazuh/agents");
  const row = [...markup.matchAll(/<tr\b[^>]*>[\s\S]*?<\/tr>/g)]
    .find(([tag]) => tag.includes("limit-host-1000"));
  assert.ok(row, "зарегистрированный агент должен присутствовать");
  const cells = [...row[0].matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/g)]
    .map((m) => stripTags(m[1]));
  assert.deepEqual(cells.slice(3, 6), ["1", "1", "1"], "алерты, критичные, правила");
});

test("PR133: при сокращении раунда политик остаётся путь к результатам", async () => {
  await auth.createSession("viewer1", "viewer");
  let total = 160;
  const verdicts = Array.from({ length: total }, (_, i) => ({
    evaluated_at: NOW, entity_type: "agent", entity_id: String(i),
    entity_name: "policy-host-" + i, policy: "wazuh/agent",
    compliant: 0, violations: ["агент отключён"], status: "fail",
  }));
  routes = [
    { when: (sql) => sql.includes("system.columns"), rows: () => [{ n: "1" }] },
    { when: (sql) => sql.includes("max(evaluated_at) AS evaluated_max"),
      rows: () => [{ total: String(total), failed: String(total), unknown: "0", evaluated_max: NOW }] },
    { when: (sql) => sql.includes("SELECT evaluated_at, entity_type"), rows: (p) => {
      const offset = Number(p.get("param_offset"));
      return verdicts.slice(0, total).slice(offset, offset + Number(p.get("param_limit")));
    } },
  ];
  const render = async () => {
    const tree = await policies.default(props({}, { page: "2" }));
    return html(tree as Parameters<typeof html>[0], "/wazuh/policies", "page=2");
  };
  assert.match(stripTags(await render()), /policy-host-159/);
  total = 80;
  const markup = await render();
  assert.ok(
    stripTags(markup).includes("policy-host-0") || /\brel="prev"/.test(markup),
    "нужен переход на существующую страницу или ссылка назад; нельзя оставлять пустую таблицу без навигации",
  );
});

test("PR133: ссылка «Статус» меняет направление и порядок строк", async () => {
  await auth.createSession("viewer1", "viewer");
  mocks.wazuh.listAgents = async () => [
    { id: "001", name: "online-host", status: "active" },
    { id: "002", name: "offline-host", status: "disconnected" },
  ];
  const render = async (sp: URLSearchParams) => {
    const tree = await agents.default(props({}, Object.fromEntries(sp)));
    return html(tree as Parameters<typeof html>[0], "/wazuh/agents", sp.toString());
  };
  const initial = await render(new URLSearchParams("range=7d"));
  assert.ok(initial.indexOf("offline-host") < initial.indexOf("online-host"));
  const link = [...initial.matchAll(/<a\b[^>]*>/g)]
    .map(([tag]) => tag)
    .find((tag) => tag.includes('aria-label="Сортировать по «Статус» '));
  assert.ok(link);
  const href = /\bhref="([^"]+)"/.exec(link)?.[1];
  assert.ok(href);
  const target = new URL(href.replaceAll("&amp;", "&"), "http://fixture.invalid");
  assert.equal(target.searchParams.get("range"), "7d");
  assert.equal(target.searchParams.get("dir"), "asc",
    "клик не должен вести на тот же URL с прежним направлением");
  const next = await render(target.searchParams);
  assert.match(next, /online-host/);
  assert.match(next, /offline-host/);
  assert.ok(next.indexOf("online-host") < next.indexOf("offline-host"),
    "порядок статусов должен измениться вместе с направлением");
});
