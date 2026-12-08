// Страницы паспорта субъекта с данными: список персон (сводка по алиасам,
// непривязанные субъекты, роли, пустое состояние, хранилище недоступно),
// паспорт (алиасы открытые/закрытые/на удержании/неоднозначные, разделы,
// инциденты по действию алиаса, таймлайн, частичная деградация, формы admin,
// 404), резолв по алиасу (нет значения, найден → паспорт, не привязан,
// неоднозначно, хранилище недоступно). ClickHouse — подмена fetch по подстроке SQL.
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { installNextMocks, isRedirect, loadAuth } from "./_next-mock";
import type React from "react";
import { html, pageText, stripTags } from "./_render";
import { summaryRows } from "./_summary-mock";
import { TRACE_ROWS_MAX, type TraceRow } from "../src/lib/shared/actor-trace";

const auth = loadAuth();
const mocks = installNextMocks();

/* eslint-disable @typescript-eslint/no-require-imports -- страницы грузятся после моков */
type Props = { params: Promise<Record<string, string>>; searchParams: Promise<Record<string, string | string[] | undefined>> };
type Page = { default: (props: Props) => Promise<unknown>; generateMetadata?: (props: Props) => Promise<{ title?: string }> };
const actorsPage = require("../src/app/(console)/actors/page") as Page;
const actorPage = require("../src/app/(console)/actors/[id]/page") as Page;
const byAliasPage = require("../src/app/(console)/actors/by-alias/page") as Page;
/* eslint-enable @typescript-eslint/no-require-imports */

const props = (params: Record<string, string> = {}, sp: Record<string, string> = {}): Props => ({ params: Promise.resolve(params), searchParams: Promise.resolve(sp) });
const isNotFound = (e: unknown): boolean => e instanceof Error && /NEXT_HTTP_ERROR_FALLBACK;404|NEXT_NOT_FOUND/.test(String((e as { digest?: string }).digest ?? e.message));

/* ===== fetch: ClickHouse по подстроке SQL ===== */
type Route = { when: (sql: string) => boolean; rows: (params: URLSearchParams) => Record<string, unknown>[]; fail?: boolean };
let routes: Route[] = [];
let chDown = false;
const fetched: string[] = [];
globalThis.fetch = (async (input: URL | string | Request, init?: RequestInit) => {
  const sql = String(init?.body ?? "");
  fetched.push(sql);
  if (chDown) throw Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:9"), { cause: { code: "ECONNREFUSED" } });
  for (const r of routes) {
    if (!r.when(sql)) continue;
    if (r.fail) return new Response("Code: 60. DB::Exception: Table argus.events does not exist", { status: 500 });
    const params = new URL(input instanceof Request ? input.url : String(input)).searchParams;
    return new Response(r.rows(params).map((x) => JSON.stringify(x)).join("\n") + "\n");
  }
  return new Response("");
}) as typeof fetch;

const OPEN = "2020-01-01 00:00:00.000";
const persons = [
  { person_id: "i.petrov", display: "Иван Петров", kind: "person", team: "platform", note: "дежурный" },
  { person_id: "svc.backup", display: "", kind: "service", team: "", note: "" },
  { person_id: "a.smirnova", display: "Анна Смирнова", kind: "person", team: "", note: "" },
];
const alias = (person_id: string, alias_kind: string, alias_value: string, over: Record<string, unknown> = {}) => ({
  person_id, alias_kind, alias_value, valid_from: OPEN, valid_to_raw: null, source: "yaml", confidence: 1, note: "", ...over,
});
const aliases = [
  alias("i.petrov", "login", "ivan.petrov"),
  alias("i.petrov", "ip", "10.0.0.5", { valid_to_raw: "2021-01-01 00:00:00.000", source: "event:vpn", note: "старый адрес" }),
  alias("i.petrov", "email", "ivan@corp.local", { confidence: "0.3", note: "policy:hold:many-logins", source: "event:idp" }),
  alias("i.petrov", "host", "ws-ivan"),
  alias("a.smirnova", "login", "a.smirnova"),
  alias("a.smirnova", "uid", "ivan.petrov"), // тот же actor_name у другой персоны — неоднозначность
  alias("a.smirnova", "bogus", "x"), // неизвестный вид — отбрасывается
];
const TS = "2026-10-29 09:30:00.000";
const logRow = (action: string, outcome: string, over: Record<string, unknown> = {}) => ({
  ts: TS, source: "linux.auth", source_class: "syslog", action, outcome, severity: 3, actor_name: "ivan.petrov", actor_kind: "user", object: "", node: "bastion",
  session_id: "", src_ip: "203.0.113.5", dst_ip: "", value: 0, unit: "", attrs: {}, pii: 0, ...over,
});

/** Маршруты для всех запросов паспорта. */
function fullRoutes(): Route[] {
  return [
    { when: (s) => s.includes("FROM identities") && !s.includes("identity_aliases") && s.includes("WHERE person_id = {id:String}"), rows: (q) => persons.filter((p) => p.person_id === (q.get("param_id") ?? "i.petrov")) },
    { when: (s) => s.includes("FROM identities") && !s.includes("identity_aliases") && s.includes("ORDER BY display"), rows: () => persons },
    { when: (s) => s.includes("LEFT JOIN"), rows: () => [] },
    { when: (s) => s.includes("FROM identity_aliases") && s.includes("WHERE person_id = {id:String}"), rows: () => aliases.filter((a) => a.person_id === "i.petrov") },
    { when: (s) => s.includes("FROM identity_aliases"), rows: () => aliases },
    // Активность списка: персона 1 плана — первая персона с алиасами.
    { when: (s) => s.includes("GROUP BY hits") && s.includes("FROM events"), rows: () => [{ p: 1, n: 5, last_ts: "2026-10-29 09:00:00.000" }] },
    { when: (s) => s.includes("countIf(") && s.includes("FROM incidents_current"), rows: () => [{ i0: 0, i1: 2 }] },
    { when: (s) => s.includes("groupUniqArray"), rows: () => [
      { actor_name: "a.smirnova", count: 40, first_ts: TS, last_ts: TS, sources: ["idp"] },
      { actor_name: "guest7", count: "12", first_ts: TS, last_ts: TS, sources: ["linux.auth", "vpn"] },
      { actor_name: "ivan.petrov", count: 9, first_ts: TS, last_ts: TS, sources: ["linux.auth"] },
    ] },
    // Сводка — один запрос (GROUP BY p): строка с k — часть сводки.
    { when: (s) => s.includes("ARRAY JOIN [('class'"), rows: () => summaryRows([
      { k: "class", source_class: "syslog", count: "7" }, { k: "class", source_class: "netflow", count: 3 },
      { k: "node", node: "bastion", count: 4, first_ts: TS, last_ts: TS },
      { k: "ip", src_ip: "203.0.113.5", count: 2, first_ts: TS, last_ts: TS },
      { k: "source", source: "linux.auth", source_class: "syslog", count: 7, first_ts: TS, last_ts: TS },
    ]) },
    { when: (s) => s.includes("incident_id AS id"), rows: () => [
      { id: "INC-7", level: "high", status: "new", rule_id: "ssh.bruteforce", rule_title: "Перебор SSH", created_s: "2026-10-29 09:30:00", actor_name: "ivan.petrov", first_s: "2026-10-29 09:00:00" },
      { id: "INC-8", level: "low", status: "weird", rule_id: "x", rule_title: "До алиаса", created_s: "2026-10-29 09:30:00", actor_name: "ivan.petrov", first_s: "2019-01-01 00:00:00" },
    ] },
    // Разделы получают собственные строки по параметру section. Общая лента
    // ниже сохраняет все семь событий и больше не служит ответом каждого раздела.
    { when: (s) => s.includes("{section:String}"), rows: (params) => ({
      login: [logRow("auth.login", "failure")],
      host: [logRow("sudo", "success", { object: "/bin/ls" })],
      network: [logRow("net.flow", "allow", { source: "netflow.core", source_class: "netflow", dst_ip: "8.8.8.8", node: "" })],
      app: [logRow("app.authorize", "success", { src_ip: "" })],
      change: [logRow("user.create", "success", { object: "guest7" }), logRow("identity.alias", "deny")],
    } as Record<string, Record<string, unknown>[]>)[params.get("param_section") ?? ""] ?? [] },
    { when: (s) => s.includes("ORDER BY ts DESC LIMIT"), rows: () => [
      logRow("auth.login", "failure"),
      logRow("sudo", "success", { object: "/bin/ls" }),
      logRow("net.flow", "allow", { source: "netflow.core", source_class: "netflow", dst_ip: "8.8.8.8", node: "" }),
      logRow("app.authorize", "success", { src_ip: "" }),
      logRow("user.create", "success", { object: "guest7" }),
      logRow("identity.alias", "deny"),
      logRow("misc", "", { actor_name: "" }),
    ] },
  ];
}

before(async () => {
  await auth.getAuthState();
  const pwd = fs.readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", pwd, "AdminPassw0rd."), null);
  for (const [name, role] of [["viewer1", "viewer"], ["analyst1", "analyst"]] as const) assert.ok("password" in (await auth.createUser(name, role)));
  console.error = () => undefined;
});

beforeEach(() => {
  routes = fullRoutes();
  chDown = false;
  fetched.length = 0;
  mocks.jar.clear();
});

/* ===== Список ===== */

/** Часть страницы списка с таблицей персон (после вкладок): плитки сверху тоже называют персон. */
const personsPart = (text: string): string => text.slice(text.indexOf("Какие персоны показать"));

test("список: плитки про риск, персоны по риску и свежести, неактивные свёрнуты, отдел и последняя активность", async () => {
  await auth.createSession("analyst1", "analyst");
  const text = await pageText(await actorsPage.default(props({}, { range: "24h" })));
  assert.match(text, /С инцидентами\D*1 персона/, "два инцидента у a.smirnova");
  assert.match(text, /Без владельца\D*1 учёток/, "guest7 — единственная учётка без действующего алиаса");
  assert.match(text, /Последняя активность .* Иван Петров/);
  assert.match(text, /Активны 1 из 3/, "события есть только у i.petrov");
  assert.match(text, /служебных 1/);
  assert.doesNotMatch(text, /Команда/, "подразделение подписано «Отдел»");
  const table = personsPart(text);
  assert.match(table, /Персона Отдел Инциденты Событий Последняя активность/);
  assert.ok(table.indexOf("Анна Смирнова") < table.indexOf("Иван Петров"), "сначала персона с инцидентами");
  assert.match(table, /platform/);
  assert.match(table, /2026-10-29 09:00/, "последняя активность i.petrov (точное время — в подсказке)");
  assert.match(table, /Ещё 1 без активности за 24 часа.*svc\.backup/, "персона без активности свёрнута, показана по id");
  assert.match(table, /служебная/);
  const evs = fetched.filter((s) => s.includes("FROM events") && s.includes("GROUP BY hits"));
  assert.equal(evs.length, 1, "события всех персон — одним проходом");
  assert.match(evs[0], /transform\(lowerUTF8\(actor_name\), \{ap_k1:Array\(String\)\}/, "login сравнивается без регистра");
  assert.ok(!evs[0].includes("ivan@corp.local"), "значения — параметрами, не в тексте SQL");
  assert.ok(fetched.some((s) => s.includes("FROM events") && s.includes("parseDateTime64BestEffort({from:String}")), "окно периода параметрами");
});

test("список: один период на всю страницу — учётки без владельца считаются за выбранный период", async () => {
  await auth.createSession("analyst1", "analyst");
  const text = await pageText(await actorsPage.default(props({}, { range: "30d" })));
  assert.match(text, /Учётки без владельца · за 30 дней/);
  const unbound = fetched.filter((s) => s.includes("groupUniqArray(5)(source)"));
  assert.ok(unbound.length >= 1, "запрос учёток без владельца");
  assert.doesNotMatch(text, /actor_name/, "без внутренних имён полей");
});

test("список: учётки без владельца — привязанные отфильтрованы, аналитик видит «Чья это учётка?», администратор — «Привязать»", async () => {
  await auth.createSession("analyst1", "analyst");
  let text = await pageText(await actorsPage.default(props()));
  assert.match(text, /guest7/);
  assert.match(text, /linux\.auth vpn/, "источники — отдельными метками");
  assert.ok(!/a\.smirnova 40/.test(text), "a.smirnova привязана действующим алиасом");
  assert.match(text, /Чья это учётка\?/);
  assert.ok(!/Привязать/.test(text));
  mocks.jar.clear();
  await auth.createSession("admin", "admin");
  text = await pageText(await actorsPage.default(props()));
  assert.match(text, /Привязать/);
});

test("список: нет персон — подсказка без API (техника — только администратору); все учётки связаны — отдельная фраза", async () => {
  await auth.createSession("analyst1", "analyst");
  routes = [
    { when: (s) => s.includes("FROM identities") && !s.includes("identity_aliases"), rows: () => [] },
    { when: (s) => s.includes("FROM identity_aliases"), rows: () => [] },
    { when: (s) => s.includes("groupUniqArray"), rows: () => [] },
  ];
  let text = await pageText(await actorsPage.default(props()));
  assert.match(text, /Персон пока нет/);
  assert.doesNotMatch(text, /identities\.yml|PUT \/api/, "аналитику — без путей API");
  assert.match(text, /Все учётки, активные за 7 дней ?, связаны с людьми/);
  assert.match(text, /Активны 0 из 0/);
  mocks.jar.clear();
  await auth.createSession("admin", "admin");
  text = await pageText(await actorsPage.default(props()));
  assert.match(text, /identities\.yml/, "администратору — в свёрнутом блоке");
});

test("список: хранилище недоступно — панель «недоступно» вместо таблицы и алерт у непривязанных, страница не падает", async () => {
  await auth.createSession("analyst1", "analyst");
  chDown = true;
  const text = await pageText(await actorsPage.default(props()));
  assert.match(text, /недоступн/i);
  assert.match(text, /Список недоступен/);
  assert.ok(!/из 3/.test(text));
});

/* ===== Паспорт ===== */

test("паспорт: алиасы (действует / закрыт / на удержании / неоднозначно), сводка, разделы, инциденты по действию алиаса, таймлайн; аналитик без форм", async () => {
  await auth.createSession("analyst1", "analyst");
  const text = await pageText(await actorPage.default(props({ id: "i.petrov" }, { range: "7d", raw: "1" })));
  assert.match(text, /Иван Петров i\.petrov/);
  assert.match(text, /человек · отдел platform · дежурный/);
  assert.match(text, /Алиасы · 4 неоднозначных 1 · на удержании 1/);
  assert.match(text, /ivan\.petrov/);
  assert.match(text, /неоднозначно/, "login ivan.petrov действует и как uid у a.smirnova");
  assert.match(text, /на удержании/);
  assert.match(text, /политика many-logins/);
  assert.match(text, /старый адрес/, "заметка закрытого алиаса");
  assert.match(text, /2021-01-01 00:00:00/, "закрытый алиас — дата «по»");
  assert.match(text, /действует/);
  assert.match(text, /0\.30/);
  assert.match(text, /10 событий за 7 дней/);
  assert.match(text, /Узлы · адреса 1 · 1/);
  assert.match(text, /Инциденты\D*1 с участием субъекта/, "INC-8 начался до действия алиаса и не считается");
  assert.match(text, /syslog 7 · netflow 3/);
  assert.match(text, /linux\.auth 7/);
  assert.match(text, /Входы · 1/);
  assert.match(text, /отказов 1/);
  assert.match(text, /Хосты и сеансы · 1/);
  assert.match(text, /Сеть · 1/);
  assert.match(text, /Приложения · 1/);
  assert.match(text, /Изменения · 2/, "user.create success и identity.alias");
  assert.match(text, /INC-7/);
  assert.ok(!/INC-8/.test(text));
  assert.match(text, /Перебор SSH/);
  assert.match(text, /Последние события · 7/);
  assert.match(text, /8\.8\.8\.8|bastion/);
  assert.match(text, /делятся с другой персоной/, "подсказка про неоднозначность");
  assert.match(text, /на удержании.*в сшивку не входят/);
  assert.ok(!/Добавить алиас/.test(text), "форма привязки — только admin");
  assert.ok(!/Закрыть алиас/.test(text));
  assert.match(text, /открыть в журнале по ivan\.petrov/, "основной алиас — login");
  const rec = mocks.audit.find((a) => a.action === "actor.view" && a.target === "i.petrov" && a.detail === "7d");
  assert.ok(rec, "просмотр записан до чтения");
  const tl = fetched.find((s) => s.includes("ORDER BY ts DESC LIMIT"))!;
  assert.ok(!tl.includes("ivan@corp.local"), "удержанный алиас в предикате отсутствует");
  assert.ok(!tl.includes("10.0.0.5"), "закрытый в 2021 алиас вне окна");
});

test("паспорт: длинный раздел показывает 50 строк и явно сообщает полный размер выборки", async () => {
  await auth.createSession("analyst1", "analyst");
  const section = routes.find((route) => route.when("SELECT * WHERE section = {section:String}"));
  assert.ok(section);
  const original = section.rows;
  section.rows = (params) => params.get("param_section") === "login"
    ? Array.from({ length: 60 }, (_, i) => logRow("auth.login", "success", { object: `section-entry-${String(i).padStart(3, "0")}` }))
    : original(params);
  const text = await pageText(await actorPage.default(props({ id: "i.petrov" }, { raw: "1" })));
  assert.match(text, /Входы · 60/);
  assert.match(text, /50 из 60.*Markdown.*API/, "ограничение страницы не выдаётся за полный результат");
  assert.match(text, /section-entry-049/, "последняя видимая строка присутствует");
  assert.doesNotMatch(text, /section-entry-050|section-entry-059/, "остальные строки доступны через полный экспорт");
});

test("паспорт: администратор видит формы — добавить, закрыть действующий, подтвердить удержанный; закрытый алиас кнопок не имеет", async () => {
  await auth.createSession("admin", "admin");
  const text = await pageText(await actorPage.default(props({ id: "i.petrov" })));
  assert.match(text, /Добавить алиас/);
  // Кнопки строк: «закрыть» у трёх действующих алиасов (в том числе удержанного), «подтвердить» — у удержанного; у закрытого 10.0.0.5 кнопок нет.
  assert.equal((text.match(/ закрыть /g) ?? []).length, 3, text.slice(0, 400));
  assert.equal((text.match(/ подтвердить /g) ?? []).length, 1);
  assert.match(text, /0\.30 события подтвердить закрыть/, "у удержанного алиаса — обе кнопки");
  assert.match(text, /старый адрес 1\.00 события почта/, "у закрытого алиаса кнопок нет");
  assert.match(text, /Markdown/, "кнопка выгрузки");
});

test("паспорт: часть запросов упала — «Часть данных временно недоступна», остальное показано; persona без алиасов — пустой паспорт", async () => {
  await auth.createSession("analyst1", "analyst");
  for (const r of routes) if (r.when("SELECT k FROM (SELECT ts FROM events) ARRAY JOIN [('class', '') AS p GROUP BY p")) r.fail = true;
  let text = await pageText(await actorPage.default(props({ id: "i.petrov" })));
  assert.match(text, /Часть данных временно недоступна/);
  assert.match(text, /Не удалось загрузить: сводка по классам, узлы, адреса, источники/, "сводка — один запрос: недоступна целиком");
  assert.match(text, /Узлы · адреса 0 · 0/);
  assert.match(text, /число событий неизвестно за 7 дней/, "не «0 событий»: ноль был бы ложью");
  assert.match(text, /Последние события · 7/, "остальные разделы на месте");

  // Персона без алиасов: предикат событий — «0», и подмена ClickHouse на такие запросы ничего не возвращает.
  routes = fullRoutes().map((r) => ({ ...r, when: (s: string) => r.when(s) && !/ AND 0 /.test(s) }));
  for (const r of routes) if (r.when("SELECT * FROM identity_aliases WHERE person_id = {id:String}")) r.rows = () => [];
  text = await pageText(await actorPage.default(props({ id: "i.petrov" })));
  assert.match(text, /Алиасов нет — паспорт пуст/);
  assert.match(text, /в окне нет событий по алиасам|Событий нет/);
  const tl = fetched.filter((s) => s.includes("ORDER BY ts DESC LIMIT")).at(-1)!;
  assert.match(tl, /WHERE ts >= .* AND 0 ORDER BY/, "без алиасов предикат — ложь, не весь журнал");
});

test("паспорт: неверный идентификатор и неизвестная персона — 404; хранилище недоступно — панель после записи в журнал", async () => {
  await auth.createSession("analyst1", "analyst");
  await assert.rejects(actorPage.default(props({ id: "Bad Id!" })), isNotFound);
  assert.equal(mocks.audit.filter((a) => a.target === "Bad Id!").length, 0, "неверный id не пишется в журнал");
  for (const r of routes) if (r.when("FROM identities GROUP BY person_id WHERE person_id = {id:String}")) r.rows = () => [];
  await assert.rejects(actorPage.default(props({ id: "nobody" })), isNotFound);
  assert.ok(mocks.audit.some((a) => a.action === "actor.view" && a.target === "nobody"), "просмотр несуществующей персоны записан");
  chDown = true;
  const text = await pageText(await actorPage.default(props({ id: "i.petrov" })));
  assert.match(text, /i\.petrov/);
  assert.match(text, /недоступн/i);
  assert.equal(await actorPage.generateMetadata!(props({ id: "i.petrov" })).then((m) => m.title), "i.petrov · Субъекты");
  assert.equal(await actorPage.generateMetadata!(props({ id: "Bad Id!" })).then((m) => m.title), "Субъект · Субъекты");
});

test("PR130: недоступная трасса не означает отсутствие отказов", async () => {
  await auth.createSession("analyst1", "analyst");
  routes.unshift({
    when: (sql) => sql.includes("AS first_ok_ts"),
    rows: () => [],
    fail: true,
  });
  const text = await pageText(await actorPage.default(props({ id: "i.petrov" })));
  assert.match(text, /Не удалось построить сеансы/);
  assert.doesNotMatch(text, /Отказы\s+0\s+отклонённых действий нет/);
});

test("PR130: другой uid сохраняет подпись, даже если отличается только регистром", async () => {
  await auth.createSession("analyst1", "analyst");
  routes.unshift(
    {
      when: (sql) => sql.includes("FROM identity_aliases"),
      rows: () => [
        alias("i.petrov", "uid", "Alice"),
        alias("i.petrov", "uid", "alice"),
      ],
    },
    {
      when: (sql) => sql.includes("AS first_ok_ts") && !sql.includes("dense_rank()"),
      rows: () => [{
        section: "app", origin: "203.0.113.5", target: "grafana",
        target_kind: "object", dst_port: 0, source: "app",
        action: "app.authorize", actor: "alice", details: [],
        count: 1, fails: 0, first_ts: TS, last_ts: TS,
      }],
    },
  );
  const text = await pageText(await actorPage.default(props({ id: "i.petrov" })));
  assert.match(text, /Доступ к grafana/);
  assert.match(text, /как alice/, "uid Alice и uid alice — разные учётные записи");
});

test("паспорт: обычное открытие — 4 запроса к events (сводка одним проходом, таймлайн, 2 трассы), разделы — только по ?raw=1", async () => {
  await auth.createSession("analyst1", "analyst");
  const events = (from: number) => fetched.slice(from).filter((s) => /\bFROM events\b/.test(s));
  let n = fetched.length;
  let text = await pageText(await actorPage.default(props({ id: "i.petrov" }, { range: "7d" })));
  const plain = events(n);
  assert.equal(plain.filter((s) => s.includes("{section:String}")).length, 0, "выборки разделов не запрашиваются");
  assert.equal(plain.filter((s) => s.includes("ARRAY JOIN [('class'")).length, 1, "сводка — один запрос");
  assert.equal(plain.length, 4, plain.map((s) => s.slice(0, 80)).join("\n"));
  assert.match(text, /Показать события по разделам/);
  assert.doesNotMatch(text, /Входы · 1/);
  assert.match(text, /10 событий за 7 дней/, "сводка из одного прохода — те же числа");
  assert.match(text, /Узлы · адреса 1 · 1/);

  n = fetched.length;
  text = await pageText(await actorPage.default(props({ id: "i.petrov" }, { range: "7d", raw: "1" })));
  assert.equal(events(n).filter((s) => s.includes("{section:String}")).length, 5, "по явной ссылке — пять выборок разделов");
  assert.match(text, /Входы · 1/);
  assert.doesNotMatch(text, /Показать события по разделам/);
});

/* ===== Резолв по алиасу ===== */

const redirectTo = (e: unknown): string => (isRedirect(e) ? String((e as { digest?: string }).digest).split(";")[2] : "");
const lookupPage = require("../src/app/(console)/actors/lookup/page") as Page; // eslint-disable-line @typescript-eslint/no-require-imports

test("по алиасу: без v — пустой поиск «Кому принадлежит»; одна персона — паспорт с тем же периодом (регистр и пробелы не мешают)", async () => {
  await auth.createSession("analyst1", "analyst");
  await assert.rejects(byAliasPage.default(props({}, { range: "30d" })), (e: unknown) => redirectTo(e) === "/actors/lookup?range=30d");
  assert.equal(fetched.filter((s) => s.includes("LEFT JOIN")).length, 0, "без значения резолв не выполняется");

  for (const r of routes) if (r.when("LEFT JOIN")) r.rows = () => [{ ...aliases[0], display: "Иван Петров", kind: "person" }];
  await assert.rejects(byAliasPage.default(props({}, { v: "  Ivan.Petrov ", range: "24h" })), (e: unknown) => redirectTo(e) === "/actors/i.petrov?range=24h");
  const q = fetched.find((s) => s.includes("LEFT JOIN"))!;
  assert.match(q, /\{lv:String\}/, "нижний регистр — параметром, не в SQL");
});

test("по алиасу: ничьё и неоднозначно — переход в «Кому принадлежит» с периодом; хранилище недоступно — панель", async () => {
  await auth.createSession("analyst1", "analyst");
  await assert.rejects(byAliasPage.default(props({}, { v: "guest7", range: "30d" })), (e: unknown) => redirectTo(e) === "/actors/lookup?v=guest7&range=30d");
  for (const r of routes) if (r.when("LEFT JOIN")) r.rows = () => [
    { ...aliases[0], display: "Иван Петров", kind: "person" },
    { ...aliases[5], display: "Анна Смирнова", kind: "person" },
  ];
  await assert.rejects(byAliasPage.default(props({}, { v: "ivan.petrov" })), (e: unknown) => redirectTo(e) === "/actors/lookup?v=ivan.petrov&range=7d");
  chDown = true;
  const text = await pageText(await byAliasPage.default(props({}, { v: "guest7" })));
  assert.match(text, /недоступн/i);
});

test("кому принадлежит: ничьё — вывод «сейчас ничьё», форма привязки только у admin (дата по умолчанию — сегодня); удержанный алиас не резолвит", async () => {
  await auth.createSession("analyst1", "analyst");
  let text = await pageText(await lookupPage.default(props({}, { v: "guest7" })));
  assert.match(text, /guest7 сейчас ничьё/);
  assert.match(text, /Привязать его к персоне может администратор/);
  assert.ok(!/Привязать к персоне/.test(text));

  for (const r of routes) if (r.when("LEFT JOIN")) r.rows = () => [{ ...aliases[2], display: "Иван Петров", kind: "person" }];
  text = await pageText(await lookupPage.default(props({}, { v: "ivan@corp.local" })));
  assert.match(text, /сейчас ничьё/, "алиас на удержании персону не резолвит");
  assert.match(text, /на удержании политика «many-logins»/, "пометка удержания — по-человечески");
  assert.doesNotMatch(text, /policy:hold/);
  assert.match(text, /событие входа в IdP/, "источник алиаса — по-человечески");

  mocks.jar.clear();
  await auth.createSession("admin", "admin");
  routes = fullRoutes();
  const markup = html(await lookupPage.default(props({}, { v: "203.0.113.9" })) as React.ReactElement);
  text = stripTags(markup);
  assert.match(text, /сейчас ничьё/);
  assert.match(text, /Привязать к персоне/);
  assert.match(text, /подобран по значению — проверьте/);
  assert.match(text, /IP-адрес часто общий/, "предупреждение для адреса");
  assert.match(markup, new RegExp(`name="from"[^>]*value="${new Date().toISOString().slice(0, 10)}"`), "по умолчанию — сегодня, не вся история");
  assert.match(markup, /<option value="i\.petrov"/, "персоны — подсказками поиска");
  assert.ok(fetched.some((s) => s.includes("FROM identities") && s.includes("ORDER BY display")), "admin получает список персон для формы");
});

test("кому принадлежит: принадлежит — вывод с паспортом того же периода; неоднозначно — кандидаты с закрытием алиаса у admin", async () => {
  await auth.createSession("analyst1", "analyst");
  for (const r of routes) if (r.when("LEFT JOIN")) r.rows = () => [{ ...aliases[0], display: "Иван Петров", kind: "person" }];
  let tree = await lookupPage.default(props({}, { v: "ivan.petrov", range: "30d" }));
  let text = await pageText(tree);
  assert.match(text, /ivan\.petrov сейчас принадлежит Иван Петров \( ?i\.petrov ?\) логин · с 2020-01-01/);
  assert.match(html(tree as React.ReactElement), /href="\/actors\/i\.petrov\?range=30d"/, "паспорт с тем же периодом");

  // id персоны без алиаса с таким значением — ответ «это id персоны», без формы привязки.
  for (const r of routes) if (r.when("LEFT JOIN")) r.rows = () => [];
  text = await pageText(await lookupPage.default(props({}, { v: "svc.backup" })));
  assert.match(text, /svc\.backup — это id персоны svc\.backup Открыть паспорт/);
  assert.doesNotMatch(text, /ничьё/);

  mocks.jar.clear();
  await auth.createSession("admin", "admin");
  for (const r of routes) if (r.when("LEFT JOIN")) r.rows = () => [
    { ...aliases[0], display: "Иван Петров", kind: "person" },
    { ...aliases[5], display: "Анна Смирнова", kind: "person" },
    { ...aliases[5], valid_from: "2019-01-01 00:00:00.000", valid_to_raw: "2019-06-01 00:00:00.000", display: "Анна Смирнова", kind: "person" },
  ];
  tree = await lookupPage.default(props({}, { v: "ivan.petrov" }));
  text = await pageText(tree);
  assert.match(text, /сейчас принадлежит нескольким персонам/);
  assert.match(text, /Иван Петров i\.petrov логин · с 2020-01-01/);
  assert.match(text, /Анна Смирнова a\.smirnova uid · с 2020-01-01/, "на персону одна запись — открытый интервал предпочтительнее");
  assert.match(html(tree as React.ReactElement), /aria-label="Закрыть алиас ivan\.petrov"/, "закрыть лишний алиас на месте");
});

/* ===== Диапазоны списка ===== */

test("список: пороги событий/инцидентов сужают персон; точное окно уходит в запрос параметрами", async () => {
  await auth.createSession("analyst1", "analyst");
  // events_min=1 — только i.petrov (5 событий).
  let text = personsPart(await pageText(await actorsPage.default(props({}, { range: "24h", events_min: "1" }))));
  assert.match(text, /Иван Петров/);
  assert.doesNotMatch(text, /Анна Смирнова/, "у a.smirnova нет событий за окно");
  assert.doesNotMatch(text, /служебная/, "svc.backup без событий");
  // incidents_min=1 — только a.smirnova (два инцидента).
  text = personsPart(await pageText(await actorsPage.default(props({}, { incidents_min: "1" }))));
  assert.match(text, /Анна Смирнова/);
  assert.doesNotMatch(text, /Иван Петров/);
  // Пороги, под которые никто не подходит, — пустое состояние с перечнем фильтров.
  text = await pageText(await actorsPage.default(props({}, { events_min: "100", incidents_max: "0" })));
  assert.match(text, /Нет персон по фильтрам: событий ≥ 100, инцидентов ≤ 0/);
  assert.match(text, /Активны 1 из 3/, "сводные плитки — по всем персонам");
  // Точное окно: границы — параметрами from/to запроса событий, подпись — интервал.
  const seen: URLSearchParams[] = [];
  routes = routes.map((r) => (r.when("GROUP BY hits FROM events") ? { ...r, rows: (p: URLSearchParams) => { seen.push(p); return r.rows(p); } } : r));
  text = await pageText(await actorsPage.default(props({}, { from: "2026-10-28T00:00", to: "2026-10-29T00:00" })));
  assert.match(text, /Персоны · 2026-10-28 00:00 — 2026-10-29 00:00 UTC/);
  assert.equal(seen[0]?.get("param_from"), "2026-10-28 00:00:00.000");
  assert.equal(seen[0]?.get("param_to"), "2026-10-29 00:00:00.000");
});


test("PR131: число учёток без владельца не выдаёт лимит списка за итог", async () => {
  await auth.createSession("analyst1", "analyst");
  routes.unshift({
    when: (sql) => sql.includes("GROUP BY actor_name") && sql.includes("groupUniqArray(5)(source)"),
    rows: () => Array.from({ length: 31 }, (_, i) => ({
      actor_name: `unbound_${i}`, count: 1,
      first_ts: TS, last_ts: TS, sources: ["linux.auth"],
    })),
  });
  const text = await pageText(await actorsPage.default(props()));
  assert.match(text, /Без владельца\D*(?:31|30\+|≥\s*30)\s+учёток/,
    "нужен полный итог или явная нижняя граница; ровно 30 — неверно");
});

test("PR131: пустая неполная выборка не означает, что все учётки привязаны", async () => {
  await auth.createSession("analyst1", "analyst");
  const bound = Array.from({ length: 90 }, (_, i) => ({
    actor_name: `bound_${i}`, count: 100 - i,
    first_ts: TS, last_ts: TS, sources: ["linux.auth"],
  }));
  const candidates = [...bound, {
    actor_name: "unbound_tail", count: 1,
    first_ts: TS, last_ts: TS, sources: ["linux.auth"],
  }];
  routes.unshift(
    {
      when: (s) => s.includes("GROUP BY actor_name") && s.includes("groupUniqArray(5)(source)"),
      rows: (p) => candidates.slice(0, Number(p.get("param_limit"))),
    },
    {
      when: (s) => s.includes("FROM identity_aliases"),
      rows: () => bound.map((r) => alias("i.petrov", "login", r.actor_name)),
    },
  );
  const text = await pageText(await actorsPage.default(props()));
  assert.doesNotMatch(text, /Все учётки.*связаны с людьми/,
    "91-я учётка не привязана, но не попала в пул кандидатов");
  assert.match(text, /может быть больше|неполная|неполон/,
    "неполнота должна быть видна и при нуле найденных учёток");
});

test("PR131: смена вкладки сохраняет окно с заданным только концом", async () => {
  await auth.createSession("analyst1", "analyst");
  const windows: (string | null)[][] = [];
  const activity = routes.find((r) => r.when("GROUP BY hits FROM events"))!;
  const original = activity.rows;
  activity.rows = (p) => {
    windows.push([p.get("param_from"), p.get("param_to")]);
    return original(p);
  };
  const tree = await actorsPage.default(props({}, {
    range: "30d", to: "2026-11-27T00:00",
  }));
  const markup = html(tree as React.ReactElement);
  const href = /href="([^"]*show=service[^"]*)"/.exec(markup)?.[1];
  assert.ok(href, "вкладка служебных персон доступна");
  const next = new URL(href.replace(/&amp;/g, "&"), "https://argus.test");
  await actorsPage.default(props({}, Object.fromEntries(next.searchParams)));
  assert.equal(windows.length, 2);
  assert.deepEqual(windows[0], [
    "2026-10-28 00:00:00.000", "2026-11-27 00:00:00.000",
  ]);
  assert.deepEqual(windows[1], windows[0],
    "смена вкладки не должна сокращать окно с 30 дней до суток");
});

test("PR131: вкладка сохраняет окно с одним to без range", async () => {
  await auth.createSession("analyst1", "analyst");
  const windows: (string | null)[][] = [];
  const activity = routes.find((r) => r.when("GROUP BY hits FROM events"))!;
  const original = activity.rows;
  activity.rows = (p) => {
    windows.push([p.get("param_from"), p.get("param_to")]);
    return original(p);
  };

  const tree = await actorsPage.default(props({}, { to: "2026-11-27T00:00" }));
  const markup = html(tree as React.ReactElement);
  const href = /href="([^"]*show=service[^"]*)"/.exec(markup)?.[1];
  assert.ok(href, "вкладка служебных персон доступна");
  const next = new URL(href.replace(/&amp;/g, "&"), "https://argus.test");
  await actorsPage.default(props({}, Object.fromEntries(next.searchParams)));

  assert.equal(windows.length, 2);
  assert.deepEqual(windows[0], [
    "2026-11-26 00:00:00.000", "2026-11-27 00:00:00.000",
  ]);
  assert.deepEqual(windows[1], windows[0],
    "смена вкладки не должна расширять окно с суток до семи дней");
});

test("PR131: плитка риска открывает посчитанных персон", async () => {
  await auth.createSession("analyst1", "analyst");
  const tree = await actorsPage.default(props({}, {
    range: "30d", incidents_max: "0", events_min: "1",
  }));
  const markup = html(tree as React.ReactElement);
  const tile = [...markup.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/g)]
    .find((m) => /С инцидентами/.test(stripTags(m[2])));
  assert.ok(tile, "положительный счётчик должен быть ссылкой");
  assert.match(stripTags(tile[2]), /1 персона/);

  const href = /href="([^"]+)"/.exec(tile[1])?.[1];
  assert.ok(href);
  const next = new URL(href.replace(/&amp;/g, "&"), "https://argus.test");
  assert.equal(next.searchParams.get("range"), "30d");
  const result = await actorsPage.default(props(
    {}, Object.fromEntries(next.searchParams),
  ));
  assert.match(personsPart(await pageText(result)), /Анна Смирнова/,
    "плитка считает Анну, значит переход должен показывать её");
});

const pr130TraceRow = (over: Partial<TraceRow> = {}): TraceRow => ({
  section: "login", origin: "203.0.113.5", target: "bastion",
  target_kind: "node", dst_port: 0, source: "linux.auth",
  action: "auth.login", actor: "ivan.petrov",
  count: 1, fails: 0, first_ts: TS, last_ts: TS, ...over,
});

async function pr130VisiblePassport(): Promise<string> {
  const tree = await actorPage.default(props({ id: "i.petrov" }));
  return stripTags(html(tree as Parameters<typeof html>[0]));
}

test("PR130: последняя активность включает более позднее сетевое событие", async () => {
  await auth.createSession("analyst1", "analyst");
  const later = "2026-10-29 10:30:00.000";
  routes.unshift(
    {
      when: (s) => s.includes("AS first_ok_ts") && !s.includes("dense_rank()"),
      rows: () => [pr130TraceRow()],
    },
    {
      when: (s) => s.includes("AS first_ok_ts") && s.includes("dense_rank()"),
      rows: () => [pr130TraceRow({
        section: "network", source: "ngfw", action: "net.firewall",
        target_kind: "dst", target: "198.51.100.10",
        first_ts: later, last_ts: later,
      })],
    },
    {
      when: (s) => s.includes("ARRAY JOIN [('class'"),
      rows: () => summaryRows([{
        k: "source", source: "ngfw", source_class: "ngfw", count: 1,
        first_ts: later, last_ts: later,
      }]),
    },
  );
  assert.match(await pr130VisiblePassport(),
    /Последняя активность\s+10-29 10:30\b/,
    "вход в 09:30 не должен перекрывать сетевое событие в 10:30");
});

test("PR130: усечённая трасса не доказывает отсутствие отказов", async () => {
  await auth.createSession("analyst1", "analyst");
  const end = Date.parse("2026-10-29T09:30:00Z");
  const stamp = (bucket: number) => new Date(end - bucket * 300_000).toISOString();
  // Десять узлов на пятиминутную корзину: менее семи дней.
  const allRows = Array.from({ length: TRACE_ROWS_MAX }, (_, i) =>
    pr130TraceRow({
      target: `bastion-${i % 10}`,
      first_ts: stamp(Math.floor(i / 10)),
      last_ts: stamp(Math.floor(i / 10)),
    }));
  const old = stamp(Math.ceil(TRACE_ROWS_MAX / 10));
  allRows.push(pr130TraceRow({ first_ts: old, last_ts: old, fails: 1 }));
  routes.unshift(
    {
      when: (s) => s.includes("AS first_ok_ts") && !s.includes("dense_rank()"),
      rows: (p) => allRows.slice(0, Number(p.get("param_cap"))),
    },
    {
      when: (s) => s.includes("AS first_ok_ts") && s.includes("dense_rank()"),
      rows: () => [],
    },
  );
  const text = await pr130VisiblePassport();
  const tile = /Отказы\s+([\s\S]*?)\s+Инциденты/.exec(text)?.[1];
  assert.ok(tile, "плитка отказов присутствует");
  assert.doesNotMatch(tile, /отклонённых действий нет/);
  assert.match(tile, /—|неизвест|непол|выборк|не менее|≥/,
    "ограничение выборки должно быть видно на самой плитке");
});

test("PR130: последняя активность сохраняется при сбое агрегатов", async () => {
  await auth.createSession("analyst1", "analyst");
  routes.unshift({
    when: (sql) => sql.includes("AS first_ok_ts")
      || sql.includes("ARRAY JOIN [('class'"),
    rows: () => [],
    fail: true,
  });
  const text = await pr130VisiblePassport();
  assert.match(text, /Не удалось загрузить: [^.]*источники/);
  assert.match(text, /Последние события · 7/);
  assert.doesNotMatch(text,
    /Последняя активность\s+—\s+в периоде нет событий/);
  assert.match(text, /Последняя активность\s+10-29 09:30\b/);
});

test("PR130: последняя активность остаётся видна при сбое агрегатных запросов", async () => {
  await auth.createSession("analyst1", "analyst");
  routes.unshift({
    when: (sql) => sql.includes("AS first_ok_ts")
      || sql.includes("ARRAY JOIN [('class'"),
    rows: () => [],
    fail: true,
  });

  const text = await pr130VisiblePassport();
  assert.match(text, /Не удалось построить сеансы/);
  assert.match(text, /Не удалось загрузить: [^.]*источники/);
  assert.match(text, /Последние события · 7/, "таймлайн успешно загружен");
  assert.match(text, /Последняя активность\s+10-29 09:30\b/,
    "последнее событие таймлайна учитывается без источников и сеансов");
  assert.doesNotMatch(text, /Последняя активность\s+—\s+в периоде нет событий/);
});
