/* eslint-disable @typescript-eslint/no-require-imports -- install Next's server stubs before loading the actions */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import type { Session } from "../src/lib/auth";
import { parseJournalParams, type JournalEvent } from "../src/lib/shared/journal";
import { parseQuery } from "../src/lib/shared/search-query";
import { parseIpComment, parseIpEdit, profileIp } from "../src/lib/shared/ip-profile";
import { installNextMocks, formData, loadAuth } from "./_next-mock";

const mocks = installNextMocks();
const auth = loadAuth();
const { saveIpAction, commentIpAction } = require("../src/lib/ip-actions") as typeof import("../src/lib/ip-actions");
const { markJournal } = require("../src/lib/ip-profiles") as typeof import("../src/lib/ip-profiles");
const { networkHref, parseNetworkParams, serviceLogHref } = require("../src/lib/network") as typeof import("../src/lib/network");
const revision = "5bb4797a-75ff-4475-ac7b-8cf565e2538a";
const ip = "192.0.2.65";
const raw = { ip: "::ffff:" + ip, icon: "office", display: "Москва", tags: "Офис, VPN, Офис, ", note: "Строка\r\n2" };
const prev = { error: null };

before(async () => {
  await auth.getAuthState();
  const pwd = readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", pwd, "NewPassw0rd.Test"), null);
  for (const role of ["analyst", "viewer"] as const) {
    assert.ok("password" in await auth.createUser(role, role));
  }
});

test("one IP identity across aliases, profiles, comments and network filters", () => {
  assert.equal(profileIp(" 2001:0DB8::0001 "), "2001:db8::1");
  assert.equal(profileIp("::ffff:c000:0241"), ip);
  assert.deepEqual(parseIpEdit(formData(raw)), { ok: true, value: {
    ip, icon: "office", display: "Москва", tags: ["Офис", "VPN"], note: "Строка\n2", host: "", owner: "", deleted: false, revision: "",
  } });
  assert.deepEqual(parseIpComment(formData({ ip: raw.ip, body: " <i>текст</i> " })), {
    ok: true, value: { ip, body: "<i>текст</i>" },
  });
  const f = parseNetworkParams({ ip: raw.ip, country: "gb", service: "a&b", listed: "1", range: "1h" });
  assert.equal(f.ip, ip);
  assert.equal(f.error, "");
  assert.equal(networkHref(f), "/network?range=1h&ip=192.0.2.65&service=a%26b&country=GB&listed=1");
  assert.ok(parseNetworkParams({ country: "123" }).error);
  assert.ok(parseNetworkParams({ service: "x\nx" }).error);
  for (const bad of ["10.0.0.0/24", "host", "1.2.3.4:443", "[::1]", "fe80::1%en0", "010.0.0.1", "localhost", "127.1", "a".repeat(65)]) {
    assert.equal(profileIp(bad), null);
    assert.ok(parseNetworkParams({ ip: bad }).error);
    assert.equal(parseIpComment(formData({ ip: bad, body: "ok" })).ok, false);
  }
});

test("/network → события: канонический клиент, точный сервис и исходный период", () => {
  const service = "edge *& +.test";
  const f = parseNetworkParams({ range: "1h", service, country: "GB", listed: "1" });
  const url = new URL(serviceLogHref(f, service, raw.ip), "http://argus.test");
  assert.equal(url.pathname, "/events");
  const filters = parseJournalParams(url.searchParams);
  assert.equal(filters.range, "1h");
  assert.deepEqual(parseQuery(filters.q), [
    { field: "clientip", op: "=", value: ip, negate: false },
    { field: "node", op: "=", value: service, negate: false, quoted: true },
  ]);
});

test("reject ambiguous icons, overlong fields and invisible controls, strip metadata on deletion", () => {
  const edit = (values: Record<string, string>) => parseIpEdit(formData({ ...raw, ...values }));
  for (const icon of ["", "constructor", "__proto__", "toString", "bad"]) assert.equal(edit({ icon }).ok, false);
  for (const tags of ["1,2,3,4,5,6,7", "a".repeat(33), "a\nb", ",".repeat(257)]) assert.equal(edit({ tags }).ok, false);
  for (const display of ["a\nb", "a\u202eb", "a".repeat(101)]) assert.equal(edit({ display }).ok, false);
  for (const body of ["a\u0000b", "a\u2066b", "a".repeat(2001)]) {
    assert.equal(parseIpComment(formData({ ip, body })).ok, false);
    assert.equal(edit({ note: body }).ok, false);
  }
  assert.equal(parseIpComment(formData({ ip, body: "   \n" })).ok, false);
  assert.equal(edit({ intent: "delete" }).ok, false);
  assert.equal(edit({ revision: "wat" }).ok, false);
  assert.deepEqual(edit({ intent: "delete", revision }), { ok: true,
    value: { ip, revision, deleted: true, display: "", icon: "network", tags: [], note: "", host: "", owner: "" } });
  // Удаление сбрасывает и хост с ответственным, даже если форма их прислала.
  assert.deepEqual(edit({ intent: "delete", revision, host: "gw", owner: "i.petrov" }), { ok: true,
    value: { ip, revision, deleted: true, display: "", icon: "network", tags: [], note: "", host: "", owner: "" } });
});

test("host and owner: one hostname, a passport person id, nothing free-form", () => {
  const edit = (values: Record<string, string>) => parseIpEdit(formData({ ...raw, ...values }));
  for (const host of ["gw-01", "GW-01.Example.Local", "сервер-1.пример.рф", "a", "srv_02", "a".repeat(253)]) {
    const r = edit({ host: " " + host + " ", owner: "i.petrov" });
    assert.ok(r.ok && r.value.host === host && r.value.owner === "i.petrov", host);
  }
  for (const host of ["gw 01", "gw\n01", "-gw", "gw.", "gw\u202e", "<b>", "gw;rm", "a".repeat(254), "http://gw"]) {
    assert.equal(edit({ host }).ok, false, host);
  }
  for (const owner of ["I.Petrov", "петров", "i petrov", "-x", "a".repeat(65), "x\u200b"]) {
    assert.equal(edit({ owner }).ok, false, owner);
  }
  assert.ok(edit({ owner: "5bb4797a-75ff-4475-ac7b-8cf565e2538a" }).ok, "uuid id из паспорта");
});

test("owner must exist in the passport unless it is unchanged", async (t) => {
  await auth.createSession("admin", "admin");
  let current: object | null = null;
  let person = false;
  const sql: string[] = [];
  t.mock.method(globalThis, "fetch", async (_input: URL, init: RequestInit) => {
    const q = String(init.body);
    sql.push(q);
    if (q.includes("FROM console_ip_profiles")) return current ? Response.json(current) : new Response("");
    if (q.includes("FROM identities")) return person ? Response.json({ person_id: "i.petrov", display: "Иван", kind: "person", team: "", note: "" }) : new Response("");
    return new Response("");
  });
  const withOwner = formData({ ...raw, owner: "i.petrov", host: "gw-01" });
  assert.match((await saveIpAction(prev, withOwner)).error ?? "", /нет в паспорте/);
  assert.ok(!sql.some((q) => q.startsWith("INSERT")), "no write for unknown owner");
  person = true;
  assert.equal((await saveIpAction(prev, withOwner)).ok, true);
  const insert = sql.find((q) => q.startsWith("INSERT INTO console_ip_profiles"));
  assert.match(insert ?? "", /\{host:String\}, \{owner:String\}/);
  // Персону удалили из паспорта — правка остальных полей не требует нового выбора.
  person = false;
  current = { ip, revision, owner: "i.petrov" };
  sql.length = 0;
  assert.equal((await saveIpAction(prev, formData({ ...raw, revision, owner: "i.petrov", display: "Иное" }))).ok, true);
  assert.ok(!sql.some((q) => q.includes("FROM identities")));
});

test("role checks precede storage, audit omits notes, stale forms cannot overwrite changes", async (t) => {
  const db = t.mock.method(globalThis, "fetch", async () => new Response(""));
  const comment = formData({ ip: raw.ip, body: "Только для дежурного", author: "admin" });
  await auth.createSession("viewer", "viewer");
  assert.match((await commentIpAction(prev, comment)).error ?? "", /Недостаточно/);
  assert.match((await saveIpAction(prev, formData(raw))).error ?? "", /Недостаточно/);
  await auth.createSession("analyst", "analyst");
  assert.match((await saveIpAction(prev, formData(raw))).error ?? "", /Недостаточно/);
  assert.equal(db.mock.callCount(), 0);
  assert.equal((await commentIpAction(prev, comment)).ok, true);
  assert.deepEqual(mocks.audit.at(-1), { user: "analyst", action: "ip.comment", target: ip, detail: "" });
  await auth.createSession("admin", "admin");
  assert.equal((await saveIpAction(prev, formData(raw))).ok, true);
  assert.deepEqual(mocks.audit.at(-1), { user: "admin", action: "ip.profile.save", target: ip, detail: "" });
  assert.equal(db.mock.callCount(), 3);
  assert.match((await saveIpAction(prev, formData({ ...raw, revision }))).error ?? "", /изменилась/);
  assert.equal(db.mock.callCount(), 4, "only read current revision");
  t.mock.method(mocks.queries, "audit", async () => { throw new Error("audit down"); });
  assert.match((await commentIpAction(prev, comment)).error ?? "", /Журнал действий/);
  assert.equal(db.mock.callCount(), 4, "no unaudited write");
});

for (const intent of ["save", "delete", "create"]) {
  test(`IP profile: concurrent ${intent} and stale edit are serialized per canonical IP`, { timeout: 5000 }, async (t) => {
    await auth.createSession("admin", "admin");
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    // Two server bundles may load the same action independently.
    const load = createRequire(__filename);
    const key = load.resolve("../src/lib/ip-actions");
    const cached = load.cache[key];
    delete load.cache[key];
    t.after(() => { load.cache[key] = cached; });
    const { saveIpAction: anotherTab } = load(key) as typeof import("../src/lib/ip-actions");
    assert.notEqual(anotherTab, saveIpAction);
    const base = intent === "create" ? "" : revision;
    let active = base;
    let writes = 0;
    const audits = mocks.audit.length;
    t.mock.method(globalThis, "fetch", async (input: URL, init: RequestInit) => {
      const params = input.searchParams;
      if (params.get("param_ip") !== ip) return new Response("");
      if (String(init.body).startsWith("SELECT")) {
        return active ? Response.json({ revision: active }) : new Response("");
      }
      if (++writes === 1) {
        started.resolve();
        await release.promise;
      }
      assert.equal(params.get("async_insert"), "0");
      active = params.get("param_deleted") === "1" ? "" : crypto.randomUUID();
      return new Response("");
    });
    const first = saveIpAction(prev, formData({ ...raw, revision: base, intent: intent === "delete" ? "delete" : "save" }));
    await started.promise;
    const stale = anotherTab(prev, formData({ ...raw, ip, revision: base, display: "Другая вкладка" }));
    try {
      // Another IP must be writable while the first INSERT is still pending.
      assert.equal((await saveIpAction(prev, formData({ ...raw, ip: "192.0.2.66" }))).ok, true);
    } finally {
      release.resolve();
    }
    assert.equal((await first).ok, true);
    assert.match((await stale).error ?? "", /изменилась/);
    assert.equal(writes, 1);
    assert.equal(mocks.audit.slice(audits).filter((entry) => entry.target === ip).length, 1);
    if (intent === "delete") {
      assert.equal(active, "");
      assert.equal((await saveIpAction(prev, formData(raw))).ok, true);
      assert.equal(writes, 2, "a fresh blank form can re-create a deleted profile");
    }
  });
}

test("IP profile: failed audit releases the address for another save", { timeout: 5000 }, async (t) => {
  await auth.createSession("admin", "admin");
  const db = t.mock.method(globalThis, "fetch", async () => new Response(""));
  const audit = t.mock.method(mocks.queries, "audit", async () => { throw new Error("audit down"); });
  assert.match((await saveIpAction(prev, formData(raw))).error ?? "", /Журнал действий/);
  assert.equal(db.mock.callCount(), 1);
  audit.mock.restore();
  assert.equal((await saveIpAction(prev, formData(raw))).ok, true);
  assert.equal(db.mock.callCount(), 3);
});

test("interactive analysts alone receive markers, including IPv4-mapped variants, without changing event data", async (t) => {
  const mark = { ip, display: "Офис", icon: "office", tags: ["VPN"] };
  const db = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify(mark)));
  const rows = [{ src_ip: raw.ip, dst_ip: "" }, { src_ip: "", dst_ip: ip }] as JournalEvent[];
  const session: Session = { kind: "console", role: "analyst", user: "id", mustChangePassword: false, sso: false };
  for (const kind of ["api-token", "issuer", "triage-session"] as const) {
    assert.equal(await markJournal(rows, { ...session, kind, role: "admin" }), rows);
  }
  assert.equal(await markJournal(rows, { ...session, role: "viewer" }), rows);
  assert.equal(db.mock.callCount(), 0);
  const enriched = await markJournal(rows, session);
  assert.equal(db.mock.callCount(), 1);
  assert.deepEqual(enriched[0].ip_marks?.src, mark);
  assert.deepEqual(enriched[1].ip_marks?.dst, mark);
  assert.equal(rows[0].ip_marks, undefined);
});
