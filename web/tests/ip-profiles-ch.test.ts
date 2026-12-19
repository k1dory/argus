import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";

serializeLiveFile({ before, after });

test("Network → журнал: все записи одного IP, отрицание сохраняет пустые и некорректные адреса", { skip }, async () => {
  await applyAllMigrations();
  const { parseNetworkParams, serviceLogHref } = await import("../src/lib/network");
  const { journalQuery, parseJournalParams } = await import("../src/lib/shared/journal");
  const { buildWhere } = await import("../src/lib/search");
  const service = "svc-" + randomBytes(6).toString("hex") + " *& +.test";
  const f = parseNetworkParams({ range: "1h", service });
  const v4 = ["192.0.2.1", "::ffff:192.0.2.1", "::FFFF:c000:201"];
  const v6 = ["2001:db8::1", "2001:0DB8:0000:0000:0000:0000:0000:0001"];
  const missing = ["", "not-an-address"];
  for (const ip of [...v4, ...v6, ...missing]) {
    await ch().chCommand(`INSERT INTO events (ts, node, source, action, src_ip)
      SELECT now() - INTERVAL 1 MINUTE, {node:String}, 'unit', 'proxy.access', {ip:String}`, { node: service, ip });
  }
  const check = async (q: string, expected: string[]) => {
    const b = buildWhere({ index: "events", q, range: "1h", page: 1 });
    assert.equal(b.error, null, q);
    const rows = await ch().chQuery<{ src_ip: string }>(`SELECT src_ip FROM events WHERE ${b.where}`, b.params);
    assert.deepEqual(rows.map((r) => r.src_ip).sort(), [...expected].sort(), q);
  };
  for (const ips of [v4, v6]) {
    const url = new URL(serviceLogHref(f, service, ips[1]), "http://argus.test");
    const filters = parseJournalParams(url.searchParams);
    assert.equal(url.pathname, "/events");
    assert.equal(filters.range, "1h");
    const q = journalQuery(filters);
    assert.ok(q.startsWith("clientip:" + ips[0] + " "), q);
    await check(q, ips);
    await check(q.replace("clientip:", "src:"), [ips[0]]);
    const others = [...(ips === v4 ? v6 : v4), ...missing];
    await check("-" + q, others);
    await check(q.replace("clientip:", "clientip!="), others);
  }
});

test("IP profiles: latest row, notes, discussion and soft deletion are independent", { skip }, async () => {
  await applyAllMigrations();
  const profiles = await import("../src/lib/ip-profiles");
  const ip = "2001:db8::" + Array.from({ length: 4 }, () => randomBytes(2).readUInt16BE().toString(16)).join(":");
  const mark = { ip, display: "Офис № 2", note: "Внутренний\nТест ' & ?", tags: ["отдел", "партнёр"], icon: "office" as const, host: "", owner: "", revision: "", deleted: false };
  await profiles.writeIpProfile(mark, "admin");
  const saved = await profiles.ipProfile(ip);
  assert.equal(saved?.note, mark.note);
  assert.deepEqual(saved?.tags, mark.tags);
  assert.ok(saved?.revision);
  for (const search of ["офИС №", "ПАРТНЁР", ip]) {
    const found = await profiles.recentIpMarks(search);
    assert.ok(found.some((m) => m.ip === ip), search);
    assert.ok(!JSON.stringify(found).includes("Внутренний"));
  }
  assert.ok(!(await profiles.recentIpMarks("Внутренний")).some((m) => m.ip === ip));
  assert.deepEqual(await profiles.recentIpMarks("' OR 1 = 1 --"), []);
  await profiles.writeIpProfile({ ...mark, display: "Отдел" }, "user-2");
  const [mini] = await profiles.ipMarks([ip, ip, "bad ip"]);
  assert.deepEqual(mini, { ip, display: "Отдел", tags: mark.tags, icon: "office" });
  assert.notEqual((await profiles.ipProfile(ip))?.revision, saved?.revision);
  await profiles.addIpComment(ip, "analyst", "В работе");
  await profiles.addIpComment(ip, "admin", "Проверено");
  const comments = await profiles.ipComments(ip);
  assert.deepEqual(comments.map((c) => [c.body, c.author]), [["Проверено", "admin"], ["В работе", "analyst"]]);
  await profiles.writeIpProfile({ ...mark, deleted: true }, "admin");
  assert.equal(await profiles.ipProfile(ip), null);
  assert.deepEqual(await profiles.ipMarks([ip]), []);
  assert.deepEqual(await profiles.recentIpMarks(ip), []);
  assert.equal((await profiles.ipComments(ip)).length, 2);
});

test("IP card: host and owner live in the profile revision, incidents are computed from actor and node", { skip }, async () => {
  await applyAllMigrations();
  const profiles = await import("../src/lib/ip-profiles");
  const octet = () => 1 + randomBytes(1)[0] % 250;
  const ip = `198.51.${octet()}.${octet()}`;
  const base = { ip, display: "Шлюз", note: "", tags: [], icon: "server" as const, revision: "", deleted: false };
  await profiles.writeIpProfile({ ...base, host: "gw-01.example.local", owner: "i.petrov" }, "admin");
  const first = await profiles.ipProfile(ip);
  assert.deepEqual([first?.host, first?.owner], ["gw-01.example.local", "i.petrov"]);
  await profiles.writeIpProfile({ ...base, display: "Шлюз 2", host: "", owner: "" }, "admin");
  const second = await profiles.ipProfile(ip);
  assert.deepEqual([second?.display, second?.host, second?.owner], ["Шлюз 2", "", ""], "fields are cleared by the newer revision");
  assert.notEqual(second?.revision, first?.revision);
  assert.deepEqual(Object.keys((await profiles.ipMarks([ip]))[0]).sort(), ["display", "icon", "ip", "tags"], "markers never carry host or owner");

  const tag = randomBytes(4).toString("hex");
  const rows: [string, string, string, string][] = [
    [`INC-9${tag}1`, ip, "srv", "2026-12-01 10:00:00"],
    [`INC-9${tag}2`, "::ffff:" + ip, "srv", "2026-12-02 10:00:00"],
    [`INC-9${tag}3`, "alice", ip, "2026-12-03 10:00:00"],
    [`INC-9${tag}4`, ip + "0", "srv", "2026-12-04 10:00:00"],
    [`INC-9${tag}5`, "-", "", "2026-12-05 10:00:00"],
  ];
  for (const [id, actor, node, created] of rows) {
    await ch().chCommand(`INSERT INTO incidents (incident_id, updated_at, created_at, rule_id, rule_title, level, status, actor_name, node)
      SELECT {id:String}, now(), toDateTime({created:String}, 'UTC'), 'r', 'Правило', 'high', 'new', {actor:String}, {node:String}`,
    { id, actor, node, created });
  }
  const found = await profiles.ipIncidents(ip);
  assert.equal(found.total, 3);
  assert.deepEqual(found.rows.map((r) => [r.incident_id, r.role]), [
    [`INC-9${tag}3`, "node"], [`INC-9${tag}2`, "actor"], [`INC-9${tag}1`, "actor"],
  ]);
  assert.equal(found.rows[0].created_at, "2026-12-03 10:00:00");
  assert.deepEqual(await profiles.ipIncidents("2001:db8::" + tag.slice(0, 4)), { total: 0, rows: [] });
});

test("Network: service isolation, most recent facts, variants of IP, unlisted, stale, proxy country and WAF", { skip }, async () => {
  await applyAllMigrations();
  const { networkTraffic, parseNetworkParams } = await import("../src/lib/network");
  const service = "test-" + randomBytes(6).toString("hex") + "' *& +.example";
  const items = [
    ["proxy.access", "success", "listed", "8.8.8.8", "DE"],
    ["http.request", "allow", "not_listed", "8.8.8.8", "GB"],
    ["http.attack", "deny", "listed", "::ffff:8.8.8.8", "GB"],
    ["proxy.access", "failure", "stale", "2606:4700::1111", "CA"],
    ["proxy.access", "success", "", "10.0.0.1", ""],
    ["auth.login", "success", "listed", "8.8.8.8", "FR"],
  ];
  for (const [i, [action, outcome, status, ip, country]] of items.entries()) {
    await ch().chCommand(`INSERT INTO events (ts, node, source, action, outcome, src_ip, attrs)
      SELECT now() - toIntervalMinute({mins:UInt32}), {node:String}, 'unit',
       {action:String}, {outcome:String}, {ip:String}, map('src_ip_reputation', {status:String},
         'src_as_country', {country:String}, 'country', if({action:String} = 'proxy.access', 'NL', 'XX'))`,
    { node: service, action, outcome, status, ip, country, mins: 10 - i });
  }
  const filters = parseNetworkParams({ service, range: "1h" });
  const result = await networkTraffic(filters);
  const n = result.counts;
  assert.deepEqual([n.total, n.listed, n.passed, n.checked, n.stale, n.proxy, n.waf, n.countries].map(Number), [5,2,1,3,1,3,2,4]);
  assert.equal(result.services.length, 1);
  assert.equal(Number(result.services[0].ips), 3);
  assert.deepEqual(result.services[0].regions.map(([code, count]) => [code, Number(count)]), [["GB", 2], ["CA", 1], ["DE", 1]]);
  assert.equal(result.addresses.length, 3);
  const first = result.addresses.find((r) => r.ip === "8.8.8.8");
  assert.equal(first?.proxy_country, "NL");
  assert.equal(first?.network_country, "GB");
  assert.equal(first?.reputation, "listed");
  assert.equal(first?.latest_ip, "::ffff:8.8.8.8");
  assert.equal(Number(first?.listed), 2);
  assert.equal(Number(first?.total), 3);
  assert.equal(Number((await networkTraffic({ ...filters, listed: true })).counts.total), 2);
  assert.equal(Number((await networkTraffic({ ...filters, country: "GB" })).counts.total), 2);
  assert.equal(Number((await networkTraffic({ ...filters, ip: "8.8.8.8" })).counts.total), 3);
  assert.equal(Number((await networkTraffic({ ...filters, ip: "2606:4700::1111" })).counts.total), 1);
});
