// Сводка паспорта одним проходом на живом ClickHouse даёт ровно
// то же, что прежние четыре запроса: классы — все, узлы и адреса — топ-50 без
// пустых, источники — топ-100, first/last по каждой части.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";
import { chTs } from "../src/lib/shared/log-query";

serializeLiveFile({ before, after });
before(async () => { if (skip === false) await applyAllMigrations(); });

/* eslint-disable @typescript-eslint/no-require-imports -- ClickHouse env установлен _ch-live до загрузки actors */
const actors = () => require("../src/lib/actors") as typeof import("../src/lib/actors");
/* eslint-enable @typescript-eslint/no-require-imports */

// Прежние запросы actorReport — дословно (до перехода на один проход).
const OLD = {
  classes: (b: string) => `SELECT source_class, count() AS count FROM events WHERE ${b} GROUP BY source_class ORDER BY count DESC`,
  nodes: (b: string) => `SELECT node, count() AS count, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts FROM events WHERE ${b} AND node != '' GROUP BY node ORDER BY count DESC LIMIT 50`,
  ips: (b: string) => `SELECT src_ip, count() AS count, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts FROM events WHERE ${b} AND src_ip != '' GROUP BY src_ip ORDER BY count DESC LIMIT 50`,
  sources: (b: string) => `SELECT source, source_class, count() AS count, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts FROM events WHERE ${b} GROUP BY source, source_class ORDER BY count DESC LIMIT 100`,
};

const num = <T extends { count: string | number }>(rows: T[]) => rows.map((r) => ({ ...r, count: Number(r.count) }));

test("сводка одним проходом совпадает с прежними четырьмя запросами", { skip }, async () => {
  const run = randomBytes(5).toString("hex");
  const pfx = `sum.${run}.`;
  // Время — свежее: у events TTL 30 дней для source_class = 'netflow', и фоновое
  // слияние удаляло старую фикстуру netflow между прежними запросами и новым
  // (CI #140 — «пропал класс netflow» был артефактом теста, не запроса).
  const t0 = Math.floor((Date.now() - 6 * 3_600_000) / 1000) * 1000;
  const rows: Record<string, string | number>[] = [];
  let k = 0;
  const ev = (o: Record<string, string | number>) => rows.push({
    ts: chTs(t0 + (k++) * 1000), source_class: "syslog", actor_name: "u", actor_kind: "user",
    src_ip: "", node: "", dst_ip: "", dst_port: 0, object: "", action: "a", outcome: "success", ...o,
  });
  // Счётчики различны внутри каждой части — порядок и срез однозначны.
  for (let i = 0; i < 60; i++) for (let j = 0; j <= i; j++) ev({ source: `${pfx}n`, node: `node-${i}` });
  for (let i = 0; i < 60; i++) for (let j = 0; j <= i + 1; j++) ev({ source: `${pfx}i`, src_ip: `10.9.${i}.1`, source_class: "netflow" });
  for (let i = 0; i < 110; i++) for (let j = 0; j < i + 3; j++) ev({ source: `${pfx}s${i}`, source_class: i % 3 ? "idp" : "ngfw", node: j % 2 ? "" : "node-0" });
  try {
    await ch().chCommand("INSERT INTO events FORMAT JSONEachRow\n" + rows.map((r) => JSON.stringify(r)).join("\n"));
    const where = "startsWith(source, {pfx:String})";
    const params = { pfx };
    const q = ch().chQuery;
    const [classes, nodes, ips, sources] = await Promise.all([q<{ source_class: string; count: string }>(OLD.classes(where), params), q<{ node: string; count: string; first_ts: string; last_ts: string }>(OLD.nodes(where), params), q<{ src_ip: string; count: string; first_ts: string; last_ts: string }>(OLD.ips(where), params), q<{ source: string; source_class: string; count: string; first_ts: string; last_ts: string }>(OLD.sources(where), params)]);
    const got = await actors().summaryAggregates(where, params);
    const again = await q<{ source_class: string; count: string }>(OLD.classes(where), params);
    assert.deepEqual(num(again), num(classes), "данные фикстуры не менялись между запросами");
    assert.deepEqual(got.classes, num(classes));
    assert.deepEqual(got.nodes, num(nodes));
    assert.equal(got.nodes.length, 50);
    assert.deepEqual(got.ips, num(ips));
    assert.equal(got.ips.length, 50);
    assert.deepEqual(got.sources, num(sources));
    assert.equal(got.sources.length, 100);
    assert.equal(got.classes.reduce((n, c) => n + c.count, 0), rows.length, "классы — все события");
  } finally {
    await ch().chCommand("ALTER TABLE events DELETE WHERE startsWith(source, {pfx:String}) SETTINGS mutations_sync = 1", { pfx });
  }
});
