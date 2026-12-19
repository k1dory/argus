import "server-only";
import type { JournalEvent } from "./shared/journal";
import type { Session } from "./auth";
import { ROLE_RANK } from "./shared/incidents";
import { chCommand, chQuery, safeQuery } from "./clickhouse";
import { profileIp, type IpComment, type IpEdit, type IpIncident, type IpMark, type IpProfile } from "./shared/ip-profile";

export async function ipProfile(ip: string): Promise<IpProfile | null> {
  const rows = await chQuery<IpProfile>(
    `SELECT ip, display, icon, tags, note, host, owner, updated_by, toString(updated_at) AS updated_at, toString(revision) AS revision
       FROM console_ip_profiles FINAL WHERE ip={ip:String} AND deleted = 0 LIMIT 1`, { ip });
  return rows[0] ?? null;
}

// Request just the public-to-analysts marker, never the note or comments.
// A single batched read is enough even if several services share an IP.
export async function ipMarks(ips: string[]): Promise<IpMark[]> {
  const keys = [...new Set(ips.map(profileIp).filter((x): x is string => !!x))];
  if (!keys.length) return [];
  const params = Object.fromEntries(keys.map((ip, i) => ["i" + i, ip]));
  const list = keys.map((_, i) => "{i" + i + ":String}").join(", ");
  return chQuery<IpMark>(`SELECT ip, display, icon, tags FROM console_ip_profiles FINAL
    WHERE ip IN (${list}) AND deleted = 0`, params);
}

export async function recentIpMarks(term = ""): Promise<IpMark[]> {
  // Free-form notes and discussion are deliberately not searchable here.
  const match = term ? `AND (positionCaseInsensitiveUTF8(ip, {term:String}) > 0
    OR positionCaseInsensitiveUTF8(display, {term:String}) > 0
    OR arrayExists(tag -> positionCaseInsensitiveUTF8(tag, {term:String}) > 0, tags))` : "";
  return chQuery<IpMark>(`SELECT ip, display, icon, tags FROM console_ip_profiles FINAL
    WHERE deleted = 0 ${match} ORDER BY updated_at DESC, ip LIMIT 25`, term ? { term } : {});
}

export async function writeIpProfile(p: IpEdit, user: string) {
  // Все поля карточки — одной строкой: новая ревизия целиком заменяет прежнюю.
  await chCommand(`INSERT INTO console_ip_profiles (ip, updated_by, display, icon, tags, note, host, owner, deleted)
    SELECT {ip:String}, {user:String}, {display:String}, {icon:String}, JSONExtract({tags:String}, 'Array(String)'), {note:String},
      {host:String}, {owner:String}, {deleted:UInt8}`,
  { ip: p.ip, user, display: p.display, icon: p.icon, tags: JSON.stringify(p.tags), note: p.note, host: p.host, owner: p.owner, deleted: Number(p.deleted) },
  { async_insert: 0 });
}

// Инциденты адреса вычисляются, а не хранятся: адрес — субъект инцидента
// (правила HTTP и сканов пишут IP клиента в actor_name) или его узел. Сравнение —
// через toIPv6OrNull, чтобы ::ffff:192.0.2.1 и 192.0.2.1 считались одним адресом.
export const IP_INCIDENTS_SHOWN = 10;
const IP_INCIDENT_MATCH = `(toIPv6OrNull(actor_name) = toIPv6({ip:String}) OR toIPv6OrNull(node) = toIPv6({ip:String}))`;

export async function ipIncidents(ip: string): Promise<{ total: number; rows: IpIncident[] }> {
  const [rows, count] = await Promise.all([
    chQuery<Omit<IpIncident, "created_at"> & { created_s: string }>(`SELECT incident_id, level, status, rule_id, rule_title, toString(created_at) AS created_s,
        if(toIPv6OrNull(actor_name) = toIPv6({ip:String}), 'actor', 'node') AS role
      FROM incidents_current WHERE ${IP_INCIDENT_MATCH}
      ORDER BY created_at DESC, incident_id DESC LIMIT {limit:UInt32}`, { ip, limit: IP_INCIDENTS_SHOWN }),
    chQuery<{ n: number | string }>(`SELECT count() AS n FROM incidents_current WHERE ${IP_INCIDENT_MATCH}`, { ip }),
  ]);
  return {
    total: Number(count[0]?.n ?? 0),
    rows: rows.map(({ created_s, ...rest }) => ({ ...rest, created_at: created_s })),
  };
}

export async function ipComments(ip: string): Promise<IpComment[]> {
  return chQuery<IpComment>(`SELECT toString(comment_id) AS comment_id, author, body, toString(created_at) AS created_at
      FROM console_ip_comments WHERE ip = {ip:String} ORDER BY created_at DESC, comment_id DESC LIMIT 50`, { ip });
}

export async function addIpComment(ip: string, user: string, body: string) {
  await chCommand(`INSERT INTO console_ip_comments (ip, author, body) SELECT {ip:String}, {user:String}, {body:String}`, { ip, user, body });
}

// Only interactive analysts see manual labels. They never enter event attrs,
// the AI payload, agent API, exports or the immutable event store.
export async function markJournal(rows: JournalEvent[], session: Session): Promise<JournalEvent[]> {
  if (session.kind !== "console" || !(ROLE_RANK[session.role] >= ROLE_RANK.analyst) || !rows.length) return rows;
  const result = await safeQuery(() => ipMarks(rows.flatMap((r) => [r.src_ip, r.dst_ip])));
  if (!result.ok || !result.data.length) return rows;
  const marks = new Map(result.data.map((mark) => [mark.ip, mark]));
  return rows.map((row) => {
    const src = marks.get(profileIp(row.src_ip) ?? "");
    const dst = marks.get(profileIp(row.dst_ip) ?? "");
    return src || dst ? { ...row, ip_marks: { src, dst } } : row;
  });
}
