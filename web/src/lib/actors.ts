import "server-only";

// Запросы паспорта субъекта: персоны и алиасы (argus.identities,
// argus.identity_aliases — ReplacingMergeTree, последняя версия через argMax
// по updated_at, deleted = 0), срез событий по алиасам с учётом интервалов
// действия, инциденты субъекта, резолв сырого значения в персону. Все
// значения — только параметрами, окно по ts обязательно и не шире 30 дней.
import { ClickHouseError, chCommand, chQuery as chQueryRaw, safeQuery } from "./clickhouse";
import { SEARCH_SETTINGS } from "./search";
import { chTs, LOG_COLUMNS, toLogItem, type LogItem } from "./shared/log-query";
import type { TriageBinding } from "./shared/triage";
import { buildTrace, TRACE_BUCKET_SEC, TRACE_NETWORK_TOP, TRACE_ROWS_MAX, type ActorTrace, type TraceRow } from "./shared/actor-trace";
import {
  activityPlan, formEncodedBytes,
  ACTOR_KEYS_EXPR, ACTOR_KINDS, activeAliases, aliasColumn, aliasColumnExpr, aliasInterval, aliasPredicate, aliasPrefilter, aliasActiveAt, aliasMatches, aliasKey, ambiguousAliases, bucketEvents, canonicalIp, canonicalPhone, chStringArray, clampWindow, SECTION_LABELS, SECTION_SQL, SECTIONS, CONFIRMED_NOTE_PREFIX, HOLD_CONFIDENCE, HOLD_NOTE_PREFIX, isAliasKind, isHeld, LOWERCASE_KINDS, normalizeAliasValue, rangeWindow, resolveStatus,
  type ActorIncident, type ActorRange, type ActorReport, type Alias, type AliasInput, type ClassCount, type IpStat, type NodeStat, type Person, type PersonInput, type ResolveMatch, type ResolveStatus, type SourceCoverage, type Window,
} from "./shared/actors";

const chQuery = <T,>(sql: string, params: Record<string, string | number> = {}): Promise<T[]> => chQueryRaw<T>(sql, params, SEARCH_SETTINGS);

/** Последние версии персон (без удалённых). */
const PERSONS_LATEST = `
  SELECT person_id, argMax(display, updated_at) AS display, argMax(kind, updated_at) AS kind,
         argMax(team, updated_at) AS team, argMax(note, updated_at) AS note
  FROM identities GROUP BY person_id HAVING argMax(deleted, updated_at) = 0`;

/** Последние версии алиасов: ключ строки — (alias_kind, alias_value, valid_from, person_id).
 *  argMax пропускает NULL в аргументе, поэтому открытый valid_to хранится
 *  через сентинел и возвращается обратно в NULL. */
const ALIASES_LATEST = `
  SELECT person_id, alias_kind, alias_value, valid_from,
         nullIf(argMax(coalesce(valid_to, toDateTime64('2200-01-01 00:00:00', 3, 'UTC')), updated_at), toDateTime64('2200-01-01 00:00:00', 3, 'UTC')) AS valid_to_raw,
         argMax(source, updated_at) AS source,
         argMax(confidence, updated_at) AS confidence, argMax(note, updated_at) AS note
  FROM identity_aliases GROUP BY alias_kind, alias_value, valid_from, person_id
  HAVING argMax(deleted, updated_at) = 0`;

/** ALIASES_LATEST с условием до GROUP BY: фильтр по (alias_kind, alias_value) идёт по
 *  первичному ключу, а не после свёртки всего справочника. */
const aliasesLatestWhere = (where: string): string => {
  const sql = ALIASES_LATEST.replace("FROM identity_aliases GROUP BY", `FROM identity_aliases WHERE ${where} GROUP BY`);
  if (sql === ALIASES_LATEST) throw new Error("aliasesLatestWhere: ALIASES_LATEST changed shape");
  return sql;
};

type PersonRow = { person_id: string; display: string; kind: string; team: string; note: string };
type AliasRow = { person_id: string; alias_kind: string; alias_value: string; valid_from: string; valid_to_raw: string | null; source: string; confidence: number | string; note: string };

const toPerson = (r: PersonRow): Person => ({ person_id: r.person_id, display: r.display, kind: r.kind === "service" ? "service" : "person", team: r.team, note: r.note });

function toAlias(r: AliasRow): Alias | null {
  if (!isAliasKind(r.alias_kind)) return null;
  return {
    person_id: r.person_id, kind: r.alias_kind, value: r.alias_value, valid_from: String(r.valid_from),
    valid_to: r.valid_to_raw === null || r.valid_to_raw === "" ? null : String(r.valid_to_raw),
    source: r.source, confidence: Number(r.confidence), note: r.note,
  };
}

const aliasesOf = (rows: AliasRow[]): Alias[] => rows.map(toAlias).filter((a): a is Alias => a !== null);

export async function getPerson(id: string): Promise<Person | null> {
  const rows = await chQuery<PersonRow>(`SELECT * FROM (${PERSONS_LATEST}) WHERE person_id = {id:String}`, { id });
  return rows[0] ? toPerson(rows[0]) : null;
}

export async function personAliases(id: string): Promise<Alias[]> {
  const rows = await chQuery<AliasRow>(`SELECT * FROM (${ALIASES_LATEST}) WHERE person_id = {id:String} ORDER BY alias_kind, valid_from`, { id });
  return aliasesOf(rows);
}

/** Все алиасы (таблица небольшая) — для пометки «неоднозначно» и непривязанных. */
export async function allAliases(): Promise<Alias[]> {
  return aliasesOf(await chQuery<AliasRow>(`SELECT * FROM (${ALIASES_LATEST}) ORDER BY person_id, alias_kind, valid_from LIMIT 100000`));
}

/** Персоны для выбора в форме привязки: только справочник, без подсчёта активности. */
export async function listPersonOptions(): Promise<Person[]> {
  return (await chQuery<PersonRow>(`${PERSONS_LATEST} ORDER BY display, person_id LIMIT 5000`)).map(toPerson);
}

export type PersonSummary = Person & { aliases: number; events: number; incidents: number; last_ts: string | null };

/** Персон в одном запросе инцидентов: на каждую — countIf по её предикату. */
const PERSONS_PER_QUERY = 100;
/** SQL одного запроса инцидентов не длиннее стольких байт (текст SQL — ASCII). */
const INCIDENT_SQL_MAX = 64 * 1024;

// Проекция 0041 хранит count/min/max по ключам субъектов и часу. Внутри
// полного часа достаточно последней метки, если владелец каждого ключа
// постоянен. Неполные часы и смены владельца читаем с точностью DateTime64(3).
function actorEventRows(w: Window, keys: string[], filter: string, boundaries: Iterable<number>) {
  const hourMs = 3_600_000;
  const hour = "intDiv(toUnixTimestamp64Milli(ts), 3600000)";
  const rawHours = new Set<number>();
  let changesWithinWindow = false;
  for (const ms of [w.fromMs, ...boundaries, w.toMs]) {
    if (w.fromMs < ms && ms < w.toMs) changesWithinWindow = true;
    if (ms >= w.fromMs && ms <= w.toMs && ms % hourMs !== 0) rawHours.add(Math.floor(ms / hourMs));
  }
  const keyList = keys.join(", ");
  const from = "parseDateTime64BestEffort({from:String}, 3, 'UTC')";
  const to = "parseDateTime64BestEffort({to:String}, 3, 'UTC')";
  const params = {
    from: chTs(w.fromMs), to: chTs(w.toMs), firstHour: Math.floor(w.fromMs / hourMs),
    lastHour: Math.ceil(w.toMs / hourMs), rawHours: `[${[...rawHours].join(",")}]`,
  };
  const selects: string[] = [];
  if (params.lastHour - params.firstHour > rawHours.size) {
    selects.push(`SELECT ${keyList}, countIf(ts = ts) AS weight, min(ts) AS first_seen, max(ts) AS last_seen
      FROM events WHERE event_hour >= {firstHour:Int64} AND event_hour < {lastHour:Int64}
      AND event_hour NOT IN {rawHours:Array(Int64)} AND candidate GROUP BY ${changesWithinWindow ? "event_hour, " : ""}${keyList}`);
  }
  if (rawHours.size || !selects.length) {
    selects.push(`SELECT ${keyList}, toUInt64(1) AS weight, ts AS first_seen, ts AS last_seen
      FROM events WHERE ts >= ${from} AND ts < ${to} AND event_hour IN {rawHours:Array(Int64)} AND candidate`);
  }
  return { sql: `WITH ${filter} AS candidate, ${hour} AS event_hour ${selects.join(" UNION ALL ")}`, params };
}

const DAY_MS = 86_400_000;

/** Пока старые части ещё без p_actor_hour, недельный запрос может читать
 * миллиард событий. Оцениваем верхнюю границу по метаданным активных частей.
 * Для большого архива запрашиваем сутки за раз. */
async function activityBatchMs(w: Window): Promise<number> {
  const duration = w.toMs - w.fromMs;
  if (duration <= DAY_MS) return DAY_MS;
  const [parts] = await chQuery<{ raw_rows: string | number }>(
    `SELECT sum(rows) AS raw_rows FROM system.parts WHERE database = currentDatabase()
     AND table = 'events' AND active AND NOT has(projections, 'p_actor_hour')`,
  );
  return Number(parts?.raw_rows) > 100_000_000 ? DAY_MS : duration;
}

/**
 * Список персон с активностью за период. События — один проход по окну на всех
 * персон (activityPlan: поиск по ключам строки, без OR по алиасам), с предфильтром
 * idx_actor_keys по значениям всех алиасов; строка считается персоне один раз,
 * события не дедуплицируются по хешу — счётчики совпадают с count() паспорта.
 * Инциденты — по субъектным алиасам, действовавшим на first_ts инцидента,
 * партиями по PERSONS_PER_QUERY персон (incidents_current невелик).
 */
/** Сводка персон за период: ключ пресета или точное окно (не шире 30 дней — clampWindow). */
export async function listPersons(range: ActorRange | Window, now = Date.now()): Promise<PersonSummary[]> {
  const w = clampWindow(typeof range === "string" ? rangeWindow(range, now) : range);
  const [persons, aliases] = await Promise.all([
    chQuery<PersonRow>(`${PERSONS_LATEST} ORDER BY display, person_id LIMIT 5000`),
    allAliases(),
  ]);
  const byPerson = new Map<string, Alias[]>();
  for (const a of aliases) {
    const list = byPerson.get(a.person_id);
    if (list) list.push(a);
    else byPerson.set(a.person_id, [a]);
  }
  const events = new Map<string, { events: number; last_ts: string | null }>();
  const incidents = new Map<string, number>();
  const plan = activityPlan(persons.map((p) => ({ id: p.person_id, aliases: byPerson.get(p.person_id) ?? [] })), w);
  const eventsQuery = plan.persons.length ? (async () => {
    // Предфильтр: до PREFILTER_INDEX_MAX значений — hasAny по idx_actor_keys, больше — IN.
    const candidates: Alias[] = [];
    const boundaries = new Set<number>();
    for (const p of persons) {
      for (const a of byPerson.get(p.person_id) ?? []) {
        const interval = aliasInterval(a, w);
        if (!interval || isHeld(a)) continue;
        candidates.push(a);
        boundaries.add(interval.fromMs);
        boundaries.add(interval.toMs);
      }
    }
    const pf = aliasPrefilter(candidates);
    const keys = new Set(candidates.map((a) => aliasColumn(a.kind)));
    const readActivity = (slice: Window) => {
      const input = actorEventRows(slice, [...keys], pf.sql, boundaries);
      // Внутренний GROUP BY — по набору классов (наборов бывает больше, чем персон: 300 uid ×
      // 300 узлов дают 90 000), внешний раскрывает наборы в персоны (plan.who) и сводит до
      // персон: строк в ответе не больше, чем персон, и предел max_result_rows с break
      // (действует только на итог) обрезать их не может.
      return chQuery<{ p: string | number; n: string | number; last_ts: string }>(
        `SELECT p, sum(n) AS n, toString(max(last)) AS last_ts
         FROM (SELECT hits, sum(weight) AS n, max(ts) AS last
               FROM (SELECT last_seen AS ts, weight, ${plan.hits} AS hits FROM (${input.sql}))
               WHERE notEmpty(hits) GROUP BY hits)
         ARRAY JOIN ${plan.who} AS p GROUP BY p`,
        { ...input.params, ...pf.params, ...plan.params },
      );
    };
    let step = await activityBatchMs(w);
    for (let fromMs = w.fromMs; fromMs < w.toMs;) {
      const toMs = Math.min(fromMs + step, w.toMs);
      let rows;
      try {
        rows = await readActivity({ fromMs, toMs });
      } catch (error) {
        // При высокой плотности событий даже сутки могут исчерпать память.
        // Повторяем только неудавшийся интервал, минимальная партия — час.
        const interval = toMs - fromMs;
        if (!(error instanceof ClickHouseError && error.code === 241 && interval > 3_600_000)) throw error;
        step = Math.max(3_600_000, Math.floor(interval / 2));
        continue;
      }
      // Персон не больше 5000 (LIMIT выше), предел — 20000: дойти до него ответ может только
      // обрезанным, и такие счётчики не выдаются за полные.
      if (rows.length >= SEARCH_SETTINGS.max_result_rows) throw new Error(`listPersons: ответ активности обрезан на ${rows.length} строках`);
      for (const r of rows) {
        const id = plan.persons[Number(r.p) - 1];
        if (!id) continue;
        const previous = events.get(id);
        // Окна читаются от ранних к поздним. У последней непустой партии и последняя метка.
        events.set(id, { events: (previous?.events ?? 0) + Number(r.n), last_ts: String(r.last_ts) });
      }
      fromMs = toMs;
    }
  })() : Promise.resolve();
  const incidentQueries: Promise<void>[] = [];
  const incidentChunk = (chunk: string[], cols: string[], incParams: Record<string, string | number>) => {
    incidentQueries.push(chQuery<Record<string, string | number>>(
      `SELECT ${cols.join(", ")} FROM incidents_current WHERE created_at >= parseDateTimeBestEffort({from:String}) AND created_at < parseDateTimeBestEffort({to:String})`,
      incParams,
    ).then((inc) => {
      chunk.forEach((id, j) => incidents.set(id, Number(inc[0]?.[`i${j}`] ?? 0)));
    }));
  };
  // Партия — не больше PERSONS_PER_QUERY персон и INCIDENT_SQL_MAX байт SQL: с длинными
  // параметрами запрос уходит полем формы (clickhouse.ts), а у поля предел 128 КиБ.
  let chunk: string[] = [], cols: string[] = [], incParams: Record<string, string | number> = {}, sqlBytes = 0;
  for (const p of persons) {
    const own = (byPerson.get(p.person_id) ?? []).filter((a) => ACTOR_KINDS.includes(a.kind));
    let pi = aliasPredicate(own, w, `p${chunk.length}_`, "first_ts");
    if (pi.sql === "0") continue;
    if (chunk.length && (chunk.length >= PERSONS_PER_QUERY || sqlBytes + pi.sql.length > INCIDENT_SQL_MAX)) {
      incidentChunk(chunk, cols, incParams);
      chunk = []; cols = []; incParams = {}; sqlBytes = 0;
      pi = aliasPredicate(own, w, "p0_", "first_ts");
    }
    // aliasPredicate для многих алиасов компактен (массивы параметрами), так что одна
    // персона длиннее партии — ошибка построения, а не повод отправить слишком большое поле.
    if (pi.sql.length > INCIDENT_SQL_MAX) throw new Error(`listPersons: SQL инцидентов персоны ${p.person_id} — ${pi.sql.length} байт, больше ${INCIDENT_SQL_MAX}`);
    if (!chunk.length) Object.assign(incParams, { from: chTs(w.fromMs), to: chTs(w.toMs) });
    Object.assign(incParams, pi.params);
    cols.push(`countIf(${pi.sql}) AS i${chunk.length}`);
    chunk.push(p.person_id);
    sqlBytes += pi.sql.length + 20;
  }
  if (chunk.length) incidentChunk(chunk, cols, incParams);
  await Promise.all([eventsQuery, ...incidentQueries]);
  return persons.map((p) => ({
    ...toPerson(p),
    aliases: (byPerson.get(p.person_id) ?? []).length,
    events: events.get(p.person_id)?.events ?? 0,
    incidents: incidents.get(p.person_id) ?? 0,
    last_ts: events.get(p.person_id)?.last_ts ?? null,
  }));
}

export type Resolution = { status: ResolveStatus; matches: ResolveMatch[] };

/**
 * Персоны, чьи алиасы любого вида равны значению (email/login/host — без
 * учёта регистра, ip и phone — в канонической форме) и действуют в момент at.
 * 0 — «не привязан», >1 — «неоднозначно»: показывается явно, первый не
 * выбирается. Удержанные алиасы (confidence < 0.5) персону не резолвят.
 */
export async function resolveAlias(value: string, atMs = Date.now()): Promise<Resolution> {
  const rows = await chQuery<AliasRow & { display: string; kind: string }>(
    `SELECT a.person_id, a.alias_kind, a.alias_value, a.valid_from, a.valid_to_raw, a.source, a.confidence, a.note, p.display AS display, p.kind AS kind
     FROM (${ALIASES_LATEST}) a LEFT JOIN (${PERSONS_LATEST}) p ON a.person_id = p.person_id
     WHERE a.alias_value IN ({v:String}, {lv:String}, {cv:String}, {pv:String})
       AND a.valid_from <= parseDateTime64BestEffort({at:String}, 3, 'UTC')
       AND (a.valid_to_raw IS NULL OR parseDateTime64BestEffort({at:String}, 3, 'UTC') < a.valid_to_raw)
     ORDER BY a.person_id, a.alias_kind`,
    { v: value, lv: value.toLowerCase(), cv: canonicalIp(value) ?? value, pv: canonicalPhone(value) ?? value, at: chTs(atMs) },
  );
  // Один алиас может лежать в нескольких строках (yaml и event:<source>,
  // разные valid_from) — на персону одна запись, открытый интервал предпочтительнее.
  const byPerson = new Map<string, ResolveMatch>();
  for (const r of rows) {
    const a = toAlias(r);
    if (!a || isHeld(a) || !aliasMatches(a, value)) continue;
    const m: ResolveMatch = { person_id: a.person_id, display: r.display ?? "", kind: r.kind === "service" ? "service" : "person", alias_kind: a.kind, valid_from: a.valid_from, valid_to: a.valid_to };
    const prev = byPerson.get(a.person_id);
    if (!prev || (prev.valid_to !== null && m.valid_to === null)) byPerson.set(a.person_id, m);
  }
  const matches = [...byPerson.values()];
  return { status: resolveStatus(matches), matches };
}

export type AliasHistoryRow = Alias & { display: string; person_kind: string; held: boolean };

/**
 * История владения значением: все интервалы любого вида алиаса, равного
 * значению (те же правила сравнения, что у resolveAlias), включая закрытые и
 * удержанные, — «кому и когда принадлежал этот IP / почта / телефон».
 * Сортировка по началу интервала, новые сверху.
 */
export async function aliasHistory(value: string, limit = 500): Promise<AliasHistoryRow[]> {
  const rows = await chQuery<AliasRow & { display: string; kind: string }>(
    `SELECT a.person_id, a.alias_kind, a.alias_value, a.valid_from, a.valid_to_raw, a.source, a.confidence, a.note, p.display AS display, p.kind AS kind
     FROM (${ALIASES_LATEST}) a LEFT JOIN (${PERSONS_LATEST}) p ON a.person_id = p.person_id
     WHERE a.alias_value IN ({v:String}, {lv:String}, {cv:String}, {pv:String})
     ORDER BY a.valid_from DESC, a.person_id LIMIT {limit:UInt32}`,
    { v: value, lv: value.toLowerCase(), cv: canonicalIp(value) ?? value, pv: canonicalPhone(value) ?? value, limit: Math.min(5000, Math.max(1, Math.floor(limit))) },
  );
  const out: AliasHistoryRow[] = [];
  for (const r of rows) {
    const a = toAlias(r);
    if (!a || !aliasMatches(a, value)) continue;
    out.push({ ...a, display: r.display ?? "", person_kind: r.kind === "service" ? "service" : "person", held: isHeld(a) });
  }
  return out;
}

/** Субъектные виды, которые сравниваются с actor_name без учёта регистра (login/email)
 *  и точно (uid/sid/peer; phone — отдельно, в E.164): константы, не ввод. */
const CASE_INSENSITIVE_ACTOR_SQL = ACTOR_KINDS.filter((k) => LOWERCASE_KINDS.includes(k)).map((k) => `'${k}'`).join(", ");
const CASE_SENSITIVE_ACTOR_SQL = ACTOR_KINDS.filter((k) => k !== "phone" && !LOWERCASE_KINDS.includes(k)).map((k) => `'${k}'`).join(", ");

/** Отказы и ошибки в «где встречалось» — то же правило исхода, что у трассы паспорта. */
const SIGHT_FAIL_SQL = `countIf(match(lowerUTF8(outcome), 'fail|deny|denied|error'))`;

export type Sighting = { source: string; action: string; who: string; where: string; ips: string[]; events: number; fails: number; first_ts: string; last_ts: string };
export type VpnConnection = { actor_name: string; peer_name: string; peer_ip: string; events: number; first_ts: string; last_ts: string };
export type Sightings = { kind: "ip" | "actor"; rows: Sighting[]; vpn: VpnConnection[] };

/**
 * Где значение встречалось в журнале за окно (не шире 30 дней). IP — как адрес
 * источника в событиях не-NetFlow (входы, sshd, прокси, WAF: NetFlow слишком
 * объёмный и смотрится в журнале) и как внешний адрес клиента VPN
 * (attrs.connection_ip у событий класса vpn). Остальное — как actor_name.
 * Индексы: bloom по src_ip и actor_name.
 */
export async function aliasSightings(value: string, range: ActorRange, now = Date.now()): Promise<Sightings> {
  const w = clampWindow(rangeWindow(range, now));
  const win = { from: chTs(w.fromMs), to: chTs(w.toMs) };
  const ts = `ts >= parseDateTime64BestEffort({from:String}, 3, 'UTC') AND ts < parseDateTime64BestEffort({to:String}, 3, 'UTC')`;
  type Row = { source: string; action: string; who: string; at_node: string; ips: string[]; events: string | number; fails?: string | number; first_ts: string; last_ts: string };
  const toSighting = (r: Row): Sighting => ({ source: r.source ?? "", action: r.action ?? "", who: r.who ?? "", where: r.at_node ?? "", ips: (r.ips ?? []).filter(Boolean), events: Number(r.events), fails: Number(r.fails ?? 0), first_ts: r.first_ts, last_ts: r.last_ts });
  const ip = canonicalIp(value);
  if (ip) {
    const [rows, vpn] = await Promise.all([
      chQuery<Row>(
        `SELECT source, action, actor_name AS who, node AS at_node, groupUniqArray(5)(dst_ip) AS ips, count() AS events, ${SIGHT_FAIL_SQL} AS fails, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts
         FROM events WHERE ${ts} AND src_ip = {ip:String} AND source_class != 'netflow'
         GROUP BY source, action, actor_name, node ORDER BY last_ts DESC LIMIT 100`,
        { ...win, ip },
      ),
      chQuery<{ actor_name: string; peer_name: string; peer_ip: string; events: string | number; first_ts: string; last_ts: string }>(
        `SELECT actor_name, attrs['peer_name'] AS peer_name, any(src_ip) AS peer_ip, count() AS events, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts
         FROM events WHERE ${ts} AND source_class = 'vpn' AND attrs['connection_ip'] = {ip:String}
         GROUP BY actor_name, peer_name ORDER BY last_ts DESC LIMIT 100`,
        { ...win, ip },
      ),
    ]);
    return { kind: "ip", rows: rows.map(toSighting), vpn: vpn.map((r) => ({ ...r, events: Number(r.events) })) };
  }
  // Те же правила значения, что у алиасов (aliasColumn/compareValue): uid/sid/peer —
  // actor_name точно, phone — в E.164, host — node без учёта регистра. Без учёта
  // регистра actor_name сравнивается, только если на ts события действует
  // подтверждённый (не на удержании) login/email с этим значением — та же политика,
  // что в резолве. Из этой ветки исключаются подтверждённые uid/sid/peer, действующие
  // на ts события, если у их владельца в тот же момент нет такого login/email:
  // login casekey персоны A не берёт события uid CaseKey персоны B.
  // Интервалы собираются в массивы в самом ClickHouse (скалярные подзапросы, только
  // пересекающие окно): длина запроса не зависит от истории алиасов. На строку —
  // два прохода: владельцы действующих login/email (ci_at) и владельцы действующих
  // точных алиасов этого actor_name; строка остаётся, если вторые ⊆ первых (hasAll).
  // Без вложенных лямбд: память линейна по событиям × (ci + fx), а не × ci × fx. Справочник
  // читается по первичному ключу (alias_kind, alias_value); uid/sid/peer — диапазон
  // alias_kind с lowerUTF8(alias_value).
  // hasAny по idx_actor_keys (0032) отсекает гранулы: каждое из условий ниже — один из ключей.
  const v = value.trim();
  const pv = canonicalPhone(v) ?? v;
  const lv = v.toLowerCase();
  const live = `confidence >= {hold:Float32} AND valid_from < parseDateTime64BestEffort({to:String}, 3, 'UTC')
    AND (valid_to_raw IS NULL OR valid_to_raw > parseDateTime64BestEffort({from:String}, 3, 'UTC'))`;
  const activeAt = (t: string, from: string, to: string) => `ts >= ${t}.${from} AND (isNull(${t}.${to}) OR ts < ${t}.${to})`;
  const rows = await chQuery<Row>(
    `WITH
       (SELECT groupArray((person_id, valid_from, valid_to_raw)) FROM (${aliasesLatestWhere(`alias_kind IN (${CASE_INSENSITIVE_ACTOR_SQL}) AND alias_value = {lv:String}`)}) WHERE ${live}) AS ci,
       (SELECT groupArray((alias_value, person_id, valid_from, valid_to_raw)) FROM (${aliasesLatestWhere(`alias_kind IN (${CASE_SENSITIVE_ACTOR_SQL}) AND lowerUTF8(alias_value) = {lv:String}`)}) WHERE ${live}) AS fx
     SELECT source, action, actor_name AS who, node AS at_node, groupUniqArray(5)(src_ip) AS ips, count() AS events, ${SIGHT_FAIL_SQL} AS fails, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts
     FROM events WHERE ${ts}
       AND hasAny(${ACTOR_KEYS_EXPR}, {keys:Array(String)})
       AND (actor_name IN ({v:String}, {pv:String})
         OR (lowerUTF8(actor_name) = {lv:String}
             AND notEmpty(arrayMap(c -> c.1, arrayFilter(c -> ${activeAt("c", "2", "3")}, ci)) AS ci_at)
             AND hasAll(ci_at, arrayMap(x -> x.2, arrayFilter(x -> actor_name = x.1 AND ${activeAt("x", "3", "4")}, fx))))
         OR lowerUTF8(node) = {lv:String})
     GROUP BY source, action, actor_name, node ORDER BY last_ts DESC LIMIT 100`,
    { ...win, v, pv, lv, hold: HOLD_CONFIDENCE, keys: chStringArray([...new Set([v, pv, lv])].sort()) },
  );
  return { kind: "actor", rows: rows.map(toSighting), vpn: [] };
}

/** Последние поиски «Кому принадлежит» этого пользователя (из журнала действий, свои же значения). */
export async function recentLookups(user: string, limit = 6): Promise<{ value: string; last_ts: string }[]> {
  return chQuery<{ value: string; last_ts: string }>(
    `SELECT target AS value, toString(max(ts)) AS last_ts FROM console_audit
     WHERE user = {user:String} AND action = 'actor.lookup' AND ts >= now() - INTERVAL 30 DAY AND target != ''
     GROUP BY target ORDER BY max(ts) DESC LIMIT {limit:UInt32}`,
    { user, limit },
  );
}

export type UnboundSubject = { actor_name: string; count: number; first_ts: string; last_ts: string; sources: string[] };

/** Топ actor_name за период без действующего (на момент последней активности) субъектного алиаса. */
// Системные субъекты (actor_kind system: телеметрия самого ARGUS, сторожа) людям не
// принадлежат и в список не попадают; сервисные учётки остаются — их заводят персонами вида service.
export async function unboundSubjects(range: ActorRange | Window, limit = 30, now = Date.now()): Promise<UnboundSubject[]> {
  return (await unboundSubjectsPage(range, limit, now)).rows;
}

/**
 * Учётки без владельца с признаком неполноты: more — за период их может быть
 * больше, чем показано (нашлось больше limit или исчерпан пул кандидатов из
 * топа по числу событий). Итог тогда — нижняя граница, а не точное число.
 */
export async function unboundSubjectsPage(range: ActorRange | Window, limit = 30, now = Date.now()): Promise<{ rows: UnboundSubject[]; more: boolean }> {
  const w = clampWindow(typeof range === "string" ? rangeWindow(range, now) : range);
  const pool = Math.max(limit * 3, 30);
  const input = actorEventRows(w, ["actor_name", "source"], "actor_name != '' AND actor_kind != 'system'", []);
  const [top, aliases] = await Promise.all([
    chQuery<{ actor_name: string; count: string | number; first_ts: string; last_ts: string; sources: string[] }>(
      `SELECT actor_name, sum(weight) AS count, toString(min(first_seen)) AS first_ts, toString(max(last_seen)) AS last_ts, groupUniqArray(5)(source) AS sources
       FROM (${input.sql})
       GROUP BY actor_name ORDER BY count DESC LIMIT {limit:UInt32}`,
      { ...input.params, limit: pool },
    ),
    allAliases(),
  ]);
  const subjectAliases = activeAliases(aliases).filter((a) => ACTOR_KINDS.includes(a.kind));
  const out: UnboundSubject[] = [];
  for (const t of top) {
    const lastMs = Date.parse(t.last_ts.replace(" ", "T") + "Z");
    const bound = subjectAliases.some((a) => aliasMatches(a, t.actor_name) && aliasActiveAt(a, lastMs));
    if (!bound) out.push({ actor_name: t.actor_name, count: Number(t.count), first_ts: t.first_ts, last_ts: t.last_ts, sources: t.sources ?? [] });
    if (out.length > limit) break;
  }
  const more = out.length > limit || top.length >= pool;
  return { rows: out.slice(0, limit), more };
}

type IncidentRaw = Omit<ActorIncident, "created_at"> & { created_s: string; actor_name: string; first_s: string };

export type ReportOptions = {
  /** Окно вместо окна периода (сессия разбора: не раньше first_ts − 30 дней). */
  window?: Window;
  /** Привязка строк сессии разбора — обязательный предикат всех частей отчёта
   *  (сводки, источники, разделы, таймлайн), не только таймлайна. */
  bind?: TriageBinding;
  /** Сессия разбора видит только свой инцидент и связанные с ним. */
  incidentIds?: string[];
  now?: number;
  /** false — не запрашивать выборки по разделам (sections — раскладка таймлайна,
   *  sections_skipped: true). По умолчанию — запрашивать (API, экспорт). */
  sections?: boolean;
};

/** Сводка паспорта: классы источников, узлы, адреса, покрытие источников. */
export type SummaryAggregates = { classes: ClassCount[]; nodes: NodeStat[]; ips: IpStat[]; sources: SourceCoverage[] };
const EMPTY_SUMMARY: SummaryAggregates = { classes: [], nodes: [], ips: [], sources: [] };

/** Пределы частей сводки (как у прежних отдельных запросов); классов — все. */
const SUMMARY_LIMITS = { node: 50, ip: 50, source: 100 } as const;

/**
 * Четыре агрегата сводки одним проходом по events: раньше это
 * были четыре запроса, и каждый читал всё окно субъекта заново. Результат —
 * тот же, что у прежних запросов: классы — все, узлы и адреса — топ-50 без
 * пустых, источники — топ-100; порядок — по убыванию числа событий (при
 * равенстве — по ключу, чтобы срез был стабильным).
 * Каждая строка размножается ARRAY JOIN в четыре ключа (класс, узел, адрес,
 * источник+класс) и агрегируется одним GROUP BY: чтение одно. Топ-N частей —
 * groupArraySorted(N) (частичная сортировка с ограниченной памятью), а не
 * row_number() по всем группам: оконная сортировка в 24.8 идёт без limit. GROUPING SETS
 * не взят: на 24.8 раз из нескольких прогонов grouping() терял класс в сводке.
 */
export async function summaryAggregates(where: string, params: Record<string, string | number>): Promise<SummaryAggregates> {
  // Кортеж части: (−count, ключи…) — по нему groupArraySorted берёт топ-N без полной сортировки.
  type Part = [neg: string | number, source_class: string, node: string, src_ip: string, source: string, count: string | number, first_ts: string, last_ts: string];
  type Row = { c: Part[]; n: Part[]; i: Part[]; s: Part[] };
  const rows = await chQuery<Row>(
    `SELECT groupArrayIf(r, k = 'class') AS c,
            groupArraySortedIf(${SUMMARY_LIMITS.node})(r, k = 'node' AND node != '') AS n,
            groupArraySortedIf(${SUMMARY_LIMITS.ip})(r, k = 'ip' AND src_ip != '') AS i,
            groupArraySortedIf(${SUMMARY_LIMITS.source})(r, k = 'source') AS s
     FROM (
       SELECT p.1 AS k, p.2 AS source, p.3 AS source_class, p.4 AS node, p.5 AS src_ip,
              tuple(-toInt64(count()), source_class, node, src_ip, source, count(), toString(min(e_ts)), toString(max(e_ts))) AS r
       FROM (SELECT ts AS e_ts, source AS e_src, source_class AS e_cls, node AS e_node, src_ip AS e_ip FROM events WHERE ${where})
       ARRAY JOIN [('class', '', e_cls, '', ''), ('node', '', '', e_node, ''), ('ip', '', '', '', e_ip), ('source', e_src, e_cls, '', '')] AS p
       GROUP BY p
     )`,
    params,
  );
  const row = rows[0] ?? { c: [], n: [], i: [], s: [] };
  const byCount = (a: Part, b: Part) => Number(a[0]) - Number(b[0]) || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0);
  const out: SummaryAggregates = {
    classes: [...row.c].sort(byCount).map((r) => ({ source_class: r[1], count: Number(r[5]) })),
    nodes: row.n.map((r) => ({ node: r[2], count: Number(r[5]), first_ts: r[6], last_ts: r[7] })),
    ips: row.i.map((r) => ({ src_ip: r[3], count: Number(r[5]), first_ts: r[6], last_ts: r[7] })),
    sources: row.s.map((r) => ({ source: r[4], source_class: r[1], count: Number(r[5]), first_ts: r[6], last_ts: r[7] })),
  };
  return out;
}

function bindPredicate(bind: TriageBinding, params: Record<string, string | number>): string {
  const parts: string[] = [];
  if (bind.actors.length) {
    bind.actors.forEach((a, i) => (params[`ba${i}`] = a));
    parts.push(`actor_name IN (${bind.actors.map((_, i) => `{ba${i}:String}`).join(", ")})`);
  }
  if (bind.nodes.length) {
    bind.nodes.forEach((n, i) => (params[`bn${i}`] = n));
    parts.push(`node IN (${bind.nodes.map((_, i) => `{bn${i}:String}`).join(", ")})`);
  }
  return parts.length ? `(${parts.join(" OR ")})` : "0";
}

/**
 * Паспорт за период: сводка по классам источников, узлы, адреса, покрытие
 * источников, инциденты (actor_name ∈ субъектных алиасов, действовавших на
 * first_ts), таймлайн последних N событий в форме /api/v1/log и последние N
 * событий каждого раздела (своя выборка на раздел). Персона и алиасы обязательны (исключение), остальное —
 * частичная деградация через missing. Удержанные алиасы в aliases остаются
 * (паспорт их показывает), но ни один предикат их не использует.
 */
export async function actorReport(person: Person, aliases: Alias[], range: ActorRange, limit: number, opts: ReportOptions = {}): Promise<ActorReport> {
  const now = opts.now ?? Date.now();
  const w = clampWindow(opts.window ?? rangeWindow(range, now));
  const pred = aliasPredicate(aliases, w);
  // Предфильтр по индексу idx_actor_keys: без него каждая агрегация читала всё окно.
  const pf = aliasPrefilter(aliases);
  const params: Record<string, string | number> = { ...pred.params, ...pf.params, from: chTs(w.fromMs), to: chTs(w.toMs) };
  const bind = opts.bind ? ` AND ${bindPredicate(opts.bind, params)}` : "";
  const base = `ts >= parseDateTime64BestEffort({from:String}, 3, 'UTC') AND ts < parseDateTime64BestEffort({to:String}, 3, 'UTC') AND ${pf.sql} AND ${pred.sql}${bind}`;

  // Инциденты: actor_name инцидента среди субъектных алиасов (без удержанных) — для email/login без учёта регистра.
  const subject = activeAliases(aliases).filter((a) => ACTOR_KINDS.includes(a.kind));
  const incParams: Record<string, string | number> = { from: chTs(w.fromMs), to: chTs(w.toMs) };
  // Сессия разбора: разрешённые инциденты отбираются в SQL до LIMIT — иначе 200
  // других инцидентов субъекта вытеснили бы свой. Array(String) параметром.
  let incScope = "";
  if (opts.incidentIds) {
    incParams.ids = `[${opts.incidentIds.map((id) => `'${id.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`).join(",")}]`;
    incScope = " AND incident_id IN ({ids:Array(String)})";
  }
  const incParts: string[] = [];
  for (const [kinds, expr] of [[subject.filter((a) => LOWERCASE_KINDS.includes(a.kind)), aliasColumnExpr("login", "actor_name")], [subject.filter((a) => !LOWERCASE_KINDS.includes(a.kind)), "actor_name"]] as const) {
    if (!kinds.length) continue;
    const names = kinds.map((a, i) => { const n = `${expr === "actor_name" ? "x" : "l"}${i}`; incParams[n] = a.value; return `{${n}:String}`; });
    incParts.push(`${expr} IN (${names.join(", ")})`);
  }
  const tlParams: Record<string, string | number> = { ...params, limit };

  // Разделы — своей выборкой каждый: в общей ленте частый раздел вытеснял бы остальные.
  const shown = SECTIONS.filter((s) => s !== "other");
  // Пять выборок по разделам — самые тяжёлые запросы паспорта; страница их не
  // запрашивает, пока список не открыт явно (opts.sections === false).
  const withSections = opts.sections !== false;
  const secP = withSections ? Promise.all(shown.map((s) => safeQuery(() => chQuery<Record<string, unknown>>(
    `SELECT ${LOG_COLUMNS} FROM events WHERE ${base} AND ${SECTION_SQL} = {section:String} ORDER BY ts DESC LIMIT {limit:UInt32}`,
    { ...tlParams, section: s })))) : Promise.resolve(null);
  const [summary, incRows, tl, amb] = await Promise.all([
    safeQuery(() => summaryAggregates(base, params)),
    // Алиасы created_s/first_s: одноимённый алиас затенял бы колонку в WHERE (String против DateTime).
    safeQuery(() => incParts.length === 0 ? Promise.resolve([]) : chQuery<IncidentRaw>(
      `SELECT incident_id AS id, level, status, rule_id, rule_title, toString(created_at) AS created_s, actor_name, toString(first_ts) AS first_s
       FROM incidents_current WHERE (${incParts.join(" OR ")})${incScope}
         AND created_at >= parseDateTimeBestEffort({from:String}) AND created_at < parseDateTimeBestEffort({to:String})
       ORDER BY created_at DESC LIMIT 200`, incParams)),
    safeQuery(() => chQuery<Record<string, unknown>>(`SELECT ${LOG_COLUMNS} FROM events WHERE ${base} ORDER BY ts DESC LIMIT {limit:UInt32}`, tlParams)),
    safeQuery(() => allAliases()),
  ]);

  const missing: string[] = [];
  const take = <T,>(r: { ok: true; data: T } | { ok: false }, label: string, empty: T): T => {
    if (r.ok) return r.data;
    missing.push(label);
    return empty;
  };
  // Сводка — один проход: упал он — недоступны все четыре её части.
  if (!summary.ok) missing.push("сводка по классам", "узлы", "адреса", "источники");
  const { classes: byClass, nodes: nodeStats, ips: ipStats, sources: coverage } = summary.ok ? summary.data : EMPTY_SUMMARY;
  // Инцидент — субъекта, только если алиас действовал на first_ts инцидента.
  const allowed = opts.incidentIds ? new Set(opts.incidentIds) : null;
  const incidents: ActorIncident[] = take(incRows, "инциденты", [] as IncidentRaw[])
    .filter((i) => !allowed || allowed.has(i.id))
    .filter((i) => subject.some((a) => aliasMatches(a, i.actor_name) && aliasActiveAt(a, Date.parse(i.first_s.replace(" ", "T") + "Z"))))
    .map(({ id, level, status, rule_id, rule_title, created_s }) => ({ id, level, status, rule_id, rule_title, created_at: created_s }));
  const timeline: LogItem[] = take(tl, "таймлайн", [] as Record<string, unknown>[]).map(toLogItem);
  const secRows = await secP;
  const sections = bucketEvents(timeline);
  if (secRows) shown.forEach((s, i) => { sections[s] = take(secRows[i], `раздел «${SECTION_LABELS[s]}»`, [] as Record<string, unknown>[]).map(toLogItem); });
  let ambiguous: string[] = [];
  if (amb.ok) ambiguous = [...ambiguousAliases(amb.data, w)].filter((k) => aliases.some((a) => aliasKey(a) === k));
  else missing.push("проверка неоднозначности");

  return {
    person, aliases, ambiguous,
    range: { key: range, from: chTs(w.fromMs), to: chTs(w.toMs) },
    summary: {
      events: byClass.reduce((s, c) => s + c.count, 0),
      by_source_class: Object.fromEntries(byClass.map((c) => [c.source_class, c.count])),
      nodes: nodeStats, src_ips: ipStats, incidents: incidents.length,
    },
    sources: coverage,
    sections,
    ...(withSections ? {} : { sections_skipped: true as const }),
    incidents, timeline, limit, missing,
    generated_at: chTs(now),
  };
}

/* ===== Трассировка ===== */

/** Куда: узел, иначе адрес назначения (сеть), иначе объект, иначе источник. */
// У сети цель — назначение: в node NetFlow коллектор пишет экспортёр. Объект —
// целиком: обрезка в ключе склеивала бы разные длинные URL; режется только подпись.
const TRACE_TARGET_SQL = `multiIf(section = 'network' AND dst_ip != '', tuple(dst_ip, 'dst'), node != '', tuple(node, 'node'), object != '', tuple(object, 'object'), tuple(source, 'source'))`;
const TRACE_FAIL_SQL = `countIf(match(lowerUTF8(outcome), 'fail|deny|denied|error'))`;

/**
 * Агрегаты для трассировки: корзина времени × раздел × откуда (src_ip) × куда ×
 * источник × действие. Сеть — отдельным запросом и только топ адресов
 * назначения на корзину и источник: NetFlow — основной объём событий и иначе
 * вытеснил бы всё остальное. Свежие корзины — первыми, потолок строк общий.
 */
export async function actorTrace(aliases: Alias[], range: ActorRange, opts: { now?: number; window?: Window } = {}): Promise<ActorTrace> {
  const now = opts.now ?? Date.now();
  const w = clampWindow(opts.window ?? rangeWindow(range, now));
  const bucketSec = TRACE_BUCKET_SEC[range];
  const pred = aliasPredicate(aliases, w);
  const pf = aliasPrefilter(aliases);
  const params: Record<string, string | number> = { ...pred.params, ...pf.params, from: chTs(w.fromMs), to: chTs(w.toMs), b: bucketSec, cap: TRACE_ROWS_MAX, top: TRACE_NETWORK_TOP };
  const base = `ts >= parseDateTime64BestEffort({from:String}, 3, 'UTC') AND ts < parseDateTime64BestEffort({to:String}, 3, 'UTC') AND ${pf.sql} AND ${pred.sql}`;
  const inner = (net: boolean) => `
    SELECT toStartOfInterval(ts, toIntervalSecond({b:UInt32})) AS bucket, ${SECTION_SQL} AS section, src_ip AS origin,
           ${TRACE_TARGET_SQL} AS tgt, tgt.1 AS target, tgt.2 AS target_kind, ${net ? "dst_port" : "toUInt16(0)"} AS port,
           source, action, actor_name AS actor, topKIf(5, 3, 'counts')(object, section = 'host' AND object != '') AS details, count() AS count, ${TRACE_FAIL_SQL} AS fails, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts,
           toString(minIf(ts, NOT match(lowerUTF8(outcome), 'fail|deny|denied|error'))) AS first_ok_ts
    FROM events WHERE ${base} AND ${net ? "" : "NOT "}(${SECTION_SQL} = 'network')
    GROUP BY bucket, section, origin, tgt, port, source, action, actor`;
  const cols = "section, origin, target, target_kind, port AS dst_port, source, action, actor, details, count, fails, first_ts, last_ts, first_ok_ts";
  // Сеть: топ назначений (а не строк «назначение × действие») на корзину и источник —
  // иначе много действий к одному адресу вытесняли бы остальные адреса.
  const netRanked = `
    SELECT *, dense_rank() OVER (PARTITION BY bucket, origin ORDER BY dst_total DESC, target, port) AS dst_rank FROM (
      SELECT *, sum(count) OVER (PARTITION BY bucket, origin, target, target_kind, port) AS dst_total FROM (${inner(true)}))`;
  const [act, net] = await Promise.all([
    chQuery<TraceRow>(`SELECT ${cols} FROM (${inner(false)}) ORDER BY bucket DESC, count DESC LIMIT {cap:UInt32}`, params),
    chQuery<TraceRow>(`SELECT ${cols} FROM (${netRanked}) WHERE dst_rank <= {top:UInt32} ORDER BY bucket DESC, count DESC LIMIT {cap:UInt32}`, params),
  ]);
  return buildTrace([...act, ...net], { bucketSec, truncated: act.length >= TRACE_ROWS_MAX || net.length >= TRACE_ROWS_MAX });
}

/* ===== Запись: upsert персон и алиасов, закрытие алиаса ===== */

const CHUNK = 200;
/** Параметров одной партии импорта не больше стольких байт в URL: у INSERT они всегда в
 *  URL (в теле — данные), а URI ClickHouse не длиннее 1 MiB. 200 алиасов с длинными
 *  Unicode-значениями и примечаниями иначе давали больше. */
const INSERT_PARAMS_MAX = 512 * 1024;

/** Длина значений параметров строки в URL (с запасом на имя и экранирование). */
const fieldBytes = (...values: string[]): number => values.reduce((n, v) => n + 2 * formEncodedBytes(v) + 16, 0);

/** Партии подряд: не больше CHUNK строк и INSERT_PARAMS_MAX байт параметров. Строка
 *  больше бюджета идёт отдельной партией — её размер ограничивает разбор импорта. */
function byteBatches<T>(items: T[], size: (item: T) => number): T[][] {
  const out: T[][] = [];
  let cur: T[] = [], bytes = 0;
  for (const item of items) {
    const n = size(item);
    if (cur.length && (cur.length >= CHUNK || bytes + n > INSERT_PARAMS_MAX)) {
      out.push(cur);
      cur = []; bytes = 0;
    }
    cur.push(item);
    bytes += n;
  }
  if (cur.length) out.push(cur);
  return out;
}

/** Upsert персон и их алиасов (новая версия строки; ReplacingMergeTree схлопнет). */
export async function upsertIdentities(persons: PersonInput[], source: string): Promise<{ persons: number; aliases: number }> {
  let aliasCount = 0;
  for (const chunk of byteBatches(persons, (p) => fieldBytes(p.person_id, p.display, p.kind, p.team, p.note))) {
    const params: Record<string, string | number> = {};
    const rows = chunk.map((p, j) => {
      params[`p${j}`] = p.person_id; params[`d${j}`] = p.display; params[`k${j}`] = p.kind; params[`t${j}`] = p.team; params[`n${j}`] = p.note;
      return `({p${j}:String}, {d${j}:String}, {k${j}:String}, {t${j}:String}, {n${j}:String}, now64(3), 0)`;
    });
    await chCommand(`INSERT INTO identities (person_id, display, kind, team, note, updated_at, deleted) VALUES ${rows.join(", ")}`, params);
  }
  const flat = persons.flatMap((p) => p.aliases.map((a) => ({ person_id: p.person_id, a })));
  for (const chunk of byteBatches(flat, ({ person_id, a }) => fieldBytes(person_id, a.kind, a.value, a.valid_from ?? "", a.valid_to ?? "", String(a.confidence), a.note))) {
    await insertAliases(chunk, source);
    aliasCount += chunk.length;
  }
  return { persons: persons.length, aliases: aliasCount };
}

/** Алиас без from действует на всю историю журнала (как в identities.yml);
 *  фиксированное начало делает повторный импорт идемпотентным (тот же ключ строки). */
const ALIAS_EPOCH = "1970-01-01 00:00:00.000";

async function insertAliases(rows: { person_id: string; a: AliasInput }[], source: string): Promise<void> {
  if (!rows.length) return;
  const params: Record<string, string | number> = { src: source };
  const values = rows.map(({ person_id, a }, j) => {
    params[`p${j}`] = person_id; params[`k${j}`] = a.kind; params[`v${j}`] = a.value;
    params[`f${j}`] = a.valid_from ?? ALIAS_EPOCH; params[`t${j}`] = a.valid_to ?? ""; params[`c${j}`] = a.confidence; params[`n${j}`] = a.note;
    return `({p${j}:String}, {k${j}:String}, {v${j}:String}, parseDateTime64BestEffort({f${j}:String}, 3, 'UTC'), parseDateTime64BestEffortOrNull({t${j}:String}, 3, 'UTC'), {src:String}, {c${j}:Float32}, {n${j}:String}, now64(3), 0)`;
  });
  await chCommand(`INSERT INTO identity_aliases (person_id, alias_kind, alias_value, valid_from, valid_to, source, confidence, note, updated_at, deleted) VALUES ${values.join(", ")}`, params);
}

/** Привязать алиас к персоне (создав персону, если её нет). */
export async function bindAlias(person: Person, alias: AliasInput, source: string, createPerson: boolean): Promise<void> {
  if (createPerson) await upsertIdentities([{ ...person, aliases: [] }], source);
  await insertAliases([{ person_id: person.person_id, a: alias }], source);
}

/** Новые версии строк алиаса с тем же ключом (person, kind, value, valid_from) и подменёнными полями. */
async function rewriteAliases(rows: Alias[], patch: (a: Alias) => Pick<Alias, "valid_to" | "confidence" | "note">): Promise<void> {
  if (!rows.length) return;
  const params: Record<string, string | number> = {};
  const values = rows.map((a, j) => {
    const p = patch(a);
    params[`p${j}`] = a.person_id; params[`k${j}`] = a.kind; params[`v${j}`] = a.value; params[`f${j}`] = a.valid_from;
    params[`t${j}`] = p.valid_to ?? ""; params[`s${j}`] = a.source; params[`c${j}`] = p.confidence; params[`n${j}`] = p.note;
    return `({p${j}:String}, {k${j}:String}, {v${j}:String}, parseDateTime64BestEffort({f${j}:String}, 3, 'UTC'), parseDateTime64BestEffortOrNull({t${j}:String}, 3, 'UTC'), {s${j}:String}, {c${j}:Float32}, {n${j}:String}, now64(3), 0)`;
  });
  await chCommand(`INSERT INTO identity_aliases (person_id, alias_kind, alias_value, valid_from, valid_to, source, confidence, note, updated_at, deleted) VALUES ${values.join(", ")}`, params);
}

/** Последние версии строк алиаса персоны по виду и нормализованному значению. */
async function aliasRows(personId: string, kind: string, value: string): Promise<Alias[]> {
  if (!isAliasKind(kind)) return [];
  const v = normalizeAliasValue(kind, value);
  return aliasesOf(await chQuery<AliasRow>(
    `SELECT * FROM (${ALIASES_LATEST}) WHERE person_id = {id:String} AND alias_kind = {k:String} AND alias_value = {v:String}`,
    { id: personId, k: kind, v },
  ));
}

/**
 * Подтвердить удержанный алиас: версии строки с confidence < 0.5 получают
 * confidence = 1 новой версией с тем же ключом; пометка policy:hold:<…>
 * становится policy:confirmed:<…>. Возвращает число подтверждённых.
 */
export async function confirmAlias(personId: string, kind: string, value: string): Promise<number> {
  const rows = (await aliasRows(personId, kind, value)).filter(isHeld);
  await rewriteAliases(rows, (a) => ({
    valid_to: a.valid_to, confidence: 1,
    note: a.note.startsWith(HOLD_NOTE_PREFIX) ? CONFIRMED_NOTE_PREFIX + a.note.slice(HOLD_NOTE_PREFIX.length) : a.note,
  }));
  return rows.length;
}

/**
 * Закрыть алиас: действующие версии строки (person, kind, value) получают
 * valid_to = at новой версией с тем же ключом. Возвращает число закрытых.
 */
export async function closeAlias(personId: string, kind: string, value: string, atMs = Date.now()): Promise<number> {
  const rows = (await aliasRows(personId, kind, value)).filter((a) => a.valid_to === null || Date.parse(a.valid_to.replace(" ", "T") + "Z") > atMs);
  await rewriteAliases(rows, (a) => ({ valid_to: chTs(atMs), confidence: a.confidence, note: a.note }));
  return rows.length;
}
