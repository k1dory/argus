import type { ReactNode } from "react";
import Link from "@/components/console/link";
import { ArrowDown, ArrowRight, ArrowUpRight } from "lucide-react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { SafeResult } from "@/lib/clickhouse";
import {
  ADDRESS_LIMIT, SERVICE_LIMIT, networkHref, serviceLogHref,
  type NetworkFilters, type ServiceStats, type TrafficCounts, type TrafficRow,
} from "@/lib/network";
import { countryName, reputationSourceLabel } from "@/lib/shared/ip-context";
import type { IpMark } from "@/lib/shared/ip-profile";
import { fmtNum, formatTs } from "@/lib/shared/time";
import { cn } from "@/lib/utils";
import { IpMarker } from "./ip-marker";
import { Panel } from "./panel";
import { Reputation } from "./reputation";

const link = "text-[var(--ring)] hover:underline underline-offset-4";
const hint = "text-xs text-muted-foreground";
const warning = "text-[var(--status-warn)]";

function Sources({ row }: { row: TrafficCounts | TrafficRow }) {
  return <span className={hint}>Прокси {fmtNum(row.proxy)} · WAF {fmtNum(row.waf)}</span>;
}

function Coverage({ row }: { row: TrafficCounts }) {
  const total = Number(row.total);
  const ratio = total ? Number(row.checked) / total : 0;
  // Do not round a partially checked service up to 100% (or down to zero).
  const percent = ratio > 0 && ratio < 0.01 ? "<1%" : ratio > 0.99 && ratio < 1 ? ">99%" : fmtNum(ratio * 100) + "%";
  return (
    <span className="flex items-center gap-2 text-xs">
      <span className="h-1 w-16 max-w-[50%] overflow-hidden rounded-full bg-muted" aria-hidden>
        <span className="block h-full bg-[var(--ring)]" style={{ width: `${ratio * 100}%` }} />
      </span>
      <span>{percent}</span>
    </span>
  );
}

function Metric({ label, value, note, warn, href }: {
  label: string; value: ReactNode; note: ReactNode; warn?: boolean; href?: string;
}) {
  const content = <>
    <dt className="flex items-center justify-between gap-1 text-[13px] font-medium text-muted-foreground">
      {href ? <Link href={href} aria-label="В списке IP · показать только совпадения" className="flex w-full items-center justify-between after:absolute after:inset-0 focus-visible:outline-offset-2">{label}<ArrowRight aria-hidden className="size-4 shrink-0 text-[var(--ring)]" /></Link> : label}
    </dt>
    <dd className="mt-1 flex flex-col gap-1">
      <span className={cn("text-2xl font-semibold tracking-tight sm:text-3xl", warn && warning)}>{value}</span>
      <span className={hint}>{note}</span>
    </dd>
  </>;
  const style = "min-w-0 bg-card p-3 [overflow-wrap:anywhere] sm:px-5 sm:py-4";
  return (
    <div className={cn(style, href && "relative hover:bg-accent")}>
      {content}
    </div>
  );
}

export function TrafficSummary({ f, counts: c }: { f: NetworkFilters; counts: TrafficCounts }) {
  const missing = Number(c.total) - Number(c.checked) - Number(c.stale);
  const listed = Number(c.listed) > 0;
  return (
    <section aria-label="Сводка трафика" className="flex min-w-0 flex-col gap-2">
      <dl className="win grid grid-cols-2 gap-px overflow-hidden bg-border tabular-nums lg:grid-cols-4">
        <Metric label="Записи" value={fmtNum(c.total)} note={<Sources row={c} />} />
        <Metric label="Проверено" value={<>{fmtNum(c.checked)} <span className="text-sm font-normal tracking-normal text-muted-foreground">из {fmtNum(c.total)}</span></>}
          note={<Coverage row={c} />} />
        <Metric label="В списке IP" value={fmtNum(c.listed)} warn={listed} note="Записи с совпадением"
          href={listed && !f.listed ? networkHref(f, { listed: true }) : undefined} />
        <Metric label="Из них прошли" value={fmtNum(c.passed)} warn={Number(c.passed) > 0} note="Успех прокси или пропуск WAF" />
      </dl>
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs text-muted-foreground">
        {Number(c.stale) > 0 && <span className={warning}>Устаревшая база {fmtNum(c.stale)}</span>}
        {missing > 0 && <span>Без данных {fmtNum(missing)}</span>}
        <span>Один запрос может попасть и в прокси, и в WAF. Отсутствие совпадений не гарантирует безопасность.</span>
        {f.listed && <Link href={networkHref(f, { listed: false })} className={link}>Убрать фильтр совпадений</Link>}
      </div>
    </section>
  );
}

type RowsProps<T> = { f: NetworkFilters; rows: T[] };

// The cell labels also identify values when the same table reflows on a small screen.
function Cell({ label, wide, numeric, children }: { label?: string; wide?: boolean; numeric?: boolean; children: ReactNode }) {
  return <TableCell data-label={label} data-wide={wide || undefined} className={cn("whitespace-normal [overflow-wrap:anywhere]", numeric && "text-right")}>
    {children}
  </TableCell>;
}

function Heading({ labels, numeric }: { labels: string[]; numeric: string[] }) {
  return <TableHeader><TableRow>{labels.map((s) => (
    <TableHead key={s} className={cn("text-xs text-muted-foreground", numeric.includes(s) && "text-right")}>{s}</TableHead>
  ))}</TableRow></TableHeader>;
}

const serviceCols = ["Сервис", "Страны сети · топ-4", "IP", "Записей", "Проверено", "В списке", "Из них прошли"];
export function ServiceList({ f, rows }: RowsProps<ServiceStats>) {
  return (
    <Panel label="Сервисы" bodyClassName="c-reflow c-reflow--network px-3 py-1 sm:px-4"
      meta={rows.length > SERVICE_LIMIT ? `Первые ${SERVICE_LIMIT} по совпадениям и числу записей` : undefined}
      actions={<a href="#addresses" className={link + " inline-flex items-center gap-1 text-xs"}>К IP-адресам <ArrowDown className="size-3" aria-hidden /></a>}>
      <Table aria-label="Трафик по сервисам" className="tabular-nums">
        <Heading labels={serviceCols} numeric={["IP", "Записей", "В списке", "Из них прошли"]} />
        <TableBody>{rows.slice(0, SERVICE_LIMIT).map((r) => (
          <TableRow key={r.service} data-service>
            <Cell wide>{r.service ? <Link prefetch={false} translate="no" className={link + " font-mono"} href={networkHref(f, { service: r.service })}>{r.service}</Link> : "Узел не указан"}</Cell>
            <Cell wide>
              <div className="flex max-w-80 flex-wrap gap-x-3 gap-y-1 text-[13px]">
                {r.regions.map(([code, n]) => r.service && countryName(code) !== "нет данных"
                  ? <Link key={code} prefetch={false} className={link} href={networkHref(f, { service: r.service, country: code })}>{countryName(code)} · {fmtNum(n)}</Link>
                  : <span key={code}>{countryName(code)} · {fmtNum(n)}</span>)}
              </div>
              {Number(r.total) > Number(r.countries) && <span className={hint}>Без страны · {fmtNum(Number(r.total) - Number(r.countries))}</span>}
            </Cell>
            <Cell label="IP" numeric>{fmtNum(r.ips)}</Cell>
            <Cell label="Записей" numeric>{fmtNum(r.total)}<div><Sources row={r} /></div></Cell>
            <Cell label="Проверено"><Coverage row={r} /><span className={hint}>{fmtNum(r.checked)} из {fmtNum(r.total)}</span></Cell>
            <Cell label="В списке" numeric>{r.service && Number(r.listed) > 0
              ? <Link prefetch={false} className={warning + " underline underline-offset-4"}
                  aria-label={`${r.service} · совпадений ${fmtNum(r.listed)}`}
                  href={networkHref(f, { service: r.service, listed: true }) + "#addresses"}>{fmtNum(r.listed)}</Link>
              : fmtNum(r.listed)}</Cell>
            <Cell label="Из них прошли" numeric><span className={Number(r.passed) ? warning : undefined}>{fmtNum(r.passed)}</span></Cell>
          </TableRow>
        ))}</TableBody>
      </Table>
    </Panel>
  );
}

const addressCols = ["IP и сервис", "Сеть", "Страны", "Репутация", "Записей", "Совпадений", "Последняя · UTC"];
export function AddressList({ f, rows, limited, marks }: RowsProps<TrafficRow> & {
  limited: boolean; marks: SafeResult<IpMark[]> | null;
}) {
  const byIp = new Map(marks?.data?.map((mark) => [mark.ip, mark]));
  return (
    <Panel id="addresses" label="Источники запросов" className="scroll-mt-4" bodyClassName="c-reflow c-reflow--network px-3 py-1 sm:px-4"
      meta={limited ? `Первые ${ADDRESS_LIMIT} по совпадениям и числу записей` : "Сеть и список на момент последней записи"}>
      {marks && !marks.ok && <p role="status" className={warning}>Пометки команды недоступны</p>}
      <Table aria-label="Трафик по адресам и сервисам" className="tabular-nums">
        <Heading labels={addressCols} numeric={["Записей", "Совпадений"]} />
        <TableBody>{rows.map((r) => {
          const mark = byIp.get(r.ip);
          return (
            <TableRow key={JSON.stringify([r.service, r.ip])}>
              <Cell wide>
                {mark && <div><IpMarker mark={mark} /></div>}
                {r.ip ? <Link prefetch={false} translate="no" className={link + " font-mono"} href={networkHref(f, { ip: r.ip })}>{r.ip}</Link> : "Нет адреса"}
                <div className={hint}>{r.service || "Узел не указан"}</div>
              </Cell>
              <Cell label="Сеть">
                {/^[1-9]\d{0,9}$/.test(r.asn) ? "AS" + r.asn : "—"}
                <div className={hint + " max-w-48"}>{r.org}</div>
              </Cell>
              <Cell label="Страны">
                {countryName(r.network_country) !== "нет данных"
                  ? <Link prefetch={false} className={link} href={networkHref(f, { country: r.network_country })}>{countryName(r.network_country)} · {r.network_country}</Link>
                  : "Нет данных"}
                {r.proxy_country && <div className={hint}>Прокси · {countryName(r.proxy_country)}</div>}
              </Cell>
              <Cell label="Репутация">
                <Reputation value={r.reputation} />
                {r.rep_source && <div className={hint} title={formatTs(r.rep_updated)}>{reputationSourceLabel(r.rep_source)} · {formatTs(r.rep_updated, "date")}</div>}
              </Cell>
              <Cell label="Записей" numeric>{fmtNum(r.total)}<div><Sources row={r} /></div></Cell>
              <Cell label="Совпадений" numeric>
                <span className={Number(r.listed) ? warning : undefined}>{fmtNum(r.listed)}</span>
                {Number(r.listed) > 0 && <div className={hint}>Прошли {fmtNum(r.passed)}</div>}
              </Cell>
              <Cell label="Последняя · UTC">
                <time dateTime={formatTs(r.last_ts, "iso")} title={formatTs(r.last_ts)}>{formatTs(r.last_ts, "short")}</time>
                {r.ip && <div><Link prefetch={false} className={link + " inline-flex items-center gap-1 text-xs"}
                  href={serviceLogHref(f, r.service, r.ip)} title={"Адрес в последней записи · " + r.latest_ip}
                  aria-label={`События с IP ${r.ip}${r.service ? " · " + r.service : ""}`}>
                  События с IP <ArrowUpRight aria-hidden className="size-3" />
                </Link></div>}
              </Cell>
            </TableRow>
          );
        })}</TableBody>
      </Table>
      <p className={hint + " border-t border-border py-3"}>Страна сети по IPtoASN и отметка прокси могут различаться. Обе относятся к соединению и не определяют местоположение человека.</p>
    </Panel>
  );
}
