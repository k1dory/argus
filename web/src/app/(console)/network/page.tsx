import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight, ChevronDown, RotateCcw, Search, SearchX, Tags } from "lucide-react";
import { Copyable } from "@/components/console/copyable";
import { IpEditor, IpCommentForm } from "@/components/console/ip-forms";
import { IpText } from "@/components/console/ip-text";
import { IpMarker } from "@/components/console/ip-marker";
import { ServiceList, AddressList, TrafficSummary } from "@/components/console/network-traffic";
import { PageHeader, Panel, Empty } from "@/components/console/panel";
import { RangePicker } from "@/components/console/range-picker";
import { StorageUnavailable } from "@/components/console/storage-error";
import { Button } from "@/components/ui/button";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { requirePageSession } from "@/lib/auth";
import { safeQuery } from "@/lib/clickhouse";
import { ipComments, ipIncidents, ipProfile, ipMarks, recentIpMarks, IP_INCIDENTS_SHOWN } from "@/lib/ip-profiles";
import { getPerson, listPersonOptions } from "@/lib/actors";
import { LevelBadge, StatusBadge } from "@/components/console/incident-badges";
import { isIncidentStatus } from "@/lib/shared/incidents";
import { plural } from "@/lib/shared/plural";
import { networkTraffic, networkHref, parseNetworkParams, ADDRESS_LIMIT, type NetworkFilters } from "@/lib/network";
import { fmtNum, formatTs } from "@/lib/shared/time";
import { ROLE_RANK } from "@/lib/shared/incidents";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "IP и сервисы" };
const link = "text-[var(--ring)] hover:underline underline-offset-4";
const hint = "text-xs text-muted-foreground";

function Filters({ f, rawIp }: { f: NetworkFilters; rawIp: string }) {
  const field = (name: "ip" | "service" | "country") => ({
    id: "network-" + name, name,
    defaultValue: name === "ip" && f.errorField === "ip" ? rawIp : f[name],
    autoComplete: "off", spellCheck: false, autoCapitalize: "none",
    "aria-invalid": f.errorField === name || undefined,
    "aria-describedby": f.errorField === name ? "network-error" : undefined,
  });
  return (
    <form method="get" action="/network" role="search" aria-label="Фильтры трафика" className="win p-3 sm:p-4">
      <input type="hidden" name="range" value={f.range} />
      <FieldGroup className="grid grid-cols-[minmax(0,1fr)_6.5rem] items-end gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_7rem] lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)_7rem_auto]">
        <Field className="col-span-full min-w-0 gap-1 sm:col-span-1">
          <FieldLabel htmlFor="network-ip">IP клиента</FieldLabel>
          <Input {...field("ip")} maxLength={64} placeholder="IPv4 или IPv6" className="font-mono" />
        </Field>
        <Field className="min-w-0 gap-1">
          <FieldLabel htmlFor="network-service">Сервис</FieldLabel>
          <Input {...field("service")} maxLength={255} placeholder="Узел из журнала" />
        </Field>
        <Field className="min-w-0 gap-1">
          <FieldLabel htmlFor="network-country">Страна сети</FieldLabel>
          <Input {...field("country")} maxLength={2} placeholder="Код ISO" className="uppercase placeholder:normal-case" />
        </Field>
        <div className="col-span-full flex flex-wrap items-center gap-2 lg:col-span-1">
          <label className="mr-auto flex min-h-8 cursor-pointer items-center gap-2 pr-1 text-[13px]">
            <input type="checkbox" className="size-4 accent-ring" name="listed" value="1" defaultChecked={f.listed} />
            Только совпадения
          </label>
          <Button type="submit"><Search aria-hidden data-icon="inline-start" /><span className="max-[370px]:sr-only">Показать</span></Button>
          {(f.ip || f.service || f.country || f.listed || f.error) && (
            <Button variant="ghost" asChild><Link href={"/network?range=" + f.range} title="Сбросить фильтры">
              <RotateCcw className="sm:hidden" aria-hidden /><span className="max-sm:sr-only">Сбросить</span>
            </Link></Button>
          )}
        </div>
      </FieldGroup>
      {f.error && <p id="network-error" className="mt-2 text-sm text-err" role="alert">{f.error}</p>}
    </form>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="grid min-w-0 grid-cols-[7.5rem_minmax(0,1fr)] gap-2 text-sm"><dt className="text-muted-foreground">{label}</dt><dd className="min-w-0">{children}</dd></div>;
}

async function Owner({ id }: { id: string }) {
  const person = await safeQuery(() => getPerson(id));
  const name = person.ok && person.data ? person.data.display || person.data.person_id : null;
  return <span className="inline-flex flex-wrap items-baseline gap-x-2">
    <Link prefetch={false} className={link} href={`/actors/${encodeURIComponent(id)}`}>{name ?? id}</Link>
    {name && name !== id && <span translate="no" className="font-mono text-xs text-muted-foreground">{id}</span>}
    {person.ok && !person.data && <span className={hint}>нет в паспорте</span>}
  </span>;
}

async function Incidents({ ip }: { ip: string }) {
  const r = await safeQuery(() => ipIncidents(ip));
  const all = `/incidents?q=${encodeURIComponent(ip)}`;
  return (
    <Panel id="ip-incidents" label={r.ok ? `Инциденты · ${fmtNum(r.data.total)}` : "Инциденты"}
      meta="адрес — субъект или узел инцидента" bodyClassName={r.ok && r.data.rows.length ? "p-0" : undefined}
      actions={r.ok && r.data.total > r.data.rows.length ? <Link prefetch={false} className={link + " text-xs"} href={all}>Все в очереди</Link> : undefined}>
      {!r.ok ? <StorageUnavailable reason={r.error} /> : !r.data.rows.length ? <p className={hint}>Инцидентов с этим адресом нет.</p> : <>
        <ul className="divide-y divide-border/70">
          {r.data.rows.map((i) => <li key={i.incident_id}>
            <Link prefetch={false} href={`/incidents/${encodeURIComponent(i.incident_id)}`} title={`Правило ${i.rule_id}`}
              className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-sm hover:bg-[var(--surface-elevated)]">
              <LevelBadge level={i.level} />
              {isIncidentStatus(i.status) ? <StatusBadge status={i.status} /> : <span className="text-xs">{i.status}</span>}
              <span className="min-w-0 flex-1 truncate">{i.rule_title || i.rule_id}</span>
              <span className={hint}>{i.role === "actor" ? "субъект" : "узел"}</span>
              <span className="font-mono text-xs text-muted-foreground">{i.incident_id}</span>
              <span className="text-xs tabular-nums text-muted-foreground">{formatTs(i.created_at, "datetime")}</span>
            </Link>
          </li>)}
        </ul>
        {r.data.total > IP_INCIDENTS_SHOWN && <p className={hint + " px-4 py-2"}>
          Показаны последние {IP_INCIDENTS_SHOWN} из {fmtNum(r.data.total)} {plural(r.data.total, ["инцидента", "инцидентов", "инцидентов"])}.
        </p>}
      </>}
    </Panel>
  );
}

async function Profile({ ip, admin, range }: { ip: string; admin: boolean; range: string }) {
  const [p, history, persons] = await Promise.all([
    safeQuery(() => ipProfile(ip)), safeQuery(() => ipComments(ip)),
    admin ? safeQuery(() => listPersonOptions()) : Promise.resolve(null),
  ]);
  const options = persons?.ok ? persons.data.map((x) => ({ person_id: x.person_id, display: x.display })) : [];
  return (
    <div className="grid min-w-0 gap-4 lg:grid-cols-2">
      <Panel label="Карточка IP" actions={
        <Link className={link + " inline-flex items-center gap-1 text-xs"} href={`/actors/by-alias?v=${encodeURIComponent(ip)}&range=${range === "1h" ? "24h" : range}`}>
          Кому принадлежит <ArrowUpRight aria-hidden className="size-3.5" />
        </Link>
      }>
        <div className="flex min-w-0 flex-col items-start gap-3 [overflow-wrap:anywhere]">
          <h3 className="max-w-full text-base sm:text-lg"><Copyable wrap value={ip} label="IP" /></h3>
          {!p.ok ? <StorageUnavailable reason={p.error} /> : <>
            {p.data ? <div className="flex w-full min-w-0 flex-col items-start gap-2">
              <IpMarker mark={p.data} full />
              {(p.data.host || p.data.owner) && <dl className="flex w-full flex-col gap-1.5">
                {p.data.host && <Fact label="Хост"><Copyable wrap value={p.data.host} label="Хост" /></Fact>}
                {p.data.owner && <Fact label="Ответственный"><Owner id={p.data.owner} /></Fact>}
              </dl>}
              {p.data.note && <p className="whitespace-pre-wrap text-sm">{p.data.note}</p>}
              <p className={hint}><bdi>{p.data.updated_by}</bdi> · {formatTs(p.data.updated_at)}</p>
            </div> : !admin && <p className={hint}>Пометку может добавить администратор.</p>}
            {admin && <IpEditor key={p.data?.revision ?? ip} ip={ip} profile={p.data} persons={options} />}
          </>}
          <p className={hint}>Пометку видит команда. Она не меняет репутацию, владельца или правила защиты.</p>
        </div>
      </Panel>
      <Panel label="Комментарии" meta="Аналитики и администраторы">
        <IpCommentForm key={ip} ip={ip} />
        {!history.ok ? <StorageUnavailable reason={history.error} /> : history.data.length ? (
          <ol className="mt-3 flex max-h-80 flex-col gap-3 overflow-y-auto [overflow-wrap:anywhere]">
            {history.data.map((c) => <li key={c.comment_id} className="border-t border-border pt-3">
              <div className={hint}><bdi>{c.author}</bdi> · {formatTs(c.created_at)}</div>
              <p className="mt-1 whitespace-pre-wrap text-sm"><IpText>{c.body}</IpText></p>
            </li>)}
            {history.data.length === 50 && <li className={hint}>Показаны последние 50 комментариев.</li>}
          </ol>
        ) : <p className={hint + " mt-3"}>Пока нет комментариев.</p>}
      </Panel>
      <div className="min-w-0 lg:col-span-2"><Incidents ip={ip} /></div>
    </div>
  );
}

async function Recent({ f, term }: { f: NetworkFilters; term: string }) {
  const result = await safeQuery(() => recentIpMarks(term));
  if (!result.ok) return <StorageUnavailable reason={result.error} />;
  if (!term && !result.data.length) return null;
  return (
    <details className="group/marks win" open={Boolean(term)} key={term}>
      <summary className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl px-4 py-2.5 text-[13px] font-medium hover:bg-muted/50">
        <Tags className="size-4 text-muted-foreground" aria-hidden />
        Пометки команды
        <span className={hint}>{result.data.length > 24 ? "последние 24" : result.data.length}</span>
        <span className="ml-auto hidden text-xs font-normal text-muted-foreground sm:inline">Поиск по карточкам за всё время</span>
        <ChevronDown className="ml-auto size-4 text-muted-foreground group-open/marks:rotate-180 sm:ml-0" aria-hidden />
      </summary>
      <div className="flex flex-col gap-3 border-t border-border p-3 sm:p-4">
        <form method="get" action="/network" role="search" aria-label="Поиск по пометкам" className="flex flex-wrap items-center gap-2">
          <input type="hidden" name="range" value={f.range} />
          {f.country && <input type="hidden" name="country" value={f.country} />}
          {f.service && <input type="hidden" name="service" value={f.service} />}
          {f.listed && <input type="hidden" name="listed" value="1" />}
          <Input className="min-w-0 max-w-xs flex-[1_1_200px]" aria-label="Поиск по карточкам IP" name="mark" maxLength={100}
            defaultValue={term} autoComplete="off" placeholder="Имя, метка или часть IP" />
          <Button type="submit" variant="outline"><Search aria-hidden data-icon="inline-start" />Найти карточку</Button>
          {term && <Link className={link + " text-xs"} href={networkHref(f)}>Все пометки</Link>}
        </form>
        {!result.data.length && <p className={hint}>Подходящих карточек нет.</p>}
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {result.data.slice(0, 24).map((mark) => <Link key={mark.ip} prefetch={false}
            className="flex min-w-0 flex-col items-start gap-1 rounded-md border border-border px-3 py-2 hover:border-ring"
            href={networkHref(f, { ip: mark.ip, listed: false, country: "", service: "" })}>
            <IpMarker mark={mark} full /><span translate="no" className="break-all font-mono text-xs text-muted-foreground">{mark.ip}</span>
          </Link>)}
        </div>
      </div>
    </details>
  );
}

async function Traffic({ f, readMarks }: { f: NetworkFilters; readMarks: boolean }) {
  const r = await safeQuery(() => networkTraffic(f));
  if (!r.ok) return <StorageUnavailable reason={r.error} />;
  const { counts, services, addresses } = r.data;
  if (!Number(counts.total)) return (
    <Panel label="Запросы">
      <Empty icon={SearchX} title="Записей прокси и WAF за этот период нет"
        hint="Измените период или условия поиска."
        action={(f.ip || f.service || f.country || f.listed) && <Button asChild size="sm" variant="outline">
          <Link href={"/network?range=" + f.range}>Сбросить фильтры</Link>
        </Button>} />
    </Panel>
  );
  const shown = addresses.slice(0, ADDRESS_LIMIT);
  const marks = readMarks ? await safeQuery(() => ipMarks(shown.map((r) => r.ip))) : null;
  return (
    <>
      <TrafficSummary f={f} counts={counts} />
      <ServiceList f={f} rows={services} />
      <AddressList f={f} rows={shown} limited={addresses.length > ADDRESS_LIMIT} marks={marks} />
    </>
  );
}

export default async function NetworkPage({ searchParams }: PageProps<"/network">) {
  const session = await requirePageSession();
  const readMarks = ROLE_RANK[session.role] >= ROLE_RANK.analyst;
  const params = await searchParams;
  const f = parseNetworkParams(params);
  const rawIp = typeof params.ip === "string" ? params.ip : "";
  const term = typeof params.mark === "string" ? params.mark.trim().slice(0, 100) : "";
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <PageHeader title="IP и сервисы" subtitle={readMarks
        ? "Трафик прокси и WAF. Введите IP, чтобы открыть карточку даже без событий."
        : "Трафик прокси и WAF по странам и репутации адресов."} actions={<RangePicker value={f.range} />} />
      <Filters f={f} rawIp={rawIp} key={f.errorField === "ip" ? rawIp : networkHref(f)} />
      {!f.error && <>
        {readMarks && (f.ip ? <Profile ip={f.ip} admin={session.role === "admin"} range={f.range} /> : <Recent f={f} term={term} />)}
        <Traffic f={f} readMarks={readMarks} />
      </>}
    </div>
  );
}
