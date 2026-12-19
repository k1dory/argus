import Link from "@/components/console/link";
import { ArrowRight } from "lucide-react";
import { profileIp } from "@/lib/shared/ip-profile";
import { IpMarker } from "../ip-marker";
import { Reputation } from "../reputation";
import { countryName, reputationLabel, reputationSourceLabel } from "@/lib/shared/ip-context";
import type { JournalEvent } from "@/lib/shared/journal";
import { formatTs } from "@/lib/shared/time";
import { cn } from "@/lib/utils";

export function eventAddresses(e: JournalEvent) {
  return (["src", "dst"] as const).flatMap((side) => {
    const ip = profileIp(e[`${side}_ip`] || "");
    if (!ip) return [];
    const port = e[`${side}_port`];
    const asn = e.attrs[`${side}_asn`];
    const operator = e.attrs[`${side}_as_org`]?.trim();
    const country = e.attrs[`${side}_as_country`];
    const reputation = e.attrs[`${side}_ip_reputation`];
    return [{
      side, ip, mark: e.ip_marks?.[side], label: side === "src" ? "Источник" : "Назначение",
      endpoint: port ? `${ip.includes(":") ? `[${ip}]` : ip}:${port}` : ip,
      network: [/^[1-9]\d*$/.test(asn) && `AS${asn}`, operator].filter(Boolean).join(" · "),
      country: country ? countryName(country) : "",
      // Атрибут country относится только к клиенту прокси. IPtoASN описывает сеть.
      proxyCountry: side === "src" && e.action === "proxy.access" ? countryName(e.attrs.country) : null,
      reputation,
      attention: reputation === "listed" || reputation === "stale",
      source: e.attrs[`${side}_ip_rep_source`],
      updated: formatTs(e.attrs[`${side}_ip_rep_updated`], "iso"),
    }];
  });
}

type Addresses = ReturnType<typeof eventAddresses>;

export function AddressSummary({ addresses, id }: { addresses: Addresses; id: string }) {
  if (!addresses.length) return null;
  return (
    <span id={id} className="mt-1 flex min-w-0 flex-col gap-1 text-xs text-muted-foreground max-sm:order-last max-sm:basis-full">
      {addresses.map((a) => (
        <span key={a.side} className="flex min-w-0 flex-wrap items-baseline gap-x-2">
          <span>{a.label}</span>
          {a.mark && <IpMarker mark={a.mark} />}
          <span translate="no" className="font-mono break-all text-foreground">{a.endpoint}</span>
          {a.network && <span className="max-w-full truncate sm:max-w-56" title={a.network}>{a.network}</span>}
          {a.country && <span>сеть — {a.country}</span>}
          {a.proxyCountry && a.proxyCountry !== "нет данных" && <span>прокси — {a.proxyCountry}</span>}
          <span className={cn(a.attention && "font-medium text-[var(--status-warn)]")}>репутация — {reputationLabel(a.reputation)}</span>
        </span>
      ))}
    </span>
  );
}

export function AddressDetails({ addresses }: { addresses: Addresses }) {
  if (!addresses.length) return null;
  return (
    <section aria-label="Сеть и репутация IP" className="min-w-0 border-y border-[var(--border)] py-3">
      <div className={cn("grid gap-4", addresses.length > 1 && "lg:grid-cols-2")}>
        {addresses.map((a) => (
          <div key={a.side} className="min-w-0 text-[13px] [overflow-wrap:anywhere]">
            <h3 className="flex flex-wrap items-center gap-x-2 gap-y-1 font-semibold">
              {a.label} <span translate="no" className="font-mono break-all">{a.ip}</span>
              <Link prefetch={false} href={`/network?ip=${encodeURIComponent(a.ip)}`} aria-label={`Карточка IP ${a.ip}`}
                className="inline-flex min-h-6 items-center gap-1 font-normal text-[var(--ring)] hover:underline">
                Карточка IP <ArrowRight strokeWidth={1.5} className="size-3.5" aria-hidden />
              </Link>
            </h3>
            {a.mark && <IpMarker mark={a.mark} full />}
            <dl className="mt-1 grid grid-cols-[min(42%,10rem)_minmax(0,1fr)] gap-x-3 gap-y-1 [&>dt]:text-muted-foreground">
              <dt>ASN и оператор</dt><dd>{a.network || "нет данных"}</dd>
              <dt>Страна сети (IPtoASN)</dt><dd>{a.country || "нет данных"}</dd>
              {a.proxyCountry && <><dt>Страна по данным прокси</dt><dd>{a.proxyCountry}</dd></>}
              <dt>Репутация IP</dt>
              <dd>
                <Reputation value={a.reputation} />
                {a.source && <> · {reputationSourceLabel(a.source)}</>}
              </dd>
              {a.updated && <><dt>Список обновлён</dt><dd><time dateTime={a.updated}>{formatTs(a.updated)}</time></dd></>}
            </dl>
          </div>
        ))}
      </div>
      <p className="mt-2 text-[12px] text-muted-foreground">
        Данные относятся к IP на момент события. Страна сети может отличаться от местоположения пользователя.
      </p>
    </section>
  );
}
