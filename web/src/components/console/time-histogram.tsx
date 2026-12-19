import Link from "next/link";
import { ChevronRight } from "lucide-react";
import { fmtNum, formatAxisTs } from "@/lib/shared/time";
import { bucketLabel, compactNum, niceCeil, timeTicks } from "@/lib/shared/histogram";
import { BAND_COLOR as COLOR, seriesBands, severityBands, type SeverityThresholds } from "@/lib/shared/severity";
import type { Bar } from "@/lib/shared/journal";


/**
 * Гистограмма по времени (журнал, поиск): высоты считаются из чисел
 * (v / верх оси), сегменты по серьёзности, легенда — из порогов того индекса,
 * чьи данные на графике (scale + max). Столбик со критичными помечен точкой
 * над ним: 14 критичных на фоне 70 000 иначе превращаются в риску в 1 px.
 * При ширине меньше 24 px у столбика остаётся подсказка, а выбрать
 * интервал можно в раскрываемом списке с теми же границами окна.
 */
export function TimeHistogram({
  bars,
  hrefFor,
  bucketMinutes,
  scale,
  scaleMax,
  noun = "событий",
  ariaLabel = "События по времени",
  height = 132,
}: {
  bars: Bar[];
  hrefFor: (b: Bar) => string;
  bucketMinutes: number;
  /** Пороги индекса (SEVERITY.events / SEVERITY.alerts) — те же, что у SQL-ряда. */
  scale: SeverityThresholds;
  /** Верх шкалы (SEVERITY_MAX[index]). */
  scaleMax: number;
  /** Что считаем — в подписях для скринридера: «событий», «алертов». */
  noun?: string;
  ariaLabel?: string;
  height?: number;
}) {
  const top = niceCeil(Math.max(1, ...bars.map((b) => b.total)));
  const bands = severityBands(scale, scaleMax);
  const sums = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const b of bars) {
    const s = seriesBands(b);
    sums.critical += s.critical;
    sums.high += s.high;
    sums.medium += s.medium;
    sums.low += s.low;
  }
  const ticks = bars.length > 0 ? timeTicks(bars[0].startMs, bars[bars.length - 1].endMs, 8) : [];
  const step = bucketLabel(bucketMinutes);
  const intervals = bars.map((b) => {
    const time = formatAxisTs(b.bucket, true);
    const label = `${time} UTC, ${step}: ${fmtNum(b.total)} ${noun} (критичных ${fmtNum(b.critical)}, высоких ${fmtNum(b.high)}, средних ${fmtNum(b.medium)})`;
    return { b, bands: seriesBands(b), time, label, href: hrefFor(b) };
  });
  const populated = intervals.filter(({ b }) => b.total > 0);
  return (
    <figure className="@container/chart m-0">
      <div className="flex gap-3">
        <div className="flex min-w-7 shrink-0 flex-col justify-between text-right font-mono text-[11px] whitespace-nowrap text-[var(--text-tertiary)] tabular-nums sm:w-16" style={{ height }} aria-hidden>
          <span>{compactNum(top)}</span>
          <span>{compactNum(top / 2)}</span>
          <span>0</span>
        </div>
        <div className="min-w-0 flex-1">
          <div className="relative flex items-end overflow-hidden border-b border-[var(--border-strong)]" style={{ height }} role="list" aria-label={ariaLabel}>
            <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-[var(--border)]" aria-hidden />
            {intervals.map(({ b, bands, label, href }) => (
              <div key={b.startMs} role="listitem" title={label} aria-label={label} className="group @container/bucket relative flex h-full min-w-0 flex-1 flex-col items-center justify-end hover:bg-accent focus-within:bg-accent">
                <Link href={href} prefetch={false} aria-label={`${label}. Сузить до этого интервала`}
                  className="absolute inset-0 z-10 hidden focus-visible:outline-offset-[-2px] @min-[24px]/bucket:block" />
                {b.critical > 0 && <span className="mb-0.5 size-1.5 shrink-0 rounded-full" style={{ background: COLOR.critical }} data-critical aria-hidden />}
                {b.total > 0 && (
                  <span className="flex w-full flex-col overflow-hidden rounded-t-[2px] @min-[3px]/bucket:pr-px" style={{ height: `${Math.max(2, (b.total / top) * 100)}%` }}>
                    {(["critical", "high", "medium", "low"] as const).map((k) =>
                      bands[k] > 0 ? <span key={k} className="block w-full group-hover:brightness-125" style={{ flexGrow: bands[k], minHeight: k === "low" ? 1 : 2, background: COLOR[k] }} /> : null,
                    )}
                  </span>
                )}
              </div>
            ))}
          </div>
          <div className="relative mt-1.5 h-4 overflow-hidden font-mono text-[11px] text-[var(--text-tertiary)] tabular-nums" aria-hidden>
            {ticks.map((t, i) => (
              <span
                key={t.ms}
                className={`absolute top-0 whitespace-nowrap ${i % 2 ? "@max-[34rem]/chart:hidden" : ""}`}
                style={t.pos < 0.04 ? { left: 0 } : t.pos > 0.96 ? { right: 0 } : { left: `${t.pos * 100}%`, transform: "translateX(-50%)" }}
                data-tick={i}
              >
                {t.label}
              </span>
            ))}
          </div>
        </div>
      </div>
      <figcaption className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted-foreground">
        {bands.map((s) => (
          <span key={s.key} className="inline-flex items-center gap-1.5">
            <span className="inline-block size-2 rounded-[2px]" style={{ background: COLOR[s.key] }} aria-hidden />
            {s.label} <span className="text-[var(--text-tertiary)]">({s.range})</span> <span className="font-mono text-foreground tabular-nums">{fmtNum(sums[s.key])}</span>
          </span>
        ))}
        <span className="ml-auto">столбик — {step} · UTC</span>
        {populated.length > 0 && (
          <details className="group/intervals mt-1 w-full border-t border-border pt-1.5">
            <summary className="flex min-h-7 items-center gap-1 text-[var(--ring)] hover:underline">
              <ChevronRight className="size-3.5 group-open/intervals:rotate-90" aria-hidden />
              Выбрать интервал · {fmtNum(populated.length)} с данными
            </summary>
            <ul className="grid max-h-60 gap-1 overflow-y-auto pt-1 @min-[38rem]/chart:grid-cols-2 @min-[60rem]/chart:grid-cols-3">
              {populated.map(({ b, time, label, href }) => (
                <li key={b.startMs}>
                  <Link prefetch={false} href={href} title={label}
                    className="flex min-h-10 flex-wrap items-center justify-between gap-2 rounded-md bg-muted/50 px-3 py-2 tabular-nums hover:bg-accent focus-visible:outline-offset-[-2px]">
                    <span className="font-mono text-[var(--ring)]">{time} UTC</span>
                    <span>{noun} {fmtNum(b.total)}</span>
                    {b.critical > 0 && <span className="text-err">критичных {fmtNum(b.critical)}</span>}
                  </Link>
                </li>
              ))}
            </ul>
          </details>
        )}
      </figcaption>
    </figure>
  );
}
