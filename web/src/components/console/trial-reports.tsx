import { LANG, tr } from "@/lib/i18n";
import Link from "@/components/console/link";
import { Empty } from "@/components/console/panel";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AGENT_VERDICTS, type TrialReport } from "@/lib/shared/agent-verdict";
import { LOW_DATA_N } from "@/lib/shared/blind-metrics";
import { fmtNum } from "@/lib/shared/time";

const HUMAN: Record<string, string> = { malicious: AGENT_VERDICTS.true_positive, benign_authorized: AGENT_VERDICTS.benign_true_positive, false_positive: AGENT_VERDICTS.false_positive };
const pct = (x: number) => `${Math.round(x * 100)}${LANG === "en" ? "" : " "}%`;

/** Прогон инструкций на прошлых инцидентах: где вывод агента разошёлся с человеком. */
export function TrialReports({ reports }: { reports: TrialReport[] }) {
  if (reports.length === 0) {
    return <Empty title={tr("Инструкции ещё не проверяли")} hint={tr("Запустите argus-mcp с ARGUS_MCP_TRIAL=1 и попросите агента пройти очередь trial_queue.")} />;
  }
  return (
    <div className="space-y-4">
      <div className="c-well overflow-x-auto p-2">
        <Table>
          <TableHeader>
            <TableRow className="border-border/60">
              <TableHead className="c-label">{tr("Правило")}</TableHead>
              <TableHead className="c-label">{tr("Инструкция · агент")}</TableHead>
              <TableHead className="c-label text-right">{tr("Разобрано")}</TableHead>
              <TableHead className="c-label">{tr("Совпало с человеком")}</TableHead>
              <TableHead className="c-label">{tr("Пропущено угроз")}</TableHead>
              <TableHead className="c-label text-right">{tr("Лишних тревог")}</TableHead>
              <TableHead className="c-label text-right">{tr("Агент не решил")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {reports.map((r) => (
              <TableRow key={`${r.rule_id}|${r.instruction_version}|${r.agent}`} className="border-border/40">
                <TableCell className="min-w-[14rem] whitespace-normal text-sm">{r.rule_title || r.rule_id}<span className="block font-mono text-[12px] text-muted-foreground">{r.rule_id}</span></TableCell>
                <TableCell className="font-mono text-[12px]">{r.instruction_version}<span className="block text-muted-foreground">{r.agent}</span></TableCell>
                <TableCell className="text-right font-mono text-sm tabular-nums">{fmtNum(r.total)}</TableCell>
                <TableCell className="whitespace-nowrap text-sm">
                  {r.agreement.n === 0 ? "—" : <><span className={r.agreement.low_data ? "font-mono text-muted-foreground" : "font-mono"}>{pct(r.agreement.share ?? 0)}</span> <span className="text-[12px] text-muted-foreground">{tr("{0} из {1}", fmtNum(r.agreement.k), fmtNum(r.agreement.n))}</span></>}
                </TableCell>
                <TableCell className="whitespace-nowrap text-sm">
                  {r.threats === 0 ? <span className="text-muted-foreground">{tr("угроз не было")}</span>
                    : <span className={r.missed > 0 ? "font-medium text-[var(--status-err)]" : undefined}>{tr("{0} из {1}", fmtNum(r.missed), fmtNum(r.threats))}</span>}
                  {r.undecided_threats > 0 && <span className="block text-[12px] text-[var(--status-warn)]">{tr("не решил по угрозам: {0}", fmtNum(r.undecided_threats))}</span>}
                </TableCell>
                <TableCell className="text-right font-mono text-sm tabular-nums">{fmtNum(r.false_alarms)}</TableCell>
                <TableCell className="text-right font-mono text-sm tabular-nums">{fmtNum(r.undetermined)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {reports.filter((r) => r.mistakes.length > 0).map((r) => (
        <details key={`${r.rule_id}|${r.instruction_version}|${r.agent}`} className="group" open={r.missed > 0}>
          <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground"><span aria-hidden className="mr-1.5 inline-block transition-transform group-open:rotate-90">›</span>{tr("Где разошлись: ")}{r.rule_title || r.rule_id} · <span className="font-mono text-[12px]">{r.instruction_version} · {r.agent}</span> · {fmtNum(r.mistakes.length)}</summary>
          <ul className="mt-2 space-y-2 border-l border-[var(--border-strong)] pl-3 text-sm">
            {r.mistakes.slice(0, 50).map((m) => (
              <li key={m.incident_id} className="[overflow-wrap:anywhere]">
                <Link prefetch={false} href={`/incidents/${m.incident_id}`} className="font-mono text-[12px] text-[var(--ring)] hover:underline">{m.incident_id}</Link>
                {" "}{tr("агент: {0} · человек: {1}", AGENT_VERDICTS[m.agent as keyof typeof AGENT_VERDICTS] ?? m.agent, HUMAN[m.human] ?? m.human)}
                {m.summary && <span className="block text-muted-foreground">{m.summary}</span>}
              </li>
            ))}
          </ul>
        </details>
      ))}
      <p className="text-[12px] leading-relaxed text-muted-foreground">{tr("Пропущенная угроза — человек признал атаку, агент нет. Пока инцидентов меньше {0}, доля ненадёжна. На инцидент и версию инструкции — одна попытка, под любым именем агента.", LOW_DATA_N)}</p>
    </div>
  );
}
