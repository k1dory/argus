import { tr } from "@/lib/i18n";
import { Ago } from "@/components/console/ago";
import { Led, Panel } from "@/components/console/panel";
import { TONE_COLOR } from "@/components/console/tone";
import { AGENT_VERDICTS } from "@/lib/shared/agent-verdict";
import type { Instruction, StoredVerdict } from "@/lib/agent-triage";

const label = (v: string) => (Object.hasOwn(AGENT_VERDICTS, v) ? AGENT_VERDICTS[v as keyof typeof AGENT_VERDICTS] : v);
const tone = (v: string) => (v === "true_positive" ? TONE_COLOR.err : v === "undetermined" ? TONE_COLOR.warn : TONE_COLOR.ok);
const confidence = (c: number) => (c >= 0.8 ? tr("уверенность высокая") : c >= 0.5 ? tr("уверенность средняя") : tr("уверенность низкая"));

/** Вывод внешнего агента и инструкция, по которой он (или человек) разбирает инцидент. */
export function AgentVerdictPanel({ verdicts, instruction, problem = "", now }: { verdicts: StoredVerdict[]; instruction: Instruction | null; problem?: string; now: Date }) {
  const [last, ...earlier] = verdicts;
  if (!last && !instruction && !problem) return null;
  return (
    <Panel label={last ? tr("Вывод агента") : tr("Инструкция к разбору")} meta={last ? tr("подсказка — решение за человеком") : tr("из правила")}>
      {last && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
            <span className="inline-flex items-center gap-2 font-semibold"><Led color={tone(last.verdict)} />{label(last.verdict)}</span>
            <span className="text-muted-foreground">{confidence(last.confidence)}</span>
            <span className="text-muted-foreground"><span className="font-mono text-[12px]">{last.agent}</span> · <Ago ts={last.created_at} now={now} /></span>
          </div>
          {last.summary && <p className="whitespace-pre-wrap text-[15px] [overflow-wrap:anywhere]">{last.summary}</p>}
          {last.checks.length > 0 && (
            <ol className="space-y-2 text-sm">
              {last.checks.map((c, i) => (
                <li key={i} className="grid grid-cols-[1.5rem_minmax(0,1fr)] [overflow-wrap:anywhere]">
                  <span className="font-mono text-[12px] leading-5 text-[var(--text-tertiary)]">{i + 1}</span>
                  <span><span className="block text-muted-foreground">{c.check}</span><span className="block whitespace-pre-wrap">{c.finding}</span></span>
                </li>
              ))}
            </ol>
          )}
          {last.missing.length > 0 && (
            <div className="text-sm">
              <div className="c-label mb-1">{tr("Чего не хватило")}</div>
              <ul className="list-disc space-y-1 pl-5 [overflow-wrap:anywhere]">{last.missing.map((m, i) => <li key={i}>{m}</li>)}</ul>
            </div>
          )}
          {instruction && last.instruction_version !== instruction.version && (
            <p className="text-[13px] text-[var(--status-warn)]">{tr("Инструкция правила с тех пор изменилась.")}</p>
          )}
          {earlier.length > 0 && (
            <ul className="space-y-1 border-t border-border pt-3 text-[13px] text-muted-foreground">
              {earlier.map((v) => <li key={v.id}>{tr("Раньше: ")}{label(v.verdict)} · <span className="font-mono text-[12px]">{v.agent}</span> · <Ago ts={v.created_at} now={now} /></li>)}
            </ul>
          )}
        </div>
      )}
      {!instruction && problem && (
        <p className={`text-[13px] text-[var(--status-warn)] [overflow-wrap:anywhere]${last ? " mt-4 border-t border-border pt-3" : ""}`}>{tr("Инструкция правила не применена: {0}", problem)}</p>
      )}
      {instruction && (
        <details className={last ? "group mt-4 border-t border-border pt-3" : "group"} open={!last}>
          <summary className="cursor-pointer text-[13px] text-muted-foreground hover:text-foreground"><span aria-hidden className="mr-1.5 inline-block transition-transform group-open:rotate-90">›</span>{tr("Как разбирать это правило")}</summary>
          <p className="mt-2 whitespace-pre-wrap text-sm [overflow-wrap:anywhere]">{instruction.text}</p>
        </details>
      )}
    </Panel>
  );
}
