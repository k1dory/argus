import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { INCIDENT_STATUSES } from "@/lib/shared/incidents";
import { incidentLevelLabel } from "@/lib/shared/labels";
import { incidentLevelTone } from "@/lib/shared/severity";
import { STATUS_TONE, TONE_CLASS, TONE_OUTLINE_CLASS, TONE_SOLID_CLASS, toneFor } from "./tone";

/**
 * Уровень инцидента: критический — заливкой (главный сигнал строки), высокий,
 * средний и низкий — контуром своего тона. Подпись — человеческое слово, шрифт
 * sans. С status конечный статус (закрыт, ложное) гасит тревогу уровня:
 * бейдж нейтральный, слово уровня остаётся.
 */
export function LevelBadge({ level, status, className }: { level: string; status?: string; className?: string }) {
  const tone = incidentLevelTone(level, status);
  const cls = tone === "err" ? TONE_SOLID_CLASS.err : TONE_CLASS[tone];
  return <Badge variant="outline" data-tone={tone} className={cn("font-sans", cls, className)}>{incidentLevelLabel(level)}</Badge>;
}

/** Статус инцидента: только контур — не путается с уровнем рядом в строке. */
export function StatusBadge({ status, className }: { status: string; className?: string }) {
  const label = INCIDENT_STATUSES[status as keyof typeof INCIDENT_STATUSES] ?? status;
  const tone = toneFor(STATUS_TONE, status);
  return <Badge variant="outline" data-tone={tone} className={cn("font-sans", TONE_OUTLINE_CLASS[tone], className)}>{label}</Badge>;
}
