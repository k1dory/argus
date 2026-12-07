// traceparent для запросов консоли к своим сервисам ARGUS (движок): движок
// продолжает трассу консоли, и действие оператора видно одной трассой.
// Без провайдера (трассировка выключена) пропагатор API — no-op: пусто.
// Только traceparent/tracestate: baggage к движку не уходит.
import { context, propagation } from "@opentelemetry/api";

export function traceHeaders(): Record<string, string> {
  const carrier: Record<string, string> = {};
  propagation.inject(context.active(), carrier);
  const out: Record<string, string> = {};
  for (const k of ["traceparent", "tracestate"]) if (carrier[k]) out[k] = carrier[k];
  return out;
}
