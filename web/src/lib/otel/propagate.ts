// traceparent для запросов консоли к своим сервисам ARGUS (движок): движок
// продолжает трассу консоли, и действие оператора видно одной трассой.
// Без провайдера (трассировка выключена) пропагатор API — no-op: пусто.
// Только traceparent: ни tracestate (чужие идентификаторы), ни baggage к движку не уходят.
import { context, propagation } from "@opentelemetry/api";

export function traceHeaders(): Record<string, string> {
  const carrier: Record<string, string> = {};
  propagation.inject(context.active(), carrier);
  return carrier.traceparent ? { traceparent: carrier.traceparent } : {};
}
