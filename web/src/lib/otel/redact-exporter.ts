// Обёртка экспортёра спанов: перед отправкой из каждого спана вырезаются
// query-строки URL, SQL, заголовки и похожие на секреты тексты ошибок.
// Без побочных эффектов — импортируется и в тестах.
import type { ReadableSpan, SpanExporter } from "@opentelemetry/sdk-trace-base";
import { redactAttributes, redactSpanName } from "./policy";

/** Обёртка экспортёра: каждый спан уходит с вырезанными query, SQL и заголовками. */
export class RedactingExporter implements SpanExporter {
  constructor(private readonly inner: SpanExporter) {}
  export(spans: ReadableSpan[], done: Parameters<SpanExporter["export"]>[1]): void {
    this.inner.export(spans.map(redactSpan), done);
  }
  shutdown(): Promise<void> {
    return this.inner.shutdown();
  }
  forceFlush(): Promise<void> {
    return this.inner.forceFlush?.() ?? Promise.resolve();
  }
}

/** spanContext без tracestate: входящий заголовок может нести чужие идентификаторы. */
function bareContext<C extends { traceState?: unknown }>(ctx: C): C {
  return { ...ctx, traceState: undefined };
}

/** Копия спана с вырезанными данными: исходный объект не меняется (прототип — сам спан). */
export function redactSpan(s: ReadableSpan): ReadableSpan {
  const copy = Object.create(s) as ReadableSpan & Record<string, unknown>;
  const ctx = bareContext(s.spanContext());
  const def = (k: string, value: unknown) => Object.defineProperty(copy, k, { value, enumerable: true });
  def("name", redactSpanName(s.name));
  def("attributes", redactAttributes(s.attributes));
  // Текст ошибки Next дублирует в status.message — остаётся только код статуса.
  def("status", { code: s.status.code });
  def("events", s.events.map((e) => ({ ...e, attributes: e.attributes ? redactAttributes(e.attributes) : e.attributes })));
  def("links", s.links.map((l) => ({ ...l, context: bareContext(l.context), attributes: l.attributes ? redactAttributes(l.attributes) : l.attributes })));
  def("spanContext", () => ctx);
  const parent = (s as { parentSpanContext?: { traceState?: unknown } }).parentSpanContext;
  if (parent) def("parentSpanContext", bareContext(parent));
  return copy;
}
