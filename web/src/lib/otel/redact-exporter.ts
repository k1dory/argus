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

/** Копия спана с вырезанными данными: исходный объект не меняется (прототип — сам спан). */
export function redactSpan(s: ReadableSpan): ReadableSpan {
  const copy = Object.create(s) as ReadableSpan & Record<string, unknown>;
  Object.defineProperty(copy, "name", { value: redactSpanName(s.name), enumerable: true });
  Object.defineProperty(copy, "attributes", { value: redactAttributes(s.attributes), enumerable: true });
  Object.defineProperty(copy, "events", { value: s.events.map((e) => ({ ...e, attributes: e.attributes ? redactAttributes(e.attributes) : e.attributes })), enumerable: true });
  return copy;
}

