// Трассировка консоли (Node runtime): провайдер, сэмплер с исключениями и
// экспорт OTLP/HTTP protobuf с вырезанием данных. Подключается из
// src/instrumentation.ts только при otelEnabled(); адрес, заголовки и имя
// сервиса — стандартными переменными OTEL_* (OTEL_EXPORTER_OTLP_ENDPOINT,
// OTEL_EXPORTER_OTLP_HEADERS, OTEL_SERVICE_NAME).
import { SpanKind, type Attributes, type Context, type Link } from "@opentelemetry/api";
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";
import { resourceFromAttributes } from "@opentelemetry/resources";
import { AlwaysOnSampler, BatchSpanProcessor, ParentBasedSampler, SamplingDecision, type Sampler, type SamplingResult } from "@opentelemetry/sdk-trace-base";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
import { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } from "@opentelemetry/semantic-conventions";
import { skipRequest } from "./policy";
import { RedactingExporter } from "./redact-exporter";

/** Статика, live-tail и health не трассируются — даже если запрос пришёл с
 *  sampled traceparent (иначе ParentBased решил бы за нас). Прочее — как родитель. */
class SkipNoisySampler implements Sampler {
  private readonly inner = new ParentBasedSampler({ root: new AlwaysOnSampler() });
  shouldSample(...args: [Context, string, string, SpanKind, Attributes, Link[]]): SamplingResult {
    if (skipRequest(args[4])) return { decision: SamplingDecision.NOT_RECORD };
    return this.inner.shouldSample(...args);
  }
  toString(): string {
    return "ArgusSkipNoisy";
  }
}

const provider = new NodeTracerProvider({
  resource: resourceFromAttributes({
    [ATTR_SERVICE_NAME]: process.env.OTEL_SERVICE_NAME || "argus-web",
    [ATTR_SERVICE_VERSION]: process.env.APP_VERSION || "dev",
  }),
  sampler: new SkipNoisySampler(),
  spanProcessors: [new BatchSpanProcessor(new RedactingExporter(new OTLPTraceExporter()))],
});
provider.register();

/** Остановка (SIGTERM/SIGINT). Next ставит свой обработчик: дожидается
 *  завершения запросов и зовёт process.exit. Провайдер до этого не гасим —
 *  спаны, заканчивающиеся при дренаже, ещё принимаются; перехватываем сам
 *  выход: сначала досылка батча (не дольше FLUSH_MS), потом настоящий exit.
 *  Если кроме нас обработчиков нет — выходим сами, как сделал бы Node. */
const FLUSH_MS = 3000;
const realExit = process.exit.bind(process);
let exiting = false;
/** Код выхода по правилам Node: число или числовая строка, иначе process.exitCode, иначе 0. */
function exitCodeOf(code: unknown): number {
  if (typeof code === "number" && Number.isInteger(code)) return code;
  if (typeof code === "string" && /^-?\d+$/.test(code.trim())) return Number(code);
  const ec = process.exitCode;
  if (typeof ec === "number") return ec;
  if (typeof ec === "string" && /^-?\d+$/.test(ec.trim())) return Number(ec);
  return 0;
}
/** shutdown (а не forceFlush): ждёт и отправки, уже ушедшие в транспорт. */
function flushThenExit(code: number): void {
  if (exiting) return;
  exiting = true;
  void Promise.race([provider.shutdown(), new Promise((r) => setTimeout(r, FLUSH_MS))])
    .catch(() => undefined)
    .finally(() => realExit(code));
}
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.once(sig, () => {
    process.exit = ((code?: number | string | null) => flushThenExit(exitCodeOf(code))) as typeof process.exit;
    if (process.listenerCount(sig) === 0) flushThenExit(sig === "SIGTERM" ? 143 : 130);
  });
}
