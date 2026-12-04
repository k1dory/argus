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

/** Остановка (SIGTERM/SIGINT): дослать накопленный батч, но не дольше FLUSH_MS.
 *  Если кроме нас обработчиков нет — завершаемся сами, как сделал бы Node. */
const FLUSH_MS = 3000;
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.once(sig, () => {
    const alone = process.listenerCount(sig) === 0;
    void Promise.race([provider.shutdown(), new Promise((r) => setTimeout(r, FLUSH_MS).unref())])
      .catch(() => undefined)
      .finally(() => { if (alone) process.exit(sig === "SIGTERM" ? 143 : 130); });
  });
}
