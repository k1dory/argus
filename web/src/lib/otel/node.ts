// Трассировка консоли (Node runtime): провайдер, сэмплер с исключениями и
// экспорт OTLP/HTTP protobuf с вырезанием данных. Подключается из
// src/instrumentation.ts только при otelEnabled(); адрес, заголовки и имя
// сервиса — стандартными переменными OTEL_* (OTEL_EXPORTER_OTLP_ENDPOINT,
// OTEL_EXPORTER_OTLP_HEADERS, OTEL_SERVICE_NAME).
import { SpanKind, type Attributes, type Context, type Link } from "@opentelemetry/api";
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-proto";
import { resourceFromAttributes } from "@opentelemetry/resources";
import { BatchSpanProcessor, ParentBasedSampler, SamplingDecision, type Sampler, type SamplingResult } from "@opentelemetry/sdk-trace-base";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
import { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } from "@opentelemetry/semantic-conventions";
import { skipRequest } from "./policy";
import { RedactingExporter } from "./redact-exporter";

/** Корневые запросы к статике, live-tail и health не трассируются; дочерние спаны следуют решению родителя. */
class SkipNoisySampler implements Sampler {
  shouldSample(...args: [Context, string, string, SpanKind, Attributes, Link[]]): SamplingResult {
    const attributes = args[4];
    return { decision: skipRequest(attributes) ? SamplingDecision.NOT_RECORD : SamplingDecision.RECORD_AND_SAMPLED };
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
  sampler: new ParentBasedSampler({ root: new SkipNoisySampler() }),
  spanProcessors: [new BatchSpanProcessor(new RedactingExporter(new OTLPTraceExporter()))],
});
provider.register();
