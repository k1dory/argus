// Хук Next.js: вызывается один раз при старте сервера. Трассировка — только
// в Node runtime и только если задан адрес OTLP (см. lib/otel/policy.ts).
import { otelEnabled } from "./lib/otel/policy";

export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME !== "nodejs" || !otelEnabled()) return;
  await import("./lib/otel/node");
  console.log(`INFO: трассировка включена → ${process.env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT || process.env.OTEL_EXPORTER_OTLP_ENDPOINT}`);
}
