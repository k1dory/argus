// Хук Next.js: вызывается один раз при старте сервера. Трассировка — только
// в Node runtime и только если задан адрес OTLP (см. lib/otel/policy.ts).
import { otelEnabled } from "./lib/otel/policy";

export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME !== "nodejs" || !otelEnabled()) return;
  await import("./lib/otel/node");
  console.log(`INFO: трассировка включена → ${collectorHost(process.env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT || process.env.OTEL_EXPORTER_OTLP_ENDPOINT || "")}`);
}

/** Только схема, хост и порт: учётка и токены из адреса в журнал не попадают. */
function collectorHost(endpoint: string): string {
  try {
    const u = new URL(endpoint);
    return `${u.protocol}//${u.host}`;
  } catch {
    return "адрес задан";
  }
}
