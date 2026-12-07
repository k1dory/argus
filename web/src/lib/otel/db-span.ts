// Спан запроса к ClickHouse: операция и таблица (имена из текста SQL — не
// данные), без самого SQL и без значений параметров. Без зарегистрированного
// провайдера (трассировка выключена) API OpenTelemetry — no-op.
import { SpanKind, SpanStatusCode, trace, type Span } from "@opentelemetry/api";

const tracer = trace.getTracer("argus-web/clickhouse");

/** Операция и главная таблица запроса: «SELECT events», «INSERT console_audit». */
export function sqlSummary(sql: string): { op: string; table: string | null } {
  // Комментарии и строковые литералы — прочь: в них могут быть данные.
  const s = sql.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, " ").replace(/'(?:[^'\\]|\\.)*'/g, "''");
  const op = (/^\s*(?:WITH\b[\s\S]*?\)\s*)?([A-Za-z]+)/.exec(s)?.[1] ?? "query").toUpperCase();
  const t = op === "INSERT" ? /\bINTO\s+([A-Za-z_][\w.]*)/i.exec(s) : /\bFROM\s+([A-Za-z_][\w.]*)/i.exec(s);
  return { op, table: t?.[1]?.replace(/^argus\./, "") ?? null };
}

export async function withDbSpan<T>(sql: string, fn: (span: Span) => Promise<T>): Promise<T> {
  const { op, table } = sqlSummary(sql);
  return tracer.startActiveSpan(`clickhouse ${op}${table ? ` ${table}` : ""}`, {
    kind: SpanKind.CLIENT,
    attributes: { "db.system.name": "clickhouse", "db.operation.name": op, ...(table ? { "db.collection.name": table } : {}) },
  }, async (span) => {
    try {
      return await fn(span);
    } catch (e) {
      // Текст ошибки ClickHouse может цитировать данные — в спан только тип и код.
      span.setStatus({ code: SpanStatusCode.ERROR, message: e instanceof Error ? e.name : "error" });
      const code = (e as { code?: unknown })?.code;
      if (typeof code === "number") span.setAttribute("db.response.status_code", String(code));
      throw e;
    } finally {
      span.end();
    }
  });
}
