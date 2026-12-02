// Политика трассировки консоли: когда включать, что не трассировать и что
// вырезать из спанов перед отправкой. Чистые функции — проверяются тестами.
//
// Включается только явно: OTEL_EXPORTER_OTLP_ENDPOINT (или ..._TRACES_ENDPOINT).
// ARGUS — открытый продукт: без настройки спаны никуда не уходят.

type Env = Record<string, string | undefined>;

export function otelEnabled(env: Env = process.env): boolean {
  if ((env.OTEL_SDK_DISABLED ?? "").toLowerCase() === "true") return false;
  if ((env.OTEL_TRACES_EXPORTER ?? "").toLowerCase() === "none") return false;
  return Boolean(env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT || env.OTEL_EXPORTER_OTLP_ENDPOINT);
}

/** Пути, которые не трассируются: статика, частые опросы и долгие соединения. */
const SKIP_PATH = /^\/(?:_next\/|favicon|icon\.svg|robots\.txt|api\/events\/tail|api\/version(?:$|\?)|healthz)/;

/** Путь запроса из атрибутов корневого спана Next (разные версии кладут по-разному). */
export function requestPath(attrs: Record<string, unknown>): string | null {
  for (const k of ["url.path", "http.target", "next.route", "http.route"]) {
    const v = attrs[k];
    if (typeof v === "string" && v.startsWith("/")) return v;
  }
  return null;
}

export function skipRequest(attrs: Record<string, unknown>): boolean {
  const p = requestPath(attrs);
  return p !== null && SKIP_PATH.test(p);
}

/* ===== Вырезание данных ===== */

/** Атрибуты с URL: из них убирается query — в запросах к ClickHouse там параметры с ПДн. */
const URL_KEYS = new Set(["http.url", "url.full", "http.target", "url.query", "next.rsc", "http.request.url"]);
/** Атрибуты, которые не уходят вовсе: SQL, заголовки, личность пользователя. */
const DROP_KEY = /^(?:db\.statement|db\.query\.text|enduser\.|http\.(?:request|response)\.header\.|url\.query$)/;
const SECRET_HINT = /token|password|passwd|secret|session|authorization|cookie/i;

/** URL без query и fragment; относительный — тоже. */
export function stripQuery(v: string): string {
  const i = v.search(/[?#]/);
  return i === -1 ? v : v.slice(0, i);
}

/** Любые URL внутри текста — без query: Next кладёт полный адрес запроса и в
 *  свои атрибуты (next.span_name), поэтому чистятся все строковые значения. */
function scrubUrls(v: string): string {
  return v.replace(/(https?:\/\/[^\s?#]+)[?#]\S*/g, "$1");
}

export function redactAttributes<T extends Record<string, unknown>>(attrs: T): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(attrs)) {
    if (DROP_KEY.test(k)) continue;
    if (URL_KEYS.has(k) && typeof v === "string") out[k] = stripQuery(v);
    else if (k === "exception.message" && typeof v === "string" && SECRET_HINT.test(v)) out[k] = "[скрыто: в тексте ошибки похоже на секрет]";
    else if (typeof v === "string") out[k] = scrubUrls(v);
    else if (Array.isArray(v)) out[k] = v.map((x) => (typeof x === "string" ? scrubUrls(x) : x));
    else out[k] = v;
  }
  return out as T;
}

/** Имя спана fetch у Next — «fetch GET http://clickhouse:8123/?query=…»: query убирается и отсюда. */
export function redactSpanName(name: string): string {
  return scrubUrls(name);
}
