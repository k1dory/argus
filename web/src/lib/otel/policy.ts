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

/* ===== Пути ===== */

/** Статические сегменты маршрутов консоли (app/**): всё прочее в пути — значение
 *  (person_id, ID инцидента, имя группы) и заменяется на «:id». Проверяется тестом
 *  по дереву app/, чтобы новый маршрут не утёк значениями. */
export const STATIC_SEGMENTS = new Set([
  "actors", "lookup", "by-alias", "incidents", "events", "search", "dashboards", "edit", "sources", "rules", "agreement",
  "settings", "wazuh", "agents", "alerts", "manage", "groups", "mitre", "policies", "vulnerabilities", "login",
  "api", "v1", "auth", "oidc", "callback", "triage", "verdicts", "context", "schema", "sessions", "version", "tail",
  "labels", "identities", "log", "report", "workflow", "analyze", "status", "comment", "export", "stats",
  "aliases", "markdown",
]);

/** Путь без значений: «/actors/i.petrov» → «/actors/:id». Query и fragment — прочь. */
export function maskPath(path: string): string {
  const p = stripQuery(path);
  return p.split("/").map((seg, i) => (i === 0 || seg === "" || STATIC_SEGMENTS.has(seg.toLowerCase()) ? seg : ":id")).join("/");
}

/** Шаблон маршрута Next («/actors/[id]») — если он есть в спане, путь заменяется на него. */
function routeOf(attrs: Record<string, unknown>): string | null {
  for (const k of ["http.route", "next.route"]) {
    const v = attrs[k];
    // NEXT_OTEL_VERBOSE: Next кладёт в next.route исходный pathname — это не шаблон.
    if (typeof v === "string" && isRouteTemplate(v)) return v;
  }
  return null;
}

const PATH_KEYS = new Set(["http.target", "url.path"]);
const ROUTE_KEYS = new Set(["http.route", "next.route"]);

/** Атрибуты с URL: из них убирается query — в запросах к ClickHouse там параметры с ПДн. */
const URL_KEYS = new Set(["http.url", "url.full", "http.target", "url.query", "next.rsc", "http.request.url"]);
/** Атрибуты, которые не уходят вовсе: SQL, заголовки, личность пользователя. */
const DROP_KEY = /^(?:db\.statement|db\.query\.text|enduser\.|http\.(?:request|response)\.header\.|url\.query$|exception\.(?:message|stacktrace|escaped)$)/;

/** URL без query и fragment; относительный — тоже. */
export function stripQuery(v: string): string {
  const i = v.search(/[?#]/);
  return i === -1 ? v : v.slice(0, i);
}

/** Любые URL внутри текста — без query: Next кладёт полный адрес запроса и в
 *  свои атрибуты (next.span_name), поэтому чистятся все строковые значения. */
function scrubUrls(v: string): string {
  return v.replace(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, (u) => maskUrl(u));
}

/** Шаблон маршрута Next: есть «[сегмент]» или все сегменты статические. */
export function isRouteTemplate(v: string): boolean {
  if (!v.startsWith("/")) return false;
  return stripQuery(v).split("/").every((seg) => seg === "" || /^\[{1,2}\.{0,3}[\w-]+\]{1,2}$/.test(seg) || STATIC_SEGMENTS.has(seg.toLowerCase()));
}

export function redactAttributes<T extends Record<string, unknown>>(attrs: T): T {
  const out: Record<string, unknown> = {};
  const route = routeOf(attrs);
  for (const [k, v] of Object.entries(attrs)) {
    if (DROP_KEY.test(k)) continue;
    // Текст ошибки не уходит вовсе (email, SQL, секреты): тип ошибки — в exception.type / error.type.
    if (PATH_KEYS.has(k) && typeof v === "string") out[k] = route ?? maskPath(v);
    else if (ROUTE_KEYS.has(k) && typeof v === "string") out[k] = isRouteTemplate(v) ? v : maskPath(v);
    else if (URL_KEYS.has(k) && typeof v === "string") out[k] = maskUrl(v);
    else if (typeof v === "string") out[k] = scrubUrls(v);
    else if (Array.isArray(v)) out[k] = v.map((x) => (typeof x === "string" ? scrubUrls(x) : x));
    else out[k] = v;
  }
  return out as T;
}

/** URL: без query и с путём без значений («http://h/actors/:id»). */
export function maskUrl(v: string): string {
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)(.*)$/i.exec(v);
  if (!m) return maskPath(v);
  const origin = m[1].replace(/\/\/[^/@]*@/, "//");
  return origin + maskPath(m[2] || "");
}

/** Имя спана fetch у Next — «fetch GET http://clickhouse:8123/?query=…»: query убирается и отсюда. */
/** Имя спана: URL — без query и значений в пути; «GET /actors/i.petrov» → «GET /actors/:id»
 *  (шаблоны вида «/actors/[id]» не трогаются). */
export function redactSpanName(name: string): string {
  return scrubUrls(name).replace(/(^|\s)(\/[^\s]*)/g, (m, pre: string, path: string) => pre + (isRouteTemplate(path) ? path : maskPath(path)));
}
