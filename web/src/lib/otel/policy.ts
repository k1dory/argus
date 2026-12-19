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

/** Маршруты консоли (app/**: page.tsx и route.ts, без групп «(…)»). Тест сверяет
 *  список с деревом app/ — новый маршрут без записи здесь не пройдёт CI. */
export const ROUTES = [
  "/", "/actors", "/actors/[id]", "/actors/by-alias", "/actors/lookup",
  "/api/auth/oidc/callback", "/api/auth/oidc/login", "/api/events/raw", "/api/events/tail",
  "/api/incidents", "/api/incidents/[id]", "/api/incidents/[id]/markdown", "/api/incidents/agreement", "/api/incidents/labels",
  "/api/search", "/api/sources", "/api/triage/context", "/api/triage/schema", "/api/triage/sessions", "/api/triage/verdicts",
  "/api/v1/actors", "/api/v1/actors/[id]", "/api/v1/actors/[id]/report", "/api/v1/identities", "/api/v1/identities/[person]/aliases",
  "/api/v1/log", "/api/version",
  "/dashboards", "/dashboards/[id]", "/dashboards/[id]/edit", "/events", "/incidents", "/incidents/[id]", "/login", "/network",
  "/rules", "/rules/agreement", "/search", "/settings", "/sources",
  "/wazuh/agents", "/wazuh/alerts", "/wazuh/manage", "/wazuh/manage/groups", "/wazuh/manage/groups/[group]",
  "/wazuh/manage/rules", "/wazuh/manage/rules/[file]", "/wazuh/mitre", "/wazuh/policies", "/wazuh/vulnerabilities",
] as const;
const ROUTE_SET = new Set<string>(ROUTES);
const ROUTE_PARTS = ROUTES.map((r) => r.split("/"));
const isParam = (seg: string) => seg.startsWith("[") && seg.endsWith("]");

/** Шаблон маршрута для пути: сначала полное совпадение статических сегментов,
 *  иначе — шаблон с параметрами на месте несовпавших («/actors/settings» → «/actors/[id]»). */
export function matchRoute(path: string): string | null {
  const segs = stripQuery(path).split("/");
  let best: string | null = null;
  let bestStatic = -1;
  for (const parts of ROUTE_PARTS) {
    if (parts.length !== segs.length) continue;
    let ok = true;
    let statics = 0;
    for (let i = 0; i < parts.length && ok; i++) {
      if (isParam(parts[i])) continue;
      if (parts[i] === segs[i]) statics++;
      else ok = false;
    }
    if (ok && statics > bestStatic) { best = parts.join("/"); bestStatic = statics; }
  }
  return best;
}

/** Путь без значений: известный маршрут — его шаблон; неизвестный путь — только
 *  первый сегмент, если он сам маршрут консоли, остальное «:id». Query — прочь. */
export function maskPath(path: string): string {
  const p = stripQuery(path);
  if (!p.startsWith("/")) return p === "" ? "" : ":id";
  const route = matchRoute(p);
  if (route) return route;
  const segs = p.split("/");
  return segs.map((seg, i) => (i === 0 || seg === "" ? seg : i === 1 && ROUTE_SET.has("/" + seg) ? seg : ":id")).join("/");
}

/** Значение — заведомый шаблон маршрута консоли (а не путь, похожий на него). */
export function isRouteTemplate(v: string): boolean {
  return ROUTE_SET.has(v);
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
  // До пробела целиком: апостроф и кавычки допустимы в пути и не должны обрывать очистку.
  return v.replace(/[a-z][a-z0-9+.-]*:\/\/\S+/gi, (u) => maskUrl(u));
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
  return scrubUrls(name).replace(/(^|\s)(\/\S*)/g, (m, pre: string, path: string) => pre + (isRouteTemplate(path) ? path : maskPath(path)));
}
