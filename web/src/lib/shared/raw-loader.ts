// Догрузка сырого события строки журнала (лента получает строки без raw).
// Один запрос на строку: параллельные и повторные раскрытия берут тот же промис;
// неудачный запрос из памяти убирается — следующее раскрытие спросит снова.
import { rawUrl, type RawRef } from "./journal";

const loaded = new Map<string, Promise<string>>();
/** Сколько строк помнить: лента держит до 500, раскрывают единицы. */
const KEEP = 200;

export async function loadRaw(ref: RawRef, fetchFn: typeof fetch = fetch, memo: Map<string, Promise<string>> = loaded): Promise<string> {
  const key = rawUrl(ref);
  const hit = memo.get(key);
  if (hit) return hit;
  const p = (async () => {
    const res = await fetchFn(key);
    const body = (await res.json().catch(() => ({}))) as { raw?: unknown; error?: unknown };
    if (!res.ok || typeof body.raw !== "string") throw new Error(typeof body.error === "string" ? body.error : `HTTP ${res.status}`);
    return body.raw;
  })();
  memo.set(key, p);
  if (memo.size > KEEP) memo.delete(memo.keys().next().value as string);
  p.catch(() => memo.delete(key));
  return p;
}
