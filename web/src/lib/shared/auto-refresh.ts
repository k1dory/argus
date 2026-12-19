// Решения автообновления (components/console/auto-refresh) без DOM и таймеров.

/**
 * Возврат во вкладку: обновлять сразу, только если с прошлого обновления прошёл
 * полный интервал. Иначе частое переключение вкладок перерисовывало страницу
 * (все запросы обзора к ClickHouse) на каждом возврате.
 */
export function refreshOnReturn(lastRefreshMs: number, nowMs: number, seconds: number): boolean {
  return nowMs - lastRefreshMs >= seconds * 1000;
}

/** Такт отсчёта дошёл до нуля: обновлять, если предыдущее обновление уже завершилось. */
export function refreshOnTick(left: number, active: boolean, pending: boolean): boolean {
  return active && left === 0 && !pending;
}
