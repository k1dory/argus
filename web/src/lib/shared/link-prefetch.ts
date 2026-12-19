// Предзагрузка ссылок консоли. Все страницы консоли динамические (force-dynamic,
// loading.tsx на (console)): каждая <Link> в зоне видимости делает запрос RSC
// к серверу, а router.refresh (автообновление обзора и дашбордов) сбрасывает
// клиентский кэш — и все видимые ссылки предзагружаются заново. На обзоре это
// давало ~100 запросов в минуту с одной открытой вкладки. Поэтому по умолчанию
// ссылка предзагружается только по намерению: наведение, фокус, касание.
type Prefetch = boolean | "auto" | null | undefined;

/**
 * Значение prefetch для next/link. Явные true/false со страницы — как есть;
 * без явного значения — false до намерения пользователя и null (поведение
 * Next по умолчанию) после него.
 */
export function intentPrefetch(explicit: Prefetch, intent: boolean): boolean | null {
  if (explicit === true || explicit === false) return explicit;
  return intent ? null : false;
}
