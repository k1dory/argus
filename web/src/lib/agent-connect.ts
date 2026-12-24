import "server-only";
// Состояние подключения внешнего агента для страницы «MCP»: заданы ли токены, отвечает ли
// argus-mcp, доходят ли вебхуки. Значения токенов отсюда не выходят — только «задан / не задан».
import { chQuery } from "./clickhouse";

/** Адрес argus-mcp внутри compose. Пользователь его не вводит: запрос всегда к своему сервису. */
const MCP_INTERNAL_URL = "http://mcp:8095/";

/** Запрос без токена: 401 значит, что argus-mcp работает и доступ закрыт. */
export async function mcpAlive(timeoutMs = 1000): Promise<boolean> {
  try {
    const res = await fetch(MCP_INTERNAL_URL, { method: "GET", redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(timeoutMs) });
    await res.body?.cancel();
    return res.status === 401;
  } catch {
    return false;
  }
}

export type WebhookState = { delivered: number; last: string };

/** Доставленные вебхуки за 30 дней; адрес приёмника знает только движок. */
export async function webhookState(): Promise<WebhookState> {
  const [r] = await chQuery<{ n: string | number; last_at: string }>(
    `SELECT count() AS n, toString(max(updated_at)) AS last_at FROM webhook_deliveries FINAL
     WHERE state = 'delivered' AND updated_at > now() - INTERVAL 30 DAY`);
  const delivered = Number(r?.n ?? 0);
  return { delivered, last: delivered ? String(r.last_at) : "" };
}
