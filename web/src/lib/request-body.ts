import "server-only";

/** Тело запроса не больше max байт; null — больше. Чтение прекращается на первом куске
 *  сверх предела: Content-Length может отсутствовать или врать. */
export async function readBodyLimited(req: Request, max: number): Promise<string | null> {
  if (Number(req.headers.get("content-length") ?? 0) > max) return null;
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return new TextDecoder().decode(Buffer.concat(chunks));
    size += value.byteLength;
    if (size > max) {
      // Не ждём: отмена зависит от клиента, а ответ — нет.
      void reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
}
