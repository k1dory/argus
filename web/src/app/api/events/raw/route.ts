import { apiGuard } from "@/lib/auth";
import { journalRaw } from "@/lib/journal";
import { parseRawRef } from "@/lib/shared/journal";

// GET /api/events/raw?time=YYYY-MM-DD HH:MM:SS.mmm&received=YYYY-MM-DD HH:MM:SS&id=<UInt64>
// Сырое событие одной строки журнала: лента консоли получает строки в кратком
// виде (без raw) и догружает текст при раскрытии строки. Ключ — поля строки
// time, received и id из ленты или tail. Доступ: как у tail (сессия консоли
// или bearer, сессиям разбора закрыт).
export async function GET(req: Request): Promise<Response> {
  const guard = await apiGuard(req, "tail");
  if (guard.response) return guard.response;
  const ref = parseRawRef(new URL(req.url).searchParams);
  if (!ref) return Response.json({ error: "ожидаются time (YYYY-MM-DD HH:MM:SS[.mmm]), received (YYYY-MM-DD HH:MM:SS) и id (UInt64), UTC" }, { status: 400 });
  try {
    const raw = await journalRaw(ref);
    if (raw === null) return Response.json({ error: "событие не найдено" }, { status: 404, headers: { "Cache-Control": "private, no-store" } });
    // Событие неизменяемо: повторное раскрытие строки не идёт на сервер 5 минут. Только private —
    // данные под авторизацией, общим кэшам их хранить нельзя.
    return Response.json({ raw }, { headers: { "Cache-Control": "private, max-age=300", Vary: "Cookie, Authorization" } });
  } catch (e) {
    console.error("api/events/raw:", e instanceof Error ? e.message : e);
    return Response.json({ error: "хранилище недоступно" }, { status: 503 });
  }
}
