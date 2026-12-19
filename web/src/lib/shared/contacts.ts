// Адрес сотрудника для личных уведомлений движка. Проверка строже, чем
// net/mail в движке: что прошло здесь, движок тоже примет.
export const EMAIL_MAX = 254;
const LOCAL = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
const DOMAIN = new RegExp(`^${LABEL}(?:\\.${LABEL})+$`);

/** Нормализованный адрес; "" — снять адрес; null — некорректный ввод. */
export function parseContactEmail(raw: string): string | null {
  const email = raw.trim();
  if (email === "") return "";
  if (email.length > EMAIL_MAX) return null;
  const at = email.lastIndexOf("@");
  if (at <= 0 || at !== email.indexOf("@")) return null;
  const local = email.slice(0, at), domain = email.slice(at + 1);
  if (local.length > 64 || !LOCAL.test(local) || !DOMAIN.test(domain)) return null;
  return email;
}
