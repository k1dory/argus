"use server";

import { revalidatePath } from "next/cache";
import { authorize, createUser, deleteUser, listUsers, resetUserPassword, type Role } from "./auth";
import type { FormState } from "./actions";
import { audit, setUserEmail } from "./argus-queries";
import { parseContactEmail } from "./shared/contacts";

export type CreateUserState = FormState & { password?: string; name?: string };

export async function createUserAction(_prev: CreateUserState, formData: FormData): Promise<CreateUserState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const name = String(formData.get("name") ?? "").trim().toLowerCase();
  const role = String(formData.get("role") ?? "viewer") as Role;
  const res = await createUser(name, role);
  if ("error" in res) return { error: res.error };
  await audit(a.session.user, "user.create", name, role);
  revalidatePath("/settings");
  // Пароль показывается один раз — как у installation assistant Wazuh.
  return { error: null, ok: true, password: res.password, name };
}

/** Удаление: не себя и не последнего администратора — проверяет deleteUser. */
export async function deleteUserAction(formData: FormData): Promise<FormState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const name = String(formData.get("name") ?? "");
  const err = await deleteUser(name, a.session.user);
  if (err) return { error: err };
  await audit(a.session.user, "user.delete", name);
  // Адрес удалённого сотрудника больше не нужен: личные письма ему не уходят.
  try {
    await setUserEmail(name, "", a.session.user);
  } catch (err) {
    console.error("user.delete: адрес не снят:", err instanceof Error ? err.message : err);
  }
  revalidatePath("/settings");
  return { error: null, ok: true };
}

/** Адрес для личных уведомлений по инцидентам, где сотрудник ответственный.
 *  Правит администратор; пустое значение снимает адрес. Сам адрес в журнал
 *  действий не пишется: журнал читают панели дашбордов. */
export async function setUserEmailAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const name = String(formData.get("name") ?? "");
  const email = parseContactEmail(String(formData.get("email") ?? ""));
  if (email === null) return { error: "Некорректный адрес почты" };
  const users = await listUsers();
  if (!users.some((u) => u.name === name)) return { error: "Пользователь не найден" };
  try {
    await setUserEmail(name, email, a.session.user);
  } catch (err) {
    console.error("user.email:", err instanceof Error ? err.message : err);
    return { error: "хранилище недоступно — повторите позже" };
  }
  await audit(a.session.user, "user.email", name, email ? "адрес для уведомлений задан" : "адрес для уведомлений снят");
  revalidatePath("/settings");
  return { error: null, ok: true };
}

/** Сброс пароля другому пользователю: новый пароль показывается один раз,
 *  его сессии отзываются (tokenVersion). */
export async function resetUserPasswordAction(_prev: CreateUserState, formData: FormData): Promise<CreateUserState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const name = String(formData.get("name") ?? "");
  const res = await resetUserPassword(name, a.session.user);
  if ("error" in res) return { error: res.error };
  await audit(a.session.user, "user.password.reset", name);
  revalidatePath("/settings");
  return { error: null, ok: true, password: res.password, name };
}
