"use server";

import { revalidatePath } from "next/cache";
import { authorize } from "./auth";
import type { FormState } from "./actions";
import { audit } from "./argus-queries";
import { getPerson } from "./actors";
import { addIpComment, ipProfile, writeIpProfile } from "./ip-profiles";
import { parseIpComment, parseIpEdit } from "./shared/ip-profile";

// Несколько серверных модулей могут загрузить это действие в одном процессе web.
// Очередь общая для них, но не координирует разные процессы или реплики.
const processState = globalThis as typeof globalThis & { argusIpProfileWrites?: Map<string, Promise<void>> };
const profileWrites = processState.argusIpProfileWrites ??= new Map<string, Promise<void>>();

async function serializeProfile(ip: string, change: () => Promise<FormState>): Promise<FormState> {
  const previous = profileWrites.get(ip);
  const { promise, resolve } = Promise.withResolvers<void>();
  profileWrites.set(ip, promise);
  try {
    await previous;
    return await change();
  } finally {
    resolve();
    if (profileWrites.get(ip) === promise) profileWrites.delete(ip);
  }
}

async function record(user: string, action: string, ip: string, save: () => Promise<void>): Promise<FormState> {
  // Do not copy free-form profile text or comments to audit logs.
  try {
    await audit(user, action, ip, "", { strict: true });
  } catch {
    return { error: "Журнал действий недоступен. Изменения не внесены." };
  }
  try {
    await save();
  } catch {
    await audit(user, action + ".failed", ip);
    return { error: "Сохранение не подтверждено. Обновите карточку перед повтором." };
  }
  revalidatePath("/network");
  revalidatePath("/events");
  return { ok: true, error: null };
}

export async function saveIpAction(_prev: FormState, form: FormData): Promise<FormState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const parsed = parseIpEdit(form);
  if (!parsed.ok) return { error: parsed.error };
  const edit = parsed.value;
  return serializeProfile(edit.ip, async () => {
    try {
      const current = await ipProfile(edit.ip);
      if ((current?.revision ?? "") !== edit.revision) return { error: "Карточка изменилась. Обновите страницу и проверьте правки." };
      // Новый ответственный должен быть персоной паспорта. Прежний сохраняется,
      // даже если его уже удалили из справочника: правка имени не сбрасывает владельца.
      if (edit.owner && edit.owner !== current?.owner && !(await getPerson(edit.owner))) {
        return { error: "Ответственного нет в паспорте субъектов. Выберите персону из списка." };
      }
    } catch {
      return { error: "Не удалось проверить версию карточки или ответственного" };
    }
    return record(a.session.user, edit.deleted ? "ip.profile.delete" : "ip.profile.save", edit.ip, () => writeIpProfile(edit, a.session.user));
  });
}

export async function commentIpAction(_prev: FormState, form: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const parsed = parseIpComment(form);
  if (!parsed.ok) return { error: parsed.error };
  const { ip, body } = parsed.value;
  return record(a.session.user, "ip.comment", ip, () => addIpComment(ip, a.session.user, body));
}
