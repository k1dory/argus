// Журналы «Настроек» человеческим языком: подписи действий и заголовки
// строк реагирования (отказ — выделен, HTTP-глагол исполнителя не показывается).
import { test } from "node:test";
import assert from "node:assert/strict";
import { auditActionLabel, parseSettingsTab, responseView } from "../src/lib/shared/settings-view";

const row = (o: Partial<Parameters<typeof responseView>[0]>) => ({ ip: "203.0.113.7", mode: "ips", executor: "ngfw.edge", dry_run: 0, ok: 1, detail: "POST", ...o });

test("журнал реагирования: блок, отказ, разблокировка, симуляция, ожидание движка", () => {
  assert.deepEqual([responseView(row({})).title, responseView(row({})).note, responseView(row({})).flagged], ["Заблокирован 203.0.113.7 на ngfw.edge", "", false]);
  const fail = responseView(row({ ok: 0, detail: "timeout" }));
  assert.equal(fail.title, "Не удалось заблокировать 203.0.113.7 на ngfw.edge");
  assert.equal(fail.flagged, true);
  assert.equal(fail.note, "timeout");
  assert.equal(responseView(row({ executor: "ngfw.edge.unblock", detail: "разблокирован 203.0.113.7" })).title, "Разблокирован 203.0.113.7 на ngfw.edge");
  assert.match(responseView(row({ dry_run: 1 })).title, /^Симуляция: заблокировал бы/);
  const wait = responseView(row({ executor: "argus", ok: 0, detail: "ожидание: доверенных событий 0 из 1" }));
  assert.equal(wait.title, "Блокировка 203.0.113.7 отложена");
  assert.equal(wait.flagged, false, "ожидание — не отказ");
  assert.equal(responseView(row({ executor: "argus", ok: 0, detail: "все исполнители отказали — повтор №1" })).flagged, true);
});

test("журнал действий: подписи по-русски, неудачи помечены, неизвестное — как есть", () => {
  assert.deepEqual(auditActionLabel("actor.view"), { label: "открыл карточку субъекта", failed: false });
  assert.deepEqual(auditActionLabel("triage.verdict.failed"), { label: "не удалось: вердикт агента", failed: true });
  assert.equal(auditActionLabel("session.login.failed").failed, true);
  assert.equal(auditActionLabel("x.custom").label, "x.custom");
});

test("вкладки настроек: неизвестная — «Учётная запись»", () => {
  assert.equal(parseSettingsTab("respond"), "respond");
  assert.equal(parseSettingsTab("../x"), "account");
  assert.equal(parseSettingsTab(undefined), "account");
});

test("реагирование: стадии в журнале действий и направление снятия в ленте", () => {
  // Запрос и итог пишутся под одним action: подпись не утверждает, что операция выполнена.
  assert.deepEqual(auditActionLabel("respond.unblock_ip", "запрос · ложное"), { label: "запрос: снятие блокировки адреса", failed: false });
  assert.equal(auditActionLabel("respond.unblock_ip", "движок недоступен").label, "итог: снятие блокировки адреса");
  assert.equal(auditActionLabel("respond.block_ip", "INC-1 · ok").label, "итог: блокировка адреса");
  // Снятие, которое движок не смог выполнить (manual_unblock от argus), — не «блокировка».
  const unb = responseView(row({ mode: "manual_unblock", executor: "argus", ok: 0, detail: "нет исполнителей" }));
  assert.equal(unb.title, "Не удалось снять блокировку 203.0.113.7");
  assert.equal(responseView(row({ mode: "manual_unblock", executor: "ngfw.edge", ok: 1, detail: "DELETE" })).title, "Разблокирован 203.0.113.7 на ngfw.edge");
  assert.equal(responseView(row({ mode: "manual", executor: "argus", detail: "решение оператора: адрес исключён из автоблокировки до 2026-11-28 10:00:00" })).title, "203.0.113.7 исключён из автоблокировки");
  assert.equal(responseView(row({ mode: "manual", executor: "argus", detail: "решение оператора: исключение адреса из автоблокировки отозвано" })).title, "Исключение 203.0.113.7 из автоблокировки отозвано");
});

test("журнал действий: отказы Wazuh по подробностям «ошибка: …», мьют — по направлению", () => {
  assert.deepEqual(auditActionLabel("wazuh.agent.restart", "ошибка: ECONNREFUSED"), { label: "не удалось: перезапустил агента Wazuh", failed: true });
  assert.equal(auditActionLabel("wazuh.agent.group.add", "web · ошибка: 404").failed, true);
  assert.equal(auditActionLabel("wazuh.group.conf", "ошибка: bad xml · sha256:abcd").failed, true);
  assert.equal(auditActionLabel("wazuh.rules.save", "sha256:abcd").failed, false);
  assert.equal(auditActionLabel("wazuh.rules.validate", "ошибка: line 3").label, "проверил правила Wazuh: есть ошибки");
  assert.equal(auditActionLabel("rule.mute", "unmuted").label, "вернул правило Wazuh в витрины");
});
