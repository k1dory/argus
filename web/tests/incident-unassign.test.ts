/* eslint-disable @typescript-eslint/no-require-imports -- моки кладутся в кэш CJS до загрузки модулей, статический import не подходит */
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { formData, installNextMocks, loadAuth } from "./_next-mock";
import { parseContactEmail } from "../src/lib/shared/contacts";
import { changeVerb } from "../src/lib/shared/incident-view";

const mocks = installNextMocks();
const auth = loadAuth();
const incidents = require("../src/lib/incident-actions") as typeof import("../src/lib/incident-actions");
const users = require("../src/lib/user-actions") as typeof import("../src/lib/user-actions");

async function login(user: string): Promise<void> {
  const role = (await auth.listUsers()).find((u) => u.name === user)!.role;
  await auth.createSession(user, role);
}

before(async () => {
  await auth.getAuthState();
  const pwd = fs.readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", pwd, "AdminPassw0rd."), null);
  for (const [name, role] of [["viewer1", "viewer"], ["analyst1", "analyst"], ["analyst2", "analyst"]] as const) {
    assert.ok("password" in await auth.createUser(name, role));
  }
  console.error = () => undefined;
});

const writes: unknown[] = [];
beforeEach(() => {
  writes.length = 0;
  mocks.audit.length = 0;
  mocks.queries.incidentGet = async () => ({ incident_id: "INC-9", rule_id: "r1", owner: "analyst1", status: "in_progress", tags: [] });
  mocks.queries.incidentTransition = async (input) => void writes.push(input);
});

test("снятие ответственного: администратор — с любого, аналитик — только с себя, наблюдатель — нет", async () => {
  await login("viewer1");
  assert.match((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9" }))).error ?? "", /Недостаточно прав/);
  await login("analyst2");
  assert.match((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9" }))).error ?? "", /администратор или сам ответственный/);
  assert.equal(writes.length, 0, "чужой аналитик до движка не доходит");

  await login("analyst1");
  assert.equal((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9", reason: "в отпуске" }))).error, null);
  assert.deepEqual(writes.at(-1), { id: "INC-9", kind: "unassign", actor: "analyst1", role: "analyst", reason: "в отпуске" });
  assert.match(mocks.audit.at(-1)?.detail ?? "", /analyst1 → без ответственного \(отказ\) · в отпуске/);

  await login("admin");
  assert.equal((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9" }))).error, null);
  assert.deepEqual(writes.at(-1), { id: "INC-9", kind: "unassign", actor: "admin", role: "admin" });
  assert.deepEqual(mocks.audit.at(-1), { user: "admin", action: "incident.unassign", target: "INC-9", detail: "analyst1 → без ответственного" });
});

test("снятие: завершённый, без ответственного и некорректный номер отклоняются до движка", async () => {
  await login("admin");
  assert.match((await incidents.unassignIncidentAction(formData({ incident_id: "x" }))).error ?? "", /Некорректный/);
  mocks.queries.incidentGet = async () => ({ incident_id: "INC-9", owner: "analyst1", status: "closed" });
  assert.match((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9" }))).error ?? "", /завершён/);
  mocks.queries.incidentGet = async () => ({ incident_id: "INC-9", owner: "", status: "new" });
  assert.match((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9" }))).error ?? "", /нет ответственного/);
  assert.match((await incidents.unassignIncidentAction(formData({ incident_id: "INC-9", reason: "я".repeat(2001) }))).error ?? "", /2000/);
  assert.equal(writes.length, 0);
});

test("групповое снятие — только администратору, без ответственного пропускаются", async () => {
  const group = [
    { incident_id: "INC-1", owner: "analyst1", status: "in_progress" },
    { incident_id: "INC-2", owner: "", status: "new" },
    { incident_id: "INC-3", owner: "analyst2", status: "waiting_owner" },
  ];
  mocks.queries.scanGroupIncidents = async () => group;
  const fd = () => formData({ op: "unassign", subnet: "203.0.113.0/24", confirm: "yes", ids: "INC-1,INC-2,INC-3" });
  await login("analyst1");
  assert.match((await incidents.scanGroupAction({ error: null }, fd())).error ?? "", /Недостаточно прав/);
  await login("admin");
  const res = await incidents.scanGroupAction({ error: null }, fd());
  assert.equal(res.error, null);
  assert.match(res.message ?? "", /выполнено 2, пропущено 1 \(без ответственного\)/);
  assert.deepEqual(writes, [
    { id: "INC-1", kind: "unassign", actor: "admin", role: "admin" },
    { id: "INC-3", kind: "unassign", actor: "admin", role: "admin" },
  ]);
});

test("почта сотрудника: правит только администратор, адрес не попадает в журнал действий", async () => {
  const saved: unknown[][] = [];
  mocks.queries.setUserEmail = async (...args) => void saved.push(args);
  await login("analyst1");
  assert.match((await users.setUserEmailAction({ error: null }, formData({ name: "analyst1", email: "a@example.org" }))).error ?? "", /Недостаточно прав/);
  await login("admin");
  assert.match((await users.setUserEmailAction({ error: null }, formData({ name: "analyst1", email: "a@x\r\nBcc: b@x" }))).error ?? "", /Некорректный адрес/);
  assert.match((await users.setUserEmailAction({ error: null }, formData({ name: "nobody", email: "a@example.org" }))).error ?? "", /не найден/);
  assert.equal(saved.length, 0);
  assert.equal((await users.setUserEmailAction({ error: null }, formData({ name: "analyst1", email: " anna@example.org " }))).error, null);
  assert.deepEqual(saved.at(-1), ["analyst1", "anna@example.org", "admin"]);
  assert.equal((await users.setUserEmailAction({ error: null }, formData({ name: "analyst1", email: "" }))).error, null);
  assert.deepEqual(saved.at(-1), ["analyst1", "", "admin"]);
  assert.deepEqual(mocks.audit.map((e) => [e.action, e.target, e.detail]), [
    ["user.email", "analyst1", "адрес для уведомлений задан"],
    ["user.email", "analyst1", "адрес для уведомлений снят"],
  ]);
  assert.ok(!JSON.stringify(mocks.audit).includes("anna@example.org"));
});

test("удаление сотрудника снимает его адрес", async () => {
  const saved: unknown[][] = [];
  mocks.queries.setUserEmail = async (...args) => void saved.push(args);
  assert.ok("password" in await auth.createUser("temp1", "analyst"));
  await login("admin");
  assert.equal((await users.deleteUserAction(formData({ name: "temp1" }))).error, null);
  assert.deepEqual(saved, [["temp1", "", "admin"]]);
});

test("разбор адреса: строже движка, пустой — снять", () => {
  assert.equal(parseContactEmail("  anna.petrova+soc@corp.example.ru "), "anna.petrova+soc@corp.example.ru");
  assert.equal(parseContactEmail(""), "");
  for (const bad of ["anna", "anna@localhost", "a@@x.ru", "Anna <a@x.ru>", "a b@x.ru", "a..b@x.ru", ".a@x.ru", "a@x.ru,b@x.ru", "a@-x.ru", "a".repeat(65) + "@x.ru", `a@${"x".repeat(250)}.ru`]) {
    assert.equal(parseContactEmail(bad), null, bad);
  }
});

test("история: подпись снятия ответственного", () => {
  assert.equal(changeVerb("unassign", "new"), "снял ответственного");
  assert.equal(changeVerb("unassign", "escalated"), "снял ответственного");
});
