// Страница «MCP»: состояние подключения и команды. Значения токенов в разметку не попадают.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { installNextMocks, loadAuth } from "./_next-mock";
import { html, pageText } from "./_render";

const auth = loadAuth();
installNextMocks();
// eslint-disable-next-line @typescript-eslint/no-require-imports -- страница грузится после моков
const page = require("../src/app/(console)/mcp/page") as { default: () => Promise<unknown> };

const READ = "r".repeat(40), AGENT = "a".repeat(40);
let mcpStatus = 0;
let deliveries = '{"n":"3","last_at":"2026-12-24 10:00:00.000"}\n';
globalThis.fetch = (async (url: URL | string) => {
  if (String(url).startsWith("http://mcp:8095")) {
    if (!mcpStatus) throw new Error("ENOTFOUND");
    return new Response("", { status: mcpStatus });
  }
  return new Response(deliveries);
}) as typeof fetch;

before(async () => {
  await auth.getAuthState();
  assert.equal(await auth.changePassword("admin", fs.readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim(), "AdminPassw0rd."), null);
  assert.ok("password" in (await auth.createUser("viewer1", "viewer")));
});

async function render(role: "admin" | "viewer", env: Record<string, string | undefined>): Promise<string> {
  for (const [k, v] of Object.entries({ ARGUS_API_TOKEN: READ, ARGUS_AGENT_TOKEN: "", CONSOLE_HOST: "argus.example.org", ...env }))
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  await auth.createSession(role === "admin" ? "admin" : "viewer1", role);
  return pageText(html(await page.default() as never, "/mcp"));
}

test("mcp: всё подключено — адрес установки, токены не показаны", async () => {
  mcpStatus = 401;
  const t = await render("admin", { ARGUS_AGENT_TOKEN: AGENT });
  assert.match(t, /https:\/\/argus\.example\.org:8445\//);
  assert.match(t, /работает/);
  assert.match(t, /включён/);
  assert.match(t, /Согласие с агентом/);
  assert.ok(!t.includes(READ) && !t.includes(AGENT), "значение токена в разметке");
});

test("mcp: сервер не запущен, запись выключена, доставок нет", async () => {
  mcpStatus = 0;
  deliveries = '{"n":"0","last_at":"1970-01-01 00:00:00.000"}\n';
  for (const token of ["", "short", READ]) {
    const t = await render("viewer", { ARGUS_AGENT_TOKEN: token });
    assert.match(t, /не отвечает/);
    assert.match(t, /выключен/);
    assert.match(t, /доставок не было/);
    assert.doesNotMatch(t, /1970|Согласие с агентом/);
  }
  mcpStatus = 200; // открытый без токена ответ — не argus-mcp
  assert.match(await render("viewer", {}), /не отвечает/);
});
