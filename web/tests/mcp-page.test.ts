// Страница «MCP»: состояние подключения и команды. Значения токенов в разметку не попадают.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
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

async function markup(role: "admin" | "viewer", env: Record<string, string | undefined>): Promise<string> {
  for (const [k, v] of Object.entries({ ARGUS_API_TOKEN: READ, ARGUS_AGENT_TOKEN: "", CONSOLE_HOST: "argus.example.org", ...env }))
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  await auth.createSession(role === "admin" ? "admin" : "viewer1", role);
  return html(await page.default() as never, "/mcp");
}
const render = async (...a: Parameters<typeof markup>) => pageText(await markup(...a));

test("mcp: всё подключено — адрес установки, токены не показаны", async () => {
  mcpStatus = 401;
  const t = await render("admin", { ARGUS_AGENT_TOKEN: AGENT });
  assert.match(t, /https:\/\/argus\.example\.org:8445\//);
  assert.match(t, /отвечает/);
  assert.doesNotMatch(t, /не отвечает/);
  assert.match(t, /токен и доступ к данным так не проверить/);
  assert.match(t, /--profile mcp up -d web mcp/);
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

/** Команды страницы по подписи: ровно то, что человек вставит в терминал. */
function commands(page: string): Map<string, string> {
  const unescape = (t: string) => t.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&");
  return new Map([...page.matchAll(/<pre[^>]*aria-label="([^"]*)"[^>]*>([\s\S]*?)<\/pre>/g)].map((m) => [m[1], unescape(m[2])]));
}

test("mcp: команда приёмника даёт агенту только ARGUS и запись report.json", async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "argus-mcp-page-"));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  fs.writeFileSync(path.join(home, "python3"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/argv\"\n", { mode: 0o700 });
  const cmd = commands(await markup("admin", { ARGUS_AGENT_TOKEN: AGENT }));
  for (const label of ["Настройка MCP для агента", "Запуск приёмника"])
    execFileSync("bash", ["-ec", cmd.get(label)!], { cwd: home, env: { ...process.env, HOME: home, PATH: `${home}:${process.env.PATH}` } });

  const config = path.join(home, "argus-agent/mcp.json"), skill = path.join(home, ".claude/skills/argus-incident");
  assert.deepEqual(JSON.parse(fs.readFileSync(config, "utf8")), {
    mcpServers: { argus: { type: "http", url: "https://argus.example.org:8445/", headers: { Authorization: "Bearer ${ARGUS_MCP_TOKEN}" } } },
  });
  const argv = fs.readFileSync(path.join(home, "argv"), "utf8").trimEnd().split("\n");
  const cut = argv.indexOf("--"), receiver = argv.slice(0, cut), agent = argv.slice(cut + 1);
  assert.equal(receiver[0], path.join(skill, "webhook.py"));
  assert.equal(receiver[receiver.indexOf("--dir") + 1], path.join(home, "argus-agent"));
  assert.deepEqual(agent.slice(0, 2), ["claude", "-p"]);
  assert.match(agent[2], /\{id\}/);
  assert.deepEqual(agent.slice(3), [
    "--restricted", "--strict-mcp-config", "--mcp-config", config, "--plugin-dir", skill, "--no-session-persistence",
    "--permission-mode", "dontAsk", "--tools", "Skill,Write",
    "--allowedTools", "mcp__argus", "Skill(argus-incident:argus-incident)", "Edit(/report.json)",
  ]);
  // Приёмник не запускает claude без ограничений: команда страницы должна пройти его проверку.
  const code = "import json, sys, webhook; print(json.dumps(webhook.claude_problems(sys.argv[1:])))";
  const problems = execFileSync("python3", ["-B", "-c", code, ...agent], { cwd: path.join(__dirname, "../../skills/argus-incident"), encoding: "utf8" });
  assert.deepEqual(JSON.parse(problems), []);
});

test("mcp: ввод секрета — отдельная команда, при вставке он не съедает следующую строку", async () => {
  const cmd = commands(await markup("admin", {}));
  const reads = [...cmd.values()].filter((c) => c.includes("read -rs"));
  assert.equal(reads.length, 2);
  for (const c of reads) assert.ok(!c.includes("\n"), c);
});

test("mcp: у каждой команды есть живая область для сообщения о копировании", async () => {
  const page = await markup("viewer", {});
  const blocks = commands(page).size;
  assert.ok(blocks >= 10, `команд ${blocks}`);
  assert.equal(page.match(/<span role="status" class="sr-only"><\/span>/g)?.length, blocks);
});
