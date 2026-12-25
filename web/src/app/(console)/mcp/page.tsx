import { tr } from "@/lib/i18n";
import type { Metadata } from "next";
import Link from "@/components/console/link";
import { Ago } from "@/components/console/ago";
import { CodeBlock } from "@/components/console/code-block";
import { PageHeader, Panel, StatTile } from "@/components/console/panel";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { mcpAlive, webhookState } from "@/lib/agent-connect";
import { API_TOKEN_MIN_LENGTH, bearerTokenValid, requirePageSession, ROLE_RANK } from "@/lib/auth";
import { safeQuery } from "@/lib/clickhouse";
import { fmtNum } from "@/lib/shared/time";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "MCP" };

const REPO = "https://github.com/k1dory/argus";
const TEXT = "max-w-[75ch] text-sm leading-relaxed text-muted-foreground";
const Mono = ({ children }: { children: React.ReactNode }) => <span translate="no" className="font-mono text-[0.93em] text-foreground [overflow-wrap:anywhere]">{children}</span>;

const STEPS = [
  { name: tr("Вебхук"), text: tr("Появился инцидент — ARGUS отправляет его номер на ваш адрес.") },
  { name: tr("Агент"), text: tr("Приёмник проверяет подпись и запускает любого агента: Claude Code, Codex, свой скрипт.") },
  { name: "MCP", text: tr("Агент читает инструкцию правила, карточку и журнал через MCP-сервер.") },
  { name: tr("Вывод"), text: tr("Решение агента появляется в карточке как подсказка. Статус меняет только человек.") },
];

const TOOLS: [string, string][] = [
  ["get_instruction", tr("Как разбирать это правило: что проверить, когда это норма и когда угроза")],
  ["list_incidents, get_incident", tr("Список инцидентов и карточка с цепочкой событий")],
  ["search_events, get_log", tr("Поиск по журналу и лента одного источника")],
  ["search_alerts", tr("Алерты Wazuh, если модуль включён")],
  ["get_actor", tr("Паспорт субъекта: кто это и что делал")],
  ["sources_health", tr("Какие источники живы, а какие молчат")],
  ["submit_verdict", tr("Записать вывод в карточку; нужен ARGUS_AGENT_TOKEN")],
];

const HEADERS: [string, string][] = [
  ["X-Argus-Event", tr("incident.created — новый инцидент от высокого уровня; incident.escalated — эскалирован человеком")],
  ["X-Argus-Signature", tr("sha256=HMAC-SHA256 тела с ключом ARGUS_WEBHOOK_SECRET: проверяйте до разбора JSON")],
  ["X-Argus-Delivery", tr("Номер доставки. При повторе он тот же, второй раз агента запускать не нужно")],
];

function Pairs({ head, rows }: { head: [string, string]; rows: [string, string][] }) {
  return (
    <div className="c-well overflow-x-auto p-2">
      <Table>
        <TableHeader><TableRow className="border-border/60">{head.map((h) => <TableHead key={h} className="c-label">{h}</TableHead>)}</TableRow></TableHeader>
        <TableBody>
          {rows.map(([name, text]) => (
            <TableRow key={name} className="border-border/40">
              <TableCell translate="no" className="align-top font-mono text-[12.5px] whitespace-normal">{name}</TableCell>
              <TableCell className="min-w-[14rem] text-sm whitespace-normal text-muted-foreground">{text}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

export default async function McpPage() {
  const session = await requirePageSession();
  const [alive, hooks] = await Promise.all([mcpAlive(), safeQuery(webhookState)]);
  const agentToken = process.env.ARGUS_AGENT_TOKEN ?? "";
  // То же условие, что у agentGuard: равный токену чтения не принимается.
  const canWrite = agentToken.length >= API_TOKEN_MIN_LENGTH && !bearerTokenValid(agentToken, process.env.ARGUS_API_TOKEN);
  const url = `https://${process.env.CONSOLE_HOST || "localhost"}:8445/`;

  // Токен подставляет Claude Code из окружения: в файле остаётся только имя переменной.
  const mcpJson = JSON.stringify({ mcpServers: { argus: { type: "http", url, headers: { Authorization: "Bearer ${ARGUS_MCP_TOKEN}" } } } }, null, 2);

  return (
    <>
      <PageHeader title="MCP" subtitle={tr("Подключите своего ИИ-агента: он читает ARGUS через MCP, разбирает инциденты по инструкциям правил и пишет вывод в карточку.")} />

      <div className="grid gap-6 md:grid-cols-3">
        <StatTile label={tr("MCP-сервер")} size="sm" value={alive ? tr("отвечает") : tr("не отвечает")} tone={alive ? "ok" : "warn"}
          sub={alive ? <><Mono>{url}</Mono> · {tr("контейнер отвечает; токен и доступ к данным так не проверить")}</> : tr("запустите его, шаг 1")} />
        <StatTile label={tr("Вывод агента в карточку")} size="sm" value={canWrite ? tr("включён") : tr("выключен")} tone={canWrite ? "ok" : "warn"}
          sub={canWrite ? tr("токен агента задан") : tr("задайте ARGUS_AGENT_TOKEN в .env")} />
        <StatTile label={tr("Вебхуки за 30 дней")} size="sm" value={hooks.ok ? fmtNum(hooks.data.delivered) : "—"} tone={hooks.ok && hooks.data.delivered ? "ok" : undefined}
          sub={!hooks.ok ? tr("хранилище недоступно") : hooks.data.last ? <>{tr("последний — ")}<Ago ts={hooks.data.last} now={new Date()} /></> : tr("доставок не было")} />
      </div>

      <Panel label={tr("Как это работает")}>
        <ol className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {STEPS.map((s, i) => (
            <li key={s.name} className="c-well p-4">
              <p className="text-sm font-medium text-foreground"><span className="mr-2 font-mono text-[var(--ring)]">{i + 1}</span>{s.name}</p>
              <p className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">{s.text}</p>
            </li>
          ))}
        </ol>
        <p className={`mt-4 ${TEXT}`}>{tr("Вебхук необязателен: без него агента запускаете вы сами, например вопросом «что случилось в INC-12».")}</p>
      </Panel>

      <Panel id="connect" label={tr("1. Подключить MCP")}>
        <div className="space-y-4">
          <p className={TEXT}>{tr("На сервере, в каталоге ARGUS, запустите MCP-сервер и возьмите токен для клиентов:")}</p>
          <CodeBlock label={tr("Запуск MCP-сервера")} code={"APP_VERSION=$(cat VERSION) docker compose --profile mcp up -d mcp\ngrep '^ARGUS_MCP_HTTP_TOKEN=' .env"} />
          <p className={TEXT}>{tr("На машине агента введите токен:")}</p>
          <CodeBlock label={tr("Ввод токена")} code="read -rs ARGUS_MCP_TOKEN && export ARGUS_MCP_TOKEN" />
          <p className={TEXT}>{tr("Затем добавьте сервер в Claude Code:")}</p>
          <CodeBlock label={tr("Подключение Claude Code")} code={`claude mcp add --scope user --transport http argus ${url} \\\n  --header "Authorization: Bearer $ARGUS_MCP_TOKEN"`} />
          <div className="grid gap-4 xl:grid-cols-2">
            <div className="min-w-0 space-y-2">
              <h3 className="text-[13px] text-foreground">Codex · <Mono>~/.codex/config.toml</Mono></h3>
              <CodeBlock label={tr("Настройка Codex")} code={`[mcp_servers.argus]\nurl = "${url}"\nbearer_token_env_var = "ARGUS_MCP_TOKEN"`} />
            </div>
            <div className="min-w-0 space-y-2">
              <h3 className="text-[13px] text-foreground">Cursor · <Mono>~/.cursor/mcp.json</Mono></h3>
              <CodeBlock label={tr("Настройка Cursor")} code={JSON.stringify({ mcpServers: { argus: { url, headers: { Authorization: "Bearer ${env:ARGUS_MCP_TOKEN}" } } } }, null, 2)} />
            </div>
          </div>
          <ul className={`list-disc space-y-2 pl-5 ${TEXT}`}>
            <li>{tr("Агент на другой машине: порт 8445 по умолчанию открыт только на самом сервере. Задайте в .env ")}<Mono>MCP_BIND=0.0.0.0</Mono>{tr(" и сети клиентов ")}<Mono>MCP_ALLOWED_NETS</Mono>{tr(", затем ")}<Mono>APP_VERSION=$(cat VERSION) docker compose up -d caddy</Mono>.</li>
            <li>{tr("Сертификат по умолчанию выпускает сам ARGUS. Скопируйте его корень командой ")}<Mono>docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt argus-ca.crt</Mono>{tr(" и запускайте Claude Code с ")}<Mono>NODE_EXTRA_CA_CERTS=$PWD/argus-ca.crt</Mono>.</li>
            <li>{tr("Модель в облаке: задайте отдельный ")}<Mono>ARGUS_MCP_TRIAGE_TOKEN</Mono>{tr(" и дайте агенту его. Имена и логины уйдут в модель псевдонимами.")}</li>
            <li>{tr("Сменили токен в .env — пересоздайте контейнеры, иначе они работают со старым:")}{" "}<Mono>APP_VERSION=$(cat VERSION) docker compose --profile mcp up -d web mcp</Mono>.</li>
            <li>{tr("Токен MCP открывает весь журнал на чтение, а если включён вывод агента, то и запись вывода. Claude Code хранит его в своих настройках открытым текстом.")}</li>
          </ul>
          <Pairs head={[tr("Инструмент"), tr("Что даёт агенту")]} rows={TOOLS} />
        </div>
      </Panel>

      <Panel id="skill" label={tr("2. Поставить скилл")}>
        <div className="space-y-4">
          <p className={TEXT}>{tr("Скилл argus-incident учит агента проходить всю цепочку атаки и собирать два файла: HTML-отчёт с путём атаки и постмортем в Markdown. Нужен python3.")}</p>
          <CodeBlock label={tr("Установка скилла")} code={`mkdir -p ~/.claude/skills\ncurl -fsSL ${REPO}/archive/refs/heads/main.tar.gz \\\n  | tar -xz -C ~/.claude/skills --strip-components=2 argus-main/skills/argus-incident`} />
          <p className={TEXT}>{tr("Перед сборкой отчёта скилл проверяет через argus-mcp, не идёт ли слепой разбор. Для этого нужны ~/argus-agent/mcp.json из шага 3 и ARGUS_MCP_TOKEN в окружении.")}</p>
          <p className={TEXT}>{tr("Проверьте, что всё подключилось:")}</p>
          <CodeBlock label={tr("Проверка скилла")} code={tr("claude \"Разбери INC-12: отчёт по атаке и постмортем\"")} />
          <p className={TEXT}>{tr("В отчёте настоящие имена и адреса, и это черновик: перед рассылкой его должен прочитать человек.")}</p>
        </div>
      </Panel>

      <Panel id="webhook" label={tr("3. Запускать агента вебхуком")}>
        <div className="space-y-4">
          <p className={TEXT}>{tr("Вебхук — это запрос, который ARGUS сам отправляет на ваш адрес, когда появился инцидент. В комплекте скилла есть готовый приёмник: он проверяет подпись, сохраняет задание на диск, запускает агента с номером инцидента и собирает отчёт в ~/argus-agent/argus-reports.")}</p>
          <p className={TEXT}>{tr("На машине агента создайте каталог и настройку MCP. Токена в файле нет, он берётся из окружения:")}</p>
          <CodeBlock label={tr("Настройка MCP для агента")} code={`mkdir -p ~/argus-agent && cd ~/argus-agent\ncat > mcp.json <<'EOF'\n${mcpJson}\nEOF`} />
          <p className={TEXT}>{tr("Введите по очереди токен MCP и общий секрет вебхука (от 32 символов, например из openssl rand -hex 32):")}</p>
          <CodeBlock label={tr("Ввод секретов")} code="read -rs ARGUS_MCP_TOKEN && read -rs ARGUS_WEBHOOK_SECRET && export ARGUS_MCP_TOKEN ARGUS_WEBHOOK_SECRET" />
          <p className={TEXT}>{tr("Запустите приёмник. Нужен Claude Code 2.1.248 или новее:")}</p>
          <CodeBlock label={tr("Запуск приёмника")} code={`python3 ~/.claude/skills/argus-incident/webhook.py --dir ~/argus-agent --listen 0.0.0.0:8787 \\\n  --cert /etc/argus-agent/agent.crt --key /etc/argus-agent/agent.key -- \\\n  claude -p ${tr("\"Разбери {id} скиллом argus-incident и запиши вывод\"")} \\\n  --restricted --strict-mcp-config --mcp-config ~/argus-agent/mcp.json \\\n  --plugin-dir ~/.claude/skills/argus-incident --no-session-persistence \\\n  --permission-mode dontAsk --tools "Skill,Write" \\\n  --allowedTools "mcp__argus" "Skill(argus-incident:argus-incident)" "Edit(/report.json)"`} />
          <p className={TEXT}>{tr("На сервере ARGUS добавьте в .env адрес приёмника и тот же секрет:")}</p>
          <CodeBlock label={tr("Настройка вебхука")} code={"ARGUS_WEBHOOK_URL=https://agent.example.org:8787/\nARGUS_WEBHOOK_SECRET=…"} />
          <CodeBlock label={tr("Применить настройку")} code="APP_VERSION=$(cat VERSION) docker compose up -d engine" />
          <Pairs head={[tr("Заголовок"), tr("Зачем")]} rows={HEADERS} />
          <ul className={`list-disc space-y-2 pl-5 ${TEXT}`}>
            <li>{tr("Адрес — только https с сертификатом от публичного центра. Приёмник на той же машине можно оставить на http: ")}<Mono>ARGUS_WEBHOOK_ALLOW_HTTP=true</Mono>{tr(", но адрес 127.0.0.1 из контейнера не виден: какой указать, написано в руководстве.")}</li>
            <li>{tr("Приёмник не ответил — ARGUS сделает до восьми попыток с растущей паузой, это около четырёх минут. Долгий разбор от них не зависит: приёмник отвечает сразу, как только сохранил задание, и после перезапуска продолжает.")}</li>
            <li>{tr("Перед сборкой отчёта приёмник спрашивает у ARGUS, не идёт ли слепой разбор. Пока не ответил человек или сервер не отвечает, отчёт ждёт. Команда для сборки лежит рядом, в STATUS.txt.")}</li>
            <li>{tr("Агент читает журнал, а туда пишет и атакующий. Поэтому у него узкие права: инструменты ARGUS и запись одного файла report.json в пустой каталог. Командной строки, чтения файлов и ваших настроек Claude Code у него нет. Не расширяйте эти права, запускайте приёмник отдельным пользователем, а порт откройте только серверу ARGUS.")}</li>
          </ul>
        </div>
      </Panel>

      <p className={TEXT}>
        {/* Метрики согласия наблюдателю закрыты: ссылка привела бы его к отказу. */}
        {ROLE_RANK[session.role] >= ROLE_RANK.analyst && <>{tr("Насколько агенту можно верить, видно на странице ")}<Link href="/rules/agreement" className="text-[var(--ring)] hover:underline">{tr("Согласие с агентом")}</Link>. </>}
        {tr("Подробнее — ")}
        <a href={`${REPO}/blob/main/docs/manual.md`} target="_blank" rel="noreferrer" className="text-[var(--ring)] hover:underline">{tr("в руководстве")}</a>.
      </p>
    </>
  );
}
