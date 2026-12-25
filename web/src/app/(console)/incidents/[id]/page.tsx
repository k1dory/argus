import { tr } from "@/lib/i18n";
import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "@/components/console/link";
import { notFound } from "next/navigation";
import { ArrowDown, CheckCheck, EyeOff, ListTree } from "lucide-react";
import { ResponseLog } from "@/components/console/response-log";
import { ChainTable } from "@/components/console/chain-table";
import { IncidentContext } from "@/components/console/incident-context";
import { Copyable } from "@/components/console/copyable";
import { IpMarker } from "@/components/console/ip-marker";
import { ipMarks } from "@/lib/ip-profiles";
import { searchHref } from "@/lib/shared/search-href";
import { Ago } from "@/components/console/ago";
import { Empty, Led, PageHeader, Panel } from "@/components/console/panel";
import { FeedDay, FeedList, FeedRow } from "@/components/console/feed";
import { IncidentWiki } from "@/components/console/incident-wiki";
import { IncidentActionBoundary } from "@/components/console/incident-action-boundary";
import { LevelBadge, StatusBadge } from "@/components/console/incident-badges";
import { IncidentFinishDialog, IncidentStatusForm, TakeForm } from "@/components/console/incident-status-form";
import { IncidentMoreMenu } from "@/components/console/incidents/incident-more-menu";
import { RequestSourcesSection, RequestSourcesSkeleton } from "@/components/console/incidents/request-sources";
import { BlockIpButton } from "@/components/console/block-ip-button";
import { UnblockIpButton } from "@/components/console/unblock-ip-button";
import { StorageUnavailable } from "@/components/console/storage-error";
import { TONE_COLOR } from "@/components/console/tone";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { listUsers, requirePageSession } from "@/lib/auth";
import { safeQuery } from "@/lib/clickhouse";
import { unblockIpAction } from "@/lib/incident-actions";
import { ROLE_RANK, verdictState } from "@/lib/shared/incidents";
import { closingEvent, incidentMarkdown } from "@/lib/shared/incident-wiki";
import { attackHref, changeVerb, firstTakeAfterUnassign, formatWhen, respondModeLabel, incidentTargets, incidentTechniques, nextAction, plainTags, plural, reactionView } from "@/lib/shared/incident-view";
import { parseSimilarLine } from "@/lib/shared/incident-lines";
import { toDtParam } from "@/lib/shared/filters";
import { fmtNum, formatTs, toDate } from "@/lib/shared/time";
import { incidentComments, incidentFirstResponse, incidentGet, incidentStateHistory, blockCandidatesFor, verdictGet, responseLog, respondStatus, INCIDENT_STATUSES } from "@/lib/argus-queries";
import { closureLabelText, isOpsIncident } from "@/lib/shared/closure-label";
import { attackFormOptions } from "@/lib/shared/attack";
import { blindComments, hideVerdicts } from "@/lib/blind";
import { agentVerdictsFor, ruleInstruction } from "@/lib/agent-triage";
import { AgentVerdictPanel } from "@/components/console/incidents/agent-verdict";

export const dynamic = "force-dynamic";

const ID_RE = /^INC-\d{1,9}$/;

export async function generateMetadata({ params }: PageProps<"/incidents/[id]">): Promise<Metadata> {
  const { id } = await params;
  return { title: tr("{0} · Инциденты", ID_RE.test(id) ? id : tr("Инцидент")) };
}

export default async function IncidentPage({ params }: PageProps<"/incidents/[id]">) {
  const session = await requirePageSession();
  const canEdit = ROLE_RANK[session.role] >= ROLE_RANK.analyst;
  const { id } = await params;
  if (!ID_RE.test(id)) notFound();

  const r = await safeQuery(() => incidentGet(id));
  if (!r.ok) {
    return (
      <>
        <PageHeader title={<span className="font-mono">{id}</span>} />
        <StorageUnavailable reason={r.error} />
      </>
    );
  }
  const inc = r.data;
  if (!inc) notFound();
  const { actor, actorIp, http, options } = incidentTargets(inc);
  const profileAddress = session.kind === "console" && canEdit ? actorIp : null;

  // Слепая выборка: до завершения консоль не показывает анализ
  // модели — ответ человека должен быть независим от них. Не запрашиваем вовсе,
  // чтобы ничего не утекло в разметку страницы.
  const blind = hideVerdicts(inc);
  const [vr, ur, rr, cr, hr, fr, mr, ar, ir] = await Promise.all([
    safeQuery(() => blind ? Promise.resolve(null) : verdictGet(id)),
    safeQuery(() => session.role === "admin" ? listUsers() : Promise.resolve([])),
    safeQuery(() => responseLog({ incidentId: id, limit: 20 })),
    safeQuery(() => incidentComments(id)),
    safeQuery(() => incidentStateHistory(id)),
    safeQuery(() => incidentFirstResponse(id)),
    safeQuery(() => profileAddress ? ipMarks([profileAddress]) : Promise.resolve([])),
    safeQuery(() => blind ? Promise.resolve([]) : agentVerdictsFor(id)),
    safeQuery(() => ruleInstruction(inc.rule_id, 3000)),
  ]);
  const actorMark = mr.ok ? mr.data.find((mark) => mark.ip === profileAddress) : undefined;
  const verdict = vr.ok ? vr.data : null;
  const hasAnalysis = !blind && verdictState(verdict) === "shown";
  const users = ur.ok ? ur.data : [];
  const responses = rr.ok ? rr.data : [];
  // Комментарий agent:* — копия Markdown вердикта прежнего разбора агентом
  // (старые записи остаются в базе): в слепом разборе не уходит в props.
  const comments = cr.ok ? (blind ? blindComments(cr.data) : cr.data) : [];
  const changes = hr.ok ? hr.data : [];
  const firstResponse = fr.ok ? fr.data : null;
  const missing = [!vr.ok && tr("анализ модели"), !ur.ok && tr("список сотрудников"), !rr.ok && tr("журнал реагирования"), !cr.ok && tr("записи команды"), !hr.ok && tr("история изменений"), !fr.ok && tr("время первой реакции"), !mr.ok && tr("пометку IP"), !ar.ok && tr("вывод агента"), !ir.ok && tr("инструкцию к разбору")].filter(Boolean);

  const techniques = incidentTechniques(inc.tags);
  const tags = plainTags(inc.tags);
  const blockable = blockCandidatesFor(inc);
  const closure = closingEvent(inc.status, changes);
  const markdown = incidentMarkdown(inc, verdict, changes, comments, { verdict: !vr.ok, history: !hr.ok, comments: !cr.ok, blind, console: true });
  // Активные блокировки движка — только когда есть кому их снимать и что показывать.
  const respond = canEdit ? await respondStatus() : null;
  const activeBlocks = (respond?.active ?? []).filter((b) => b.incident === inc.incident_id || blockable.includes(b.ip));
  const activeIps = new Set(activeBlocks.map((b) => b.ip));
  const similar = inc.similar.map(parseSimilarLine).filter((s): s is NonNullable<typeof s> => s !== null);
  const now = new Date();
  // Взятие в работу и есть первая реакция (после последнего снятия ответственного).
  // Источник — incidentFirstResponse (по всей истории); история карточки — лишь последние 200 переходов, и take в ней
  // может быть повторным. Она — запасной вариант, только если запрос не удался.
  const takenAt = fr.ok ? firstResponse : firstTakeAfterUnassign(changes);
  const reaction = !hr.ok && !fr.ok ? null : reactionView(inc, takenAt, now, (d) => `${formatWhen(d, now)} UTC`);
  const action = nextAction(inc, session.user, canEdit);
  // Журнал вокруг инцидента: окно цепочки ±5 минут и источник (если он один).
  // Ни субъект, ни узел, ни ключ группировки не сужают выборку: actor_name инцидента —
  // первый непустой субъект или значение group_by, inc.node — лишь первый узел, а
  // группировка правила (по адресу, узлу, логину) в строке инцидента не хранится.
  // Любой из них отсекал бы часть событий того же инцидента; шире — безопаснее.
  const firstMs = toDate(inc.first_ts)?.getTime();
  const lastMs = toDate(inc.last_ts)?.getTime() ?? firstMs;
  const journal = new URLSearchParams();
  if (inc.sources.length === 1) journal.set("source", inc.sources[0]);
  if (firstMs !== undefined && lastMs !== undefined) {
    journal.set("from", toDtParam(firstMs - 5 * 60_000));
    journal.set("to", toDtParam(lastMs + 5 * 60_000));
  }
  const journalHref = `/events?${journal}`;
  // Для HTTP субъект инцидента — адрес клиента, но actor.name исходного события может быть логином.
  const clientEvents = actorIp && http ? new URLSearchParams(journal) : null;
  clientEvents?.set("q", `clientip:${actorIp}`);
  const sameDay = formatTs(inc.first_ts, "date") === formatTs(inc.last_ts, "date");
  const span = formatTs(inc.first_ts) === formatTs(inc.last_ts) ? `${formatTs(inc.first_ts, "time")} UTC, ${formatWhen(inc.first_ts, now).split(",")[0]}`
    : sameDay ? `${formatTs(inc.first_ts, "time")} – ${formatTs(inc.last_ts, "time")} UTC, ${formatWhen(inc.first_ts, now).split(",")[0]}`
    : `${formatWhen(inc.first_ts, now)} – ${formatWhen(inc.last_ts, now)} UTC`;
  const respondMode = respondModeLabel(respond);

  return (
    <IncidentActionBoundary id={inc.incident_id} revision={`${inc.updated_at}|${comments.length}|${changes.length}`}>
      <PageHeader
        back={{ href: "/incidents", label: tr("Инциденты") }}
        title={inc.rule_title || inc.rule_id}
        status={
          <div className="flex flex-wrap items-center gap-2">
            <LevelBadge level={inc.level} status={inc.status} className="px-2 py-0.5 text-xs" />
            <StatusBadge status={inc.status} className="px-2 py-0.5 text-xs" />
            {blind && (
              <span className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-xs text-muted-foreground" title={tr("Разбор вслепую: анализ модели и старые комментарии агента скрыты до завершения, чтобы ответ аналитика был независимым")}>
                <EyeOff className="size-3.5" strokeWidth={1.5} aria-hidden />{tr("вслепую")}
              </span>
            )}
          </div>
        }
        subtitle={<span className="font-mono text-[13px] text-muted-foreground"><Copyable value={inc.incident_id} label={tr("Номер инцидента")} /> · <Copyable value={inc.rule_id} label={tr("Правило")} /></span>}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {action === "take" && <TakeForm incidentId={inc.incident_id} />}
            {action === "finish" && <IncidentFinishDialog
              incidentId={inc.incident_id}
              status={inc.status}
              ops={isOpsIncident(inc.tags)}
              attack={attackFormOptions(inc.tags)}
              blind={blind}
              exceptions={options}
            />}
            {hasAnalysis && <Button variant="outline" asChild><a href="#analysis">{tr("Анализ модели ")}<ArrowDown data-icon="inline-end" aria-hidden /></a></Button>}
            <IncidentMoreMenu id={inc.incident_id} />
          </div>
        }
      />

      <section aria-label={tr("Кто, где, когда")} className="win p-4">
        <dl className="grid gap-x-8 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label={tr("Кто")}>
            {actor ? <Copyable wrap value={actor} href={searchHref.actor(actor)} label={tr("Субъект")} /> : <span className="text-muted-foreground">{tr("не определён")}</span>}
            {actorMark && <div className="mt-1"><IpMarker mark={actorMark} full /></div>}
            {(profileAddress || clientEvents) && (
              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[13px] text-[var(--ring)]">
                {profileAddress && <Link prefetch={false} href={`/network?ip=${encodeURIComponent(profileAddress)}`} className="hover:underline">{tr("Карточка IP")}</Link>}
                {clientEvents && <Link prefetch={false} href={`/events?${clientEvents}`} className="hover:underline">{tr("События с IP")}</Link>}
              </div>
            )}
          </Fact>
          <Fact label={tr("Где")}>{inc.node ? <Copyable wrap value={inc.node} href={searchHref.node(inc.node)} label={tr("Узел")} /> : <span className="text-muted-foreground">{tr("не определено")}</span>}</Fact>
          <Fact label={tr("Когда")}><span title={formatTs(inc.first_ts)}>{formatWhen(inc.first_ts, now)} UTC</span> <span className="text-muted-foreground">· <Ago ts={inc.first_ts} now={now} /></span></Fact>
          <Fact label={tr("Источник")}>{inc.sources.length ? inc.sources.join(", ") : <span className="text-muted-foreground">—</span>}</Fact>
        </dl>
        {/* Выборка журнала — своим блоком: карточка не ждёт её. */}
        <Suspense fallback={<RequestSourcesSkeleton />}>
          <RequestSourcesSection inc={inc} http={http} actorIp={actorIp} canEdit={canEdit} />
        </Suspense>
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border pt-3 text-sm">
          {reaction ? (
            <span className="inline-flex items-center gap-2" style={{ color: reaction.tone === "muted" ? undefined : TONE_COLOR[reaction.tone] }}>
              <Led color={reaction.tone === "muted" ? "var(--text-tertiary)" : TONE_COLOR[reaction.tone]} />{reaction.text}
            </span>
          ) : <span className="text-muted-foreground">{tr("Срок реакции: нет данных")}</span>}
          <span className="text-muted-foreground">{inc.owner ? <>{tr("Ответственный: ")}<span className="text-foreground">{inc.owner}</span></> : tr("Без ответственного")}</span>
        </div>
      </section>

      {missing.length > 0 && <Alert>
        <AlertTitle>{tr("Часть данных временно недоступна")}</AlertTitle>
        <AlertDescription>{tr("Не удалось загрузить: ")}{missing.join(", ")}{tr(". Карточка и действия доступны. Обновите данные, чтобы повторить загрузку.")}</AlertDescription>
      </Alert>}
      <div className="grid min-w-0 gap-6 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-6">
          {(inc.status === "closed" || inc.status === "false_positive") && (
            <Panel label={tr("Завершение")} meta={closure?.kind === "auto_close" ? tr("автоматически") : tr("аналитик")}>
              {!hr.ok ? <p role="status" className="text-sm text-muted-foreground">{tr("История завершения временно недоступна.")}</p> : <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[9rem_1fr]">
                <dt className="text-muted-foreground">{tr("Кем")}</dt><dd>{closure ? closure.kind === "auto_close" ? tr("ARGUS (автоматически)") : closure.actor : tr("не записано в истории")}</dd>
                <dt className="text-muted-foreground">{tr("Когда")}</dt><dd>{closure ? <span title={formatTs(closure.changed_at)}>{formatWhen(closure.changed_at, now)} UTC</span> : tr("не записано в истории")}</dd>
                {closure && closureLabelText(closure) && <><dt className="text-muted-foreground">{tr("Ответ")}</dt><dd>{closureLabelText(closure)}</dd></>}
                <dt className="text-muted-foreground">{tr("Причина")}</dt><dd className="whitespace-pre-wrap">{closure?.reason || tr("не записана")}</dd>
              </dl>}
            </Panel>
          )}
          <AgentVerdictPanel verdicts={ar.ok ? ar.data : []} instruction={ir.ok ? ir.data.instruction : null} problem={ir.ok ? ir.data.problem : ""} now={now} />
          <Panel label={tr("Цепочка событий")} meta={`${fmtNum(inc.event_count)} ${plural(inc.event_count, [tr("событие"), tr("события"), tr("событий")])} · ${span}`}>
            {inc.chain.length > 0 ? <ChainTable chain={inc.chain} date={formatTs(inc.first_ts, "date")} /> : (
              <Empty icon={ListTree} title={tr("{0}Строки цепочки движок не сохранил", inc.event_count > 0 ? tr("Событий: {0}. ", fmtNum(inc.event_count)) : "")}
                hint={tr("Сами события есть в журнале — откройте его за время инцидента.")}
                action={<Link href={journalHref} className="text-[13px] text-[var(--ring)] hover:underline">{tr("Открыть в журнале за ")}{formatTs(inc.first_ts, "time")}</Link>} />
            )}
            <dl className="mt-4 grid grid-cols-[minmax(0,auto)_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[13px] [overflow-wrap:anywhere] sm:gap-x-6">
              <dt className="text-[var(--text-tertiary)]">{tr("Правило")}</dt>
              <dd><Copyable wrap value={inc.rule_id} label={tr("Правило")} />{tags.length > 0 && <span className="text-muted-foreground"> · {tags.join(", ")}</span>}</dd>
              <dt className="text-[var(--text-tertiary)]">ATT&amp;CK</dt>
              <dd>{techniques.length ? techniques.map((m) => (
                <a key={m} href={attackHref(m)} target="_blank" rel="noreferrer" className="mr-2 font-mono text-[12px] text-[var(--ring)] hover:underline">{m}</a>
              )) : <span className="text-muted-foreground">{tr("не указано в правиле")}</span>}</dd>
              <dt className="text-[var(--text-tertiary)]">{tr("Персональные данные")}</dt>
              <dd>{inc.pii === 1 ? <span className="text-[var(--status-warn)]">{tr("есть — разбор только локальной моделью")}</span> : tr("нет")}</dd>
            </dl>
            {inc.chain.length > 0 && <p className="mt-3 text-[13px]"><Link href={journalHref} className="text-[var(--ring)] hover:underline">{tr("Все события в журнале за время инцидента →")}</Link></p>}
          </Panel>

          <Panel label={tr("Работа по инциденту")} id="work" meta={inc.owner ? tr("ответственный: {0}", inc.owner) : tr("без ответственного")}>
            {changes.length > 0 && (
              <FeedList label={tr("История изменений")} className="mb-5 p-1">
                <FeedDay heading={changes.length === 200 ? tr("История · последние 200") : tr("История")}>
                  {changes.map((c) => {
                    const label = closureLabelText(c);
                    return (
                      <FeedRow key={c.event_id} icon={CheckCheck}
                        title={<><span className="font-semibold">{c.kind === "auto_close" || c.actor === "argus" ? "ARGUS" : c.actor}</span> <span className="font-normal text-[var(--fg-2)]">{changeVerb(c.kind, c.status)}{c.kind === "assign" && c.owner ? ` ${c.owner}` : ""}</span></>}
                        meta={[INCIDENT_STATUSES[c.status] ?? c.status, label, c.reason && tr("«{0}»", c.reason)]}
                        time={<Ago ts={c.changed_at} now={now} />} />
                    );
                  })}
                </FeedDay>
              </FeedList>
            )}
            {canEdit ? <IncidentStatusForm
              incidentId={inc.incident_id}
              status={inc.status}
              owner={inc.owner}
              currentUser={session.user}
              isAdmin={session.role === "admin"}
              users={users.map((u) => ({ name: u.name, role: u.role }))}
              takeInHeader={action === "take"}
            /> : <p className="text-sm text-muted-foreground">{tr("Менять статус и ответственного может аналитик.")}</p>}
          </Panel>

          {canEdit && (blockable.length > 0 || activeBlocks.length > 0) && (
            <Panel label={tr("Блокировка адреса")} meta={respondMode}>
              <div className="space-y-2">
                {blockable.filter((ip) => !activeIps.has(ip)).map((ip) => <BlockIpButton key={ip} incidentId={inc.incident_id} ip={ip} />)}
                {activeBlocks.length > 0 && (
                  <div className="mt-3 border-t border-border pt-3">
                    <div className="c-label mb-2">{tr("Активные блокировки")}</div>
                    <ul className="space-y-1.5">
                      {activeBlocks.map((b) => (
                        <li key={`${b.ip}|${b.incident}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
                          <Led color="var(--status-err)" />
                          <span className="min-w-0 break-all font-mono text-[12px]"><Copyable value={b.ip} href={searchHref.srcip(b.ip)} label="IP" /></span>
                          <span className="text-muted-foreground">{!b.until || b.until.startsWith("0001-") ? tr("бессрочно") : tr("до {0} UTC", formatWhen(b.until, now))}{b.manual ? tr(" · вручную") : ""}{b.executors?.length ? ` · ${b.executors.join(", ")}` : ""}</span>
                          <UnblockIpButton ip={b.ip} incidentId={inc.incident_id} action={unblockIpAction} />
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {respond?.error && <p className="text-[13px] text-[var(--status-warn)]">{tr("Движок реагирования недоступен — блокировка сейчас не сработает.")}</p>}
              </div>
            </Panel>
          )}

          {responses.length > 0 && (
            <Panel label={tr("Реагирование")} meta={`${fmtNum(responses.length)} ${plural(responses.length, [tr("запись"), tr("записи"), tr("записей")])}`}>
              <ResponseLog rows={responses} compact />
            </Panel>
          )}

          {(inc.enrichment?.length ?? 0) > 0 && (
            <Panel label={tr("Контекст из внешних систем")} meta={`${fmtNum(inc.enrichment.length)} ${plural(inc.enrichment.length, [tr("строка"), tr("строки"), tr("строк")])}`}>
              <IncidentContext lines={inc.enrichment} />
            </Panel>
          )}

          {similar.length > 0 && (
            <Panel label={tr("Похожие закрытые инциденты")} meta={tr("за 90 дней")}>
              <FeedList className="p-1">
                <ul className="divide-y divide-border/70">
                  {similar.map((s) => (
                    <FeedRow key={s.id} href={`/incidents/${s.id}`} title={s.title || s.id}
                      meta={[<span key="id" className="font-mono text-[12px]">{s.id}</span>, s.status && (INCIDENT_STATUSES[s.status as keyof typeof INCIDENT_STATUSES] ?? s.status), s.note]}
                      time={s.date} />
                  ))}
                </ul>
              </FeedList>
            </Panel>
          )}
        </div>

        <IncidentWiki id={inc.incident_id} markdown={markdown} canEdit={canEdit} blind={blind} hasAnalysis={hasAnalysis} />
      </div>
    </IncidentActionBoundary>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="c-label">{label}</dt>
      <dd className="mt-1 min-w-0 break-words text-[15px] text-foreground">{children}</dd>
    </div>
  );
}
