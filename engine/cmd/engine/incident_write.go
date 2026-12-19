package main

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/store"
	"github.com/devitex-soft/argus/engine/internal/webhook"
)

// Пока запись не подтверждена, держим ссылку на актуальный снимок реестра.
// Изменения за несколько циклов попадут в одну запись с тем же ID.
type incidentWrite struct {
	inc                         *incidents.Incident
	created, respond, automatic bool
	// Сам inc меняется при Apply и синхронизации с оператором.
	attemptedStatus, attemptedAt string
}

// Порог между опросами, а не отбрасывание уже принятых записей. Снимки
// удерживают ссылки на события даже после их вытеснения из буфера.
const pendingIncidentHighWater = 10_000

func (e *engine) incidentBacklogFull() bool {
	if len(e.pendingWrites) >= pendingIncidentHighWater {
		return true
	}
	remaining := e.bufferMax
	if remaining > 0 {
		for _, w := range e.pendingWrites {
			remaining -= len(w.inc.Events)
			if remaining <= 0 {
				return true
			}
		}
	}
	return false
}

// Подтверждение после потери ответа. Для закрытия и эскалации сверяем
// версию и заметку автоматики: нельзя принять решение человека за своё.
func (w incidentWrite) confirmed(op store.OperatorState) bool {
	inc := w.inc
	if inc == nil || w.attemptedStatus != op.Status || inc.Status != op.Status ||
		inc.Owner != op.Owner || inc.LastTS != op.LastTS || inc.EventCount != op.EventCount {
		return false
	}
	if w.automatic {
		return (op.Status == incidents.StatusClosed || op.Status == incidents.StatusEscalated) &&
			w.attemptedAt == inc.UpdatedAt && w.attemptedAt == strings.TrimSuffix(op.UpdatedAt, ".000") && op.Note == inc.Note
	}
	return w.created && op.Status != incidents.StatusClosed && op.Status != incidents.StatusFalsePositive
}

// saveCycle отдаёт для уведомления и реакции только подтверждённые снимки.
// Повтор в памяти процесса не зависит от того, осталась ли сработка в буфере.
func (e *engine) saveCycle(ctx context.Context, rows, created, updated []*incidents.Incident, automatic map[string]bool, now time.Time) (notify, respond []*incidents.Incident) {
	if len(rows) == 0 && len(e.pendingWrites) == 0 {
		return nil, nil
	}
	pending := maps.Clone(e.pendingWrites)
	if pending == nil {
		pending = make(map[string]incidentWrite, len(rows))
	}
	order := slices.Sorted(maps.Keys(pending))
	old := len(order)
	for id, w := range pending {
		if w.automatic {
			automatic[id] = true
		}
	}
	for _, inc := range rows {
		id := inc.IncidentID
		w, ok := pending[id]
		if !ok {
			order = append(order, id)
		}
		w.inc = inc
		w.automatic = automatic[id]
		pending[id] = w
	}
	for _, inc := range updated {
		w := pending[inc.IncidentID]
		w.respond = true
		pending[inc.IncidentID] = w
	}
	for _, inc := range created {
		w := pending[inc.IncidentID]
		w.created = true
		w.respond = inc.RuleID != stormRuleID
		pending[inc.IncidentID] = w
	}
	// Параметры SELECT уходят в URL ClickHouse. Разбиваем оба запроса и
	// отделяем повторы: ошибка старой партии не задерживает новые инциденты.
	var failed map[string]incidentWrite
	for _, group := range [][]string{order[old:], order[:old]} {
		for ids := range slices.Chunk(group, 5000) {
			batch := make([]*incidents.Incident, 0, len(ids))
			for _, id := range ids {
				batch = append(batch, pending[id].inc)
			}
			saved, retry := e.writeIncidents(ctx, batch, automatic, now)
			if len(retry) > 0 && failed == nil {
				failed = make(map[string]incidentWrite, len(retry))
			}
			for _, inc := range retry {
				w := pending[inc.IncidentID]
				w.automatic = automatic[inc.IncidentID]
				w.attemptedStatus, w.attemptedAt = inc.Status, inc.UpdatedAt
				failed[inc.IncidentID] = w
			}
			for _, inc := range snapshotIncidents(saved) {
				w := pending[inc.IncidentID]
				if w.created {
					notify = append(notify, inc)
				}
				if w.respond {
					respond = append(respond, inc)
					if !w.created {
						e.personalEngine(inc, "новые события")
					}
				}
			}
		}
	}
	e.pendingWrites = failed
	e.m.pendingIncidents.Store(int64(len(failed)))
	return notify, respond
}

// writeIncidents сверяет снимки с текущим состоянием и пишет детекции.
// workflowMu исключает одновременный переход оператора на этом экземпляре engine.
// Отклонённые при сверке версии не попадают ни в подтверждения, ни в повтор.
func (e *engine) writeIncidents(ctx context.Context, toWrite []*incidents.Incident, engineClosed map[string]bool, now time.Time) (saved, retry []*incidents.Incident) {
	if len(toWrite) == 0 {
		return nil, nil
	}
	e.workflowMu.Lock()
	defer e.workflowMu.Unlock()
	ids := make([]string, 0, len(toWrite))
	for _, inc := range toWrite {
		ids = append(ids, inc.IncidentID)
	}
	ops, err := e.ch.OperatorStates(ctx, ids)
	if err != nil {
		slog.Warn("operator states", "err", err)
		return nil, toWrite
	}
	seen := make(map[string]incidents.Operator, len(ops))
	for id, o := range ops {
		seen[id] = incidents.Operator{Status: o.Status, Owner: o.Owner, Note: o.Note, UpdatedAt: o.UpdatedAt, LastTS: o.LastTS}
	}
	batch := toWrite[:0]
	for _, inc := range toWrite {
		id := inc.IncidentID
		if op, ok := ops[id]; ok && e.pendingWrites[id].confirmed(op) {
			saved = append(saved, inc)
			continue
		}
		batch = append(batch, inc)
	}
	toWrite = e.reg.Reconcile(batch, seen, engineClosed, now)
	if len(toWrite) > 0 {
		if err := e.ch.InsertIncidents(ctx, toWrite); err != nil {
			slog.Warn("incidents insert", "err", err)
			retry = toWrite
		} else {
			saved = append(saved, toWrite...)
		}
	}
	if len(saved) > 0 {
		e.reg.Persisted(saved)
		e.recordTransitions(ctx, saved, engineClosed)
	}
	return saved, retry
}

func (e *engine) recordTransitions(ctx context.Context, saved []*incidents.Incident, engineClosed map[string]bool) {
	for _, inc := range saved {
		if engineClosed[inc.IncidentID] && (inc.Status == incidents.StatusClosed || inc.Status == incidents.StatusFalsePositive) {
			e.m.incidentsClosed.Add(1)
			slog.Info("incident auto-closed", "id", inc.IncidentID)
			if _, err := e.ch.AppendIncidentState(ctx, inc.IncidentID, "argus-engine", "auto_close", inc.Status, inc.Owner, "Закрыто автоматикой по правилу "+inc.RuleID, store.ClosureLabel{}); err != nil {
				e.m.stateWriteErrors.Add(1)
				slog.Error("incident auto-close state", "id", inc.IncidentID, "err", err)
			} else {
				e.personalEngine(inc, "закрыт автоматически")
			}
		}
		if engineClosed[inc.IncidentID] && inc.Status == incidents.StatusEscalated {
			reason := "Эскалировано автоматикой по правилу " + inc.RuleID + ": тишина без отзыва или ротации секрета"
			if inc.Review != "" {
				reason = "Эскалировано автоматикой по правилу " + inc.RuleID + ": " + inc.Review
			}
			if _, err := e.ch.AppendIncidentState(ctx, inc.IncidentID, "argus-engine", "auto_escalate", inc.Status, inc.Owner, reason, store.ClosureLabel{}); err != nil {
				e.m.stateWriteErrors.Add(1)
				slog.Error("incident auto-escalate state", "id", inc.IncidentID, "err", err)
				continue
			}
			e.personalEngine(inc, "эскалирован автоматически")
			e.hooks.Notify(webhook.EventEscalated, inc)
		}
	}
}
