package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/store"
	"github.com/devitex-soft/argus/engine/internal/webhook"
)

type workflowRequest struct {
	Actor  string `json:"actor"`
	Role   string `json:"role"`
	Kind   string `json:"kind"` // take | assign | unassign | status
	Status string `json:"status"`
	Owner  string `json:"owner"`
	Reason string `json:"reason"`
	// Label — ответ человека, только при завершении (closed, false_positive).
	Label      *closureLabel    `json:"label,omitempty"`
	Exceptions []eval.Exception `json:"exceptions,omitempty"`
}

type workflowResult struct {
	store.IncidentStateEvent
	ConfirmedExceptions []string `json:"confirmed_exceptions,omitzero"`
}

var errIncidentMissing = errors.New("инцидент не найден")

type workflowUserError string

func (e workflowUserError) Error() string { return string(e) }
func isWorkflowUserError(err error) bool {
	var userErr workflowUserError
	return errors.As(err, &userErr)
}

func workflowDecision(inc *incidents.Incident, in workflowRequest) (status, owner string, err error) {
	if inc == nil {
		return "", "", errIncidentMissing
	}
	if in.Actor == "" || len(in.Actor) > 120 || (in.Role != "analyst" && in.Role != "admin") {
		return "", "", workflowUserError("некорректный пользователь")
	}
	if inc.Status == incidents.StatusClosed || inc.Status == incidents.StatusFalsePositive {
		return "", "", workflowUserError("инцидент уже завершён")
	}
	if in.Kind != "status" && in.Label != nil {
		return "", "", workflowUserError("метка ставится только при завершении")
	}
	if len(in.Exceptions) > 0 {
		if in.Kind != "status" || in.Status != incidents.StatusFalsePositive || inc.RuleID == "" {
			return "", "", workflowUserError("исключения допустимы только при ложном срабатывании правила")
		}
		seen := make(map[string]bool)
		for _, x := range in.Exceptions {
			if !eval.ExceptionFieldAllowed(x.Field) || seen[x.Field] || strings.TrimSpace(x.Value) == "" {
				return "", "", workflowUserError("некорректное исключение")
			}
			seen[x.Field] = true
		}
	}
	switch in.Kind {
	case "take":
		if inc.Owner != "" && inc.Owner != in.Actor {
			return "", "", workflowUserError("инцидент назначен другому аналитику")
		}
		if inc.Owner == in.Actor && inc.Status == incidents.StatusInProgress {
			return "", "", workflowUserError("инцидент уже в работе")
		}
		return incidents.StatusInProgress, in.Actor, nil
	case "assign":
		if in.Role != "admin" {
			return "", "", workflowUserError("назначение доступно администратору")
		}
		if in.Owner == "" || len(in.Owner) > 120 || in.Owner == inc.Owner || strings.ContainsAny(in.Owner, "\r\n") {
			return "", "", workflowUserError("некорректный новый ответственный")
		}
		if inc.Status == incidents.StatusNew {
			return incidents.StatusNew, in.Owner, nil
		}
		return incidents.StatusWaitingOwner, in.Owner, nil
	case "unassign":
		// Снять ответственного может администратор или сам ответственный
		// (отказ от инцидента). Инцидент возвращается в очередь без владельца:
		// «в работе», «ждёт ответственного» и «наблюдение» без человека не имеют
		// смысла и становятся «новым». Эскалация остаётся: это решение о
		// важности, а не о том, кто разбирает, и автоматика не должна
		// эскалировать его повторно (Sweep не трогает escalated).
		if inc.Owner == "" {
			return "", "", workflowUserError("у инцидента нет ответственного")
		}
		if in.Role != "admin" && inc.Owner != in.Actor {
			return "", "", workflowUserError("снять ответственного может администратор или сам ответственный")
		}
		if utf8.RuneCountInString(strings.TrimSpace(in.Reason)) > 2000 {
			return "", "", workflowUserError("причина длиннее 2000 символов")
		}
		if inc.Status == incidents.StatusEscalated {
			return incidents.StatusEscalated, "", nil
		}
		return incidents.StatusNew, "", nil
	case "status":
		if inc.Owner != in.Actor || inc.Status == incidents.StatusNew || inc.Status == incidents.StatusWaitingOwner {
			return "", "", workflowUserError("сначала возьмите инцидент на себя")
		}
		switch in.Status {
		case incidents.StatusEscalated, incidents.StatusInProgress, incidents.StatusObserving, incidents.StatusClosed, incidents.StatusFalsePositive:
			if in.Status == incidents.StatusClosed || in.Status == incidents.StatusFalsePositive {
				reason := strings.TrimSpace(in.Reason)
				if size := utf8.RuneCountInString(reason); size < 10 || size > 2000 {
					return "", "", workflowUserError("для завершения укажите причину от 10 до 2000 символов")
				}
			}
			if inc.Status == in.Status {
				return "", "", workflowUserError("статус не изменился")
			}
			if err := validateLabel(inc, in.Status, in.Label); err != nil {
				return "", "", err
			}
			return in.Status, in.Actor, nil
		default:
			return "", "", workflowUserError("некорректный статус")
		}
	default:
		return "", "", workflowUserError("неизвестная операция")
	}
}

func (e *engine) transitionIncident(ctx context.Context, id string, in workflowRequest) (workflowResult, error) {
	e.workflowMu.Lock()
	defer e.workflowMu.Unlock()
	inc, err := e.ch.CurrentIncident(ctx, id)
	if err != nil {
		return workflowResult{}, err
	}
	status, owner, err := workflowDecision(inc, in)
	if err != nil {
		return workflowResult{}, err
	}
	event, err := e.ch.AppendIncidentState(ctx, id, in.Actor, in.Kind, status, owner, strings.TrimSpace(in.Reason), storeLabel(inc, in.Label))
	if err != nil {
		return workflowResult{}, err
	}
	result := workflowResult{IncidentStateEvent: event}
	e.personalTransition(inc, in, status, owner)
	// Без исключений сохраняем прежний ответ. Пустой массив означает,
	// что исключения запрошены, но ни одно не подтверждено.
	if len(in.Exceptions) > 0 {
		result.ConfirmedExceptions = make([]string, 0, len(in.Exceptions))
	}
	// Не выпускаем workflowMu до завершения всех попыток. Корреляция увидит
	// закрытие только после записи исключений. Сбой отдельной записи не
	// отменяет уже подтверждённый переход, консоль покажет пропущенные поля.
	for _, x := range in.Exceptions {
		if err := e.ch.InsertRuleException(ctx, inc.RuleID, id, in.Actor, x); err != nil {
			slog.Warn("incident exception unconfirmed", "id", id, "field", x.Field, "err", err)
			continue
		}
		if e.confirmedExceptions == nil {
			e.confirmedExceptions = make(map[ruleException]time.Time)
		}
		e.confirmedExceptions[ruleException{inc.RuleID, x}] = time.Now()
		result.ConfirmedExceptions = append(result.ConfirmedExceptions, x.Field)
	}
	// В очередь попадают только подтверждённые переходы. Для повторной
	// классификации новых событий важен last_ts исходного снимка.
	if e.operatorChanges == nil {
		e.operatorChanges = make(map[string]incidents.Operator)
	}
	e.operatorChanges[id] = incidents.Operator{Status: status, Owner: owner, Note: inc.Note, LastTS: inc.LastTS, UpdatedAt: event.ChangedAt}
	if status == incidents.StatusEscalated && inc.Status != incidents.StatusEscalated {
		esc := *inc
		esc.Status, esc.Owner = status, owner
		e.hooks.Notify(webhook.EventEscalated, &esc)
	}
	return result, nil
}

type ruleException struct {
	ruleID string
	x      eval.Exception
}

// При сбое чтения используем только недавно подтверждённые исключения.
// Длительная недоступность БД не должна навсегда скрыть сработки после отзыва.
const exceptionFallbackTTL = 5 * time.Minute

func (e *engine) cycleExceptions(ctx context.Context) (map[string][]eval.Exception, bool) {
	e.workflowMu.Lock()
	e.reg.SyncOperators(e.operatorChanges)
	e.operatorChanges = nil
	cache := e.confirmedExceptions
	e.confirmedExceptions = nil
	e.workflowMu.Unlock()

	// Не держим workflowMu во время SELECT. Подтверждения, поступившие
	// во время чтения, попадут в отдельную карту и переживут старый снимок.
	exc, err := e.ch.Exceptions(ctx)
	now := time.Now()
	if err == nil {
		exc = eval.SanitizeExceptions(exc, e.warnException)
		cache = make(map[ruleException]time.Time)
		for id, xs := range exc {
			for _, x := range xs {
				cache[ruleException{id, x}] = now
			}
		}
	} else {
		slog.Warn("exceptions", "err", err)
		exc = make(map[string][]eval.Exception)
		for k, at := range cache {
			if now.Sub(at) >= exceptionFallbackTTL {
				delete(cache, k)
				continue
			}
			exc[k.ruleID] = append(exc[k.ruleID], k.x)
		}
	}

	e.workflowMu.Lock()
	for k, at := range e.confirmedExceptions {
		if cache == nil {
			cache = make(map[ruleException]time.Time)
		}
		if _, ok := cache[k]; !ok {
			exc[k.ruleID] = append(exc[k.ruleID], k.x)
		}
		cache[k] = at
	}
	e.confirmedExceptions = cache
	e.workflowMu.Unlock()
	return exc, err == nil
}
