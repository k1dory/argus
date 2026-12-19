package main

import (
	"context"
	"errors"
	"log/slog"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/notify"
)

// Личные уведомления ответственному: письмо через тот же SMTP, что и общий
// канал, на адрес из профиля пользователя консоли (console_user_contacts).
// Уходят при изменении инцидента, сделанном не самим ответственным:
// назначение, передача, снятие, автозакрытие и автоэскалация, новые события
// от корреляции. Снятому и новому ответственному — каждому своё.
const (
	personalUrgentWindow = time.Minute      // действие человека: письмо в течение минуты
	personalCalmWindow   = 15 * time.Minute // только корреляция: не чаще письма в 15 минут
	personalPerMinute    = 10               // свой лимит писем, общий канал SOC не страдает
	personalContactsTTL  = time.Minute      // адреса перечитываются не чаще раза в минуту
	engineActor          = "ARGUS"
)

type personalNotifier struct {
	mail    *notify.Email
	digest  *notify.PersonalDigest
	console string // ARGUS_CONSOLE_URL без «/» в конце
	load    func(context.Context) (map[string]string, error)

	mu       sync.Mutex
	contacts map[string]string
	loadedAt time.Time
}

func newPersonalNotifier(mail *notify.Email, consoleURL string, load func(context.Context) (map[string]string, error)) *personalNotifier {
	if mail == nil || load == nil {
		return nil
	}
	return &personalNotifier{
		mail: mail, load: load,
		digest:  notify.NewPersonalDigest(personalUrgentWindow, personalCalmWindow),
		console: strings.TrimRight(strings.TrimSpace(consoleURL), "/"),
	}
}

// emails — адреса с кэшем; при ошибке чтения остаётся прежний снимок.
func (p *personalNotifier) emails(ctx context.Context) map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.contacts != nil && time.Since(p.loadedAt) < personalContactsTTL {
		return p.contacts
	}
	got, err := p.load(ctx)
	if err != nil {
		slog.Warn("personal notify: контакты не прочитаны", "err", err)
		return p.contacts
	}
	p.contacts, p.loadedAt = got, time.Now()
	return got
}

// validEmail — один адрес без имени и угловых скобок: из таблицы он уходит в
// RCPT и заголовок To.
func validEmail(s string) bool {
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n,<> ") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == ""
}

// personalTransition — изменение оператора (workflow): письма прежнему и
// новому ответственному, если изменил не он сам.
func (e *engine) personalTransition(prev *incidents.Incident, in workflowRequest, status, owner string) {
	if e.personal == nil || prev == nil {
		return
	}
	old := prev.Owner
	base := notify.PersonalChange{IncidentID: prev.IncidentID, Title: prev.RuleTitle, Status: status, By: in.Actor, Urgent: true}
	if old != "" && old != in.Actor && old != owner {
		c := base
		if owner == "" {
			c.What = "вы сняты с инцидента"
		} else {
			c.What = "инцидент передан " + owner
		}
		e.personal.digest.Add(old, c)
	}
	if owner != "" && owner != in.Actor && owner != old {
		c := base
		c.What = "вам назначен инцидент"
		e.personal.digest.Add(owner, c)
	}
	if owner != "" && owner == old && owner != in.Actor && status != prev.Status {
		c := base
		c.What = "статус изменён"
		e.personal.digest.Add(owner, c)
	}
}

// personalEngine — изменение от движка по инциденту с ответственным.
func (e *engine) personalEngine(inc *incidents.Incident, what string) {
	if e.personal == nil || inc == nil || inc.Owner == "" {
		return
	}
	e.personal.digest.Add(inc.Owner, notify.PersonalChange{
		IncidentID: inc.IncidentID, Title: inc.RuleTitle, Status: inc.Status,
		What: what, By: engineActor, Events: inc.EventCount,
	})
}

// flushPersonal — письма по истёкшим окнам; отправка — вне главного цикла.
func (e *engine) flushPersonal(ctx context.Context) {
	if e.personal == nil {
		return
	}
	msgs := e.personal.digest.Flush(e.personal.console)
	if len(msgs) == 0 {
		return
	}
	go func() {
		ctx := context.WithoutCancel(ctx)
		contacts := e.personal.emails(ctx)
		for _, m := range msgs {
			addr := contacts[m.Recipient]
			if !validEmail(addr) {
				// Нет адреса в профиле — сотрудник личные письма не получает.
				slog.Debug("personal notify: нет адреса", "user", m.Recipient)
				continue
			}
			if err := e.personal.mail.SendTo(ctx, []string{addr}, m.Subject, m.Body); err != nil {
				if errors.Is(err, notify.ErrRateLimited) {
					e.m.notifySuppressed.Add(1)
				}
				slog.Warn("personal notify", "user", m.Recipient, "err", err)
			}
		}
	}()
}
