package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/notify"
	"github.com/devitex-soft/argus/engine/internal/respond"
)

func TestWorkflowUnassign(t *testing.T) {
	for name, c := range map[string]struct {
		status, owner, actor, role string
		wantStatus                 string
		wantErr                    bool
	}{
		"админ снимает из работы":       {incidents.StatusInProgress, "anna", "admin", "admin", incidents.StatusNew, false},
		"админ снимает ждущего":         {incidents.StatusWaitingOwner, "anna", "admin", "admin", incidents.StatusNew, false},
		"админ снимает с нового":        {incidents.StatusNew, "anna", "admin", "admin", incidents.StatusNew, false},
		"наблюдение без человека":       {incidents.StatusObserving, "anna", "admin", "admin", incidents.StatusNew, false},
		"эскалация сохраняется":         {incidents.StatusEscalated, "anna", "admin", "admin", incidents.StatusEscalated, false},
		"ответственный отказывается":    {incidents.StatusInProgress, "anna", "anna", "analyst", incidents.StatusNew, false},
		"чужой аналитик":                {incidents.StatusInProgress, "anna", "bob", "analyst", "", true},
		"нет ответственного":            {incidents.StatusNew, "", "admin", "admin", "", true},
		"завершённый не трогаем":        {incidents.StatusClosed, "anna", "admin", "admin", "", true},
		"ложное срабатывание завершено": {incidents.StatusFalsePositive, "anna", "anna", "analyst", "", true},
	} {
		inc := &incidents.Incident{Status: c.status, Owner: c.owner}
		status, owner, err := workflowDecision(inc, workflowRequest{Actor: c.actor, Role: c.role, Kind: "unassign"})
		if c.wantErr {
			if err == nil {
				t.Errorf("%s: переход принят: %q %q", name, status, owner)
			}
			continue
		}
		if err != nil || status != c.wantStatus || owner != "" {
			t.Errorf("%s: %q %q %v", name, status, owner, err)
		}
	}
	inc := &incidents.Incident{Status: incidents.StatusInProgress, Owner: "anna"}
	if _, _, err := workflowDecision(inc, workflowRequest{Actor: "admin", Role: "admin", Kind: "unassign", Label: secLabel("malicious")}); err == nil {
		t.Error("метка при снятии принята")
	}
	if _, _, err := workflowDecision(inc, workflowRequest{Actor: "admin", Role: "admin", Kind: "unassign", Reason: strings.Repeat("Я", 2001)}); err == nil {
		t.Error("причина длиннее 2000 символов принята")
	}
}

// instantPersonal — уведомитель с нулевыми окнами (ящик уходит на первом Flush)
// и адресами из карты вместо ClickHouse.
func instantPersonal(t *testing.T, contacts map[string]string) (*personalNotifier, *smtpFake) {
	t.Helper()
	smtp := newSMTPFake(t)
	host, port := smtp.hostPort()
	p := newPersonalNotifier(notify.NewPersonalEmail(host, port, "argus@test", "", "", false, 100), "https://argus.test/",
		func(context.Context) (map[string]string, error) { return contacts, nil })
	p.digest = notify.NewPersonalDigest(time.Nanosecond, time.Nanosecond)
	return p, smtp
}

func flushNow(t *testing.T, p *personalNotifier) []notify.PersonalMessage {
	t.Helper()
	time.Sleep(time.Millisecond)
	return p.digest.Flush(p.console)
}

func TestPersonalTransitionRecipients(t *testing.T) {
	p, _ := instantPersonal(t, nil)
	e := &engine{personal: p}
	prev := &incidents.Incident{IncidentID: "INC-5", RuleTitle: "Подбор пароля", Status: incidents.StatusInProgress, Owner: "anna"}

	// Передача администратором: снятому и новому — каждому своё письмо.
	e.personalTransition(prev, workflowRequest{Actor: "admin", Kind: "assign"}, incidents.StatusWaitingOwner, "bob")
	got := map[string]notify.PersonalMessage{}
	for _, m := range flushNow(t, p) {
		got[m.Recipient] = m
	}
	if len(got) != 2 || !strings.Contains(got["anna"].Body, "инцидент передан bob") || !strings.Contains(got["bob"].Body, "вам назначен инцидент") {
		t.Fatalf("передача: %+v", got)
	}
	if !strings.Contains(got["bob"].Body, "https://argus.test/incidents/INC-5") || !strings.Contains(got["bob"].Body, "изменил: admin") {
		t.Fatalf("ссылка и автор: %s", got["bob"].Body)
	}

	// Снятие администратором — письмо снятому.
	e.personalTransition(prev, workflowRequest{Actor: "admin", Kind: "unassign"}, incidents.StatusNew, "")
	msgs := flushNow(t, p)
	if len(msgs) != 1 || msgs[0].Recipient != "anna" || !strings.Contains(msgs[0].Body, "вы сняты с инцидента") || !strings.Contains(msgs[0].Body, "статус: новый") {
		t.Fatalf("снятие: %+v", msgs)
	}

	// Действия самого ответственного — без писем.
	e.personalTransition(prev, workflowRequest{Actor: "anna", Kind: "unassign"}, incidents.StatusNew, "")
	e.personalTransition(prev, workflowRequest{Actor: "anna", Kind: "status"}, incidents.StatusObserving, "anna")
	e.personalTransition(&incidents.Incident{IncidentID: "INC-6", Status: incidents.StatusNew}, workflowRequest{Actor: "anna", Kind: "take"}, incidents.StatusInProgress, "anna")
	if msgs := flushNow(t, p); len(msgs) != 0 {
		t.Fatalf("свои действия не уведомляют: %+v", msgs)
	}

	// Первое назначение без прежнего ответственного.
	e.personalTransition(&incidents.Incident{IncidentID: "INC-7", Status: incidents.StatusNew}, workflowRequest{Actor: "admin", Kind: "assign"}, incidents.StatusNew, "anna")
	if msgs := flushNow(t, p); len(msgs) != 1 || msgs[0].Recipient != "anna" {
		t.Fatalf("первое назначение: %+v", msgs)
	}
}

func TestPersonalEngineOnlyOwned(t *testing.T) {
	p, _ := instantPersonal(t, nil)
	e := &engine{personal: p}
	e.personalEngine(&incidents.Incident{IncidentID: "INC-1", Status: incidents.StatusNew, EventCount: 3}, "новые события")
	e.personalEngine(&incidents.Incident{IncidentID: "INC-2", Owner: "anna", Status: incidents.StatusInProgress, EventCount: 9, ActorName: "203.0.113.5", Chain: []string{"сырой текст события"}}, "новые события")
	msgs := flushNow(t, p)
	if len(msgs) != 1 || msgs[0].Recipient != "anna" {
		t.Fatalf("письмо только ответственному: %+v", msgs)
	}
	body := msgs[0].Body
	if !strings.Contains(body, "событий всего: 9") || !strings.Contains(body, "изменил: ARGUS") {
		t.Fatalf("тело: %s", body)
	}
	// В письме только собственные поля ARGUS: ни субъекта, ни цепочки событий.
	if strings.Contains(body, "203.0.113.5") || strings.Contains(body, "сырой текст") {
		t.Fatalf("в письмо попали данные событий: %s", body)
	}
	var nilEngine engine
	nilEngine.personalEngine(&incidents.Incident{IncidentID: "INC-3", Owner: "anna"}, "x") // без SMTP — без паники
	nilEngine.flushPersonal(context.Background())
}

func TestFlushPersonalSendsToProfileAddress(t *testing.T) {
	p, smtp := instantPersonal(t, map[string]string{"anna": "anna@example.org", "eve": "eve@example.org\r\nBcc: x@y"})
	e := &engine{personal: p}
	e.personal.digest.Add("anna", notify.PersonalChange{IncidentID: "INC-1", What: "вам назначен инцидент", By: "admin", Urgent: true})
	e.personal.digest.Add("bob", notify.PersonalChange{IncidentID: "INC-2", What: "вам назначен инцидент", By: "admin", Urgent: true})
	e.personal.digest.Add("eve", notify.PersonalChange{IncidentID: "INC-3", What: "вам назначен инцидент", By: "admin", Urgent: true})
	time.Sleep(time.Millisecond)
	e.flushPersonal(context.Background())
	m := smtp.wait(t)
	if m.subject != "[ARGUS] INC-1: вам назначен инцидент" {
		t.Fatalf("письмо anna: %+v", m)
	}
	select {
	case extra := <-smtp.got:
		t.Fatalf("без адреса или с некорректным адресом писем нет: %+v", extra)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestValidEmail(t *testing.T) {
	for addr, ok := range map[string]bool{
		"anna@example.org": true, "": false, "Anna <anna@example.org>": false, "a@x, b@x": false,
		"a@x\r\nBcc: b@x": false, "not-an-address": false, strings.Repeat("a", 250) + "@x.ru": false,
	} {
		if validEmail(addr) != ok {
			t.Errorf("%q: ожидалось %v", addr, ok)
		}
	}
}

// Снятие через HTTP: переход пишется с пустым владельцем, снятый ответственный
// получает письмо на адрес из console_user_contacts.
func TestWorkflowUnassignHTTPNotifiesOwner(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	smtp := newSMTPFake(t)
	host, port := smtp.hostPort()
	e.personal = newPersonalNotifier(notify.NewPersonalEmail(host, port, "argus@test", "", "", false, 100), "", e.ch.UserEmails)
	e.personal.digest = notify.NewPersonalDigest(time.Nanosecond, time.Nanosecond)
	f.selects["FROM incidents_current WHERE incident_id ="] = `{"incident_id":"INC-1","rule_id":"test-disk","rule_title":"Диск","status":"in_progress","owner":"anna"}`
	f.selects["max(revision)"] = `{"revision":"2"}`
	f.selects["FROM console_user_contacts"] = `{"name":"anna","email":"anna@example.org"}` + "\n" + `{"name":"bob","email":"bob@example.org"}` + "\n"
	code, resp := do(t, e.handler(), http.MethodPost, "/incidents/INC-1/workflow", e.token, `{"actor":"admin","role":"admin","kind":"unassign"}`)
	if code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", code, resp)
	}
	rows := f.rows("incident_state_events")
	var row map[string]any
	if len(rows) != 1 || json.Unmarshal([]byte(rows[0]), &row) != nil || row["kind"] != "unassign" || row["owner"] != "" || row["status"] != incidents.StatusNew || row["actor"] != "admin" {
		t.Fatalf("переход: %v", rows)
	}
	time.Sleep(time.Millisecond)
	e.flushPersonal(context.Background())
	m := smtp.wait(t)
	if m.subject != "[ARGUS] INC-1: вы сняты с инцидента" || !strings.Contains(m.body, "INC-1 · Диск") {
		t.Fatalf("письмо: %+v", m)
	}
	// Аналитик не может снять чужого ответственного.
	code, _ = do(t, e.handler(), http.MethodPost, "/incidents/INC-1/workflow", e.token, `{"actor":"bob","role":"analyst","kind":"unassign"}`)
	if code != http.StatusConflict {
		t.Fatalf("чужой аналитик: HTTP %d", code)
	}
}

func TestUserEmailsSkipsCleared(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	f.selects["FROM console_user_contacts"] = `{"name":"anna","email":"anna@example.org"}` + "\n" + `{"name":"bob","email":""}` + "\n"
	got, err := e.ch.UserEmails(context.Background())
	if err != nil || len(got) != 1 || got["anna"] != "anna@example.org" {
		t.Fatalf("%v %v", got, err)
	}
}

// Новые события по инциденту с ответственным попадают в его ящик; новый
// инцидент без ответственного личных писем не порождает.
func TestCycleUpdateNotifiesOwner(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	p, _ := instantPersonal(t, nil)
	e.personal = p
	buf := retryEvents()
	e.cycle(t.Context(), e.current(), buf)
	rows := f.rows("incidents")
	var created struct {
		ID string `json:"incident_id"`
	}
	if len(rows) != 1 || json.Unmarshal([]byte(rows[0]), &created) != nil || created.ID == "" {
		t.Fatalf("инцидент не создан: %v", rows)
	}
	if msgs := flushNow(t, p); len(msgs) != 0 {
		t.Fatalf("новый инцидент без ответственного: %+v", msgs)
	}
	f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"` + created.ID + `","status":"in_progress","owner":"anna","note":"","last_ts":"2026-09-10 10:00:00.000","event_count":1,"updated_max":"2026-09-10 10:00:05.000"}`
	next := *buf[0]
	next.TS = "2026-09-10 10:01:00.000"
	e.cycle(t.Context(), e.current(), append(buf, &next))
	msgs := flushNow(t, p)
	if len(msgs) != 1 || msgs[0].Recipient != "anna" || !strings.Contains(msgs[0].Body, created.ID) || !strings.Contains(msgs[0].Body, "новые события; событий всего: 2") {
		t.Fatalf("обновление ответственному: %+v", msgs)
	}
}
