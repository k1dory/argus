package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const agentTok = "agent-token-0123456789-0123456789-abc"

const closedCard = `{"incident":{"incident_id":"INC-7","rule_id":"r-1","rule_title":"T","level":"high","status":"false_positive",
 "owner":"OWNER-LEAK","note":"NOTE-LEAK","updated_at":"UPDATED-LEAK","similar":["INC-3 · closed · SIMILAR-LEAK"],"actor_name":"i.petrov","node":"db-01",
 "chain":["chain-row"],"new_field":"FUTURE-LEAK"},"history":[{"changed_at":"2026-08-14 04:01:40.000","status":"false_positive","reason":"HISTORY-LEAK"}],
 "verdict":{"incident_id":"INC-7","evaluated_at":"2026-08-14 04:02:00","summary_ru":"MODEL-LEAK"},"actions":[{"ts":"2026-08-14 04:05:00","detail":"ACTION-LEAK"}],"comments":[{"created_at":"2026-08-14 04:10:00.000","body":"COMMENT-LEAK"}],"first_response_at":"RESP-LEAK"}`

type triageConsole struct {
	posted map[string]any
	auth   string
	status int
	reply  string
}

func (c *triageConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/incidents/INC-7/triage":
		c.auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &c.posted)
		w.WriteHeader(c.status)
		reply := c.reply
		if reply == "" { // как консоль: подтверждение с режимом из запроса
			reply = fmt.Sprintf(`{"id":"x","incident_id":"INC-7","mode":%q}`, c.posted["mode"])
		}
		_, _ = io.WriteString(w, reply)
	case r.URL.Path == "/api/incidents/INC-7/triage":
		_, _ = io.WriteString(w, `{"incident_id":"INC-7","rule_id":"r-1","rule_title":"T","instruction":{"text":"Проверь вход. password=hunter2secret","version":"0123456789ab"}}`)
	case r.URL.Path == "/api/incidents/INC-8/triage":
		_, _ = io.WriteString(w, `{"incident_id":"INC-8","rule_id":"r-2","rule_title":"T","instruction":null}`)
	case r.URL.Path == "/api/incidents/INC-7":
		_, _ = io.WriteString(w, closedCard)
	case r.URL.Path == "/api/incidents":
		_, _ = io.WriteString(w, `{"rows":[{"incident_id":"INC-7","rule_id":"r-1","status":"STATUS-LEAK","note":"NOTE-LEAK"}],"total":1,"page":1,"pageSize":50}`)
	case r.URL.Path == "/api/incidents/trial":
		_, _ = io.WriteString(w, `{"rule_id":"r-1","agent":"agent","instruction_version":"0123456789ab","queue":{"total":2,"done":1,"incidents":["INC-7"]},"reports":[{"missed":1,"note":"REPORT-LEAK"}]}`)
	case strings.HasPrefix(r.URL.Path, "/api/v1/actors/"):
		_, _ = io.WriteString(w, `{"person":{"person_id":"p"},"incidents":[{"id":"INC-7","status":"STATUS-LEAK","rule_id":"r-1"}],"timeline":[]}`)
	default:
		http.NotFound(w, r)
	}
}

func triageSession(t *testing.T, profileName string, o triageOptions) (*session, *triageConsole) {
	t.Helper()
	con := &triageConsole{status: http.StatusCreated}
	srv := httptest.NewServer(con)
	t.Cleanup(srv.Close)
	ps, err := newProfiles(profileName, []byte("pseudonym-key-for-tests-0123456789"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(&client{base: srv.URL, token: "api-token", http: srv.Client()}, ps, o)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := server.Connect(context.Background(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return &session{t: t, cs: cs, con: &fakeConsole{}}, con
}

func (s *session) names() string {
	tools, err := s.cs.ListTools(context.Background(), nil)
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, tl := range tools.Tools {
		out = append(out, tl.Name)
	}
	return strings.Join(out, " ")
}

func TestTriageToolsByOptions(t *testing.T) {
	for _, tc := range []struct {
		o             triageOptions
		submit, queue bool
	}{{triageOptions{}, false, false}, {triageOptions{agentToken: agentTok}, true, false}, {triageOptions{agentToken: agentTok, trial: true}, true, true}} {
		s, _ := triageSession(t, profileFull, tc.o)
		n := s.names()
		if strings.Contains(n, "submit_verdict") != tc.submit || strings.Contains(n, "trial_queue") != tc.queue || !strings.Contains(n, "get_instruction") {
			t.Errorf("trial=%v, токен=%v: %s", tc.o.trial, tc.o.agentToken != "", n)
		}
	}
}

func TestTriageOptionsFrom(t *testing.T) {
	for name, tc := range map[string]struct {
		agent, trial, api string
		ok                bool
	}{
		"пусто":             {"", "", "api", true},
		"короткий":          {"short", "", "api", false},
		"равен токену API":  {agentTok, "", agentTok, false},
		"прогон без токена": {"", "1", "api", false},
		"прогон":            {agentTok, "1", "api", true},
	} {
		if _, err := triageOptionsFrom(tc.agent, tc.trial, tc.api); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestGetInstruction(t *testing.T) {
	s, _ := triageSession(t, profileFull, triageOptions{agentToken: agentTok})
	out, isErr := s.call("get_instruction", map[string]any{"id": "7"})
	if isErr || !strings.Contains(out, "Проверь вход.") || !strings.Contains(out, `"0123456789ab"`) || !strings.Contains(out, "submit_verdict") {
		t.Fatalf("инструкция: %s", out)
	}
	if strings.Contains(out, "hunter2secret") {
		t.Fatalf("секрет из инструкции ушёл в модель: %s", out)
	}
	if strings.Contains(out, untrustedNotice) {
		t.Fatal("инструкция владельца помечена как недоверенная")
	}
	out, _ = s.call("get_instruction", map[string]any{"id": "INC-8"})
	if !strings.Contains(out, noInstruction) {
		t.Fatalf("правило без инструкции: %s", out)
	}
	if _, isErr = s.call("get_instruction", map[string]any{"id": "INC-7/../../x"}); !isErr {
		t.Fatal("чужой путь принят за id")
	}
}

func verdictArgs(summary string) map[string]any {
	return map[string]any{"id": "INC-7", "instruction_version": "0123456789ab", "verdict": "false_positive", "confidence": "high",
		"summary": summary, "checks": []map[string]any{{"check": "вход", "finding": "нет"}}}
}

func TestSubmitVerdictUsesAgentTokenAndMode(t *testing.T) {
	for _, trial := range []bool{false, true} {
		s, con := triageSession(t, profileFull, triageOptions{agentToken: agentTok, trial: trial})
		if out, isErr := s.call("submit_verdict", verdictArgs("ok")); isErr {
			t.Fatal(out)
		}
		want := map[bool]string{false: "live", true: "trial"}[trial]
		if con.auth != "Bearer "+agentTok || con.posted["mode"] != want || con.posted["agent"] != "agent" {
			t.Fatalf("auth %q, тело %v", con.auth, con.posted)
		}
	}
}

func TestSubmitVerdictReportsProblems(t *testing.T) {
	s, con := triageSession(t, profileFull, triageOptions{agentToken: agentTok})
	con.status, con.reply = 422, `{"error":"invalid_verdict","detail":"исправьте поля","problems":["summary: пусто"]}`
	out, isErr := s.call("submit_verdict", verdictArgs(""))
	if !isErr || !strings.Contains(out, "summary: пусто") {
		t.Fatalf("агент не узнал, что исправить: %s", out)
	}
}

// Псевдоним из ответа MCP в тексте вывода становится настоящим именем для человека,
// а модели настоящее имя не возвращается.
func TestSubmitVerdictRestoresPseudonyms(t *testing.T) {
	s, con := triageSession(t, profileTriage, triageOptions{agentToken: agentTok})
	card, _ := s.call("get_incident", map[string]any{"id": "INC-7"})
	subj := pseudonymInText.FindString(card)
	if subj == "" || strings.Contains(card, "i.petrov") {
		t.Fatalf("нет псевдонима: %s", card)
	}
	out, isErr := s.call("submit_verdict", verdictArgs("вход сделал "+subj+", не subj-0000000000"))
	if isErr || strings.Contains(out, "i.petrov") {
		t.Fatalf("ответ модели: %s", out)
	}
	if got := con.posted["summary"]; got != "вход сделал i.petrov, не subj-0000000000" {
		t.Fatalf("в карточку ушло %q", got)
	}
}

// В прогоне ответ человека не виден ни через один инструмент — в обоих профилях.
func TestTrialHidesHumanAnswer(t *testing.T) {
	for _, profileName := range []string{profileFull, profileTriage} {
		s, _ := triageSession(t, profileName, triageOptions{agentToken: agentTok, trial: true})
		for tool, args := range map[string]map[string]any{
			"get_incident": {"id": "INC-7"}, "list_incidents": {}, "trial_queue": {"rule_id": "r-1"},
		} {
			out, isErr := s.call(tool, args)
			if isErr || !strings.Contains(out, "INC-7") {
				t.Fatalf("%s/%s: %s", profileName, tool, out)
			}
			if strings.Contains(out, "LEAK") || strings.Contains(out, "false_positive") {
				t.Errorf("%s/%s: виден ответ человека: %s", profileName, tool, out)
			}
		}
		if out, isErr := s.call("list_incidents", map[string]any{"status": "false_positive"}); !isErr {
			t.Errorf("%s: фильтр по статусу раскрывает ответ: %s", profileName, out)
		}
	}
	s, _ := triageSession(t, profileFull, triageOptions{agentToken: agentTok, trial: true})
	if out, isErr := s.call("get_actor", map[string]any{"person_id": "p"}); isErr || strings.Contains(out, "LEAK") || !strings.Contains(out, "INC-7") {
		t.Errorf("get_actor: %s", out)
	}
	// Обычный режим ничего не скрывает.
	s, _ = triageSession(t, profileFull, triageOptions{})
	if out, _ := s.call("get_incident", map[string]any{"id": "INC-7"}); !strings.Contains(out, "HISTORY-LEAK") {
		t.Errorf("обычная карточка урезана: %s", out)
	}
}
