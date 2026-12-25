package main

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/triage/redact"
)

// answers — консоль, отвечающая кодом 200 (POST — 201) заданным телом; резолв алиаса — отдельно.
func answers(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = io.WriteString(w, body)
	}
}

// callWith — вызов инструмента, на который консоль отвечает телом body. get_actor в triage
// принимает только псевдоним, поэтому там модель сначала видит его в карточке, а резолв
// приводит к персоне из args.
func callWith(t *testing.T, profileName, tool, body string, args map[string]any) (string, bool) {
	t.Helper()
	if tool != "get_actor" || profileName != profileTriage {
		return sessionTo(t, answers(body), profileName).call(tool, args)
	}
	s := sessionTo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/incidents/INC-7":
			_, _ = io.WriteString(w, `{"incident":{"incident_id":"INC-7","rule_id":"r-1","actor_name":"i.petrov"}}`)
		case r.URL.Path == "/api/v1/actors":
			_ = json.NewEncoder(w).Encode(map[string]any{"alias": jsConsoleTrim(r.URL.Query().Get("alias")), "status": "resolved", "matches": []any{map[string]any{"person_id": args["person_id"]}}})
		default:
			_, _ = io.WriteString(w, body)
		}
	}), profileName)
	card, _ := s.call("get_incident", map[string]any{"id": "INC-7"})
	return s.call("get_actor", map[string]any{"alias": pseudonymInText.FindString(card)})
}

// Ответ с кодом 200, но не по существу, — ошибка, а не «ничего не найдено», в обоих профилях.
func TestMalformedAnswerIsError(t *testing.T) {
	list := func(key string, more ...string) []string {
		out := []string{`{"` + key + `":false}`, `{"` + key + `":null}`, `{"` + key + `":{}}`, `{"` + key + `":"x"}`, `{"` + key + `":[1]}`, `{"` + key + `":[null]}`,
			`{"` + key + `":[{"error":"upstream unavailable"}]}`, `{"` + key + `":[],"error":"upstream unavailable"}`}
		return append(out, more...)
	}
	const passport = `{"person":{"person_id":"p"},"timeline":[],"incidents":[]`
	for tool, bodies := range map[string][]string{
		"search_events":  list("rows", `{"rows":[{"time":"2026-08-14 04:01:38"},{"time":5}]}`),
		"search_alerts":  list("rows", `{"rows":[{"time":""}]}`),
		"get_log":        list("items", `{"items":[{"ts":1}]}`, `{"items":[{"time":"2026-08-14 04:01:38"}]}`),
		"list_incidents": list("rows", `{"rows":[{"incident_id":"INC-7"}]}`, `{"rows":[{"incident_id":"x","rule_id":"r-1"}]}`, `{"rows":[{"incident_id":7,"rule_id":"r-1"}]}`),
		"sources_health": list("sources", `{"sources":[{"source":1}]}`),
		"get_incident": {`{"incident":{"error":"upstream unavailable"}}`, `{"incident":{}}`, `{"incident":[]}`, `{"incident":false}`, `{"incident":null}`, `{"incident":"INC-7"}`,
			`{"incident":{"incident_id":"INC-8","rule_id":"r-1"}}`, `{"incident":{"incident_id":7,"rule_id":"r-1"}}`, `{"incident":{"incident_id":"INC-7"}}`,
			`{"incident":{"incident_id":"INC-7","rule_id":"r-1"},"error":"upstream unavailable"}`},
		"get_instruction": {`{"incident_id":"INC-8","rule_id":"r-1","instruction":null}`, `{"incident_id":"INC-7","instruction":null}`, `{"incident_id":"INC-7","rule_id":"r-1"}`,
			`{"incident_id":"INC-7","rule_id":"r-1","instruction":false}`, `{"incident_id":"INC-7","rule_id":"r-1","instruction":{}}`,
			`{"incident_id":"INC-7","rule_id":"r-1","instruction":{"text":"x"}}`, `{"incident_id":"INC-7","rule_id":"r-1","instruction":{"text":"","version":"0123456789ab"}}`,
			`{"incident_id":"INC-7","rule_id":"r-1","instruction":null,"error":"upstream unavailable"}`},
		"trial_queue": {`{"queue":{"error":"upstream unavailable"}}`, `{"rule_id":"r-1","instruction_version":"","queue":false}`, `{"rule_id":"r-1","instruction_version":"","queue":{}}`,
			`{"rule_id":"r-1","instruction_version":"","queue":{"total":1,"done":0,"incidents":false}}`, `{"rule_id":"r-1","instruction_version":"","queue":{"total":1,"done":0,"incidents":["x"]}}`,
			`{"rule_id":"r-1","instruction_version":"","queue":{"total":"1","done":0,"incidents":[]}}`, `{"rule_id":"r-2","instruction_version":"","queue":{"total":0,"done":0,"incidents":[]}}`,
			`{"rule_id":"r-1","queue":{"total":0,"done":0,"incidents":[]}}`},
		"get_actor": {`{"person":{"error":"upstream unavailable"}}`, `{"person":false}`, `{"person":{"person_id":"p"}}`, `{"person":{"person_id":"q"},"timeline":[],"incidents":[]}`,
			`{"person":{"person_id":"p"},"timeline":false,"incidents":[]}`, `{"person":{"person_id":"p"},"timeline":[{"error":"x"}],"incidents":[]}`,
			`{"person":{"person_id":"p"},"timeline":[],"incidents":[{"error":"x"}]}`, passport + `,"logins":false}`, passport + `,"logins":[{"error":"upstream unavailable"}]}`, passport + `,"network":[1]}`, passport + `,"error":"upstream unavailable"}`},
		"submit_verdict": {`{"id":"x","incident_id":"INC-8","mode":"trial"}`, `{"id":"x","incident_id":7,"mode":"trial"}`, `{"id":{},"incident_id":"INC-7","mode":"trial"}`, `{"id":"x","mode":"trial"}`},
	} {
		for _, profileName := range []string{profileFull, profileTriage} {
			for _, body := range bodies {
				if out, isErr := callWith(t, profileName, tool, body, everyTool[tool]); !isErr {
					t.Errorf("%s/%s: %s принято за ответ: %s", profileName, tool, body, strings.TrimPrefix(out, untrustedNotice))
				}
			}
		}
	}
	for tool := range everyTool { // новый инструмент не остаётся без проверки
		if out, isErr := sessionTo(t, answers(`{"data":[]}`), profileFull).call(tool, everyTool[tool]); !isErr {
			t.Errorf("%s: %s", tool, out)
		}
	}
}

const minimalPassport = `{"person":{"person_id":"p"},"timeline":[],"incidents":[]}`

func actorConsole(resolve, passport string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/actors" {
			_, _ = io.WriteString(w, resolve)
			return
		}
		_, _ = io.WriteString(w, passport)
	}
}

func TestMalformedResolveIsError(t *testing.T) {
	for _, resolve := range []string{
		`{"alias":"a","matches":[]}`, `{"alias":"a","status":"unbound"}`, `{"alias":"a","status":"unbound","matches":false}`, `{"alias":"a","status":"error","matches":[]}`,
		`{"status":"unbound","matches":[]}`, `{"alias":"b","status":"unbound","matches":[]}`, `{"alias":"a","status":"resolved","matches":[]}`,
		`{"alias":"a","status":"resolved","matches":[{"error":"x"}]}`, `{"alias":"a","status":"unbound","matches":[{"person_id":"p"}]}`,
		`{"alias":"a","status":"ambiguous","matches":[{"person_id":"p"}]}`, `{"alias":"a","status":"unbound","matches":[],"error":"upstream unavailable"}`,
	} {
		if out, isErr := sessionTo(t, actorConsole(resolve, minimalPassport), profileFull).call("get_actor", map[string]any{"alias": "a"}); !isErr {
			t.Errorf("%s принято за ответ: %s", resolve, strings.TrimPrefix(out, untrustedNotice))
		}
	}
}

// Настоящие ответы консоли, включая самые короткие: пустые списки, null, неизвестные поля,
// незагруженные разделы паспорта, id в другом регистре.
func TestRealAnswersAreAccepted(t *testing.T) {
	const emptySearch = `{"rows":[],"total":0,"total_exact":true,"has_more":false,"page":1,"pageSize":50,"series":[],"facets":[],"facets_sample":null,"incomplete":["facets"],"notice":null,"error":null,"ms":4}`
	const export = `{"query":{"index":"events","q":"","range":"24h","page":1,"showMuted":false},"rows":[{"time":"2026-08-14 04:01:38.000","severity":0,"source":"","actor_name":"","attributes":"{}"}],"exported_at":"2026-08-14T05:00:00.000Z"}`
	type call struct {
		body string
		args map[string]any // nil — из everyTool
	}
	for tool, calls := range map[string][]call{
		"search_events": {{emptySearch, nil}, {searchBody, nil}, {export, map[string]any{"limit": 5}}},
		"search_alerts": {{emptySearch, nil}, {`{"rows":[{"time":"2026-08-14 04:01:38","rule_level":3,"rule_id":5710,"srcip":"","groups":""}],"total":1,"error":null}`, nil}},
		"get_log":       {{`{"items":[],"count":0}`, nil}, {logBody, nil}},
		"list_incidents": {{`{"rows":[],"total":0,"page":1,"pageSize":50}`, nil},
			{`{"rows":[{"incident_id":"INC-5","rule_id":"r-1","owner":"","note":"","similar":[],"enrichment":[],"group_by":null,"taken":0,"future":{"a":1}}],"total":1,"page":1,"pageSize":50}`, nil}},
		"sources_health": {{`{"sources":[],"omitted":0,"checked_at":"2026-08-14T05:00:00.000Z"}`, nil},
			{`{"sources":[{"source":"","source_class":"","last_ts":"","gap_sec":null}],"omitted":2,"checked_at":"2026-08-14T05:00:00.000Z"}`, nil}},
		"get_incident": {{cardBody, nil}, {`{"incident":{"incident_id":"INC-7","rule_id":"r-1"},"first_response_at":null,"history":[],"verdict":null,"verdict_hidden":true,"actions":[],"comments":[]}`, nil},
			{`{"incident":{"incident_id":"INC-7","rule_id":"r-1"}}`, map[string]any{"id": "inc-007"}}, {`{"incident":{"incident_id":"inc-007","rule_id":"r-1"}}`, map[string]any{"id": "7"}}},
		"get_instruction": {{`{"incident_id":"INC-7","rule_id":"r-1","rule_title":"","instruction":null}`, nil},
			{`{"incident_id":"INC-7","rule_id":"r-1","rule_title":"T","instruction":{"text":"x","version":"0123456789ab","lang":"ru"}}`, map[string]any{"id": "inc-7"}}},
		"trial_queue": {{`{"rule_id":"r-1","agent":"agent","instruction_version":"","queue":{"total":0,"done":0,"incidents":[]},"reports":[]}`, nil},
			{`{"rule_id":"r-1","agent":"agent","instruction_version":"0123456789ab","queue":{"total":2,"done":1,"incidents":["INC-7"]},"reports":[{"missed":1}]}`, nil}},
		"get_actor": {{minimalPassport, nil}, {actorBody, map[string]any{"person_id": "i.petrov"}},
			{`{"person":{"person_id":"p","display":"","kind":"service","team":"","note":""},"aliases":[],"ambiguous":[],"range":{"key":"7d","from":"2026-10-17 10:00:00.000","to":"2026-10-24 10:00:00.000"},"summary":{"events":0,"by_source_class":{},"nodes":[],"src_ips":[],"incidents":0},"sources":[{"source":"","source_class":"","count":1}],"logins":[],"hosts":[],"network":[],"apps":[],"changes":[],"incidents":[],"timeline":[],"limit":100,"missing":["таймлайн","инциденты"],"generated_at":"2026-10-24T10:00:01Z"}`, nil}},
		"submit_verdict": {{`{"id":"x","incident_id":"INC-7","mode":"trial"}`, nil}, {`{"id":"x","incident_id":"INC-7","mode":"trial","future":1}`, nil}},
	} {
		for _, c := range calls {
			args := c.args
			if args == nil {
				args = everyTool[tool]
			}
			for _, profileName := range []string{profileFull, profileTriage} {
				if out, isErr := callWith(t, profileName, tool, c.body, args); isErr {
					t.Errorf("%s/%s: отвергнут настоящий ответ %s: %s", profileName, tool, c.body, out)
				}
			}
		}
	}
	for alias, resolve := range map[string]string{
		"a":       `{"alias":"a","at":"2026-10-24T10:00:00.000Z","status":"unbound","matches":[]}`,
		" a ":     `{"alias":"a","at":"2026-10-24T10:00:00.000Z","status":"resolved","matches":[{"person_id":"p","display":"","kind":"person","alias_kind":"login","valid_from":"1970-01-01T00:00:00Z","valid_to":null}]}`,
		"\ufeffA": `{"alias":"A","status":"ambiguous","matches":[{"person_id":"p"},{"person_id":"q"}]}`,
	} {
		if out, isErr := sessionTo(t, actorConsole(resolve, minimalPassport), profileFull).call("get_actor", map[string]any{"alias": alias}); isErr {
			t.Errorf("отвергнут настоящий резолв %s: %s", resolve, out)
		}
	}
}

// Ошибка внутри любого вложенного объекта не превращается в пустой успех. Обход — по самим
// формам: для каждого места, которое форма урезает, в полном ответе должен быть пример, и
// подмена его на {"error":…} (и на скаляр) должна давать ошибку в обоих профилях.
func TestErrorInAnyNestedObjectIsError(t *testing.T) {
	const errorOnly = `{"error":"upstream unavailable"}`
	for tool, tc := range map[string]struct {
		body  string
		shape redact.Shape
		args  map[string]any
	}{
		"search_events":  {searchBody, searchShape("events"), nil},
		"search_alerts":  {`{"rows":[{"time":"2026-08-14 04:01:38"}],"facets":[{"field":"agent","label":"","values":[{"value":"","count":1}]}]}`, searchShape("alerts"), nil},
		"get_log":        {logBody, logShape, nil},
		"list_incidents": {`{"rows":[{"incident_id":"INC-7","rule_id":"r-1"}]}`, incidentsShape, nil},
		"get_incident":   {closedCard, cardShape, nil},
		"sources_health": {`{"sources":[{"source":"a"}]}`, sourcesShape, nil},
		"trial_queue":    {`{"rule_id":"r-1","instruction_version":"","queue":{"total":0,"done":0,"incidents":[]}}`, trialQueueShape, nil},
		"get_actor":      {actorBody, actorShape, map[string]any{"person_id": "i.petrov"}},
	} {
		args := tc.args
		if args == nil {
			args = everyTool[tool]
		}
		try := func(place, body string, wantErr bool) {
			for _, profileName := range []string{profileFull, profileTriage} {
				if out, isErr := callWith(t, profileName, tool, body, args); isErr != wantErr {
					t.Errorf("%s/%s, %s: isErr=%v %s", profileName, tool, place, isErr, strings.TrimPrefix(out, untrustedNotice))
				}
			}
		}
		try("без подмены", tc.body, false)
		var doc any
		if err := json.Unmarshal([]byte(tc.body), &doc); err != nil {
			t.Fatal(err)
		}
		var walk func(node any, shape redact.Shape, path string)
		walk = func(node any, shape redact.Shape, path string) {
			parent, _ := node.(map[string]any)
			for key, sub := range shape {
				if sub == nil {
					continue
				}
				place, old := path+"."+key, parent[key]
				replaced := []any{json.RawMessage(errorOnly), false}
				child := old
				if list, ok := old.([]any); ok && len(list) > 0 {
					child = list[0]
					replaced = append(replaced, []any{json.RawMessage(errorOnly)}, append(append([]any{}, list...), json.RawMessage(errorOnly)))
				}
				if child == nil {
					t.Errorf("%s%s: нет примера в полном ответе", tool, place)
					continue
				}
				for _, v := range replaced {
					parent[key] = v
					b, err := json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
					shown, _ := json.Marshal(v)
					try(place+" = "+string(shown[max(0, len(shown)-60):]), string(b), true)
				}
				parent[key] = old
				walk(child, sub, place)
			}
		}
		walk(doc, tc.shape, "")
	}
}

// jsConsoleTrim — alias.trim() консоли: обрезка по определению ECMAScript, посимвольно.
func jsConsoleTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch {
		case r >= 0x09 && r <= 0x0d, r == 0x20, r == 0xa0, r == 0x1680, r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000, r == 0xfeff:
			return true
		}
		return false
	})
}

// Консоль возвращает alias обрезанным по правилам JavaScript.
func TestAliasIsTrimmedLikeConsole(t *testing.T) {
	const spaces = "\t\n\v\f\r \u00a0\u1680\u2000\u2005\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
	for _, tc := range []struct {
		sent, got string
		ok        bool
	}{
		{"\ufeff \ufeffalice", "alice", true},
		{"alice\ufeff \u3000\ufeff", "alice", true},
		{spaces + "a b" + spaces, "a b", true},
		{"\ufeff\u0085alice", "\u0085alice", true}, // U+0085 JavaScript не обрезает
		{"\ufeff\u0085alice", "alice", false},
		{"\u200balice", "alice", false},
	} {
		body, _ := json.Marshal(map[string]any{"alias": tc.got, "status": "unbound", "matches": []any{}})
		if out, isErr := sessionTo(t, actorConsole(string(body), minimalPassport), profileFull).call("get_actor", map[string]any{"alias": tc.sent}); isErr == tc.ok {
			t.Errorf("%q → %q: %s", tc.sent, tc.got, out)
		}
	}
	// Триаж: имя с такими символами модель знает только псевдонимом.
	for _, name := range []string{"\ufeff \ufeffalice", "\ufeffalice\ufeff \ufeff", "\ufeff\u0085alice"} {
		s := sessionTo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/incidents/INC-7":
				_ = json.NewEncoder(w).Encode(map[string]any{"incident": map[string]any{"incident_id": "INC-7", "rule_id": "r-1", "actor_name": name}})
			case "/api/v1/actors":
				_ = json.NewEncoder(w).Encode(map[string]any{"alias": jsConsoleTrim(r.URL.Query().Get("alias")), "status": "resolved", "matches": []any{map[string]any{"person_id": "p"}}})
			default:
				_, _ = io.WriteString(w, minimalPassport)
			}
		}), profileTriage)
		card, _ := s.call("get_incident", map[string]any{"id": "INC-7"})
		subj := pseudonymInText.FindString(card)
		if out, isErr := s.call("get_actor", map[string]any{"alias": subj}); subj == "" || isErr || strings.Contains(out, "alice") {
			t.Errorf("%q, псевдоним %q: %s", name, subj, out)
		}
	}
}

// Признаки неполного ответа доходят до модели в обоих профилях. Перечень — по инструментам:
// новому нужен свой (хотя бы пустой), чтобы форма не отбросила такое поле молча.
func TestPartialAnswerMarkersReachModel(t *testing.T) {
	type answer struct {
		body    string
		markers []string // путь через точку
	}
	search := func(row, partial string) answer {
		return answer{`{"rows":[` + row + `],"total":1,"page":1,"pageSize":50,"series":[],"facets":[],` + partial + `,"error":null,"ms":4}`,
			[]string{"total", "total_exact", "has_more", "facets_sample", "incomplete", "notice"}}
	}
	const (
		event    = `{"time":"2026-08-14 04:01:38","source":"a"}`
		alert    = `{"time":"2026-08-14 04:01:38","rule_id":5710}`
		noSeries = `"total_exact":false,"has_more":true,"facets_sample":10000,"incomplete":["series"],"notice":"распределение и итог не посчитаны"`
		noFacets = `"total_exact":true,"has_more":false,"facets_sample":null,"incomplete":["facets"],"notice":"поля не посчитаны"`
	)
	tools := map[string][]answer{
		"search_events":  {search(event, noSeries), search(event, noFacets)},
		"search_alerts":  {search(alert, noSeries), search(alert, noFacets)},
		"get_log":        {{`{"items":[],"count":0}`, []string{"count"}}},
		"list_incidents": {{`{"rows":[],"total":120,"page":3,"pageSize":50}`, []string{"total", "page", "pageSize"}}},
		"sources_health": {{`{"sources":[{"source":"a"}],"omitted":7,"checked_at":"2026-08-14T05:00:00.000Z"}`, []string{"omitted"}}},
		"get_incident": {{`{"incident":{"incident_id":"INC-7","rule_id":"r-1"},"history":[],"history_truncated":true,"comments":[],"comments_truncated":true,"actions":[],
			"verdict":{"incident_id":"INC-7","evaluated_at":"2026-08-14 04:02:00","missing":["журнал узла"],"error":"timeout"}}`,
			[]string{"history_truncated", "comments_truncated", "verdict.missing", "verdict.error"}},
			{`{"incident":{"incident_id":"INC-7","rule_id":"r-1"},"verdict":null,"verdict_hidden":true}`, []string{"verdict_hidden"}}},
		"get_actor": {{`{"person":{"person_id":"p"},"timeline":[],"incidents":[],"limit":100,"missing":["таймлайн"]}`, []string{"missing", "limit"}}},
		"trial_queue": {{`{"rule_id":"r-1","instruction_version":"","instruction_problem":"инструкция длиннее предела","queue":{"total":3,"done":1,"incidents":[]}}`,
			[]string{"instruction_problem", "queue.total", "queue.done"}}},
		"get_instruction": nil, // ответ — текст; причина непримененной инструкции — в instruction_problem_test.go
		"submit_verdict":  nil, // запись
	}
	for tool := range everyTool {
		if _, ok := tools[tool]; !ok {
			t.Errorf("%s: не перечислены признаки неполного ответа", tool)
		}
	}
	at := func(doc any, path string) (any, bool) {
		var ok bool
		for _, k := range strings.Split(path, ".") {
			m, _ := doc.(map[string]any)
			if doc, ok = m[k]; !ok {
				return nil, false
			}
		}
		return doc, true
	}
	// sessionTo — режим прогона: карточка там намеренно без разделов и их признаков.
	call := func(profileName, tool string, a answer, trial bool) (string, bool) {
		if trial {
			return callWith(t, profileName, tool, a.body, everyTool[tool])
		}
		s, con := newRecordingSession(t, profileName)
		con.set(http.StatusOK, a.body)
		return s.call(tool, everyTool[tool])
	}
	for tool, list := range tools {
		for _, a := range list {
			var sent any
			if err := json.Unmarshal([]byte(a.body), &sent); err != nil {
				t.Fatal(err)
			}
			for _, profileName := range []string{profileFull, profileTriage} {
				for _, trial := range []bool{false, true} {
					if tool == "get_incident" && trial || tool == "trial_queue" && !trial || tool == "get_actor" && !trial && profileName == profileTriage {
						continue // паспорт в triage — только по псевдониму, его готовит callWith
					}
					out, isErr := call(profileName, tool, a, trial)
					var got any
					if err := json.Unmarshal([]byte(strings.TrimPrefix(out, untrustedNotice)), &got); isErr || err != nil {
						t.Errorf("%s/%s: isErr=%v %v %s", profileName, tool, isErr, err, out)
						continue
					}
					for _, path := range a.markers {
						want, ok := at(sent, path)
						if !ok {
							t.Fatalf("%s: в примере нет %s", tool, path)
						}
						if v, ok := at(got, path); !ok || !reflect.DeepEqual(v, want) {
							t.Errorf("%s/%s, прогон=%v: %s = %v, консоль ответила %v", profileName, tool, trial, path, v, want)
						}
					}
				}
			}
		}
	}
}

// Текст notice проходит обычную редакцию.
func TestSearchNoticeIsRedacted(t *testing.T) {
	body := `{"rows":[],"total":0,"incomplete":["facets"],"notice":"не посчитано: ` + piiSubject + ` password=` + leakedToken + `"}`
	for _, tool := range []string{"search_events", "search_alerts"} {
		out, isErr := callWith(t, profileTriage, tool, body, nil)
		if isErr || !strings.Contains(out, "не посчитано") {
			t.Errorf("%s: %s", tool, out)
		}
		assertNoLeak(t, tool, out, piiSubject, leakedToken)
	}
}
