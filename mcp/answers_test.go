package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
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
			`{"person":{"person_id":"p"},"timeline":[],"incidents":[{"error":"x"}]}`, passport + `,"logins":false}`, passport + `,"network":[1]}`, passport + `,"error":"upstream unavailable"}`},
		"submit_verdict": {`{"id":"x","incident_id":"INC-8","mode":"trial"}`, `{"id":"x","incident_id":7,"mode":"trial"}`, `{"id":{},"incident_id":"INC-7","mode":"trial"}`, `{"id":"x","mode":"trial"}`},
	} {
		for _, profileName := range []string{profileFull, profileTriage} {
			if tool == "get_actor" && profileName == profileTriage {
				continue // person_id — только псевдонимом: TestMalformedResolveIsError
			}
			for _, body := range bodies {
				if out, isErr := sessionTo(t, answers(body), profileName).call(tool, everyTool[tool]); !isErr {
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
			{`{"person":{"person_id":"p","display":"","kind":"service","team":"","note":""},"aliases":[],"ambiguous":[],"range":{},"summary":{"events":0,"by_source_class":{},"nodes":[],"src_ips":[],"incidents":0},"sources":[],"logins":[],"hosts":[],"network":[],"apps":[],"changes":[],"incidents":[],"timeline":[],"limit":100,"missing":["таймлайн","инциденты"],"generated_at":"2026-10-24T10:00:01Z"}`, nil}},
		"submit_verdict": {{`{"id":"x","incident_id":"INC-7","mode":"trial"}`, nil}, {`{"id":"x","incident_id":"INC-7","mode":"trial","future":1}`, nil}},
	} {
		for _, c := range calls {
			args := c.args
			if args == nil {
				args = everyTool[tool]
			}
			for _, profileName := range []string{profileFull, profileTriage} {
				if tool == "get_actor" && profileName == profileTriage {
					continue
				}
				if out, isErr := sessionTo(t, answers(c.body), profileName).call(tool, args); isErr {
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
