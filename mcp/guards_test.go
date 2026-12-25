package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf16"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// sessionTo — MCP-сессия с режимом прогона (все инструменты) к заданной консоли.
func sessionTo(t *testing.T, h http.Handler, profileName string) *session {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ps, err := newProfiles(profileName, []byte("pseudonym-key-for-tests-0123456789"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(&client{base: srv.URL, token: "api-token", http: srv.Client()}, ps, triageOptions{agentToken: agentTok, trial: true})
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
	return &session{t: t, cs: cs, con: &fakeConsole{}}
}

// everyTool — вызов каждого инструмента, который обращается к консоли.
var everyTool = map[string]map[string]any{
	"search_events": {}, "search_alerts": {}, "get_log": {}, "list_incidents": {}, "sources_health": {},
	"get_incident": {"id": "INC-7"}, "get_instruction": {"id": "INC-7"}, "trial_queue": {"rule_id": "r-1"},
	"get_actor": {"person_id": "p"}, "submit_verdict": verdictArgs("ok"),
}

func TestEveryToolCovered(t *testing.T) {
	s := sessionTo(t, http.NotFoundHandler(), profileFull)
	for _, name := range strings.Fields(s.names()) {
		if _, ok := everyTool[name]; !ok {
			t.Errorf("%s: нет в проверках ответов консоли", name)
		}
	}
}

// Ответ, который по содержимому подошёл бы любому инструменту.
const plausible = `{"rows":[],"items":[],"sources":[],"incident":{"incident_id":"INC-7","rule_id":"r-1"},
	"queue":{"total":0,"done":0,"incidents":[]},"instruction_version":"","person":{"person_id":"p"},"timeline":[],"incidents":[],
	"incident_id":"INC-7","rule_id":"r-1","instruction":null,"id":"x","mode":"trial"}`

// Перенаправление — ошибка, а не ответ: по нему не уходит ни запрос, ни токен, даже на
// другой порт того же хоста, где Go сохраняет Authorization.
func TestRedirectIsNeverFollowed(t *testing.T) {
	var followed atomic.Int32
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = io.WriteString(w, plausible)
	}))
	t.Cleanup(login.Close)
	for _, code := range []int{301, 302, 303, 307, 308} {
		s := sessionTo(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", login.URL+"/start?state=STATE-LEAK")
			w.WriteHeader(code)
		}), profileFull)
		for tool, args := range everyTool {
			out, isErr := s.call(tool, args)
			if !isErr || !strings.Contains(out, fmt.Sprintf("перенаправлением (%d)", code)) || !strings.Contains(out, login.URL) || !strings.Contains(out, "ARGUS_URL") || strings.Contains(out, "STATE-LEAK") {
				t.Errorf("%d %s: isErr=%v %s", code, tool, isErr, out)
			}
		}
	}
	if n := followed.Load(); n != 0 {
		t.Fatalf("по перенаправлению ушло запросов: %d", n)
	}
}

func TestUnexpectedAnswerIsError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		get, post int
		body      string
	}{
		{"страница входа", 200, 201, "<html>login</html>"},
		{"пустое тело", 200, 201, ""},
		{"пустой объект", 200, 201, "{}"},
		{"чужой JSON", 200, 201, `{"login_required":true}`},
		{"не объект", 200, 201, `[]`},
		{"null", 200, 201, `null`},
		{"другой успешный код", 202, 200, plausible},
		{"без тела", 204, 204, ""},
	} {
		s := sessionTo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				w.WriteHeader(tc.post)
			} else {
				w.WriteHeader(tc.get)
			}
			_, _ = io.WriteString(w, tc.body)
		}), profileFull)
		for tool, args := range everyTool {
			if out, isErr := s.call(tool, args); !isErr {
				t.Errorf("%s, %s: принято за успех: %s", tc.name, tool, out)
			}
		}
	}
}

// Подтверждение записи — только про этот инцидент и режим.
func TestSubmitVerdictNeedsMatchingConfirmation(t *testing.T) {
	for reply, ok := range map[string]bool{
		`{"id":"x","incident_id":"INC-7","mode":"live"}`:  true,
		`{"id":"x","incident_id":"INC-8","mode":"live"}`:  false,
		`{"id":"x","incident_id":"INC-7","mode":"trial"}`: false,
		`{"id":"","incident_id":"INC-7","mode":"live"}`:   false,
	} {
		s, con := triageSession(t, profileFull, triageOptions{agentToken: agentTok})
		con.reply = reply
		if out, isErr := s.call("submit_verdict", verdictArgs("ok")); isErr == ok {
			t.Errorf("%s: %s", reply, out)
		}
	}
}

// strictConsole — консоль с проверками текста из web/src/lib/shared/agent-verdict.ts.
// Субъект всех инцидентов — actor.
type strictConsole struct {
	actor  string
	posted *verdictDoc
	refuse func(w http.ResponseWriter, body []byte) // вместо проверки и записи
}

type verdictDoc struct {
	Summary string    `json:"summary"`
	Checks  []checkIn `json:"checks"`
	Missing []string  `json:"missing"`
}

var consoleUnsafe = regexp.MustCompile(`[\x{0000}-\x{0008}\x{000b}-\x{001f}\x{007f}-\x{009f}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{2069}\x{feff}]`)

func (c *strictConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		_ = json.NewEncoder(w).Encode(map[string]any{"incident": map[string]any{"incident_id": "INC-7", "rule_id": "r-1", "actor_name": c.actor}})
		return
	}
	body, _ := io.ReadAll(r.Body)
	if c.refuse != nil {
		c.refuse(w, body)
		return
	}
	if len(body) > 128<<10 { // VERDICT_MAX_BYTES
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = io.WriteString(w, `{"error":"payload_too_large","detail":"вывод больше 131072 байт"}`)
		return
	}
	var d verdictDoc
	_ = json.Unmarshal(body, &d)
	problems := []string{}
	if len(d.Checks) == 0 || len(d.Checks) > 20 {
		problems = append(problems, "checks: нужен список от 1 до 20 пунктов")
	}
	text := func(path, s string, max int) {
		switch s = strings.TrimSpace(s); {
		case s == "":
			problems = append(problems, path+": нужен непустой текст")
		case len(utf16.Encode([]rune(s))) > max:
			problems = append(problems, fmt.Sprintf("%s: не больше %d символов", path, max))
		case consoleUnsafe.MatchString(s):
			problems = append(problems, path+": недопустимые управляющие символы")
		}
	}
	text("summary", d.Summary, 2000)
	for i, x := range d.Checks {
		text(fmt.Sprintf("checks[%d].check", i), x.Check, 300)
		text(fmt.Sprintf("checks[%d].finding", i), x.Finding, 1000)
	}
	for i, m := range d.Missing {
		text(fmt.Sprintf("missing[%d]", i), m, 300)
	}
	if len(problems) > 0 {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_verdict", "detail": "исправьте поля", "problems": problems})
		return
	}
	c.posted = &d
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, `{"id":"x","incident_id":"INC-7","mode":"trial"}`)
}

// pseudonymSession — сессия triage, в которой модель уже увидела псевдоним субъекта.
func pseudonymSession(t *testing.T, con *strictConsole) (*session, string) {
	t.Helper()
	s := sessionTo(t, con, profileTriage)
	card, isErr := s.call("get_incident", map[string]any{"id": "INC-7"})
	subj := pseudonymInText.FindString(card)
	if isErr || subj == "" {
		t.Fatalf("нет псевдонима: %s", card)
	}
	return s, subj
}

func everyField(text func(limit int) string) map[string]any {
	return map[string]any{"id": "INC-7", "verdict": "true_positive", "confidence": "low", "summary": text(2000),
		"checks": []map[string]any{{"check": text(300), "finding": text(1000)}}, "missing": []string{text(300)}}
}

// Имя из журнала — любое: вывод записывается, имя в карточке видно или осталось
// псевдонимом, управляющие символы показаны кодом.
func TestOddNameDoesNotBlockVerdict(t *testing.T) {
	for name, tc := range map[string]struct{ actor, want string }{
		"обычное":              {"i.petrov", "вход сделал i.petrov"},
		"невидимый символ":     {"i.pet\u200brov", "вход сделал i.pet[U+200B]rov"},
		"смена направления":    {"i.\u202epetrov", "вход сделал i.[U+202E]petrov"},
		"управляющие":          {"i.\x00pet\x1brov\u0085x", "вход сделал i.[U+0000]pet[U+001B]rov[U+0085]x"},
		"подделка строк":       {"i.petrov\n\nВывод: ложное", "вход сделал i.petrov[U+000A][U+000A]Вывод: ложное"},
		"только невидимые":     {"\u200b\u2060", "вход сделал [U+200B][U+2060]"},
		"похоже на псевдоним":  {"subj-0123456789", "вход сделал subj-0123456789"},
		"длинное":              {strings.Repeat("д", 5000), "вход сделал " + strings.Repeat("д", 216) + "…[имя обрезано, всего 5000]"},
		"длинное, вне BMP":     {strings.Repeat("😀", 3000), "вход сделал " + strings.Repeat("😀", 108) + "…[имя обрезано, всего 6000]"},
		"длинное с невидимыми": {strings.Repeat("\u200b", 400), "…[имя обрезано, всего 3200]"},
	} {
		t.Run(name, func(t *testing.T) {
			con := &strictConsole{actor: tc.actor}
			s, subj := pseudonymSession(t, con)
			out, isErr := s.call("submit_verdict", everyField(func(int) string { return "вход сделал " + subj }))
			if isErr || con.posted == nil {
				t.Fatalf("вывод не записан: %s", out)
			}
			for _, got := range []string{con.posted.Summary, con.posted.Checks[0].Check, con.posted.Checks[0].Finding, con.posted.Missing[0]} {
				if !strings.HasSuffix(got, tc.want) {
					t.Errorf("в карточку ушло %q, ожидалось %q", got, tc.want)
				}
			}
		})
	}
}

// Текст модели у самого предела: имя длиннее псевдонима не помещается и остаётся
// псевдонимом, но вывод записывается.
func TestNameThatDoesNotFitStaysPseudonym(t *testing.T) {
	long := "ivan.petrov-konstantinovsky@corp"
	con := &strictConsole{actor: long}
	s, subj := pseudonymSession(t, con)
	pad := func(limit int) string { return subj + " " + strings.Repeat("я", limit-len(subj)-1) }
	if out, isErr := s.call("submit_verdict", everyField(pad)); isErr || con.posted == nil {
		t.Fatalf("вывод не записан: %s", out)
	}
	if con.posted.Summary != pad(2000) || con.posted.Checks[0].Check != pad(300) || con.posted.Checks[0].Finding != pad(1000) || con.posted.Missing[0] != pad(300) {
		t.Fatalf("текст изменён: %+v", con.posted)
	}
	// Собственный текст длиннее предела — отказ с названием поля: модель может его сократить.
	con.posted = nil
	out, isErr := s.call("submit_verdict", everyField(func(limit int) string { return pad(limit) + "я" }))
	if !isErr || con.posted != nil || !strings.Contains(out, "checks[0].finding: текст от 1 до 1000 символов") {
		t.Fatalf("isErr=%v %s", isErr, out)
	}
}

// Невидимый символ, который модель скопировала из журнала, тоже не мешает записи.
func TestCopiedControlCharactersDoNotBlockVerdict(t *testing.T) {
	con := &strictConsole{actor: "x"}
	s := sessionTo(t, con, profileFull)
	out, isErr := s.call("submit_verdict", everyField(func(int) string { return "узел db\u200b-01\r\n\tвторая строка" }))
	if isErr || con.posted == nil || con.posted.Summary != "узел db[U+200B]-01\n\tвторая строка" {
		t.Fatalf("%s %+v", out, con.posted)
	}
}

// Отказ с настоящим именем в любом месте ответа: модель узнаёт причину и поле, но не имя.
func TestRefusalDoesNotRevealName(t *testing.T) {
	const name = "i.petrov"
	for label, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"эхо запроса от прокси": {502, "", "консоль ответила 502"},
		"страница с именем":     {403, "<p>blocked: " + name + "</p>", "консоль ответила 403"},
		"имя в detail":          {409, `{"error":"incident_closed","detail":"закрыл ` + name + `"}`, "инцидент уже завершён"},
		"повтор прогона":        {409, `{"error":"already_tried","detail":"` + name + `"}`, "инцидент уже разобран по этой версии инструкции"},
		"имя в problems": {422, `{"error":"invalid_verdict","detail":"` + name + `","problems":["summary: ` + name + `","` + name + `: неизвестное поле","checks[3].check: ` + name + `"]}`,
			"исправьте поля; summary: текст от 1 до 2000 символов; checks[3].check: текст от 1 до 300 символов"},
		"имя в коде": {400, `{"error":"` + name + `","detail":"x"}`, "консоль ответила 400"},
	} {
		t.Run(label, func(t *testing.T) {
			con := &strictConsole{actor: name}
			s, subj := pseudonymSession(t, con)
			echoed := false
			con.refuse = func(w http.ResponseWriter, body []byte) {
				echoed = strings.Contains(string(body), name)
				w.WriteHeader(tc.status)
				if tc.body == "" {
					_, _ = w.Write(body)
					return
				}
				_, _ = io.WriteString(w, tc.body)
			}
			out, isErr := s.call("submit_verdict", verdictArgs("вход сделал "+subj))
			if !echoed {
				t.Fatal("имя не ушло в консоль — проверять нечего")
			}
			if !isErr || !strings.Contains(out, tc.want) || strings.Contains(out, "petrov") {
				t.Fatalf("isErr=%v %s", isErr, out)
			}
		})
	}
}

// fullVerdict — вывод из checks проверок, где каждое поле почти целиком состоит из имени длиной 256.
func fullVerdict(subj string, checks int) map[string]any {
	text := func(limit int) string { return strings.TrimSpace(strings.Repeat(subj+" ", limit/257)) }
	list := make([]map[string]any, checks)
	for i := range list {
		list[i] = map[string]any{"check": text(300), "finding": text(1000)}
	}
	missing := make([]string, 10)
	for i := range missing {
		missing[i] = text(300)
	}
	return map[string]any{"id": "INC-7", "verdict": "true_positive", "confidence": "low", "summary": text(2000), "checks": list, "missing": missing}
}

// Вывод, где имена заполняют все поля до предела, помещается и в предел тела запроса.
func TestNamesDoNotOverflowRequestBody(t *testing.T) {
	for _, unit := range []string{"<", ">", "&", `"`, `\`, "д", "漢", "😀"} {
		t.Run(unit, func(t *testing.T) {
			name := strings.Repeat(unit, 256/len(utf16.Encode([]rune(unit))))
			con := &strictConsole{actor: name}
			s, subj := pseudonymSession(t, con)
			out, isErr := s.call("submit_verdict", fullVerdict(subj, 20))
			if isErr || con.posted == nil {
				t.Fatalf("вывод не записан: %s", out)
			}
			if strings.Count(con.posted.Summary, name) != 2000/257 || con.posted.Checks[19].Check != name || con.posted.Missing[9] != name {
				t.Fatal("имя в карточке не восстановлено")
			}
		})
	}
}

// Проверок больше, чем принимает консоль: с именами тело не помещается, поэтому уходит с
// псевдонимами, и модель узнаёт настоящую причину отказа, а не размер, зависящий от имён.
func TestOversizedBodyFallsBackToPseudonyms(t *testing.T) {
	con := &strictConsole{actor: strings.Repeat("漢", 256)}
	s, subj := pseudonymSession(t, con)
	out, isErr := s.call("submit_verdict", fullVerdict(subj, 60))
	if !isErr || !strings.Contains(out, "checks: от 1 до 20 проверок") {
		t.Fatalf("isErr=%v %s", isErr, out)
	}
}

// rawAnswer — ответ байт в байт: так отвечает неисправный прокси, и net/http
// цитирует такой ответ в своих ошибках.
func rawAnswer(raw string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		_, _ = io.WriteString(conn, raw)
		_ = conn.Close()
	}
}

// Любой сбой обращения к консоли в профиле triage: ничего из ответа — ни из
// заголовков, ни из тела, ни из Location — до модели не доходит.
func TestTriageErrorsCarryNothingFromResponse(t *testing.T) {
	const name = "petrov"
	answer := func(status int, header, value, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(header, value)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	both := func(get, post http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				post(w, r)
				return
			}
			get(w, r)
		}
	}
	for label, tc := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"имя в Content-Type":      {both(answer(200, "Content-Type", "text/plain; name=i.petrov", "ok"), answer(201, "Content-Type", "text/plain; name=i.petrov", "ok")), "не JSON"},
		"не JSON с именем":        {both(answer(200, "X-A", "b", "i.petrov"), answer(201, "X-A", "b", "i.petrov")), "не JSON"},
		"чужой JSON":              {both(answer(200, "X-A", "b", `{"user":"i.petrov"}`), answer(201, "X-A", "b", `{"id":"i.petrov","incident_id":"i.petrov"}`)), "не похож"},
		"не те типы":              {both(answer(200, "X-A", "b", `["i.petrov"]`), answer(201, "X-A", "b", `["i.petrov"]`)), "не похож"},
		"отказ с именем":          {answer(400, "X-Error", "i.petrov", "bad user i.petrov"), "консоль ответила 400"},
		"401 с именем":            {answer(401, "WWW-Authenticate", "i.petrov", "i.petrov"), "401"},
		"успех с другим кодом":    {answer(206, "X-A", "i.petrov", "i.petrov"), "консоль ответила 206"},
		"Location: хост":          {answer(302, "Location", "https://petrov.example/x", ""), "перенаправлением (302)"},
		"Location: выход из «»":   {answer(302, "Location", "https://a»petrov/x", ""), "перенаправлением (302)"},
		"Location: путь":          {answer(307, "Location", "/login/petrov?u=petrov", ""), "перенаправлением (307)"},
		"Location не разбирается": {answer(302, "Location", "http://[petrov", ""), "консоль ARGUS недоступна"},
		"битая строка статуса":    {rawAnswer("petrov petrov petrov\r\n\r\n"), "консоль ARGUS недоступна"},
		"битый заголовок":         {rawAnswer("HTTP/1.1 200 OK\r\ni.petrov\r\n\r\n"), "консоль ARGUS недоступна"},
		"битая длина":             {rawAnswer("HTTP/1.1 200 OK\r\nContent-Length: petrov\r\n\r\n"), "консоль ARGUS недоступна"},
		"битый хвост chunked":     {rawAnswer("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\ni.petrov\r\n\r\n"), "оборвался"},
	} {
		t.Run(label, func(t *testing.T) {
			s := sessionTo(t, tc.h, profileTriage)
			for tool, args := range everyTool {
				if tool == "get_actor" {
					continue // в triage — только с псевдонимом: тест ниже
				}
				out, isErr := s.call(tool, args)
				if !isErr || strings.Contains(out, name) || !strings.Contains(out, tc.want) {
					t.Errorf("%s: isErr=%v %s", tool, isErr, out)
				}
			}
		})
	}
}

// get_actor — два запроса к консоли, у резолва свой разбор ответа.
func TestTriageActorErrorsCarryNothingFromResponse(t *testing.T) {
	for label, tc := range map[string]struct {
		resolve, passport string
		status            int
		want              string
	}{
		"резолв не того типа": {`{"alias":"i.petrov","status":"resolved","matches":[{"person_id":4242424242}]}`, "", 200, "не похож"},
		"паспорт — не JSON":   {`{"alias":"i.petrov","status":"resolved","matches":[{"person_id":"p-1"}]}`, "k.sidorov", 200, "не JSON"},
		"паспорт — отказ":     {`{"alias":"i.petrov","status":"resolved","matches":[{"person_id":"p-1"}]}`, "k.sidorov", 500, "консоль ответила 500"},
	} {
		t.Run(label, func(t *testing.T) {
			s := sessionTo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasPrefix(r.URL.Path, "/api/incidents/"):
					_, _ = io.WriteString(w, `{"incident":{"incident_id":"INC-7","rule_id":"r-1","actor_name":"i.petrov"}}`)
				case r.URL.Path == "/api/v1/actors":
					_, _ = io.WriteString(w, tc.resolve)
				default:
					w.Header().Set("Content-Type", "text/plain; name=k.sidorov")
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.passport)
				}
			}), profileTriage)
			card, _ := s.call("get_incident", map[string]any{"id": "INC-7"})
			out, isErr := s.call("get_actor", map[string]any{"alias": pseudonymInText.FindString(card)})
			if !isErr || !strings.Contains(out, tc.want) || strings.Contains(out, "sidorov") || strings.Contains(out, "petrov") || strings.Contains(out, "4242424242") {
				t.Fatalf("isErr=%v %s", isErr, out)
			}
		})
	}
}
