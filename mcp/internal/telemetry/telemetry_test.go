package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// record ставит провайдер в памяти на время теста.
func record(t *testing.T) *tracetest.InMemoryExporter {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp), sdktrace.WithRawSpanLimits(Limits()),
		sdktrace.WithSampler(Sampler(1, 1, []byte("k"))))
	Install(tp)
	t.Cleanup(func() { Install(nil) })
	return exp
}

// dump — всё, что ушло бы из спанов: имена, атрибуты, статусы, события.
func dump(spans tracetest.SpanStubs) string {
	var b strings.Builder
	for _, s := range spans {
		fmt.Fprintf(&b, "%s|%s|", s.Name, s.Status.Description)
		for _, a := range s.Attributes {
			fmt.Fprintf(&b, "%s=%s;", a.Key, a.Value.Emit())
		}
		for _, e := range s.Events {
			for _, a := range e.Attributes {
				fmt.Fprintf(&b, "%s=%s;", a.Key, a.Value.Emit())
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func attr(s tracetest.SpanStub, key string) (attribute.Value, bool) {
	for _, a := range s.Attributes {
		if string(a.Key) == key {
			return a.Value, true
		}
	}
	return attribute.Value{}, false
}

func TestEnabled(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{}, false},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://otelcol:4318"}, true},
		{map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://otelcol:4318/v1/traces"}, true},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://otelcol:4318", "OTEL_SDK_DISABLED": "TRUE"}, false},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://otelcol:4318", "OTEL_TRACES_EXPORTER": "none"}, false},
		{map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "  "}, false},
	}
	for _, c := range cases {
		if got := Enabled(func(k string) string { return c.env[k] }); got != c.want {
			t.Errorf("Enabled(%v) = %v, want %v", c.env, got, c.want)
		}
	}
}

// Выключено: Setup ничего не ставит, обёртки не трогают запрос и не пишут спанов.
func TestDisabledIsNoop(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	before := otel.GetTracerProvider()
	shutdown, err := Setup(context.Background(), "argus-test", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if otel.GetTracerProvider() != before || on.Load() {
		t.Fatal("выключенная трассировка поменяла глобальный провайдер")
	}
	var gotTP string
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(*statusWriter); ok {
			t.Error("выключено, а ResponseWriter обёрнут")
		}
		if trace.SpanFromContext(r.Context()).SpanContext().IsValid() {
			t.Error("выключено, а в контексте спан")
		}
		gotTP = r.Header.Get("traceparent")
	}), ServerOptions{Propagate: true})
	req := httptest.NewRequest(http.MethodGet, "/x?token=secret", nil)
	req.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotTP == "" {
		t.Error("обработчик не получил заголовки как есть")
	}
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("traceparent") != "" {
			t.Error("выключено, а traceparent отправлен")
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	creq, _ := http.NewRequest(http.MethodGet, "http://engine:8090/rules", nil)
	if _, err := Transport(base, true).RoundTrip(creq); err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Серверный спан: имя по шаблону маршрута, в атрибутах нет ни значений пути,
// ни query, ни заголовков; обработчик видит настоящий URL.
func TestServerSpanRouteOnly(t *testing.T) {
	exp := record(t)
	mux := http.NewServeMux()
	var seen string
	mux.HandleFunc("POST /incidents/{id}/workflow", func(w http.ResponseWriter, r *http.Request) {
		seen = r.URL.String()
		w.WriteHeader(http.StatusConflict)
	})
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	h := Handler(mux, ServerOptions{Route: MuxRoute(mux), Propagate: true, Skip: []string{"/healthz"}})
	req := httptest.NewRequest(http.MethodPost, "/incidents/INC-42/workflow?token=s3cr3t-value&sql=SELECT+1", nil)
	req.Header.Set("Authorization", "Bearer supersecrettokenvalue")
	req.Header.Set("User-Agent", "agent/1 secret-ua")
	h.ServeHTTP(httptest.NewRecorder(), req)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if seen != "/incidents/INC-42/workflow?token=s3cr3t-value&sql=SELECT+1" {
		t.Errorf("обработчик получил %q", seen)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("спанов %d, ожидался 1 (healthz не трассируется): %s", len(spans), dump(spans))
	}
	s := spans[0]
	if s.Name != "POST /incidents/{id}/workflow" || s.SpanKind != trace.SpanKindServer {
		t.Errorf("спан %q kind %v", s.Name, s.SpanKind)
	}
	if v, _ := attr(s, "http.response.status_code"); v.AsInt64() != 409 {
		t.Errorf("код %v", v.Emit())
	}
	if s.Status.Code == codes.Error {
		t.Error("4xx — не ошибка сервера")
	}
	out := dump(spans)
	for _, leak := range []string{"INC-42", "token", "s3cr3t", "SELECT", "Bearer", "supersecret", "secret-ua"} {
		if strings.Contains(out, leak) {
			t.Errorf("в спане %q: %s", leak, out)
		}
	}
}

func TestServerSpanPropagation(t *testing.T) {
	exp := record(t)
	const parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	h := func(propagate bool) http.Handler {
		return Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), ServerOptions{Propagate: propagate})
	}
	for _, p := range []bool{true, false} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("traceparent", parent)
		h(p).ServeHTTP(httptest.NewRecorder(), req)
	}
	spans := exp.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("спанов %d", len(spans))
	}
	if got := spans[0].SpanContext.TraceID().String(); got != "0af7651916cd43dd8448eb211c80319c" {
		t.Errorf("свой сервис: трасса %s, ожидалась вызывающего", got)
	}
	if got := spans[1].SpanContext.TraceID().String(); got == "0af7651916cd43dd8448eb211c80319c" {
		t.Error("внешний вызывающий навязал trace id")
	}
	if spans[0].Name != "GET" {
		t.Errorf("без маршрута имя — метод: %q", spans[0].Name)
	}
}

// Неизвестный метод не становится именем спана.
func TestMethodBounded(t *testing.T) {
	if Method("GET") != "GET" || Method("FOO-BAR-SECRET") != "_OTHER" {
		t.Fatal("Method")
	}
}

// Сэмплер: удалённый родитель не решает — ни флагом sampled, ни подбором id;
// решение для одной трассы одинаково; ratio 1 и 0 — всё и ничего.
func TestSamplerRemoteParentKeyed(t *testing.T) {
	key := []byte("ключ")
	params := func(tid trace.TraceID, sampled bool) sdktrace.SamplingParameters {
		var flags trace.TraceFlags
		if sampled {
			flags = trace.FlagsSampled
		}
		sc := trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: trace.SpanID{1}, TraceFlags: flags, Remote: true})
		return sdktrace.SamplingParameters{ParentContext: trace.ContextWithRemoteSpanContext(context.Background(), sc), TraceID: tid}
	}
	s := Sampler(0.25, 0.25, key)
	kept, sampledKept := 0, 0
	for i := 0; i < 4000; i++ {
		var tid trace.TraceID
		tid[0], tid[1], tid[15] = byte(i), byte(i>>8), 1
		// Младшие 8 байт нулевые — TraceIDRatioBased оставил бы каждую такую трассу.
		a := s.ShouldSample(params(tid, true)).Decision == sdktrace.RecordAndSample
		b := s.ShouldSample(params(tid, false)).Decision == sdktrace.RecordAndSample
		if a != b {
			t.Fatal("решение зависит от флага sampled вызывающего")
		}
		if a {
			kept++
		}
		if sdktrace.TraceIDRatioBased(0.25).ShouldSample(params(tid, true)).Decision == sdktrace.RecordAndSample {
			sampledKept++
		}
	}
	if sampledKept != 4000 {
		t.Fatalf("контроль: TraceIDRatioBased оставил %d из 4000 подобранных id", sampledKept)
	}
	if kept < 800 || kept > 1200 {
		t.Errorf("оставлено %d из 4000 при ratio 0.25", kept)
	}
	var tid trace.TraceID
	tid[3] = 7
	if Sampler(0, 0, key).ShouldSample(params(tid, true)).Decision != sdktrace.Drop {
		t.Error("ratio 0 оставил удалённую трассу с sampled=1")
	}
	if Sampler(1, 1, key).ShouldSample(params(tid, false)).Decision != sdktrace.RecordAndSample {
		t.Error("ratio 1 отбросил трассу")
	}
	other := Sampler(0.25, 0.25, []byte("другой ключ"))
	diff := 0
	for i := 0; i < 256; i++ {
		var id trace.TraceID
		id[0] = byte(i)
		if s.ShouldSample(params(id, true)).Decision != other.ShouldSample(params(id, true)).Decision {
			diff++
		}
	}
	if diff == 0 {
		t.Error("решение не зависит от ключа")
	}
}

func TestSamplerRatioEnv(t *testing.T) {
	cases := []struct {
		sampler, arg string
		want         float64
	}{
		{"", "", 1}, {"", "0.1", 0.1}, {"parentbased_traceidratio", "0.5", 0.5}, {"traceidratio", "2", 1},
		{"always_off", "", 0}, {"always_on", "0.1", 1}, {"jaeger_remote", "0.1", 1}, {"traceidratio", "x", 1},
	}
	for _, c := range cases {
		env := map[string]string{"OTEL_TRACES_SAMPLER": c.sampler, "OTEL_TRACES_SAMPLER_ARG": c.arg}
		if got := SamplerRatio(func(k string) string { return env[k] }); got != c.want {
			t.Errorf("%q/%q: %v, want %v", c.sampler, c.arg, got, c.want)
		}
	}
}

func TestRedact(t *testing.T) {
	cases := []struct{ in, mustNot, must string }{
		{`Post "http://argus:pw@clickhouse:8123/?database=argus&query=INSERT+INTO+x+VALUES+('ivan')": EOF`, "ivan", "http://clickhouse:8123"},
		{`Post "http://argus:pw@clickhouse:8123/?query=1": EOF`, "pw@", "clickhouse"},
		{`Post "https://api.telegram.org/bot123456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage": timeout`, "AAHdq", "https://api.telegram.org"},
		{`auth failed: token=abc123 password: "hunter2" api_key=xyz`, "hunter2", "token=[REDACTED]"},
		{`auth failed: token=abc123 password: "hunter2" api_key=xyz`, "abc123", "password: [REDACTED]"},
		{`auth failed: token=abc123 password: "hunter2" api_key=xyz`, "xyz", "api_key=[REDACTED]"},
		{`header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig`, "eyJ", "[REDACTED]"},
		{`webhook secret 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 rejected`, "9f86d0", "[REDACTED]"},
		{`dial tcp 10.0.0.5:8123: connect: connection refused`, "[REDACTED]", "connection refused"},
	}
	for _, c := range cases {
		got := Redact(c.in)
		if strings.Contains(got, c.mustNot) || !strings.Contains(got, c.must) {
			t.Errorf("Redact(%q) = %q (не должно быть %q, должно быть %q)", c.in, got, c.mustNot, c.must)
		}
	}
	if n := len([]rune(Redact(strings.Repeat("ошибка ", 200)))); n > maxText+1 {
		t.Errorf("длина %d", n)
	}
}

func TestErrorTextURLError(t *testing.T) {
	err := fmt.Errorf("clickhouse: %w", &url.Error{Op: "Post", URL: "http://u:p@clickhouse:8123/?query=SELECT+secret_value", Err: errors.New("EOF")})
	got := ErrorText(err)
	if got != "Post clickhouse:8123: EOF" {
		t.Errorf("ErrorText = %q", got)
	}
}

// Клиентский спан: метод, хост, код; без пути и query. traceparent — только
// своему сервису; 4xx/5xx — ошибка. Вне трассы — без спана.
func TestTransport(t *testing.T) {
	exp := record(t)
	var gotTP []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTP = append(gotTP, r.Header.Get("traceparent"))
		if strings.Contains(r.URL.Path, "fail") {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	ctx, root := Span(context.Background(), "root")
	call := func(peer bool, path string) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, nil)
		resp, err := (&http.Client{Transport: Transport(nil, peer)}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	call(true, "/api/x?token=abc")
	call(false, "/bot123:SECRETTOKENVALUE/fail?sig=zzz")
	root.End()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/outside", nil)
	resp, err := (&http.Client{Transport: Transport(nil, false)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if gotTP[0] == "" || gotTP[1] != "" || gotTP[2] != "" {
		t.Errorf("traceparent: свой %q, третья сторона %q, вне трассы %q", gotTP[0], gotTP[1], gotTP[2])
	}
	spans := exp.GetSpans()
	if len(spans) != 3 { // два клиентских + root; вне трассы — ничего
		t.Fatalf("спанов %d: %s", len(spans), dump(spans))
	}
	out := dump(spans)
	for _, leak := range []string{"/api/x", "token", "abc", "SECRET", "sig", "zzz", "bot123"} {
		if strings.Contains(out, leak) {
			t.Errorf("в спанах %q: %s", leak, out)
		}
	}
	if spans[1].Status.Code != codes.Error || spans[0].Status.Code == codes.Error {
		t.Errorf("статусы: %v %v", spans[0].Status, spans[1].Status)
	}
	if spans[0].Name != "HTTP POST" || spans[0].SpanKind != trace.SpanKindClient {
		t.Errorf("имя %q", spans[0].Name)
	}
}

func TestSQLSummary(t *testing.T) {
	cases := []struct{ sql, op, table string }{
		{"SELECT * FROM events WHERE actor_name = {a:String}", "SELECT", "events"},
		{"INSERT INTO argus.incidents FORMAT JSONEachRow", "INSERT", "incidents"},
		{"  -- комментарий FROM secret_table\nSELECT 1 FROM incidents_current FINAL", "SELECT", "incidents_current"},
		{"SELECT 'FROM leaked_value' AS x FROM events", "SELECT", "events"},
		{"WITH (SELECT max(ts) FROM events) AS m SELECT count() FROM incidents", "SELECT", "incidents"},
		{"SELECT count() FROM (SELECT * FROM events WHERE x = 1)", "SELECT", "events"},
		{"ALTER TABLE argus.events DELETE WHERE src_ip = '1.2.3.4'", "ALTER", "events"},
		{"OPTIMIZE TABLE identity_aliases FINAL", "OPTIMIZE", "identity_aliases"},
		{"ivan.petrov@example.com password", "query", ""},
		{"SELECT 1", "SELECT", ""},
	}
	for _, c := range cases {
		op, table := SQLSummary(c.sql)
		if op != c.op || table != c.table {
			t.Errorf("SQLSummary(%q) = %q %q, want %q %q", c.sql, op, table, c.op, c.table)
		}
	}
}

func TestDBSpan(t *testing.T) {
	exp := record(t)
	// Вне трассы — no-op.
	_, s := StartDB(context.Background(), "SELECT 1 FROM events")
	EndDB(s, 200, "", nil)
	if len(exp.GetSpans()) != 0 {
		t.Fatal("спан запроса без родителя")
	}
	ctx, root := Span(context.Background(), "cycle")
	_, s = StartDB(ctx, "SELECT * FROM events WHERE actor_name = 'ivan'")
	EndDB(s, 500, "241", errors.New("Code: 241. DB::Exception: row 'ivan' memory limit"))
	_, s = StartDB(ctx, "INSERT INTO incidents FORMAT JSONEachRow")
	EndDB(s, 0, "", &url.Error{Op: "Post", URL: "http://u:pw@clickhouse:8123/?query=INSERT+ivan", Err: errors.New("connection refused")})
	root.End()
	spans := exp.GetSpans()
	if len(spans) != 3 || spans[0].Name != "clickhouse SELECT events" || spans[1].Name != "clickhouse INSERT incidents" {
		t.Fatalf("спаны: %s", dump(spans))
	}
	if spans[0].Status.Description != "clickhouse HTTP 500 code 241" {
		t.Errorf("статус %q", spans[0].Status.Description)
	}
	if v, _ := attr(spans[0], "db.system"); v.AsString() != "clickhouse" {
		t.Error("db.system")
	}
	out := dump(spans)
	for _, leak := range []string{"ivan", "pw", "query=", "DB::Exception", "actor_name"} {
		if strings.Contains(out, leak) {
			t.Errorf("в спанах %q: %s", leak, out)
		}
	}
}

// Атрибут длиннее потолка обрезается провайдером.
func TestLimits(t *testing.T) {
	exp := record(t)
	_, s := Span(context.Background(), "x", attribute.String("long", strings.Repeat("a", 1000)))
	s.End()
	if v, _ := attr(exp.GetSpans()[0], "long"); len(v.AsString()) != 256 {
		t.Errorf("длина атрибута %d", len(v.AsString()))
	}
}

func TestCollectorHost(t *testing.T) {
	if got := CollectorHost("https://user:pass@otel.example:4318/v1/traces?token=x"); got != "https://otel.example:4318" {
		t.Errorf("CollectorHost = %q", got)
	}
}

// tracestate вызывающего не попадает в спаны.
func TestRemoteTraceStateDropped(t *testing.T) {
	exp := record(t)
	h := Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), ServerOptions{Propagate: true})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	req.Header.Set("tracestate", "vendor=user-ivan-petrov")
	h.ServeHTTP(httptest.NewRecorder(), req)
	spans := exp.GetSpans()
	if len(spans) != 1 || spans[0].SpanContext.TraceState().Len() != 0 {
		t.Fatalf("tracestate в спане: %v", spans[0].SpanContext.TraceState())
	}
}

// Отброшенная сэмплером трасса: спана нет, но своему сервису уходит
// traceparent с sampled=0; третьей стороне — ничего.
func TestTransportPropagatesUnsampled(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	Install(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp), sdktrace.WithSampler(Sampler(0, 0, []byte("k")))))
	t.Cleanup(func() { Install(nil) })
	var got []string
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = append(got, r.Header.Get("traceparent"))
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	ctx, span := Span(context.Background(), "dropped")
	defer span.End()
	for _, peer := range []bool{true, false} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://web:3000/api/x", nil)
		if _, err := Transport(base, peer).RoundTrip(req); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasSuffix(got[0], "-00") || got[1] != "" {
		t.Errorf("traceparent: свой %q, третья сторона %q", got[0], got[1])
	}
	if n := len(exp.GetSpans()); n != 0 {
		t.Errorf("спанов %d", n)
	}
}

// Обрыв тела после успешных заголовков — ошибка спана; спан закрывается с телом.
func TestTransportBodyReadFailure(t *testing.T) {
	exp := record(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("short"))
	}))
	defer srv.Close()
	ctx, root := Span(context.Background(), "root")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := (&http.Client{Transport: Transport(nil, false)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(exp.GetSpans()) != 0 {
		t.Fatal("спан закрыт до чтения тела")
	}
	_, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	root.End()
	if rerr == nil {
		t.Fatal("ожидался обрыв тела")
	}
	spans := exp.GetSpans()
	if len(spans) != 2 || spans[0].Name != "HTTP GET" || spans[0].Status.Code != codes.Error {
		t.Fatalf("спаны: %s", dump(spans))
	}
}

// 413 под обёрткой по-прежнему закрывает соединение (MaxBytesReader).
func TestServer413ClosesConnection(t *testing.T) {
	record(t)
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4)); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		}
	}), ServerOptions{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("0123456789")))
	if rec.Code != http.StatusRequestEntityTooLarge || rec.Header().Get("Connection") != "close" {
		t.Fatalf("код %d, Connection %q", rec.Code, rec.Header().Get("Connection"))
	}
}

// По умолчанию трассы своих сервисов (консоль → движок) сохраняются целиком,
// даже при доле новых трасс 0; доля для них — отдельной переменной.
func TestRemoteRatioDefault(t *testing.T) {
	if RemoteRatio(func(string) string { return "" }) != 1 {
		t.Error("по умолчанию — 1")
	}
	if RemoteRatio(func(string) string { return "0.5" }) != 0.5 || RemoteRatio(func(string) string { return "7" }) != 1 {
		t.Error("разбор ARGUS_OTEL_REMOTE_SAMPLER_ARG")
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{9}, SpanID: trace.SpanID{1}, TraceFlags: trace.FlagsSampled, Remote: true})
	p := sdktrace.SamplingParameters{ParentContext: trace.ContextWithRemoteSpanContext(context.Background(), sc), TraceID: sc.TraceID()}
	if Sampler(0, 1, []byte("k")).ShouldSample(p).Decision != sdktrace.RecordAndSample {
		t.Error("трасса консоли отброшена долей новых трасс")
	}
	if Sampler(1, 1, []byte("k")).ShouldSample(sdktrace.SamplingParameters{ParentContext: context.Background(), TraceID: trace.TraceID{1}}).Decision != sdktrace.RecordAndSample {
		t.Error("новая трасса при ratio 1")
	}
}
