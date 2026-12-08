package telemetry

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

var (
	sqlNoise = regexp.MustCompile(`--[^\n]*|/\*[\s\S]*?\*/|'(?:[^'\\]|\\.)*'`)
	sqlInto  = regexp.MustCompile(`(?i)\bINTO\s+(?:TABLE\s+)?([A-Za-z_][A-Za-z0-9_.]*)`)
	sqlFrom  = regexp.MustCompile(`(?i)\bFROM\s+([A-Za-z_][A-Za-z0-9_.]*)`)
	sqlTable = regexp.MustCompile(`(?i)^\s*(?:ALTER|OPTIMIZE|TRUNCATE|DROP|CREATE)\s+TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?([A-Za-z_][A-Za-z0-9_.]*)`)
	sqlIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	sqlWords = regexp.MustCompile(`[A-Za-z]+`)
	sqlVerbs = map[string]bool{"SELECT": true, "INSERT": true, "ALTER": true, "CREATE": true, "DROP": true, "OPTIMIZE": true, "TRUNCATE": true, "SYSTEM": true, "SHOW": true, "DESCRIBE": true, "EXISTS": true, "DELETE": true, "UPDATE": true, "RENAME": true, "KILL": true}
)

// topLevel — текст вне скобок (подзапросы и аргументы функций — пробелы).
func topLevel(s string) string {
	b := []byte(s)
	depth := 0
	for i, c := range b {
		switch {
		case c == '(':
			depth++
			b[i] = ' '
		case c == ')':
			if depth > 0 {
				depth--
			}
			b[i] = ' '
		case depth > 0:
			b[i] = ' '
		}
	}
	return string(b)
}

// SQLSummary — операция и главная таблица запроса («SELECT», «events»): имена
// из текста SQL, не данные. Комментарии и строковые литералы отбрасываются до
// разбора; операция — из списка известных (иначе «query»), таблица — простой
// идентификатор без базы (иначе пусто).
func SQLSummary(query string) (op, table string) {
	s := sqlNoise.ReplaceAllString(query, " ")
	top := topLevel(s)
	op = "query"
	// Первое известное слово вне скобок: «WITH (…) AS m SELECT …» — SELECT.
	for i, w := range sqlWords.FindAllString(top, 32) {
		w = strings.ToUpper(w)
		if sqlVerbs[w] {
			op = w
			break
		}
		if i == 0 && w != "WITH" {
			break
		}
	}
	re := sqlFrom
	switch op {
	case "INSERT":
		re = sqlInto
	case "ALTER", "OPTIMIZE", "TRUNCATE", "DROP", "CREATE":
		re = sqlTable
	}
	m := re.FindStringSubmatch(top) // главная таблица — вне подзапросов
	if m == nil {
		m = re.FindStringSubmatch(s)
	}
	if m != nil {
		t := m[1]
		if i := strings.LastIndexByte(t, '.'); i >= 0 {
			t = t[i+1:] // argus.events → events
		}
		if sqlIdent.MatchString(t) {
			table = t
		}
	}
	return op, table
}

// StartDB — клиентский спан запроса к ClickHouse под спаном ARGUS: «clickhouse
// SELECT events», атрибуты db.system(.name), операция, таблица. Ни SQL, ни
// параметров. Без родителя (фоновый вызов вне трассы) — no-op спан.
func StartDB(ctx context.Context, query string) (context.Context, trace.Span) {
	if !Joined(ctx) {
		return ctx, trace.SpanFromContext(context.Background())
	}
	op, table := SQLSummary(query)
	name := "clickhouse " + op
	attrs := []attribute.KeyValue{
		attribute.String("db.system", "clickhouse"),
		attribute.String("db.system.name", "clickhouse"),
		attribute.String("db.operation.name", op),
	}
	if table != "" {
		name += " " + table
		attrs = append(attrs, attribute.String("db.collection.name", table))
	}
	return Tracer().Start(ctx, name, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(attrs...))
}

// EndDB завершает спан запроса к ClickHouse. status — HTTP-код (0 — ответа нет),
// code — код исключения ClickHouse; err — транспортная ошибка или ошибка ответа:
// текст исключения ClickHouse цитирует данные строки, поэтому в спан — только
// статус и код, а транспортная ошибка — через ErrorText (без адреса с SQL).
func EndDB(span trace.Span, status int, code string, err error) {
	if !span.IsRecording() {
		span.End()
		return
	}
	if status > 0 {
		span.SetAttributes(attribute.Int("http.response.status_code", status))
	}
	if n, cerr := strconv.Atoi(strings.TrimSpace(code)); cerr == nil && n > 0 {
		span.SetAttributes(attribute.String("db.response.status_code", strconv.Itoa(n)))
	}
	switch {
	case err != nil && status == 0:
		Fail(span, err)
	case err != nil || status >= 400:
		msg := "clickhouse HTTP " + strconv.Itoa(status)
		if n, cerr := strconv.Atoi(strings.TrimSpace(code)); cerr == nil && n > 0 {
			msg += " code " + strconv.Itoa(n)
		}
		span.SetStatus(codes.Error, msg)
	}
	span.End()
}
