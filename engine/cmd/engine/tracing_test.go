package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/devitex-soft/argus/engine/internal/telemetry"
)

// Запрос консоли с traceparent: серверный спан движка по шаблону маршрута и
// спаны ClickHouse — в трассе консоли; ни id инцидента, ни текста причины, ни
// SQL, ни токена в спанах.
func TestWorkflowRequestJoinsConsoleTrace(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	telemetry.Install(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp), sdktrace.WithSampler(telemetry.Sampler(1, 1, []byte("k")))))
	t.Cleanup(func() { telemetry.Install(nil) })

	e, _ := labelContractEngine(t, "in_progress", nil)
	body := `{"actor":"anna","role":"analyst","kind":"status","status":"observing","reason":"секретная-причина-оператора"}`
	req := httptest.NewRequest(http.MethodPost, "/incidents/INC-4/workflow?token=label-contract-token", strings.NewReader(body))
	req.Header.Set("X-Argus-Token", "label-contract-token")
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
	}
	spans := exp.GetSpans()
	var server, db int
	var out strings.Builder
	for _, s := range spans {
		if s.SpanContext.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Errorf("спан %q вне трассы консоли", s.Name)
		}
		switch {
		case s.Name == "POST /incidents/{id}/workflow":
			server++
		case strings.HasPrefix(s.Name, "clickhouse "):
			db++
		}
		fmt.Fprintf(&out, "%s %s %v\n", s.Name, s.Status.Description, s.Attributes)
	}
	if server != 1 || db == 0 {
		t.Fatalf("серверных %d, ClickHouse %d:\n%s", server, db, out.String())
	}
	for _, leak := range []string{"INC-4", "секретная", "label-contract-token", "WHERE", "anna"} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("в спанах %q:\n%s", leak, out.String())
		}
	}
}
