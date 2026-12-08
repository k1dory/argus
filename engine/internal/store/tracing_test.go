package store

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/devitex-soft/argus/engine/internal/telemetry"
)

// Спан запроса: операция и таблица; код исключения — и из заголовка, и из тела
// (HTTP 200); ни SQL, ни текста исключения, ни учётки.
func TestDoSpanCarriesExceptionCode(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	telemetry.Install(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { telemetry.Install(nil) })
	for _, tc := range []struct{ body, hdr string }{
		{"{\"c\":1}\nCode: 159. DB::Exception: Timeout exceeded for 'ivan'", ""},
		{"", "241"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.hdr != "" {
				w.Header().Set("X-ClickHouse-Exception-Code", tc.hdr)
			}
			fmt.Fprint(w, tc.body)
		}))
		ctx, root := telemetry.Span(context.Background(), "root")
		_, _ = New(srv.URL, "argus", "argus_engine", "pw").do(ctx, "SELECT * FROM events WHERE actor_name = {a:String}", nil, map[string]string{"a": "ivan"})
		root.End()
		srv.Close()
	}
	var out strings.Builder
	for _, s := range exp.GetSpans() {
		fmt.Fprintf(&out, "%s|%s|%v\n", s.Name, s.Status.Description, s.Attributes)
	}
	for _, want := range []string{"clickhouse SELECT events|clickhouse HTTP 200 code 159", "clickhouse SELECT events|clickhouse HTTP 200 code 241"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("нет %q:\n%s", want, out.String())
		}
	}
	for _, leak := range []string{"ivan", "actor_name", "DB::Exception", "pw", "argus_engine"} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("в спанах %q:\n%s", leak, out.String())
		}
	}
}
