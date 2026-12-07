package sink

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/devitex-soft/argus/collector/internal/telemetry"
)

// Батч — один спан и спаны вставок ClickHouse под ним: таблица и код
// исключения, без строк события и без текста исключения (он цитирует данные).
func TestWriteBatchSpans(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	telemetry.Install(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { telemetry.Install(nil) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Code: 27. DB::Exception: Cannot parse input: 'secret-row-value'")
	}))
	defer srv.Close()
	ch := New(srv.URL, "argus", "u", "pw")
	_ = ch.InsertEvents(context.Background(), []any{ev("outside")}) // вне трассы — без спана
	if n := len(exp.GetSpans()); n != 0 {
		t.Fatalf("вставка вне трассы дала %d спанов", n)
	}
	stats := &Stats{}
	q, err := NewDurableQueue(t.TempDir(), 1<<20, stats)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Push([]any{ev("secret-row-value")}); err != nil {
		t.Fatal(err)
	}
	w := NewWriter(ch, q, stats)
	w.Attempts = 1
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b, _ := q.Pop()
	w.WriteBatch(ctx, b)

	var out strings.Builder
	batches := 0
	for _, s := range exp.GetSpans() {
		if s.Name == "collector.write_batch" {
			batches++
		}
		fmt.Fprintf(&out, "%s|%s|%v\n", s.Name, s.Status.Description, s.Attributes)
	}
	if batches != 1 || !strings.Contains(out.String(), "clickhouse INSERT events|clickhouse HTTP 200 code 27") {
		t.Errorf("нет спана батча или вставки:\n%s", out.String())
	}
	for _, leak := range []string{"secret-row-value", "DB::Exception", "pw", "query="} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("в спанах %q:\n%s", leak, out.String())
		}
	}
}
