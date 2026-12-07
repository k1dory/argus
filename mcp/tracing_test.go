package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/devitex-soft/argus/mcp/internal/telemetry"
)

// Вызов инструмента — спан «mcp.tool <имя>» без аргументов; запрос к консоли —
// дочерний спан, и консоль получает traceparent той же трассы.
func TestToolCallSpanPropagatesToConsole(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	telemetry.Install(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { telemetry.Install(nil) })

	var mu sync.Mutex
	var traceparent string
	con := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		traceparent = r.Header.Get("traceparent")
		mu.Unlock()
		_, _ = w.Write([]byte(`{"rows":[],"total":0}`))
	}))
	defer con.Close()
	ps, err := newProfiles("full", []byte("pseudonym-key-for-tests-0123456789"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(&client{base: con.URL, token: "api-token", http: &http.Client{Transport: telemetry.Transport(nil, true)}}, ps)
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// Список инструментов совпадает с toolNames — иначе имя нового попадёт в _OTHER.
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
		if !toolNames[tl.Name] {
			t.Errorf("инструмент %q не в toolNames", tl.Name)
		}
	}
	if len(names) != len(toolNames) {
		sort.Strings(names)
		t.Errorf("инструменты %v, toolNames %d", names, len(toolNames))
	}

	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_incidents", Arguments: map[string]any{"q": "секрет-из-запроса"}}); err != nil {
		t.Fatal(err)
	}
	_, _ = cs.CallTool(ctx, &mcp.CallToolParams{Name: "no_such_tool_secret"})

	var tool, httpSpan *tracetest.SpanStub
	var out strings.Builder
	spans := exp.GetSpans()
	for i := range spans {
		s := &spans[i]
		fmt.Fprintf(&out, "%s|%s|%v\n", s.Name, s.Status.Description, s.Attributes)
		switch s.Name {
		case "mcp.tool list_incidents":
			tool = s
		case "HTTP GET":
			httpSpan = s
		}
	}
	if tool == nil || httpSpan == nil {
		t.Fatalf("нет спанов инструмента и вызова консоли:\n%s", out.String())
	}
	if httpSpan.Parent.SpanID() != tool.SpanContext.SpanID() {
		t.Error("вызов консоли не под спаном инструмента")
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(traceparent, tool.SpanContext.TraceID().String()) {
		t.Errorf("консоль получила traceparent %q, трасса %s", traceparent, tool.SpanContext.TraceID())
	}
	for _, leak := range []string{"секрет", "no_such_tool", "api-token", "/api/"} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("в спанах %q:\n%s", leak, out.String())
		}
	}
}
