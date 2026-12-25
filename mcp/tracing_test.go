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
	"time"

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
	server := newServer(&client{base: con.URL, token: "api-token", http: &http.Client{Transport: telemetry.Transport(nil, true)}}, ps, triageOptions{agentToken: strings.Repeat("a", 40), trial: true})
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

// spoofHeader — клиент пытается подсунуть родителя через внутренний заголовок.
type spoofHeader struct{ base http.RoundTripper }

func (s spoofHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(spanHeader, "00-11111111111111111111111111111111-2222222222222222-01")
	return s.base.RoundTrip(r)
}

// Stateful Streamable HTTP: спан инструмента — под серверным спаном своего
// POST, а не запроса инициализации сессии; подложенный клиентом заголовок не действует.
func TestToolSpanParentIsCurrentHTTPRequest(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	telemetry.Install(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	t.Cleanup(func() { telemetry.Install(nil) })
	con := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"rows":[],"total":0}`))
	}))
	defer con.Close()
	ps, err := newProfiles("full", []byte("pseudonym-key-for-tests-0123456789"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(&client{base: con.URL, token: "api-token", http: &http.Client{Transport: telemetry.Transport(nil, true)}}, ps, triageOptions{})
	inner := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	srv := httptest.NewServer(telemetry.Handler(requestSpanHeader(inner), telemetry.ServerOptions{}))
	defer srv.Close()
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL, HTTPClient: &http.Client{Transport: spoofHeader{http.DefaultTransport}}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	for i := 0; i < 2; i++ {
		if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "sources_health"}); err != nil {
			t.Fatal(err)
		}
	}
	// SDK отдаёт результат по SSE до выхода из обработчика: серверный спан POST
	// завершается чуть позже ответа — ждём родителя каждого спана инструмента. Число POST
	// не признак: их бывает больше, чем вызовов (инициализация, уведомления).
	var spans tracetest.SpanStubs
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		spans = exp.GetSpans()
		ended := map[string]bool{}
		for _, s := range spans {
			ended[s.SpanContext.SpanID().String()] = true
		}
		ready := 0
		for _, s := range spans {
			if s.Name == "mcp.tool sources_health" && ended[s.Parent.SpanID().String()] {
				ready++
			}
		}
		if ready == 2 {
			break
		}
	}
	byID := map[string]tracetest.SpanStub{}
	for _, s := range spans {
		byID[s.SpanContext.SpanID().String()] = s
		if s.SpanContext.TraceID().String() == "11111111111111111111111111111111" {
			t.Errorf("спан %q в трассе, подложенной клиентом", s.Name)
		}
	}
	traces := map[string]bool{}
	tools := 0
	for _, s := range spans {
		if s.Name != "mcp.tool sources_health" {
			continue
		}
		tools++
		p, ok := byID[s.Parent.SpanID().String()]
		if !ok || p.Name != "POST" {
			t.Errorf("родитель спана инструмента — %q, ожидался серверный спан POST", p.Name)
		}
		traces[s.SpanContext.TraceID().String()] = true
	}
	if tools != 2 || len(traces) != 2 {
		t.Errorf("спанов инструмента %d в %d трассах, ожидалось 2 в 2 (каждый POST — своя трасса)", tools, len(traces))
	}
}
