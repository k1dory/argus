package main

import (
	"context"
	"errors"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/devitex-soft/argus/mcp/internal/telemetry"
)

// toolNames — инструменты сервера (newServer); имя вне списка в спан не идёт:
// его присылает клиент, и произвольная строка не должна становиться именем спана.
var toolNames = map[string]bool{
	"search_alerts": true, "search_events": true, "get_log": true, "list_incidents": true,
	"get_incident": true, "sources_health": true, "get_actor": true,
	"get_instruction": true, "submit_verdict": true, "trial_queue": true,
}

// traceTools — спан на вызов инструмента: «mcp.tool <имя>», без аргументов и
// результата (это данные SIEM и запрос агента). Вызовы консоли — дочерние
// HTTP-спаны с traceparent: консоль и движок продолжают ту же трассу.
func traceTools(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		call, ok := req.(*mcp.CallToolRequest)
		if method != "tools/call" || !ok || call.Params == nil {
			return next(ctx, method, req)
		}
		name := call.Params.Name
		if !toolNames[name] {
			name = "_OTHER"
		}
		// В stateful Streamable HTTP контекст метода — от запроса инициализации
		// сессии: родитель — спан текущего HTTP-запроса из requestSpanHeader.
		if call.Extra != nil {
			ctx = withRequestSpan(ctx, call.Extra.Header)
		}
		ctx, span := telemetry.Span(ctx, "mcp.tool "+name, attribute.String("mcp.tool.name", name))
		defer span.End()
		res, err := next(ctx, method, req)
		if err != nil {
			span.SetStatus(codes.Error, "mcp: ошибка протокола")
		} else if r, ok := res.(*mcp.CallToolResult); ok && r != nil && r.IsError {
			span.SetStatus(codes.Error, "mcp: инструмент вернул ошибку") // текст ошибки может цитировать данные
		}
		return res, err
	}
}

// spanHeader — внутренний заголовок: контекст серверного спана текущего
// HTTP-запроса для middleware инструментов (SDK отдаёт им заголовки запроса,
// но не его контекст). Присланный клиентом всегда удаляется.
const spanHeader = "X-Argus-Mcp-Span"

// requestSpanHeader кладёт в spanHeader traceparent серверного спана запроса.
func requestSpanHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(spanHeader)
		if sc := trace.SpanContextFromContext(r.Context()); sc.IsValid() {
			c := propagation.HeaderCarrier{}
			propagation.TraceContext{}.Inject(r.Context(), c)
			if tp := c.Get("traceparent"); tp != "" {
				r.Header.Set(spanHeader, tp)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// withRequestSpan — ctx с родителем из spanHeader. Заголовок ставит сам сервер
// (requestSpanHeader), поэтому родитель — локальный: решение сэмплера
// серверного спана сохраняется.
func withRequestSpan(ctx context.Context, h http.Header) context.Context {
	tp := h.Get(spanHeader)
	if tp == "" {
		return ctx
	}
	c := propagation.HeaderCarrier{}
	c.Set("traceparent", tp)
	sc := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(context.Background(), c))
	if !sc.IsValid() {
		return ctx
	}
	return trace.ContextWithSpanContext(ctx, sc.WithRemote(false))
}

// serveUntilSignal — HTTP до SIGINT/SIGTERM, затем остановка с дренажом (не
// дольше 4 секунд) и возврат: спаны досылает отложенный flushTracing в main.
// Без обработчика сигнала процесс завершался сразу и терял очередь спанов.
func serveUntilSignal(srv *http.Server) error {
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	var err error
	select {
	case err = <-errc:
	case <-sig.Done():
		// Бюджет остановки — в 10 с docker stop: дренаж до 4 с, затем открытые
		// SSE-потоки закрываются принудительно, досылка спанов — до 5 с.
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		if srv.Shutdown(ctx) != nil {
			_ = srv.Close()
		}
		cancel()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// flushTracing досылает спаны и останавливает провайдер (не дольше 5 секунд).
func flushTracing(stopTracing func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := stopTracing(ctx); err != nil {
		telemetry.ExportError(err)
	}
}
