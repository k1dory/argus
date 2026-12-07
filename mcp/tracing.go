package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/devitex-soft/argus/mcp/internal/telemetry"
)

// toolNames — инструменты сервера (newServer); имя вне списка в спан не идёт:
// его присылает клиент, и произвольная строка не должна становиться именем спана.
var toolNames = map[string]bool{
	"search_alerts": true, "search_events": true, "get_log": true, "list_incidents": true,
	"get_incident": true, "sources_health": true, "get_actor": true,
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
