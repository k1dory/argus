package telemetry

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// ServerOptions — как трассировать входящие запросы.
type ServerOptions struct {
	// Route — шаблон маршрута запроса («POST /incidents/{id}/workflow»,
	// «/mcp»); пусто — не найден. Значения из пути в спан не попадают — только шаблон.
	Route func(*http.Request) string
	// Propagate — принимать traceparent вызывающего: только для своих сервисов
	// ARGUS (консоль → движок). Внешний источник (вебхук, агент) начинает новую трассу.
	Propagate bool
	// Skip — маршруты без спанов (пути шаблонов): /healthz, /metrics.
	Skip []string
}

// MuxRoute — Route по маршрутам mux (шаблон, с которым совпал запрос).
func MuxRoute(mux *http.ServeMux) func(*http.Request) string {
	return func(r *http.Request) string {
		_, pattern := mux.Handler(r)
		return pattern
	}
}

// Handler — серверный спан на запрос: имя «МЕТОД маршрут», атрибуты — метод,
// шаблон маршрута, код ответа. Путь, query, заголовки, адрес и User-Agent
// клиента не записываются. Обработчик получает запрос как есть.
func Handler(next http.Handler, o ServerOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !on.Load() {
			next.ServeHTTP(w, r)
			return
		}
		route := ""
		if o.Route != nil {
			route = routePath(o.Route(r))
		}
		if route != "" && slices.Contains(o.Skip, route) {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		if o.Propagate { // иначе чужой traceparent не читается: трасса начинается здесь
			ctx = otel.GetTextMapPropagator().Extract(ctx, propagation.HeaderCarrier(r.Header))
		}
		m := Method(r.Method)
		name := m
		attrs := []attribute.KeyValue{attribute.String("http.request.method", m)}
		if route != "" {
			name += " " + route
			attrs = append(attrs, attribute.String("http.route", route))
		}
		ctx, span := Tracer().Start(ctx, name, trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attrs...))
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			code := sw.status()
			span.SetAttributes(attribute.Int("http.response.status_code", code))
			if code >= 500 { // серверный спан: 4xx — ошибка вызывающего, не наша
				span.SetStatus(codes.Error, "")
			}
			span.End()
		}()
		next.ServeHTTP(sw, r.WithContext(ctx))
	})
}

// routePath — путь шаблона ServeMux без метода и хоста: «GET /x/{id}» → «/x/{id}».
func routePath(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if i := strings.IndexAny(pattern, " \t"); i >= 0 {
		pattern = strings.TrimSpace(pattern[i+1:])
	}
	if i := strings.IndexByte(pattern, '/'); i > 0 {
		pattern = pattern[i:] // «host/path» — хост из шаблона не нужен
	}
	return pattern
}

// Method — метод запроса для спана: стандартный или _OTHER (произвольная
// строка метода не становится именем спана).
func Method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return "_OTHER"
}

// statusWriter запоминает код ответа. Flush и Unwrap — для потоковых ответов
// (SSE MCP, http.ResponseController).
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	if code == http.StatusRequestEntityTooLarge {
		// http.MaxBytesReader закрывает соединение после 413 через приватный
		// интерфейс *response, который обёртка не передаёт: без Connection: close
		// сервер дочитывал бы остаток тела (и ждал замершего клиента).
		w.Header().Set("Connection", "close")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) status() int {
	if w.code == 0 {
		return http.StatusOK
	}
	return w.code
}

// Transport — клиентский спан на исходящий запрос под спаном ARGUS (запрос,
// цикл движка, разбор); вызов из фонового цикла без трассы идёт напрямую.
// В спане — метод, хост и код ответа: ни пути, ни query, ни заголовков (в них
// бывают ключи: токен бота в пути, подпись в query). 4xx/5xx — ошибка вызова.
// peer — свой сервис ARGUS: ему уходит traceparent, и его спаны встают в ту же
// трассу; третьим сторонам (LLM, вебхуки, Telegram, Wazuh) — не уходит.
func Transport(base http.RoundTripper, peer bool) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if t, ok := base.(*transport); ok {
		base = t.base
	}
	return &transport{base: base, peer: peer}
}

type transport struct {
	base http.RoundTripper
	peer bool
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !on.Load() || !trace.SpanContextFromContext(r.Context()).IsValid() {
		return t.base.RoundTrip(r)
	}
	if !trace.SpanFromContext(r.Context()).IsRecording() {
		// Трасса отброшена сэмплером: спана нет, но своему сервису решение
		// (sampled=0) передаётся — иначе он начал бы свою записываемую трассу.
		if t.peer {
			r = r.Clone(r.Context())
			otel.GetTextMapPropagator().Inject(r.Context(), propagation.HeaderCarrier(r.Header))
		}
		return t.base.RoundTrip(r)
	}
	m := Method(r.Method)
	ctx, span := Tracer().Start(r.Context(), "HTTP "+m, trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("http.request.method", m), attribute.String("server.address", r.URL.Hostname())))
	if t.peer {
		r = r.Clone(ctx) // RoundTripper не меняет запрос вызывающего
		otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(r.Header))
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return resp, End(span, err)
	}
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	if resp.StatusCode >= 400 {
		span.SetStatus(codes.Error, http.StatusText(resp.StatusCode))
	}
	if resp.Body == nil || resp.Body == http.NoBody || resp.StatusCode == http.StatusSwitchingProtocols {
		span.End()
		return resp, nil
	}
	// Спан закрывается с телом ответа: обрыв или зависание тела после
	// успешных заголовков — ошибка вызова, а не короткий успешный запрос.
	resp.Body = &spanBody{ReadCloser: resp.Body, span: span}
	return resp, nil
}

// spanBody завершает клиентский спан на EOF, ошибке чтения или Close.
type spanBody struct {
	io.ReadCloser
	span trace.Span
	once sync.Once
}

func (b *spanBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	switch {
	case err == io.EOF:
		b.end(nil)
	case err != nil:
		b.end(err)
	}
	return n, err
}

func (b *spanBody) Close() error {
	err := b.ReadCloser.Close()
	b.end(nil)
	return err
}

func (b *spanBody) end(err error) {
	b.once.Do(func() { _ = End(b.span, err) })
}

// Unwrap — RoundTripper под обёрткой Transport (rt как есть, если не обёрнут).
func Unwrap(rt http.RoundTripper) http.RoundTripper {
	if t, ok := rt.(*transport); ok {
		return t.base
	}
	return rt
}

// CloseIdleConnections — http.Client.CloseIdleConnections доходит до base.
func (t *transport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
