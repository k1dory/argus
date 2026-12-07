// Package telemetry — трассировка Go-сервисов ARGUS (OpenTelemetry, OTLP/HTTP
// protobuf) по тем же правилам, что у консоли (web/src/lib/otel):
//
//   - включается только адресом OTLP (OTEL_EXPORTER_OTLP_ENDPOINT или
//     OTEL_EXPORTER_OTLP_TRACES_ENDPOINT); OTEL_SDK_DISABLED=true и
//     OTEL_TRACES_EXPORTER=none выключают и при заданном адресе. Выключено —
//     глобальный провайдер не ставится, обёртки пропускают запросы как есть;
//   - имя сервиса — OTEL_SERVICE_NAME, иначе имя по умолчанию (argus-engine…);
//   - в спаны не попадают query-строки и пути URL, SQL, заголовки, токены;
//     текст ошибок проходит Redact.
//
// Канон — engine/internal/telemetry; collector/internal/telemetry и
// mcp/internal/telemetry — побайтовые копии (make telemetry-sync), их
// совпадение проверяет scripts/telemetry_sync_test.go.
package telemetry

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// scope — имя инструментации спанов ARGUS.
const scope = "github.com/devitex-soft/argus/telemetry"

// on — установлен ли провайдер (Setup или Install). Пока нет — обёртки HTTP
// не трогают запрос, спаны не создаются: выключенная трассировка ничего не стоит.
var on atomic.Bool

// Tracer — трассировщик ARGUS из глобального провайдера (no-op, пока Setup не
// поставил настоящий).
func Tracer() trace.Tracer { return otel.Tracer(scope) }

// Enabled — включать ли трассировку по окружению (getenv — os.Getenv).
func Enabled(getenv func(string) string) bool {
	if strings.EqualFold(strings.TrimSpace(getenv("OTEL_SDK_DISABLED")), "true") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(getenv("OTEL_TRACES_EXPORTER")), "none") {
		return false
	}
	return strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")) != "" ||
		strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != ""
}

// Setup включает трассировку, если её просит окружение (Enabled), и возвращает
// функцию досылки и остановки. Выключено — no-op и nil: глобальные провайдер и
// пропагатор не меняются. service — имя по умолчанию (OTEL_SERVICE_NAME
// переопределяет), version — service.version.
func Setup(ctx context.Context, service, version string) (shutdown func(context.Context) error, err error) {
	shutdown = func(context.Context) error { return nil }
	if !Enabled(os.Getenv) {
		return shutdown, nil
	}
	if p := strings.TrimSpace(firstEnv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL")); p != "" && p != "http/protobuf" {
		slog.Warn("трассировка: поддерживается только OTLP/HTTP protobuf, протокол из окружения не применяется", "protocol", Redact(p))
	}
	// Адрес, заголовки (OTEL_EXPORTER_OTLP_HEADERS), TLS — стандартными
	// переменными, их разбирает сам экспортёр.
	exp, err := otlptracehttp.New(ctx)
	if err != nil {
		return shutdown, fmt.Errorf("трассировка: экспортёр OTLP: %s", Redact(err.Error()))
	}
	res, err := resource.New(ctx,
		resource.WithAttributes(attribute.String("service.name", service), attribute.String("service.version", version)),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv(), // OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES — поверх умолчаний
	)
	if err != nil && !errors.Is(err, resource.ErrPartialResource) {
		return shutdown, fmt.Errorf("трассировка: ресурс: %s", Redact(err.Error()))
	}
	ratio, remote := SamplerRatio(os.Getenv), RemoteRatio(os.Getenv)
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(Sampler(ratio, remote, []byte(os.Getenv("ARGUS_OTEL_SAMPLING_KEY")))),
		sdktrace.WithRawSpanLimits(Limits()),
	)
	// Отказ экспорта (коллектор лежит, батч отвергнут) SDK сообщает через
	// otel.Handle, по умолчанию — строкой log.Print без уровня. Потерянные спаны —
	// ошибка: ERROR в журнал сервиса, без адреса и заголовков.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(ExportError))
	Install(tp)
	slog.Info("трассировка включена", "service", serviceName(service), "collector", CollectorHost(firstEnv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT")), "ratio", ratio, "remote_ratio", remote)
	return tp.Shutdown, nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func serviceName(def string) string {
	if v := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME")); v != "" {
		return v
	}
	return def
}

// CollectorHost — схема, хост и порт адреса коллектора для журнала: учётка,
// путь и query из адреса не печатаются.
func CollectorHost(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "адрес задан"
	}
	return u.Scheme + "://" + u.Host
}

// Install ставит tp глобальным провайдером и W3C traceparent пропагатором
// (baggage не принимается и не передаётся). Тесты ставят провайдер в памяти;
// Install(nil) возвращает выключенное состояние.
func Install(tp trace.TracerProvider) {
	if tp == nil {
		on.Store(false)
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator())
		return
	}
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	on.Store(true)
}

// Limits — потолки спана: атрибуты короткие и их немного. Свои атрибуты
// ARGUS и так ограничены (маршрут, операция, таблица, счётчики), потолок —
// страховка от длинного значения из чужого кода.
func Limits() sdktrace.SpanLimits {
	return sdktrace.SpanLimits{
		AttributeValueLengthLimit:   256,
		AttributeCountLimit:         32,
		EventCountLimit:             16,
		LinkCountLimit:              8,
		AttributePerEventCountLimit: 8,
		AttributePerLinkCountLimit:  8,
	}
}

// SamplerRatio — доля новых трасс из OTEL_TRACES_SAMPLER / OTEL_TRACES_SAMPLER_ARG:
// always_off — 0, always_on — 1, *traceidratio — ARG (0..1); по умолчанию 1,
// как у консоли. Неразборчивое значение — 1 с предупреждением.
func SamplerRatio(getenv func(string) string) float64 {
	switch s := strings.ToLower(strings.TrimSpace(getenv("OTEL_TRACES_SAMPLER"))); s {
	case "always_off", "parentbased_always_off":
		return 0
	case "always_on", "parentbased_always_on":
		return 1
	case "", "traceidratio", "parentbased_traceidratio":
	default:
		slog.Warn("трассировка: OTEL_TRACES_SAMPLER не поддерживается, сэмплируются все трассы", "sampler", Redact(s))
		return 1
	}
	arg := strings.TrimSpace(getenv("OTEL_TRACES_SAMPLER_ARG"))
	if arg == "" {
		return 1
	}
	r, err := strconv.ParseFloat(arg, 64)
	if err != nil || r < 0 || r > 1 {
		slog.Warn("трассировка: OTEL_TRACES_SAMPLER_ARG — ожидается число 0..1, сэмплируются все трассы", "value", Redact(arg))
		return 1
	}
	return r
}

// RemoteRatio — доля трасс, пришедших от своих сервисов с traceparent
// (консоль → движок): ARGUS_OTEL_REMOTE_SAMPLER_ARG, 0..1, по умолчанию 1.
// Консоль сэмплирует все свои трассы (AlwaysOn), и доля новых трасс
// (OTEL_TRACES_SAMPLER_ARG) к ним не применяется — иначе трасса оператора
// чаще всего оставалась бы без работы движка.
func RemoteRatio(getenv func(string) string) float64 {
	arg := strings.TrimSpace(getenv("ARGUS_OTEL_REMOTE_SAMPLER_ARG"))
	if arg == "" {
		return 1
	}
	r, err := strconv.ParseFloat(arg, 64)
	if err != nil || r < 0 || r > 1 {
		slog.Warn("трассировка: ARGUS_OTEL_REMOTE_SAMPLER_ARG — ожидается число 0..1, сэмплируются все трассы", "value", Redact(arg))
		return 1
	}
	return r
}

// Sampler оставляет долю ratio трасс, начатых здесь, и следует решению
// родителя из этого же процесса. Родитель из сети (traceparent вызывающего) не
// решает: sampled=1 в каждом запросе заставил бы хранить каждую трассу. Не
// решает и сам его trace id: TraceIDRatioBased сравнивает младшие биты id с
// порогом, и вызывающий, подобрав id, проходил бы всегда. Удалённая трасса
// сэмплируется с долей remote по HMAC-SHA256(key, trace id): решение одинаково
// для всех запросов одной трассы, а без ключа id под порог не подобрать. Пустой
// ключ — случайный на процесс (сервисы с общим ARGUS_OTEL_SAMPLING_KEY решают одинаково).
func Sampler(ratio, remote float64, key []byte) sdktrace.Sampler {
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	r := keyedRatio{ratio: remote, key: key}
	return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio),
		sdktrace.WithRemoteParentSampled(r), sdktrace.WithRemoteParentNotSampled(r))
}

type keyedRatio struct {
	ratio float64
	key   []byte
}

func (k keyedRatio) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	keep := k.ratio >= 1
	if !keep && k.ratio > 0 {
		m := hmac.New(sha256.New, k.key)
		m.Write(p.TraceID[:])
		keep = float64(binary.BigEndian.Uint64(m.Sum(nil)[:8])) < k.ratio*float64(^uint64(0))
	}
	d := sdktrace.Drop
	if keep {
		d = sdktrace.RecordAndSample
	}
	// tracestate вызывающего не наследуется: в нём бывают чужие идентификаторы,
	// а экспортёр пишет его в спан как есть.
	return sdktrace.SamplingResult{Decision: d}
}

func (k keyedRatio) Description() string { return fmt.Sprintf("ArgusKeyedTraceIDRatio{%g}", k.ratio) }

// ExportError — обработчик ошибок OpenTelemetry: ERROR в журнал сервиса,
// текст через Redact (адрес коллектора с учёткой, заголовки).
func ExportError(err error) {
	slog.Error("трассировка: спаны не отправлены", "component", "telemetry", "err", ErrorText(err))
}

// Span — внутренний спан (цикл движка, батч коллектора). Без родителя
// начинает трассу; при выключенной трассировке — no-op.
func Span(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return Tracer().Start(ctx, name, trace.WithAttributes(attrs...))
}

// Joined — есть ли в ctx записываемый спан, к которому стоит присоединяться.
func Joined(ctx context.Context) bool {
	return on.Load() && trace.SpanFromContext(ctx).IsRecording()
}

// WithSpanOf — ctx с текущим спаном из from: обработчик, который работает в
// отвязанном контексте (context.WithoutCancel(e.ctx)), остаётся в трассе запроса.
func WithSpanOf(ctx, from context.Context) context.Context {
	return trace.ContextWithSpan(ctx, trace.SpanFromContext(from))
}

// End завершает span; err — ошибка (nil — успех): статус и событие exception
// с типом и текстом через ErrorText. Возвращает err.
func End(span trace.Span, err error) error {
	if err != nil {
		Fail(span, err)
	}
	span.End()
	return err
}

// Fail отмечает span ошибкой без завершения: тип и очищенный текст.
func Fail(span trace.Span, err error) {
	if err == nil || !span.IsRecording() {
		return
	}
	msg := ErrorText(err)
	span.AddEvent("exception", trace.WithAttributes(
		attribute.String("exception.type", fmt.Sprintf("%T", err)),
		attribute.String("exception.message", msg)))
	span.SetStatus(codes.Error, msg)
}
