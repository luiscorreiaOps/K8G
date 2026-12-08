// Package telemetry provides opt-in OpenTelemetry tracing and metrics
// correlating one CLI invocation's collection, analysis and investigation
// steps (master spec section 13's OTel entry: "traces, metrics and logs to
// correlate execution and AI/tool activity; payload redaction; no
// secrets"). Logs were deliberately not added this pass: the OTLP logs
// exporter module is still pre-1.0 (v0.24.0 at the time this was written),
// a full major-version tier behind the traces/metrics exporters this
// package does depend on (both at the stable v1.48.0) -- not a silent
// scope cut, see ROADMAP.md for the full reasoning.
//
// Nothing is exported unless Init is explicitly called with a configured
// endpoint. Tracer() and Meter() always return valid, working
// implementations -- OpenTelemetry's default global providers are a
// documented no-op until a real one is registered, so every span/metric
// call site in this codebase is unconditional and safe even when telemetry
// was never configured; only Init itself needs to be gated behind the
// --otel-endpoint flag.
//
// Span and metric attributes are restricted to fields already considered
// safe to print in this codebase's own JSON output (namespace name, hashed
// cluster identity, resource kind, counts, status strings) -- never raw
// evidence, label values, or error message text that might embed
// unexpected detail.
package telemetry

import (
	"context"
	"errors"
	"net/url"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const instrumentationName = "k8g"

// Tracer returns this package's tracer. Safe to call unconditionally.
func Tracer() trace.Tracer { return otel.Tracer(instrumentationName) }

// Meter returns this package's meter. Safe to call unconditionally.
func Meter() metric.Meter { return otel.Meter(instrumentationName) }

// String and Int are thin wrappers so call sites never need to import
// go.opentelemetry.io/otel/attribute directly just to add one field.
func String(key, value string) attribute.KeyValue    { return attribute.String(key, value) }
func Int(key string, value int) attribute.KeyValue   { return attribute.Int(key, value) }
func Bool(key string, value bool) attribute.KeyValue { return attribute.Bool(key, value) }

func validEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("invalid OTel endpoint URL")
	}
	return u, nil
}

// Init configures the global TracerProvider and MeterProvider to export via
// OTLP/HTTP to endpoint (a full URL, e.g. "http://127.0.0.1:4318" or
// "http://otel-collector.observability.svc:4318"). The returned shutdown
// func force-flushes any buffered spans/metrics and must be called
// (deferred) before the process exits, or telemetry from a short-lived CLI
// invocation may never actually be sent -- the metric reader's periodic
// export interval is deliberately set to an hour (i.e. effectively never
// fires on its own) for exactly this reason; Shutdown is the only thing
// that actually exports anything in practice.
func Init(ctx context.Context, endpoint, version string) (shutdown func(context.Context) error, err error) {
	u, err := validEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	insecure := u.Scheme == "http"
	path := u.Path
	res, err := resource.New(ctx, resource.WithAttributes(
		attribute.String("service.name", "k8g"),
		attribute.String("service.version", version),
	))
	if err != nil {
		return nil, err
	}
	tp, err := newTracerProvider(ctx, u.Host, path, insecure, res)
	if err != nil {
		return nil, err
	}
	otel.SetTracerProvider(tp)
	mp, err := newMeterProvider(ctx, u.Host, path, insecure, res)
	if err != nil {
		return nil, err
	}
	otel.SetMeterProvider(mp)
	return func(shutdownCtx context.Context) error {
		traceErr := tp.Shutdown(shutdownCtx)
		metricErr := mp.Shutdown(shutdownCtx)
		return errors.Join(traceErr, metricErr)
	}, nil
}

func newTracerProvider(ctx context.Context, host, path string, insecure bool, res *resource.Resource) (*sdktrace.TracerProvider, error) {
	opts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(host), otlptracehttp.WithTimeout(10 * time.Second)}
	if insecure {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	if path != "" && path != "/" {
		opts = append(opts, otlptracehttp.WithURLPath(path))
	}
	exporter, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithResource(res)), nil
}
