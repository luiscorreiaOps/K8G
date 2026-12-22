// Package telemetry provides opt-in OpenTelemetry tracing and metrics for
// collection, analysis and investigation steps. Logs are not exported
// over OTLP.
//
// Nothing is exported unless Init is called (--otel-endpoint). Until then
// the global providers are OpenTelemetry's no-ops, so call sites use
// Tracer and Meter unconditionally.
//
// Attributes are limited to values already safe in K8G's JSON output
// (namespace, hashed cluster identity, kind, counts, status strings),
// never raw evidence, label values or error text.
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

// String, Int and Bool build attributes without importing
// go.opentelemetry.io/otel/attribute at call sites.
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

// Init configures the global TracerProvider and MeterProvider to export
// over OTLP/HTTP to endpoint, a full URL such as "http://127.0.0.1:4318".
// The returned shutdown flushes buffered spans and metrics and must be
// called before exit: metrics are otherwise exported only hourly (see
// newMeterProvider).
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
