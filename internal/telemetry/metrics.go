package telemetry

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
)

func newMeterProvider(ctx context.Context, host, path string, insecure bool, res *resource.Resource) (*sdkmetric.MeterProvider, error) {
	opts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpoint(host), otlpmetrichttp.WithTimeout(10 * time.Second)}
	if insecure {
		opts = append(opts, otlpmetrichttp.WithInsecure())
	}
	if path != "" && path != "/" {
		opts = append(opts, otlpmetrichttp.WithURLPath(path))
	}
	exporter, err := otlpmetrichttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	// A one-hour export interval is effectively "never fires on its own" --
	// deliberate, since a CLI invocation is too short-lived to ever reach
	// it; Init's returned shutdown is what actually force-flushes and
	// exports every recorded metric exactly once, at the end of the run.
	reader := sdkmetric.NewPeriodicReader(exporter, sdkmetric.WithInterval(time.Hour))
	return sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithResource(res)), nil
}
