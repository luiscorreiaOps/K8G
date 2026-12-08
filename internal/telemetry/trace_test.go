package telemetry

import (
	"context"
	"testing"
)

func TestTracerIsSafeWithoutInit(t *testing.T) {
	// No Init call anywhere in this test: Tracer() must still return a
	// working no-op tracer, never panic, matching the package's whole
	// premise that every span-creation call site is unconditional.
	_, span := Tracer().Start(context.Background(), "unit-test-span")
	span.SetAttributes(String("k", "v"), Int("n", 1), Bool("b", true))
	span.End()
}

func TestMeterIsSafeWithoutInit(t *testing.T) {
	counter, err := Meter().Int64Counter("unit-test-counter")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(context.Background(), 1)
	histogram, err := Meter().Int64Histogram("unit-test-histogram")
	if err != nil {
		t.Fatal(err)
	}
	histogram.Record(context.Background(), 7)
}

func TestInitRejectsInvalidEndpoint(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://127.0.0.1:4318", "http://", "http://user:pass@127.0.0.1:4318"} {
		if _, err := Init(context.Background(), bad, "test"); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", bad)
		}
	}
}

func TestInitAcceptsValidEndpointAndShutdownIsSafe(t *testing.T) {
	shutdown, err := Init(context.Background(), "http://127.0.0.1:1", "test")
	if err != nil {
		t.Fatalf("expected a syntactically valid endpoint to be accepted (no network call happens here): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	cancel()
	if err := shutdown(ctx); err != nil {
		t.Logf("shutdown with an already-cancelled context returned %v (acceptable, exercising the path)", err)
	}
}
