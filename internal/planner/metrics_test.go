package planner

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type outcomeError string

func (e outcomeError) Error() string          { return string(e) }
func (e outcomeError) AdvisorOutcome() string { return string(e) }

func TestAdvisorCallsAreCountedByOutcome(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	for _, a := range []Advisor{fake{"A", nil}, fake{"ABSTAIN", nil}, fake{"garbage", nil}, fake{"", errors.New("offline")}, fake{"", fmt.Errorf("x: %w", outcomeError("circuit_open"))}} {
		if _, err := RunBounded(context.Background(), b, r, a, 1); err != nil {
			t.Fatal(err)
		}
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "k8g.advisor.calls" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				outcome, _ := dp.Attributes.Value("outcome")
				task, _ := dp.Attributes.Value("task")
				got[task.AsString()+"/"+outcome.AsString()] += dp.Value
			}
		}
	}
	want := map[string]int64{"choose/selected": 1, "choose/abstain": 1, "choose/invalid": 1, "choose/error": 1, "choose/circuit_open": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
