package telemetry

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// withManualMeter installs a meter provider with a manual reader for the
// test and restores the previous global provider afterwards.
func withManualMeter(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(prev) })
	return reader
}

// sums returns each data point of the named Int64 sum, keyed by its
// attribute set rendered as "k=v,k=v".
func sums(t *testing.T, reader *sdkmetric.ManualReader, name string) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is %T, not an int64 sum", name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				key := ""
				iter := dp.Attributes.Iter()
				for iter.Next() {
					kv := iter.Attribute()
					if key != "" {
						key += ","
					}
					key += string(kv.Key) + "=" + kv.Value.String()
				}
				out[key] += dp.Value
			}
		}
	}
	return out
}

func TestRecordAdvisorCallCountsByTaskProfileOutcomeAndTokensByDirection(t *testing.T) {
	reader := withManualMeter(t)
	ctx := context.Background()
	RecordAdvisorCall(ctx, "choose", AdvisorSelected, GenAIUsage{Profile: "primary", InputTokens: 120, OutputTokens: 1, Reported: true})
	RecordAdvisorCall(ctx, "choose", AdvisorSelected, GenAIUsage{Profile: "primary", InputTokens: 80, OutputTokens: 2, Reported: true})
	RecordAdvisorCall(ctx, "explain", AdvisorInvalid, GenAIUsage{Profile: "hosted", InputTokens: 300, OutputTokens: 40, Reported: true})
	// Usage not reported (a cached answer, an open circuit): no tokens.
	RecordAdvisorCall(ctx, "choose", AdvisorCircuitOpen, GenAIUsage{Profile: "primary", InputTokens: 999})
	// Unknown values never widen the attribute sets.
	RecordAdvisorCall(ctx, "free text task", "weird", GenAIUsage{Profile: "payments/checkout-api"})
	RecordAdvisorCall(ctx, "choose", AdvisorError, GenAIUsage{})

	calls := sums(t, reader, "k8g.advisor.calls")
	want := map[string]int64{
		"outcome=selected,profile=primary,task=choose":     2,
		"outcome=invalid,profile=hosted,task=explain":      1,
		"outcome=circuit_open,profile=primary,task=choose": 1,
		"outcome=error,profile=other,task=other":           1,
		"outcome=error,profile=none,task=choose":           1,
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("calls:\n got %v\nwant %v", calls, want)
	}
	tokens := sums(t, reader, "k8g.advisor.tokens")
	if fmt.Sprint(tokens) != fmt.Sprint(map[string]int64{"direction=input": 500, "direction=output": 43}) {
		t.Fatalf("tokens: %v", tokens)
	}
}

type outcomeErr string

func (e outcomeErr) Error() string          { return string(e) }
func (e outcomeErr) AdvisorOutcome() string { return string(e) }

func TestAdvisorErrorOutcomeFollowsTheChain(t *testing.T) {
	cases := map[error]string{
		fmt.Errorf("wrapped: %w", outcomeErr(AdvisorCircuitOpen)):   AdvisorCircuitOpen,
		fmt.Errorf("wrapped: %w", outcomeErr(AdvisorEgressRefused)): AdvisorEgressRefused,
		outcomeErr("not-an-outcome"):                                AdvisorError,
		errors.New("plain"):                                         AdvisorError,
	}
	for err, want := range cases {
		if got := AdvisorErrorOutcome(err); got != want {
			t.Errorf("%v: got %s, want %s", err, got, want)
		}
	}
}

func TestAdvisorMetricAttributesStayFixed(t *testing.T) {
	// The attribute keys are the documented ones and nothing else.
	reader := withManualMeter(t)
	RecordAdvisorCall(context.Background(), "explain", AdvisorAbstain, GenAIUsage{Profile: "p", RequestModel: "secret-model", ProviderName: "x", InputTokens: 1, Reported: true})
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	allowed := map[attribute.Key]bool{"task": true, "profile": true, "outcome": true, "direction": true}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				for _, kv := range dp.Attributes.ToSlice() {
					if !allowed[kv.Key] || kv.Value.String() == "secret-model" {
						t.Fatalf("%s carries %s=%s", m.Name, kv.Key, kv.Value.String())
					}
				}
			}
		}
	}
}
