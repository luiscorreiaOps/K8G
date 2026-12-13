package remediation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

type fakeSLOQuerier struct {
	result prometheus.Result
	err    error
	calls  int
}

func (f *fakeSLOQuerier) Query(ctx context.Context, query string, at time.Time) (prometheus.Result, error) {
	f.calls++
	return f.result, f.err
}

func scalarResult(v float64) prometheus.Result {
	return prometheus.Result{ResultType: "scalar", Scalar: &prometheus.Sample{Float: v}}
}

func TestCheckSLOsNoDeclaredSLOsIsAlwaysANoOp(t *testing.T) {
	if err := checkSLOs(context.Background(), nil, nil); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestCheckSLOsFailsClosedWithNoMetricsBackendConfigured(t *testing.T) {
	slos := []SLO{{Name: "availability", Query: "up", Compare: "gte", Threshold: 1}}
	if err := checkSLOs(context.Background(), nil, slos); err == nil {
		t.Fatal("expected an error with a declared SLO but no configured querier")
	}
}

func TestCheckSLOsEvaluatesEveryComparator(t *testing.T) {
	for _, tc := range []struct {
		compare   string
		threshold float64
		value     float64
		wantHold  bool
	}{
		{"gte", 0.99, 0.995, true},
		{"gte", 0.99, 0.98, false},
		{"gt", 0, 1, true},
		{"gt", 1, 1, false},
		{"lte", 0.05, 0.05, true},
		{"lte", 0.05, 0.06, false},
		{"lt", 0.05, 0.01, true},
		{"lt", 0.05, 0.05, false},
		{"eq", 1, 1, true},
		{"eq", 1, 0, false},
	} {
		t.Run(tc.compare, func(t *testing.T) {
			q := &fakeSLOQuerier{result: scalarResult(tc.value)}
			err := checkSLOs(context.Background(), q, []SLO{{Name: "x", Query: "x", Compare: tc.compare, Threshold: tc.threshold}})
			if tc.wantHold && err != nil {
				t.Fatalf("expected SLO to hold, got %v", err)
			}
			if !tc.wantHold && err == nil {
				t.Fatal("expected SLO to fail, got nil")
			}
			if q.calls != 1 {
				t.Fatalf("expected exactly one query, got %d", q.calls)
			}
		})
	}
}

func TestCheckSLOsPropagatesQueryError(t *testing.T) {
	q := &fakeSLOQuerier{err: errors.New("backend unreachable")}
	if err := checkSLOs(context.Background(), q, []SLO{{Name: "x", Query: "x", Compare: "gte", Threshold: 1}}); err == nil {
		t.Fatal("expected the query error to propagate")
	}
}

func TestCheckSLOsRejectsAnAmbiguousMultiSeriesResult(t *testing.T) {
	q := &fakeSLOQuerier{result: prometheus.Result{ResultType: "vector", Series: []prometheus.Series{
		{Samples: []prometheus.Sample{{Float: 1}}},
		{Samples: []prometheus.Sample{{Float: 2}}},
	}}}
	if err := checkSLOs(context.Background(), q, []SLO{{Name: "x", Query: "x", Compare: "gte", Threshold: 1}}); err == nil {
		t.Fatal("expected an ambiguous multi-series result to be rejected")
	}
}

func TestCheckSLOsUsesTheLatestSampleOfASingleSeries(t *testing.T) {
	q := &fakeSLOQuerier{result: prometheus.Result{ResultType: "matrix", Series: []prometheus.Series{
		{Samples: []prometheus.Sample{{Float: 0}, {Float: 1}}},
	}}}
	if err := checkSLOs(context.Background(), q, []SLO{{Name: "x", Query: "x", Compare: "eq", Threshold: 1}}); err != nil {
		t.Fatalf("expected the latest sample (1) to satisfy eq 1, got %v", err)
	}
}

func TestSLOValidateRejectsBadFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		slo  SLO
	}{
		{"empty name", SLO{Query: "up", Compare: "gte", Threshold: 1}},
		{"empty query", SLO{Name: "x", Compare: "gte", Threshold: 1}},
		{"bad compare", SLO{Name: "x", Query: "up", Compare: "nope", Threshold: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.slo.validate(); err == nil {
				t.Fatal("expected a validation error")
			}
		})
	}
}

func TestTargetValidateRejectsDuplicateSLONames(t *testing.T) {
	target := Target{Kind: "Deployment", Name: "d", TemplateDigest: repeatHex("b", 64), Operations: []string{"restart"},
		SLOs: []SLO{{Name: "x", Query: "up", Compare: "gte", Threshold: 1}, {Name: "x", Query: "down", Compare: "gte", Threshold: 1}}}
	if err := target.validate(); err == nil {
		t.Fatal("expected duplicate SLO names to be rejected")
	}
}

func repeatHex(s string, n int) string {
	out := make([]byte, 0, n*len(s))
	for len(out) < n*len(s) {
		out = append(out, s...)
	}
	return string(out[:n])
}
