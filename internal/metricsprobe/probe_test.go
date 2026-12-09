package metricsprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

// fakePrometheus serves a fixed response per PromQL query string, keyed by
// matching a substring of the query (the three spec queries are easy to
// tell apart by their metric names).
func fakePrometheus(t *testing.T, responses map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		for substr, body := range responses {
			if contains(q, substr) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
				return
			}
		}
		t.Fatalf("no fake response configured for query: %s", q)
	}))
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (func() bool {
		for i := 0; i+len(substr) <= len(s); i++ {
			if s[i:i+len(substr)] == substr {
				return true
			}
		}
		return false
	})()
}

func TestProbeFlagsSaturatedResourcesPastThreshold(t *testing.T) {
	srv := fakePrometheus(t, map[string]string{
		"container_cpu_usage_seconds_total": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"pod":"checkout-abc","namespace":"demo"},"value":[1700000000,"95.5"]},
			{"metric":{"pod":"healthy-xyz","namespace":"demo"},"value":[1700000000,"10"]}
		]}}`,
		"container_memory_working_set_bytes": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"pod":"checkout-abc","namespace":"demo"},"value":[1700000000,"NaN"]}
		]}}`,
		"kubelet_volume_stats_used_bytes": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"persistentvolumeclaim":"data-pvc","namespace":"demo"},"value":[1700000000,"91.2"]}
		]}}`,
	})
	defer srv.Close()
	client, err := prometheus.New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Probe(context.Background(), client, "cluster-hash", "demo", DefaultThresholdPercent, "complete", time.Time{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected exactly 2 findings (NaN and below-threshold results excluded), got %d: %+v", len(findings), findings)
	}
	byAnalyzer := map[string]bool{}
	for _, f := range findings {
		byAnalyzer[f.Analyzer] = true
		if f.Completeness != "complete" {
			t.Fatalf("expected completeness to be carried through, got %q", f.Completeness)
		}
		if len(f.CorrelationQueries) != 1 || f.CorrelationQueries[0].Type != "promql" {
			t.Fatalf("expected exactly one promql correlation query, got %+v", f.CorrelationQueries)
		}
	}
	if !byAnalyzer["pod.cpu-saturated"] || !byAnalyzer["pvc.capacity-saturated"] {
		t.Fatalf("expected pod.cpu-saturated and pvc.capacity-saturated, got %+v", byAnalyzer)
	}
	if byAnalyzer["pod.memory-saturated"] {
		t.Fatalf("a NaN sample (no memory limit set) must never produce a finding")
	}
}

func TestProbeFindingIDIsStableAndResourceScoped(t *testing.T) {
	srv := fakePrometheus(t, map[string]string{
		"container_cpu_usage_seconds_total":  `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"checkout-abc","namespace":"demo"},"value":[1700000000,"99"]}]}}`,
		"container_memory_working_set_bytes": `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"kubelet_volume_stats_used_bytes":    `{"status":"success","data":{"resultType":"vector","result":[]}}`,
	})
	defer srv.Close()
	client, err := prometheus.New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Probe(context.Background(), client, "cluster-hash", "demo", DefaultThresholdPercent, "complete", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Resource.Kind != "Pod" || f.Resource.Name != "checkout-abc" || f.Resource.Namespace != "demo" || f.Resource.Cluster != "cluster-hash" {
		t.Fatalf("unexpected resource ref: %+v", f.Resource)
	}
	if f.ID == "" {
		t.Fatal("expected a non-empty content-hash ID")
	}
}

func TestProbePropagatesQueryError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"status":"error","errorType":"internal","error":"boom"}`))
	}))
	defer srv.Close()
	client, err := prometheus.New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Probe(context.Background(), client, "cluster-hash", "demo", DefaultThresholdPercent, "complete", time.Time{}); err == nil {
		t.Fatal("expected an opted-into but unreachable/erroring Prometheus endpoint to surface an error, not be silently dropped")
	}
}

func TestProbeSendsNamespaceScopedQueries(t *testing.T) {
	var sawQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawQueries = append(sawQueries, r.URL.Query().Get("query"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer srv.Close()
	client, err := prometheus.New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Probe(context.Background(), client, "cluster-hash", "demo", DefaultThresholdPercent, "complete", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(sawQueries) != len(specs) {
		t.Fatalf("expected %d queries (one per spec), got %d: %v", len(specs), len(sawQueries), sawQueries)
	}
	for _, q := range sawQueries {
		unescaped, err := url.QueryUnescape(q)
		if err != nil {
			t.Fatal(err)
		}
		if !contains(unescaped, `namespace="demo"`) {
			t.Fatalf("expected every query to be scoped to namespace=\"demo\", got: %s", unescaped)
		}
	}
}

func TestProbeEmptyNamespaceMeansClusterWideAndUsesPerSeriesNamespaceLabel(t *testing.T) {
	var sawQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		sawQueries = append(sawQueries, q)
		w.Header().Set("Content-Type", "application/json")
		if contains(q, "container_cpu_usage_seconds_total") {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[
				{"metric":{"pod":"checkout-abc","namespace":"team-a"},"value":[1700000000,"95"]}
			]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer srv.Close()
	client, err := prometheus.New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Probe(context.Background(), client, "cluster-hash", "", DefaultThresholdPercent, "complete", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range sawQueries {
		unescaped, err := url.QueryUnescape(q)
		if err != nil {
			t.Fatal(err)
		}
		if contains(unescaped, "namespace=") {
			t.Fatalf("expected no namespace matcher for an all-namespaces probe, got: %s", unescaped)
		}
	}
	if len(findings) != 1 || findings[0].Resource.Namespace != "team-a" {
		t.Fatalf("expected the single finding's namespace to come from its own series label, got %+v", findings)
	}
}
