package metricsprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

// fakePrometheus serves the response whose key is a substring of the
// PromQL query.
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
		// Keyed by the denominator: the request-based specs share this
		// numerator, so a numerator key would match their query too.
		`kube_pod_container_resource_limits{namespace="demo", resource="cpu"}`: `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"pod":"checkout-abc","namespace":"demo"},"value":[1700000000,"95.5"]},
			{"metric":{"pod":"healthy-xyz","namespace":"demo"},"value":[1700000000,"10"]}
		]}}`,
		`kube_pod_container_resource_limits{namespace="demo", resource="memory"}`: `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"pod":"checkout-abc","namespace":"demo"},"value":[1700000000,"NaN"]}
		]}}`,
		"kubelet_volume_stats_inodes_used": `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"kubelet_volume_stats_used_bytes": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"persistentvolumeclaim":"data-pvc","namespace":"demo"},"value":[1700000000,"91.2"]}
		]}}`,
		"container_cpu_cfs_throttled_periods_total":                                 `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		`kube_pod_container_resource_requests{namespace="demo", resource="cpu"}`:    `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		`kube_pod_container_resource_requests{namespace="demo", resource="memory"}`: `{"status":"success","data":{"resultType":"vector","result":[]}}`,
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
		`kube_pod_container_resource_limits{namespace="demo", resource="cpu"}`:      `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"checkout-abc","namespace":"demo"},"value":[1700000000,"99"]}]}}`,
		`kube_pod_container_resource_limits{namespace="demo", resource="memory"}`:   `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"kubelet_volume_stats_inodes_used":                                          `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"kubelet_volume_stats_used_bytes":                                           `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"container_cpu_cfs_throttled_periods_total":                                 `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		`kube_pod_container_resource_requests{namespace="demo", resource="cpu"}`:    `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		`kube_pod_container_resource_requests{namespace="demo", resource="memory"}`: `{"status":"success","data":{"resultType":"vector","result":[]}}`,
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
	// Probe dedupes shared queries, so count distinct queries, not specs.
	distinct := map[string]bool{}
	for _, s := range specs {
		distinct[fmt.Sprintf(s.queryFmt, `namespace="demo", `, `namespace="demo", `)] = true
	}
	if len(sawQueries) != len(distinct) {
		t.Fatalf("expected %d distinct queries, got %d: %v", len(distinct), len(sawQueries), sawQueries)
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

// TestProbeCPUThrottlingUsesItsOwnFixedThresholdNotTheCallersSaturationOne:
// 45% throttled periods must fire even though the caller's saturation
// threshold is 90%.
func TestProbeCPUThrottlingUsesItsOwnFixedThresholdNotTheCallersSaturationOne(t *testing.T) {
	srv := fakePrometheus(t, map[string]string{
		"container_cpu_usage_seconds_total":  `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"container_memory_working_set_bytes": `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"kubelet_volume_stats_inodes_used":   `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"kubelet_volume_stats_used_bytes":    `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		"container_cpu_cfs_throttled_periods_total": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"pod":"bursty-abc","namespace":"demo"},"value":[1700000000,"45"]},
			{"metric":{"pod":"calm-xyz","namespace":"demo"},"value":[1700000000,"2"]}
		]}}`,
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
		t.Fatalf("expected exactly 1 finding (bursty-abc past the fixed 25%% threshold; calm-xyz below it), got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Analyzer != "pod.cpu-throttled" || f.Resource.Name != "bursty-abc" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

// TestProbeFlagsCPURequestOverAndUnderProvisioningAndDedupesTheSharedQuery:
// both specs fire from one shared usage-vs-request query, issued once.
func TestProbeFlagsCPURequestOverAndUnderProvisioningAndDedupesTheSharedQuery(t *testing.T) {
	var requestsQueryHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := url.QueryUnescape(r.URL.Query().Get("query"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case contains(q, "resource_requests") && contains(q, `resource="cpu"`):
			requestsQueryHits++
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[
				{"metric":{"pod":"wasteful-abc","namespace":"demo"},"value":[1700000000,"3"]},
				{"metric":{"pod":"starved-xyz","namespace":"demo"},"value":[1700000000,"200"]},
				{"metric":{"pod":"sized-right","namespace":"demo"},"value":[1700000000,"50"]}
			]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer srv.Close()
	client, err := prometheus.New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Probe(context.Background(), client, "cluster-hash", "demo", DefaultThresholdPercent, "complete", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if requestsQueryHits != 1 {
		t.Fatalf("expected the shared CPU-request query to be issued exactly once (deduped across the two specs reading it), got %d hits", requestsQueryHits)
	}
	byAnalyzerName := map[string]string{}
	for _, f := range findings {
		if f.Analyzer == "pod.cpu-overprovisioned" || f.Analyzer == "pod.cpu-underprovisioned" {
			byAnalyzerName[f.Analyzer] = f.Resource.Name
		}
	}
	if byAnalyzerName["pod.cpu-overprovisioned"] != "wasteful-abc" {
		t.Fatalf("expected pod.cpu-overprovisioned on wasteful-abc (3%% of its request), got %+v", byAnalyzerName)
	}
	if byAnalyzerName["pod.cpu-underprovisioned"] != "starved-xyz" {
		t.Fatalf("expected pod.cpu-underprovisioned on starved-xyz (200%% of its request), got %+v", byAnalyzerName)
	}
	for _, f := range findings {
		if f.Resource.Name == "sized-right" {
			t.Fatalf("a Pod at 50%% of its request (neither extreme) must not produce any finding, got %+v", f)
		}
		if f.Analyzer == "pod.cpu-overprovisioned" && f.Severity != "info" {
			t.Fatalf("expected pod.cpu-overprovisioned to be severity info (efficiency, not an operational risk), got %q", f.Severity)
		}
		if f.Analyzer == "pod.cpu-underprovisioned" && f.Severity != "warning" {
			t.Fatalf("expected pod.cpu-underprovisioned to be severity warning (operational risk), got %q", f.Severity)
		}
	}
}

func TestProbeFlagsMemoryRequestOverAndUnderProvisioning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := url.QueryUnescape(r.URL.Query().Get("query"))
		w.Header().Set("Content-Type", "application/json")
		if contains(q, "resource_requests") && contains(q, `resource="memory"`) {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[
				{"metric":{"pod":"wasteful-abc","namespace":"demo"},"value":[1700000000,"5"]},
				{"metric":{"pod":"starved-xyz","namespace":"demo"},"value":[1700000000,"300"]}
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
	findings, err := Probe(context.Background(), client, "cluster-hash", "demo", DefaultThresholdPercent, "complete", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	byAnalyzerName := map[string]string{}
	for _, f := range findings {
		byAnalyzerName[f.Analyzer] = f.Resource.Name
	}
	if byAnalyzerName["pod.memory-overprovisioned"] != "wasteful-abc" {
		t.Fatalf("expected pod.memory-overprovisioned on wasteful-abc, got %+v", byAnalyzerName)
	}
	if byAnalyzerName["pod.memory-underprovisioned"] != "starved-xyz" {
		t.Fatalf("expected pod.memory-underprovisioned on starved-xyz, got %+v", byAnalyzerName)
	}
}

// A volume out of inodes fails writes while it still has free bytes, so
// inode use is probed on its own and reported under its own rule.
func TestProbeFlagsAVolumeOutOfInodes(t *testing.T) {
	empty := `{"status":"success","data":{"resultType":"vector","result":[]}}`
	srv := fakePrometheus(t, map[string]string{
		"kubelet_volume_stats_inodes_used": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"persistentvolumeclaim":"teste-inode","namespace":"demo"},"value":[1700000000,"100"]}
		]}}`,
		"kubelet_volume_stats_used_bytes": `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"persistentvolumeclaim":"teste-inode","namespace":"demo"},"value":[1700000000,"0.4"]}
		]}}`,
		`kube_pod_container_resource_limits{namespace="demo", resource="cpu"}`:      empty,
		`kube_pod_container_resource_limits{namespace="demo", resource="memory"}`:   empty,
		"container_cpu_cfs_throttled_periods_total":                                 empty,
		`kube_pod_container_resource_requests{namespace="demo", resource="cpu"}`:    empty,
		`kube_pod_container_resource_requests{namespace="demo", resource="memory"}`: empty,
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
	if len(findings) != 1 || findings[0].Analyzer != "pvc.inodes-saturated" || findings[0].Resource.Kind != "PersistentVolumeClaim" || findings[0].Resource.Name != "teste-inode" {
		t.Fatalf("want one pvc.inodes-saturated finding on teste-inode, got %+v", findings)
	}
	if !contains(findings[0].Explanation, "100.0% of its inodes") || !contains(findings[0].Explanation, "no space left on device") {
		t.Errorf("the finding should name the inode use and its symptom: %q", findings[0].Explanation)
	}
}
