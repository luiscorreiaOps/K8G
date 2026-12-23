package loki

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestNewRejectsInvalidBaseURL(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://example.com", "http://user:pass@example.com"} {
		if _, err := New(bad, 0); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := New("http://loki.logging.svc:3100", 0); err != nil {
		t.Fatalf("expected a plain in-cluster http URL to be accepted: %v", err)
	}
}

func TestQueryStreams(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("query") != `{app="checkout"}` {
			t.Fatalf("unexpected query: %s", r.URL.Query().Get("query"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"checkout","namespace":"demo"},"values":[["1700000000000000000","line one"],["1700000000500000000","line two"]]}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Query(context.Background(), `{app="checkout"}`, 100, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if res.ResultType != "streams" || len(res.Streams) != 1 || len(res.Streams[0].Entries) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Streams[0].Labels["app"] != "checkout" {
		t.Fatalf("unexpected labels: %+v", res.Streams[0].Labels)
	}
	if res.Streams[0].Entries[0].Line != "line one" {
		t.Fatalf("unexpected first entry: %+v", res.Streams[0].Entries[0])
	}
	wantTime := time.Unix(0, 1700000000000000000).UTC()
	if !res.Streams[0].Entries[0].Timestamp.Equal(wantTime) {
		t.Fatalf("unexpected timestamp: got %v want %v", res.Streams[0].Entries[0].Timestamp, wantTime)
	}
}

func TestQueryRangeMetricQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query_range" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"app":"checkout"},"values":[[1700000000,"1"],[1700000060,"3"]]}]}}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	start := time.Unix(1700000000, 0)
	end := time.Unix(1700000120, 0)
	res, err := c.QueryRange(context.Background(), `rate({app="checkout"}[5m])`, start, end, 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if res.ResultType != "matrix" || len(res.Series) != 1 || len(res.Series[0].Samples) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Series[0].Samples[1].Float != 3 {
		t.Fatalf("unexpected second sample: %+v", res.Series[0].Samples[1])
	}
}

func TestQueryRangeRejectsBadBounds(t *testing.T) {
	c, _ := New("http://example.com", time.Second)
	start := time.Unix(100, 0)
	end := time.Unix(50, 0)
	if _, err := c.QueryRange(context.Background(), `{app="x"}`, start, end, 0, time.Second); err == nil {
		t.Fatal("expected end-before-start to be rejected")
	}
}

func TestQueryPropagatesHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("parse error at line 1, col 1: syntax error"))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	if _, err := c.Query(context.Background(), "not valid logql", 0, time.Time{}); err == nil {
		t.Fatal("expected a non-200 response to be surfaced as an error")
	}
}

func TestResponseSizeIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		huge := make([]byte, maxResponseBytes+1)
		for i := range huge {
			huge[i] = ' '
		}
		w.Write(huge)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, 5*time.Second)
	if _, err := c.Query(context.Background(), `{app="x"}`, 0, time.Time{}); err == nil {
		t.Fatal("expected an oversized response to be rejected")
	}
}

func TestRedirectIsDenied(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[]}}`))
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path+"?"+r.URL.RawQuery, http.StatusFound)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	if _, err := c.Query(context.Background(), `{app="x"}`, 0, time.Time{}); err == nil {
		t.Fatal("expected a redirect to be denied")
	}
}

func TestQuerySendsCustomHeaders(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Scope-OrgID")
		w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"X-Scope-OrgID": "tenant-a"}
	if _, err := c.Query(context.Background(), `{app="x"}`, 10, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if gotHeader != "tenant-a" {
		t.Fatalf("expected custom header forwarded, got %q", gotHeader)
	}
}

func TestProbeFlattensStreamsIntoPlainLines(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"app":"checkout"},"values":[["1700000000000000000","line one"],["1700000000500000000","line two"]]}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), `{app="checkout"}`, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0] != "line one" || lines[1] != "line two" {
		t.Fatalf("expected both log lines flattened in order, got %+v", lines)
	}
}

func TestProbePropagatesQueryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Probe{Client: c}).Query(context.Background(), `{app="x"}`, 10); err == nil {
		t.Fatal("expected the probe to disclose the backend error rather than swallow it")
	}
}

// TestProbeRunsARangeQuery: Loki 3.x rejects instant queries with a log
// stream selector, so the probe must use query_range over a bounded
// lookback.
func TestProbeRunsARangeQuery(t *testing.T) {
	var path string
	var start, end int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		start, _ = strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		end, _ = strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
		if r.URL.Path == "/loki/api/v1/query" {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("log queries are not supported as an instant query type"))
			return
		}
		w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"k8s_namespace_name":"dev"},"values":[["1700000000000000000","boom"]]}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), `{k8s_namespace_name="dev"} |= "api"`, 10)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/loki/api/v1/query_range" || len(lines) != 1 || lines[0] != "boom" {
		t.Fatalf("path=%s lines=%v", path, lines)
	}
	if got := time.Duration(end - start); got != DefaultProbeLookback {
		t.Fatalf("default lookback window = %s, want %s", got, DefaultProbeLookback)
	}
	if _, err := (Probe{Client: c, Lookback: time.Minute}).Query(context.Background(), `{a="b"}`, 1); err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(end - start); got != time.Minute {
		t.Fatalf("custom lookback window = %s, want 1m", got)
	}
}

func labelsServer(t *testing.T, status int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/labels" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestTargetQueryPicksTheIndexedLabels covers each known log-shipping
// convention, the heuristic fallback for unknown ones, and the default when
// the label list is unreadable or empty. With a Pod-name label indexed, a
// workload target selects its own Pods.
func TestTargetQueryPicksTheIndexedLabels(t *testing.T) {
	const dep = `api-[a-z0-9]+-[a-z0-9]{5}`
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"promtail", 200, `{"status":"success","data":["job","namespace","pod"]}`, `{namespace="dev", pod=~"` + dep + `"}`},
		{"otel-alloy", 200, `{"status":"success","data":["k8s_namespace_name","k8s_pod_name","service_namespace"]}`, `{k8s_namespace_name="dev", k8s_pod_name=~"` + dep + `"}`},
		{"fluent-bit", 200, `{"status":"success","data":["kubernetes_namespace_name","kubernetes_pod_name"]}`, `{kubernetes_namespace_name="dev", kubernetes_pod_name=~"` + dep + `"}`},
		{"both-prefers-promtail", 200, `{"status":"success","data":["k8s_namespace_name","k8s_pod_name","namespace","pod"]}`, `{namespace="dev", pod=~"` + dep + `"}`},
		// "pod" from one pipeline and the OTel pair from another: the
		// labels of one convention must not be mixed with another's.
		{"mixed-pipelines", 200, `{"status":"success","data":["k8s_namespace_name","k8s_pod_name","pod","service_namespace"]}`, `{k8s_namespace_name="dev", k8s_pod_name=~"` + dep + `"}`},
		{"namespace-without-its-pod-label", 200, `{"status":"success","data":["k8s_namespace_name","pod"]}`, `{k8s_namespace_name="dev"} |= "api"`},
		{"unknown-convention", 200, `{"status":"success","data":["kube_pod","pod_namespace","pod_uid","service_namespace"]}`, `{pod_namespace="dev"} |= "api"`},
		{"namespace-only", 200, `{"status":"success","data":["namespace","job"]}`, `{namespace="dev"} |= "api"`},
		{"service-namespace-only", 200, `{"status":"success","data":["service_namespace"]}`, `{namespace="dev"} |= "api"`},
		{"no-labels", 200, `{"status":"success","data":[]}`, `{namespace="dev"} |= "api"`},
		// OpenTelemetry SDKs through native OTLP ingestion, no k8sattributes:
		// only the service name identifies the stream.
		{"otel-service-only", 200, `{"status":"success","data":["exporter","instance","job","level","service_name"]}`, `{service_name="api"}`},
		{"namespace-wins-over-service", 200, `{"status":"success","data":["namespace","service_name"]}`, `{namespace="dev"} |= "api"`},
		{"labels-unreadable", 500, `oops`, `{namespace="dev"} |= "api"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := TargetQuery(context.Background(), labelsServer(t, c.status, c.body), "Deployment", "dev", "api"); got != c.want {
				t.Fatalf("got %s, want %s", got, c.want)
			}
		})
	}
	pod := TargetQuery(context.Background(), labelsServer(t, 200, `{"status":"success","data":["namespace","pod"]}`), "Pod", "dev", "api-7d9c8b6f5-x2k4p")
	if pod != `{namespace="dev", pod=~"api-7d9c8b6f5-x2k4p"}` {
		t.Fatalf("Pod target: %s", pod)
	}
}

func TestLabelsForwardsHeaders(t *testing.T) {
	var tenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant = r.Header.Get("X-Scope-OrgID")
		w.Write([]byte(`{"status":"success","data":["namespace"]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"X-Scope-OrgID": "tenant-a"}
	names, err := c.Labels(context.Background())
	if err != nil || len(names) != 1 || tenant != "tenant-a" {
		t.Fatalf("names=%v err=%v tenant=%q", names, err, tenant)
	}
}
