package prometheus

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewRejectsInvalidBaseURL(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://example.com", "http://user:pass@example.com"} {
		if _, err := New(bad, 0); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := New("http://prometheus.monitoring.svc:9090", 0); err != nil {
		t.Fatalf("expected a plain in-cluster http URL to be accepted: %v", err)
	}
}

func TestQueryInstantVector(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("query") != `up{job="k8g"}` {
			t.Fatalf("unexpected query: %s", r.URL.Query().Get("query"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"up","job":"k8g"},"value":[1700000000.123,"1"]}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Query(context.Background(), `up{job="k8g"}`, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if res.ResultType != "vector" || len(res.Series) != 1 || len(res.Series[0].Samples) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Series[0].Metric["job"] != "k8g" {
		t.Fatalf("unexpected metric labels: %+v", res.Series[0].Metric)
	}
	if res.Series[0].Samples[0].Float != 1 || res.Series[0].Samples[0].Value != "1" {
		t.Fatalf("unexpected sample: %+v", res.Series[0].Samples[0])
	}
}

func TestQueryRangeMatrix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"pod":"a"},"values":[[1700000000,"1"],[1700000060,"2"]]}]}}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	start := time.Unix(1700000000, 0)
	end := time.Unix(1700000120, 0)
	res, err := c.QueryRange(context.Background(), "rate(x[5m])", start, end, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if res.ResultType != "matrix" || len(res.Series) != 1 || len(res.Series[0].Samples) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Series[0].Samples[1].Float != 2 {
		t.Fatalf("unexpected second sample: %+v", res.Series[0].Samples[1])
	}
}

func TestQueryRangeRejectsBadBounds(t *testing.T) {
	c, _ := New("http://example.com", time.Second)
	start := time.Unix(100, 0)
	end := time.Unix(50, 0)
	if _, err := c.QueryRange(context.Background(), "up", start, end, time.Second); err == nil {
		t.Fatal("expected end-before-start to be rejected")
	}
	if _, err := c.QueryRange(context.Background(), "up", start, start.Add(time.Minute), 0); err == nil {
		t.Fatal("expected a non-positive step to be rejected")
	}
}

func TestScalarAndStringResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query") == "scalar(1)" {
			w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1700000000,"42"]}}`))
			return
		}
		w.Write([]byte(`{"status":"success","data":{"resultType":"string","result":[1700000000,"hello"]}}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	scalarRes, err := c.Query(context.Background(), "scalar(1)", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if scalarRes.Scalar == nil || scalarRes.Scalar.Float != 42 {
		t.Fatalf("unexpected scalar result: %+v", scalarRes)
	}
	strRes, err := c.Query(context.Background(), "string_thing", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if strRes.StringValue == nil || strRes.StringValue.Value != "hello" {
		t.Fatalf("unexpected string result: %+v", strRes)
	}
}

func TestQueryPropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"error","errorType":"bad_data","error":"invalid parameter 'query'"}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	if _, err := c.Query(context.Background(), "", time.Time{}); err == nil {
		t.Fatal("expected a server-reported error to be surfaced")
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
	if _, err := c.Query(context.Background(), "up", time.Time{}); err == nil {
		t.Fatal("expected an oversized response to be rejected")
	}
}

func TestRedirectIsDenied(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path+"?"+r.URL.RawQuery, http.StatusFound)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, time.Second)
	if _, err := c.Query(context.Background(), "up", time.Time{}); err == nil {
		t.Fatal("expected a redirect to be denied")
	}
}

func TestQuerySendsCustomHeaders(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Scope-OrgID")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"X-Scope-OrgID": "tenant-a"}
	if _, err := c.Query(context.Background(), "up", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if gotHeader != "tenant-a" {
		t.Fatalf("expected custom header forwarded, got %q", gotHeader)
	}
}

func TestProbeRendersEachVectorSeriesAsOnePlainLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"p","namespace":"demo"},"value":[1700000000,"134217728"]}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), `container_memory_working_set_bytes{pod="p"}`, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("expected one rendered line, got %+v", lines)
	}
}

func TestProbeBoundsLinesByLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pod":"a"},"value":[1700000000,"1"]},{"metric":{"pod":"b"},"value":[1700000000,"2"]}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), "up", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 {
		t.Fatalf("expected the limit to bound rendered lines, got %+v", lines)
	}
}
