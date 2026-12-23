package elasticsearch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewRejectsInvalidBaseURLOrMissingIndex(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://example.com", "http://user:pass@example.com"} {
		if _, err := New(bad, "k8g-logs", 0); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := New("http://elasticsearch.logging.svc:9200", "", 0); err == nil {
		t.Fatal("expected an empty index to be rejected")
	}
	if _, err := New("http://elasticsearch.logging.svc:9200", "k8g-logs", 0); err != nil {
		t.Fatalf("expected a plain in-cluster http URL with an index to be accepted: %v", err)
	}
}

// realSearchResponse is a captured Elasticsearch 8.15.0
// GET /<index>/_search?q=... response for two documents sharing a trace ID
// ("@timestamp", "message" and "trace.id" mapped).
const realSearchResponse = `{"took":188,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":2,"relation":"eq"},"max_score":0.47699267,"hits":[{"_index":"k8g-logs","_id":"dIp_baIBuBsz4wm-3qOI","_score":0.47699267,"_source":{
  "@timestamp": "2026-12-13T10:15:02.123Z",
  "message": "payment-service pod payment-service-7d9f8c6b5-xk2pl: upstream request timed out after 30s",
  "kubernetes": {"pod": {"name": "payment-service-7d9f8c6b5-xk2pl"}, "namespace": "prod"},
  "trace.id": "4bf92f3577b34da6a3ce929d0e0e4736"
}},{"_index":"k8g-logs","_id":"dYp_baIBuBsz4wm-36Ms","_score":0.3939448,"_source":{
  "@timestamp": "2026-12-13T10:15:03.800Z",
  "message": "payment-service-7d9f8c6b5-xk2pl crashed with OOMKilled, restarting container",
  "kubernetes": {"pod": {"name": "payment-service-7d9f8c6b5-xk2pl"}, "namespace": "prod"},
  "trace.id": "4bf92f3577b34da6a3ce929d0e0e4736"
}}]}}`

// realEmptyResponse is a captured response with no matching documents.
const realEmptyResponse = `{"took":14,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"max_score":null,"hits":[]}}`

// realIndexNotFoundResponse is the captured HTTP 404 for a missing index.
const realIndexNotFoundResponse = `{"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index [does-not-exist]","resource.type":"index_or_alias","resource.id":"does-not-exist","index_uuid":"_na_","index":"does-not-exist"}],"type":"index_not_found_exception","reason":"no such index [does-not-exist]","resource.type":"index_or_alias","resource.id":"does-not-exist","index_uuid":"_na_","index":"does-not-exist"},"status":404}`

func TestSearchDecodesARealElasticsearchResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/k8g-logs/_search" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("q") != "payment-service" {
			t.Fatalf("unexpected query: %s", r.URL.Query().Get("q"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hits, err := c.Search(context.Background(), "payment-service", time.Time{}, time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits, got %d", len(hits))
	}
	h := hits[0]
	if h.Index != "k8g-logs" || h.ID != "dIp_baIBuBsz4wm-3qOI" {
		t.Fatalf("unexpected hit identity: %+v", h)
	}
	if h.Message != "payment-service pod payment-service-7d9f8c6b5-xk2pl: upstream request timed out after 30s" {
		t.Fatalf("unexpected extracted message: %q", h.Message)
	}
	if h.Timestamp.IsZero() {
		t.Fatal("expected a decoded @timestamp")
	}
	if h.Source["trace.id"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("expected raw source preserved, got %+v", h.Source)
	}
}

func TestSearchHandlesRealEmptyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realEmptyResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hits, err := c.Search(context.Background(), "nosuchterm999", time.Time{}, time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("expected 0 hits, got %d", len(hits))
	}
}

func TestSearchSurfacesARealIndexNotFoundError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(realIndexNotFoundResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "does-not-exist", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Search(context.Background(), "foo", time.Time{}, time.Time{}, 10)
	if err == nil {
		t.Fatal("expected a 404 to be surfaced as an error")
	}
	if !strings.Contains(err.Error(), "index_not_found_exception") {
		t.Fatalf("expected the real error reason surfaced, got: %v", err)
	}
}

func TestSearchRejectsEmptyQuery(t *testing.T) {
	c, err := New("http://elasticsearch.logging.svc:9200", "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), "", time.Time{}, time.Time{}, 10); err == nil {
		t.Fatal("expected an empty query to be rejected")
	}
}

func TestSearchAppliesTimeRangeAsLuceneClause(t *testing.T) {
	var gotQ string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQ = r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realEmptyResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	if _, err := c.Search(context.Background(), "payment-service", start, end, 10); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotQ, "@timestamp:[") || !strings.Contains(gotQ, "payment-service") {
		t.Fatalf("expected query to carry both the original query and a timestamp range clause, got %q", gotQ)
	}
	wantFrom := strconv.FormatInt(start.UnixMilli(), 10)
	wantTo := strconv.FormatInt(end.UnixMilli(), 10)
	if !strings.Contains(gotQ, wantFrom) || !strings.Contains(gotQ, wantTo) {
		t.Fatalf("expected the range clause to carry the real millisecond bounds %s/%s, got %q", wantFrom, wantTo, gotQ)
	}
}

func TestSearchSendsCustomHeaders(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realEmptyResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"Authorization": "ApiKey secret"}
	if _, err := c.Search(context.Background(), "*", time.Time{}, time.Time{}, 10); err != nil {
		t.Fatal(err)
	}
	if gotHeader != "ApiKey secret" {
		t.Fatalf("expected custom header forwarded, got %q", gotHeader)
	}
}

func TestProbeRendersEachHitAsOnePlainLineWithinItsWindow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), "payment-service", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("expected 2 rendered lines, got %+v", lines)
	}
	if !strings.Contains(lines[0], "k8g-logs") || !strings.Contains(lines[0], "payment-service") {
		t.Fatalf("expected a line carrying index and message content, got %q", lines[0])
	}
}

func TestProbeFallsBackToRawSourceWhenMessageFieldMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hits":{"hits":[{"_index":"k8g-logs","_id":"x1","_source":{"trace.id":"abc123","level":"error"}}]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k8g-logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), "*", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "abc123") {
		t.Fatalf("expected the raw source serialized into the line, got %+v", lines)
	}
}

func TestProbeLookbackWidensTheSearchWindow(t *testing.T) {
	var q string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hits":{"hits":[]}}`))
	}))
	defer server.Close()
	c, err := New(server.URL, "logs", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Probe{Client: c, Lookback: 6 * time.Hour}).Query(context.Background(), "api", 5); err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(q, "@timestamp:[")
	from, _, _ := strings.Cut(rest, " TO ")
	ms, err := strconv.ParseInt(from, 10, 64)
	if !ok || err != nil {
		t.Fatalf("no timestamp range in q=%q", q)
	}
	if age := time.Since(time.UnixMilli(ms)); age < 5*time.Hour || age > 7*time.Hour {
		t.Fatalf("search started %s ago, want about 6h (q=%q)", age, q)
	}
}
