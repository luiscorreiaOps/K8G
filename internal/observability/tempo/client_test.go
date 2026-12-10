package tempo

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
	if _, err := New("http://tempo.tracing.svc:3200", 0); err != nil {
		t.Fatalf("expected a plain in-cluster http URL to be accepted: %v", err)
	}
}

// realSearchResponse is a byte-for-byte capture of a live Tempo 2.9.0
// /api/search response against kind-k8g-lab (grafana/tempo Helm chart),
// queried right after a real k8g replay --otel-endpoint export -- not a
// guessed/synthetic shape.
const realSearchResponse = `{"traces":[{"traceID":"c20427382601e1b0ca14ccf682cfc26","rootServiceName":"k8g","rootTraceName":"k8g.replay","startTimeUnixNano":"1796850048888280787","durationMs":1,"spanSet":{"spans":[{"spanID":"9b3d41ede692f846","startTimeUnixNano":"1796850048889299699","durationNanos":"78539"},{"spanID":"33ccb21fed165ceb","startTimeUnixNano":"1796850048888280787","durationNanos":"1410555"}],"matched":2},"spanSets":[{"spans":[{"spanID":"9b3d41ede692f846","startTimeUnixNano":"1796850048889299699","durationNanos":"78539"},{"spanID":"33ccb21fed165ceb","startTimeUnixNano":"1796850048888280787","durationNanos":"1410555"}],"matched":2}],"serviceStats":{"k8g":{"spanCount":2}}}],"metrics":{"inspectedBytes":"17738","completedJobs":1,"totalJobs":1}}`

// realTraceByIDResponse is likewise a byte-for-byte capture of a live
// Tempo /api/traces/{id} response for that same trace.
const realTraceByIDResponse = `{"batches":[{"resource":{"attributes":[{"key":"service.version","value":{"stringValue":"0.1.0-dev"}},{"key":"service.name","value":{"stringValue":"k8g"}}]},"scopeSpans":[{"scope":{"name":"k8g"},"spans":[{"traceId":"DCBCc4JgHhsMoUzPaCz8Jg==","spanId":"mz1B7eaS+EY=","parentSpanId":"M8yyH+0WXOs=","name":"k8g.analyze","kind":"SPAN_KIND_INTERNAL","startTimeUnixNano":"1796850048889299699","endTimeUnixNano":"1796850048889378238","attributes":[{"key":"findingsCount","value":{"intValue":"8"}},{"key":"status","value":{"stringValue":"complete"}}],"status":{}},{"traceId":"DCBCc4JgHhsMoUzPaCz8Jg==","spanId":"M8yyH+0WXOs=","name":"k8g.replay","kind":"SPAN_KIND_INTERNAL","startTimeUnixNano":"1796850048888280787","endTimeUnixNano":"1796850048889691342","attributes":[{"key":"namespace","value":{"stringValue":"default"}}],"status":{}}]}]}]}`

func TestSearchDecodesARealTempoResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/search" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("q") != "{}" {
			t.Fatalf("unexpected query: %s", r.URL.Query().Get("q"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	traces, err := c.Search(context.Background(), "{}", time.Time{}, time.Time{}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 1 {
		t.Fatalf("expected 1 trace, got %d", len(traces))
	}
	tr := traces[0]
	if tr.TraceID != "c20427382601e1b0ca14ccf682cfc26" || tr.RootServiceName != "k8g" || tr.RootTraceName != "k8g.replay" || tr.DurationMs != 1 {
		t.Fatalf("unexpected trace summary: %+v", tr)
	}
	if tr.Start.IsZero() {
		t.Fatal("expected a decoded start time")
	}
}

func TestSearchRejectsEmptyQuery(t *testing.T) {
	c, err := New("http://tempo.tracing.svc:3200", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), "", time.Time{}, time.Time{}, 10); err == nil {
		t.Fatal("expected an empty TraceQL query to be rejected")
	}
}

func TestTraceByIDDecodesARealTempoResponseAndHexEncodesIDs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/traces/c20427382601e1b0ca14ccf682cfc26" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realTraceByIDResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	trace, err := c.TraceByID(context.Background(), "c20427382601e1b0ca14ccf682cfc26")
	if err != nil {
		t.Fatal(err)
	}
	if len(trace.Spans) != 2 {
		t.Fatalf("expected 2 spans, got %d: %+v", len(trace.Spans), trace.Spans)
	}
	analyze := trace.Spans[0]
	if analyze.Name != "k8g.analyze" || analyze.ServiceName != "k8g" {
		t.Fatalf("unexpected first span: %+v", analyze)
	}
	// base64 "mz1B7eaS+EY=" must decode to hex, never pass through as-is.
	if analyze.SpanID != "9b3d41ede692f846" {
		t.Fatalf("expected spanId decoded to hex, got %q", analyze.SpanID)
	}
	if analyze.ParentSpanID != "33ccb21fed165ceb" {
		t.Fatalf("expected parentSpanId decoded to hex, got %q", analyze.ParentSpanID)
	}
	if analyze.Attributes["findingsCount"] != "8" || analyze.Attributes["status"] != "complete" {
		t.Fatalf("unexpected attributes: %+v", analyze.Attributes)
	}
	if analyze.Start.IsZero() || analyze.End.IsZero() {
		t.Fatal("expected decoded start/end times")
	}
	replay := trace.Spans[1]
	if replay.Name != "k8g.replay" || replay.ParentSpanID != "" {
		t.Fatalf("unexpected second span: %+v", replay)
	}
}

func TestTraceByIDRejectsEmptyID(t *testing.T) {
	c, err := New("http://tempo.tracing.svc:3200", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.TraceByID(context.Background(), ""); err == nil {
		t.Fatal("expected an empty trace ID to be rejected")
	}
}

func TestTraceByIDRejectsEmptyTrace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"batches":[]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.TraceByID(context.Background(), "doesnotexist"); err == nil {
		t.Fatal("expected a trace with no spans to be treated as not found")
	}
}

func TestSearchSendsCustomHeaders(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Scope-OrgID")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"traces":[]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"X-Scope-OrgID": "tenant-a"}
	if _, err := c.Search(context.Background(), "{}", time.Time{}, time.Time{}, 10); err != nil {
		t.Fatal(err)
	}
	if gotHeader != "tenant-a" {
		t.Fatalf("expected custom header forwarded, got %q", gotHeader)
	}
}

func TestProbeRendersEachTraceSummaryAsOnePlainLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"traces":[{"traceID":"abc123","rootServiceName":"checkout","rootTraceName":"GET /cart","startTimeUnixNano":"1700000000000000000","durationMs":842}]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), "{}", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("expected one rendered line, got %+v", lines)
	}
}
