package jaeger

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewRejectsInvalidBaseURL(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://example.com", "http://user:pass@example.com"} {
		if _, err := New(bad, 0); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := New("http://jaeger-query.tracing.svc:16686", 0); err != nil {
		t.Fatalf("expected a plain in-cluster http URL to be accepted: %v", err)
	}
}

// realSearchResponse is a byte-for-byte capture of a live Jaeger 1.62.0
// GET /api/traces?service=payment-service response (jaegertracing/
// all-in-one, OTLP ingestion), queried right after sending a real OTLP
// span for a "payment-service" GET /charge request -- not a guessed/
// synthetic shape. The duplicate span (same spanID ingested twice, with
// Jaeger's own "duplicate span IDs" warning) is a genuine artifact of
// the live capture, kept as-is rather than trimmed to a cleaner shape.
const realSearchResponse = `{"data":[{"traceID":"4bf92f3577b34da6a3ce929d0e0e4736","spans":[{"traceID":"4bf92f3577b34da6a3ce929d0e0e4736","spanID":"00f067aa0ba902b7","operationName":"GET /charge","references":[],"startTime":1765619000000000,"duration":30000,"tags":[{"key":"http.status_code","type":"int64","value":504},{"key":"internal.span.format","type":"string","value":"otlp"},{"key":"otel.scope.name","type":"string","value":"k8g"},{"key":"span.kind","type":"string","value":"server"}],"logs":[],"processID":"p1","warnings":null},{"traceID":"4bf92f3577b34da6a3ce929d0e0e4736","spanID":"00f067aa0ba902b7","operationName":"GET /charge","references":[],"startTime":1797133821642547,"duration":30000,"tags":[{"key":"http.status_code","type":"int64","value":504},{"key":"internal.span.format","type":"string","value":"otlp"},{"key":"otel.scope.name","type":"string","value":"k8g"},{"key":"span.kind","type":"string","value":"server"}],"logs":[],"processID":"p1","warnings":["duplicate span IDs; skipping clock skew adjustment"]}],"processes":{"p1":{"serviceName":"payment-service","tags":[]}},"warnings":null}],"total":0,"limit":0,"offset":0,"errors":null}`

// realEmptyResponse is the same live Jaeger instance's response to a
// search for a service with no traces.
const realEmptyResponse = `{"data":[],"total":0,"limit":0,"offset":0,"errors":null}`

// realMissingServiceErrorResponse is the same live instance's real
// response (HTTP 400) when the mandatory "service" parameter is
// omitted.
const realMissingServiceErrorResponse = `{"data":null,"total":0,"limit":0,"offset":0,"errors":[{"code":400,"msg":"parameter 'service' is required"}]}`

func TestSearchDecodesARealJaegerResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/traces" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("service") != "payment-service" {
			t.Fatalf("unexpected service: %s", r.URL.Query().Get("service"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	traces, err := c.Search(context.Background(), "payment-service", nil, time.Time{}, time.Time{}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 1 {
		t.Fatalf("expected 1 trace, got %d", len(traces))
	}
	tr := traces[0]
	if tr.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || tr.RootServiceName != "payment-service" || tr.RootOperation != "GET /charge" {
		t.Fatalf("unexpected trace summary: %+v", tr)
	}
	if tr.DurationMs != 30 {
		t.Fatalf("expected duration converted from microseconds to ms, got %d", tr.DurationMs)
	}
	if tr.Start.IsZero() {
		t.Fatal("expected a decoded start time")
	}
}

func TestSearchHandlesRealEmptyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realEmptyResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	traces, err := c.Search(context.Background(), "nosuchservice", nil, time.Time{}, time.Time{}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 0 {
		t.Fatalf("expected 0 traces, got %d", len(traces))
	}
}

func TestSearchSurfacesARealMissingServiceError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(realMissingServiceErrorResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Bypass Search's own client-side empty-service guard to exercise
	// the server-side error-decoding path with a real captured payload.
	body, err := c.get(context.Background(), "/api/traces", nil)
	if err == nil {
		t.Fatalf("expected the real HTTP 400 to be surfaced as an error, got body %s", body)
	}
	if !strings.Contains(err.Error(), "parameter 'service' is required") {
		t.Fatalf("expected the real error message surfaced, got: %v", err)
	}
}

func TestSearchRejectsEmptyService(t *testing.T) {
	c, err := New("http://jaeger-query.tracing.svc:16686", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), "", nil, time.Time{}, time.Time{}, 10); err == nil {
		t.Fatal("expected an empty service name to be rejected")
	}
}

func TestSearchEncodesTagsFilter(t *testing.T) {
	var gotTags string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTags = r.URL.Query().Get("tags")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realEmptyResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), "payment-service", map[string]string{"k8s.pod.name": "payment-service-7d9f8c6b5-xk2pl"}, time.Time{}, time.Time{}, 10); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotTags, "k8s.pod.name") || !strings.Contains(gotTags, "payment-service-7d9f8c6b5-xk2pl") {
		t.Fatalf("expected tags filter encoded as JSON, got %q", gotTags)
	}
}

func TestTraceByIDDecodesARealJaegerResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/traces/4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	trace, err := c.TraceByID(context.Background(), "4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatal(err)
	}
	if len(trace.Spans) != 2 {
		t.Fatalf("expected 2 spans (the real duplicate-span capture), got %d: %+v", len(trace.Spans), trace.Spans)
	}
	s := trace.Spans[0]
	if s.Name != "GET /charge" || s.ServiceName != "payment-service" {
		t.Fatalf("unexpected first span: %+v", s)
	}
	if s.Attributes["http.status_code"] != "504" {
		t.Fatalf("unexpected attributes: %+v", s.Attributes)
	}
	if s.Start.IsZero() || s.End.IsZero() {
		t.Fatal("expected decoded start/end times")
	}
}

func TestTraceByIDRejectsEmptyID(t *testing.T) {
	c, err := New("http://jaeger-query.tracing.svc:16686", time.Second)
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
		_, _ = w.Write([]byte(realEmptyResponse))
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
		gotHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realEmptyResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"Authorization": "Bearer secret"}
	if _, err := c.Search(context.Background(), "payment-service", nil, time.Time{}, time.Time{}, 10); err != nil {
		t.Fatal(err)
	}
	if gotHeader != "Bearer secret" {
		t.Fatalf("expected custom header forwarded, got %q", gotHeader)
	}
}

// realServicesResponse is the same live instance's real response to
// GET /api/services once the OTLP trace had been ingested.
const realServicesResponse = `{"data":["payment-service"],"total":1,"limit":0,"offset":0,"errors":null}`

func TestServicesDecodesARealJaegerResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/services" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realServicesResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	services, err := c.Services(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(services) != 1 || services[0] != "payment-service" {
		t.Fatalf("unexpected services: %+v", services)
	}
}

func TestProbeRendersEachTraceSummaryAsOnePlainLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := (Probe{Client: c}).Query(context.Background(), "payment-service", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "payment-service") {
		t.Fatalf("expected one rendered line carrying the service name, got %+v", lines)
	}
}

func TestProbeForwardsTagsAsARealAttributeFilter(t *testing.T) {
	var gotTags string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTags = r.URL.Query().Get("tags")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(realSearchResponse))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	probe := Probe{Client: c, Tags: map[string]string{"k8s.pod.name": "payment-service-7d9f8c6b5-xk2pl"}}
	if _, err := probe.Query(context.Background(), "payment-service", 10); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotTags, "k8s.pod.name") || !strings.Contains(gotTags, "payment-service-7d9f8c6b5-xk2pl") {
		t.Fatalf("expected Probe.Tags forwarded as the real attribute filter, got %q", gotTags)
	}
}
