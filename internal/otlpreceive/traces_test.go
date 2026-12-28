package otlpreceive

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// traceExport builds one OTLP traces export for a Pod in namespace, with
// one span at code carrying name and an attribute.
func traceExport(namespace, pod string, code tracepb.Status_StatusCode, name string) *collectortrace.ExportTraceServiceRequest {
	attrs := []*commonpb.KeyValue{}
	if namespace != "" {
		attrs = append(attrs, &commonpb.KeyValue{Key: namespaceAttribute, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: namespace}}})
	}
	if pod != "" {
		attrs = append(attrs, &commonpb.KeyValue{Key: "k8s.pod.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: pod}}})
	}
	return &collectortrace.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		Resource: &resourcepb.Resource{Attributes: attrs},
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			Name:   name,
			Status: &tracepb.Status{Code: code, Message: name},
			Attributes: []*commonpb.KeyValue{{Key: "http.route", Value: &commonpb.AnyValue{
				Value: &commonpb.AnyValue_StringValue{StringValue: name}}}},
		}}}},
	}}}
}

func (h *harness) postTraces(t *testing.T, contentType string, body []byte, token string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, TracesPath, bytes.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w
}

// TestErrorSpanTriggersACollectionAndOKSpanDoesNot pins both sides of the
// traces floor.
func TestErrorSpanTriggersACollectionAndOKSpanDoesNot(t *testing.T) {
	for _, encoding := range []string{"application/x-protobuf", "application/json"} {
		t.Run(encoding, func(t *testing.T) {
			h := newHarness(t)
			marshal := func(req *collectortrace.ExportTraceServiceRequest) []byte {
				t.Helper()
				var raw []byte
				var err error
				if encoding == "application/json" {
					raw, err = protojson.Marshal(req)
				} else {
					raw, err = proto.Marshal(req)
				}
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			w := h.postTraces(t, encoding, marshal(traceExport("demo", "checkout", tracepb.Status_STATUS_CODE_ERROR, "POST /pay")), testToken())
			if w.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
			}
			if got := w.Header().Get("Content-Type"); got != "application/x-protobuf" {
				t.Errorf("expected an OTLP protobuf response, got %q", got)
			}
			if err := proto.Unmarshal(w.Body.Bytes(), &collectortrace.ExportTraceServiceResponse{}); err != nil {
				t.Errorf("the response must be an ExportTraceServiceResponse: %v", err)
			}
			h.waitForCollection(t)
			if h.collected.Load() != 1 {
				t.Fatalf("expected exactly one collection, got %d", h.collected.Load())
			}

			// The other side: a span that did not fail is not a signal,
			// and neither is one about another namespace.
			h2 := newHarness(t)
			for _, req := range []*collectortrace.ExportTraceServiceRequest{
				traceExport("demo", "checkout", tracepb.Status_STATUS_CODE_OK, "POST /pay"),
				traceExport("demo", "checkout", tracepb.Status_STATUS_CODE_UNSET, "POST /pay"),
				traceExport("other", "checkout", tracepb.Status_STATUS_CODE_ERROR, "POST /pay"),
			} {
				if got := h2.postTraces(t, encoding, marshal(req), testToken()).Code; got != http.StatusOK {
					t.Fatalf("expected 200 for a filtered export, got %d", got)
				}
			}
			if h2.collected.Load() != 0 {
				t.Fatalf("a span without an ERROR status, or for another namespace, must not trigger a collection (got %d)", h2.collected.Load())
			}
		})
	}
}

// TestSpanTextNeverReachesTheStore: the span's name, status message and
// attributes are an untrusted external claim. They may make K8G look at the
// cluster and nothing else.
func TestSpanTextNeverReachesTheStore(t *testing.T) {
	const secret = "token=abcdef-super-secret"
	h := newHarness(t)
	raw, err := proto.Marshal(traceExport("demo", "checkout", tracepb.Status_STATUS_CODE_ERROR, secret))
	if err != nil {
		t.Fatal(err)
	}
	if got := h.postTraces(t, "application/x-protobuf", raw, testToken()).Code; got != http.StatusOK {
		t.Fatalf("expected 200, got %d", got)
	}
	h.waitForCollection(t)
	records, err := h.handler.options.Store.List(context.Background(), incidentstore.ListFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 {
		t.Fatal("the triggered collection persisted no incident, so the check would pass vacuously")
	}
	for _, record := range records {
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("span text reached a persisted incident: %s", encoded)
		}
	}
}

// TestTraceBodiesThatDecodeIntoTooManyValuesAreRefused: a span nests
// attributes under events and links, so the traces tree needs its own walk
// and the same bound.
func TestTraceBodiesThatDecodeIntoTooManyValuesAreRefused(t *testing.T) {
	h := newHarness(t)
	// Spans, each an empty message: two bytes on the wire, far more once
	// decoded. Nested the way a real export is, under resource and scope.
	var spans []byte
	for i := 0; i < maxElements; i++ {
		spans = protowire.AppendTag(spans, 2, protowire.BytesType)
		spans = protowire.AppendBytes(spans, nil)
	}
	var scope []byte
	scope = protowire.AppendTag(scope, 2, protowire.BytesType)
	scope = protowire.AppendBytes(scope, spans)
	var body []byte
	body = protowire.AppendTag(body, 1, protowire.BytesType)
	body = protowire.AppendBytes(body, scope)
	if got := h.postTraces(t, "application/x-protobuf", body, testToken()).Code; got != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for a traces body past the element budget, got %d", got)
	}
	if h.collected.Load() != 0 {
		t.Error("a refused body must not trigger a collection")
	}
	// The other side: a body well under the bound is accepted.
	raw, err := proto.Marshal(traceExport("demo", "checkout", tracepb.Status_STATUS_CODE_ERROR, "POST /pay"))
	if err != nil {
		t.Fatal(err)
	}
	if got := h.postTraces(t, "application/x-protobuf", raw, testToken()).Code; got != http.StatusOK {
		t.Fatalf("expected 200 for an ordinary traces export, got %d", got)
	}
}
