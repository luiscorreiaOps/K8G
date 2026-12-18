package tracegraph

import (
	"reflect"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestExtractTraceIDsDedupesAndLowercases(t *testing.T) {
	lines := []string{
		"request trace_id=ABCDEF0123456789ABCDEF0123456789 status=500",
		"another line trace=abcdef0123456789abcdef0123456789 ok",
		"unrelated uid 00000000-0000-0000-0000-000000000000",
		"short legacy id DEADBEEFDEADBEEF seen twice",
		"short legacy id deadbeefdeadbeef seen twice",
	}
	got := ExtractTraceIDs(lines)
	want := []string{"abcdef0123456789abcdef0123456789", "deadbeefdeadbeef"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractTraceIDs() = %v, want %v", got, want)
	}
}

func TestExtractTraceIDsIgnoresNonTraceHex(t *testing.T) {
	// A 64-char SHA256 and a short container-ID-like hex run must never
	// match -- the pattern is word-boundary bounded to exactly 32 or 16.
	lines := []string{
		"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"container abc123",
	}
	if got := ExtractTraceIDs(lines); len(got) != 0 {
		t.Fatalf("ExtractTraceIDs() = %v, want none", got)
	}
}

func payments() domain.ResourceRef {
	return domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "payments-7d9f8b-abcde"}
}
func ledger() domain.ResourceRef {
	return domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "ledger-6c5d4a-fghij"}
}
func unrelated() domain.ResourceRef {
	return domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "unrelated-9z9z9z-zzzzz"}
}

func TestCorrelateDerivesParentChildEdge(t *testing.T) {
	traces := []Trace{{
		TraceID: "t1",
		Backend: "tempo",
		Spans: []Span{
			{SpanID: "root", ServiceName: "payments"},
			{SpanID: "child", ParentSpanID: "root", ServiceName: "ledger"},
		},
	}}
	candidates := []domain.ResourceRef{payments(), ledger(), unrelated()}
	got := Correlate(traces, candidates)
	if len(got) != 1 {
		t.Fatalf("Correlate() = %+v, want exactly 1 edge", got)
	}
	e := got[0]
	if e.From.Name != payments().Name || e.To.Name != ledger().Name {
		t.Fatalf("Correlate() edge = %+v, want payments->ledger", e)
	}
	if e.FromService != "payments" || e.ToService != "ledger" || e.Backend != "tempo" || e.SampleCount != 1 {
		t.Fatalf("Correlate() edge fields = %+v", e)
	}
}

func TestCorrelateAggregatesSampleCountAcrossTraces(t *testing.T) {
	mk := func(id string) Trace {
		return Trace{TraceID: id, Backend: "jaeger", Spans: []Span{
			{SpanID: "root", ServiceName: "payments"},
			{SpanID: "child", ParentSpanID: "root", ServiceName: "ledger"},
			// A second, duplicate parent/child pair within the SAME trace
			// must not inflate SampleCount past 1 for this trace.
			{SpanID: "root2", ServiceName: "payments"},
			{SpanID: "child2", ParentSpanID: "root2", ServiceName: "ledger"},
		}}
	}
	traces := []Trace{mk("t1"), mk("t2"), mk("t3")}
	candidates := []domain.ResourceRef{payments(), ledger()}
	got := Correlate(traces, candidates)
	if len(got) != 1 {
		t.Fatalf("Correlate() = %+v, want exactly 1 aggregated edge", got)
	}
	if got[0].SampleCount != 3 {
		t.Fatalf("Correlate() SampleCount = %d, want 3 (one per trace)", got[0].SampleCount)
	}
}

func TestCorrelateSkipsUnresolvedServiceNames(t *testing.T) {
	traces := []Trace{{
		TraceID: "t1",
		Backend: "tempo",
		Spans: []Span{
			{SpanID: "root", ServiceName: "payments"},
			{SpanID: "child", ParentSpanID: "root", ServiceName: "some-backend-never-collected"},
		},
	}}
	candidates := []domain.ResourceRef{payments(), ledger()}
	if got := Correlate(traces, candidates); got != nil {
		t.Fatalf("Correlate() = %+v, want nil (callee never resolves)", got)
	}
}

func TestCorrelateSkipsSelfEdges(t *testing.T) {
	traces := []Trace{{
		TraceID: "t1",
		Backend: "tempo",
		Spans: []Span{
			{SpanID: "root", ServiceName: "payments"},
			{SpanID: "child", ParentSpanID: "root", ServiceName: "payments-7d9f8b-abcde"},
		},
	}}
	candidates := []domain.ResourceRef{payments()}
	if got := Correlate(traces, candidates); got != nil {
		t.Fatalf("Correlate() = %+v, want nil (same resource on both ends)", got)
	}
}

func TestCorrelateSkipsOrphanSpans(t *testing.T) {
	traces := []Trace{{
		TraceID: "t1",
		Backend: "tempo",
		Spans: []Span{
			// ParentSpanID points at a span never present in this trace's
			// own Spans -- must be skipped, never treated as a root.
			{SpanID: "child", ParentSpanID: "missing-root", ServiceName: "ledger"},
		},
	}}
	candidates := []domain.ResourceRef{payments(), ledger()}
	if got := Correlate(traces, candidates); got != nil {
		t.Fatalf("Correlate() = %+v, want nil (no resolvable parent)", got)
	}
}

func TestCorrelateDeterministicOrdering(t *testing.T) {
	traces := []Trace{{
		TraceID: "t1",
		Backend: "tempo",
		Spans: []Span{
			{SpanID: "a", ServiceName: "ledger"},
			{SpanID: "b", ParentSpanID: "a", ServiceName: "payments"},
			{SpanID: "c", ServiceName: "payments"},
			{SpanID: "d", ParentSpanID: "c", ServiceName: "ledger"},
		},
	}}
	candidates := []domain.ResourceRef{payments(), ledger()}
	got1 := Correlate(traces, candidates)
	got2 := Correlate(traces, candidates)
	if !reflect.DeepEqual(got1, got2) {
		t.Fatalf("Correlate() not deterministic: %+v vs %+v", got1, got2)
	}
	if len(got1) != 2 {
		t.Fatalf("Correlate() = %+v, want 2 edges (ledger->payments and payments->ledger)", got1)
	}
}
