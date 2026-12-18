// Package tracegraph derives directed caller->callee edges between
// already-known Kubernetes resources from a distributed trace's own
// parent/child span structure (C5). Correlate/ExtractTraceIDs are pure and
// backend-agnostic (no network, no observability-client dependency,
// trivially unit-testable); FetchAndCorrelate is the thin orchestration
// layer on top that the three real call sites (CLI/MCP/local API) each run
// identically immediately after planner.RunAdaptiveWithProbes has already
// returned -- kept in this one shared place specifically because, unlike
// the per-call-site NamedProbe construction in internal/cli/root.go/
// internal/mcp/server.go/internal/localapi/server.go (which legitimately
// differs by context: different flags, different Options structs), this
// step's own logic is identical everywhere once it has a probe list and a
// client.
package tracegraph

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
)

// Span is one flattened span, reduced to exactly the fields Correlate
// needs: which span it is, which span (if any) is its parent, and which
// service reported it.
type Span struct {
	SpanID       string
	ParentSpanID string
	ServiceName  string
}

// Trace is one backend's flattened spans for a single trace ID.
type Trace struct {
	TraceID string
	// Backend is the observability backend this trace was fetched from --
	// "tempo" or "jaeger". Recorded on every edge Correlate derives from
	// this Trace's own spans.
	Backend string
	Spans   []Span
}

// traceIDPattern matches a plain hex trace ID: 32 hex characters (the W3C
// Trace Context / OpenTelemetry / Tempo standard length) or 16 (Jaeger's
// shorter legacy length), bounded by word boundaries -- the same pattern
// internal/evaluator.CorrelateByTraceID already uses for its own, weaker
// text-based trace-ID corroboration (kept as a separate copy here rather
// than exported from there, since the two packages have no other reason to
// depend on each other).
var traceIDPattern = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{16}\b`)

// ExtractTraceIDs returns the deduplicated, lower-cased, order-preserved
// set of hex trace IDs appearing anywhere in lines -- the candidate IDs
// worth spending a real, bounded TraceByID call on. Callers are expected
// to cap how many of the result they actually fetch (see
// DefaultMaxTracesPerInvestigation).
func ExtractTraceIDs(lines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range lines {
		for _, id := range traceIDPattern.FindAllString(line, -1) {
			id = strings.ToLower(id)
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// DefaultMaxTracesPerInvestigation bounds how many full traces a caller
// should fetch (one extra sequential TraceByID HTTP call each, outside the
// existing probes' own shared deadline) after ExtractTraceIDs -- a
// deliberately small default since this is additive network cost on top of
// an investigation that has already completed.
const DefaultMaxTracesPerInvestigation = 5

// resourceMatch reports whether serviceName heuristically names ref -- the
// same deliberately loose "service name ≈ resource name" heuristic already
// acknowledged in internal/cli/root.go's own Tempo/Jaeger probe queries
// (TraceQL's and Jaeger's search APIs both mandate a service name with no
// free-text equivalent): an exact case-insensitive match, or either string
// containing the other, so a Deployment/StatefulSet-generated Pod name
// (e.g. "payments-7d9f8b-abcde") still resolves against a service name of
// "payments".
func resourceMatch(serviceName string, ref domain.ResourceRef) bool {
	if serviceName == "" || ref.Name == "" {
		return false
	}
	s, n := strings.ToLower(serviceName), strings.ToLower(ref.Name)
	return s == n || strings.Contains(s, n) || strings.Contains(n, s)
}

// resolve returns the first of candidates that resourceMatch accepts for
// serviceName, or the zero value and false if none does. Deliberately
// never fabricates a ResourceRef for a service a trace mentions but this
// project never itself collected evidence about.
func resolve(serviceName string, candidates []domain.ResourceRef) (domain.ResourceRef, bool) {
	for _, c := range candidates {
		if resourceMatch(serviceName, c) {
			return c, true
		}
	}
	return domain.ResourceRef{}, false
}

// Correlate derives directed caller(parent span)->callee(child span) edges
// from traces' own parent/child span structure. An edge is only ever
// recorded when BOTH the parent's and the child's own service name
// heuristically resolve (see resolve) to a ResourceRef already present in
// candidates -- this project's own already-collected evidence set, never a
// resource fabricated purely from a trace's service name. A parent/child
// pair resolving to the SAME resource (e.g. two spans of the same Pod's own
// internal work) is never recorded as an edge. Edges are aggregated across
// every Trace passed in this one call (by From/To/FromService/ToService/
// Backend); SampleCount counts at most once per Trace, never once per span
// pair within it. Returns nil if no pair resolves. Deterministically
// ordered so callers and tests never depend on Go's own map iteration
// order.
func Correlate(traces []Trace, candidates []domain.ResourceRef) []domain.TraceCorrelatedEdge {
	type key struct{ from, to, fromSvc, toSvc, backend string }
	counts := map[key]int{}
	refs := map[string]domain.ResourceRef{}
	for _, t := range traces {
		byID := make(map[string]Span, len(t.Spans))
		for _, s := range t.Spans {
			byID[s.SpanID] = s
		}
		seenPairs := map[key]bool{}
		for _, s := range t.Spans {
			if s.ParentSpanID == "" {
				continue
			}
			parent, ok := byID[s.ParentSpanID]
			if !ok {
				continue
			}
			fromRef, ok := resolve(parent.ServiceName, candidates)
			if !ok {
				continue
			}
			toRef, ok := resolve(s.ServiceName, candidates)
			if !ok {
				continue
			}
			if fromRef.Key() == toRef.Key() {
				continue
			}
			k := key{from: fromRef.Key(), to: toRef.Key(), fromSvc: parent.ServiceName, toSvc: s.ServiceName, backend: t.Backend}
			if seenPairs[k] {
				continue
			}
			seenPairs[k] = true
			counts[k]++
			refs[k.from] = fromRef
			refs[k.to] = toRef
		}
	}
	if len(counts) == 0 {
		return nil
	}
	out := make([]domain.TraceCorrelatedEdge, 0, len(counts))
	for k, n := range counts {
		out = append(out, domain.TraceCorrelatedEdge{
			From: refs[k.from], To: refs[k.to],
			FromService: k.fromSvc, ToService: k.toSvc,
			Backend: k.backend, SampleCount: n,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From.Key() != out[j].From.Key() {
			return out[i].From.Key() < out[j].From.Key()
		}
		if out[i].To.Key() != out[j].To.Key() {
			return out[i].To.Key() < out[j].To.Key()
		}
		return out[i].Backend < out[j].Backend
	})
	return out
}

// FetchAndCorrelate is the shared orchestration step run identically by
// every call site, immediately after planner.RunAdaptiveWithProbes has
// already returned: it looks at probes named "traces" (Tempo) and
// "traces-jaeger" (Jaeger) for candidate trace IDs (ExtractTraceIDs),
// fetches at most maxTraces of them via TraceByID -- each one extra
// sequential HTTP call, outside the probes' own shared deadline, which is
// exactly why this only ever runs after RunAdaptiveWithProbes, never
// inside it -- converts each into this package's own backend-agnostic
// Trace shape, and calls Correlate against candidates. tempoClient/
// jaegerClient may independently be nil (whichever backend's probe was
// not configured at all); maxTraces <= 0 falls back to
// DefaultMaxTracesPerInvestigation. A trace that fails to fetch is simply
// skipped, never surfaced as an error -- the investigation itself already
// completed successfully by the time this step runs. Returns nil if no
// probe named "traces"/"traces-jaeger" is present, or none of their
// trace IDs resolve to an edge.
func FetchAndCorrelate(ctx context.Context, probes []domain.ExternalProbeResult, tempoClient *tempo.Client, jaegerClient *jaeger.Client, candidates []domain.ResourceRef, maxTraces int) []domain.TraceCorrelatedEdge {
	if maxTraces <= 0 {
		maxTraces = DefaultMaxTracesPerInvestigation
	}
	var traces []Trace
	fetched := 0
	for _, p := range probes {
		if fetched >= maxTraces {
			break
		}
		if p.Probe != "traces" && p.Probe != "traces-jaeger" {
			continue
		}
		for _, id := range ExtractTraceIDs(p.Lines) {
			if fetched >= maxTraces {
				break
			}
			switch p.Probe {
			case "traces":
				if tempoClient == nil {
					continue
				}
				fetched++
				t, err := tempoClient.TraceByID(ctx, id)
				if err != nil {
					continue
				}
				traces = append(traces, fromTempoTrace(t))
			case "traces-jaeger":
				if jaegerClient == nil {
					continue
				}
				fetched++
				t, err := jaegerClient.TraceByID(ctx, id)
				if err != nil {
					continue
				}
				traces = append(traces, fromJaegerTrace(t))
			}
		}
	}
	return Correlate(traces, candidates)
}

func fromTempoTrace(t tempo.Trace) Trace {
	out := Trace{TraceID: t.TraceID, Backend: "tempo"}
	for _, s := range t.Spans {
		out.Spans = append(out.Spans, Span{SpanID: s.SpanID, ParentSpanID: s.ParentSpanID, ServiceName: s.ServiceName})
	}
	return out
}

func fromJaegerTrace(t jaeger.Trace) Trace {
	out := Trace{TraceID: t.TraceID, Backend: "jaeger"}
	for _, s := range t.Spans {
		out.Spans = append(out.Spans, Span{SpanID: s.SpanID, ParentSpanID: s.ParentSpanID, ServiceName: s.ServiceName})
	}
	return out
}
