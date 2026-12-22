// Package tracegraph derives directed caller->callee edges between
// already-known Kubernetes resources from distributed traces' parent/child
// span structure. Correlate and ExtractTraceIDs are pure and
// backend-agnostic; FetchAndCorrelate fetches traces and is shared by the
// CLI, MCP server and local API after planner.RunAdaptiveWithProbes.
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

// Span is a span reduced to the fields Correlate needs.
type Span struct {
	SpanID       string
	ParentSpanID string
	ServiceName  string
}

// Trace is one backend's flattened spans for a single trace ID.
type Trace struct {
	TraceID string
	// Backend is "tempo" or "jaeger" and is recorded on derived edges.
	Backend string
	Spans   []Span
}

// traceIDPattern matches a hex trace ID of 32 characters (W3C Trace
// Context / OpenTelemetry) or 16 (Jaeger legacy). internal/evaluator keeps
// its own copy to avoid coupling the packages.
var traceIDPattern = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{16}\b`)

// ExtractTraceIDs returns the distinct hex trace IDs in lines, lower-cased,
// in order of first appearance. Callers should cap how many they fetch
// (see DefaultMaxTracesPerInvestigation).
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

// DefaultMaxTracesPerInvestigation bounds how many full traces are fetched
// after an investigation. Each is one sequential HTTP call added to an
// investigation that has already completed, so the default is small.
const DefaultMaxTracesPerInvestigation = 5

// resourceMatch reports whether serviceName loosely names ref: a
// case-insensitive match or either string containing the other, so a
// generated Pod name like "payments-7d9f8b-abcde" matches service
// "payments".
func resourceMatch(serviceName string, ref domain.ResourceRef) bool {
	if serviceName == "" || ref.Name == "" {
		return false
	}
	s, n := strings.ToLower(serviceName), strings.ToLower(ref.Name)
	return s == n || strings.Contains(s, n) || strings.Contains(n, s)
}

// resolve returns the first candidate resourceMatch accepts for
// serviceName. It never invents a ResourceRef for an uncollected service.
func resolve(serviceName string, candidates []domain.ResourceRef) (domain.ResourceRef, bool) {
	for _, c := range candidates {
		if resourceMatch(serviceName, c) {
			return c, true
		}
	}
	return domain.ResourceRef{}, false
}

// Correlate derives caller (parent span) -> callee (child span) edges. An
// edge is recorded only when both service names resolve to candidates and
// to different resources. Edges are aggregated by From, To, services and
// Backend; SampleCount counts each Trace at most once. It returns nil when
// nothing resolves, and output order is deterministic.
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

// FetchAndCorrelate extracts trace IDs from the "traces" (Tempo) and
// "traces-jaeger" probe results, fetches at most maxTraces of them
// sequentially (maxTraces <= 0 uses DefaultMaxTracesPerInvestigation) and
// correlates them against candidates. Run it after
// planner.RunAdaptiveWithProbes, since these calls are outside the probes'
// shared deadline. Either client may be nil. Fetch failures are skipped,
// since the investigation has already succeeded.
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
