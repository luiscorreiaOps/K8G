// Package evaluator attaches bounded, deterministic hypotheses to inspected
// evidence. Event categories are supporting signals, never exclusive root causes.
package evaluator

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// FreshnessWindow is the maximum age, relative to collection time, of an
// Event counted as supporting evidence.
const FreshnessWindow = 10 * time.Minute

// MaxHypotheses bounds Evaluate's result; reaching it reports truncation.
const MaxHypotheses = 32

// Evaluate only considers evidence visited by the planner. Absence never refutes
// a hypothesis, even when list coverage is complete, because Events can expire.
func Evaluate(b domain.Bundle, r domain.Report, steps []domain.InvestigationStep) ([]domain.Hypothesis, bool) {
	allowed := map[string]bool{}
	for _, s := range steps {
		for _, id := range s.EvidenceRefs {
			allowed[id] = true
		}
	}
	events := map[string][]domain.Evidence{}
	unscheduled := map[string]bool{}
	podPVCNames := map[string][]string{}
	pvcFacts := map[string]pvcFact{}
	podProbeFacts := map[string]podProbeFact{}
	for _, e := range b.Evidence {
		if !allowed[e.ID] {
			continue
		}
		o := e.Observation
		if o.Ref.Kind == "Pod" {
			for _, condition := range o.Conditions {
				if condition.Type == "PodScheduled" && condition.Status == "False" {
					unscheduled[o.Ref.Key()] = true
				}
			}
			if len(o.PVCNames) > 0 {
				podPVCNames[o.Ref.Key()] = o.PVCNames
			}
			anyReadyObserved, anyReadyFalse := false, false
			for _, c := range o.Containers {
				if c.Ready == "" {
					continue
				}
				anyReadyObserved = true
				if c.Ready == "False" {
					anyReadyFalse = true
				}
			}
			if anyReadyObserved {
				podProbeFacts[o.Ref.Key()] = podProbeFact{ID: e.ID, AnyReadyFalse: anyReadyFalse}
			}
		}
		if o.Ref.Kind == "Event" && o.Regarding != nil {
			key := o.Regarding.Key()
			events[key] = append(events[key], e)
		}
		if o.Ref.Kind == "PersistentVolumeClaim" && o.Phase != "" {
			pvcFacts[o.Ref.Namespace+"\x00"+o.Ref.Name] = pvcFact{ID: e.ID, Phase: o.Phase}
		}
	}
	candidates := map[string][]string{
		"pod.image-pull":                {"registry-auth", "image-not-found", "transport-timeout", "dns"},
		"pod.pending":                   {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "autoscaler-limit"},
		"pod.crash-loop":                {"probe-failure"},
		"workload.unavailable":          {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "mount", "registry-auth", "image-not-found", "probe-failure"},
		"workload.replicas-not-created": {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "autoscaler-limit"},
	}
	result := []domain.Hypothesis{}
	seen := map[string]bool{}
	findings := append([]domain.Finding(nil), r.Findings...)
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	for _, f := range findings {
		if f.Analyzer == "pod.pending" && !unscheduled[f.Resource.Key()] {
			continue
		}
		for _, category := range candidates[f.Analyzer] {
			id := domain.Hash([]string{"event-hypothesis-v1", f.Resource.Key(), category})
			if seen[id] {
				continue
			}
			seen[id] = true
			if len(result) == MaxHypotheses {
				return result, true
			}
			h := domain.Hypothesis{ID: id, Resource: f.Resource, Category: category, State: "insufficient-evidence", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{}, Explanation: "Related event category is a supporting signal, not causal proof; alternatives may coexist."}
			for _, e := range events[f.Resource.Key()] {
				if e.Observation.EventCategory != category {
					continue
				}
				at, err := time.Parse(time.RFC3339Nano, e.Observation.EventTime)
				if err != nil || at.After(b.CollectedAt) || b.CollectedAt.Sub(at) > FreshnessWindow {
					h.ExcludedEvidenceRefs = append(h.ExcludedEvidenceRefs, e.ID)
					continue
				}
				h.EvidenceRefs = append(h.EvidenceRefs, e.ID)
			}
			sort.Strings(h.EvidenceRefs)
			sort.Strings(h.ExcludedEvidenceRefs)
			if category == "unbound-pvc" && f.Resource.Kind == "Pod" {
				h.ContradictingEvidenceRefs, h.ConfirmingEvidenceRefs = pvcBoundnessEvidence(f.Resource, podPVCNames[f.Resource.Key()], pvcFacts)
			}
			if category == "probe-failure" && f.Resource.Kind == "Pod" {
				h.ContradictingEvidenceRefs, h.ConfirmingEvidenceRefs = probeFailureEvidence(f.Resource, podProbeFacts)
			}
			switch {
			case len(h.ContradictingEvidenceRefs) > 0:
				h.State = "contradicted"
			case len(h.ConfirmingEvidenceRefs) > 0:
				h.State = "independently-confirmed"
			case len(h.EvidenceRefs) > 0:
				h.State = "supporting-event-observed"
			case len(h.ExcludedEvidenceRefs) > 0:
				h.State = "event-time-unusable"
			}
			result = append(result, h)
		}
	}
	// One "recent-change" hypothesis per ownership root of a failing
	// finding when internal/changes finds changes before its first failure
	// signal. Like Event categories, it counts only change evidence the
	// planner visited, and its Confidence is capped (see confidence).
	roots := map[string]bool{}
	for _, f := range findings {
		if (f.Severity != "warning" && f.Severity != "critical") || f.Analyzer == changes.Rule {
			continue
		}
		root := changes.Root(r.Topology, f.Resource.Key())
		if roots[root] {
			continue
		}
		roots[root] = true
		view := changes.ForTarget(b, r.Topology, r.Findings, root, changes.DefaultWindow)
		if view == nil || len(view.Changes) == 0 {
			continue
		}
		if len(result) == MaxHypotheses {
			return result, true
		}
		closest := view.Changes[len(view.Changes)-1]
		h := domain.Hypothesis{ID: domain.Hash([]string{"change-hypothesis-v1", root}), Resource: view.Root, Category: CategoryRecentChange, State: "insufficient-evidence", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{}, Explanation: fmt.Sprintf("%d change(s) to this workload or what it depends on preceded its first failure signal within %s, the closest %s before (investigation.recentChanges). Timing is a supporting signal, not causal proof.", len(view.Changes), view.Window, time.Duration(closest.BeforeFailureSeconds)*time.Second)}
		visited := map[string]bool{}
		for _, c := range view.Changes {
			for _, id := range c.EvidenceRefs {
				if allowed[id] && !visited[id] {
					visited[id] = true
					h.EvidenceRefs = append(h.EvidenceRefs, id)
				}
			}
		}
		sort.Strings(h.EvidenceRefs)
		if len(h.EvidenceRefs) > 0 {
			h.State = "supporting-event-observed"
		}
		result = append(result, h)
	}
	return result, false
}

// CategoryRecentChange is the Hypothesis category for changes that preceded
// the first failure signal (internal/changes): a bad rollout, a cordoned
// Node, a rescale or a GitOps apply. Its EvidenceRefs are the visited change
// observations.
const CategoryRecentChange = "recent-change"

// recentChangeMaxConfidence caps a "recent-change" hypothesis below
// ProbableCauseThreshold: timing alone never makes a probable cause nor
// stops the adaptive planner early.
const recentChangeMaxConfidence = 0.6

// pvcFact is a PersistentVolumeClaim's observed Phase.
type pvcFact struct {
	ID    string
	Phase string
}

// pvcBoundnessEvidence checks an "unbound-pvc" hypothesis on a Pod against
// the observed Phase of each of its PVCs (matched by namespace and name):
// "Bound" contradicts it, "Pending" independently confirms it, and any
// other or missing phase counts as neither.
func pvcBoundnessEvidence(resource domain.ResourceRef, pvcNames []string, pvcFacts map[string]pvcFact) (contradicting, confirming []string) {
	for _, name := range pvcNames {
		fact, ok := pvcFacts[resource.Namespace+"\x00"+name]
		if !ok {
			continue
		}
		switch fact.Phase {
		case "Bound":
			contradicting = append(contradicting, fact.ID)
		case "Pending":
			confirming = append(confirming, fact.ID)
		}
	}
	sort.Strings(contradicting)
	sort.Strings(confirming)
	return contradicting, confirming
}

// podProbeFact is a Pod's container readiness, recorded only when at least
// one container reported Ready, so silence is never read as healthy.
type podProbeFact struct {
	ID            string
	AnyReadyFalse bool
}

// probeFailureEvidence checks a "probe-failure" hypothesis on a Pod against
// its container Ready status, a source independent of the Event: any
// container with Ready "False" confirms it; all reported containers Ready
// contradicts it; no reported status counts as neither.
func probeFailureEvidence(resource domain.ResourceRef, podProbeFacts map[string]podProbeFact) (contradicting, confirming []string) {
	fact, ok := podProbeFacts[resource.Key()]
	if !ok {
		return nil, nil
	}
	if fact.AnyReadyFalse {
		return nil, []string{fact.ID}
	}
	return []string{fact.ID}, nil
}

// correlatedTraceIDBoost is added when CorrelatedTraceIDs is non-empty. It
// is smaller than the gain from one fresh Event: trace corroboration from
// external backends is weaker than an Event collected from the cluster.
const correlatedTraceIDBoost = 0.2

// independentConfirmationBoost is added when ConfirmingEvidenceRefs is
// non-empty: one additional in-cluster source agreeing with the Event.
const independentConfirmationBoost = 0.15

// confidence is a bounded, deterministic score of fresh supporting
// evidence, never a claim of proof. Absence of evidence or stale events
// never push it to zero: no evidence keeps a non-zero floor, stale events
// score slightly higher, and each fresh event raises it, capped at 1.
func confidence(h domain.Hypothesis) float64 {
	// A contradicting fact is positive evidence, not absence, so it
	// overrides everything else.
	if len(h.ContradictingEvidenceRefs) > 0 {
		return 0
	}
	var c float64
	switch {
	case len(h.EvidenceRefs) > 0:
		c = 0.55 + 0.15*float64(len(h.EvidenceRefs))
	case len(h.ExcludedEvidenceRefs) > 0:
		c = 0.25
	default:
		c = 0.1
	}
	if len(h.ConfirmingEvidenceRefs) > 0 {
		c += independentConfirmationBoost
	}
	if len(h.CorrelatedTraceIDs) > 0 {
		c += correlatedTraceIDBoost
	}
	if c > 1 {
		c = 1
	}
	if h.Category == CategoryRecentChange && c > recentChangeMaxConfidence {
		c = recentChangeMaxConfidence
	}
	return c
}

// RoleCorrelation and RoleProbableCause are the only values of
// domain.Hypothesis.Role assigned here.
const RoleCorrelation = "correlation"
const RoleProbableCause = "probable-cause"

// ProbableCauseThreshold is the Confidence needed for RoleProbableCause.
// The planner's adaptive early stop uses the same constant.
const ProbableCauseThreshold = 0.85

func role(h domain.Hypothesis) string {
	if h.Confidence >= ProbableCauseThreshold {
		return RoleProbableCause
	}
	return RoleCorrelation
}

// AttachExternalProbes records in ExternalProbeRefs which successful probes
// returned a line containing the hypothesis's Resource.Name. It is a plain
// substring check: free-text lines are not classified into categories.
// Confidence and Role are unchanged, since a mention shows relevance, not
// proof. hyps is not modified.
func AttachExternalProbes(hyps []domain.Hypothesis, probes []domain.ExternalProbeResult) []domain.Hypothesis {
	if len(probes) == 0 {
		return hyps
	}
	out := make([]domain.Hypothesis, len(hyps))
	copy(out, hyps)
	for i := range out {
		name := out[i].Resource.Name
		if name == "" {
			continue
		}
		refs := map[string]bool{}
		for _, p := range probes {
			if p.Err != "" {
				continue
			}
			for _, line := range p.Lines {
				if strings.Contains(line, name) {
					refs[p.Probe] = true
					break
				}
			}
		}
		if len(refs) == 0 {
			continue
		}
		out[i].ExternalProbeRefs = make([]string, 0, len(refs))
		for probe := range refs {
			out[i].ExternalProbeRefs = append(out[i].ExternalProbeRefs, probe)
		}
		sort.Strings(out[i].ExternalProbeRefs)
	}
	return out
}

// traceIDPattern matches a 32-hex-character trace ID (W3C Trace Context) or
// a 16-character one (legacy Jaeger). Word boundaries prevent matching part
// of a longer hex run such as an image digest.
var traceIDPattern = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{16}\b`)

// traceIDWindowTolerance is the slack allowed when comparing two probes'
// [Start, End] windows, since concurrent backends do not answer at the
// same instant.
const traceIDWindowTolerance = 2 * time.Minute

// windowsOverlap reports whether a and b's windows are within
// traceIDWindowTolerance of each other. A zero Start or End is treated as
// unbounded, so missing window data does not prevent correlation.
func windowsOverlap(a, b domain.ExternalProbeResult) bool {
	if a.Start.IsZero() || a.End.IsZero() || b.Start.IsZero() || b.End.IsZero() {
		return true
	}
	return !a.Start.Add(-traceIDWindowTolerance).After(b.End) && !b.Start.Add(-traceIDWindowTolerance).After(a.End)
}

// CorrelateByTraceID finds trace IDs seen in lines from at least two
// different successful probes with overlapping windows, e.g. a traces and a
// logs probe describing the same request. Each such ID that appears on a
// line containing a hypothesis's Resource.Name is recorded in its
// CorrelatedTraceIDs, which, unlike ExternalProbeRefs, raises Confidence.
// hyps is not modified.
func CorrelateByTraceID(hyps []domain.Hypothesis, probes []domain.ExternalProbeResult) []domain.Hypothesis {
	if len(probes) < 2 {
		return hyps
	}
	type hit struct {
		probeIdx int
		line     string
	}
	byTraceID := map[string][]hit{}
	for pi, p := range probes {
		if p.Err != "" {
			continue
		}
		for _, line := range p.Lines {
			for _, id := range traceIDPattern.FindAllString(line, -1) {
				byTraceID[id] = append(byTraceID[id], hit{probeIdx: pi, line: line})
			}
		}
	}
	corroborated := map[string]bool{}
	for id, hits := range byTraceID {
		for i := range hits {
			for j := i + 1; j < len(hits); j++ {
				if hits[i].probeIdx == hits[j].probeIdx {
					continue
				}
				if windowsOverlap(probes[hits[i].probeIdx], probes[hits[j].probeIdx]) {
					corroborated[id] = true
				}
			}
		}
	}
	if len(corroborated) == 0 {
		return hyps
	}
	out := make([]domain.Hypothesis, len(hyps))
	copy(out, hyps)
	for i := range out {
		name := out[i].Resource.Name
		if name == "" {
			continue
		}
		ids := map[string]bool{}
		for id, hits := range byTraceID {
			if !corroborated[id] {
				continue
			}
			for _, h := range hits {
				if strings.Contains(h.line, name) {
					ids[id] = true
					break
				}
			}
		}
		if len(ids) == 0 {
			continue
		}
		out[i].CorrelatedTraceIDs = make([]string, 0, len(ids))
		for id := range ids {
			out[i].CorrelatedTraceIDs = append(out[i].CorrelatedTraceIDs, id)
		}
		sort.Strings(out[i].CorrelatedTraceIDs)
	}
	return out
}

// CorrelateConnectivityPath builds an end-to-end diagnosis from
// --probe-connectivity-path hops, i.e. probes named
// connectivity.ConnectivityPathHopPrefix plus a 1-based index. It returns
// nil when there are no hops. The path is healthy only if every hop is
// reachable; otherwise the first failing hop in order is reported, and
// later reachable hops do not change that. A probe error is reported as
// connectivity.StatusError.
func CorrelateConnectivityPath(probes []domain.ExternalProbeResult) *domain.ConnectivityPathDiagnosis {
	type indexedHop struct {
		idx int
		p   domain.ExternalProbeResult
	}
	var hops []indexedHop
	for _, p := range probes {
		if !strings.HasPrefix(p.Probe, connectivity.ConnectivityPathHopPrefix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(p.Probe, connectivity.ConnectivityPathHopPrefix))
		if err != nil {
			continue
		}
		hops = append(hops, indexedHop{idx: n, p: p})
	}
	if len(hops) == 0 {
		return nil
	}
	sort.Slice(hops, func(i, j int) bool { return hops[i].idx < hops[j].idx })

	diag := &domain.ConnectivityPathDiagnosis{Healthy: true}
	var brokenStatus connectivity.Status
	var brokenDetail string
	for _, h := range hops {
		var status connectivity.Status
		var detail string
		if h.p.Err != "" {
			status, detail = connectivity.StatusError, h.p.Err
		} else {
			status, detail = connectivity.ParseResultLine(strings.Join(h.p.Lines, "\n"))
		}
		diag.Hops = append(diag.Hops, domain.ConnectivityPathHop{
			Index:  h.idx,
			Query:  h.p.Query,
			Status: string(status),
			Detail: detail,
		})
		if diag.Healthy && status != connectivity.StatusReachable {
			diag.Healthy = false
			diag.BrokenAtHop = h.idx
			brokenStatus, brokenDetail = status, detail
		}
	}
	if diag.Healthy {
		diag.Explanation = fmt.Sprintf("all %d hop(s) reported reachable: the probed path is healthy end-to-end", len(diag.Hops))
	} else {
		diag.Explanation = fmt.Sprintf("hop %d reported %s (%s); every earlier hop in the path was confirmed reachable, so the path breaks at or before hop %d", diag.BrokenAtHop, brokenStatus, brokenDetail, diag.BrokenAtHop)
	}
	return diag
}

// Rank sets Confidence and Role on a copy of hyps and sorts it by
// Confidence, descending. The sort is stable, so ranking is deterministic.
func Rank(hyps []domain.Hypothesis) []domain.Hypothesis {
	out := make([]domain.Hypothesis, len(hyps))
	copy(out, hyps)
	for i := range out {
		out[i].Confidence = confidence(out[i])
		out[i].Role = role(out[i])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Confidence > out[j].Confidence })
	return out
}
