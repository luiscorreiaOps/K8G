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

	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

const FreshnessWindow = 10 * time.Minute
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
		"pod.pending":                   {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint"},
		"pod.crash-loop":                {"probe-failure"},
		"workload.unavailable":          {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "mount", "registry-auth", "image-not-found", "probe-failure"},
		"workload.replicas-not-created": {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint"},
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
	return result, false
}

// pvcFact is one PersistentVolumeClaim's own observed Phase, as evaluated
// independently of any scheduler Event -- see pvcBoundnessEvidence.
type pvcFact struct {
	ID    string
	Phase string
}

// pvcBoundnessEvidence classifies, for an "unbound-pvc" Hypothesis whose
// own Resource is the Pod itself (see Evaluate's category=="unbound-pvc"
// caller), each of that Pod's own PVCNames (matched to a
// PersistentVolumeClaim's OWN Evidence by namespace+name, the identical
// match internal/graph.Build already uses to draw the Pod -> PVC "mounts"
// edge) against that PVC's independently-observed Phase:
//   - "Bound" is a positive fact this specific PVC is not, in fact,
//     blocking this Pod -- contradicting evidence, never inferred from
//     silence (a PVC this project never collected is simply absent from
//     pvcFacts and contributes neither list).
//   - "Pending" independently agrees with an "unbound-pvc" scheduler
//     Event from a second, different evidence source (the PVC object's
//     own state, not the Event that triggered this category at all) --
//     confirming evidence.
//   - Any other Phase (e.g. "Lost") or none observed at all is neither:
//     this project never guesses what an unfamiliar or absent phase
//     would mean for this hypothesis.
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

// podProbeFact is one Pod's own current container Ready status, as
// evaluated independently of any Event -- see probeFailureEvidence. Only
// recorded when at least one container actually reported a Ready value
// (Evaluate's own anyReadyObserved check): a Pod whose containers never
// disclosed Ready at all contributes no fact, never a guessed "healthy".
type podProbeFact struct {
	ID            string
	AnyReadyFalse bool
}

// probeFailureEvidence classifies, for a "probe-failure" Hypothesis whose
// own Resource is the Pod itself (see Evaluate's category=="probe-failure"
// caller), that Pod's own current container Ready status -- reported by
// the kubelet independently of the Event that triggered this category at
// all -- against the hypothesis:
//   - At least one container currently Ready: "False" independently
//     confirms an active readiness-probe failure, from a second source
//     (the Pod's own live container status) distinct from the Event.
//   - Every container that reported a Ready value currently showing
//     "True" is a positive fact the probe is not, right now, failing --
//     contradicting evidence, never inferred from silence (a Pod whose
//     containers never reported Ready at all simply has no entry in
//     podProbeFacts and contributes neither list).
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

// confidence is a bounded, deterministic function of how much fresh
// supporting evidence a hypothesis has: never a claim of proof, and never
// pushed toward zero by the absence of evidence or by stale
// (ExcludedEvidenceRefs) events -- that would contradict this package's
// own "absence never refutes a hypothesis" rule. A hypothesis with no
// evidence at all stays at a neutral, non-zero floor (there is simply not
// yet enough information to judge it either way); one with only stale
// events scores a little higher (a real signal was raised, even if we
// cannot trust its timing); each additional fresh supporting event raises
// confidence further, saturating at 1.
// correlatedTraceIDBoost is the bounded, additive bump a non-empty
// CorrelatedTraceIDs (see CorrelateByTraceID) gives confidence --
// deliberately smaller than the jump from zero to one EvidenceRefs
// (0.55): two external observability backends corroborating the same
// trace ID near this resource is real corroboration, but weaker than a
// Kubernetes Event this project collected and verified itself. Applied
// after the switch below and capped at 1 like every other path, same as
// the rest of this function.
const correlatedTraceIDBoost = 0.2

// independentConfirmationBoost is the bounded, additive bump a non-empty
// ConfirmingEvidenceRefs (see pvcBoundnessEvidence and
// probeFailureEvidence) gives confidence -- smaller than
// correlatedTraceIDBoost: an in-cluster object's own state agreeing with a
// scheduler Event is real, independent corroboration, but it is a single
// additional source, same as CorrelatedTraceIDs's own two-probe bar, not
// stronger evidence than that.
const independentConfirmationBoost = 0.15

func confidence(h domain.Hypothesis) float64 {
	// ContradictingEvidenceRefs is a positive, independently-collected fact
	// refuting this category, never mere absence of support -- this is the
	// one case where confidence is deliberately pushed to zero rather than
	// held at this function's own non-zero "insufficient-evidence" floor,
	// and it overrides every other signal below unconditionally: a
	// contradicted hypothesis must never rank as a probable cause no
	// matter how much (necessarily stale, since the contradiction is a
	// CURRENT fact) supporting evidence it also carries.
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
	return c
}

// RoleCorrelation/RoleProbableCause are domain.Hypothesis.Role's only two
// possible values -- see that field's own doc comment for why "symptom"
// and "proven-cause" are deliberately never assigned here.
const RoleCorrelation = "correlation"
const RoleProbableCause = "probable-cause"

// ProbableCauseThreshold is the Confidence a ranked Hypothesis needs to be
// classified RoleProbableCause instead of RoleCorrelation -- deliberately
// the same bar planner.RunAdaptive uses to decide "confident enough to
// stop early" (it imports this constant rather than duplicating the
// number), so Role is never inconsistent with the adaptive loop's own
// stopping decision.
const ProbableCauseThreshold = 0.85

func role(h domain.Hypothesis) string {
	if h.Confidence >= ProbableCauseThreshold {
		return RoleProbableCause
	}
	return RoleCorrelation
}

// AttachExternalProbes records, on each hypothesis, which external probes
// (planner.RunAdaptiveWithProbes's own concurrent logs/metrics/traces
// queries, see domain.Investigation.ExternalProbes) returned at least one
// line that literally mentions the hypothesis's own Resource.Name --
// incorporating those results into the evaluator itself, instead of only
// ever appending them to the report after the planner already concluded
// (the previous behavior: ExternalProbes sat on the Result, completely
// disconnected from Hypotheses). A plain, deterministic, disclosed
// substring check is the only correlation checked without inventing a
// category classifier for arbitrary free-text probe lines -- mapping
// "OOMKilled" or a stack trace to one of this package's own fixed
// categories (insufficient-memory, registry-auth, ...) would be exactly
// the kind of approximate reimplementation this project avoids elsewhere
// ("quase certo seria incorreto"). Never touches Confidence/Role: an
// external probe only discloses relevance, never new proof. A probe with
// Err set is skipped (its Lines are meaningless). Returns a new slice;
// hyps is never mutated.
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

// traceIDPattern matches a plain hex trace ID: 32 hex characters (the W3C
// Trace Context / OpenTelemetry / Tempo standard length) or 16 (Jaeger's
// shorter legacy length), bounded by word boundaries so it never matches
// part of a longer hex run (e.g. a UID or image digest that happens to
// embed one).
var traceIDPattern = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{16}\b`)

// traceIDWindowTolerance is added to both ends of one probe's own
// [Start, End] window before checking overlap against another's -- real
// backends don't answer at the exact same nanosecond even when queried
// concurrently in the same planner.RunAdaptiveWithProbes call, so a
// small, fixed, disclosed slack is allowed. It is NOT a general
// "same incident" time bound: ExternalProbes on one domain.Result only
// ever holds the probes gathered during that one call, so there is
// nothing older for this tolerance to accidentally reach.
const traceIDWindowTolerance = 2 * time.Minute

// windowsOverlap reports whether a and b's own [Start, End] windows are
// within traceIDWindowTolerance of each other -- the disclosed temporal
// bound CorrelateByTraceID uses before treating two probes' shared trace
// ID as corroboration. A probe with a zero Start or End (e.g. a test
// fixture built without planner.RunAdaptiveWithProbes, which is the only
// real caller that ever sets them) is treated as unbounded rather than
// silently excluded, so correlation degrades to "trace ID + resource"
// instead of a confusing always-false when window data is simply absent.
func windowsOverlap(a, b domain.ExternalProbeResult) bool {
	if a.Start.IsZero() || a.End.IsZero() || b.Start.IsZero() || b.End.IsZero() {
		return true
	}
	return !a.Start.Add(-traceIDWindowTolerance).After(b.End) && !b.Start.Add(-traceIDWindowTolerance).After(a.End)
}

// CorrelateByTraceID finds trace IDs that appear in lines from at least
// two DIFFERENT probe entries whose own windows overlap (see
// windowsOverlap) -- e.g. a traces probe and a logs probe both returning
// a line naming the same trace ID for the same request, independently of
// each other. That is a strictly stronger signal than
// AttachExternalProbes's plain single-probe substring match (left
// completely untouched by this function): two sources corroborating the
// same request, not just one source mentioning a resource by name. For
// every hypothesis whose own Resource.Name appears in a line carrying one
// of those corroborated trace IDs, records it in CorrelatedTraceIDs
// (sorted, deduped) -- which, unlike ExternalProbeRefs, DOES feed
// Confidence through this package's own confidence function. A probe
// with Err set is skipped, same as AttachExternalProbes. Returns a new
// slice; hyps is never mutated.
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

// CorrelateConnectivityPath synthesizes one end-to-end diagnosis from an
// ordered chain of --probe-connectivity-path hops: planner.NamedProbe
// entries named connectivity.ConnectivityPathHopPrefix + a 1-based index,
// set by internal/cli, run concurrently by planner.RunAdaptiveWithProbes
// exactly like any other ExternalProbe. Returns nil when no hop is
// present (no path was requested). Never guesses beyond what each hop's
// own connectivity.ParseResultLine result already established: the path
// is "healthy" only when every hop reports connectivity.StatusReachable;
// otherwise this reports the first hop, in order, that did not -- a path
// can only be trusted reachable up to the point an earlier hop broke
// down, so a later hop reporting reachable past a broken one is recorded
// (in Hops) but never used to call the path itself healthy. A hop whose
// own probe errored (Err set, e.g. exec stream failure, probe Pod never
// scheduled) is reported as connectivity.StatusError, same as any other
// probe failure this package treats -- never silently skipped.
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

// Rank sets each hypothesis's Confidence (see confidence) and Role (see
// role), and returns a new slice sorted by Confidence, descending; ties
// keep their original relative order (sort.SliceStable) so ranking the
// same input twice is always identical. Never mutates the input slice's
// backing array.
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
