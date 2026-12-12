// Package evaluator attaches bounded, deterministic hypotheses to inspected
// evidence. Event categories are supporting signals, never exclusive root causes.
package evaluator

import (
	"sort"
	"strings"
	"time"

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
	for _, e := range b.Evidence {
		if allowed[e.ID] && e.Observation.Ref.Kind == "Pod" {
			for _, condition := range e.Observation.Conditions {
				if condition.Type == "PodScheduled" && condition.Status == "False" {
					unscheduled[e.Observation.Ref.Key()] = true
				}
			}
		}
		if allowed[e.ID] && e.Observation.Ref.Kind == "Event" && e.Observation.Regarding != nil {
			key := e.Observation.Regarding.Key()
			events[key] = append(events[key], e)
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
			if len(h.EvidenceRefs) > 0 {
				h.State = "supporting-event-observed"
			} else if len(h.ExcludedEvidenceRefs) > 0 {
				h.State = "event-time-unusable"
			}
			result = append(result, h)
		}
	}
	return result, false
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
func confidence(h domain.Hypothesis) float64 {
	switch {
	case len(h.EvidenceRefs) > 0:
		c := 0.55 + 0.15*float64(len(h.EvidenceRefs))
		if c > 1 {
			c = 1
		}
		return c
	case len(h.ExcludedEvidenceRefs) > 0:
		return 0.25
	default:
		return 0.1
	}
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
