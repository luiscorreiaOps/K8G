package evaluator

import (
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// BuildGraph derives domain.HypothesisEdges from hyps alone (no new
// evidence is read, no new hypotheses are created) -- see
// domain.HypothesisEdge for what each relation means. Deterministic: the
// same input always produces edges in the same order, regardless of map
// iteration order, so two calls on identical hypotheses always compare
// equal.
func BuildGraph(hyps []domain.Hypothesis) []domain.HypothesisEdge {
	edges := []domain.HypothesisEdge{}
	for i := 0; i < len(hyps); i++ {
		for j := i + 1; j < len(hyps); j++ {
			a, b := hyps[i], hyps[j]
			if a.Resource.Key() == b.Resource.Key() {
				edges = append(edges, domain.HypothesisEdge{From: a.ID, To: b.ID, Relation: "same-resource"})
			}
			if shared := sharedEvidence(a, b); len(shared) > 0 {
				edges = append(edges, domain.HypothesisEdge{From: a.ID, To: b.ID, Relation: "shares-evidence", EvidenceRefs: shared})
			}
		}
	}
	return edges
}

// sharedEvidence returns the Evidence IDs present in both a and b's own
// EvidenceRefs, sorted -- nil when there is no overlap, which BuildGraph
// takes as "no shares-evidence edge" (replacing the old boolean
// sharesEvidence check without changing which pairs get an edge).
func sharedEvidence(a, b domain.Hypothesis) []string {
	seen := make(map[string]bool, len(a.EvidenceRefs))
	for _, ref := range a.EvidenceRefs {
		seen[ref] = true
	}
	var shared []string
	for _, ref := range b.EvidenceRefs {
		if seen[ref] {
			shared = append(shared, ref)
		}
	}
	sort.Strings(shared)
	return shared
}
