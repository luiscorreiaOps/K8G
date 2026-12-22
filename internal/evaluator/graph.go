package evaluator

import (
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// BuildGraph derives same-resource and shares-evidence edges between hyps,
// reading no other evidence. Output order is deterministic.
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

// sharedEvidence returns the sorted EvidenceRefs common to a and b, or nil.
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
