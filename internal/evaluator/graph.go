package evaluator

import "github.com/luiscorreiaOps/K8G/internal/domain"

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
			if sharesEvidence(a, b) {
				edges = append(edges, domain.HypothesisEdge{From: a.ID, To: b.ID, Relation: "shares-evidence"})
			}
		}
	}
	return edges
}

func sharesEvidence(a, b domain.Hypothesis) bool {
	seen := make(map[string]bool, len(a.EvidenceRefs))
	for _, ref := range a.EvidenceRefs {
		seen[ref] = true
	}
	for _, ref := range b.EvidenceRefs {
		if seen[ref] {
			return true
		}
	}
	return false
}
