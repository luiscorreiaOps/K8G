package evaluator

import (
	"reflect"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestBuildGraphSameResourceEdge(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "u"}
	h1 := domain.Hypothesis{ID: "h1", Resource: ref, Category: "insufficient-cpu"}
	h2 := domain.Hypothesis{ID: "h2", Resource: ref, Category: "unbound-pvc"}
	other := domain.Hypothesis{ID: "h3", Resource: domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "other", UID: "u2"}, Category: "insufficient-cpu"}
	edges := BuildGraph([]domain.Hypothesis{h1, h2, other})
	found := false
	for _, e := range edges {
		if e.From == "h1" && e.To == "h2" && e.Relation == "same-resource" {
			found = true
		}
		if e.From == "h1" && e.To == "h3" || e.From == "h2" && e.To == "h3" {
			t.Fatalf("expected no same-resource edge to the unrelated resource's hypothesis, got %+v", e)
		}
	}
	if !found {
		t.Fatal("expected a same-resource edge between hypotheses explaining the same Resource")
	}
}

func TestBuildGraphSharesEvidenceEdge(t *testing.T) {
	refA := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "a", UID: "ua"}
	refB := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "b", UID: "ub"}
	h1 := domain.Hypothesis{ID: "h1", Resource: refA, EvidenceRefs: []string{"ev1", "ev2"}}
	h2 := domain.Hypothesis{ID: "h2", Resource: refB, EvidenceRefs: []string{"ev2", "ev3"}}
	h3 := domain.Hypothesis{ID: "h3", Resource: refB, EvidenceRefs: []string{"ev4"}}
	edges := BuildGraph([]domain.Hypothesis{h1, h2, h3})
	var shares, sameResource int
	for _, e := range edges {
		switch e.Relation {
		case "shares-evidence":
			shares++
			if !(e.From == "h1" && e.To == "h2") {
				t.Fatalf("expected the shares-evidence edge between h1 and h2 only, got %+v", e)
			}
		case "same-resource":
			sameResource++
		}
	}
	if shares != 1 {
		t.Fatalf("expected exactly 1 shares-evidence edge, got %d", shares)
	}
	if sameResource != 1 {
		t.Fatalf("expected exactly 1 same-resource edge (h2/h3 share Resource b), got %d", sameResource)
	}
}

func TestBuildGraphDeterministic(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "u"}
	hyps := []domain.Hypothesis{
		{ID: "h1", Resource: ref, EvidenceRefs: []string{"e1"}},
		{ID: "h2", Resource: ref, EvidenceRefs: []string{"e1"}},
	}
	e1 := BuildGraph(hyps)
	e2 := BuildGraph(hyps)
	if len(e1) != len(e2) {
		t.Fatal("BuildGraph must be deterministic across repeated calls on the same input")
	}
	for i := range e1 {
		if !reflect.DeepEqual(e1[i], e2[i]) {
			t.Fatalf("edge order/content differs between identical calls: %+v vs %+v", e1[i], e2[i])
		}
	}
}

func TestBuildGraphSharesEvidenceEdgeCarriesTheSharedEvidenceAsProvenance(t *testing.T) {
	refA := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "a", UID: "ua"}
	refB := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "b", UID: "ub"}
	h1 := domain.Hypothesis{ID: "h1", Resource: refA, EvidenceRefs: []string{"ev1", "ev2"}}
	h2 := domain.Hypothesis{ID: "h2", Resource: refB, EvidenceRefs: []string{"ev2", "ev3"}}
	edges := BuildGraph([]domain.Hypothesis{h1, h2})
	for _, e := range edges {
		if e.Relation == "shares-evidence" {
			if !reflect.DeepEqual(e.EvidenceRefs, []string{"ev2"}) {
				t.Fatalf("expected shares-evidence edge provenance [ev2], got %+v", e.EvidenceRefs)
			}
			return
		}
	}
	t.Fatal("expected a shares-evidence edge")
}

func TestBuildGraphEmptyInput(t *testing.T) {
	edges := BuildGraph(nil)
	if len(edges) != 0 {
		t.Fatalf("expected no edges for no hypotheses, got %+v", edges)
	}
}
