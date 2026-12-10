package graph

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func fixtureBundle() domain.Bundle {
	now := time.Now().UTC()
	dep := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "checkout", UID: "dep"}
	pod := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "checkout-1", UID: "pod"}
	svc := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Service", Namespace: "demo", Name: "checkout", UID: "svc"}
	return domain.Bundle{
		Cluster: "c", CollectedAt: now,
		Evidence: []domain.Evidence{
			{ID: "e-dep", ObservedAt: now, Observation: domain.Observation{Ref: dep}},
			{ID: "e-pod", ObservedAt: now, Observation: domain.Observation{Ref: pod, Owners: []domain.ResourceRef{dep}, Labels: map[string]string{"app": "checkout"}}},
			{ID: "e-svc", ObservedAt: now, Observation: domain.Observation{Ref: svc, Selector: map[string]string{"app": "checkout"}}},
		},
		Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}},
	}
}

func TestCalculateBlastRadiusFullyObservedAndCovered(t *testing.T) {
	b := fixtureBundle()
	g := Build(b)
	dep := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "checkout", UID: "dep"}
	br := CalculateBlastRadius(g, dep.Key(), b.Coverage)
	if br.Root != dep.Key() {
		t.Fatalf("unexpected root: %s", br.Root)
	}
	if br.TotalCount != 1 {
		t.Fatalf("expected exactly 1 related resource (the owned Pod; Service selects the Pod, not the Deployment), got %d: %v", br.TotalCount, br.Related)
	}
	if br.ObservedCount != 1 || br.Coverage != 1 || br.Uncertain {
		t.Fatalf("expected a fully observed, fully covered blast radius, got %+v", br)
	}
}

func TestCalculateBlastRadiusUnobservedNodeIsUncertain(t *testing.T) {
	b := fixtureBundle()
	// Drop the Pod's own evidence so it is only ever referenced (via the
	// owns edge), never independently observed.
	b.Evidence = []domain.Evidence{b.Evidence[0]}
	g := Build(b)
	dep := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "checkout", UID: "dep"}
	pod := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "checkout-1", UID: "pod"}
	// graph.Build only emits an edge (and the referenced node) when it sees
	// an Owners back-reference on some OTHER piece of evidence; since we
	// just removed the Pod's own evidence there is nothing left asserting
	// "Deployment owns Pod" at all, so assert the node directly instead to
	// keep this test meaningful regardless of that.
	g.Nodes = append(g.Nodes, domain.Node{ID: pod.Key(), Resource: pod, Observed: false})
	g.Edges = append(g.Edges, domain.Edge{From: dep.Key(), To: pod.Key(), Relation: "owns"})
	br := CalculateBlastRadius(g, dep.Key(), b.Coverage)
	if !br.Uncertain {
		t.Fatal("expected an unobserved related node to mark the blast radius uncertain")
	}
	if br.Coverage != 0 {
		t.Fatalf("expected 0 coverage with zero observed related resources, got %v", br.Coverage)
	}
}

func TestCalculateBlastRadiusIncompleteCoverageIsUncertain(t *testing.T) {
	b := fixtureBundle()
	b.Coverage = []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "partial", ContinuationRemaining: true}}
	g := Build(b)
	dep := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "checkout", UID: "dep"}
	br := CalculateBlastRadius(g, dep.Key(), b.Coverage)
	if !br.Uncertain {
		t.Fatal("expected incomplete Coverage for a touched resource kind (pods) to mark the blast radius uncertain")
	}
}

func TestCalculateBlastRadiusIsolatedRootHasFullCoverage(t *testing.T) {
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{{ID: "e1", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "lonely", UID: "u"}}}}}
	g := Build(b)
	root := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "lonely", UID: "u"}.Key()
	br := CalculateBlastRadius(g, root, b.Coverage)
	if br.TotalCount != 0 || br.Coverage != 1 || br.Uncertain {
		t.Fatalf("expected an isolated root to have an empty, fully-covered, certain blast radius, got %+v", br)
	}
}
