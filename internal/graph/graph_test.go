package graph

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestNeighborsFindsOwnerAndSchedulingAndSelectorEdgesInEitherDirection(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	rs := domain.ResourceRef{Cluster: "c", Kind: "ReplicaSet", Namespace: "ns", Name: "rs", UID: "rs"}
	node := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "n1"}
	svc := domain.ResourceRef{Cluster: "c", Kind: "Service", Namespace: "ns", Name: "svc", UID: "svc"}
	other := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "other", UID: "other"}

	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "pod", Observation: domain.Observation{Ref: pod, Owners: []domain.ResourceRef{rs}, Node: "n1"}},
		{ID: "svc", Observation: domain.Observation{Ref: svc, Selector: map[string]string{"app": "p"}}},
		{ID: "podlabels", Observation: domain.Observation{Ref: pod, Labels: map[string]string{"app": "p"}}},
		{ID: "other", Observation: domain.Observation{Ref: other}},
	}}
	g := Build(b)

	neighbors := Neighbors(g, pod.Key())
	if !neighbors[rs.Key()] {
		t.Fatalf("expected the owning ReplicaSet reachable via the incoming \"owns\" edge, got %+v", neighbors)
	}
	if !neighbors[node.Key()] {
		t.Fatalf("expected the scheduling Node reachable via the outgoing \"schedules_on\" edge, got %+v", neighbors)
	}
	if !neighbors[svc.Key()] {
		t.Fatalf("expected the selecting Service reachable via the incoming \"selects\" edge, got %+v", neighbors)
	}
	if neighbors[other.Key()] {
		t.Fatalf("expected an unrelated Pod NOT to be a neighbor, got %+v", neighbors)
	}
	if neighbors[pod.Key()] {
		t.Fatal("expected root itself never to be included in its own neighbor set")
	}
}

func TestBuildLinksPodToTheRealCollectedNodeWhenPresent(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	realNode := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "n1", UID: "node-uid-1"}
	syntheticNode := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "n1"}

	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "node", Observation: domain.Observation{Ref: realNode}},
		{ID: "pod", Observation: domain.Observation{Ref: pod, Node: "n1"}},
	}}
	g := Build(b)

	if realNode.Key() == syntheticNode.Key() {
		t.Fatal("test setup invalid: real and synthetic Node refs must hash differently (UID vs no UID)")
	}

	foundReal := false
	for _, n := range g.Nodes {
		if n.ID == realNode.Key() {
			foundReal = true
			if !n.Observed {
				t.Fatalf("expected the real Node to be marked Observed, got %+v", n)
			}
		}
		if n.ID == syntheticNode.Key() {
			t.Fatalf("expected no UID-less synthetic Node node in the graph when the real Node was collected, got %+v", n)
		}
	}
	if !foundReal {
		t.Fatal("expected the real collected Node to be present in the graph")
	}

	schedulesOn := false
	for _, e := range g.Edges {
		if e.Relation == "schedules_on" && e.From == pod.Key() {
			if e.To != realNode.Key() {
				t.Fatalf("expected schedules_on edge to point at the real Node's key, got %q want %q", e.To, realNode.Key())
			}
			schedulesOn = true
		}
	}
	if !schedulesOn {
		t.Fatal("expected a schedules_on edge from the Pod")
	}
}

func TestNeighborsIsEmptyForAnIsolatedResource(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "lonely", UID: "lonely"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{{ID: "pod", Observation: domain.Observation{Ref: ref}}}}
	g := Build(b)
	if neighbors := Neighbors(g, ref.Key()); len(neighbors) != 0 {
		t.Fatalf("expected no neighbors for a resource with no edges at all, got %+v", neighbors)
	}
}
