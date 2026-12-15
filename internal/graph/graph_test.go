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

func TestBuildLinksHPAtoUnambiguousObservedTarget(t *testing.T) {
	hpa := domain.ResourceRef{Cluster: "c", APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "ns", Name: "web-hpa", UID: "hpa-uid"}
	target := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", UID: "deployment-uid"}
	declaredTarget := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web"}
	graph := Build(domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "hpa", Observation: domain.Observation{Ref: hpa, HPATargetRef: &declaredTarget}},
		{ID: "deployment", Observation: domain.Observation{Ref: target}},
	}})

	for _, edge := range graph.Edges {
		if edge.From == hpa.Key() && edge.Relation == "scales" {
			if edge.To != target.Key() {
				t.Fatalf("scales edge points to %q, want observed UID target %q", edge.To, target.Key())
			}
			return
		}
	}
	t.Fatal("expected a scales edge from HPA to Deployment")
}

func TestNeighborsIsEmptyForAnIsolatedResource(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "lonely", UID: "lonely"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{{ID: "pod", Observation: domain.Observation{Ref: ref}}}}
	g := Build(b)
	if neighbors := Neighbors(g, ref.Key()); len(neighbors) != 0 {
		t.Fatalf("expected no neighbors for a resource with no edges at all, got %+v", neighbors)
	}
}

func TestBuildLinksIngressToItsBackendServices(t *testing.T) {
	ingress := domain.ResourceRef{Cluster: "c", Kind: "Ingress", Namespace: "ns", Name: "web", UID: "ingress"}
	svc := domain.ResourceRef{Cluster: "c", Kind: "Service", Namespace: "ns", Name: "backend", UID: "svc"}
	other := domain.ResourceRef{Cluster: "c", Kind: "Service", Namespace: "ns", Name: "unrelated", UID: "other-svc"}

	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "ingress", Observation: domain.Observation{Ref: ingress, IngressBackendServices: []string{"backend"}}},
		{ID: "svc", Observation: domain.Observation{Ref: svc}},
		{ID: "other", Observation: domain.Observation{Ref: other}},
	}}
	g := Build(b)

	found := false
	for _, e := range g.Edges {
		if e.Relation == "routes_to" && e.From == ingress.Key() {
			if e.To != svc.Key() {
				t.Fatalf("expected routes_to edge to point at the backend Service, got %q", e.To)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("expected a routes_to edge from the Ingress to its backend Service")
	}
	if Neighbors(g, ingress.Key())[other.Key()] {
		t.Fatal("expected the unrelated Service NOT to be linked from the Ingress")
	}
}

func TestBuildLinksPodToItsPVCAndPVCToItsBoundVolume(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "writer", UID: "pod"}
	pvc := domain.ResourceRef{Cluster: "c", Kind: "PersistentVolumeClaim", Namespace: "ns", Name: "data", UID: "pvc"}
	pv := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolume", Name: "pv-1", UID: "pv"}

	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "pod", Observation: domain.Observation{Ref: pod, PVCNames: []string{"data"}}},
		{ID: "pvc", Observation: domain.Observation{Ref: pvc, VolumeName: "pv-1"}},
		{ID: "pv", Observation: domain.Observation{Ref: pv}},
	}}
	g := Build(b)

	mounts, binds := false, false
	for _, e := range g.Edges {
		if e.Relation == "mounts" && e.From == pod.Key() && e.To == pvc.Key() {
			mounts = true
		}
		if e.Relation == "binds" && e.From == pvc.Key() && e.To == pv.Key() {
			binds = true
		}
	}
	if !mounts {
		t.Fatal("expected a mounts edge from the Pod to its referenced PVC")
	}
	if !binds {
		t.Fatal("expected a binds edge from the PVC to the real collected PersistentVolume it is bound to")
	}
}

func TestBuildLinksPVCToSyntheticVolumeWhenNotCollected(t *testing.T) {
	pvc := domain.ResourceRef{Cluster: "c", Kind: "PersistentVolumeClaim", Namespace: "ns", Name: "data", UID: "pvc"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "pvc", Observation: domain.Observation{Ref: pvc, VolumeName: "pv-uncollected"}},
	}}
	g := Build(b)
	found := false
	for _, e := range g.Edges {
		if e.Relation == "binds" && e.From == pvc.Key() {
			found = true
			if e.To == "" {
				t.Fatal("expected a non-empty synthetic PersistentVolume key")
			}
		}
	}
	if !found {
		t.Fatal("expected a binds edge even when the bound PersistentVolume itself was never collected")
	}
}

func TestBuildLinksHTTPRouteToItsParentGatewayAndBackendService(t *testing.T) {
	route := domain.ResourceRef{Cluster: "c", Kind: "HTTPRoute", Namespace: "ns", Name: "checkout-route", UID: "route"}
	gw := domain.ResourceRef{Cluster: "c", Kind: "Gateway", Namespace: "infra", Name: "main-gateway", UID: "gw"}
	svc := domain.ResourceRef{Cluster: "c", Kind: "Service", Namespace: "ns", Name: "checkout-svc", UID: "svc"}

	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "route", Observation: domain.Observation{Ref: route,
			RouteParentRefs:  []domain.ResourceRef{{Cluster: "c", Kind: "Gateway", Namespace: "infra", Name: "main-gateway"}},
			RouteBackendRefs: []domain.ResourceRef{{Cluster: "c", Kind: "Service", Namespace: "ns", Name: "checkout-svc"}},
		}},
		{ID: "gw", Observation: domain.Observation{Ref: gw}},
		{ID: "svc", Observation: domain.Observation{Ref: svc}},
	}}
	g := Build(b)

	attaches, routes := false, false
	for _, e := range g.Edges {
		if e.Relation == "attaches_to" && e.From == route.Key() && e.To == gw.Key() {
			attaches = true
		}
		if e.Relation == "routes_to" && e.From == route.Key() && e.To == svc.Key() {
			routes = true
		}
	}
	if !attaches {
		t.Fatal("expected an attaches_to edge from the HTTPRoute to its cross-namespace parent Gateway")
	}
	if !routes {
		t.Fatal("expected a routes_to edge from the HTTPRoute to its backend Service")
	}
}

func TestBuildLinksGRPCRouteToSyntheticGatewayWhenNotCollected(t *testing.T) {
	route := domain.ResourceRef{Cluster: "c", Kind: "GRPCRoute", Namespace: "ns", Name: "checkout-grpc", UID: "route"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "route", Observation: domain.Observation{Ref: route,
			RouteParentRefs: []domain.ResourceRef{{Cluster: "c", Kind: "Gateway", Namespace: "infra", Name: "uncollected-gateway"}},
		}},
	}}
	g := Build(b)
	found := false
	for _, e := range g.Edges {
		if e.Relation == "attaches_to" && e.From == route.Key() {
			found = true
		}
	}
	if !found {
		t.Fatal("expected an attaches_to edge even when the parent Gateway itself was never collected")
	}
}
