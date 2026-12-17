package incidentstore

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func knowledgeNode(cluster, kind, namespace, name string) domain.Node {
	ref := domain.ResourceRef{Cluster: cluster, APIVersion: "v1", Kind: kind, Namespace: namespace, Name: name}
	return domain.Node{ID: ref.Key(), Resource: ref, Observed: true}
}

func knowledgeEdge(from, to, relation string, observedAt time.Time) domain.Edge {
	return domain.Edge{From: from, To: to, Relation: relation, Confidence: "observed", ObservedAt: observedAt}
}

func TestKnowledgeSubgraphFiltersNamespacesAndDeduplicatesCycles(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	root := knowledgeNode("cluster-a", "Pod", "alpha", "root")
	middle := knowledgeNode("cluster-a", "Service", "alpha", "middle")
	clusterScoped := knowledgeNode("cluster-a", "Node", "", "worker-1")
	otherNamespace := knowledgeNode("cluster-a", "Secret", "beta", "private")
	graph := domain.Graph{
		Nodes: []domain.Node{root, middle, clusterScoped, otherNamespace},
		Edges: []domain.Edge{
			knowledgeEdge(root.ID, middle.ID, "routes-to", now),
			knowledgeEdge(middle.ID, clusterScoped.ID, "runs-on", now),
			knowledgeEdge(clusterScoped.ID, root.ID, "cycle", now),
			knowledgeEdge(clusterScoped.ID, otherNamespace.ID, "cross-namespace", now),
		},
	}
	if err := s.SaveKnowledgeGraph(ctx, "cluster-a", "", graph, now); err != nil {
		t.Fatal(err)
	}

	got, err := s.KnowledgeSubgraph(ctx, "cluster-a", "alpha", []string{root.ID}, 3, now.Add(-time.Minute), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Nodes) != 3 || len(got.Edges) != 3 {
		t.Fatalf("expected cycle with only alpha and cluster-scoped nodes, got %d nodes and %d edges", len(got.Nodes), len(got.Edges))
	}
	for _, node := range got.Nodes {
		if node.Resource.Namespace == "beta" {
			t.Fatalf("cross-namespace node leaked into subgraph: %+v", node.Resource)
		}
	}

	wrongCluster, err := s.KnowledgeSubgraph(ctx, "cluster-b", "alpha", []string{root.ID}, 3, now.Add(-time.Minute), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(wrongCluster.Nodes) != 0 || len(wrongCluster.Edges) != 0 {
		t.Fatalf("expected cluster isolation, got %+v", wrongCluster)
	}
}

func TestKnowledgeSubgraphHonorsDepthAndRetention(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	nodes := []domain.Node{
		knowledgeNode("cluster-a", "Pod", "alpha", "root"),
		knowledgeNode("cluster-a", "Service", "alpha", "one"),
		knowledgeNode("cluster-a", "Deployment", "alpha", "two"),
		knowledgeNode("cluster-a", "ReplicaSet", "alpha", "three"),
	}
	edges := []domain.Edge{
		knowledgeEdge(nodes[0].ID, nodes[1].ID, "next", now),
		knowledgeEdge(nodes[1].ID, nodes[2].ID, "next", now),
		knowledgeEdge(nodes[2].ID, nodes[3].ID, "next", now),
	}
	if err := s.SaveKnowledgeGraph(ctx, "cluster-a", "alpha", domain.Graph{Nodes: nodes, Edges: edges}, now); err != nil {
		t.Fatal(err)
	}
	depthTwo, err := s.KnowledgeSubgraph(ctx, "cluster-a", "alpha", []string{nodes[0].ID}, 2, now.Add(-time.Minute), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(depthTwo.Nodes) != 3 {
		t.Fatalf("expected exactly 2 hops from root, got %d nodes", len(depthTwo.Nodes))
	}

	old := time.Now().UTC().Add(-knowledgeGraphRetention - time.Hour)
	oldGraph := domain.Graph{
		Nodes: []domain.Node{knowledgeNode("cluster-a", "Pod", "alpha", "expired")},
	}
	oldGraph.Edges = []domain.Edge{}
	if err := s.SaveKnowledgeGraph(ctx, "cluster-a", "alpha", oldGraph, old); err != nil {
		t.Fatal(err)
	}
	retained, err := s.KnowledgeSubgraph(ctx, "cluster-a", "alpha", []string{oldGraph.Nodes[0].ID}, 3, now.Add(-time.Minute), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(retained.Nodes) != 0 || len(retained.Edges) != 0 {
		t.Fatalf("expected old graph history to expire, got %+v", retained)
	}
}

func TestGraphRelatedIncidentsFindsCrossNamespaceNeighborsAndExcludesRootAndUnrelated(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	svc := knowledgeNode("c1", "Service", "alpha", "svc")
	pod := knowledgeNode("c1", "Pod", "beta", "pod-x")
	dep := knowledgeNode("c1", "Deployment", "alpha", "dep-y")
	graph := domain.Graph{
		Nodes: []domain.Node{svc, pod, dep},
		Edges: []domain.Edge{
			knowledgeEdge(svc.ID, pod.ID, "routes_to", t0),
			knowledgeEdge(svc.ID, dep.ID, "owns", t0),
		},
	}
	if err := s.SaveKnowledgeGraph(ctx, "c1", "", graph, t0); err != nil {
		t.Fatal(err)
	}

	target := domain.Incident{ID: "inc-target", Resource: domain.ResourceRef{Kind: "Service", Name: "svc"}, Severity: "warning"}
	unrelated := domain.Incident{ID: "inc-unrelated", Resource: domain.ResourceRef{Kind: "Node", Name: "node-1"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "alpha", []domain.Incident{target, unrelated}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	graphOwned := domain.Incident{ID: "inc-owned", Resource: domain.ResourceRef{Kind: "Deployment", Name: "dep-y"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "alpha", []domain.Incident{graphOwned}, t0.Add(time.Second), true, ""); err != nil {
		t.Fatal(err)
	}
	graphRouted := domain.Incident{ID: "inc-routed", Resource: domain.ResourceRef{Kind: "Pod", Name: "pod-x"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "beta", []domain.Incident{graphRouted}, t0.Add(2*time.Second), true, ""); err != nil {
		t.Fatal(err)
	}

	window := [2]time.Time{t0.Add(-time.Hour), t0.Add(time.Hour)}
	got, err := s.GraphRelatedIncidents(ctx, "c1", []string{svc.ID}, "inc-target", window, 2, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected exactly the 2 real graph neighbors (owned + routed), got %+v", got)
	}
	ids := map[string]bool{got[0].ID: true, got[1].ID: true}
	if !ids["inc-owned"] || !ids["inc-routed"] {
		t.Fatalf("expected inc-owned and inc-routed, got %+v", got)
	}
	for _, r := range got {
		if r.ID == "inc-unrelated" || r.ID == "inc-target" {
			t.Fatalf("unrelated or root incident leaked into graph-related results: %+v", r)
		}
	}
}

func TestCorrelateIncidentsMergesTemporalAndGraphSignalsWithoutDuplicatingOverlap(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	svc := knowledgeNode("c1", "Service", "alpha", "svc")
	pod := knowledgeNode("c1", "Pod", "beta", "pod-x")
	dep := knowledgeNode("c1", "Deployment", "alpha", "dep-y")
	graph := domain.Graph{
		Nodes: []domain.Node{svc, pod, dep},
		Edges: []domain.Edge{
			knowledgeEdge(svc.ID, pod.ID, "routes_to", t0),
			knowledgeEdge(svc.ID, dep.ID, "owns", t0),
		},
	}
	if err := s.SaveKnowledgeGraph(ctx, "c1", "", graph, t0); err != nil {
		t.Fatal(err)
	}

	target := domain.Incident{ID: "inc-target", Resource: domain.ResourceRef{Kind: "Service", Name: "svc"}, Severity: "warning"}
	// Same cluster+namespace, overlapping window, but NOT a graph neighbor:
	// temporal-only signal.
	temporalOnly := domain.Incident{ID: "inc-temporal", Resource: domain.ResourceRef{Kind: "Node", Name: "node-1"}, Severity: "critical"}
	// Same cluster+namespace AND a real "owns" edge from the target: found
	// by both signals, must appear exactly once with GraphRelated=true.
	both := domain.Incident{ID: "inc-both", Resource: domain.ResourceRef{Kind: "Deployment", Name: "dep-y"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "alpha", []domain.Incident{target, temporalOnly}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c1", "alpha", []domain.Incident{both}, t0.Add(time.Second), true, ""); err != nil {
		t.Fatal(err)
	}
	// Different namespace, found ONLY via the graph edge (ConcurrentIncidents
	// would never see it).
	graphOnly := domain.Incident{ID: "inc-graph", Resource: domain.ResourceRef{Kind: "Pod", Name: "pod-x"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "beta", []domain.Incident{graphOnly}, t0.Add(2*time.Second), true, ""); err != nil {
		t.Fatal(err)
	}

	root := domain.ResourceRef{Cluster: "c1", APIVersion: "v1", Kind: "Service", Namespace: "alpha", Name: "svc"}
	window := [2]time.Time{t0.Add(-time.Hour), t0.Add(time.Hour)}
	got, err := s.CorrelateIncidents(ctx, "c1", "alpha", root, "inc-target", window, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("expected temporal-only, graph-only and the both-signal incident exactly once each, got %+v", got)
	}
	byID := make(map[string]domain.ConcurrentIncident, len(got))
	for _, c := range got {
		if _, dup := byID[c.IncidentID]; dup {
			t.Fatalf("incident %q reported more than once: %+v", c.IncidentID, got)
		}
		byID[c.IncidentID] = c
	}
	if c, ok := byID["inc-temporal"]; !ok || c.GraphRelated {
		t.Fatalf("expected inc-temporal present with GraphRelated=false, got %+v (present=%v)", c, ok)
	}
	if c, ok := byID["inc-graph"]; !ok || !c.GraphRelated {
		t.Fatalf("expected inc-graph present with GraphRelated=true, got %+v (present=%v)", c, ok)
	}
	if c, ok := byID["inc-both"]; !ok || !c.GraphRelated {
		t.Fatalf("expected inc-both present with GraphRelated=true (found by both signals), got %+v (present=%v)", c, ok)
	}

	limited, err := s.CorrelateIncidents(ctx, "c1", "alpha", root, "inc-target", window, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 1 || limited[0].IncidentID != "inc-graph" {
		t.Fatalf("expected limit to clamp to the single most-recent-firstSeen incident (inc-graph), got %+v", limited)
	}
}
