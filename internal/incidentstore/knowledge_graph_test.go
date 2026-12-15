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
