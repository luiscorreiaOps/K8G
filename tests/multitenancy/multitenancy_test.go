// Package multitenancy proves the boundary K8G claims between clusters and
// between namespaces, on the paths where data from two tenants can meet:
// one incidents database holding both, one evidence bundle, and the
// knowledge graph that reads them back.
//
// It is a boundary test, not a feature test: every case asserts that one
// tenant's data does not reach a reader scoped to the other, and that a
// reference across the boundary is refused rather than followed.
package multitenancy

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

const (
	clusterA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	clusterB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func ref(cluster, namespace, name string) domain.ResourceRef {
	return domain.ResourceRef{Cluster: cluster, APIVersion: "v1", Kind: "Pod", Namespace: namespace, Name: name, UID: cluster[:8] + "-" + namespace + "-" + name}
}

// bundleFor is one tenant's snapshot: a failing Pod in its own namespace.
func bundleFor(t *testing.T, cluster, namespace, name string) (domain.Bundle, domain.Report) {
	t.Helper()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	observation := domain.Observation{Ref: ref(cluster, namespace, name), Phase: "Pending",
		Containers: []domain.Container{{Name: "app", Waiting: "ImagePullBackOff", Ready: "False"}}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: cluster, Namespace: namespace, CollectedAt: now,
		Coverage: []domain.Coverage{{Resource: "/v1, Resource=pods", Namespace: namespace, Status: "complete", Objects: 1}},
		Evidence: []domain.Evidence{evidence.New(observation, now)}}
	if err := evidence.Validate(b); err != nil {
		t.Fatalf("the fixture bundle must be valid: %v", err)
	}
	r := domain.Report{SchemaVersion: domain.Version, Cluster: cluster, Namespace: namespace, Status: "complete",
		Findings: []domain.Finding{{ID: "f-" + cluster[:4] + namespace, Analyzer: "pod.image-pull", AnalyzerVersion: "1",
			Severity: "warning", Resource: observation.Ref, EvidenceRefs: []string{b.Evidence[0].ID},
			Confidence: "high", Explanation: "image cannot be pulled", NextSteps: []string{"check the registry"}, Completeness: "complete"}},
		Coverage: b.Coverage}
	r.Incidents = incidents.Group(r)
	return b, r
}

func openStore(t *testing.T) *incidentstore.Store {
	t.Helper()
	s, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestOneDatabaseKeepsTwoClustersApart is the case an operator actually
// hits: one --db used for more than one cluster.
func TestOneDatabaseKeepsTwoClustersApart(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, c := range []struct{ cluster, namespace, name string }{
		{clusterA, "shop", "checkout-a"},
		{clusterB, "shop", "checkout-b"},
	} {
		_, r := bundleFor(t, c.cluster, c.namespace, c.name)
		if err := store.Upsert(ctx, c.cluster, c.namespace, r.Incidents, now, true, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ cluster, want string }{{clusterA, "checkout-a"}, {clusterB, "checkout-b"}} {
		rows, err := store.List(ctx, incidentstore.ListFilter{Cluster: c.cluster, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("cluster %s: expected only its own incident, got %d", c.cluster[:4], len(rows))
		}
		if rows[0].ResourceName != c.want || rows[0].Cluster != c.cluster {
			t.Fatalf("cluster %s: got another tenant's row %+v", c.cluster[:4], rows[0])
		}
		raw, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		other := "checkout-b"
		if c.want == "checkout-b" {
			other = "checkout-a"
		}
		if strings.Contains(string(raw), other) {
			t.Fatalf("cluster %s: the other tenant's resource appears in the serialized rows", c.cluster[:4])
		}
	}
}

// TestOneDatabaseKeepsTwoNamespacesApart covers the other boundary: one
// cluster, two namespaces, which is how a shared cluster is divided.
func TestOneDatabaseKeepsTwoNamespacesApart(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, namespace := range []string{"shop", "payments"} {
		_, r := bundleFor(t, clusterA, namespace, "checkout-"+namespace)
		if err := store.Upsert(ctx, clusterA, namespace, r.Incidents, now, true, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, namespace := range []string{"shop", "payments"} {
		rows, err := store.List(ctx, incidentstore.ListFilter{Cluster: clusterA, Namespace: namespace, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Namespace != namespace {
			t.Fatalf("namespace %s: expected only its own incident, got %+v", namespace, rows)
		}
	}
	// Without a namespace filter the same database still holds both: the
	// boundary is what a scoped reader sees, not what is stored.
	all, err := store.List(ctx, incidentstore.ListFilter{Cluster: clusterA, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected both namespaces in an unscoped read, got %d", len(all))
	}
}

// TestABundleCannotCarryAnotherTenantsObject is the collection-side half:
// evidence.Validate is what keeps one snapshot from mixing tenants.
func TestABundleCannotCarryAnotherTenantsObject(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	b, _ := bundleFor(t, clusterA, "shop", "checkout-a")

	foreignCluster := b
	foreignCluster.Evidence = append(append([]domain.Evidence(nil), b.Evidence...),
		evidence.New(domain.Observation{Ref: ref(clusterB, "shop", "checkout-b")}, now))
	if err := evidence.Validate(foreignCluster); err == nil {
		t.Error("a bundle carrying another cluster's object must be refused")
	}

	foreignNamespace := b
	foreignNamespace.Evidence = append(append([]domain.Evidence(nil), b.Evidence...),
		evidence.New(domain.Observation{Ref: ref(clusterA, "payments", "checkout-p")}, now))
	if err := evidence.Validate(foreignNamespace); err == nil {
		t.Error("a bundle scoped to one namespace must not carry another namespace's object")
	}

	// An Event regarding an object in another namespace is the subtler
	// version of the same crossing.
	regarding := ref(clusterA, "payments", "checkout-p")
	crossEvent := b
	crossEvent.Evidence = append(append([]domain.Evidence(nil), b.Evidence...),
		evidence.New(domain.Observation{
			Ref:       domain.ResourceRef{Cluster: clusterA, APIVersion: "v1", Kind: "Event", Namespace: "shop", Name: "e1", UID: "e1"},
			Regarding: &regarding,
		}, now))
	if err := evidence.Validate(crossEvent); err == nil {
		t.Error("an Event regarding another namespace's object must be refused")
	}
}

// TestKnowledgeGraphDoesNotTraverseIntoAnotherTenant checks the path that
// reads relationships back out of the store, where a shared database is
// most likely to leak between tenants.
func TestKnowledgeGraphDoesNotTraverseIntoAnotherTenant(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, c := range []struct{ cluster, namespace, name string }{
		{clusterA, "shop", "checkout-a"},
		{clusterB, "shop", "checkout-b"},
		{clusterA, "payments", "checkout-p"},
	} {
		b, r := bundleFor(t, c.cluster, c.namespace, c.name)
		if err := store.Upsert(ctx, c.cluster, c.namespace, r.Incidents, now, true, ""); err != nil {
			t.Fatal(err)
		}
		node := ref(c.cluster, c.namespace, c.name)
		g := domain.Graph{Nodes: []domain.Node{{ID: node.Key(), Resource: node, Observed: true}}}
		if err := store.SaveKnowledgeGraph(ctx, c.cluster, c.namespace, g, now); err != nil {
			t.Fatalf("saving %s/%s: %v", c.cluster[:4], c.namespace, err)
		}
		_ = b
	}
	for _, c := range []struct{ cluster, namespace, want string }{
		{clusterA, "shop", "checkout-a"},
		{clusterB, "shop", "checkout-b"},
		{clusterA, "payments", "checkout-p"},
	} {
		g, err := store.KnowledgeSubgraph(ctx, c.cluster, c.namespace,
			[]string{ref(c.cluster, c.namespace, c.want).Key()}, 2, now.Add(-time.Hour), 64)
		if err != nil {
			t.Fatal(err)
		}
		if len(g.Nodes) == 0 {
			t.Fatalf("%s/%s: the subgraph came back empty, so the isolation check would pass vacuously", c.cluster[:4], c.namespace)
		}
		// Node IDs are hashes, so the scope is read from the resource each
		// node carries, which is what a caller would act on.
		for _, n := range g.Nodes {
			if n.Resource.Cluster != c.cluster {
				t.Errorf("%s/%s: the query reached a node of cluster %s", c.cluster[:4], c.namespace, n.Resource.Cluster)
			}
			if n.Resource.Namespace != c.namespace {
				t.Errorf("%s/%s: the query reached namespace %s, outside its scope", c.cluster[:4], c.namespace, n.Resource.Namespace)
			}
			if n.Resource.Name != c.want {
				t.Errorf("%s/%s: expected only %s, got %s", c.cluster[:4], c.namespace, c.want, n.Resource.Name)
			}
		}
	}
}
