package incidents

import (
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"reflect"
	"testing"
	"time"
)

func fixture() domain.Report {
	owner := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "a", Name: "app", UID: "owner"}
	pod := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "a", Name: "app-123", UID: "pod"}
	return domain.Report{Status: "partial", Topology: domain.Graph{Nodes: []domain.Node{{ID: owner.Key(), Resource: owner}, {ID: pod.Key(), Resource: pod}}, Edges: []domain.Edge{{From: owner.Key(), To: pod.Key(), Relation: "owns"}}}, Findings: []domain.Finding{{ID: "f1", Resource: pod, Analyzer: "crash", Severity: "warning", EvidenceRefs: []string{"e1"}}, {ID: "f2", Resource: owner, Analyzer: "unavailable", Severity: "critical", EvidenceRefs: []string{"e2", "e1"}}}}
}
func TestGrouping(t *testing.T) {
	r := fixture()
	got := Group(r)
	if len(got) != 1 || len(got[0].EvidenceRefs) != 2 || len(got[0].FindingRefs) != 2 || got[0].Severity != "critical" || got[0].Status != "partial" {
		t.Fatalf("%+v", got)
	}
	r.Findings[0], r.Findings[1] = r.Findings[1], r.Findings[0]
	if !reflect.DeepEqual(got, Group(r)) {
		t.Fatal("order dependent")
	}
}
func TestRecreatedPodStableRootNotRecreatedOwner(t *testing.T) {
	r := fixture()
	before := Group(r)[0].ID
	pod := r.Topology.Nodes[1].Resource
	pod.Name = "app-new"
	pod.UID = "new"
	r.Topology.Nodes[1] = domain.Node{ID: pod.Key(), Resource: pod}
	r.Topology.Edges[0].To = pod.Key()
	r.Findings[0].Resource = pod
	if Group(r)[0].ID != before {
		t.Fatal("pod recreation changed identity")
	}
	owner := r.Topology.Nodes[0].Resource
	owner.UID = "new-owner"
	r.Topology.Nodes[0] = domain.Node{ID: owner.Key(), Resource: owner}
	r.Topology.Edges[0].From = owner.Key()
	r.Findings[1].Resource = owner
	if Group(r)[0].ID == before {
		t.Fatal("owner recreation reused identity")
	}
}
func TestUnsafeOwnershipNotMerged(t *testing.T) {
	for _, kind := range []string{"namespace", "cluster", "missing-uid", "selector", "cycle", "ambiguous", "missing-parent"} {
		t.Run(kind, func(t *testing.T) {
			r := fixture()
			owner := r.Topology.Nodes[0].Resource
			switch kind {
			case "namespace":
				owner.Namespace = "other"
			case "cluster":
				owner.Cluster = "other"
			case "missing-uid":
				owner.UID = ""
			case "selector":
				r.Topology.Edges[0].Relation = "selects"
			case "cycle":
				r.Topology.Edges = append(r.Topology.Edges, domain.Edge{From: r.Topology.Nodes[1].ID, To: owner.Key(), Relation: "owns"})
			case "ambiguous":
				other := owner
				other.UID = "other"
				r.Topology.Nodes = append(r.Topology.Nodes, domain.Node{ID: other.Key(), Resource: other})
				r.Topology.Edges = append(r.Topology.Edges, domain.Edge{From: other.Key(), To: r.Topology.Nodes[1].ID, Relation: "owns"})
			case "missing-parent":
				r.Topology.Edges[0].From = "missing"
			}
			if kind == "namespace" || kind == "cluster" || kind == "missing-uid" {
				r.Topology.Nodes[0] = domain.Node{ID: owner.Key(), Resource: owner}
				r.Topology.Edges[0].From = owner.Key()
				r.Findings[1].Resource = owner
			}
			if len(Group(r)) != 2 {
				t.Fatal("unsafe merge")
			}
		})
	}
}
func TestEmpty(t *testing.T) {
	if got := Group(domain.Report{}); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
}

// TestTrivyAndGatekeeperFindingsOnSameResourceCorrelateIntoOneIncident
// confirms Group needs zero Gatekeeper-specific logic to correlate a
// gatekeeper.violation finding against an image.vulnerable finding: both
// are just ordinary Findings whose own Resource is the same Pod, so the
// generic owner-resolution grouping already merges them into one Incident.
func TestTrivyAndGatekeeperFindingsOnSameResourceCorrelateIntoOneIncident(t *testing.T) {
	r := fixture()
	pod := r.Topology.Nodes[1].Resource
	r.Findings = []domain.Finding{
		{ID: "trivy-f", Resource: pod, Analyzer: "image.vulnerable", Severity: "critical", EvidenceRefs: []string{"trivy-e"}},
		{ID: "gatekeeper-f", Resource: pod, Analyzer: "gatekeeper.violation", Severity: "warning", EvidenceRefs: []string{"gatekeeper-e"}},
	}
	got := Group(r)
	if len(got) != 1 {
		t.Fatalf("expected 1 incident correlating both findings on the shared Pod, got %d: %+v", len(got), got)
	}
	if len(got[0].FindingRefs) != 2 {
		t.Fatalf("expected both findings in the one incident, got %+v", got[0].FindingRefs)
	}
	if got[0].Severity != "critical" {
		t.Fatalf("expected the incident's severity to be the max of its findings, got %q", got[0].Severity)
	}
}

func TestEventCorrelationAndTimeline(t *testing.T) {
	r := fixture()
	pod := r.Topology.Nodes[1].Resource
	event := pod
	event.Kind = "Event"
	event.Name = "warning"
	event.UID = "event"
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	r.Evidence = []domain.Evidence{{ID: "e1", ObservedAt: now, Observation: domain.Observation{Ref: pod}}, {ID: "e2", ObservedAt: now.Add(-time.Second), Observation: domain.Observation{Ref: event, Regarding: &pod, EventTime: "2026-12-07T08:00:00-03:00"}}}
	r.Findings = append(r.Findings, domain.Finding{ID: "f3", Resource: event, Analyzer: "event.warning", EvidenceRefs: []string{"e2"}})
	got := Group(r)
	if len(got) != 1 || len(got[0].FindingRefs) != 3 || len(got[0].Timeline) != 2 {
		t.Fatal(got)
	}
	if got[0].Timeline[0].EvidenceID != "e2" || got[0].Timeline[0].EventTime != "2026-12-07T11:00:00Z" {
		t.Fatal(got)
	}
	foreign := pod
	foreign.Namespace = "foreign"
	r.Evidence[1].Observation.Regarding = &foreign
	if len(Group(r)) != 2 {
		t.Fatal("cross namespace event merged")
	}
}
