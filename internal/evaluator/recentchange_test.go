package evaluator

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
)

// rolloutCase is a Deployment whose new ReplicaSet was created rsAt, and
// whose crash-looping Pod became not ready at 11:55, with a
// ScalingReplicaSet event at rsAt.
func rolloutCase(rsAt string) (domain.Bundle, domain.Report, map[string]string) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ref := func(kind, apiVersion, name string) domain.ResourceRef {
		return domain.ResourceRef{Cluster: "c", APIVersion: apiVersion, Kind: kind, Namespace: "demo", Name: name, UID: "uid-" + name}
	}
	dep, rs, pod := ref("Deployment", "apps/v1", "web"), ref("ReplicaSet", "apps/v1", "web-7d9"), ref("Pod", "v1", "web-7d9-a")
	obs := []domain.Observation{
		{Ref: dep, CreatedAt: "2026-11-01T00:00:00Z"},
		{Ref: rs, Owners: []domain.ResourceRef{dep}, CreatedAt: rsAt, Revision: "3"},
		{Ref: pod, Owners: []domain.ResourceRef{rs}, Conditions: []domain.Condition{{Type: "Ready", Status: "False", LastTransitionTime: "2026-12-07T11:55:00Z"}}},
		{Ref: ref("Event", "v1", "scaled"), Regarding: &dep, EventReason: "ScalingReplicaSet", EventTime: rsAt},
	}
	b := domain.Bundle{CollectedAt: now}
	ids := map[string]string{}
	for _, o := range obs {
		e := evidence.New(o, now)
		ids[o.Ref.Name] = e.ID
		b.Evidence = append(b.Evidence, e)
	}
	r := domain.Report{Topology: graph.Build(b), Findings: []domain.Finding{{ID: "f", Analyzer: "pod.crash-loop", Severity: "warning", Resource: pod}}}
	return b, r, ids
}

func recentChange(hyps []domain.Hypothesis) *domain.Hypothesis {
	for i := range hyps {
		if hyps[i].Category == CategoryRecentChange {
			return &hyps[i]
		}
	}
	return nil
}

func TestRecentChangeHypothesis(t *testing.T) {
	b, r, ids := rolloutCase("2026-12-07T11:50:00Z")
	visitedAll := []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9"], ids["scaled"]}}}
	hyps, _ := Evaluate(b, r, visitedAll)
	h := recentChange(hyps)
	if h == nil || h.Resource.Kind != "Deployment" || h.State != "supporting-event-observed" || len(h.EvidenceRefs) != 2 {
		t.Fatalf("expected a supported recent-change hypothesis on the Deployment, got %+v", h)
	}
	ranked := Rank(hyps)
	if h := recentChange(ranked); h.Confidence != recentChangeMaxConfidence || h.Role != RoleCorrelation {
		t.Fatalf("recent-change confidence must be capped below probable cause, got %v %s", h.Confidence, h.Role)
	}
	// Change evidence the planner did not visit does not support it.
	hyps, _ = Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9-a"]}}})
	if h := recentChange(hyps); h == nil || h.State != "insufficient-evidence" || len(h.EvidenceRefs) != 0 {
		t.Fatalf("unvisited change evidence must not support the hypothesis, got %+v", h)
	}
	// A change outside the window adds no hypothesis.
	b, r, ids = rolloutCase("2026-12-07T10:00:00Z")
	hyps, _ = Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9"], ids["scaled"]}}})
	if h := recentChange(hyps); h != nil {
		t.Fatalf("expected no recent-change hypothesis, got %+v", h)
	}
}
