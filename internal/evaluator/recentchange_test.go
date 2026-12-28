package evaluator

import (
	"strings"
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

// TestNewWorkloadIsNotARecentChange: a Deployment created minutes before
// its Pods fail has no earlier state to change from; its own creation,
// first ReplicaSet and scaling are not suspects. A routine rescale that
// keeps repeating is not either.
func TestNewWorkloadIsNotARecentChange(t *testing.T) {
	b, r, ids := rolloutCase("2026-12-07T11:50:00Z")
	for i := range b.Evidence {
		if b.Evidence[i].Observation.Ref.Kind == "Deployment" {
			b.Evidence[i].Observation.CreatedAt = "2026-12-07T11:49:00Z"
			b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
			ids["web"] = b.Evidence[i].ID
		}
	}
	r.Topology = graph.Build(b)
	hyps, _ := Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web"], ids["web-7d9"], ids["scaled"]}}})
	if h := recentChange(hyps); h != nil {
		t.Fatalf("a new workload's own creation must not be a recent-change hypothesis, got %+v", h)
	}

	b, r, _ = rolloutCase("2026-11-30T00:00:00Z")
	dep := b.Evidence[0].Observation.Ref
	now := b.CollectedAt
	hpaRef := domain.ResourceRef{Cluster: "c", APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "demo", Name: "web", UID: "uid-hpa"}
	hpa := evidence.New(domain.Observation{Ref: hpaRef, HPATargetRef: &domain.ResourceRef{Cluster: "c", APIVersion: dep.APIVersion, Kind: dep.Kind, Namespace: dep.Namespace, Name: dep.Name}}, now)
	rescale := evidence.New(domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "rescale", UID: "uid-rescale"}, Regarding: &hpaRef, EventReason: "SuccessfulRescale", EventCount: 40, EventTime: "2026-12-07T11:54:00Z"}, now)
	b.Evidence = append(b.Evidence, hpa, rescale)
	r.Topology = graph.Build(b)
	hyps, _ = Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{rescale.ID}}})
	if h := recentChange(hyps); h != nil {
		t.Fatalf("a rescale repeated 40 times is routine, got %+v", h)
	}
}

// TestWorkloadReadsPodEventsAndUnreadyNode: a Deployment's unavailability
// is supported by its Pods' FailedScheduling events, and a Pod on a
// not-Ready Node adds a confirmed node-not-ready hypothesis.
func TestWorkloadReadsPodEventsAndUnreadyNode(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ref := func(kind, apiVersion, name string) domain.ResourceRef {
		return domain.ResourceRef{Cluster: "c", APIVersion: apiVersion, Kind: kind, Namespace: "demo", Name: name, UID: "uid-" + name}
	}
	dep, rs, pod := ref("Deployment", "apps/v1", "web"), ref("ReplicaSet", "apps/v1", "web-1"), ref("Pod", "v1", "web-1-a")
	node := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "worker-2", UID: "uid-node"}
	obs := []domain.Observation{
		{Ref: dep, CreatedAt: "2026-11-01T00:00:00Z"},
		{Ref: rs, Owners: []domain.ResourceRef{dep}, CreatedAt: "2026-11-01T00:00:00Z"},
		{Ref: pod, Owners: []domain.ResourceRef{rs}, Node: "worker-2"},
		{Ref: node, Conditions: []domain.Condition{{Type: "Ready", Status: "Unknown"}}},
		{Ref: ref("Event", "v1", "sched"), Regarding: &pod, EventReason: "FailedScheduling", EventCategory: "pod-anti-affinity", EventTime: "2026-12-07T11:58:00Z"},
	}
	b := domain.Bundle{CollectedAt: now}
	var all []string
	for _, o := range obs {
		e := evidence.New(o, now)
		all = append(all, e.ID)
		b.Evidence = append(b.Evidence, e)
	}
	r := domain.Report{Topology: graph.Build(b), Findings: []domain.Finding{{ID: "f", Analyzer: "workload.unavailable", Severity: "warning", Resource: dep}}}
	hyps, _ := Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: all}})
	states := map[string]string{}
	for _, h := range hyps {
		states[h.Category] = h.State
	}
	if states["pod-anti-affinity"] != "supporting-event-observed" {
		t.Fatalf("the Pod's FailedScheduling event must support the Deployment's hypothesis, got %v", states)
	}
	if states[CategoryNodeNotReady] != "independently-confirmed" {
		t.Fatalf("a Pod on a not-Ready Node must confirm node-not-ready, got %v", states)
	}
}

// TestChangeAfterTheFailureRefutesTheHypothesis: a change that landed after
// the failure was already observed cannot explain it. The hypothesis is
// reported as contradicted rather than dropped, so an operator about to
// blame that deploy sees why it is not the cause.
func TestChangeAfterTheFailureRefutesTheHypothesis(t *testing.T) {
	// Without Events reaching back over the window before the failure, a
	// change that preceded it may have expired: no refutation, and the
	// later change is still listed under afterFailure.
	b, r, ids := rolloutCase("2026-12-07T11:58:00Z")
	hyps, _ := Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9"], ids["scaled"]}}})
	if h := recentChange(hyps); h != nil && h.State == "contradicted" {
		t.Fatalf("a refutation came from missing evidence: the Events before the failure expired, got %+v", h)
	}
	// A long-repeating Event keeps a first occurrence far in the past; it
	// must not count as coverage of the hours whose other Events expired.
	repeating := domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "old-backoff", UID: "uid-old-backoff"},
		EventReason: "Pulled", EventFirstTime: "2026-12-07T08:00:00Z", EventTime: "2026-12-07T11:59:00Z"}
	b.Evidence = append(b.Evidence, evidence.New(repeating, b.CollectedAt))
	r.Topology = graph.Build(b)
	hyps, _ = Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9"], ids["scaled"]}}})
	if h := recentChange(hyps); h != nil && h.State == "contradicted" {
		t.Fatalf("a repeating Event's first occurrence was taken as Event coverage, got %+v", h)
	}
	// With an Event last seen before the window, the evidence covers it,
	// and a change that landed only after the failure refutes it.
	covering := domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "pulled", UID: "uid-pulled"},
		EventReason: "Pulled", EventTime: "2026-12-07T11:10:00Z"}
	b.Evidence = append(b.Evidence, evidence.New(covering, b.CollectedAt))
	r.Topology = graph.Build(b)
	hyps, _ = Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9"], ids["scaled"]}}})
	h := recentChange(hyps)
	if h == nil {
		t.Fatal("expected a contradicted recent-change hypothesis, got none")
	}
	if h.State != "contradicted" {
		t.Fatalf("expected state contradicted, got %q (%s)", h.State, h.Explanation)
	}
	if len(h.ContradictingEvidenceRefs) == 0 {
		t.Fatal("a refutation must name the observation that decided it")
	}
	if !strings.Contains(h.Explanation, "2026-12-07T11:55:00Z") {
		t.Fatalf("the explanation must name the first failure signal it compared against, got %q", h.Explanation)
	}
	if ranked := recentChange(Rank(hyps)); ranked.Confidence != 0 {
		t.Fatalf("a contradicted hypothesis must rank at zero confidence, got %v", ranked.Confidence)
	}
	// The other side: the same change before the failure still supports it.
	b, r, ids = rolloutCase("2026-12-07T11:50:00Z")
	hyps, _ = Evaluate(b, r, []domain.InvestigationStep{{EvidenceRefs: []string{ids["web-7d9"], ids["scaled"]}}})
	if h := recentChange(hyps); h == nil || h.State != "supporting-event-observed" {
		t.Fatalf("a change before the failure must still support the hypothesis, got %+v", h)
	}
}
