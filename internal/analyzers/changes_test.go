package analyzers

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const recentChangesBundle = "../../testdata/bundle-recent-changes.json"

// recentChangesFixture normalizes testdata/scenarios-recent-changes.json: a
// Deployment whose revision 7 (new image) was rolled out 20 seconds before
// its new Pod became not ready and started crash-looping.
func recentChangesFixture(t *testing.T) domain.Bundle {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/scenarios-recent-changes.json")
	if err != nil {
		t.Fatal(err)
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(raw, &raws); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now}
	for _, r := range raws {
		u := unstructuredFromJSON(t, r)
		b.Evidence = append(b.Evidence, evidence.New(collector.Normalize(u, b.Cluster), now))
	}
	for _, r := range collector.Resources {
		b.Coverage = append(b.Coverage, domain.Coverage{Resource: r.String(), Namespace: "demo", Status: "complete", Pages: 1})
	}
	return b
}

func TestChangePrecededFailureScenario(t *testing.T) {
	b := recentChangesFixture(t)
	raw, _ := json.Marshal(b)
	for _, leak := range []string{"do-not-export", "registry.example.invalid", "Scaled up", "Back-off"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("sensitive or free text leaked: %q", leak)
		}
	}
	r := Analyze(b)
	var found []domain.Finding
	for _, f := range r.Findings {
		if f.Analyzer == "change.preceded-failure" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected one change.preceded-failure finding, got %+v", found)
	}
	f := found[0]
	if f.Severity != "info" || f.Resource.Kind != "Deployment" || f.Resource.Name != "checkout" || f.Confidence != "high" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	for _, want := range []string{"first failure signal at 2026-12-07T11:42:20Z: 3 within 30m0s, the closest 20s before (ReplicaSet checkout-7d9: new ReplicaSet (revision 7); image changed for container app)", "not causal proof"} {
		if !strings.Contains(f.Explanation, want) {
			t.Errorf("explanation lacks %q: %s", want, f.Explanation)
		}
	}
	if len(f.NextSteps) != 1 || !strings.Contains(f.NextSteps[0], "kubectl rollout history deployment/checkout -n demo") || !strings.Contains(f.NextSteps[0], "only after confirming") {
		t.Fatalf("unexpected next steps: %v", f.NextSteps)
	}
	seen := map[string]bool{}
	for _, id := range f.EvidenceRefs {
		if seen[id] {
			t.Fatalf("duplicate evidence ref %s", id)
		}
		seen[id] = true
	}
	if *update {
		out, _ := json.MarshalIndent(b, "", "  ")
		if err := os.WriteFile(recentChangesBundle, append(out, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := evidence.Load(recentChangesBundle)
	if err != nil {
		t.Fatal(err)
	}
	if !sameReport(r, Analyze(stored)) {
		t.Fatal("recent-changes bundle differs; review and use -update")
	}
}

func TestChangeOutsideWindowAddsNoFinding(t *testing.T) {
	b := recentChangesFixture(t)
	for i, e := range b.Evidence {
		o := e.Observation
		switch {
		case o.Ref.Kind == "ReplicaSet" && o.Ref.Name == "checkout-7d9":
			o.CreatedAt = "2026-12-07T10:00:00Z"
		case o.Ref.Kind == "Event" && (o.EventReason == "ScalingReplicaSet" || o.EventReason == "SuccessfulRescale"):
			o.EventTime = "2026-12-07T10:00:00Z"
		default:
			continue
		}
		b.Evidence[i] = evidence.New(o, e.ObservedAt)
	}
	for _, f := range Analyze(b).Findings {
		if f.Analyzer == "change.preceded-failure" {
			t.Fatalf("a change outside the window must not be reported: %+v", f)
		}
	}
}

func unstructuredFromJSON(t *testing.T, raw json.RawMessage) unstructured.Unstructured {
	t.Helper()
	u := unstructured.Unstructured{}
	if err := u.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	return u
}

// TestNodeCordonLowersDisruptionSensitiveConfidence: a cordon of the Pods'
// Node before the failure is context. workload.unavailable drops to medium
// confidence and says so; pod.crash-loop is not disruption-sensitive.
func TestNodeCordonLowersDisruptionSensitiveConfidence(t *testing.T) {
	b := recentChangesFixture(t)
	node := domain.ResourceRef{Cluster: b.Cluster, APIVersion: "v1", Kind: "Node", Name: "node-a", UID: "node-a-uid"}
	b.Evidence = append(b.Evidence,
		evidence.New(domain.Observation{Ref: node, NodeUnschedulable: true, CreatedAt: "2026-11-20T00:00:00Z"}, b.CollectedAt),
		evidence.New(domain.Observation{Ref: domain.ResourceRef{Cluster: b.Cluster, APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "node-a.cordon", UID: "cordon-uid"}, Regarding: &node, EventReason: "NodeNotSchedulable", EventTime: "2026-12-07T11:41:00Z", EventCategory: "unclassified"}, b.CollectedAt),
	)
	got := map[string]domain.Finding{}
	for _, f := range Analyze(b).Findings {
		got[f.Analyzer] = f
	}
	if f := got["workload.unavailable"]; f.Confidence != "medium" || !strings.Contains(f.Explanation, "may be transient rescheduling") {
		t.Fatalf("workload.unavailable must be lowered after a cordon: %+v", f)
	}
	if f := got["pod.crash-loop"]; f.Confidence != "high" {
		t.Fatalf("pod.crash-loop is not disruption-sensitive: %+v", f)
	}
	if f := got["change.preceded-failure"]; !strings.Contains(f.Explanation, "4 within 30m0s") {
		t.Fatalf("the cordon must be counted as a change: %+v", f)
	}
}

// TestNewWorkloadOwnCreationIsNotAPrecedingChange: a Deployment created
// within the window failed from the start; its own creation, first
// ReplicaSet and scaling are not reported as changes that preceded it.
func TestNewWorkloadOwnCreationIsNotAPrecedingChange(t *testing.T) {
	b := recentChangesFixture(t)
	for i, e := range b.Evidence {
		o := e.Observation
		if o.Ref.Kind == "Deployment" && o.Ref.Name == "checkout" {
			o.CreatedAt = "2026-12-07T11:41:30Z"
			b.Evidence[i] = evidence.New(o, e.ObservedAt)
		}
	}
	for _, f := range Analyze(b).Findings {
		if f.Analyzer != "change.preceded-failure" {
			continue
		}
		for _, own := range []string{"ReplicaSet checkout", "Deployment checkout", "(created)"} {
			if strings.Contains(f.Explanation, own) {
				t.Fatalf("a new workload's own creation was reported as a change: %s", f.Explanation)
			}
		}
	}
}
