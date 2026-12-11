package guardian

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func deploymentEvidence(cluster, namespace, name, uid string, desired int64) domain.Evidence {
	ref := domain.ResourceRef{Cluster: cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: namespace, Name: name, UID: uid, ResourceVersion: "1"}
	obs := domain.Observation{Ref: ref, Desired: desired}
	return domain.Evidence{SchemaVersion: domain.Version, ID: domain.Hash(obs), Source: "kubernetes-api", Collector: "test", ObservedAt: time.Now().UTC(), IngestedAt: time.Now().UTC(), Observation: obs}
}

func podEvidence(cluster, namespace, name, uid string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: cluster, APIVersion: "v1", Kind: "Pod", Namespace: namespace, Name: name, UID: uid, ResourceVersion: "1"}
	obs := domain.Observation{Ref: ref}
	return domain.Evidence{SchemaVersion: domain.Version, ID: domain.Hash(obs), Source: "kubernetes-api", Collector: "test", ObservedAt: time.Now().UTC(), IngestedAt: time.Now().UTC(), Observation: obs}
}

func riskyPodEvidence(cluster, namespace, name, uid string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: cluster, APIVersion: "v1", Kind: "Pod", Namespace: namespace, Name: name, UID: uid, ResourceVersion: "1"}
	obs := domain.Observation{Ref: ref, RiskySecurityContext: true}
	return domain.Evidence{SchemaVersion: domain.Version, ID: domain.Hash(obs), Source: "kubernetes-api", Collector: "test", ObservedAt: time.Now().UTC(), IngestedAt: time.Now().UTC(), Observation: obs}
}

func riskyDeploymentEvidence(cluster, namespace, name, uid string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: namespace, Name: name, UID: uid, ResourceVersion: "1"}
	obs := domain.Observation{Ref: ref, Desired: 1, RiskySecurityContext: true}
	return domain.Evidence{SchemaVersion: domain.Version, ID: domain.Hash(obs), Source: "kubernetes-api", Collector: "test", ObservedAt: time.Now().UTC(), IngestedAt: time.Now().UTC(), Observation: obs}
}

func bundle(cluster, namespace string, at time.Time, evidence ...domain.Evidence) domain.Bundle {
	return domain.Bundle{SchemaVersion: domain.Version, Cluster: cluster, ClusterIdentity: cluster, Namespace: namespace, CollectedAt: at, Evidence: evidence}
}

func TestDetectRejectsMismatchedScope(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now)
	after := bundle("c2", "ns", now.Add(time.Second))
	if _, err := Detect(before, after); err == nil {
		t.Fatal("expected an error for mismatched cluster identity")
	}
	after2 := bundle("c1", "other-ns", now.Add(time.Second))
	if _, err := Detect(before, after2); err == nil {
		t.Fatal("expected an error for mismatched namespace")
	}
}

func TestDetectRejectsOutOfOrderSnapshots(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now)
	after := bundle("c1", "ns", now.Add(-time.Second))
	if _, err := Detect(before, after); err == nil {
		t.Fatal("expected an error when 'after' predates 'before'")
	}
}

func TestDetectFlagsScaleToZero(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, deploymentEvidence("c1", "ns", "checkout", "uid-1", 2))
	after := bundle("c1", "ns", now.Add(time.Minute), deploymentEvidence("c1", "ns", "checkout", "uid-1", 0))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 {
		t.Fatalf("expected exactly 1 signal, got %d: %+v", len(signals), signals)
	}
	s := signals[0]
	if s.Category != "scale-to-zero" || s.Status != "detected" {
		t.Fatalf("unexpected signal: %+v", s)
	}
	if s.Resource == nil || s.Resource.Name != "checkout" {
		t.Fatalf("expected the resource to be set to the scaled workload: %+v", s.Resource)
	}
	if len(s.EvidenceRefs) != 2 {
		t.Fatalf("expected before/after evidence refs, got %v", s.EvidenceRefs)
	}
}

func TestDetectIgnoresScaleToNonzero(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, deploymentEvidence("c1", "ns", "checkout", "uid-1", 2))
	after := bundle("c1", "ns", now.Add(time.Minute), deploymentEvidence("c1", "ns", "checkout", "uid-1", 1))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 0 {
		t.Fatalf("scaling down to a nonzero value must not be flagged: %+v", signals)
	}
}

func TestDetectIgnoresAlreadyZero(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, deploymentEvidence("c1", "ns", "checkout", "uid-1", 0))
	after := bundle("c1", "ns", now.Add(time.Minute), deploymentEvidence("c1", "ns", "checkout", "uid-1", 0))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 0 {
		t.Fatalf("a workload already at zero replicas must not be flagged again: %+v", signals)
	}
}

func TestDetectFlagsMassDisappearance(t *testing.T) {
	now := time.Now().UTC()
	var beforeEvidence []domain.Evidence
	for i := 0; i < 6; i++ {
		beforeEvidence = append(beforeEvidence, podEvidence("c1", "ns", "pod-"+string(rune('a'+i)), "uid-"+string(rune('a'+i))))
	}
	before := bundle("c1", "ns", now, beforeEvidence...)
	after := bundle("c1", "ns", now.Add(time.Minute)) // everything gone
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range signals {
		if s.Category == "mass-resource-disappearance" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a mass-resource-disappearance signal, got %+v", signals)
	}
}

func TestDetectDoesNotFlagSmallChurn(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, podEvidence("c1", "ns", "pod-a", "uid-a"), podEvidence("c1", "ns", "pod-b", "uid-b"))
	after := bundle("c1", "ns", now.Add(time.Minute), podEvidence("c1", "ns", "pod-a", "uid-a"))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signals {
		if s.Category == "mass-resource-disappearance" {
			t.Fatalf("one pod disappearing out of two should not trigger mass-resource-disappearance: %+v", signals)
		}
	}
}

func TestDetectFlagsPrivilegedPodAppeared(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, podEvidence("c1", "ns", "existing", "uid-a"))
	after := bundle("c1", "ns", now.Add(time.Minute), podEvidence("c1", "ns", "existing", "uid-a"), riskyPodEvidence("c1", "ns", "new-privileged", "uid-b"))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 || signals[0].Category != "privileged-pod-appeared" {
		t.Fatalf("expected exactly 1 privileged-pod-appeared signal, got %+v", signals)
	}
	if signals[0].Resource == nil || signals[0].Resource.Name != "new-privileged" {
		t.Fatalf("expected the signal to reference the new Pod, got %+v", signals[0].Resource)
	}
}

// TestDetectFlagsWorkloadTemplateSecurityEscalation reproduces a real
// gap: a Deployment/StatefulSet/DaemonSet's OWN pod template going from
// safe to risky was invisible to Detect entirely, since
// privileged-pod-appeared only ever fires for a genuinely NEW Pod (new
// UID) -- so editing an existing Deployment's template to add
// hostNetwork/privileged/a dangerous capability went undetected until
// (if ever) a new Pod actually rolled out from it.
func TestDetectFlagsWorkloadTemplateSecurityEscalation(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, deploymentEvidence("c1", "ns", "app", "uid-a", 1))
	after := bundle("c1", "ns", now.Add(time.Minute), riskyDeploymentEvidence("c1", "ns", "app", "uid-a"))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 || signals[0].Category != "workload-template-security-escalated" {
		t.Fatalf("expected exactly 1 workload-template-security-escalated signal, got %+v", signals)
	}
	if signals[0].Resource == nil || signals[0].Resource.Name != "app" {
		t.Fatalf("expected the signal to reference the Deployment itself, got %+v", signals[0].Resource)
	}
}

func TestDetectDoesNotFlagPreexistingRiskyWorkloadTemplate(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, riskyDeploymentEvidence("c1", "ns", "app", "uid-a"))
	after := bundle("c1", "ns", now.Add(time.Minute), riskyDeploymentEvidence("c1", "ns", "app", "uid-a"))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signals {
		if s.Category == "workload-template-security-escalated" {
			t.Fatalf("a Deployment already risky in both snapshots should not re-trigger every sample: %+v", signals)
		}
	}
}

func TestDetectDoesNotFlagAWorkloadWithNoTemplateChange(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, deploymentEvidence("c1", "ns", "app", "uid-a", 1))
	after := bundle("c1", "ns", now.Add(time.Minute), deploymentEvidence("c1", "ns", "app", "uid-a", 1))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signals {
		if s.Category == "workload-template-security-escalated" {
			t.Fatalf("an ordinary, unchanged Deployment should never trigger this signal: %+v", signals)
		}
	}
}

func TestDetectDoesNotFlagPreexistingPrivilegedPod(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, riskyPodEvidence("c1", "ns", "already-known", "uid-a"))
	after := bundle("c1", "ns", now.Add(time.Minute), riskyPodEvidence("c1", "ns", "already-known", "uid-a"))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signals {
		if s.Category == "privileged-pod-appeared" {
			t.Fatalf("a Pod observed as privileged in both snapshots should not re-trigger every sample: %+v", signals)
		}
	}
}

func TestDetectNoSignalsOnStableSnapshots(t *testing.T) {
	now := time.Now().UTC()
	before := bundle("c1", "ns", now, deploymentEvidence("c1", "ns", "checkout", "uid-1", 2))
	after := bundle("c1", "ns", now.Add(time.Minute), deploymentEvidence("c1", "ns", "checkout", "uid-1", 2))
	signals, err := Detect(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 0 {
		t.Fatalf("expected no signals for an unchanged snapshot, got %+v", signals)
	}
}
