package operator

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// reconcileRemediationPlan runs one Reconcile of rp against a single default
// cluster for policy and returns the stored status and how often Collect ran.
func reconcileRemediationPlan(t *testing.T, rp *engine.RemediationPlan, policy remediation.Policy, key remediation.SigningKey, state *remediation.State, bundle domain.Bundle) (engine.RemediationPlanStatus, int) {
	t.Helper()
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()
	collectCalls := 0
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			ExecutorFile: filepath.Join(t.TempDir(), "no-such-executor.yaml"),
			VerifierFile: filepath.Join(t.TempDir(), "no-such-verifier.yaml"),
			KubeContext:  "kind-lab",
			Collect: func(context.Context) (domain.Bundle, error) {
				collectCalls++
				return bundle, nil
			},
		}},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: rp.Namespace, Name: rp.Name}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.RemediationPlan
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	return got.Status, collectCalls
}

// TestRemediationPlanRefusesAnotherTargetNamespace reproduces the original
// proof: a plan in "demo" naming spec.target.namespace kube-system used to
// draft Deployment/demo/api. It must now be refused before anything is
// collected or drafted.
func TestRemediationPlanRefusesAnotherTargetNamespace(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "restart")
	rp.Spec.Target.Namespace = "kube-system"
	status, collectCalls := reconcileRemediationPlan(t, rp, policy, key, state, remediationPlanBundle(policy))
	if status.Phase != engine.RemediationPhaseRejected || status.Digest != "" || status.ExecutedAt != nil ||
		!strings.HasPrefix(status.Message, ReasonTargetNamespaceMismatch+":") {
		t.Fatalf("expected a Rejected %s status with no drafted plan, got %+v", ReasonTargetNamespaceMismatch, status)
	}
	if collectCalls != 0 {
		t.Fatalf("expected no collection for a refused plan, got %d", collectCalls)
	}
}

// TestRemediationPlanRefusesPolicyForAnotherNamespace: a plan created in
// another namespace must not drive the policy's namespace, even with an
// empty spec.target.namespace.
func TestRemediationPlanRefusesPolicyForAnotherNamespace(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	for _, targetNamespace := range []string{"", policy.Namespace} {
		rp := newRemediationPlan(policy, "restart")
		rp.Namespace = "tenant-a"
		rp.Spec.Target.Namespace = targetNamespace
		status, collectCalls := reconcileRemediationPlan(t, rp, policy, key, state, remediationPlanBundle(policy))
		if status.Phase != engine.RemediationPhaseRejected || status.Digest != "" || status.ExecutedAt != nil || collectCalls != 0 {
			t.Fatalf("target namespace %q: expected a Rejected status without collecting or drafting, got %+v (collect=%d)", targetNamespace, status, collectCalls)
		}
		want := ReasonPolicyNamespaceMismatch
		if targetNamespace != "" {
			want = ReasonTargetNamespaceMismatch
		}
		if !strings.HasPrefix(status.Message, want+":") {
			t.Fatalf("target namespace %q: expected reason %s, got %q", targetNamespace, want, status.Message)
		}
	}
}

// TestRemediationPlanRefusesASnapshotOfAnotherNamespace: even when the policy
// matches, a snapshot collected for another namespace is never drafted from.
func TestRemediationPlanRefusesASnapshotOfAnotherNamespace(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "restart")
	other := policy
	other.Namespace = "kube-system"
	status, collectCalls := reconcileRemediationPlan(t, rp, policy, key, state, remediationPlanBundle(other))
	if status.Phase != engine.RemediationPhaseRejected || status.Digest != "" || collectCalls != 1 ||
		!strings.HasPrefix(status.Message, ReasonPolicyNamespaceMismatch+":") {
		t.Fatalf("expected a Rejected status without a draft, got %+v", status)
	}
}

// TestRemediationPlanSameNamespaceStillDrafts: an empty or matching
// spec.target.namespace keeps the normal path (draft, digest, then the
// connect failure caused by the missing executor credentials).
func TestRemediationPlanSameNamespaceStillDrafts(t *testing.T) {
	for _, targetNamespace := range []string{"", "demo"} {
		policy, key, state := remediationAuthority(t)
		rp := newRemediationPlan(policy, "restart")
		rp.Spec.Target.Namespace = targetNamespace
		status, collectCalls := reconcileRemediationPlan(t, rp, policy, key, state, remediationPlanBundle(policy))
		if status.Phase != engine.RemediationPhaseFailed || status.Digest == "" || collectCalls != 1 || !strings.Contains(status.Message, "cannot connect") {
			t.Fatalf("target namespace %q: expected the normal draft path up to connect, got %+v", targetNamespace, status)
		}
	}
}

// twoNamespaceBundle is an all-namespaces snapshot holding Deployment api in
// both "demo" and "secret-team".
func twoNamespaceBundle() domain.Bundle {
	now := time.Now().UTC()
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "", CollectedAt: now}
	for _, ns := range []string{"demo", "secret-team"} {
		ref := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: ns, Name: "api", UID: "uid-" + ns, ResourceVersion: "1"}
		b.Evidence = append(b.Evidence, evidence.New(domain.Observation{Ref: ref, Desired: 3, Available: 0}, now))
		b.Coverage = append(b.Coverage, domain.Coverage{Resource: "deployments", Namespace: ns, Status: "complete"})
	}
	return b
}

func reconcileInvestigation(t *testing.T, inv *engine.Investigation, bundle domain.Bundle) (engine.InvestigationStatus, int) {
	t.Helper()
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	collectCalls := 0
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			collectCalls++
			return bundle, nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: inv.Namespace, Name: inv.Name}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	return got.Status, collectCalls
}

// TestInvestigationRefusesAnotherTargetNamespace: an Investigation in "demo"
// cannot read about an object in another namespace.
func TestInvestigationRefusesAnotherTargetNamespace(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "secret-team", Kind: "Deployment", Name: "api"}},
	}
	status, collectCalls := reconcileInvestigation(t, inv, twoNamespaceBundle())
	if status.Phase != engine.InvestigationPhaseFailed || !strings.HasPrefix(status.Message, ReasonTargetNamespaceMismatch+":") ||
		status.Summary.TopHypothesis != "" || status.Summary.HypothesesCount != 0 || collectCalls != 0 {
		t.Fatalf("expected a refused Investigation without collection or summary, got %+v (collect=%d)", status, collectCalls)
	}
}

// TestInvestigationResolvesOnlyItsOwnNamespace: with the same kind/name in
// two namespaces, the target resolves to the Investigation's own namespace
// (previously "ambiguous"), and an object observed only elsewhere is "not
// observed".
func TestInvestigationResolvesOnlyItsOwnNamespace(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Kind: "Deployment", Name: "api"}},
	}
	status, _ := reconcileInvestigation(t, inv, twoNamespaceBundle())
	if status.Phase != engine.InvestigationPhaseCompleted {
		t.Fatalf("expected the same-namespace investigation to complete, got %+v", status)
	}
	if strings.Contains(status.Summary.TopHypothesis, "secret-team") {
		t.Fatalf("summary describes another namespace: %q", status.Summary.TopHypothesis)
	}

	onlyElsewhere := twoNamespaceBundle()
	onlyElsewhere.Evidence = onlyElsewhere.Evidence[1:]
	inv = &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Kind: "Deployment", Name: "api"}},
	}
	status, _ = reconcileInvestigation(t, inv, onlyElsewhere)
	if status.Phase != engine.InvestigationPhaseFailed || status.Message != errTargetNotObserved.Error() {
		t.Fatalf("expected not observed for a target only in another namespace, got %+v", status)
	}
}

func TestInNamespaceKeepsOwnAndClusterScopedEvidence(t *testing.T) {
	now := time.Now().UTC()
	b := domain.Bundle{}
	for _, ref := range []domain.ResourceRef{
		{Kind: "Deployment", Namespace: "demo", Name: "a"},
		{Kind: "Deployment", Namespace: "other", Name: "b"},
		{Kind: "Node", Name: "n1"},
	} {
		b.Evidence = append(b.Evidence, evidence.New(domain.Observation{Ref: ref}, now))
	}
	got := inNamespace(b, "demo")
	if len(got.Evidence) != 2 || got.Evidence[0].Observation.Ref.Name != "a" || got.Evidence[1].Observation.Ref.Kind != "Node" {
		t.Fatalf("unexpected scoped evidence: %+v", got.Evidence)
	}
	if len(b.Evidence) != 3 {
		t.Fatal("inNamespace mutated the caller's bundle")
	}
}

// nodeBundle is an all-namespaces snapshot holding a NotReady Node, a Warning
// Event about it stored in "default", and a Deployment in another namespace.
func nodeBundle() domain.Bundle {
	now := time.Now().UTC()
	b := twoNamespaceBundle()
	node := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "worker-1", UID: "node-uid", ResourceVersion: "1"}
	event := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "default", Name: "worker-1.ev", UID: "ev-uid", ResourceVersion: "1"}
	b.Evidence = append(b.Evidence,
		evidence.New(domain.Observation{Ref: node, Conditions: []domain.Condition{{Type: "Ready", Status: "False", Reason: "KubeletNotReady"}}}, now),
		evidence.New(domain.Observation{Ref: event, Regarding: &node, EventReason: "NodeNotReady", EventCount: 1}, now),
	)
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: "nodes", Status: "complete"})
	return b
}

// TestInvestigationOfAClusterScopedNodeCompletes: a Node has no namespace, so
// it resolves with an empty spec.target.namespace from any namespace.
func TestInvestigationOfAClusterScopedNodeCompletes(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Kind: "Node", Name: "worker-1"}},
	}
	status, collectCalls := reconcileInvestigation(t, inv, nodeBundle())
	if status.Phase != engine.InvestigationPhaseCompleted || collectCalls != 1 {
		t.Fatalf("expected the Node investigation to complete, got %+v", status)
	}
	if strings.Contains(status.Summary.TopHypothesis, "secret-team") {
		t.Fatalf("summary describes another namespace: %q", status.Summary.TopHypothesis)
	}
}

// TestInvestigationOfANodeRefusesANamespace: a cluster-scoped target with a
// spec.target.namespace is refused, as is a Node name under another
// namespace.
func TestInvestigationOfANodeRefusesANamespace(t *testing.T) {
	for _, ns := range []string{"demo", "kube-system"} {
		inv := &engine.Investigation{
			ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
			Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: ns, Kind: "Node", Name: "worker-1"}},
		}
		status, _ := reconcileInvestigation(t, inv, nodeBundle())
		if status.Phase != engine.InvestigationPhaseFailed || !strings.HasPrefix(status.Message, ReasonTargetNamespaceMismatch+":") || status.Summary.TopHypothesis != "" {
			t.Fatalf("namespace %q: expected a refused Node investigation, got %+v", ns, status)
		}
	}
}

func TestInNamespaceKeepsEventsAboutClusterScopedObjects(t *testing.T) {
	now := time.Now().UTC()
	node := domain.ResourceRef{Kind: "Node", Name: "n1"}
	other := domain.ResourceRef{Kind: "Deployment", Namespace: "other", Name: "b"}
	b := domain.Bundle{Evidence: []domain.Evidence{
		evidence.New(domain.Observation{Ref: domain.ResourceRef{Kind: "Event", Namespace: "default", Name: "n1.ev"}, Regarding: &node}, now),
		evidence.New(domain.Observation{Ref: domain.ResourceRef{Kind: "Event", Namespace: "other", Name: "b.ev"}, Regarding: &other}, now),
	}}
	got := inNamespace(b, "demo")
	if len(got.Evidence) != 1 || got.Evidence[0].Observation.Ref.Name != "n1.ev" {
		t.Fatalf("unexpected scoped evidence: %+v", got.Evidence)
	}
}
