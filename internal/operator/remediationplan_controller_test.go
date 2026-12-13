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

const remediationPlanTestDeployment = "api"

// remediationAuthority mirrors internal/remediation's own (unexported)
// autoAuthority test helper, built here purely from that package's
// exported surface (Initialize/ReadPrivate/OpenState) -- this package
// cannot reach its unexported test helpers from outside.
func remediationAuthority(t *testing.T) (remediation.Policy, remediation.SigningKey, *remediation.State) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []remediation.Target{{Kind: "Deployment", Name: remediationPlanTestDeployment, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}, AutoRemediate: []string{"restart"}}}
	p, err := remediation.Initialize(directory, strings.Repeat("a", 64), "demo", "k8g-lab-control-plane", targets, time.Minute, time.Hour, 5, false)
	if err != nil {
		t.Fatal(err)
	}
	var key remediation.SigningKey
	if err := remediation.ReadPrivate(filepath.Join(directory, "approver-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	s, err := remediation.OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return p, key, s
}

func remediationPlanBundle(policy remediation.Policy) domain.Bundle {
	now := time.Now().UTC()
	ref := domain.ResourceRef{Cluster: policy.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: policy.Namespace, Name: remediationPlanTestDeployment, UID: "uid", ResourceVersion: "1"}
	return domain.Bundle{
		SchemaVersion: domain.Version, Cluster: policy.Cluster, Namespace: policy.Namespace, CollectedAt: now,
		Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Available: 1}, now)},
		Coverage: []domain.Coverage{{Resource: "deployments", Namespace: policy.Namespace, Status: "complete"}},
	}
}

func newRemediationPlan(policy remediation.Policy, operation string) *engine.RemediationPlan {
	return &engine.RemediationPlan{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "rp", Generation: 1},
		Spec:       engine.RemediationPlanSpec{Target: engine.ResourceTarget{Namespace: policy.Namespace, Kind: "Deployment", Name: remediationPlanTestDeployment}, Operation: operation},
	}
}

func TestRemediationPlanReconcileRejectsUnsupportedOperation(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "do-the-impossible")
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			Collect: func(context.Context) (domain.Bundle, error) { return remediationPlanBundle(policy), nil },
		}},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "rp"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.RemediationPlan
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.RemediationPhaseFailed || !strings.Contains(got.Status.Message, "unsupported operation") {
		t.Fatalf("expected a Failed status reporting the unsupported operation, got %+v", got.Status)
	}
}

func TestRemediationPlanReconcileFailsToDraftForANonRestartableKind(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "restart")
	rp.Spec.Target.Kind = "ConfigMap"
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			Collect: func(context.Context) (domain.Bundle, error) { return remediationPlanBundle(policy), nil },
		}},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "rp"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.RemediationPlan
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.RemediationPhaseFailed || !strings.Contains(got.Status.Message, "cannot draft plan") {
		t.Fatalf("expected a Failed status reporting the draft failure, got %+v", got.Status)
	}
}

// TestRemediationPlanReconcileFailsCleanlyWithoutLiveExecutorCredentials
// exercises the reconciler all the way through a successful draft and
// Digest computation, stopping only at remediation.Connect's own fast,
// local failure (a nonexistent executor/verifier kubeconfig file) --
// reaching an actual live lab cluster from here would require 'kind',
// confirmed unavailable in this environment, so this is as far as this
// path can be verified without one.
func TestRemediationPlanReconcileFailsCleanlyWithoutLiveExecutorCredentials(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "restart")
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			ExecutorFile: filepath.Join(t.TempDir(), "no-such-executor.yaml"),
			VerifierFile: filepath.Join(t.TempDir(), "no-such-verifier.yaml"),
			KubeContext:  "kind-k8g-lab",
			Collect:      func(context.Context) (domain.Bundle, error) { return remediationPlanBundle(policy), nil },
		}},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "rp"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.RemediationPlan
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.RemediationPhaseFailed || got.Status.Digest == "" || !strings.Contains(got.Status.Message, "cannot connect") {
		t.Fatalf("expected a Failed status with a recorded Digest reporting the connect failure, got %+v", got.Status)
	}
}

// TestRemediationPlanReconcileSkipsTerminalGenerationWithoutCollecting is
// the central restart-safety assertion for this reconciler: once a Phase
// is terminal for the CURRENT Generation, Reconcile must not even call
// Collect again -- let alone redraft/reapprove/reexecute -- on a resync or
// a process restart. A fresh reconciler instance against the same
// persisted object simulates exactly that restart.
func TestRemediationPlanReconcileSkipsTerminalGenerationWithoutCollecting(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "restart")
	rp.Status = engine.RemediationPlanStatus{ObservedGeneration: 1, Phase: engine.RemediationPhaseExecuted, Digest: "abc"}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()

	collectCalls := 0
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			Collect: func(context.Context) (domain.Bundle, error) {
				collectCalls++
				return remediationPlanBundle(policy), nil
			},
		}},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "rp"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if collectCalls != 0 {
		t.Fatalf("expected Collect to never be called for an already-terminal Generation, got %d calls", collectCalls)
	}

	// A fresh reconciler instance (simulating an operator restart) against
	// the same persisted object must behave identically.
	fresh := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			Collect: func(context.Context) (domain.Bundle, error) {
				collectCalls++
				return remediationPlanBundle(policy), nil
			},
		}},
	}
	if _, err := fresh.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if collectCalls != 0 {
		t.Fatalf("expected a restart-simulated fresh reconciler to also skip an already-terminal Generation, got %d calls", collectCalls)
	}
}

// TestRemediationPlanReconcileDispatchesToNonDefaultClusterRef is the
// genuine multi-cluster assertion for this reconciler: with two
// independently-authorized clusters configured, a
// Spec.Target.ClusterRef naming the non-default one must draft/execute
// against that cluster's own Collect/Policy/Key/State, never the
// default's -- confirming per-cluster isolation actually holds at
// dispatch time, not merely that the map compiles.
func TestRemediationPlanReconcileDispatchesToNonDefaultClusterRef(t *testing.T) {
	defaultPolicy, defaultKey, defaultState := remediationAuthority(t)
	stagingPolicy, stagingKey, stagingState := remediationAuthority(t)
	rp := newRemediationPlan(stagingPolicy, "restart")
	rp.Spec.Target.ClusterRef = "staging"
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()
	var defaultCalls, stagingCalls int
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{
			"default": {
				Policy: defaultPolicy, Key: defaultKey, State: defaultState,
				Collect: func(context.Context) (domain.Bundle, error) {
					defaultCalls++
					return remediationPlanBundle(defaultPolicy), nil
				},
			},
			"staging": {
				Policy: stagingPolicy, Key: stagingKey, State: stagingState,
				ExecutorFile: filepath.Join(t.TempDir(), "no-such-executor.yaml"),
				VerifierFile: filepath.Join(t.TempDir(), "no-such-verifier.yaml"),
				KubeContext:  "kind-k8g-lab",
				Collect: func(context.Context) (domain.Bundle, error) {
					stagingCalls++
					return remediationPlanBundle(stagingPolicy), nil
				},
			},
		},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "rp"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if stagingCalls != 1 || defaultCalls != 0 {
		t.Fatalf("expected exactly one call to the staging cluster and none to default, got staging=%d default=%d", stagingCalls, defaultCalls)
	}
	var got engine.RemediationPlan
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.RemediationPhaseFailed || got.Status.Digest == "" || !strings.Contains(got.Status.Message, "cannot connect") {
		t.Fatalf("expected a Failed status with a recorded Digest reporting the staging cluster's own connect failure, got %+v", got.Status)
	}
}

func TestRemediationPlanReconcileFailsForUnknownClusterRef(t *testing.T) {
	policy, key, state := remediationAuthority(t)
	rp := newRemediationPlan(policy, "restart")
	rp.Spec.Target.ClusterRef = "nonexistent"
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(rp).WithStatusSubresource(&engine.RemediationPlan{}).Build()
	r := &RemediationPlanReconciler{
		Client: cl, DefaultCluster: "default",
		Clusters: map[string]*ClusterRemediation{"default": {
			Policy: policy, Key: key, State: state,
			Collect: func(context.Context) (domain.Bundle, error) { return remediationPlanBundle(policy), nil },
		}},
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "rp"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.RemediationPlan
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.RemediationPhaseFailed || !strings.Contains(got.Status.Message, "not configured for clusterRef") {
		t.Fatalf("expected a Failed status reporting the unknown clusterRef, got %+v", got.Status)
	}
}

func TestRemediationPlanReconcileMissingObjectIsNotAnError(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).Build()
	r := &RemediationPlanReconciler{Client: cl}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "missing"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}
