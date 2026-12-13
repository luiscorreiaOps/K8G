package operator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// fakeInvestigationBundle mirrors autoapprove_test.go's own
// draftRestartAt bundle shape exactly -- a single observed Deployment,
// enough for analyzers.Analyze/graph.Build to produce one Observed Node
// InvestigationReconciler's own target-resolution can find.
func fakeInvestigationBundle(namespace, name string) domain.Bundle {
	now := time.Now().UTC()
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	return domain.Bundle{
		SchemaVersion: domain.Version, Cluster: "c", Namespace: namespace, CollectedAt: now,
		Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Available: 1}, now)},
		Coverage: []domain.Coverage{{Resource: "deployments", Namespace: namespace, Status: "complete"}},
	}
}

func TestInvestigationReconcileCompletesForAnObservedTarget(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			return fakeInvestigationBundle("demo", "api"), nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseCompleted || got.Status.ObservedGeneration != 1 || got.Status.CompletedAt == nil {
		t.Fatalf("expected a completed investigation, got %+v", got.Status)
	}

	// Terminal for this Generation -- a further reconcile must not run a
	// second Collect/planner pass (verified indirectly: no Status write).
	rv := got.ResourceVersion
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var again engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &again); err != nil {
		t.Fatal(err)
	}
	if again.ResourceVersion != rv {
		t.Fatalf("expected no further Status write once terminal, got %q -> %q", rv, again.ResourceVersion)
	}
}

func TestInvestigationReconcileFailsForAnUnobservedTarget(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "missing"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			return fakeInvestigationBundle("demo", "api"), nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseFailed || got.Status.Message == "" {
		t.Fatalf("expected a failed investigation with a message, got %+v", got.Status)
	}
}

// TestInvestigationReconcileDispatchesToNonDefaultClusterRef is the genuine
// multi-cluster assertion: with two independently-collecting clusters
// configured, a Spec.Target.ClusterRef naming the non-default one must
// route there, never to DefaultCluster's own Collectors entry.
func TestInvestigationReconcileDispatchesToNonDefaultClusterRef(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api", ClusterRef: "staging"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	var defaultCalls, stagingCalls int
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) {
			defaultCalls++
			return domain.Bundle{}, nil
		},
		"staging": func(context.Context) (domain.Bundle, error) {
			stagingCalls++
			return fakeInvestigationBundle("demo", "api"), nil
		},
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if stagingCalls != 1 || defaultCalls != 0 {
		t.Fatalf("expected exactly one call to the staging collector and none to default, got staging=%d default=%d", stagingCalls, defaultCalls)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseCompleted {
		t.Fatalf("expected a completed investigation, got %+v", got.Status)
	}
}

func TestInvestigationReconcileFailsForUnknownClusterRef(t *testing.T) {
	inv := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inv", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api", ClusterRef: "nonexistent"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(inv).WithStatusSubresource(&engine.Investigation{}).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) { return fakeInvestigationBundle("demo", "api"), nil },
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inv"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Investigation
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.InvestigationPhaseFailed || !strings.Contains(got.Status.Message, "unknown clusterRef") {
		t.Fatalf("expected a failed investigation reporting the unknown clusterRef, got %+v", got.Status)
	}
}

func TestInvestigationReconcileMissingObjectIsNotAnError(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).Build()
	r := &InvestigationReconciler{Client: cl, DefaultCluster: "default", Collectors: map[string]func(context.Context) (domain.Bundle, error){
		"default": func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil },
	}}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "missing"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}
