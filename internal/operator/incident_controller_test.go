package operator

import (
	"context"
	"testing"

	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestIncidentReconcileCreatesOwnedInvestigation(t *testing.T) {
	incident := &engine.Incident{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inc", Generation: 1},
		Spec:       engine.IncidentSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(incident).
		WithStatusSubresource(&engine.Incident{}, &engine.Investigation{}).Build()
	r := &IncidentReconciler{Client: cl}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inc"}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	var got engine.Incident
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.IncidentPhaseInvestigating || got.Status.InvestigationRef == "" {
		t.Fatalf("expected Investigating with an InvestigationRef, got %+v", got.Status)
	}

	var child engine.Investigation
	childKey := types.NamespacedName{Namespace: "demo", Name: got.Status.InvestigationRef}
	if err := cl.Get(context.Background(), childKey, &child); err != nil {
		t.Fatalf("expected a created child Investigation: %v", err)
	}
	if child.Spec.Target != incident.Spec.Target {
		t.Fatalf("expected the child's Target to match the Incident's own, got %+v", child.Spec.Target)
	}
	if len(child.OwnerReferences) != 1 || child.OwnerReferences[0].Name != "inc" {
		t.Fatalf("expected the child to be owned by the Incident, got %+v", child.OwnerReferences)
	}

	// A second Reconcile on the same Generation must not create a second
	// child.
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var list engine.InvestigationList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("expected exactly one child Investigation across two reconciles, got %d", len(list.Items))
	}
}

func TestIncidentReconcileRollsUpCompletedChild(t *testing.T) {
	incident := &engine.Incident{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inc", Generation: 1},
		Spec:       engine.IncidentSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api"}},
		Status:     engine.IncidentStatus{ObservedGeneration: 1, Phase: engine.IncidentPhaseInvestigating, InvestigationRef: "inc-investigation"},
	}
	child := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inc-investigation", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: incident.Spec.Target},
		Status:     engine.InvestigationStatus{ObservedGeneration: 1, Phase: engine.InvestigationPhaseCompleted, Summary: engine.InvestigationSummary{TopHypothesis: "OOMKilled"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(incident, child).
		WithStatusSubresource(&engine.Incident{}, &engine.Investigation{}).Build()
	r := &IncidentReconciler{Client: cl}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inc"}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var got engine.Incident
	if err := cl.Get(context.Background(), req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != engine.IncidentPhaseInvestigated || got.Status.Message != "OOMKilled" {
		t.Fatalf("expected the completed child's result rolled up, got %+v", got.Status)
	}

	// Terminal for this Generation: no further Status write.
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	var again engine.Incident
	if err := cl.Get(context.Background(), req.NamespacedName, &again); err != nil {
		t.Fatal(err)
	}
	if again.ResourceVersion != got.ResourceVersion {
		t.Fatalf("expected no further Status write once terminal, got %q -> %q", got.ResourceVersion, again.ResourceVersion)
	}
}

func TestIncidentReconcileMissingObjectIsNotAnError(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).Build()
	r := &IncidentReconciler{Client: cl}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "missing"}}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}

func TestIncidentReconcileReinvestigatesWhenTheTargetChanges(t *testing.T) {
	ctx := context.Background()
	web := engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "web"}
	incident := &engine.Incident{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inc", Generation: 2},
		Spec:       engine.IncidentSpec{Target: web},
		Status:     engine.IncidentStatus{ObservedGeneration: 1, Phase: engine.IncidentPhaseInvestigated, Message: "OOMKilled", InvestigationRef: "inc-investigation"},
	}
	child := &engine.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inc-investigation", Generation: 1},
		Spec:       engine.InvestigationSpec{Target: engine.ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api"}},
		Status:     engine.InvestigationStatus{ObservedGeneration: 1, Phase: engine.InvestigationPhaseCompleted, Summary: engine.InvestigationSummary{TopHypothesis: "OOMKilled"}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(incident, child).
		WithStatusSubresource(&engine.Incident{}, &engine.Investigation{}).Build()
	r := &IncidentReconciler{Client: cl}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "demo", Name: "inc"}}
	childKey := types.NamespacedName{Namespace: "demo", Name: "inc-investigation"}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	var got engine.Incident
	var gotChild engine.Investigation
	if err := cl.Get(ctx, req.NamespacedName, &got); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, childKey, &gotChild); err != nil {
		t.Fatal(err)
	}
	if gotChild.Spec.Target != web {
		t.Fatalf("the child must be retargeted, got %+v", gotChild.Spec.Target)
	}
	if got.Status.Phase != engine.IncidentPhaseInvestigating || got.Status.Message != "" || got.Status.ObservedGeneration != 2 {
		t.Fatalf("the old target's result must not be reused, got %+v", got.Status)
	}

	// The API server bumps the child's Generation on a spec change; until the
	// Investigation reconciler observes it, the old result stays ignored.
	gotChild.Generation = 2
	if err := cl.Update(ctx, &gotChild); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, childKey, &gotChild); err != nil || gotChild.Generation != 2 {
		t.Fatalf("test setup: child generation %d, err %v", gotChild.Generation, err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, req.NamespacedName, &got); err != nil || got.Status.Phase != engine.IncidentPhaseInvestigating {
		t.Fatalf("a result for an older child spec must be ignored, got %+v (%v)", got.Status, err)
	}

	gotChild.Status = engine.InvestigationStatus{ObservedGeneration: 2, Phase: engine.InvestigationPhaseCompleted, Summary: engine.InvestigationSummary{TopHypothesis: "CrashLoopBackOff"}}
	if err := cl.Status().Update(ctx, &gotChild); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, req.NamespacedName, &got); err != nil || got.Status.Phase != engine.IncidentPhaseInvestigated || got.Status.Message != "CrashLoopBackOff" {
		t.Fatalf("the new target's result must roll up, got %+v (%v)", got.Status, err)
	}
}
