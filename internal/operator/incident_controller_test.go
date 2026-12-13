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
	// child -- it only rolls the (still non-terminal) child's status up.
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
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "inc-investigation"},
		Status:     engine.InvestigationStatus{Phase: engine.InvestigationPhaseCompleted, Summary: engine.InvestigationSummary{TopHypothesis: "OOMKilled"}},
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

	// Terminal for this Generation now -- a further reconcile must not
	// write Status again (ResourceVersion unchanged).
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
