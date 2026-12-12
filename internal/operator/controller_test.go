package operator

import (
	"context"
	"testing"

	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := guardianv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func TestReconcileValidPolicySetsStatus(t *testing.T) {
	policy := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Generation: 3},
		Spec: guardianv1alpha1.GuardianPolicySpec{
			Version: "v1",
			Rules:   []guardianv1alpha1.RuleSpec{{Name: "deny-exec", Resources: []string{"pods/exec"}, Operations: []string{"CONNECT"}, Reason: "exec denied"}},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(policy).WithStatusSubresource(&guardianv1alpha1.GuardianPolicy{}).Build()
	r := &GuardianPolicyReconciler{Client: cl}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "default"}}); err != nil {
		t.Fatal(err)
	}
	var got guardianv1alpha1.GuardianPolicy
	if err := cl.Get(context.Background(), types.NamespacedName{Name: "default"}, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Status.Valid || got.Status.RuleCount != 1 || got.Status.ObservedGeneration != 3 || got.Status.Message != "" {
		t.Fatalf("expected a valid status, got %+v", got.Status)
	}
}

// TestToWebhookPolicyCarriesIdentityAndSubresourceFields guards against the
// new RuleSpec fields silently being dropped when a GuardianPolicy CRD
// object is converted to the guardianwebhook.Policy this reconciler
// validates -- Reconcile only checks Valid/RuleCount, which would stay
// green even if Subresources/Users/Groups were lost in conversion.
func TestToWebhookPolicyCarriesIdentityAndSubresourceFields(t *testing.T) {
	spec := guardianv1alpha1.GuardianPolicySpec{
		Rules: []guardianv1alpha1.RuleSpec{{
			Name:           "deny-exec",
			Resources:      []string{"pods/exec"},
			Operations:     []string{"CONNECT"},
			Subresources:   []string{"exec"},
			Users:          []string{"carol"},
			Groups:         []string{"system:masters"},
			DiffPredicates: []string{"scale-to-zero"},
			Reason:         "exec denied",
		}},
	}
	p := toWebhookPolicy(spec)
	if len(p.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %+v", p.Rules)
	}
	r := p.Rules[0]
	if len(r.Subresources) != 1 || r.Subresources[0] != "exec" {
		t.Fatalf("expected Subresources to survive conversion, got %+v", r.Subresources)
	}
	if len(r.Users) != 1 || r.Users[0] != "carol" {
		t.Fatalf("expected Users to survive conversion, got %+v", r.Users)
	}
	if len(r.Groups) != 1 || r.Groups[0] != "system:masters" {
		t.Fatalf("expected Groups to survive conversion, got %+v", r.Groups)
	}
	if len(r.DiffPredicates) != 1 || r.DiffPredicates[0] != "scale-to-zero" {
		t.Fatalf("expected DiffPredicates to survive conversion, got %+v", r.DiffPredicates)
	}
}

func TestReconcileInvalidPolicyRecordsProblems(t *testing.T) {
	policy := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "broken"},
		Spec:       guardianv1alpha1.GuardianPolicySpec{Rules: []guardianv1alpha1.RuleSpec{{Name: "", Resources: nil, Operations: nil, Reason: ""}}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(policy).WithStatusSubresource(&guardianv1alpha1.GuardianPolicy{}).Build()
	r := &GuardianPolicyReconciler{Client: cl}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "broken"}}); err != nil {
		t.Fatal(err)
	}
	var got guardianv1alpha1.GuardianPolicy
	if err := cl.Get(context.Background(), types.NamespacedName{Name: "broken"}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Valid || got.Status.Message == "" {
		t.Fatalf("expected recorded validation problems, got %+v", got.Status)
	}
}

func TestReconcileMissingObjectIsNotAnError(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).Build()
	r := &GuardianPolicyReconciler{Client: cl}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "missing"}}); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileSkipsStatusUpdateWhenNothingChanged(t *testing.T) {
	policy := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "stable", Generation: 1},
		Spec: guardianv1alpha1.GuardianPolicySpec{
			Version: "v1",
			Rules:   []guardianv1alpha1.RuleSpec{{Name: "deny-exec", Resources: []string{"pods/exec"}, Operations: []string{"CONNECT"}, Reason: "exec denied"}},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(policy).WithStatusSubresource(&guardianv1alpha1.GuardianPolicy{}).Build()
	r := &GuardianPolicyReconciler{Client: cl}
	ctx := context.Background()
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "stable"}}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	var afterFirst guardianv1alpha1.GuardianPolicy
	if err := cl.Get(ctx, types.NamespacedName{Name: "stable"}, &afterFirst); err != nil {
		t.Fatal(err)
	}

	// A second Reconcile of the exact same, already-correctly-reported
	// object must not write Status again -- otherwise the resulting
	// ResourceVersion bump would re-trigger this same Reconcile forever
	// through the watch that is reacting to it, even though nothing
	// about the policy or its validity actually changed.
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	var afterSecond guardianv1alpha1.GuardianPolicy
	if err := cl.Get(ctx, types.NamespacedName{Name: "stable"}, &afterSecond); err != nil {
		t.Fatal(err)
	}
	if afterSecond.ResourceVersion != afterFirst.ResourceVersion {
		t.Fatalf("expected no status write (ResourceVersion unchanged) on a no-op reconcile, got %q -> %q", afterFirst.ResourceVersion, afterSecond.ResourceVersion)
	}
}

func TestReconcileClearsStaleMessageOnceFixed(t *testing.T) {
	policy := &guardianv1alpha1.GuardianPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "fixed"},
		Status:     guardianv1alpha1.GuardianPolicyStatus{Valid: false, Message: "stale problem from a previous generation"},
		Spec:       guardianv1alpha1.GuardianPolicySpec{Rules: []guardianv1alpha1.RuleSpec{{Name: "ok", Resources: []string{"pods"}, Operations: []string{"*"}, Reason: "r"}}},
	}
	cl := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(policy).WithStatusSubresource(&guardianv1alpha1.GuardianPolicy{}).Build()
	r := &GuardianPolicyReconciler{Client: cl}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	var got guardianv1alpha1.GuardianPolicy
	if err := cl.Get(context.Background(), types.NamespacedName{Name: "fixed"}, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Status.Valid || got.Status.Message != "" {
		t.Fatalf("expected the stale message to be cleared once the policy is valid, got %+v", got.Status)
	}
}
