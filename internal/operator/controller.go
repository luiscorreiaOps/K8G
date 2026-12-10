// Package operator is this project's first native controller-runtime
// controller. It is deliberately narrow in scope: today it reconciles
// exactly one CRD (GuardianPolicy, see internal/operator/v1alpha1) into a
// Status, reusing internal/guardianwebhook's existing, already-tested
// validation logic rather than a second, divergent implementation. It does
// not enforce anything itself and does not change how the standalone
// guardian-webhook admission server (or any other command) runs --
// cmd/k8g-operator is a wholly separate, optional process; the standalone
// CLI keeps working unmodified with or without this operator deployed.
package operator

import (
	"context"
	"strings"

	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// GuardianPolicyReconciler reconciles GuardianPolicy objects.
type GuardianPolicyReconciler struct {
	Client client.Client
}

func toWebhookPolicy(spec guardianv1alpha1.GuardianPolicySpec) guardianwebhook.Policy {
	rules := make([]guardianwebhook.Rule, len(spec.Rules))
	for i, r := range spec.Rules {
		rules[i] = guardianwebhook.Rule{
			Name:       r.Name,
			APIGroups:  r.APIGroups,
			Resources:  r.Resources,
			Operations: r.Operations,
			Namespaces: r.Namespaces,
			Names:      r.Names,
			Reason:     r.Reason,
		}
	}
	return guardianwebhook.Policy{Version: spec.Version, Rules: rules}
}

// Reconcile validates the GuardianPolicy's Spec with the exact same
// internal/guardianwebhook.ValidatePolicy the standalone admission webhook
// uses, and records the result in Status. A missing object (already
// deleted) is not an error -- there is nothing left to reconcile.
func (r *GuardianPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var policy guardianv1alpha1.GuardianPolicy
	if err := r.Client.Get(ctx, req.NamespacedName, &policy); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	problems := guardianwebhook.ValidatePolicy(toWebhookPolicy(policy.Spec))
	policy.Status.ObservedGeneration = policy.Generation
	policy.Status.RuleCount = len(policy.Spec.Rules)
	policy.Status.Valid = len(problems) == 0
	policy.Status.Message = strings.Join(problems, "; ")
	if err := r.Client.Status().Update(ctx, &policy); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers this reconciler to watch GuardianPolicy
// objects on mgr.
func (r *GuardianPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&guardianv1alpha1.GuardianPolicy{}).Complete(r)
}
