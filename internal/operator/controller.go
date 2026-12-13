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
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// GuardianPolicyReconciler reconciles GuardianPolicy objects.
type GuardianPolicyReconciler struct {
	Client client.Client
	// MaxConcurrentReconciles configures how many workers process this
	// reconciler's own workqueue concurrently; <= 0 keeps controller-
	// runtime's default of exactly one. See controllerOptions in
	// options.go for why this is the only concurrency/backpressure knob
	// this package exposes.
	MaxConcurrentReconciles int
}

func toWebhookPolicy(spec guardianv1alpha1.GuardianPolicySpec) guardianwebhook.Policy {
	rules := make([]guardianwebhook.Rule, len(spec.Rules))
	for i, r := range spec.Rules {
		rules[i] = guardianwebhook.Rule{
			Name:           r.Name,
			APIGroups:      r.APIGroups,
			Resources:      r.Resources,
			Operations:     r.Operations,
			Namespaces:     r.Namespaces,
			Names:          r.Names,
			Subresources:   r.Subresources,
			Users:          r.Users,
			Groups:         r.Groups,
			DiffPredicates: r.DiffPredicates,
			Reason:         r.Reason,
		}
	}
	return guardianwebhook.Policy{Version: spec.Version, Rules: rules}
}

// Reconcile validates the GuardianPolicy's Spec with the exact same
// internal/guardianwebhook.ValidatePolicy the standalone admission webhook
// uses, and records the result in Status. A missing object (already
// deleted) is not an error -- there is nothing left to reconcile.
func (r *GuardianPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) {
	ctx, span := telemetry.Tracer().Start(ctx, "k8g.operator.reconcile", trace.WithAttributes(
		telemetry.String("namespace", req.Namespace), telemetry.String("name", req.Name)))
	defer func() {
		span.SetAttributes(telemetry.Bool("failed", err != nil))
		span.End()
		counter, _ := telemetry.Meter().Int64Counter("k8g.operator.reconciles", metric.WithDescription("GuardianPolicy reconciliations, by outcome"))
		counter.Add(context.Background(), 1, metric.WithAttributes(telemetry.Bool("failed", err != nil)))
	}()
	var policy guardianv1alpha1.GuardianPolicy
	if err = r.Client.Get(ctx, req.NamespacedName, &policy); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	problems := guardianwebhook.ValidatePolicy(toWebhookPolicy(policy.Spec))
	next := policy.Status
	next.ObservedGeneration = policy.Generation
	next.RuleCount = len(policy.Spec.Rules)
	next.Valid = len(problems) == 0
	next.Message = strings.Join(problems, "; ")
	if next == policy.Status {
		// Nothing actually changed -- a Status().Update here would still
		// write (bumping ResourceVersion), which re-triggers this exact
		// Reconcile through the very watch that is supposed to be
		// reacting to real changes, forever reconciling a GuardianPolicy
		// that nothing is touching.
		return ctrl.Result{}, nil
	}
	policy.Status = next
	if err = r.Client.Status().Update(ctx, &policy); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers this reconciler to watch GuardianPolicy
// objects on mgr.
func (r *GuardianPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&guardianv1alpha1.GuardianPolicy{}).
		WithOptions(controllerOptions(r.MaxConcurrentReconciles)).Complete(r)
}
