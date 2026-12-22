// Package operator holds the controller-runtime reconcilers run by the
// optional cmd/k8g-operator process. GuardianPolicyReconciler validates
// GuardianPolicy objects with internal/guardianwebhook and enforces nothing.
// IncidentReconciler, InvestigationReconciler and RemediationPlanReconciler
// drive investigations and approved remediations from the k8g.io CRDs.
// The CLI works the same with or without the operator.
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
	// MaxConcurrentReconciles is the number of workers; <= 0 means one.
	// See controllerOptions.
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

// Reconcile validates the GuardianPolicy's Spec with
// guardianwebhook.ValidatePolicy, as the standalone webhook does, and records
// the result in Status. A deleted object is not an error.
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
		// Skip the write: updating an unchanged Status still bumps
		// ResourceVersion, which would retrigger Reconcile forever.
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
