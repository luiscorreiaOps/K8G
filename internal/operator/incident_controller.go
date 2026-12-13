package operator

import (
	"context"
	"fmt"

	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

// IncidentReconciler orchestrates automatic investigation (never automatic
// remediation -- see engine_types.go's own doc comment on
// RemediationPlanSpec for why that split is deliberate): on a fresh
// Incident it creates exactly one owned child Investigation, then rolls
// that child's terminal result back up onto its own Status once the child
// completes. It never re-creates a child for a Generation it has already
// handled (ObservedGeneration gate, the same idiom GuardianPolicyReconciler
// uses) -- a process restart or cache resync re-running Reconcile on an
// Incident whose child already exists just finds that child again rather
// than creating a second one.
type IncidentReconciler struct {
	Client client.Client
	// MaxConcurrentReconciles -- see GuardianPolicyReconciler's own field
	// doc comment and controllerOptions in options.go.
	MaxConcurrentReconciles int
}

func investigationNameFor(incident *engine.Incident) string {
	return fmt.Sprintf("%s-investigation", incident.Name)
}

func (r *IncidentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var incident engine.Incident
	if err := r.Client.Get(ctx, req.NamespacedName, &incident); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if incident.Status.ObservedGeneration == incident.Generation &&
		(incident.Status.Phase == engine.IncidentPhaseInvestigated || incident.Status.Phase == engine.IncidentPhaseFailed) {
		// Already terminal for this Generation -- nothing left to do
		// unless the Spec changes again (which bumps Generation and
		// re-opens this gate).
		return ctrl.Result{}, nil
	}

	childName := investigationNameFor(&incident)
	var child engine.Investigation
	err := r.Client.Get(ctx, types.NamespacedName{Namespace: incident.Namespace, Name: childName}, &child)
	switch {
	case apierrors.IsNotFound(err):
		child = engine.Investigation{
			ObjectMeta: metav1.ObjectMeta{Namespace: incident.Namespace, Name: childName},
			Spec:       engine.InvestigationSpec{Target: incident.Spec.Target},
		}
		if err := controllerutil.SetControllerReference(&incident, &child, r.Client.Scheme()); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Client.Create(ctx, &child); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, err
		}
		next := incident.Status
		next.ObservedGeneration = incident.Generation
		next.Phase = engine.IncidentPhaseInvestigating
		next.InvestigationRef = childName
		next.Message = ""
		return r.updateStatus(ctx, &incident, next)
	case err != nil:
		return ctrl.Result{}, err
	}

	// The child already exists -- roll its terminal result up onto this
	// Incident's own Status once it reaches one. A non-terminal child
	// (still "" or Completed/Failed for an OLDER generation of the child's
	// own spec) leaves this Incident at Investigating; the watch on
	// Investigation (see SetupWithManager) requeues this Incident again
	// once the child's own Status changes.
	next := incident.Status
	next.ObservedGeneration = incident.Generation
	next.InvestigationRef = childName
	switch child.Status.Phase {
	case engine.InvestigationPhaseCompleted:
		next.Phase = engine.IncidentPhaseInvestigated
		next.Message = child.Status.Summary.TopHypothesis
	case engine.InvestigationPhaseFailed:
		next.Phase = engine.IncidentPhaseFailed
		next.Message = child.Status.Message
	default:
		next.Phase = engine.IncidentPhaseInvestigating
	}
	return r.updateStatus(ctx, &incident, next)
}

func (r *IncidentReconciler) updateStatus(ctx context.Context, incident *engine.Incident, next engine.IncidentStatus) (ctrl.Result, error) {
	if next == incident.Status {
		return ctrl.Result{}, nil
	}
	incident.Status = next
	if err := r.Client.Status().Update(ctx, incident); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *IncidentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&engine.Incident{}).
		Owns(&engine.Investigation{}).
		WithOptions(controllerOptions(r.MaxConcurrentReconciles)).
		Complete(r)
}
