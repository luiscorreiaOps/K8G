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

// IncidentReconciler starts an investigation, never a remediation (see
// RemediationPlanSpec). For a new Incident it creates one owned child
// Investigation with a deterministic name, so a restart or resync finds the
// existing child instead of creating another, and copies the child's terminal
// result into the Incident's Status.
type IncidentReconciler struct {
	Client client.Client
	// MaxConcurrentReconciles: see controllerOptions.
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
		// Terminal for this Generation; a Spec change reopens it.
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

	// The child exists. A changed target is written to the child, which bumps
	// its Generation so the Investigation runs again for the new target.
	if child.Spec.Target != incident.Spec.Target {
		child.Spec.Target = incident.Spec.Target
		if err := r.Client.Update(ctx, &child); err != nil {
			return ctrl.Result{}, err
		}
		next := incident.Status
		next.ObservedGeneration = incident.Generation
		next.Phase = engine.IncidentPhaseInvestigating
		next.InvestigationRef = childName
		next.Message = ""
		return r.updateStatus(ctx, &incident, next)
	}

	// Copy the child's result once it is Completed or Failed for its current
	// Generation; a result for an older child spec is ignored. Until then
	// the Incident stays Investigating; the Owns watch requeues it when the
	// child's Status changes.
	next := incident.Status
	next.ObservedGeneration = incident.Generation
	next.InvestigationRef = childName
	current := child.Status.ObservedGeneration == child.Generation
	switch {
	case current && child.Status.Phase == engine.InvestigationPhaseCompleted:
		next.Phase = engine.IncidentPhaseInvestigated
		next.Message = child.Status.Summary.TopHypothesis
	case current && child.Status.Phase == engine.InvestigationPhaseFailed:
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
