package operator

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/luiscorreiaOps/K8G/internal/planner"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// defaultInvestigationMaxSteps mirrors planner's own maxBoundedSteps --
// chosen here as this reconciler's default rather than importing an
// unexported constant, since InvestigationSpec.MaxSteps of zero must mean
// "use the project's own established default", not "run zero steps".
const defaultInvestigationMaxSteps = 2

var (
	errTargetAmbiguous   = errors.New("ambiguous target: more than one observed resource of this kind/name")
	errTargetNotObserved = errors.New("target was not observed; check kind/name and coverage")
)

// InvestigationReconciler runs a real, bounded, deterministic (no LLM
// Advisor -- see planner.RunBounded's own nil-Advisor support)
// investigation against the live cluster: Collect -> analyzers.Analyze ->
// resolve Spec.Target against the resulting Topology -> graph.Related to
// scope Findings -> planner.RunBounded. Terminal once ObservedGeneration
// matches Generation (the same idiom every reconciler in this package
// uses), so a restart or resync never re-runs an already-completed
// investigation.
type InvestigationReconciler struct {
	Client client.Client
	// Collectors holds one fresh-snapshot closure per configured cluster,
	// keyed by ClusterConfig.Name (see cmd/k8g-operator's own wiring,
	// which calls internal/collect/kubernetes.Collect the same way
	// internal/cli/root.go does for the "investigate" command, once per
	// cluster named in --clusters-config). A deployment that never
	// configured multiple clusters still has exactly one entry here,
	// keyed by DefaultCluster.
	Collectors map[string]func(ctx context.Context) (domain.Bundle, error)
	// DefaultCluster is the cluster an Investigation whose own
	// Spec.Target.ClusterRef is empty resolves to.
	DefaultCluster string
	// MaxConcurrentReconciles -- see GuardianPolicyReconciler's own field
	// doc comment and controllerOptions in options.go.
	MaxConcurrentReconciles int
}

func (r *InvestigationReconciler) collectFor(clusterRef string) (func(ctx context.Context) (domain.Bundle, error), error) {
	if clusterRef == "" {
		clusterRef = r.DefaultCluster
	}
	collect, ok := r.Collectors[clusterRef]
	if !ok {
		return nil, fmt.Errorf("unknown clusterRef %q", clusterRef)
	}
	return collect, nil
}

func (r *InvestigationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var inv engine.Investigation
	if err := r.Client.Get(ctx, req.NamespacedName, &inv); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if inv.Status.ObservedGeneration == inv.Generation &&
		(inv.Status.Phase == engine.InvestigationPhaseCompleted || inv.Status.Phase == engine.InvestigationPhaseFailed) {
		return ctrl.Result{}, nil
	}

	next := inv.Status
	next.ObservedGeneration = inv.Generation

	summary, err := r.investigate(ctx, inv.Spec)
	if err != nil {
		next.Phase = engine.InvestigationPhaseFailed
		next.Message = err.Error()
	} else {
		next.Phase = engine.InvestigationPhaseCompleted
		next.Summary = summary
		next.Message = ""
	}
	now := metav1.Now()
	next.CompletedAt = &now

	if next == inv.Status {
		return ctrl.Result{}, nil
	}
	inv.Status = next
	if err := r.Client.Status().Update(ctx, &inv); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *InvestigationReconciler) investigate(ctx context.Context, spec engine.InvestigationSpec) (engine.InvestigationSummary, error) {
	var zero engine.InvestigationSummary
	collect, err := r.collectFor(spec.Target.ClusterRef)
	if err != nil {
		return zero, err
	}
	b, err := collect(ctx)
	if err != nil {
		return zero, err
	}
	rep := analyzers.Analyze(b)

	kind := strings.ToLower(spec.Target.Kind)
	target := ""
	for _, node := range rep.Topology.Nodes {
		if strings.ToLower(node.Resource.Kind) == kind && node.Resource.Name == spec.Target.Name && node.Observed {
			if target != "" {
				return zero, errTargetAmbiguous
			}
			target = node.ID
		}
	}
	if target == "" {
		return zero, errTargetNotObserved
	}

	related := graph.Related(rep.Topology, target)
	filtered := make([]domain.Finding, 0, len(rep.Findings))
	for _, finding := range rep.Findings {
		if related[finding.Resource.Key()] {
			filtered = append(filtered, finding)
		}
	}
	rep.Findings = filtered

	maxSteps := spec.MaxSteps
	if maxSteps <= 0 {
		maxSteps = defaultInvestigationMaxSteps
	}
	result, err := planner.RunBounded(ctx, b, rep, nil, maxSteps)
	if err != nil {
		return zero, err
	}

	summary := engine.InvestigationSummary{
		StopReason:      result.StopReason,
		RunbookID:       result.RunbookID,
		HypothesesCount: len(result.Hypotheses),
		StepsRun:        len(result.Steps),
	}
	for _, h := range result.Hypotheses {
		if h.Confidence > summary.TopHypothesisConfidence || summary.TopHypothesis == "" {
			summary.TopHypothesis = h.Explanation
			summary.TopHypothesisConfidence = h.Confidence
		}
	}
	return summary, nil
}

func (r *InvestigationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&engine.Investigation{}).
		WithOptions(controllerOptions(r.MaxConcurrentReconciles)).
		Complete(r)
}
