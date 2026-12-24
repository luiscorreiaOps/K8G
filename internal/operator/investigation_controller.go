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

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// defaultInvestigationMaxSteps matches planner's unexported maxBoundedSteps;
// it applies when InvestigationSpec.MaxSteps is zero.
const defaultInvestigationMaxSteps = 2

var (
	errTargetAmbiguous   = errors.New("ambiguous target: more than one observed resource of this kind/name")
	errTargetNotObserved = errors.New("target was not observed in the Investigation's namespace; check kind/name and coverage")
)

// InvestigationReconciler runs a bounded investigation without an LLM
// advisor: Collect -> analyzers.Analyze -> resolve Spec.Target in the
// topology -> scope Findings with graph.Related -> planner.RunBounded, or
// planner.RunAdaptiveWithProbes when telemetry probes are configured. A
// terminal Phase for the current Generation is never re-run.
//
// An Investigation only reads about its own namespace (see targetNamespace):
// it fails without collecting when spec.target.namespace names another one,
// resolves the target by (namespace, kind, name), and analyzes only the
// evidence about that namespace and cluster-scoped objects, so its summary
// never describes another namespace's workloads. A cluster-scoped target
// (such as a Node) matches with an empty namespace and requires
// spec.target.namespace to be empty.
type InvestigationReconciler struct {
	Client client.Client
	// Collectors holds one snapshot function per cluster, keyed by
	// ClusterConfig.Name. A single-cluster deployment has one entry, keyed by
	// DefaultCluster.
	Collectors map[string]func(ctx context.Context) (domain.Bundle, error)
	// DefaultCluster is used when Spec.Target.ClusterRef is empty.
	DefaultCluster string
	// MaxConcurrentReconciles: see controllerOptions.
	MaxConcurrentReconciles int
	// Probes, when set, returns the telemetry probes (internal/telemetryprobes)
	// to query for a target, as 'k8g investigate --adaptive' does. The
	// endpoints belong to one cluster, so they are queried only for targets in
	// DefaultCluster; other clusters use cluster evidence only.
	Probes func(ctx context.Context, target domain.ResourceRef) []planner.NamedProbe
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

	summary, err := r.investigate(ctx, inv.Namespace, inv.Spec)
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

	if equality.Semantic.DeepEqual(next, inv.Status) {
		return ctrl.Result{}, nil
	}
	inv.Status = next
	if err := r.Client.Status().Update(ctx, &inv); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// investigate runs the investigation for an Investigation living in
// namespace.
func (r *InvestigationReconciler) investigate(ctx context.Context, namespace string, spec engine.InvestigationSpec) (engine.InvestigationSummary, error) {
	var zero engine.InvestigationSummary
	namespace, err := targetNamespace("Investigation", namespace, spec.Target)
	if err != nil {
		return zero, err
	}
	collect, err := r.collectFor(spec.Target.ClusterRef)
	if err != nil {
		return zero, err
	}
	b, err := collect(ctx)
	if err != nil {
		return zero, err
	}
	b = inNamespace(b, namespace)
	rep := analyzers.Analyze(b)

	kind := strings.ToLower(spec.Target.Kind)
	target := ""
	var targetRef domain.ResourceRef
	for _, node := range rep.Topology.Nodes {
		// A namespaced object matches only in the Investigation's own
		// namespace; a cluster-scoped one (such as a Node) has an empty
		// namespace. A kind is either namespaced or cluster-scoped, so the
		// two cases never compete for the same target.
		inScope := node.Resource.Namespace == namespace || node.Resource.Namespace == ""
		if inScope && strings.ToLower(node.Resource.Kind) == kind && node.Resource.Name == spec.Target.Name && node.Observed {
			if target != "" {
				return zero, errTargetAmbiguous
			}
			target = node.ID
			targetRef = node.Resource
		}
	}
	if target == "" {
		return zero, errTargetNotObserved
	}
	if targetRef.Namespace == "" && spec.Target.Namespace != "" {
		return zero, fmt.Errorf("%s: %s %s is cluster-scoped; leave spec.target.namespace empty", ReasonTargetNamespaceMismatch, targetRef.Kind, targetRef.Name)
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
	var probes []planner.NamedProbe
	if r.Probes != nil && (spec.Target.ClusterRef == "" || spec.Target.ClusterRef == r.DefaultCluster) {
		probes = r.Probes(ctx, targetRef)
	}
	var result planner.Result
	if len(probes) > 0 {
		result, err = planner.RunAdaptiveWithProbes(ctx, b, rep, nil, maxSteps, probes, nil)
	} else {
		result, err = planner.RunBounded(ctx, b, rep, nil, maxSteps)
	}
	if err != nil {
		return zero, err
	}

	summary := engine.InvestigationSummary{
		StopReason:      result.StopReason,
		RunbookID:       result.RunbookID,
		HypothesesCount: len(result.Hypotheses),
		StepsRun:        len(result.Steps),
	}
	for _, p := range result.ExternalProbes {
		summary.ExternalProbes = append(summary.ExternalProbes, engine.ProbeSummary{Probe: p.Probe, Results: len(p.Lines), Error: p.Err})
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
