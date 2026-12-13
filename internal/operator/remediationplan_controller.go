package operator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/luiscorreiaOps/K8G/internal/remediation"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// RemediationPlanReconciler is the one place in this engine that actually
// changes a live cluster resource. Its Reconcile mirrors
// internal/cli/remediate.go's own autoRun flow exactly (draft -> validate
// -> scope -> connect -> AutoApprove -> Execute), reusing that same
// package's Policy/State for authorization and the SAME verification the
// CLI already relies on -- this reconciler invents no new approval logic
// of its own.
//
// Restart-safety / duplicate-execution-avoidance has TWO independent
// layers, deliberately: (1) this reconciler's own terminal-Phase gate
// below (an efficiency/observability safeguard -- never re-attempt a plan
// whose Generation already reached a terminal Phase); (2) the real,
// durable, crash-safe guarantee is internal/remediation.State itself --
// AutoApprove's cooldown/budget ledger and Execute's nonce-keyed
// O_CREATE|O_EXCL Consume (see internal/remediation/state.go) make a
// genuine double-execution of the identical approval impossible even
// across a process crash, independently of whatever this reconciler does.
// Layer (1) is what actually matters for THIS reconciler's own behavior:
// without it, a terminally Rejected plan (denied by cooldown/budget/SLO)
// would be redrafted and re-submitted to AutoApprove on every single
// resync forever.
// ClusterRemediation bundles one cluster's own Collect closure with the
// exact same remediation.Policy/SigningKey/State authority a CLI
// invocation of 'k8g remediate auto-run' would load for that cluster --
// this reconciler is simply a second, long-running caller of that same
// authority, once per configured cluster. PolicyPath is kept so a fresh
// Policy can be re-read from disk on every reconcile (see reload below),
// exactly mirroring Execute's own mid-run policy-revocation check.
type ClusterRemediation struct {
	Collect      func(ctx context.Context) (domain.Bundle, error)
	Policy       remediation.Policy
	PolicyPath   string
	Key          remediation.SigningKey
	State        *remediation.State
	ExecutorFile string
	VerifierFile string
	KubeContext  string
	Metrics      remediation.SLOQuerier
}

func (c *ClusterRemediation) reload() (remediation.Policy, error) {
	var p remediation.Policy
	err := remediation.ReadPrivate(c.PolicyPath, &p)
	return p, err
}

type RemediationPlanReconciler struct {
	Client client.Client
	// Clusters holds one ClusterRemediation per cluster this operator is
	// allowed to actually remediate, keyed by ClusterConfig.Name. A
	// cluster configured for investigation only (no "remediation" block
	// in --clusters-config) simply has no entry here -- a RemediationPlan
	// targeting it fails clearly (see execute below) rather than silently
	// falling back to some other cluster's credentials/budget.
	Clusters map[string]*ClusterRemediation
	// DefaultCluster is the cluster a RemediationPlan whose own
	// Spec.Target.ClusterRef is empty resolves to.
	DefaultCluster string
	// MaxConcurrentReconciles -- see GuardianPolicyReconciler's own field
	// doc comment and controllerOptions in options.go.
	MaxConcurrentReconciles int
}

func (r *RemediationPlanReconciler) clusterFor(clusterRef string) (*ClusterRemediation, error) {
	if clusterRef == "" {
		clusterRef = r.DefaultCluster
	}
	c, ok := r.Clusters[clusterRef]
	if !ok {
		return nil, fmt.Errorf("remediation not configured for clusterRef %q", clusterRef)
	}
	return c, nil
}

func (r *RemediationPlanReconciler) draft(b domain.Bundle, spec engine.RemediationPlanSpec, now time.Time) (actionplan.Plan, error) {
	switch spec.Operation {
	case "restart":
		return actionplan.BuildRestart(b, spec.Target.Kind, spec.Target.Name, now)
	case "scale-up":
		return actionplan.Build(b, spec.Target.Kind, spec.Target.Name, spec.Replicas, now)
	case "fix-probe":
		return actionplan.BuildProbeFix(b, spec.Target.Kind, spec.Target.Name, spec.ContainerName, now)
	case "bump-memory-limit":
		return actionplan.BuildBumpMemoryLimit(b, spec.Target.Kind, spec.Target.Name, spec.ContainerName, now)
	case "bump-cpu-request":
		return actionplan.BuildBumpCPURequest(b, spec.Target.Kind, spec.Target.Name, spec.ContainerName, now)
	default:
		return actionplan.Plan{}, errors.New("unsupported operation: " + spec.Operation)
	}
}

func (r *RemediationPlanReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var rp engine.RemediationPlan
	if err := r.Client.Get(ctx, req.NamespacedName, &rp); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if rp.Status.ObservedGeneration == rp.Generation &&
		(rp.Status.Phase == engine.RemediationPhaseExecuted ||
			rp.Status.Phase == engine.RemediationPhaseFailed ||
			rp.Status.Phase == engine.RemediationPhaseRejected) {
		return ctrl.Result{}, nil
	}

	next := rp.Status
	next.ObservedGeneration = rp.Generation

	phase, digest, message, executed := r.execute(ctx, rp.Spec)
	next.Phase = phase
	next.Digest = digest
	next.Message = message
	if executed {
		now := metav1.Now()
		next.ExecutedAt = &now
	}

	if next == rp.Status {
		return ctrl.Result{}, nil
	}
	rp.Status = next
	if err := r.Client.Status().Update(ctx, &rp); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// execute runs the full draft -> validate -> scope -> connect -> approve
// -> run sequence and returns the terminal Phase to record. executed is
// true only once internal/remediation.Execute was actually invoked
// (regardless of whether it ultimately succeeded) -- a plan rejected
// before that point (unsupported operation, invalid plan, scope/connect
// failure, AutoApprove denial) never reached live execution at all.
func (r *RemediationPlanReconciler) execute(ctx context.Context, spec engine.RemediationPlanSpec) (phase, digest, message string, executed bool) {
	cluster, err := r.clusterFor(spec.Target.ClusterRef)
	if err != nil {
		return engine.RemediationPhaseFailed, "", err.Error(), false
	}
	b, err := cluster.Collect(ctx)
	if err != nil {
		return engine.RemediationPhaseFailed, "", "collect failed: " + err.Error(), false
	}
	// now is deliberately taken AFTER Collect, never before: every
	// actionplan.Build* function (see draft) rejects a Bundle whose own
	// CollectedAt is after the "now" it validates against (see
	// actionplan.validateSource) -- Collect's real collection timestamp
	// must never be allowed to land after this reconciler's own "now".
	now := time.Now().UTC()
	plan, err := r.draft(b, spec, now)
	if err != nil {
		return engine.RemediationPhaseFailed, "", "cannot draft plan: " + err.Error(), false
	}
	if err := actionplan.Validate(plan, now); err != nil {
		return engine.RemediationPhaseFailed, "", "invalid plan: " + err.Error(), false
	}
	digest = actionplan.Digest(plan)

	execScope, err := remediation.ScopeForPlan(plan, cluster.Policy.Node)
	if err != nil {
		return engine.RemediationPhaseFailed, digest, "cannot scope plan: " + err.Error(), false
	}
	execClients, err := remediation.Connect(cluster.ExecutorFile, cluster.VerifierFile, cluster.KubeContext, execScope)
	if err != nil {
		return engine.RemediationPhaseFailed, digest, "cannot connect: " + err.Error(), false
	}
	execClients.Metrics = cluster.Metrics

	approval, err := remediation.AutoApprove(ctx, plan, cluster.Policy, cluster.Key, cluster.State, execClients.Verifier, execClients.Metrics, now)
	if err != nil {
		return engine.RemediationPhaseRejected, digest, "automatic remediation denied: " + err.Error(), false
	}

	result, runErr := remediation.Execute(ctx, plan, cluster.Policy, approval, execClients, cluster.State, cluster.reload, false)
	if runErr != nil {
		return engine.RemediationPhaseFailed, digest, "lab action " + result.Status + " at " + result.Stage + ": " + runErr.Error(), true
	}
	return engine.RemediationPhaseExecuted, digest, "", true
}

func (r *RemediationPlanReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&engine.RemediationPlan{}).
		WithOptions(controllerOptions(r.MaxConcurrentReconciles)).
		Complete(r)
}
