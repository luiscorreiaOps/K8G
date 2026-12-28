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
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ClusterRemediation is one cluster's Collect closure plus the
// remediation Policy/SigningKey/State that 'k8g remediate auto-run' would
// load for it. Signer, when set, signs instead of Key (an external signer). PolicyPath lets Execute re-read the Policy mid-run to detect
// revocation (see reload).
type ClusterRemediation struct {
	Collect      func(ctx context.Context) (domain.Bundle, error)
	Policy       remediation.Policy
	PolicyPath   string
	Key          remediation.SigningKey
	Signer       remediation.Signer
	State        *remediation.State
	ExecutorFile string
	VerifierFile string
	KubeContext  string
	// RemoteEndpoint: see ClusterRemediationConfig.RemoteEndpoint.
	RemoteEndpoint string
	Metrics        remediation.SLOQuerier
	// RequireGuard makes every execution check the policy's cluster guard
	// first (remediation.Clients.RequireClusterGuard).
	RequireGuard bool
}

func (c *ClusterRemediation) reload() (remediation.Policy, error) {
	var p remediation.Policy
	err := remediation.ReadPrivate(c.PolicyPath, &p)
	return p, err
}

// current is the policy one execution runs under: re-read from PolicyPath,
// so a revocation or a narrowed target on disk applies to the next plan
// rather than only after a restart, and Execute's own mid-run re-read
// compares against the same document. Policy is used only when no
// PolicyPath is set (tests); the operator binary always sets it.
func (c *ClusterRemediation) current() (remediation.Policy, error) {
	if c.PolicyPath == "" {
		return c.Policy, nil
	}
	p, err := c.reload()
	if err != nil {
		return remediation.Policy{}, err
	}
	if err := p.Validate(); err != nil {
		return remediation.Policy{}, err
	}
	return p, nil
}

// RemediationPlanReconciler is the only reconciler that changes live cluster
// resources. It follows the CLI auto-run flow (draft, validate, scope,
// connect, AutoApprove, Execute) and adds no approval logic of its own.
//
// A RemediationPlan may only act on its own namespace (see targetNamespace).
// The plan is refused, before anything is collected or drafted, when
// spec.target.namespace names another namespace or when the cluster's
// remediation policy covers another namespace; the drafted target is then
// resolved strictly by (namespace, kind, name) and checked again before
// approval. remediation.Policy.CheckPlan independently refuses to approve a
// plan whose target namespace is not the policy's, so the plan's namespace,
// the policy's namespace and the approved target namespace are always the
// same.
//
// Duplicate execution is prevented at two layers. The terminal-Phase gate in
// Reconcile stops a Rejected plan from being resubmitted to AutoApprove on
// every resync. remediation.State is the durable guarantee: its
// cooldown/budget ledger and nonce-keyed O_CREATE|O_EXCL Consume make
// re-executing the same approval impossible even across a crash.
type RemediationPlanReconciler struct {
	Client client.Client
	// Clusters holds one entry per cluster allowed to remediate, keyed by
	// ClusterConfig.Name. A plan for an investigate-only cluster fails
	// instead of falling back to another cluster's credentials or budget.
	Clusters map[string]*ClusterRemediation
	// DefaultCluster is used when Spec.Target.ClusterRef is empty.
	DefaultCluster string
	// MaxConcurrentReconciles: see controllerOptions.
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

// namePods gives a memory bump the live selector of its target's Pods,
// as 'k8g lab-remediate auto-run' does, so execution may confirm that a
// workload that is down is down because of the OOM the bump fixes
// (remediation's checkBaselineOrOOM) instead of refusing it as an
// unhealthy baseline. The selector is read through a verifier connection
// whose guard permits only the target's GET; execution compares it with
// the live workload again before any change. A target that selects with
// expressions keeps the plan as drafted, under the healthy-baseline rule.
func namePods(ctx context.Context, cluster *ClusterRemediation, policy remediation.Policy, plan actionplan.Plan, now time.Time) (actionplan.Plan, error) {
	scope := remediation.TargetScope{Namespace: plan.Target.Namespace, Kind: plan.Target.Kind, Name: plan.Target.Name, Node: policy.Node}
	probe, err := remediation.ConnectRemote(cluster.ExecutorFile, cluster.VerifierFile, cluster.KubeContext, cluster.RemoteEndpoint, scope)
	if err != nil {
		return plan, errors.New("cannot connect: " + err.Error())
	}
	selector, _, err := remediation.LivePodSelector(ctx, probe, plan.Target.Namespace, plan.Target.Kind, plan.Target.Name)
	if err != nil {
		return plan, errors.New("cannot read the target's Pod selector: " + err.Error())
	}
	if selector == "" {
		return plan, nil
	}
	named := actionplan.WithPodSelector(plan, selector)
	if err := actionplan.Validate(named, now); err != nil {
		return plan, errors.New("invalid plan: " + err.Error())
	}
	return named, nil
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
	case "bump-cpu-limit":
		return actionplan.BuildBumpCPULimit(b, spec.Target.Kind, spec.Target.Name, spec.ContainerName, now)
	case "bump-memory-request":
		return actionplan.BuildBumpMemoryRequest(b, spec.Target.Kind, spec.Target.Name, spec.ContainerName, now)
	case "raise-hpa-max":
		if spec.Target.Kind != "HorizontalPodAutoscaler" {
			return actionplan.Plan{}, errors.New("raise-hpa-max requires a HorizontalPodAutoscaler target")
		}
		return actionplan.BuildRaiseHPAMax(b, spec.Target.Name, now)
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

	// The audit record names the RemediationPlan; who created it is in the
	// API server's own audit log, under the same UID.
	requester := fmt.Sprintf("operator:RemediationPlan %s/%s uid=%s", rp.Namespace, rp.Name, rp.UID)
	phase, digest, message, executed := r.execute(remediation.WithRequester(ctx, requester), rp.Namespace, rp.Spec)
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
	// A plan that ran must not lose its outcome to a write conflict: a
	// retry would reconcile again, and the cooldown would then record an
	// executed change as Rejected. The status is re-applied to the latest
	// object instead.
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var latest engine.RemediationPlan
		if err := r.Client.Get(ctx, req.NamespacedName, &latest); err != nil {
			return err
		}
		latest.Status = next
		return r.Client.Status().Update(ctx, &latest)
	})
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// execute runs namespace check -> draft -> validate -> scope -> connect ->
// approve -> run and returns the terminal Phase to record. namespace is the
// RemediationPlan's own namespace. executed is true once remediation.Execute
// was called, whether or not it succeeded.
// remediationRunTimeout bounds one RemediationPlan from collection to
// verification, as the CLI's auto-run --execution-timeout does by default:
// remediation.Execute refuses to act without a deadline, and a reconcile
// context has none.
const remediationRunTimeout = 90 * time.Second

func (r *RemediationPlanReconciler) execute(ctx context.Context, namespace string, spec engine.RemediationPlanSpec) (phase, digest, message string, executed bool) {
	ctx, cancel := context.WithTimeout(ctx, remediationRunTimeout)
	defer cancel()
	namespace, err := targetNamespace("RemediationPlan", namespace, spec.Target)
	if err != nil {
		return engine.RemediationPhaseRejected, "", err.Error(), false
	}
	cluster, err := r.clusterFor(spec.Target.ClusterRef)
	if err != nil {
		return engine.RemediationPhaseFailed, "", err.Error(), false
	}
	policy, err := cluster.current()
	if err != nil {
		return engine.RemediationPhaseFailed, "", "remediation policy unreadable or invalid: " + err.Error(), false
	}
	if policy.Namespace != namespace {
		return engine.RemediationPhaseRejected, "", fmt.Sprintf("%s: the remediation policy for this cluster covers namespace %q, not the RemediationPlan's namespace %q; create the RemediationPlan in the policy's namespace",
			ReasonPolicyNamespaceMismatch, policy.Namespace, namespace), false
	}
	b, err := cluster.Collect(ctx)
	if err != nil {
		return engine.RemediationPhaseFailed, "", "collect failed: " + err.Error(), false
	}
	if b.Namespace != namespace {
		return engine.RemediationPhaseRejected, "", fmt.Sprintf("%s: the collected snapshot covers namespace %q, not the RemediationPlan's namespace %q",
			ReasonPolicyNamespaceMismatch, b.Namespace, namespace), false
	}
	// now must be taken after Collect: actionplan.Build* rejects a Bundle
	// whose CollectedAt is later than now.
	now := time.Now().UTC()
	plan, err := r.draft(b, spec, now)
	if err != nil {
		return engine.RemediationPhaseFailed, "", "cannot draft plan: " + err.Error(), false
	}
	if plan.Target.Namespace != namespace {
		return engine.RemediationPhaseRejected, "", fmt.Sprintf("%s: the drafted target is in namespace %q, not the RemediationPlan's namespace %q",
			ReasonTargetNamespaceMismatch, plan.Target.Namespace, namespace), false
	}
	if err := actionplan.Validate(plan, now); err != nil {
		return engine.RemediationPhaseFailed, "", "invalid plan: " + err.Error(), false
	}
	digest = actionplan.Digest(plan)
	if plan.Operation == "bump-memory-limit" {
		if plan, err = namePods(ctx, cluster, policy, plan, now); err != nil {
			return engine.RemediationPhaseFailed, digest, err.Error(), false
		}
		digest = actionplan.Digest(plan)
	}

	execScope, err := remediation.ScopeForPlan(plan, policy.Node)
	if err != nil {
		return engine.RemediationPhaseFailed, digest, "cannot scope plan: " + err.Error(), false
	}
	execClients, err := remediation.ConnectRemote(cluster.ExecutorFile, cluster.VerifierFile, cluster.KubeContext, cluster.RemoteEndpoint, execScope)
	if err != nil {
		return engine.RemediationPhaseFailed, digest, "cannot connect: " + err.Error(), false
	}
	execClients.Metrics = cluster.Metrics
	execClients.RequireClusterGuard = cluster.RequireGuard
	// Checked before AutoApprove records the attempt, so a guard that is
	// not applied yet does not spend cooldown or budget.
	if err := remediation.CheckClusterGuard(ctx, execClients, policy); err != nil {
		return engine.RemediationPhaseFailed, digest, "lab action denied at cluster-guard: " + err.Error(), false
	}

	var approval remediation.Approval
	if cluster.Signer != nil {
		approval, err = remediation.AutoApproveWith(ctx, plan, policy, cluster.Signer, cluster.State, execClients.Verifier, execClients.Metrics, now)
	} else {
		approval, err = remediation.AutoApprove(ctx, plan, policy, cluster.Key, cluster.State, execClients.Verifier, execClients.Metrics, now)
	}
	if err != nil {
		return engine.RemediationPhaseRejected, digest, "automatic remediation denied: " + err.Error(), false
	}

	result, runErr := remediation.Execute(ctx, plan, policy, approval, execClients, cluster.State, cluster.reload, false)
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
