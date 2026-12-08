package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// SafeTemplate keeps the first executor limited to the inert fixture, not any
// workload someone happens to label as a laboratory object.
func SafeTemplate(d *appsv1.Deployment) error {
	p := d.Spec.Template.Spec
	if len(p.Containers) != 1 || len(p.InitContainers) != 0 || len(p.EphemeralContainers) != 0 || len(p.Volumes) != 0 || p.HostNetwork || p.HostPID || p.HostIPC || p.AutomountServiceAccountToken == nil || *p.AutomountServiceAccountToken {
		return errors.New("only the inert token-free laboratory fixture is supported")
	}
	c := p.Containers[0]
	if c.Name != "app" || c.Image != "busybox:1.37.0" || !reflect.DeepEqual(c.Command, []string{"sleep", "86400"}) || len(c.Args) != 0 || len(c.Env) != 0 || len(c.EnvFrom) != 0 || len(c.VolumeMounts) != 0 || len(c.VolumeDevices) != 0 || len(c.Ports) != 0 || c.Lifecycle != nil || c.LivenessProbe != nil || c.ReadinessProbe != nil || c.StartupProbe != nil {
		return errors.New("container is outside the inert fixture allowlist")
	}
	s := c.SecurityContext
	if s == nil || s.AllowPrivilegeEscalation == nil || *s.AllowPrivilegeEscalation || s.RunAsNonRoot == nil || !*s.RunAsNonRoot || s.ReadOnlyRootFilesystem == nil || !*s.ReadOnlyRootFilesystem || s.Privileged != nil && *s.Privileged || s.Capabilities == nil || len(s.Capabilities.Add) > 0 {
		return errors.New("fixture container security restrictions missing")
	}
	if !reflect.DeepEqual(s.Capabilities.Drop, []corev1.Capability{"ALL"}) || p.SecurityContext == nil || p.SecurityContext.RunAsUser == nil || *p.SecurityContext.RunAsUser != 10000 || len(p.SecurityContext.Sysctls) > 0 || s.RunAsUser != nil && *s.RunAsUser != 10000 {
		return errors.New("fixture process isolation rejected")
	}
	if len(c.Resources.Requests) != 2 || len(c.Resources.Limits) != 2 || c.Resources.Requests.Cpu().Cmp(resource.MustParse("10m")) != 0 || c.Resources.Requests.Memory().Cmp(resource.MustParse("8Mi")) != 0 || c.Resources.Limits.Cpu().Cmp(resource.MustParse("100m")) != 0 || c.Resources.Limits.Memory().Cmp(resource.MustParse("32Mi")) != 0 {
		return errors.New("fixture resource budget rejected")
	}
	return nil
}

func exactChange(after, before *appsv1.Deployment, expected *appsv1.DeploymentSpec) bool {
	return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil && domain.Hash(after.Spec) == domain.Hash(expected) && domain.Hash(after.Labels) == domain.Hash(before.Labels) && domain.Hash(after.Annotations) == domain.Hash(before.Annotations) && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
}

type Result struct {
	ApprovalVerified    bool      `json:"approvalVerified"`
	IdentitiesVerified  bool      `json:"identitiesVerified"`
	ApproverKeyID       string    `json:"approverKeyID,omitempty"`
	ApprovalNonce       string    `json:"approvalNonce,omitempty"`
	VerificationSamples int       `json:"verificationSamples"`
	Version             string    `json:"version"`
	AttemptID           string    `json:"attemptID"`
	PlanID              string    `json:"planID"`
	PolicyDigest        string    `json:"policyDigest"`
	Status              string    `json:"status"`
	Stage               string    `json:"stage"`
	StartedAt           time.Time `json:"startedAt"`
	FinishedAt          time.Time `json:"finishedAt,omitempty"`
	Executor            string    `json:"executor"`
	Verifier            string    `json:"verifier"`
	DryRunPassed        bool      `json:"dryRunPassed"`
	ApplyAttempted      bool      `json:"applyAttempted"`
	Verified            bool      `json:"verified"`
	ObservedReplicas    int32     `json:"observedReplicas"`
	AvailableReplicas   int32     `json:"availableReplicas"`
	Detail              string    `json:"detail,omitempty"`
}

// CheckEnvironment deliberately rejects nonempty control objects instead of
// pretending to implement general PDB/HPA/quota or GitOps policy evaluation.
func CheckEnvironment(ctx context.Context, c Clients) error {
	ns, err := c.Verifier.CoreV1().Namespaces().Get(ctx, Namespace, metav1.GetOptions{})
	if err != nil || ns.Labels["k8g.io/action-lab"] != "true" || ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return errors.New("dedicated action-lab namespace not verified")
	}
	node, err := c.Verifier.CoreV1().Nodes().Get(ctx, "k8g-lab-control-plane", metav1.GetOptions{})
	if err != nil || node.Labels["kubernetes.io/hostname"] != "k8g-lab-control-plane" {
		return errors.New("dedicated kind lab node not verified")
	}
	opts := metav1.ListOptions{Limit: 1}
	pdb, err := c.Verifier.PolicyV1().PodDisruptionBudgets(Namespace).List(ctx, opts)
	if err != nil || len(pdb.Items) != 0 || pdb.Continue != "" {
		return errors.New("PDB coverage unavailable or nonempty; laboratory policy denies")
	}
	hpa, err := c.Verifier.AutoscalingV2().HorizontalPodAutoscalers(Namespace).List(ctx, opts)
	if err != nil || len(hpa.Items) != 0 || hpa.Continue != "" {
		return errors.New("HPA coverage unavailable or nonempty; laboratory policy denies")
	}
	quotas, err := c.Verifier.CoreV1().ResourceQuotas(Namespace).List(ctx, opts)
	if err != nil || len(quotas.Items) != 0 || quotas.Continue != "" {
		return errors.New("quota coverage unavailable or nonempty; laboratory policy denies")
	}
	limits, err := c.Verifier.CoreV1().LimitRanges(Namespace).List(ctx, opts)
	if err != nil || len(limits.Items) != 0 || limits.Continue != "" {
		return errors.New("LimitRange coverage unavailable or nonempty; laboratory policy denies")
	}
	return nil
}
func checkDeployment(d *appsv1.Deployment, p Policy, plan actionplan.Plan) error {
	if err := SafeTemplate(d); err != nil {
		return err
	}
	if d.Namespace != Namespace || d.Name != Deployment || string(d.UID) != plan.Target.UID || d.ResourceVersion != plan.Target.ResourceVersion || d.Spec.Replicas == nil || int64(*d.Spec.Replicas) != plan.BeforeReplicas || d.DeletionTimestamp != nil {
		return errors.New("target UID, version or replicas changed; replan required")
	}
	if d.Labels["k8g.io/action-lab"] != "true" || len(d.OwnerReferences) != 0 || d.Spec.Paused || domain.Hash(d.Spec.Template) != p.TemplateDigest {
		return errors.New("target ownership, template or lab opt-in rejected")
	}
	for _, key := range []string{"app.kubernetes.io/managed-by", "argocd.argoproj.io/instance", "kustomize.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/name"} {
		if d.Labels[key] != "" {
			return errors.New("managed workload is outside laboratory policy")
		}
	}
	for _, key := range []string{"argocd.argoproj.io/tracking-id", "meta.helm.sh/release-name", "kustomize.toolkit.fluxcd.io/name"} {
		if d.Annotations[key] != "" {
			return errors.New("managed workload is outside laboratory policy")
		}
	}
	if d.Status.ObservedGeneration < d.Generation || d.Status.AvailableReplicas != *d.Spec.Replicas || d.Status.ReadyReplicas != *d.Spec.Replicas || d.Status.UpdatedReplicas != *d.Spec.Replicas {
		return errors.New("baseline workload is not fully available and observed")
	}
	return nil
}

// Execute never retries a write or rolls back. Failed/unknown attempts consume
// approval; a fresh plan and approval are required after investigating the result.
func Execute(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, c Clients, state *State, reload func() (Policy, error), dryRunOnly bool) (result Result, err error) {
	id, idErr := randomID()
	if idErr != nil {
		return Result{}, idErr
	}
	result = Result{Version: "k8g-lab-execution-v1", AttemptID: id, PlanID: plan.ID, PolicyDigest: policy.Digest(), Status: "denied", Stage: "authorization", StartedAt: time.Now().UTC(), Executor: Executor, Verifier: Verifier}
	if !dryRunOnly {
		if hexID(approval.ApproverKeyID, 64) {
			result.ApproverKeyID = approval.ApproverKeyID
		}
		if hexID(approval.Nonce, 32) {
			result.ApprovalNonce = approval.Nonce
		}
	}
	fail := func(stage, detail string) (Result, error) {
		result.Stage = stage
		result.Detail = detail
		return result, errors.New(detail)
	}
	if state == nil {
		return fail("audit", "private persistent audit state required")
	}
	if state.id != policy.StateID {
		return fail("audit", "state identity does not match policy")
	}
	if err = state.Audit(result, "intent"); err != nil {
		return fail("audit", "cannot persist intent; no request sent")
	}
	defer func() {
		result.FinishedAt = time.Now().UTC()
		if auditErr := state.Audit(result, "result"); auditErr != nil {
			result.Status = "audit-failed"
			result.Detail = "cannot persist final audit; inspect actual state before any retry"
			err = errors.New(result.Detail)
		}
	}()
	if _, ok := ctx.Deadline(); !ok {
		return fail("budget", "execution requires a finite deadline")
	}
	if err = policy.CheckPlan(plan, time.Now().UTC()); err != nil {
		return fail("authorization", err.Error())
	}
	if c.Cluster != policy.Cluster {
		return fail("authorization", "connected cluster differs from policy")
	}
	if !dryRunOnly {
		if err = VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
			return fail("authorization", err.Error())
		}
		result.ApprovalVerified = true
		if err = state.Consume(approval); err != nil {
			return fail("nonce", err.Error())
		}
	}
	unlock, lockErr := state.Lock(policy.Cluster)
	if lockErr != nil {
		return fail("lock", lockErr.Error())
	}
	defer unlock()
	if err = c.VerifyIdentities(ctx); err != nil {
		return fail("identity", err.Error())
	}
	result.IdentitiesVerified = true
	if err = CheckEnvironment(ctx, c); err != nil {
		return fail("precheck", err.Error())
	}
	before, getErr := c.Verifier.AppsV1().Deployments(Namespace).Get(ctx, Deployment, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err = checkDeployment(before, policy, plan); err != nil {
		return fail("precheck", err.Error())
	}
	expected := before.Spec.DeepCopy()
	replicas := int32(plan.AfterReplicas)
	expected.Replicas = &replicas
	patch, _ := json.Marshal(plan.Patch)
	simulated, patchErr := c.Executor.AppsV1().Deployments(Namespace).Patch(ctx, Deployment, types.JSONPatchType, patch, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: "k8g-lab-executor"})
	if patchErr != nil || !exactChange(simulated, before, expected) {
		return fail("dry-run", "server dry-run failed or returned an unexpected change")
	}
	result.DryRunPassed = true
	currentPolicy, policyErr := reload()
	if policyErr != nil || currentPolicy.Digest() != policy.Digest() || currentPolicy.Validate() != nil {
		return fail("revalidation", "policy changed, disabled or unreadable")
	}
	if err = CheckEnvironment(ctx, c); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().Deployments(Namespace).Get(ctx, Deployment, metav1.GetOptions{})
	if getErr != nil {
		return fail("revalidation", "cannot re-read target")
	}
	if err = checkDeployment(current, policy, plan); err != nil {
		return fail("revalidation", err.Error())
	}
	if dryRunOnly {
		result.Status = "dry-run-passed"
		result.Stage = "complete"
		return result, nil
	}
	if err = VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
		return fail("revalidation", err.Error())
	}
	result.Stage = "apply"
	result.ApplyAttempted = true
	if err = state.Audit(result, "before-apply"); err != nil {
		result.ApplyAttempted = false
		return fail("audit", "cannot persist pre-apply audit; no live patch sent")
	}
	applied, patchErr := c.Executor.AppsV1().Deployments(Namespace).Patch(ctx, Deployment, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: "k8g-lab-executor"})
	if patchErr != nil || !exactChange(applied, before, expected) {
		result.Status = "apply-outcome-unknown"
		return fail("apply", "write result uncertain; do not retry or roll back automatically")
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		latest, policyErr := reload()
		if policyErr != nil || latest.Digest() != policy.Digest() || latest.Validate() != nil {
			return fail("verification", "policy disabled or changed after apply; no automatic recovery")
		}
		observed, verifyErr := c.Verifier.AppsV1().Deployments(Namespace).Get(ctx, Deployment, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !exactChange(observed, before, expected) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.Replicas
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.AvailableReplicas
		if observed.Status.ObservedGeneration >= applied.Generation && observed.Status.Replicas == replicas && observed.Status.UpdatedReplicas == replicas && observed.Status.ReadyReplicas == replicas && observed.Status.AvailableReplicas == replicas && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return result, nil
			}
		} else {
			stable = 0
		}
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fail("verification", "verification deadline or cancellation; no automatic recovery")
		case <-timer.C:
		}
	}
	return fail("verification", fmt.Sprintf("verification request budget exhausted after %d observations", 60))
}
