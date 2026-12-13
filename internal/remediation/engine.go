package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
)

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
	// PrevHash chains this audit record to the exact bytes of whichever
	// audit-*.json record was written immediately before it in this same
	// State's own directory (sha256 hex, empty only for the very first
	// record ever written to a fresh state) -- see State.Audit. Altering
	// or removing any one historical file breaks the NEXT record's own
	// PrevHash match, a real tamper-evidence property, not just an
	// append-only write discipline (already enforced separately by
	// State.write's O_EXCL).
	PrevHash string `json:"prevHash,omitempty"`
	// BreakGlass/Reason mirror the Approval this attempt consumed (see
	// approval.go's BreakGlassSign) -- persisted into the hash-chained
	// audit trail so a human reviewing it can immediately see which
	// attempts bypassed the normal human-review channel and why, without
	// needing to separately correlate a now-consumed Approval file.
	BreakGlass bool   `json:"breakGlass,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// RecoveryStatus/RolledBack are set only when an apply's outcome could
	// not be confirmed from the apply call's own response and the engine
	// had to independently re-observe the target before taking any new
	// action (see runDeployment/runStatefulSet/runDaemonSet's own recovery
	// branch): "confirmed-applied" (the write had in fact already
	// succeeded; execution proceeds into the normal verification loop as
	// if nothing had gone wrong), "confirmed-not-applied" (the write never
	// took effect; the target is still byte-identical to the pre-apply
	// baseline, nothing to roll back) or "divergent" (the target matches
	// neither the expected nor the prior state -- the one case a rollback
	// is even considered, and only if Approval.AllowRollback was already
	// true before this apply was ever attempted).
	RecoveryStatus string `json:"recoveryStatus,omitempty"`
	RolledBack     bool   `json:"rolledBack,omitempty"`
}

// SafeTemplate enforces real, generic pod-template safety properties --
// no host namespace access, no automounted ServiceAccount token, every
// container non-root/non-privileged/no-privilege-escalation with every
// capability dropped and none added, no hostPath volumes. This replaced
// an earlier version that allowlisted one single exact fixture container
// byte-for-byte; that was appropriate for this project's very first,
// maximally narrow executor, but genuinely generalizing to operator-
// configured targets (see Policy/Target) means enforcing real safety
// PROPERTIES instead of one exact shape.
func SafeTemplate(spec corev1.PodTemplateSpec) error {
	p := spec.Spec
	if p.HostNetwork || p.HostPID || p.HostIPC {
		return errors.New("host namespace access is never permitted for a lab-managed template")
	}
	if p.AutomountServiceAccountToken == nil || *p.AutomountServiceAccountToken {
		return errors.New("pod template must explicitly set automountServiceAccountToken: false")
	}
	for _, c := range append(append([]corev1.Container{}, p.InitContainers...), p.Containers...) {
		s := c.SecurityContext
		if s == nil || s.AllowPrivilegeEscalation == nil || *s.AllowPrivilegeEscalation || s.RunAsNonRoot == nil || !*s.RunAsNonRoot || (s.Privileged != nil && *s.Privileged) || (s.RunAsUser != nil && *s.RunAsUser == 0) {
			return errors.New("every container must run non-root, non-privileged, without privilege escalation")
		}
		if s.Capabilities == nil || !reflect.DeepEqual(s.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(s.Capabilities.Add) > 0 {
			return errors.New("every container must drop ALL capabilities and add none")
		}
	}
	for _, v := range p.Volumes {
		if v.HostPath != nil {
			return errors.New("hostPath volumes are never permitted for a lab-managed template")
		}
	}
	return nil
}

// CheckEnvironment evaluates real policy health signals in namespace,
// scoped to a plan whose requested effect is captured by afterReplicas
// (0 for a non-scale operation, i.e. restart) and, when known, the exact
// pod template (podLabels/containers, containers covering both init and
// regular containers) this plan's patch produces:
//   - A HorizontalPodAutoscaler present during a scale-up is evaluated
//     for real: the requested replica count must fall within that HPA's
//     own [min,max] bounds, not just "no HPA may exist at all."
//   - PodDisruptionBudget is evaluated for real when podLabels is known:
//     scale-up never reduces availability so PDBs are never a blocker for
//     it; for any other operation, only a PDB whose own selector actually
//     matches this target's pods can block it, and only when that PDB
//     currently allows zero further disruptions (see checkPDBSafety).
//     When podLabels is nil (no live target data yet -- the generic,
//     pre-target-read precheck call sites), any PDB presence is still
//     denied outright: this is the one place that conservative fallback
//     remains, and deliberately so, not an oversight.
//   - LimitRange is evaluated for real when containers is known: every
//     applicable namespace LimitRange item must be a Container-scoped
//     cpu/memory min/max this project can check against explicit
//     requests/limits on every container (see checkLimitRangeSafety);
//     anything it cannot confidently evaluate (a Pod-scoped item, a
//     limit/request ratio, a resource it doesn't model, or a container
//     missing an explicit value a bound applies to) is denied outright
//     rather than guessed at. When containers is nil, any LimitRange
//     presence is denied outright, the same conservative fallback as PDB
//     above.
//   - ResourceQuota is evaluated for real: if one applies, a scale-up's
//     additional projected requests (this target's own existing per-Pod
//     requests, summed from containers) must fit within its remaining
//     requests.cpu/requests.memory headroom.
func CheckEnvironment(ctx context.Context, c Clients, namespace string, afterReplicas int64, podLabels map[string]string, containers []corev1.Container, nodeName string) error {
	ns, err := c.Verifier.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil || ns.Labels["k8g.io/action-lab"] != "true" || ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return errors.New("dedicated action-lab namespace not verified")
	}
	node, err := c.Verifier.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil || node.Labels["kubernetes.io/hostname"] != nodeName {
		return errors.New("dedicated kind lab node not verified")
	}
	// opts carries Limit: 1 for every one of these namespace-scoped
	// precheck lists (PDB/LimitRange/ResourceQuota below, HPA already did)
	// because the lab transport guard (client.go's guard.RoundTrip) only
	// ever allows a GET against these four paths when the query is
	// exactly "limit=1" -- any List call here that omits it is denied
	// outright by the guard in the real lab-remediate flow, independent
	// of RBAC.
	opts := metav1.ListOptions{Limit: 1}
	pdb, err := c.Verifier.PolicyV1().PodDisruptionBudgets(namespace).List(ctx, opts)
	if err != nil || pdb.Continue != "" {
		return errors.New("PDB coverage unavailable; laboratory policy denies")
	}
	if len(pdb.Items) != 0 {
		if podLabels == nil {
			return errors.New("PDB coverage unavailable or nonempty; laboratory policy denies")
		}
		if err := checkPDBSafety(pdb.Items, podLabels, afterReplicas); err != nil {
			return err
		}
	}
	hpa, err := c.Verifier.AutoscalingV2().HorizontalPodAutoscalers(namespace).List(ctx, metav1.ListOptions{Limit: 1})
	if err != nil || hpa.Continue != "" {
		return errors.New("HPA coverage unavailable; laboratory policy denies")
	}
	if len(hpa.Items) != 0 {
		if afterReplicas <= 0 {
			return errors.New("an HPA governs this namespace; laboratory policy denies non-scale operations alongside it")
		}
		for _, h := range hpa.Items {
			if err := checkHPABounds(h, afterReplicas); err != nil {
				return err
			}
		}
	}
	limits, err := c.Verifier.CoreV1().LimitRanges(namespace).List(ctx, opts)
	if err != nil || limits.Continue != "" {
		return errors.New("LimitRange coverage unavailable; laboratory policy denies")
	}
	if len(limits.Items) != 0 {
		if containers == nil {
			return errors.New("LimitRange coverage unavailable or nonempty; laboratory policy denies")
		}
		if err := checkLimitRangeSafety(limits.Items, containers); err != nil {
			return err
		}
	}
	quotas, err := c.Verifier.CoreV1().ResourceQuotas(namespace).List(ctx, opts)
	if err != nil || quotas.Continue != "" {
		return errors.New("quota coverage unavailable; laboratory policy denies")
	}
	if len(quotas.Items) != 0 {
		if afterReplicas <= 0 {
			return errors.New("a ResourceQuota governs this namespace; laboratory policy denies non-scale operations alongside it")
		}
		estimatedPodCPU, estimatedPodMemory := podRequestsFootprint(containers)
		if estimatedPodCPU == "" && estimatedPodMemory == "" {
			return errors.New("ResourceQuota coverage present; laboratory policy denies without an estimated resource footprint")
		}
		if err := checkQuotaHeadroom(quotas.Items[0], estimatedPodCPU, estimatedPodMemory); err != nil {
			return err
		}
	}
	return nil
}

// checkPDBSafety denies an operation if a PodDisruptionBudget whose own
// selector matches this target's pods currently allows zero further
// disruptions. A scale-up never reduces availability, so it is never
// denied here regardless of what PDBs exist; every other operation
// (restart, fix-probe, bump-memory-limit, scale-down) replaces or removes
// pods and so is denied when a matching PDB has no disruption slack left.
// A PDB whose selector does not match this target's pods at all is
// irrelevant and never considered. An unparsable or absent selector
// matches nothing (labels.Nothing() semantics), the same as a genuinely
// irrelevant PDB -- not treated as an error.
func checkPDBSafety(pdbs []policyv1.PodDisruptionBudget, podLabels map[string]string, afterReplicas int64) error {
	if afterReplicas > 0 {
		return nil
	}
	set := labels.Set(podLabels)
	for _, p := range pdbs {
		sel, err := metav1.LabelSelectorAsSelector(p.Spec.Selector)
		if err != nil {
			return fmt.Errorf("PodDisruptionBudget %q has an unparsable selector; laboratory policy denies", p.Name)
		}
		if !sel.Matches(set) {
			continue
		}
		if p.Status.DisruptionsAllowed <= 0 {
			return fmt.Errorf("PodDisruptionBudget %q allows zero further disruptions for this target's pods", p.Name)
		}
	}
	return nil
}

// checkLimitRangeSafety denies an operation unless every LimitRange item
// in the namespace is one this project can confidently evaluate (a
// Container-scoped cpu/memory min/max, nothing else) and every container
// genuinely satisfies it. Pod-scoped items, limit/request-ratio bounds,
// and any resource name other than cpu/memory are denied outright --
// correctly evaluating those requires replicating apiserver admission
// defaulting logic this project does not implement. containers is
// expected to cover both init and regular containers -- a Container-
// scoped LimitRange item applies to each of them individually.
func checkLimitRangeSafety(limitRanges []corev1.LimitRange, containers []corev1.Container) error {
	for _, lr := range limitRanges {
		for _, item := range lr.Spec.Limits {
			if item.Type != corev1.LimitTypeContainer {
				return fmt.Errorf("LimitRange %q scopes a limit outside Container; laboratory policy denies", lr.Name)
			}
			if len(item.MaxLimitRequestRatio) != 0 {
				return fmt.Errorf("LimitRange %q sets a limit/request ratio bound; laboratory policy denies", lr.Name)
			}
			for name := range item.Min {
				if name != corev1.ResourceCPU && name != corev1.ResourceMemory {
					return fmt.Errorf("LimitRange %q bounds %s, which laboratory policy does not evaluate", lr.Name, name)
				}
			}
			for name := range item.Max {
				if name != corev1.ResourceCPU && name != corev1.ResourceMemory {
					return fmt.Errorf("LimitRange %q bounds %s, which laboratory policy does not evaluate", lr.Name, name)
				}
			}
			for _, c := range containers {
				if err := checkContainerAgainstLimitRangeItem(c, item); err != nil {
					return fmt.Errorf("LimitRange %q: %w", lr.Name, err)
				}
			}
		}
	}
	return nil
}

// checkContainerAgainstLimitRangeItem denies unless the container has an
// EXPLICIT request/limit to compare against every Min/Max this item
// bounds -- a missing explicit value would only be resolved by apiserver
// defaulting (item.Default/DefaultRequest, or request-from-limit and
// vice versa), which this project does not replicate; denying outright
// there keeps this check honest about what it actually verified rather
// than guessing at a default it never computed.
func checkContainerAgainstLimitRangeItem(c corev1.Container, item corev1.LimitRangeItem) error {
	for _, res := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
		min, hasMin := item.Min[res]
		max, hasMax := item.Max[res]
		if !hasMin && !hasMax {
			continue
		}
		req, hasReq := c.Resources.Requests[res]
		lim, hasLim := c.Resources.Limits[res]
		if hasMin {
			if !hasReq {
				return fmt.Errorf("container %q has no explicit %s request to evaluate against a minimum", c.Name, res)
			}
			if req.Cmp(min) < 0 {
				return fmt.Errorf("container %q requests %s below minimum %s", c.Name, res, min.String())
			}
			if hasLim && lim.Cmp(min) < 0 {
				return fmt.Errorf("container %q limits %s below minimum %s", c.Name, res, min.String())
			}
		}
		if hasMax {
			if !hasLim {
				return fmt.Errorf("container %q has no explicit %s limit to evaluate against a maximum", c.Name, res)
			}
			if lim.Cmp(max) > 0 {
				return fmt.Errorf("container %q limits %s above maximum %s", c.Name, res, max.String())
			}
		}
	}
	return nil
}

// podRequestsFootprint sums every container's own requests.cpu and
// requests.memory into the real, current per-Pod footprint one more
// replica of this exact template would add -- replacing a caller-guessed
// estimate with the target's own live data. Passing both init and
// regular containers sums both together, a deliberate overestimate of
// the real Kubernetes scheduling formula (effectively
// max(sum(regular), max(init))): safe because it only makes this check
// MORE likely to deny, never less. A resource nobody in containers
// requests at all comes back "" (nothing to compare), the same signal
// checkQuotaHeadroom already treats as "skip this resource."
func podRequestsFootprint(containers []corev1.Container) (cpu, memory string) {
	var totalCPU, totalMemory apiresource.Quantity
	var sawCPU, sawMemory bool
	for _, c := range containers {
		if q, ok := c.Resources.Requests[corev1.ResourceCPU]; ok {
			totalCPU.Add(q)
			sawCPU = true
		}
		if q, ok := c.Resources.Requests[corev1.ResourceMemory]; ok {
			totalMemory.Add(q)
			sawMemory = true
		}
	}
	if sawCPU {
		cpu = totalCPU.String()
	}
	if sawMemory {
		memory = totalMemory.String()
	}
	return cpu, memory
}

// checkHPABounds denies a scale-up whose requested replica count falls
// outside an HPA's own min/max for this namespace -- the HPA would
// simply fight (or reject, depending on its own controller behavior) a
// replica count it does not itself consider valid.
func checkHPABounds(h autoscalingv2.HorizontalPodAutoscaler, afterReplicas int64) error {
	min := int64(1)
	if h.Spec.MinReplicas != nil {
		min = int64(*h.Spec.MinReplicas)
	}
	max := int64(h.Spec.MaxReplicas)
	if afterReplicas < min || afterReplicas > max {
		return fmt.Errorf("requested replicas fall outside HorizontalPodAutoscaler %q's own [%d,%d] bounds", h.Name, min, max)
	}
	return nil
}

// checkQuotaHeadroom denies a scale-up if one additional Pod at the given
// estimated resource footprint would exceed this quota's own
// requests.cpu/requests.memory hard limit -- a real, bounded evaluation
// (not "no quota may exist"), deliberately conservative: it assumes the
// whole +1 replica's worth of requests must fit in whatever headroom
// remains right now, with no attempt to account for requests that may be
// released concurrently. Empty estimates skip that specific resource's
// check (nothing to compare).
func checkQuotaHeadroom(q corev1.ResourceQuota, estimatedCPU, estimatedMemory string) error {
	for _, item := range []struct {
		name      corev1.ResourceName
		estimated string
	}{{corev1.ResourceRequestsCPU, estimatedCPU}, {corev1.ResourceRequestsMemory, estimatedMemory}} {
		if item.estimated == "" {
			continue
		}
		hard, hasHard := q.Status.Hard[item.name]
		if !hasHard {
			continue
		}
		used := q.Status.Used[item.name]
		add, err := apiresource.ParseQuantity(item.estimated)
		if err != nil {
			return errors.New("cannot evaluate quota headroom: invalid estimated resource request")
		}
		projected := used.DeepCopy()
		projected.Add(add)
		if projected.Cmp(hard) > 0 {
			return fmt.Errorf("ResourceQuota %q has no headroom left for %s (used %s + projected %s > hard %s)", q.Name, item.name, used.String(), add.String(), hard.String())
		}
	}
	return nil
}

// checkBaselineHealth denies acting on a workload that is not yet fully
// rolled out and observed -- acting (scale or restart) on top of an
// already-unhealthy or not-yet-converged baseline makes the eventual
// verification result meaningless (it could never distinguish "my change
// didn't take" from "it was already broken before I touched it"). want is
// nil for a Kind/op with no meaningful replica target to compare against.
func checkBaselineHealth(observedGeneration, generation int64, available, ready, updated int32, want *int32) error {
	if observedGeneration < generation {
		return errors.New("baseline workload is not fully observed")
	}
	if want != nil && (available != *want || ready != *want || updated != *want) {
		return errors.New("baseline workload is not fully available")
	}
	return nil
}

// checkProbeFixPrecondition re-verifies, directly against the LIVE
// container array this run is about to patch, the exact same baseline
// actionplan.BuildProbeFix itself required: the container still exists at
// this exact index, under this exact name, with a liveness probe still
// configured at this exact failureThreshold. domain.Hash(before.Spec.
// Template) != target.TemplateDigest (checked independently, just before
// this) already implies all of this by construction -- this is
// deliberate defense in depth (this project's own "never trust a single
// check" discipline), and it is also what keeps the mutate closure below
// panic-free (an out-of-bounds index or a nil LivenessProbe would
// otherwise be a nil-pointer/index-out-of-range panic, not a clean
// typed-result failure).
func checkProbeFixPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	if c.LivenessProbe == nil || c.LivenessProbe.FailureThreshold != plan.BeforeFailureThreshold {
		return errors.New("liveness probe failureThreshold changed; replan required")
	}
	return nil
}

// checkMemoryBumpPrecondition is checkProbeFixPrecondition's exact
// counterpart for "bump-memory-limit": re-verifies, directly against the
// LIVE container array this run is about to patch, that the container
// still exists at this exact index, under this exact name, with a memory
// limit still numerically equal (Cmp, not string equality -- "512Mi" and
// "536870912" are the same quantity) to the baseline this plan was built
// against. Kept panic-free for the exact same reason
// checkProbeFixPrecondition is: an out-of-bounds index or a nil Limits map
// would otherwise be an index-out-of-range/nil-map-read panic inside the
// mutate closure below, not a clean typed-result failure.
func checkMemoryBumpPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	before, err := apiresource.ParseQuantity(plan.BeforeMemoryLimit)
	if err != nil {
		return errors.New("plan has no valid prior memory limit")
	}
	live, ok := c.Resources.Limits[corev1.ResourceMemory]
	if !ok || live.Cmp(before) != 0 {
		return errors.New("memory limit changed; replan required")
	}
	return nil
}

// checkCPUBumpPrecondition is checkMemoryBumpPrecondition's exact
// counterpart for "bump-cpu-request": re-verifies, directly against the
// LIVE container array this run is about to patch, that the container
// still exists at this exact index, under this exact name, with a CPU
// request still numerically equal (Cmp, not string equality -- "500m" and
// "0.5" are the same quantity) to the baseline this plan was built
// against. Kept panic-free for the exact same reason
// checkMemoryBumpPrecondition is.
func checkCPUBumpPrecondition(plan actionplan.Plan, containers []corev1.Container) error {
	if plan.ContainerIndex < 0 || plan.ContainerIndex >= len(containers) {
		return errors.New("container index no longer exists; replan required")
	}
	c := containers[plan.ContainerIndex]
	if c.Name != plan.ContainerName {
		return errors.New("container at this index no longer matches; replan required")
	}
	before, err := apiresource.ParseQuantity(plan.BeforeCPURequest)
	if err != nil {
		return errors.New("plan has no valid prior CPU request")
	}
	live, ok := c.Resources.Requests[corev1.ResourceCPU]
	if !ok || live.Cmp(before) != 0 {
		return errors.New("CPU request changed; replan required")
	}
	return nil
}

// withoutKey strips one key before comparing an object's own
// metadata.annotations: both the Deployment controller
// (deployment.kubernetes.io/revision, bumped on every spec.template change
// that creates a new ReplicaSet revision) and the DaemonSet controller/API
// server (deprecated.daemonset.template.generation, bumped on every
// spec.template change) mutate a bookkeeping annotation on the object
// itself as a legitimate side effect of exactly the kind of change this
// package's own restart/scale operations make -- confirmed live against
// kind-k8g-lab for both. Treating either as "the object changed out from
// under us" would make this safety check reject every legitimate restart.
// StatefulSet has no equivalent (its revision bookkeeping lives in
// status.currentRevision/updateRevision and ControllerRevision objects, not
// in its own metadata.annotations), so it keeps the plain, unstripped
// comparison.
func withoutKey(m map[string]string, key string) map[string]string {
	if m[key] == "" {
		return m
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}

// allContainers returns a template's init and regular containers
// combined, the "containers" shape CheckEnvironment/checkLimitRangeSafety/
// podRequestsFootprint expect (see their own doc comments for why both
// kinds matter to each).
func allContainers(t corev1.PodTemplateSpec) []corev1.Container {
	return append(append([]corev1.Container{}, t.Spec.InitContainers...), t.Spec.Containers...)
}

func checkDaemonSetHealth(s appsv1.DaemonSetStatus, generation int64) error {
	if s.ObservedGeneration < generation {
		return errors.New("baseline workload is not fully observed")
	}
	if s.NumberAvailable != s.DesiredNumberScheduled || s.NumberReady != s.DesiredNumberScheduled || s.UpdatedNumberScheduled != s.DesiredNumberScheduled {
		return errors.New("baseline workload is not fully available")
	}
	return nil
}

// checkOwnershipAndGitOps is shared across all three Kinds: the lab
// opt-in label must be present, the object must have no OwnerReferences
// of its own (so this project's own executor remains the sole manager of
// its lifecycle shape within the lab), and it must not carry any known
// GitOps/Helm ownership marker (defense in depth: internal/actionplan
// already refuses to draft a GitOps-managed plan at all, but Validate
// re-checks independently, and this is that same discipline one layer
// further down, against the live object rather than a stale baseline).
func checkOwnershipAndGitOps(labels, annotations map[string]string, owners []metav1.OwnerReference) error {
	if labels["k8g.io/action-lab"] != "true" || len(owners) != 0 {
		return errors.New("target ownership or lab opt-in rejected")
	}
	for _, key := range domain.GitOpsLabelKeys {
		if labels[key] != "" {
			return errors.New("managed workload is outside laboratory policy")
		}
	}
	for _, key := range []string{"argocd.argoproj.io/tracking-id", "meta.helm.sh/release-name", "kustomize.toolkit.fluxcd.io/name"} {
		if annotations[key] != "" {
			return errors.New("managed workload is outside laboratory policy")
		}
	}
	return nil
}

// revalidate re-checks everything that could have changed between the
// dry-run and the real apply: the policy itself (still enabled, same
// digest) and the live environment (HPA/PDB/quota/LimitRange/namespace/
// node), exactly mirroring the dry-run-time checks -- this is the same
// "never trust a single check, especially across two separate API calls"
// discipline the rest of this package already applies.
func revalidate(ctx context.Context, c Clients, policy Policy, reload func() (Policy, error), afterReplicas int64, podLabels map[string]string, containers []corev1.Container) error {
	if err := checkPolicyStillValid(policy, reload); err != nil {
		return err
	}
	return CheckEnvironment(ctx, c, policy.Namespace, afterReplicas, podLabels, containers, policy.Node)
}

// checkPolicyStillValid is the cheap half of revalidate, with no API calls
// of its own -- used repeatedly inside the post-apply verification polling
// loop (unlike the one-time pre-apply revalidate, which still also re-runs
// the full, request-budget-consuming CheckEnvironment). A write has already
// happened by the time that loop runs, so there is nothing left to safely
// deny on environment grounds; only "is this policy still the one the
// operator/approver actually authorized" remains meaningful to keep
// checking on every poll, and the transport guard's own fixed per-
// connection call budget (see client.go's guard.calls) means a real
// CheckEnvironment call on every one of up to 60 polls would exhaust it
// long before verification could ever stabilize.
func checkPolicyStillValid(policy Policy, reload func() (Policy, error)) error {
	currentPolicy, err := reload()
	if err != nil || currentPolicy.Digest() != policy.Digest() || currentPolicy.Validate() != nil {
		return errors.New("policy changed, disabled or unreadable")
	}
	return nil
}
func waitTick(ctx context.Context) error {
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errors.New("verification deadline or cancellation; no automatic recovery")
	case <-timer.C:
		return nil
	}
}

const fieldManager = "k8g-lab-executor"

func dryRunOptions() metav1.PatchOptions {
	return metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: fieldManager}
}
func applyOptions() metav1.PatchOptions { return metav1.PatchOptions{FieldManager: fieldManager} }

type failFunc = func(stage, detail string) (Result, error)

// Execute never retries a write or rolls back. Failed/unknown attempts consume
// approval; a fresh plan and approval are required after investigating the result.
func Execute(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, c Clients, state *State, reload func() (Policy, error), dryRunOnly bool) (result Result, err error) {
	id, idErr := randomID()
	if idErr != nil {
		return Result{}, idErr
	}
	result = Result{Version: "k8g-lab-execution-v2", AttemptID: id, PlanID: plan.ID, PolicyDigest: policy.Digest(), Status: "denied", Stage: "authorization", StartedAt: time.Now().UTC(), Executor: executorIdentity(policy.Namespace), Verifier: verifierIdentity(policy.Namespace)}
	if !dryRunOnly {
		if hexID(approval.ApproverKeyID, 64) {
			result.ApproverKeyID = approval.ApproverKeyID
		}
		if hexID(approval.Nonce, 32) {
			result.ApprovalNonce = approval.Nonce
		}
		if approval.BreakGlass {
			result.BreakGlass = true
			result.Reason = approval.Reason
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
	target, err := policy.find(plan.Target.Kind, plan.Target.Name)
	if err != nil {
		return fail("authorization", err.Error())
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
	unlock, lockErr := state.Lock(policy.Cluster, plan.Target.Kind, policy.Namespace, plan.Target.Name)
	if lockErr != nil {
		return fail("lock", lockErr.Error())
	}
	defer unlock()
	if err = c.VerifyIdentities(ctx, policy.Namespace); err != nil {
		return fail("identity", err.Error())
	}
	result.IdentitiesVerified = true
	envReplicas := plan.AfterReplicas
	if plan.Operation == "restart" {
		envReplicas = 0
	}
	// No generic, data-less environment precheck runs here (unlike the
	// one-time "lab init" command's own CheckEnvironment(..., nil, nil)
	// call, which has no later real check to defer to): a data-less call
	// here would deny PDB/LimitRange presence outright before this
	// target's own live pod template is ever read, permanently shadowing
	// the real, selector/value-aware evaluation CheckEnvironment is
	// capable of once revalidate (below, inside each runXXX) supplies it.
	patch, _ := json.Marshal(plan.Patch)
	run := executeFuncs[plan.Target.Kind]
	if run == nil {
		return fail("precheck", "unsupported target kind")
	}
	runResult, runErr := run(ctx, plan, policy, approval, target, patch, c, reload, dryRunOnly, envReplicas, &result, fail, state)
	// Rollout health (the loop just above, inside run) only proves
	// Kubernetes reconciled the desired replica count -- it never proves
	// the service itself recovered. A target that declares SLOs (see
	// Policy.Target.SLOs) is additionally gated here, on top of that
	// already-"verified" rollout, before Execute ever reports success.
	if runErr == nil && !dryRunOnly && result.Status == "verified" {
		// A Service selecting an unhealthy target (zero ready endpoints) is
		// a real outage and must never be reported Verified -- unlike SLOs,
		// there is no opt-out for this one.
		podLabels, labelsErr := targetPodLabels(ctx, c.Verifier, policy.Namespace, target.Kind, target.Name)
		if labelsErr != nil {
			result.Verified = false
			result.Status = "dependency-unhealthy"
			return fail("impact-verification", labelsErr.Error())
		}
		if depErr := checkDependentServices(ctx, c.Verifier, policy.Namespace, podLabels); depErr != nil {
			result.Verified = false
			result.Status = "dependency-unhealthy"
			return fail("impact-verification", depErr.Error())
		}
		if sloErr := checkSLOs(ctx, c.Metrics, target.SLOs); sloErr != nil {
			result.Verified = false
			result.Status = "slo-not-met"
			return fail("slo-verification", sloErr.Error())
		}
	}
	return runResult, runErr
}

// executeFunc's result is a *Result, not a Result, specifically so that
// mutations made inside it (DryRunPassed, ApplyAttempted, Status, ...) are
// visible through the fail closure created in Execute -- fail still closes
// over Execute's own named-return result variable, and a pointer here means
// both refer to the exact same memory instead of two independent copies.
type executeFunc = func(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error)

var executeFuncs = map[string]executeFunc{
	"Deployment":  runDeployment,
	"StatefulSet": runStatefulSet,
	"DaemonSet":   runDaemonSet,
}

func expectedSpecHash[T any](templateAnnotations map[string]string, restartedAt string, mutate func() T) (T, error) {
	var zero T
	if restartedAt != "" {
		if templateAnnotations == nil {
			return zero, errors.New("restart requires an existing pod-template annotations map")
		}
		if templateAnnotations["kubectl.kubernetes.io/restartedAt"] == restartedAt {
			return zero, errors.New("target already restarted at this exact timestamp")
		}
	}
	return mutate(), nil
}

// rollbackOperation is a minimal JSON Patch (RFC 6902) operation, kept
// local to this package rather than reusing actionplan's own unexported,
// draft-time-only patch builders -- this one instead targets whichever
// uid/resourceVersion the recovery path just independently re-observed on
// the LIVE object, never a stale draft-time value.
type rollbackOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// buildRollbackPatch is the exact inverse of whichever single bounded
// change this plan's own forward patch made, built only from the plan's
// own recorded Before* value -- never a guess, never a full-object revert,
// and never touching any field the forward patch itself did not touch.
// "restart" has no meaningful inverse (pods that already rolled do not
// un-roll by reverting a pod-template annotation) and is deliberately
// never offered for rollback here, independent of any approval's own
// AllowRollback.
func buildRollbackPatch(plan actionplan.Plan, uid, resourceVersion string) ([]byte, error) {
	ops := []rollbackOperation{
		{Op: "test", Path: "/metadata/uid", Value: uid},
		{Op: "test", Path: "/metadata/resourceVersion", Value: resourceVersion},
	}
	switch plan.Operation {
	case "scale-up":
		ops = append(ops, rollbackOperation{Op: "test", Path: "/spec/replicas", Value: plan.AfterReplicas}, rollbackOperation{Op: "replace", Path: "/spec/replicas", Value: plan.BeforeReplicas})
	case "fix-probe":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/livenessProbe/failureThreshold"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterFailureThreshold}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeFailureThreshold})
	case "bump-memory-limit":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/resources/limits/memory"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterMemoryLimit}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeMemoryLimit})
	case "bump-cpu-request":
		path := "/spec/template/spec/containers/" + strconv.Itoa(plan.ContainerIndex) + "/resources/requests/cpu"
		ops = append(ops, rollbackOperation{Op: "test", Path: path, Value: plan.AfterCPURequest}, rollbackOperation{Op: "replace", Path: path, Value: plan.BeforeCPURequest})
	default:
		return nil, errors.New("operation " + plan.Operation + " has no supported rollback")
	}
	return json.Marshal(ops)
}

func runDeployment(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error) {
	before, getErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err := SafeTemplate(before.Spec.Template); err != nil {
		return fail("precheck", err.Error())
	}
	if string(before.UID) != plan.Target.UID || before.ResourceVersion != plan.Target.ResourceVersion || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID or version changed; replan required")
	}
	if plan.BeforeReplicas > 0 && (before.Spec.Replicas == nil || int64(*before.Spec.Replicas) != plan.BeforeReplicas) {
		return fail("precheck", "target replicas changed; replan required")
	}
	if before.Spec.Paused || domain.Hash(before.Spec.Template) != target.TemplateDigest {
		return fail("precheck", "target paused or template changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	if err := checkBaselineHealth(before.Status.ObservedGeneration, before.Generation, before.Status.AvailableReplicas, before.Status.ReadyReplicas, before.Status.UpdatedReplicas, before.Spec.Replicas); err != nil {
		return fail("precheck", err.Error())
	}
	if plan.Operation == "fix-probe" {
		if err := checkProbeFixPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-limit" {
		if err := checkMemoryBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-request" {
		if err := checkCPUBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	expected, err := expectedSpecHash(before.Spec.Template.Annotations, plan.RestartedAt, func() appsv1.DeploymentSpec {
		e := *before.Spec.DeepCopy()
		switch plan.Operation {
		case "scale-up":
			replicas := int32(plan.AfterReplicas)
			e.Replicas = &replicas
		case "fix-probe":
			e.Template.Spec.Containers[plan.ContainerIndex].LivenessProbe.FailureThreshold = plan.AfterFailureThreshold
		case "bump-memory-limit":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryLimit)
		case "bump-cpu-request":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPURequest)
		default:
			e.Template.Annotations = map[string]string{}
			for k, v := range before.Spec.Template.Annotations {
				e.Template.Annotations[k] = v
			}
			e.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = plan.RestartedAt
		}
		return e
	})
	if err != nil {
		return fail("precheck", err.Error())
	}
	expectedHash := domain.Hash(expected)
	beforeAnnotations := domain.Hash(withoutKey(before.Annotations, "deployment.kubernetes.io/revision"))
	matches := func(after *appsv1.Deployment) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == expectedHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deployment.kubernetes.io/revision")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	beforeSpecHash := domain.Hash(before.Spec)
	beforeMatches := func(after *appsv1.Deployment) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == beforeSpecHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deployment.kubernetes.io/revision")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	simulated, patchErr := c.Executor.AppsV1().Deployments(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", "server dry-run failed or returned an unexpected change")
	}
	result.DryRunPassed = true
	if err := revalidate(ctx, c, policy, reload, envReplicas, expected.Template.Labels, allContainers(expected.Template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("revalidation", "cannot re-read target")
	}
	if string(current.UID) != plan.Target.UID || current.ResourceVersion != before.ResourceVersion || current.DeletionTimestamp != nil {
		// current must still be byte-identical to the baseline we dry-ran
		// against -- ResourceVersion is Kubernetes' own optimistic-
		// concurrency token, so any drift at all (not just replicas)
		// already shows up here and invalidates this dry-run result.
		return fail("revalidation", "target changed; replan required")
	}
	if dryRunOnly {
		result.Status = "dry-run-passed"
		result.Stage = "complete"
		return *result, nil
	}
	if err := VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
		return fail("revalidation", err.Error())
	}
	result.Stage = "apply"
	result.ApplyAttempted = true
	if err := state.Audit(*result, "before-apply"); err != nil {
		result.ApplyAttempted = false
		return fail("audit", "cannot persist pre-apply audit; no live patch sent")
	}
	applied, patchErr := c.Executor.AppsV1().Deployments(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("recovery", "independent re-observation failed; outcome remains unknown, no new action taken")
		}
		switch {
		case matches(observed):
			result.RecoveryStatus = "confirmed-applied"
			applied = observed
		case beforeMatches(observed):
			result.RecoveryStatus = "confirmed-not-applied"
			return fail("recovery", "write never took effect; target unchanged, draft a fresh plan")
		default:
			result.RecoveryStatus = "divergent"
			if !approval.AllowRollback {
				return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
			}
			if observed.UID != before.UID || observed.DeletionTimestamp != nil {
				return fail("recovery", "same object no longer live; rollback denied")
			}
			if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
				return fail("recovery", "rollback denied: "+err.Error())
			}
			rollback, rollbackErr := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
			if rollbackErr != nil {
				return fail("recovery", rollbackErr.Error())
			}
			rolledBack, rbErr := c.Executor.AppsV1().Deployments(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
			if rbErr != nil || !beforeMatches(rolledBack) {
				return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
			}
			result.Stage = "rollback-verification"
			rbStable := 0
			for attempts := 0; attempts < 60; attempts++ {
				if err := checkPolicyStillValid(policy, reload); err != nil {
					return fail("rollback-verification", err.Error())
				}
				rb, rbVerifyErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
				if rbVerifyErr != nil {
					return fail("rollback-verification", "independent read failed after rollback")
				}
				if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
					return fail("rollback-verification", "target changed externally during rollback verification")
				}
				want := rb.Spec.Replicas
				if rb.Status.ObservedGeneration >= rolledBack.Generation && want != nil && rb.Status.Replicas == *want && rb.Status.UpdatedReplicas == *want && rb.Status.ReadyReplicas == *want && rb.Status.AvailableReplicas == *want && rb.DeletionTimestamp == nil {
					rbStable++
					if rbStable >= 3 {
						result.RolledBack = true
						result.Status = "rolled-back"
						result.Stage = "complete"
						return *result, nil
					}
				} else {
					rbStable = 0
				}
				if err := waitTick(ctx); err != nil {
					return fail("rollback-verification", err.Error())
				}
			}
			return fail("rollback-verification", "rollback verification request budget exhausted after 60 observations")
		}
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, verifyErr := c.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.Replicas
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.AvailableReplicas
		want := observed.Spec.Replicas
		if observed.Status.ObservedGeneration >= applied.Generation && want != nil && observed.Status.Replicas == *want && observed.Status.UpdatedReplicas == *want && observed.Status.ReadyReplicas == *want && observed.Status.AvailableReplicas == *want && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
		} else {
			stable = 0
		}
		if err := waitTick(ctx); err != nil {
			return fail("verification", err.Error())
		}
	}
	return fail("verification", "verification request budget exhausted after 60 observations")
}

func runStatefulSet(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error) {
	before, getErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err := SafeTemplate(before.Spec.Template); err != nil {
		return fail("precheck", err.Error())
	}
	if string(before.UID) != plan.Target.UID || before.ResourceVersion != plan.Target.ResourceVersion || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID or version changed; replan required")
	}
	if plan.BeforeReplicas > 0 && (before.Spec.Replicas == nil || int64(*before.Spec.Replicas) != plan.BeforeReplicas) {
		return fail("precheck", "target replicas changed; replan required")
	}
	if domain.Hash(before.Spec.Template) != target.TemplateDigest {
		return fail("precheck", "target template changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	if err := checkBaselineHealth(before.Status.ObservedGeneration, before.Generation, before.Status.AvailableReplicas, before.Status.ReadyReplicas, before.Status.UpdatedReplicas, before.Spec.Replicas); err != nil {
		return fail("precheck", err.Error())
	}
	if plan.Operation == "fix-probe" {
		if err := checkProbeFixPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-limit" {
		if err := checkMemoryBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-request" {
		if err := checkCPUBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	expected, err := expectedSpecHash(before.Spec.Template.Annotations, plan.RestartedAt, func() appsv1.StatefulSetSpec {
		e := *before.Spec.DeepCopy()
		switch plan.Operation {
		case "scale-up":
			replicas := int32(plan.AfterReplicas)
			e.Replicas = &replicas
		case "fix-probe":
			e.Template.Spec.Containers[plan.ContainerIndex].LivenessProbe.FailureThreshold = plan.AfterFailureThreshold
		case "bump-memory-limit":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryLimit)
		case "bump-cpu-request":
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPURequest)
		default:
			e.Template.Annotations = map[string]string{}
			for k, v := range before.Spec.Template.Annotations {
				e.Template.Annotations[k] = v
			}
			e.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = plan.RestartedAt
		}
		return e
	})
	if err != nil {
		return fail("precheck", err.Error())
	}
	expectedHash := domain.Hash(expected)
	matches := func(after *appsv1.StatefulSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == expectedHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(after.Annotations) == domain.Hash(before.Annotations) && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	beforeSpecHash := domain.Hash(before.Spec)
	beforeMatches := func(after *appsv1.StatefulSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == beforeSpecHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(after.Annotations) == domain.Hash(before.Annotations) && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	simulated, patchErr := c.Executor.AppsV1().StatefulSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", "server dry-run failed or returned an unexpected change")
	}
	result.DryRunPassed = true
	if err := revalidate(ctx, c, policy, reload, envReplicas, expected.Template.Labels, allContainers(expected.Template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("revalidation", "cannot re-read target")
	}
	if string(current.UID) != plan.Target.UID || current.ResourceVersion != before.ResourceVersion || current.DeletionTimestamp != nil {
		return fail("revalidation", "target changed; replan required")
	}
	if dryRunOnly {
		result.Status = "dry-run-passed"
		result.Stage = "complete"
		return *result, nil
	}
	if err := VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
		return fail("revalidation", err.Error())
	}
	result.Stage = "apply"
	result.ApplyAttempted = true
	if err := state.Audit(*result, "before-apply"); err != nil {
		result.ApplyAttempted = false
		return fail("audit", "cannot persist pre-apply audit; no live patch sent")
	}
	applied, patchErr := c.Executor.AppsV1().StatefulSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("recovery", "independent re-observation failed; outcome remains unknown, no new action taken")
		}
		switch {
		case matches(observed):
			result.RecoveryStatus = "confirmed-applied"
			applied = observed
		case beforeMatches(observed):
			result.RecoveryStatus = "confirmed-not-applied"
			return fail("recovery", "write never took effect; target unchanged, draft a fresh plan")
		default:
			result.RecoveryStatus = "divergent"
			if !approval.AllowRollback {
				return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
			}
			if observed.UID != before.UID || observed.DeletionTimestamp != nil {
				return fail("recovery", "same object no longer live; rollback denied")
			}
			if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
				return fail("recovery", "rollback denied: "+err.Error())
			}
			rollback, rollbackErr := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
			if rollbackErr != nil {
				return fail("recovery", rollbackErr.Error())
			}
			rolledBack, rbErr := c.Executor.AppsV1().StatefulSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
			if rbErr != nil || !beforeMatches(rolledBack) {
				return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
			}
			result.Stage = "rollback-verification"
			rbStable := 0
			for attempts := 0; attempts < 60; attempts++ {
				if err := checkPolicyStillValid(policy, reload); err != nil {
					return fail("rollback-verification", err.Error())
				}
				rb, rbVerifyErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
				if rbVerifyErr != nil {
					return fail("rollback-verification", "independent read failed after rollback")
				}
				if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
					return fail("rollback-verification", "target changed externally during rollback verification")
				}
				want := rb.Spec.Replicas
				if rb.Status.ObservedGeneration >= rolledBack.Generation && want != nil && rb.Status.Replicas == *want && rb.Status.UpdatedReplicas == *want && rb.Status.ReadyReplicas == *want && rb.Status.AvailableReplicas == *want && rb.DeletionTimestamp == nil {
					rbStable++
					if rbStable >= 3 {
						result.RolledBack = true
						result.Status = "rolled-back"
						result.Stage = "complete"
						return *result, nil
					}
				} else {
					rbStable = 0
				}
				if err := waitTick(ctx); err != nil {
					return fail("rollback-verification", err.Error())
				}
			}
			return fail("rollback-verification", "rollback verification request budget exhausted after 60 observations")
		}
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, verifyErr := c.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.Replicas
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.AvailableReplicas
		want := observed.Spec.Replicas
		if observed.Status.ObservedGeneration >= applied.Generation && want != nil && observed.Status.Replicas == *want && observed.Status.UpdatedReplicas == *want && observed.Status.ReadyReplicas == *want && observed.Status.AvailableReplicas == *want && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
		} else {
			stable = 0
		}
		if err := waitTick(ctx); err != nil {
			return fail("verification", err.Error())
		}
	}
	return fail("verification", "verification request budget exhausted after 60 observations")
}

func runDaemonSet(ctx context.Context, plan actionplan.Plan, policy Policy, approval Approval, target Target, patch []byte, c Clients, reload func() (Policy, error), dryRunOnly bool, envReplicas int64, result *Result, fail failFunc, state *State) (Result, error) {
	if plan.Operation != "restart" && plan.Operation != "fix-probe" && plan.Operation != "bump-memory-limit" && plan.Operation != "bump-cpu-request" {
		return fail("precheck", "only restart, fix-probe, bump-memory-limit or bump-cpu-request is supported for a DaemonSet")
	}
	before, getErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("precheck", "target read failed")
	}
	if err := SafeTemplate(before.Spec.Template); err != nil {
		return fail("precheck", err.Error())
	}
	if string(before.UID) != plan.Target.UID || before.ResourceVersion != plan.Target.ResourceVersion || before.DeletionTimestamp != nil {
		return fail("precheck", "target UID or version changed; replan required")
	}
	if domain.Hash(before.Spec.Template) != target.TemplateDigest {
		return fail("precheck", "target template changed; replan required")
	}
	if err := checkOwnershipAndGitOps(before.Labels, before.Annotations, before.OwnerReferences); err != nil {
		return fail("precheck", err.Error())
	}
	if err := checkDaemonSetHealth(before.Status, before.Generation); err != nil {
		return fail("precheck", err.Error())
	}
	if plan.Operation == "fix-probe" {
		if err := checkProbeFixPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-memory-limit" {
		if err := checkMemoryBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	if plan.Operation == "bump-cpu-request" {
		if err := checkCPUBumpPrecondition(plan, before.Spec.Template.Spec.Containers); err != nil {
			return fail("precheck", err.Error())
		}
	}
	expected, err := expectedSpecHash(before.Spec.Template.Annotations, plan.RestartedAt, func() appsv1.DaemonSetSpec {
		e := *before.Spec.DeepCopy()
		if plan.Operation == "fix-probe" {
			e.Template.Spec.Containers[plan.ContainerIndex].LivenessProbe.FailureThreshold = plan.AfterFailureThreshold
			return e
		}
		if plan.Operation == "bump-memory-limit" {
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Limits[corev1.ResourceMemory] = apiresource.MustParse(plan.AfterMemoryLimit)
			return e
		}
		if plan.Operation == "bump-cpu-request" {
			e.Template.Spec.Containers[plan.ContainerIndex].Resources.Requests[corev1.ResourceCPU] = apiresource.MustParse(plan.AfterCPURequest)
			return e
		}
		e.Template.Annotations = map[string]string{}
		for k, v := range before.Spec.Template.Annotations {
			e.Template.Annotations[k] = v
		}
		e.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = plan.RestartedAt
		return e
	})
	if err != nil {
		return fail("precheck", err.Error())
	}
	expectedHash := domain.Hash(expected)
	beforeAnnotations := domain.Hash(withoutKey(before.Annotations, "deprecated.daemonset.template.generation"))
	matches := func(after *appsv1.DaemonSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == expectedHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deprecated.daemonset.template.generation")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	beforeSpecHash := domain.Hash(before.Spec)
	beforeMatches := func(after *appsv1.DaemonSet) bool {
		return after != nil && after.Namespace == before.Namespace && after.Name == before.Name && after.UID == before.UID && after.DeletionTimestamp == nil &&
			domain.Hash(after.Spec) == beforeSpecHash && domain.Hash(after.Labels) == domain.Hash(before.Labels) &&
			domain.Hash(withoutKey(after.Annotations, "deprecated.daemonset.template.generation")) == beforeAnnotations && domain.Hash(after.OwnerReferences) == domain.Hash(before.OwnerReferences)
	}
	simulated, patchErr := c.Executor.AppsV1().DaemonSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, dryRunOptions())
	if patchErr != nil || !matches(simulated) {
		return fail("dry-run", "server dry-run failed or returned an unexpected change")
	}
	result.DryRunPassed = true
	if err := revalidate(ctx, c, policy, reload, envReplicas, expected.Template.Labels, allContainers(expected.Template)); err != nil {
		return fail("revalidation", err.Error())
	}
	current, getErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
	if getErr != nil {
		return fail("revalidation", "cannot re-read target")
	}
	if string(current.UID) != plan.Target.UID || current.ResourceVersion != before.ResourceVersion || current.DeletionTimestamp != nil {
		return fail("revalidation", "target changed; replan required")
	}
	if dryRunOnly {
		result.Status = "dry-run-passed"
		result.Stage = "complete"
		return *result, nil
	}
	if err := VerifyApproval(plan, policy, approval, time.Now().UTC()); err != nil {
		return fail("revalidation", err.Error())
	}
	result.Stage = "apply"
	result.ApplyAttempted = true
	if err := state.Audit(*result, "before-apply"); err != nil {
		result.ApplyAttempted = false
		return fail("audit", "cannot persist pre-apply audit; no live patch sent")
	}
	applied, patchErr := c.Executor.AppsV1().DaemonSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, patch, applyOptions())
	if patchErr != nil || !matches(applied) {
		result.Status = "apply-outcome-unknown"
		observed, verifyErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("recovery", "independent re-observation failed; outcome remains unknown, no new action taken")
		}
		switch {
		case matches(observed):
			result.RecoveryStatus = "confirmed-applied"
			applied = observed
		case beforeMatches(observed):
			result.RecoveryStatus = "confirmed-not-applied"
			return fail("recovery", "write never took effect; target unchanged, draft a fresh plan")
		default:
			result.RecoveryStatus = "divergent"
			if !approval.AllowRollback {
				return fail("recovery", "target diverged from both the expected and prior state; rollback requires a pre-authorized approval")
			}
			if observed.UID != before.UID || observed.DeletionTimestamp != nil {
				return fail("recovery", "same object no longer live; rollback denied")
			}
			if err := checkOwnershipAndGitOps(observed.Labels, observed.Annotations, observed.OwnerReferences); err != nil {
				return fail("recovery", "rollback denied: "+err.Error())
			}
			rollback, rollbackErr := buildRollbackPatch(plan, string(observed.UID), observed.ResourceVersion)
			if rollbackErr != nil {
				return fail("recovery", rollbackErr.Error())
			}
			rolledBack, rbErr := c.Executor.AppsV1().DaemonSets(policy.Namespace).Patch(ctx, plan.Target.Name, types.JSONPatchType, rollback, applyOptions())
			if rbErr != nil || !beforeMatches(rolledBack) {
				return fail("recovery", "rollback attempt failed or produced an unexpected result; do not retry automatically")
			}
			result.Stage = "rollback-verification"
			rbStable := 0
			for attempts := 0; attempts < 60; attempts++ {
				if err := checkPolicyStillValid(policy, reload); err != nil {
					return fail("rollback-verification", err.Error())
				}
				rb, rbVerifyErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
				if rbVerifyErr != nil {
					return fail("rollback-verification", "independent read failed after rollback")
				}
				if !beforeMatches(rb) || rb.Generation != rolledBack.Generation {
					return fail("rollback-verification", "target changed externally during rollback verification")
				}
				if rb.Status.ObservedGeneration >= rolledBack.Generation && rb.Status.UpdatedNumberScheduled == rb.Status.DesiredNumberScheduled && rb.Status.NumberReady == rb.Status.DesiredNumberScheduled && rb.Status.NumberAvailable == rb.Status.DesiredNumberScheduled && rb.DeletionTimestamp == nil {
					rbStable++
					if rbStable >= 3 {
						result.RolledBack = true
						result.Status = "rolled-back"
						result.Stage = "complete"
						return *result, nil
					}
				} else {
					rbStable = 0
				}
				if err := waitTick(ctx); err != nil {
					return fail("rollback-verification", err.Error())
				}
			}
			return fail("rollback-verification", "rollback verification request budget exhausted after 60 observations")
		}
	}
	result.Status = "verification-failed"
	result.Stage = "verification"
	stable := 0
	for attempts := 0; attempts < 60; attempts++ {
		if err := checkPolicyStillValid(policy, reload); err != nil {
			return fail("verification", err.Error())
		}
		observed, verifyErr := c.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, plan.Target.Name, metav1.GetOptions{})
		if verifyErr != nil {
			return fail("verification", "independent read failed after apply")
		}
		if !matches(observed) || observed.Generation != applied.Generation {
			return fail("verification", "target changed externally during verification")
		}
		result.ObservedReplicas = observed.Status.DesiredNumberScheduled
		result.VerificationSamples++
		result.AvailableReplicas = observed.Status.NumberAvailable
		if observed.Status.ObservedGeneration >= applied.Generation && observed.Status.UpdatedNumberScheduled == observed.Status.DesiredNumberScheduled && observed.Status.NumberReady == observed.Status.DesiredNumberScheduled && observed.Status.NumberAvailable == observed.Status.DesiredNumberScheduled && observed.DeletionTimestamp == nil {
			stable++
			if stable >= 3 {
				result.Verified = true
				result.Status = "verified"
				result.Stage = "complete"
				return *result, nil
			}
		} else {
			stable = 0
		}
		if err := waitTick(ctx); err != nil {
			return fail("verification", err.Error())
		}
	}
	return fail("verification", "verification request budget exhausted after 60 observations")
}
