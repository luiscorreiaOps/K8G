// Package actionplan creates reviewable drafts, never approvals or API writes.
package actionplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

const MaxBytes = 64 << 10
const Policy = "draft-v2"
const Lifetime = 5 * time.Minute

// fix-probe only ever raises one container's liveness failureThreshold by
// a fixed delta, up to a ceiling; no other probe field is touched.
const probeFixFailureThresholdDelta = 2
const maxLivenessFailureThreshold = 10

// bump-memory-limit only ever raises one container's memory limit by a
// fixed ratio, up to a ceiling.
const memoryBumpNumerator = 3
const memoryBumpDenominator = 2
const maxMemoryLimitBytes = 4 << 30 // 4Gi

// bump-cpu-request only ever raises one container's CPU request (never a
// limit) by a fixed ratio, up to a ceiling. CPU quantities are milli-scale,
// so the arithmetic uses MilliValue/NewMilliQuantity.
const cpuRequestBumpNumerator = 3
const cpuRequestBumpDenominator = 2
const maxCPURequestMillis = 8000 // 8 cores

// bump-memory-request only ever raises one container's memory request by a
// fixed ratio, up to a ceiling and never above that container's own memory
// limit when one is set.
const memoryRequestBumpNumerator = 3
const memoryRequestBumpDenominator = 2
const maxMemoryRequestBytes = 4 << 30 // 4Gi

// raise-hpa-max only ever raises one HorizontalPodAutoscaler's maxReplicas
// by ceil(25%) (at least +1), up to a ceiling.
const hpaMaxStepDivisor = 4
const maxHPAMaxReplicas = 50

const hpaKind = "HorizontalPodAutoscaler"

// A DaemonSet has no spec.replicas, so it can be restarted but not scaled.
var scalableKinds = map[string]bool{"Deployment": true, "StatefulSet": true}
var restartableKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}
var coverageResourceNames = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets", hpaKind: "horizontalpodautoscalers"}

// Operations is every operation a plan may carry, in the order the plan
// schema lists them. Each entry point that drafts or accepts a plan (the
// CLI, the operator's RemediationPlan, the CRD and the schemas) is tested
// against it, so an operation cannot exist in one and be missing in another.
func Operations() []string {
	return []string{"scale-up", "restart", "fix-probe", "bump-memory-limit", "bump-cpu-limit", "bump-cpu-request", "bump-memory-request", "raise-hpa-max"}
}

// containerOperations target one container of a workload's pod template.
var containerOperations = map[string]bool{"fix-probe": true, "bump-memory-limit": true, "bump-cpu-limit": true, "bump-cpu-request": true, "bump-memory-request": true}

type PatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}
type Plan struct {
	SchemaVersion      string             `json:"schemaVersion"`
	ID                 string             `json:"id"`
	Operation          string             `json:"operation"`
	PolicyVersion      string             `json:"policyVersion"`
	CreatedAt          time.Time          `json:"createdAt"`
	ExpiresAt          time.Time          `json:"expiresAt"`
	Target             domain.ResourceRef `json:"target"`
	Baseline           domain.Evidence    `json:"baseline"`
	SourceBundleDigest string             `json:"sourceBundleDigest"`
	BeforeReplicas     int64              `json:"beforeReplicas,omitempty"`
	AfterReplicas      int64              `json:"afterReplicas,omitempty"`
	// RestartedAt (RFC3339, restart only) is the new
	// kubectl.kubernetes.io/restartedAt pod-template annotation, the same
	// mechanism `kubectl rollout restart` uses. It is bound to CreatedAt so
	// it cannot be replayed in a later plan.
	RestartedAt string `json:"restartedAt,omitempty"`
	// ContainerName/ContainerIndex identify the container targeted by
	// fix-probe, bump-memory-limit, bump-cpu-request and
	// bump-memory-request. The index comes
	// from the baseline's Observation.Containers and is re-verified against
	// the live spec.template.spec.containers at execution time.
	ContainerName          string `json:"containerName,omitempty"`
	ContainerIndex         int    `json:"containerIndex,omitempty"`
	BeforeFailureThreshold int32  `json:"beforeFailureThreshold,omitempty"`
	AfterFailureThreshold  int32  `json:"afterFailureThreshold,omitempty"`
	BeforeMemoryLimit      string `json:"beforeMemoryLimit,omitempty"`
	AfterMemoryLimit       string `json:"afterMemoryLimit,omitempty"`
	BeforeCPURequest       string `json:"beforeCpuRequest,omitempty"`
	AfterCPURequest        string `json:"afterCpuRequest,omitempty"`
	// Before/AfterCPULimit (bump-cpu-limit only) are the container's CPU
	// limit as observed and as the plan would set it.
	BeforeCPULimit      string `json:"beforeCpuLimit,omitempty"`
	AfterCPULimit       string `json:"afterCpuLimit,omitempty"`
	BeforeMemoryRequest string `json:"beforeMemoryRequest,omitempty"`
	AfterMemoryRequest  string `json:"afterMemoryRequest,omitempty"`
	// BeforeMaxReplicas/AfterMaxReplicas (raise-hpa-max only) are the
	// HorizontalPodAutoscaler's spec.maxReplicas.
	BeforeMaxReplicas int64            `json:"beforeMaxReplicas,omitempty"`
	AfterMaxReplicas  int64            `json:"afterMaxReplicas,omitempty"`
	Patch             []PatchOperation `json:"patch"`
	Risk              string           `json:"risk"`
	DryRun            string           `json:"dryRun"`
	Execution         string           `json:"execution"`
	// GitOpsManaged is derived from the baseline's hashed label keys. A
	// GitOps-managed target is denied a direct draft (the owning controller
	// would revert it); use "k8g plan gitops-pr" instead.
	GitOpsManaged  bool     `json:"gitOpsManaged,omitempty"`
	RequiredChecks []string `json:"requiredChecks"`
	// IncidentID optionally links the plan to an incidentstore incident.
	// It is bookkeeping only: whether the incident resolved is decided by
	// the incident's own re-observation, not by this plan's outcome.
	IncidentID string `json:"incidentId,omitempty"`
	// PodSelector (bump-memory-limit only) is the target's canonical
	// equality selector, as labels.SelectorFromSet renders it. With it the
	// executor may list exactly these Pods to confirm that an unavailable
	// baseline is down because the planned container is OOMKilled, the
	// one case where a change to an unavailable workload is allowed.
	// Execution checks it against the live selector.
	PodSelector string `json:"podSelector,omitempty"`
}

// WithPodSelector returns a copy of p, a bump-memory-limit plan, with
// PodSelector set and ID recomputed. Call it after BuildBumpMemoryLimit
// and before Save.
func WithPodSelector(p Plan, selector string) Plan {
	p.PodSelector = selector
	p.ID = Digest(p)
	return p
}

// WithIncidentID returns a copy of p with IncidentID set and ID recomputed,
// since Digest covers the field. Call it after a Build* function and before
// Save.
func WithIncidentID(p Plan, incidentID string) Plan {
	p.IncidentID = incidentID
	p.ID = Digest(p)
	return p
}

func checks() []string {
	return []string{"authenticated-plan-bound-single-use-approval", "live-UID-resourceVersion-and-replicas", "PDB-HPA-quota-health-and-GitOps-ownership", "server-side-dry-run", "isolated-executor-identity-and-policy", "independent-availability-verification", "separate-authorization-for-recovery"}
}
func rawValue(v any) json.RawMessage { raw, _ := json.Marshal(v); return raw }
func scalePatch(ref domain.ResourceRef, before, after int64) []PatchOperation {
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: "/spec/replicas", Value: rawValue(before)},
		{Op: "replace", Path: "/spec/replicas", Value: rawValue(after)},
	}
}

// restartPatch uses RFC 6902 "add", which also replaces an existing member.
// It does not test the annotation's prior value: a concurrent change is
// still caught by the resourceVersion test. The executor checks that the
// template's annotations map exists on the live object.
func restartPatch(ref domain.ResourceRef, restartedAt string) []PatchOperation {
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "add", Path: "/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt", Value: rawValue(restartedAt)},
	}
}

// probeFixPatch tests the current failureThreshold at containerIndex before
// replacing it; the executor's checkWorkload re-verifies it independently.
func probeFixPatch(ref domain.ResourceRef, containerIndex int, before, after int32) []PatchOperation {
	path := "/spec/template/spec/containers/" + strconv.Itoa(containerIndex) + "/livenessProbe/failureThreshold"
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: path, Value: rawValue(before)},
		{Op: "replace", Path: path, Value: rawValue(after)},
	}
}

// memoryLimitPatch tests the current memory limit at containerIndex before
// replacing it.
func memoryLimitPatch(ref domain.ResourceRef, containerIndex int, before, after string) []PatchOperation {
	path := "/spec/template/spec/containers/" + strconv.Itoa(containerIndex) + "/resources/limits/memory"
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: path, Value: rawValue(before)},
		{Op: "replace", Path: path, Value: rawValue(after)},
	}
}

// cpuRequestPatch tests the current CPU request at containerIndex before
// replacing it.
func cpuRequestPatch(ref domain.ResourceRef, containerIndex int, before, after string) []PatchOperation {
	path := "/spec/template/spec/containers/" + strconv.Itoa(containerIndex) + "/resources/requests/cpu"
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: path, Value: rawValue(before)},
		{Op: "replace", Path: path, Value: rawValue(after)},
	}
}

// cpuLimitPatch tests the current CPU limit at containerIndex before
// replacing it.
func cpuLimitPatch(ref domain.ResourceRef, containerIndex int, before, after string) []PatchOperation {
	path := "/spec/template/spec/containers/" + strconv.Itoa(containerIndex) + "/resources/limits/cpu"
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: path, Value: rawValue(before)},
		{Op: "replace", Path: path, Value: rawValue(after)},
	}
}

// memoryRequestPatch tests the current memory request at containerIndex
// before replacing it.
func memoryRequestPatch(ref domain.ResourceRef, containerIndex int, before, after string) []PatchOperation {
	path := "/spec/template/spec/containers/" + strconv.Itoa(containerIndex) + "/resources/requests/memory"
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: path, Value: rawValue(before)},
		{Op: "replace", Path: path, Value: rawValue(after)},
	}
}

// hpaMaxPatch tests the HorizontalPodAutoscaler's identity, scale target and
// bounds before replacing maxReplicas. It does not pin resourceVersion: the
// HPA controller rewrites status every sync, which would make a plan stale
// long before a human approves it, and HPAs carry no metadata.generation. The
// rest of the spec is pinned by the policy's HPASpecDigest at precheck.
func hpaMaxPatch(ref domain.ResourceRef, o domain.Observation, before, after int64) []PatchOperation {
	target := domain.ResourceRef{}
	if o.HPATargetRef != nil {
		target = *o.HPATargetRef
	}
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/spec/scaleTargetRef/apiVersion", Value: rawValue(target.APIVersion)},
		{Op: "test", Path: "/spec/scaleTargetRef/kind", Value: rawValue(target.Kind)},
		{Op: "test", Path: "/spec/scaleTargetRef/name", Value: rawValue(target.Name)},
		{Op: "test", Path: "/spec/minReplicas", Value: rawValue(o.HPAMinReplicas)},
		{Op: "test", Path: "/spec/maxReplicas", Value: rawValue(before)},
		{Op: "replace", Path: "/spec/maxReplicas", Value: rawValue(after)},
	}
}

// RaisedHPAMax is the only maxReplicas raise-hpa-max may draft from before:
// before + ceil(before/hpaMaxStepDivisor).
func RaisedHPAMax(before int64) int64 {
	return before + (before+hpaMaxStepDivisor-1)/hpaMaxStepDivisor
}
func Digest(p Plan) string { p.ID = ""; return domain.Hash(p) }

func validateSource(b domain.Bundle, now time.Time) error {
	if err := evidence.Validate(b); err != nil {
		return err
	}
	if b.Namespace == "*" || len(domain.SplitNamespaces(b.Namespace)) != 1 {
		return errors.New("plan requires one explicit namespace")
	}
	if b.CollectedAt.After(now) || now.Sub(b.CollectedAt) > Lifetime {
		return errors.New("source snapshot is future-dated or older than five minutes")
	}
	for _, c := range b.Coverage {
		if clusterScopedCoverage[c.Resource] {
			// Cluster-scoped resources (Node) may be partial because the
			// default Role does not grant them. Workload drafts do not
			// read that evidence, so it must not block them.
			continue
		}
		if c.Status != "complete" {
			return errors.New("plan requires complete available collection coverage")
		}
	}
	return nil
}

// clusterScopedCoverage holds the Coverage.Resource strings of
// collector.ClusterScopedResources.
var clusterScopedCoverage = func() map[string]bool {
	m := make(map[string]bool, len(collector.ClusterScopedResources))
	for _, gvr := range collector.ClusterScopedResources {
		m[gvr.String()] = true
	}
	return m
}()

// findTarget resolves the target strictly by (namespace, kind, name), where
// namespace is the bundle's single explicit namespace (validateSource checks
// there is exactly one). Evidence about an object with the same kind and name
// in any other namespace is never a match, so a draft can only ever target the
// namespace the snapshot was collected for.
func findTarget(b domain.Bundle, kind, name string) (domain.Evidence, error) {
	namespaces := domain.SplitNamespaces(b.Namespace)
	if len(namespaces) != 1 {
		return domain.Evidence{}, errors.New("plan requires one explicit namespace")
	}
	namespace := namespaces[0]
	var found *domain.Evidence
	for i := range b.Evidence {
		e := &b.Evidence[i]
		if e.Observation.Ref.Namespace == namespace && e.Observation.Ref.Kind == kind && e.Observation.Ref.Name == name {
			if found != nil {
				return domain.Evidence{}, errors.New("ambiguous target")
			}
			found = e
		}
	}
	if found == nil {
		return domain.Evidence{}, errors.New(kind + " " + namespace + "/" + name + " was not observed")
	}
	return *found, nil
}
func commonFields(e domain.Evidence, b domain.Bundle, now time.Time) Plan {
	var p Plan
	p.Baseline = e
	p.Target = e.Observation.Ref
	p.SchemaVersion = domain.Version
	p.PolicyVersion = Policy
	p.CreatedAt = now.UTC()
	p.ExpiresAt = p.CreatedAt.Add(Lifetime)
	p.SourceBundleDigest = domain.Hash(b)
	p.GitOpsManaged = domain.GitOpsManagedFromHashedLabels(e.Observation.Labels)
	p.Risk = "requires-human-review"
	p.DryRun = "not-performed"
	p.Execution = "not-authorized"
	p.RequiredChecks = checks()
	return p
}

// Build permits only a bounded +1 draft for a Deployment or StatefulSet.
// Fresh complete coverage is required, but never substitutes for
// admission, operational policy or human approval.
func Build(b domain.Bundle, kind, name string, replicas int64, now time.Time) (Plan, error) {
	if !scalableKinds[kind] {
		return Plan{}, errors.New("scale is not a valid operation for kind " + kind + " (only Deployment/StatefulSet have spec.replicas)")
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	p := commonFields(e, b, now)
	p.Operation = "scale-up"
	p.BeforeReplicas = e.Observation.Desired
	p.AfterReplicas = replicas
	p.Patch = scalePatch(p.Target, p.BeforeReplicas, p.AfterReplicas)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildRestart drafts a rolling restart (the pod-template annotation bump
// used by `kubectl rollout restart`) for a Deployment, StatefulSet or
// DaemonSet.
func BuildRestart(b domain.Bundle, kind, name string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("restart is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	p := commonFields(e, b, now)
	p.Operation = "restart"
	p.RestartedAt = p.CreatedAt.Format(time.RFC3339)
	p.Patch = restartPatch(p.Target, p.RestartedAt)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildProbeFix drafts a bounded increase (+probeFixFailureThresholdDelta,
// up to maxLivenessFailureThreshold) of one container's liveness probe
// failureThreshold. The baseline must show a configured probe for that
// container; a missing probe is rejected rather than added.
func BuildProbeFix(b domain.Bundle, kind, name, containerName string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("fix-probe is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	index := -1
	var before int32
	for i, c := range e.Observation.Containers {
		if c.Name == containerName {
			index, before = i, c.LivenessProbeFailureThreshold
			break
		}
	}
	if index < 0 {
		return Plan{}, errors.New("container " + containerName + " was not observed in this target's own template")
	}
	if before < 1 {
		return Plan{}, errors.New("container " + containerName + " has no liveness probe configured; nothing to fix")
	}
	after := before + probeFixFailureThresholdDelta
	if after > maxLivenessFailureThreshold {
		return Plan{}, errors.New("liveness failureThreshold is already at or above the safe ceiling of " + strconv.Itoa(maxLivenessFailureThreshold))
	}
	p := commonFields(e, b, now)
	p.Operation = "fix-probe"
	p.ContainerName = containerName
	p.ContainerIndex = index
	p.BeforeFailureThreshold = before
	p.AfterFailureThreshold = after
	p.Patch = probeFixPatch(p.Target, index, before, after)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildBumpMemoryLimit drafts a bounded increase
// (x memoryBumpNumerator/memoryBumpDenominator, up to maxMemoryLimitBytes)
// of one container's memory limit, addressing the "pod.oom-killed" finding.
// The baseline must show a positive memory limit for that container; an
// unset limit is rejected rather than invented.
func BuildBumpMemoryLimit(b domain.Bundle, kind, name, containerName string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("bump-memory-limit is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	index := -1
	var beforeRaw string
	for i, c := range e.Observation.Containers {
		if c.Name == containerName {
			index, beforeRaw = i, c.MemoryLimit
			break
		}
	}
	if index < 0 {
		return Plan{}, errors.New("container " + containerName + " was not observed in this target's own template")
	}
	before, err := apiresource.ParseQuantity(beforeRaw)
	if err != nil || before.Sign() <= 0 {
		return Plan{}, errors.New("container " + containerName + " has no memory limit configured; nothing to bump")
	}
	afterValue := before.Value() * memoryBumpNumerator / memoryBumpDenominator
	if afterValue <= before.Value() {
		return Plan{}, errors.New("memory limit is too small to bump by a meaningful amount")
	}
	if afterValue > maxMemoryLimitBytes {
		return Plan{}, errors.New("memory limit is already at or above the safe ceiling")
	}
	after := apiresource.NewQuantity(afterValue, apiresource.BinarySI)
	p := commonFields(e, b, now)
	p.Operation = "bump-memory-limit"
	p.ContainerName = containerName
	p.ContainerIndex = index
	p.BeforeMemoryLimit = before.String()
	p.AfterMemoryLimit = after.String()
	p.Patch = memoryLimitPatch(p.Target, index, p.BeforeMemoryLimit, p.AfterMemoryLimit)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildBumpCPURequest drafts a bounded increase
// (x cpuRequestBumpNumerator/cpuRequestBumpDenominator, up to
// maxCPURequestMillis) of one container's CPU request. The baseline must
// show a positive CPU request for that container; an unset request is
// rejected rather than invented. CPU limits are never touched.
func BuildBumpCPURequest(b domain.Bundle, kind, name, containerName string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("bump-cpu-request is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	index := -1
	var beforeRaw string
	for i, c := range e.Observation.Containers {
		if c.Name == containerName {
			index, beforeRaw = i, c.CPURequest
			break
		}
	}
	if index < 0 {
		return Plan{}, errors.New("container " + containerName + " was not observed in this target's own template")
	}
	before, err := apiresource.ParseQuantity(beforeRaw)
	if err != nil || before.Sign() <= 0 {
		return Plan{}, errors.New("container " + containerName + " has no CPU request configured; nothing to bump")
	}
	afterValue := before.MilliValue() * cpuRequestBumpNumerator / cpuRequestBumpDenominator
	if afterValue <= before.MilliValue() {
		return Plan{}, errors.New("CPU request is too small to bump by a meaningful amount")
	}
	if afterValue > maxCPURequestMillis {
		return Plan{}, errors.New("CPU request is already at or above the safe ceiling")
	}
	after := apiresource.NewMilliQuantity(afterValue, apiresource.DecimalSI)
	p := commonFields(e, b, now)
	p.Operation = "bump-cpu-request"
	p.ContainerName = containerName
	p.ContainerIndex = index
	p.BeforeCPURequest = before.String()
	p.AfterCPURequest = after.String()
	p.Patch = cpuRequestPatch(p.Target, index, p.BeforeCPURequest, p.AfterCPURequest)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildBumpCPULimit drafts a bounded increase
// (x cpuRequestBumpNumerator/cpuRequestBumpDenominator, up to
// maxCPURequestMillis) of one container's CPU limit. It addresses a
// "pod.cpu-throttled" container: the limit is what the kernel throttles
// against, so raising it is the change that removes the throttling, while
// raising the request only changes what the scheduler reserves.
//
// The baseline must show a positive limit; an unset limit is rejected
// rather than invented, because a container without a CPU limit is not
// throttled by one and the fix would be somewhere else.
func BuildBumpCPULimit(b domain.Bundle, kind, name, containerName string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("bump-cpu-limit is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	index := -1
	var beforeRaw string
	for i, c := range e.Observation.Containers {
		if c.Name == containerName {
			index, beforeRaw = i, c.CPULimit
			break
		}
	}
	if index < 0 {
		return Plan{}, errors.New("container " + containerName + " was not observed in this target's own template")
	}
	before, err := apiresource.ParseQuantity(beforeRaw)
	if err != nil || before.Sign() <= 0 {
		return Plan{}, errors.New("container " + containerName + " has no CPU limit configured; nothing to bump")
	}
	afterValue := before.MilliValue() * cpuRequestBumpNumerator / cpuRequestBumpDenominator
	if afterValue <= before.MilliValue() {
		return Plan{}, errors.New("CPU limit is too small to bump by a meaningful amount")
	}
	if afterValue > maxCPURequestMillis {
		return Plan{}, errors.New("CPU limit is already at or above the safe ceiling")
	}
	after := apiresource.NewMilliQuantity(afterValue, apiresource.DecimalSI)
	p := commonFields(e, b, now)
	p.Operation = "bump-cpu-limit"
	p.ContainerName = containerName
	p.ContainerIndex = index
	p.BeforeCPULimit = before.String()
	p.AfterCPULimit = after.String()
	p.Patch = cpuLimitPatch(p.Target, index, p.BeforeCPULimit, p.AfterCPULimit)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildBumpMemoryRequest drafts a bounded increase
// (x memoryRequestBumpNumerator/memoryRequestBumpDenominator, up to
// maxMemoryRequestBytes) of one container's memory request. It addresses a
// "pod.oom-killed" container that has no memory limit to raise: a larger
// request reserves node memory for it and lowers its OOM-kill priority under
// node pressure. The baseline must show a positive request; an unset request
// is rejected rather than invented, and the result may not exceed the
// container's own memory limit when one is set.
func BuildBumpMemoryRequest(b domain.Bundle, kind, name, containerName string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("bump-memory-request is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	index := -1
	var observed domain.Container
	for i, c := range e.Observation.Containers {
		if c.Name == containerName {
			index, observed = i, c
			break
		}
	}
	if index < 0 {
		return Plan{}, errors.New("container " + containerName + " was not observed in this target's own template")
	}
	before, err := apiresource.ParseQuantity(observed.MemoryRequest)
	if err != nil || before.Sign() <= 0 {
		return Plan{}, errors.New("container " + containerName + " has no memory request configured; nothing to bump")
	}
	after, err := bumpedMemoryRequest(before, observed.MemoryLimit)
	if err != nil {
		return Plan{}, err
	}
	p := commonFields(e, b, now)
	p.Operation = "bump-memory-request"
	p.ContainerName = containerName
	p.ContainerIndex = index
	p.BeforeMemoryRequest = before.String()
	p.AfterMemoryRequest = after.String()
	p.Patch = memoryRequestPatch(p.Target, index, p.BeforeMemoryRequest, p.AfterMemoryRequest)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// bumpedMemoryRequest returns the only request bump-memory-request may draft
// from before, refusing one above the ceiling or above a set limitRaw.
func bumpedMemoryRequest(before apiresource.Quantity, limitRaw string) (apiresource.Quantity, error) {
	afterValue := before.Value() * memoryRequestBumpNumerator / memoryRequestBumpDenominator
	if afterValue <= before.Value() {
		return apiresource.Quantity{}, errors.New("memory request is too small to bump by a meaningful amount")
	}
	if afterValue > maxMemoryRequestBytes {
		return apiresource.Quantity{}, errors.New("memory request is already at or above the safe ceiling")
	}
	if limitRaw != "" {
		limit, err := apiresource.ParseQuantity(limitRaw)
		if err != nil {
			return apiresource.Quantity{}, errors.New("container memory limit is unparsable")
		}
		if limit.Sign() > 0 && afterValue > limit.Value() {
			return apiresource.Quantity{}, errors.New("raised memory request would exceed the container's own memory limit; use bump-memory-limit instead")
		}
	}
	return *apiresource.NewQuantity(afterValue, apiresource.BinarySI), nil
}

// hpaSaturated reports whether an HPA observation shows it pinned at its
// maxReplicas (current and desired both at the ceiling) with unmet demand:
// a Resource metric above its utilization target, or ScalingLimited=True
// with reason TooManyReplicas. These are the facts behind the
// "hpa.at-ceiling-above-target" and "hpa.scaling-limited" findings.
func hpaSaturated(o domain.Observation) bool {
	if !o.HPABoundsObserved || !o.HPAObservedReplicas || o.HPAMaxReplicas < 1 || o.HPACurrentReplicas < o.HPAMaxReplicas || o.HPADesiredReplicas < o.HPAMaxReplicas {
		return false
	}
	for _, m := range o.HPAResourceMetrics {
		if m.CurrentAverageUtilization != nil && m.TargetAverageUtilization != nil && *m.CurrentAverageUtilization > *m.TargetAverageUtilization {
			return true
		}
	}
	for _, c := range o.Conditions {
		if c.Type == "ScalingLimited" && c.Status == "True" && c.Reason == "TooManyReplicas" {
			return true
		}
	}
	return false
}

// hpaScaleTargetValid requires the HPA to scale an apps/v1 Deployment or
// StatefulSet in its own namespace, the workloads the verifier can read.
func hpaScaleTargetValid(o domain.Observation) bool {
	t := o.HPATargetRef
	return t != nil && t.APIVersion == "apps/v1" && scalableKinds[t.Kind] && t.Namespace == o.Ref.Namespace && len(validation.IsDNS1123Subdomain(t.Name)) == 0
}

// BuildRaiseHPAMax drafts a bounded raise of one HorizontalPodAutoscaler's
// maxReplicas (see RaisedHPAMax, up to maxHPAMaxReplicas). The baseline
// must show the HPA pinned at its ceiling with unmet demand (hpaSaturated);
// minReplicas, metrics and the scale target are never touched.
func BuildRaiseHPAMax(b domain.Bundle, name string, now time.Time) (Plan, error) {
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, hpaKind, name)
	if err != nil {
		return Plan{}, err
	}
	o := e.Observation
	if !hpaScaleTargetValid(o) {
		return Plan{}, errors.New("HorizontalPodAutoscaler " + name + " does not scale an observed apps/v1 Deployment or StatefulSet")
	}
	if !hpaSaturated(o) {
		return Plan{}, errors.New("HorizontalPodAutoscaler " + name + " is not pinned at its maxReplicas with unmet demand; nothing to raise")
	}
	after := RaisedHPAMax(o.HPAMaxReplicas)
	if after > maxHPAMaxReplicas {
		return Plan{}, errors.New("maxReplicas is already at or near the safe ceiling of " + strconv.Itoa(maxHPAMaxReplicas))
	}
	p := commonFields(e, b, now)
	p.Operation = "raise-hpa-max"
	p.BeforeMaxReplicas = o.HPAMaxReplicas
	p.AfterMaxReplicas = after
	p.Patch = hpaMaxPatch(p.Target, o, p.BeforeMaxReplicas, p.AfterMaxReplicas)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

func Validate(p Plan, now time.Time) error {
	if p.SchemaVersion != domain.Version || p.PolicyVersion != Policy || p.ID != Digest(p) {
		return errors.New("unsupported or altered plan")
	}
	switch p.Operation {
	case "scale-up", "restart", "fix-probe", "bump-memory-limit", "bump-cpu-limit", "bump-cpu-request", "bump-memory-request", "raise-hpa-max":
	default:
		return errors.New("unsupported operation")
	}
	// The Build* functions already refuse GitOps-managed targets; a plan
	// loaded from disk is untrusted, so check again.
	if p.GitOpsManaged {
		return errors.New("GitOps-managed plans are denied, not just advisory")
	}
	r := p.Target
	operationValidForKind := (p.Operation == "scale-up" && scalableKinds[r.Kind]) || ((p.Operation == "restart" || containerOperations[p.Operation]) && restartableKinds[r.Kind]) || (p.Operation == "raise-hpa-max" && r.Kind == hpaKind)
	apiVersion := "apps/v1"
	if r.Kind == hpaKind {
		apiVersion = "autoscaling/v2"
	}
	if !operationValidForKind || r.APIVersion != apiVersion || r.Cluster == "" || r.UID == "" || r.ResourceVersion == "" || len(validation.IsDNS1123Label(r.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(r.Name)) != 0 {
		return errors.New("plan target lacks a valid identity, kind or version for this operation")
	}
	if r.Namespace == "default" || strings.HasPrefix(r.Namespace, "kube-") {
		return errors.New("draft policy denies protected namespaces")
	}
	if p.CreatedAt.IsZero() || p.CreatedAt.After(now) || !p.ExpiresAt.Equal(p.CreatedAt.Add(Lifetime)) || !now.Before(p.ExpiresAt) {
		return errors.New("plan is future-dated, expired or has invalid lifetime")
	}
	e := p.Baseline
	if e.SchemaVersion != domain.Version || e.ID != evidence.Digest(e) || domain.Hash(e.Observation.Ref) != domain.Hash(r) || e.ObservedAt.IsZero() || e.IngestedAt.IsZero() || e.ObservedAt.After(p.CreatedAt) || p.CreatedAt.Sub(e.ObservedAt) > Lifetime {
		return errors.New("baseline evidence is invalid, stale or mismatched")
	}
	if len(p.SourceBundleDigest) != 64 {
		return errors.New("invalid source digest")
	}
	// The patch addresses its container by index and the person reviewing
	// the plan reads its name: in the baseline both must be the same
	// container. The executor checks the live object again, but a plan
	// whose two identities disagree is not one a person approved.
	if containerOperations[p.Operation] {
		cs := e.Observation.Containers
		if p.ContainerIndex < 0 || p.ContainerIndex >= len(cs) || cs[p.ContainerIndex].Name != p.ContainerName {
			return errors.New("plan container index does not name its container in the baseline")
		}
	}
	baselineBundle := domain.Bundle{SchemaVersion: domain.Version, Cluster: r.Cluster, Namespace: r.Namespace, CollectedAt: p.CreatedAt, Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: coverageResourceNames[r.Kind], Namespace: r.Namespace, Status: "complete"}}}
	if evidence.Validate(baselineBundle) != nil || e.IngestedAt.After(p.CreatedAt) {
		return errors.New("invalid baseline scope or ingestion time")
	}
	for _, c := range p.SourceBundleDigest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return errors.New("invalid source digest")
		}
	}
	// IncidentID is optional but must be a well-formed digest when set.
	if p.IncidentID != "" {
		if len(p.IncidentID) != 64 {
			return errors.New("invalid incident id")
		}
		for _, c := range p.IncidentID {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return errors.New("invalid incident id")
			}
		}
	}
	if err := validPodSelector(p.Operation, p.PodSelector); err != nil {
		return err
	}
	if p.Operation != "bump-memory-request" && (p.BeforeMemoryRequest != "" || p.AfterMemoryRequest != "") {
		return errors.New("only a bump-memory-request plan may carry a memory-request change")
	}
	if p.Operation != "bump-cpu-limit" && (p.BeforeCPULimit != "" || p.AfterCPULimit != "") {
		return errors.New("only a bump-cpu-limit plan may carry a CPU-limit change")
	}
	if p.Operation != "raise-hpa-max" && (p.BeforeMaxReplicas != 0 || p.AfterMaxReplicas != 0) {
		return errors.New("only a raise-hpa-max plan may carry a maxReplicas change")
	}
	switch p.Operation {
	case "scale-up":
		if p.RestartedAt != "" {
			return errors.New("scale-up plan must not carry a restart timestamp")
		}
		if p.BeforeReplicas < 1 || p.BeforeReplicas >= 10 || p.AfterReplicas != p.BeforeReplicas+1 || p.Baseline.Observation.Desired != p.BeforeReplicas {
			return errors.New("draft permits only +1 replica from 1..9; no zero, downscale or larger delta")
		}
		if domain.Hash(p.Patch) != domain.Hash(scalePatch(r, p.BeforeReplicas, p.AfterReplicas)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "restart":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 {
			return errors.New("restart plan must not carry a replica change")
		}
		restartedAt, err := time.Parse(time.RFC3339, p.RestartedAt)
		if err != nil || restartedAt.Before(p.CreatedAt.Add(-time.Second)) || restartedAt.After(p.CreatedAt.Add(time.Second)) {
			return errors.New("restart timestamp missing or not bound to this plan's own creation time")
		}
		if domain.Hash(p.Patch) != domain.Hash(restartPatch(r, p.RestartedAt)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "fix-probe":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt != "" {
			return errors.New("fix-probe plan must not carry a replica change or restart timestamp")
		}
		if p.ContainerName == "" || p.ContainerIndex < 0 {
			return errors.New("fix-probe plan is missing its own container identity")
		}
		if p.BeforeFailureThreshold < 1 || p.AfterFailureThreshold != p.BeforeFailureThreshold+probeFixFailureThresholdDelta || p.AfterFailureThreshold > maxLivenessFailureThreshold {
			return errors.New("draft permits only a bounded +" + strconv.Itoa(probeFixFailureThresholdDelta) + " liveness failureThreshold increase, up to " + strconv.Itoa(maxLivenessFailureThreshold))
		}
		found := false
		for _, c := range p.Baseline.Observation.Containers {
			if c.Name == p.ContainerName && c.LivenessProbeFailureThreshold == p.BeforeFailureThreshold {
				found = true
				break
			}
		}
		if !found {
			return errors.New("baseline does not actually show this container with this failureThreshold")
		}
		if domain.Hash(p.Patch) != domain.Hash(probeFixPatch(r, p.ContainerIndex, p.BeforeFailureThreshold, p.AfterFailureThreshold)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "bump-memory-limit":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt != "" || p.BeforeFailureThreshold != 0 || p.AfterFailureThreshold != 0 || p.BeforeCPURequest != "" || p.AfterCPURequest != "" {
			return errors.New("bump-memory-limit plan must not carry a replica change, restart timestamp, probe change or CPU-request change")
		}
		if p.ContainerName == "" || p.ContainerIndex < 0 {
			return errors.New("bump-memory-limit plan is missing its own container identity")
		}
		before, err := apiresource.ParseQuantity(p.BeforeMemoryLimit)
		if err != nil || before.Sign() <= 0 {
			return errors.New("bump-memory-limit plan has no valid prior memory limit")
		}
		after, err := apiresource.ParseQuantity(p.AfterMemoryLimit)
		if err != nil || after.Cmp(before) <= 0 || after.Value() != before.Value()*memoryBumpNumerator/memoryBumpDenominator {
			return errors.New("draft permits only a bounded memory-limit increase at the fixed ratio")
		}
		if after.Value() > maxMemoryLimitBytes {
			return errors.New("memory limit exceeds the safe ceiling")
		}
		found := false
		for _, c := range p.Baseline.Observation.Containers {
			if c.Name == p.ContainerName {
				if baseline, err := apiresource.ParseQuantity(c.MemoryLimit); err == nil && baseline.Cmp(before) == 0 {
					found = true
				}
				break
			}
		}
		if !found {
			return errors.New("baseline does not actually show this container with this memory limit")
		}
		if domain.Hash(p.Patch) != domain.Hash(memoryLimitPatch(r, p.ContainerIndex, p.BeforeMemoryLimit, p.AfterMemoryLimit)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "bump-cpu-request":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt != "" || p.BeforeFailureThreshold != 0 || p.AfterFailureThreshold != 0 || p.BeforeMemoryLimit != "" || p.AfterMemoryLimit != "" {
			return errors.New("bump-cpu-request plan must not carry a replica change, restart timestamp, probe change or memory-limit change")
		}
		if p.ContainerName == "" || p.ContainerIndex < 0 {
			return errors.New("bump-cpu-request plan is missing its own container identity")
		}
		before, err := apiresource.ParseQuantity(p.BeforeCPURequest)
		if err != nil || before.Sign() <= 0 {
			return errors.New("bump-cpu-request plan has no valid prior CPU request")
		}
		after, err := apiresource.ParseQuantity(p.AfterCPURequest)
		if err != nil || after.Cmp(before) <= 0 || after.MilliValue() != before.MilliValue()*cpuRequestBumpNumerator/cpuRequestBumpDenominator {
			return errors.New("draft permits only a bounded CPU-request increase at the fixed ratio")
		}
		if after.MilliValue() > maxCPURequestMillis {
			return errors.New("CPU request exceeds the safe ceiling")
		}
		found := false
		for _, c := range p.Baseline.Observation.Containers {
			if c.Name == p.ContainerName {
				if baseline, err := apiresource.ParseQuantity(c.CPURequest); err == nil && baseline.Cmp(before) == 0 {
					found = true
				}
				break
			}
		}
		if !found {
			return errors.New("baseline does not actually show this container with this CPU request")
		}
		if domain.Hash(p.Patch) != domain.Hash(cpuRequestPatch(r, p.ContainerIndex, p.BeforeCPURequest, p.AfterCPURequest)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "bump-cpu-limit":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt != "" || p.BeforeFailureThreshold != 0 || p.AfterFailureThreshold != 0 || p.BeforeMemoryLimit != "" || p.AfterMemoryLimit != "" || p.BeforeCPURequest != "" || p.AfterCPURequest != "" {
			return errors.New("bump-cpu-limit plan must not carry a replica change, restart timestamp, probe change, memory-limit change or CPU-request change")
		}
		if p.ContainerName == "" || p.ContainerIndex < 0 {
			return errors.New("bump-cpu-limit plan is missing its own container identity")
		}
		before, err := apiresource.ParseQuantity(p.BeforeCPULimit)
		if err != nil || before.Sign() <= 0 {
			return errors.New("bump-cpu-limit plan has no valid prior CPU limit")
		}
		after, err := apiresource.ParseQuantity(p.AfterCPULimit)
		if err != nil || after.Cmp(before) <= 0 || after.MilliValue() != before.MilliValue()*cpuRequestBumpNumerator/cpuRequestBumpDenominator {
			return errors.New("draft permits only a bounded CPU-limit increase at the fixed ratio")
		}
		if after.MilliValue() > maxCPURequestMillis {
			return errors.New("CPU limit exceeds the safe ceiling")
		}
		found := false
		for _, c := range p.Baseline.Observation.Containers {
			if c.Name == p.ContainerName {
				if baseline, err := apiresource.ParseQuantity(c.CPULimit); err == nil && baseline.Cmp(before) == 0 {
					found = true
				}
				break
			}
		}
		if !found {
			return errors.New("baseline does not actually show this container with this CPU limit")
		}
		if domain.Hash(p.Patch) != domain.Hash(cpuLimitPatch(r, p.ContainerIndex, p.BeforeCPULimit, p.AfterCPULimit)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "bump-memory-request":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt != "" || p.BeforeFailureThreshold != 0 || p.AfterFailureThreshold != 0 || p.BeforeMemoryLimit != "" || p.AfterMemoryLimit != "" || p.BeforeCPURequest != "" || p.AfterCPURequest != "" {
			return errors.New("bump-memory-request plan must not carry a replica change, restart timestamp, probe change, memory-limit change or CPU-request change")
		}
		if p.ContainerName == "" || p.ContainerIndex < 0 {
			return errors.New("bump-memory-request plan is missing its own container identity")
		}
		before, err := apiresource.ParseQuantity(p.BeforeMemoryRequest)
		if err != nil || before.Sign() <= 0 {
			return errors.New("bump-memory-request plan has no valid prior memory request")
		}
		var baseline *domain.Container
		for i := range p.Baseline.Observation.Containers {
			if c := p.Baseline.Observation.Containers[i]; c.Name == p.ContainerName {
				if q, err := apiresource.ParseQuantity(c.MemoryRequest); err == nil && q.Cmp(before) == 0 {
					baseline = &p.Baseline.Observation.Containers[i]
				}
				break
			}
		}
		if baseline == nil {
			return errors.New("baseline does not actually show this container with this memory request")
		}
		want, err := bumpedMemoryRequest(before, baseline.MemoryLimit)
		if err != nil {
			return err
		}
		after, err := apiresource.ParseQuantity(p.AfterMemoryRequest)
		if err != nil || after.Cmp(want) != 0 {
			return errors.New("draft permits only a bounded memory-request increase at the fixed ratio")
		}
		if domain.Hash(p.Patch) != domain.Hash(memoryRequestPatch(r, p.ContainerIndex, p.BeforeMemoryRequest, p.AfterMemoryRequest)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "raise-hpa-max":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt != "" || p.ContainerName != "" || p.ContainerIndex != 0 || p.BeforeFailureThreshold != 0 || p.AfterFailureThreshold != 0 || p.BeforeMemoryLimit != "" || p.AfterMemoryLimit != "" || p.BeforeCPURequest != "" || p.AfterCPURequest != "" {
			return errors.New("raise-hpa-max plan must not carry a workload or container change")
		}
		o := p.Baseline.Observation
		if !hpaScaleTargetValid(o) || !hpaSaturated(o) || o.HPAMaxReplicas != p.BeforeMaxReplicas {
			return errors.New("baseline does not show this HorizontalPodAutoscaler pinned at this maxReplicas with unmet demand")
		}
		if p.BeforeMaxReplicas < 1 || p.AfterMaxReplicas != RaisedHPAMax(p.BeforeMaxReplicas) || p.AfterMaxReplicas > maxHPAMaxReplicas {
			return errors.New("draft permits only a bounded ceil(25%) maxReplicas raise, up to " + strconv.Itoa(maxHPAMaxReplicas))
		}
		if domain.Hash(p.Patch) != domain.Hash(hpaMaxPatch(r, o, p.BeforeMaxReplicas, p.AfterMaxReplicas)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	}
	if p.Execution != "not-authorized" || p.DryRun != "not-performed" || p.Risk != "requires-human-review" || domain.Hash(p.RequiredChecks) != domain.Hash(checks()) {
		return errors.New("draft cannot claim approval, dry-run or completed prechecks")
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > MaxBytes {
		return errors.New("plan exceeds 64 KiB or is invalid")
	}
	return nil
}

func Decode(r io.Reader, now time.Time) (Plan, error) {
	var p Plan
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return p, err
	}
	if len(raw) > MaxBytes {
		return p, errors.New("plan exceeds 64 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return p, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return p, errors.New("trailing plan data")
	}
	return p, Validate(p, now)
}
func Load(path string, now time.Time) (Plan, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Plan{}, err
	}
	if !info.Mode().IsRegular() {
		return Plan{}, errors.New("plan must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return Plan{}, err
	}
	defer f.Close()
	return Decode(f, now)
}
func Save(path string, p Plan, now time.Time) error {
	if err := Validate(p, now); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if len(raw)+1 > MaxBytes {
		return errors.New("formatted plan exceeds 64 KiB")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}

// maxPodSelectorBytes bounds a plan's PodSelector.
const maxPodSelectorBytes = 1024

// validPodSelector accepts an empty selector, or on a bump-memory-limit
// plan a non-empty equality-only selector in its canonical form, so the
// string the transport guard compares is the one the executor sends.
func validPodSelector(operation, selector string) error {
	if selector == "" {
		return nil
	}
	if operation != "bump-memory-limit" {
		return errors.New("only a bump-memory-limit plan may carry a pod selector")
	}
	if len(selector) > maxPodSelectorBytes {
		return errors.New("pod selector is too long")
	}
	set, err := labels.ConvertSelectorToLabelsMap(selector)
	if err != nil || len(set) == 0 || labels.SelectorFromSet(set).String() != selector {
		return errors.New("pod selector must be a canonical equality selector")
	}
	return nil
}
