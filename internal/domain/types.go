// Package domain defines the versioned, minimized evidence contract.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const Version = "k8g.io/v1alpha1"

type ResourceRef struct {
	Cluster         string `json:"cluster"`
	APIVersion      string `json:"apiVersion"`
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

func (r ResourceRef) Key() string {
	return Hash([]string{r.Cluster, r.APIVersion, r.Kind, r.Namespace, r.Name, r.UID})
}

// MaxNamespaces bounds a namespace list (-n a,b,c).
const MaxNamespaces = 50

// SplitNamespaces turns a namespace flag or config value, one name or a
// comma-separated list ("a,b,c"), into its names: trimmed, without empty
// entries or repeats, in the order given.
func SplitNamespaces(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range strings.Split(s, ",") {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// NormalEventsDroppedReason is the Event coverage reason when every
// Warning Event was collected and only Normal Events were cut by a budget.
const NormalEventsDroppedReason = "normal-events-dropped-by-budget"

// ResolvableCoverage reports whether coverage is complete enough to treat
// an incident missing from the report as resolved: every list complete,
// except Event lists that lost only Normal Events. A report can be
// "partial" and still resolvable this way.
func ResolvableCoverage(coverage []Coverage) bool {
	for _, c := range coverage {
		if c.Status != "complete" && c.Reason != NormalEventsDroppedReason {
			return false
		}
	}
	return true
}

// InScope reports whether namespace belongs to a collection scope: "*"
// (all namespaces) or one name or a comma-separated list of names.
func InScope(scope, namespace string) bool {
	if scope == "*" {
		return true
	}
	for _, n := range SplitNamespaces(scope) {
		if n == namespace {
			return true
		}
	}
	return false
}

// ParseTarget splits a target written as kind/name or namespace/kind/name;
// namespace is "" in the short form. It rejects empty parts and targets
// longer than 300 bytes.
func ParseTarget(target string) (namespace, kind, name string, err error) {
	parts := strings.Split(target, "/")
	if len(parts) == 3 {
		namespace, parts = parts[0], parts[1:]
		if namespace == "" {
			parts = nil
		}
	}
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || len(target) > 300 {
		return "", "", "", errors.New("target must be kind/name or namespace/kind/name")
	}
	return namespace, parts[0], parts[1], nil
}

func Hash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// GitOpsLabelKeys are the well-known GitOps/Helm ownership label keys. Callers
// check them differently: GitOpsManagedFromHashedLabels against hashed
// evidence, internal/remediation against live objects.
var GitOpsLabelKeys = []string{"app.kubernetes.io/managed-by", "argocd.argoproj.io/instance", "kustomize.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/name"}

var gitOpsLabelKeyHashes = func() map[string]bool {
	out := make(map[string]bool, len(GitOpsLabelKeys))
	for _, k := range GitOpsLabelKeys {
		out[Hash(k)] = true
	}
	return out
}()

// GitOpsManagedFromHashedLabels reports whether a hashed label map
// (hash(key)->hash(value)) contains a well-known ownership label key, without
// decoding any value. true means a manual fix is likely to be overwritten by
// the owning controller; it does not prove that controller is still running.
func GitOpsManagedFromHashedLabels(labels map[string]string) bool {
	for hashedKey := range labels {
		if gitOpsLabelKeyHashes[hashedKey] {
			return true
		}
	}
	return false
}

type Container struct {
	Name                string `json:"name"`
	Waiting             string `json:"waiting,omitempty"`
	Terminated          string `json:"terminated,omitempty"`
	PreviousTermination string `json:"previousTermination,omitempty"`
	Restarts            int32  `json:"restarts"`
	MemoryLimit         string `json:"memoryLimit,omitempty"`
	// CPULimit is spec.resources.limits.cpu, empty when unset. A
	// container that reaches it is throttled rather than killed, which
	// is why it is collected separately from the request.
	CPULimit string `json:"cpuLimit,omitempty"`
	// Ready is status.containerStatuses[].ready as "True"/"False", or "" when
	// not collected. A tri-state string so that absence is never read as "not
	// ready"; a Running container with Ready "False" indicates a failing
	// readiness probe.
	Ready string `json:"ready,omitempty"`
	// LivenessProbe* are spec.livenessProbe settings, all 0 when no probe is
	// configured (the API server defaults a configured probe's unset fields).
	// Used by the remediation "fix-probe" operation (actionplan.BuildProbeFix),
	// not by analyzers.
	LivenessProbeFailureThreshold    int32 `json:"livenessProbeFailureThreshold,omitempty"`
	LivenessProbePeriodSeconds       int32 `json:"livenessProbePeriodSeconds,omitempty"`
	LivenessProbeInitialDelaySeconds int32 `json:"livenessProbeInitialDelaySeconds,omitempty"`
	// Probed is true when the container spec configures a liveness,
	// readiness or startup probe. A not-ready container without one is
	// not evidence of a failing probe.
	Probed bool `json:"probed,omitempty"`
	// IsInit marks an init container. A failing init container blocks the
	// Pod's regular containers from starting at all.
	IsInit bool `json:"isInit,omitempty"`
	// CPURequest/MemoryRequest are spec.resources.requests.cpu/memory, empty
	// when unset (nothing reserved by the scheduler, no priority under node
	// pressure). Collected for Pod containers and workload pod templates.
	CPURequest    string `json:"cpuRequest,omitempty"`
	MemoryRequest string `json:"memoryRequest,omitempty"`
	// ImageHash is Hash(spec.template.spec.containers[].image), set for
	// workload pod templates (Deployment, ReplicaSet, StatefulSet,
	// DaemonSet) only. internal/changes compares it between ReplicaSet
	// revisions to tell an image change from another template change; the
	// image reference itself is not collected.
	ImageHash string `json:"imageHash,omitempty"`
	// ExitCategory is what the container's current or last termination
	// message says, as one fixed category (collect/kubernetes.ExitCategory):
	// "no-space" (no space left on device: a filesystem's bytes or inodes
	// are full), "read-only-filesystem" or "too-many-open-files"; empty
	// when the message says none of these. The message is not collected.
	ExitCategory string `json:"exitCategory,omitempty"`
	// LogsOnError is true when spec terminationMessagePolicy is
	// FallbackToLogsOnError: a container that fails without writing a
	// termination message gets its last log lines as one, which is where
	// ExitCategory finds a cause such as a full disk.
	LogsOnError bool `json:"logsOnError,omitempty"`
}
type Condition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// LastTransitionTime (RFC3339) is when the API server recorded the last
	// Status change; lets analyzers tell a fresh transition from a lingering
	// one.
	LastTransitionTime string `json:"lastTransitionTime,omitempty"`
}

// Observation deliberately excludes raw manifests, arbitrary messages and credentials.
type Observation struct {
	Ref        ResourceRef       `json:"ref"`
	Owners     []ResourceRef     `json:"owners,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Selector   map[string]string `json:"selector,omitempty"`
	Node       string            `json:"node,omitempty"`
	Phase      string            `json:"phase,omitempty"`
	Containers []Container       `json:"containers,omitempty"`
	Conditions []Condition       `json:"conditions,omitempty"`
	Desired    int64             `json:"desired,omitempty"`
	Available  int64             `json:"available,omitempty"`
	// CreatedReplicas is status.replicas (Deployment/StatefulSet). Desired >
	// CreatedReplicas means the controller could not create the Pods at all
	// (commonly a ResourceQuota denial), an earlier failure than
	// Desired > Available.
	CreatedReplicas    int64  `json:"createdReplicas,omitempty"`
	Generation         int64  `json:"generation,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	ServiceType        string `json:"serviceType,omitempty"`
	ServiceName        string `json:"serviceName,omitempty"`
	ReadyEndpoints     int    `json:"readyEndpoints,omitempty"`
	EventReason        string `json:"eventReason,omitempty"`
	EventCategory      string `json:"eventCategory,omitempty"`
	EventCount         int64  `json:"eventCount,omitempty"`
	EventTime          string `json:"eventTime,omitempty"`
	// EventFirstTime is when the Event first occurred, where EventTime is
	// its latest occurrence. A repeating Warning Event's first occurrence
	// is when the failure began, which is not the same question as when it
	// was last seen.
	EventFirstTime       string       `json:"eventFirstTime,omitempty"`
	Regarding            *ResourceRef `json:"regarding,omitempty"`
	RiskySecurityContext bool         `json:"riskySecurityContext,omitempty"`
	// StorageClassName is a PVC's spec.storageClassName. omitempty makes an
	// explicit "" (cluster default) indistinguishable from unset, so analyzers
	// act only on a non-empty name.
	StorageClassName string `json:"storageClassName,omitempty"`
	// VolumeBindingMode is a StorageClass's volumeBindingMode.
	// WaitForFirstConsumer (the EBS CSI / EKS Auto Mode default, and common
	// on GKE/AKS) deliberately leaves a PVC Pending until a Pod uses it.
	VolumeBindingMode string `json:"volumeBindingMode,omitempty"`
	// VolumeName is a PVC's spec.volumeName (empty while unbound). Used only
	// for the PVC -> PersistentVolume graph edge.
	VolumeName string `json:"volumeName,omitempty"`
	// PVCNames (Pod-only) are the sorted, distinct claim names from
	// spec.volumes[].persistentVolumeClaim, used for the Pod -> PVC graph edge.
	PVCNames []string `json:"pvcNames,omitempty"`
	// ConfigMapNames/SecretNames (Pod-only) are the sorted, distinct names
	// of the ConfigMaps and Secrets the Pod reads: spec.volumes[] (configMap,
	// secret, projected sources) and its containers' envFrom and
	// env[].valueFrom. Names only: no key, value or data is collected. Used
	// by internal/sre/correlate to relate Pods to a ConfigMap or Secret.
	ConfigMapNames []string `json:"configMapNames,omitempty"`
	SecretNames    []string `json:"secretNames,omitempty"`
	// CreatedAt (RFC3339) is metadata.creationTimestamp, for every Kind.
	CreatedAt string `json:"createdAt,omitempty"`
	// Schedule/Suspend/LastScheduleTime/LastSuccessfulTime are CronJob-only
	// (spec.schedule, spec.suspend, status.lastScheduleTime,
	// status.lastSuccessfulTime). Times are uninterpreted RFC3339 strings.
	Schedule           string `json:"schedule,omitempty"`
	Suspend            bool   `json:"suspend,omitempty"`
	LastScheduleTime   string `json:"lastScheduleTime,omitempty"`
	LastSuccessfulTime string `json:"lastSuccessfulTime,omitempty"`
	// QuotaHard/QuotaUsed are ResourceQuota-only (status.hard/status.used).
	// Not hashed: keys are a fixed resource-name vocabulary and values are
	// quantities, neither identifying.
	QuotaHard map[string]string `json:"quotaHard,omitempty"`
	QuotaUsed map[string]string `json:"quotaUsed,omitempty"`
	// IngressAddresses/IngressBackendServices are Ingress-only: the
	// status.loadBalancer.ingress hostnames/IPs, and the sorted, distinct
	// backend Service names from spec.rules and spec.defaultBackend.
	IngressAddresses       []string `json:"ingressAddresses,omitempty"`
	IngressBackendServices []string `json:"ingressBackendServices,omitempty"`
	// CertNotAfter/CertNotBefore are cert-manager Certificate-only
	// (status.notAfter/status.notBefore, RFC3339), so expiry needs no Secret
	// access. Readiness comes from the Ready condition.
	CertNotAfter  string `json:"certNotAfter,omitempty"`
	CertNotBefore string `json:"certNotBefore,omitempty"`
	// KumaMTLSCertExpiration/KumaDataplaneDisconnectedAt are Kuma
	// DataplaneInsight-only (RFC3339, per kumahq/kuma
	// api/mesh/v1alpha1/dataplane_insight.proto):
	// status.mTLS.certificateExpirationTime and the latest
	// status.subscriptions[].disconnectTime. A disconnected sidecar keeps
	// serving its last Envoy config rather than failing closed.
	KumaMTLSCertExpiration      string `json:"kumaMtlsCertExpiration,omitempty"`
	KumaDataplaneDisconnectedAt string `json:"kumaDataplaneDisconnectedAt,omitempty"`
	// KumaMTLSCertRegeneratedAt is status.mTLS.lastCertificateRegeneration:
	// when the current certificate was issued. With KumaMTLSCertExpiration
	// it gives the certificate's own lifetime, which Kuma keeps short
	// (24h by default) and rotates automatically.
	KumaMTLSCertRegeneratedAt string `json:"kumaMtlsCertRegeneratedAt,omitempty"`
	// PDB* are PodDisruptionBudget status counters. disruptionsAllowed == 0
	// only blocks voluntary disruption when expectedPods > 0; a selector that
	// matches nothing also reports 0.
	PDBDisruptionsAllowed int64 `json:"pdbDisruptionsAllowed,omitempty"`
	PDBExpectedPods       int64 `json:"pdbExpectedPods,omitempty"`
	PDBCurrentHealthy     int64 `json:"pdbCurrentHealthy,omitempty"`
	PDBDesiredHealthy     int64 `json:"pdbDesiredHealthy,omitempty"`
	// NetPolPolicyTypes/NetPolEgressRuleCount/NetPolEgressMayAllowDNS are
	// NetworkPolicy-only. RuleCount == 0 with policyType "Egress" denies all
	// egress. MayAllowDNS is conservative: true if any egress rule has no port
	// restriction or allows port 53, so false only when every rule lists
	// specific ports and none is 53.
	NetPolPolicyTypes       []string `json:"netPolPolicyTypes,omitempty"`
	NetPolEgressRuleCount   int64    `json:"netPolEgressRuleCount,omitempty"`
	NetPolEgressMayAllowDNS bool     `json:"netPolEgressMayAllowDns,omitempty"`
	// NetPolIngress/NetPolEgress are the policy's rules for reachability
	// checks; label keys and values are hashed like Labels/Selector.
	// NetPolSelectorUnsupported marks a spec.podSelector that uses
	// matchExpressions, which the evaluator does not interpret.
	NetPolIngress             []NetPolRule `json:"netPolIngress,omitempty"`
	NetPolEgress              []NetPolRule `json:"netPolEgress,omitempty"`
	NetPolSelectorUnsupported bool         `json:"netPolSelectorUnsupported,omitempty"`
	// NetPolIngressDeny/NetPolEgressDeny are Cilium deny rules, which win
	// over any allow. NetPolNoDefaultDeny lists directions ("Ingress",
	// "Egress") where a Cilium policy sets enableDefaultDeny to false and so
	// does not isolate the endpoints it selects.
	NetPolIngressDeny   []NetPolRule `json:"netPolIngressDeny,omitempty"`
	NetPolEgressDeny    []NetPolRule `json:"netPolEgressDeny,omitempty"`
	NetPolNoDefaultDeny []string     `json:"netPolNoDefaultDeny,omitempty"`
	// ServicePorts are a Service's spec.ports; PodPorts are a Pod's declared
	// container ports, used to resolve named ports.
	ServicePorts []ServicePort `json:"servicePorts,omitempty"`
	PodPorts     []PodPort     `json:"podPorts,omitempty"`
	// PodIPs are a Pod's status.podIPs, matched against CIDR peers of
	// Calico and Antrea policies.
	PodIPs []string `json:"podIPs,omitempty"`
	// OrderedPolicy is a Calico or Antrea policy; PolicyTier is a Calico or
	// Antrea Tier.
	OrderedPolicy *OrderedPolicy `json:"orderedPolicy,omitempty"`
	PolicyTier    *PolicyTier    `json:"policyTier,omitempty"`
	// RouteParentRefs/RouteBackendRefs are HTTPRoute/GRPCRoute-only graph
	// edges from spec.parentRefs and spec.rules[].backendRefs. Namespace and
	// Kind ("Gateway"/"Service") are defaulted per Gateway API; refs to other
	// Kinds are skipped.
	RouteParentRefs  []ResourceRef `json:"routeParentRefs,omitempty"`
	RouteBackendRefs []ResourceRef `json:"routeBackendRefs,omitempty"`
	// HPA fields retain only its structured scale target, configured bounds
	// and controller-reported replica counts. They support factual diagnosis
	// without treating a scaling transition as a failure or collecting
	// arbitrary metric payloads.
	HPATargetRef        *ResourceRef `json:"hpaTargetRef,omitempty"`
	HPABoundsObserved   bool         `json:"hpaBoundsObserved,omitempty"`
	HPAMinReplicas      int64        `json:"hpaMinReplicas,omitempty"`
	HPAMaxReplicas      int64        `json:"hpaMaxReplicas,omitempty"`
	HPAObservedReplicas bool         `json:"hpaObservedReplicas,omitempty"`
	HPACurrentReplicas  int64        `json:"hpaCurrentReplicas,omitempty"`
	HPADesiredReplicas  int64        `json:"hpaDesiredReplicas,omitempty"`
	// HPAResourceMetrics pairs each autoscaling/v2 Resource metric target with
	// its current value. Pods/Object/External metrics are excluded: their
	// meaning depends on an external metrics backend.
	HPAResourceMetrics []HPAResourceMetric `json:"hpaResourceMetrics,omitempty"`
	// NodeUnschedulable/NodeTaints are Node-only (spec.unschedulable and
	// spec.taints[].key; taint values are free text and not collected). They
	// distinguish a cordoned or shutting-down Node from a Ready failure.
	NodeUnschedulable bool     `json:"nodeUnschedulable,omitempty"`
	NodeTaints        []string `json:"nodeTaints,omitempty"`
	// TerminatedByNodeShutdown is Pod-only: the kubelet's graceful node
	// shutdown terminated it (status.reason Terminated with the "imminent
	// node shutdown" message, as on a preempted Spot VM). The message itself
	// is not collected.
	TerminatedByNodeShutdown bool `json:"terminatedByNodeShutdown,omitempty"`
	// EvictedFor is Pod-only: when the kubelet evicted it (status.reason
	// Evicted), what for, as one fixed category read from the message
	// (collect/kubernetes.EvictionCategory): "ephemeral-storage-limit",
	// "emptydir-limit", "node-memory", "node-disk", "node-inodes",
	// "node-pids" or "unclassified". The message itself is not collected.
	EvictedFor string `json:"evictedFor,omitempty"`
	// PolicyResults is PolicyReport-only (wgpolicyk8s.io/v1alpha2 .results[]):
	// one entry per failing result and target, pass/skip excluded. Each entry
	// is about another resource, like Regarding for Events. Free-text messages
	// are not collected.
	PolicyResults []PolicyResult `json:"policyResults,omitempty"`
	// VulnerabilitySummary is set only for a Trivy Operator
	// VulnerabilityReport attributed to a target via its
	// trivy-operator.resource.* labels. Only severity counts are kept, not the
	// per-CVE list.
	VulnerabilitySummary *VulnerabilitySummary `json:"vulnerabilitySummary,omitempty"`
	// GatekeeperViolations is set for OPA Gatekeeper Constraint objects
	// (constraints.gatekeeper.sh), one entry per status.violations[] entry.
	// Each entry is about the violating resource (no UID available), not the
	// Constraint. Free-text messages are not collected.
	GatekeeperViolations []GatekeeperViolation `json:"gatekeeperViolations,omitempty"`
	// Misscheduled is DaemonSet status.numberMisscheduled: Pods running on
	// Nodes that no longer match the DaemonSet's nodeSelector/affinity.
	Misscheduled int64 `json:"misscheduled,omitempty"`
	// CurrentRevision/UpdateRevision are StatefulSet-only
	// (status.currentRevision/status.updateRevision): when they differ,
	// at least one Pod is still running the previous ControllerRevision.
	// Only compared, never dereferenced to actual revision content.
	CurrentRevision string `json:"currentRevision,omitempty"`
	UpdateRevision  string `json:"updateRevision,omitempty"`
	// Revision is the deployment.kubernetes.io/revision annotation of a
	// Deployment or ReplicaSet, kept only when it is a positive integer.
	Revision string `json:"revision,omitempty"`
	// UpdatedReplicas is status.updatedReplicas (DaemonSet:
	// updatedNumberScheduled): replicas on the current revision.
	UpdatedReplicas int64 `json:"updatedReplicas,omitempty"`
	// RoleRefKind/RoleRefName are RoleBinding/ClusterRoleBinding-only
	// (spec.roleRef), used to detect a binding to a missing Role/ClusterRole.
	RoleRefKind string `json:"roleRefKind,omitempty"`
	RoleRefName string `json:"roleRefName,omitempty"`
	// Rules is Role/ClusterRole-only (rbacv1.PolicyRule), in plaintext since
	// verbs, groups and resources are RBAC vocabulary. Used by internal/rbacauth
	// to compute effective permissions offline; never enforced.
	Rules []PolicyRule `json:"rules,omitempty"`
	// Subjects is RoleBinding/ClusterRoleBinding-only: who this binding
	// grants its RoleRefKind/RoleRefName to (rbacv1.Subject). See Rules.
	Subjects []Subject `json:"subjects,omitempty"`
	// ServiceAccountName is a Pod's spec.serviceAccountName, the identity the
	// running Pod uses (a workload template may differ until rollout).
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
	// ServiceClusterIP is a Service's spec.clusterIP, used to detect a CoreDNS
	// forward loop (see CoreDNSForwardTargets). Cluster-visible addressing, so
	// kept in plaintext; Pod/Node IPs are not collected.
	ServiceClusterIP string `json:"serviceClusterIp,omitempty"`
	// CoreDNSForwardTargets is set only for the "coredns" ConfigMap: the
	// sorted, distinct upstreams of every Corefile `forward` directive. The
	// Corefile text itself is discarded. Used by the
	// coredns.corefile-forward-loop analyzer to detect a forward to the
	// cluster DNS Service or loopback; this is not a simulation of CoreDNS's
	// runtime loop plugin.
	CoreDNSForwardTargets []string `json:"coreDnsForwardTargets,omitempty"`
	// SchedulingCandidates (Pod-only) is set with
	// --include-scheduling-simulation for a Pending, unassigned Pod: a
	// per-Node verdict on node affinity/nodeSelector, taints/tolerations, pod
	// (anti-)affinity and topology spread, computed in
	// internal/collect/kubernetes with upstream matching code
	// (component-helpers nodeaffinity and TolerationsTolerateTaint,
	// apimachinery LabelSelectorAsSelector). Resource fit and the unimplemented
	// RequiredDuringSchedulingRequiredDuringExecution are not simulated. Only
	// predicate categories are recorded, never label keys or values.
	SchedulingCandidates []SchedulingNodeVerdict `json:"schedulingCandidates,omitempty"`
}

// SchedulingPredicate* is the closed set of predicate categories
// SchedulingNodeVerdict.FailedPredicates can name.
const (
	SchedulingPredicateNodeAffinity    = "node-affinity"
	SchedulingPredicateTaintToleration = "taint-toleration"
	SchedulingPredicatePodAffinity     = "pod-affinity"
	SchedulingPredicatePodAntiAffinity = "pod-anti-affinity"
	SchedulingPredicateTopologySpread  = "topology-spread"
	// SchedulingPredicateNodeCordoned marks a Node with spec.unschedulable
	// set. Not a scheduler predicate, but it excludes the Node all the same.
	SchedulingPredicateNodeCordoned = "node-cordoned"
)

// SchedulingNodeVerdict is one candidate Node's outcome within
// Observation.SchedulingCandidates. Empty FailedPredicates means the Node
// passes every simulated predicate (resource fit is not simulated).
type SchedulingNodeVerdict struct {
	Node             string   `json:"node"`
	FailedPredicates []string `json:"failedPredicates,omitempty"`
}

// HPAResourceMetric pairs an autoscaling/v2 Resource metric target
// (spec.metrics[].resource.target) with its current value
// (status.currentMetrics[].resource.current), if reported. TargetType is
// "Utilization", "AverageValue" or "Value", kept verbatim. The current side
// has no type field, so whichever Current* field is set tells which value the
// controller reported. *Utilization is a percentage of the container request;
// *AverageValue is an unparsed resource.Quantity string.
type HPAResourceMetric struct {
	Resource                  string `json:"resource"`
	TargetType                string `json:"targetType,omitempty"`
	TargetAverageUtilization  *int64 `json:"targetAverageUtilization,omitempty"`
	TargetAverageValue        string `json:"targetAverageValue,omitempty"`
	CurrentAverageUtilization *int64 `json:"currentAverageUtilization,omitempty"`
	CurrentAverageValue       string `json:"currentAverageValue,omitempty"`
}

// PolicyRule is one Role/ClusterRole rule. See Observation.Rules.
type PolicyRule struct {
	APIGroups     []string `json:"apiGroups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	ResourceNames []string `json:"resourceNames,omitempty"`
	Verbs         []string `json:"verbs,omitempty"`
}

// Subject is one RoleBinding/ClusterRoleBinding subject. Namespace is empty
// for User/Group, and for a ServiceAccount that omits it, in which case
// Kubernetes uses the binding's namespace; callers must apply that default.
type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// PolicyResult is one PolicyReport result entry, scoped to the one target
// resource it is about.
type PolicyResult struct {
	Resource ResourceRef `json:"resource"`
	Policy   string      `json:"policy"`
	Rule     string      `json:"rule,omitempty"`
	// Result is "fail", "warn" or "error"; "pass" and "skip" are not collected.
	Result   string `json:"result"`
	Category string `json:"category,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// VulnerabilitySummary is a Trivy Operator VulnerabilityReport's severity
// counts, attributed to the scanned workload via its trivy-operator.resource.*
// labels (which carry no UID).
type VulnerabilitySummary struct {
	Resource      ResourceRef `json:"resource"`
	Container     string      `json:"container,omitempty"`
	CriticalCount int         `json:"criticalCount"`
	HighCount     int         `json:"highCount"`
	MediumCount   int         `json:"mediumCount"`
	LowCount      int         `json:"lowCount"`
}

// GatekeeperViolation is one entry from an OPA Gatekeeper Constraint's
// status.violations[]. EnforcementAction is the entry's "deny", "dryrun" or
// "warn".
type GatekeeperViolation struct {
	Resource          ResourceRef `json:"resource"`
	ConstraintKind    string      `json:"constraintKind"`
	ConstraintName    string      `json:"constraintName"`
	EnforcementAction string      `json:"enforcementAction,omitempty"`
}
type Evidence struct {
	SchemaVersion string      `json:"schemaVersion"`
	ID            string      `json:"id"`
	Source        string      `json:"source"`
	Collector     string      `json:"collector"`
	ObservedAt    time.Time   `json:"observedAt"`
	IngestedAt    time.Time   `json:"ingestedAt"`
	Redaction     string      `json:"redaction"`
	Observation   Observation `json:"observation"`
}
type Coverage struct {
	Resource              string `json:"resource"`
	Namespace             string `json:"namespace"`
	Status                string `json:"status"`
	Reason                string `json:"reason,omitempty"`
	Objects               int    `json:"objects"`
	Pages                 int    `json:"pages"`
	ContinuationRemaining bool   `json:"continuationRemaining"`
	// IncompleteNamespaces names, for a namespace list scope, the listed
	// namespaces whose list was not complete.
	IncompleteNamespaces []string `json:"incompleteNamespaces,omitempty"`
}
type Bundle struct {
	SchemaVersion   string     `json:"schemaVersion"`
	Cluster         string     `json:"cluster"`
	ClusterIdentity string     `json:"clusterIdentity"`
	Namespace       string     `json:"namespace"`
	CollectedAt     time.Time  `json:"collectedAt"`
	Evidence        []Evidence `json:"evidence"`
	Coverage        []Coverage `json:"coverage"`
	// NetworkPolicyEnforcement records whether the network plugin applies
	// NetworkPolicy. It is set only when policies were collected.
	NetworkPolicyEnforcement *NetworkPolicyEnforcement `json:"networkPolicyEnforcement,omitempty"`
}

// NetworkPolicyEnforcement is "enforced", "not-enforced" or "unknown", with
// the kube-system DaemonSet that decided it.
type NetworkPolicyEnforcement struct {
	Status string `json:"status"`
	Source string `json:"source"`
}
type Finding struct {
	ID              string      `json:"id"`
	Analyzer        string      `json:"analyzer"`
	AnalyzerVersion string      `json:"analyzerVersion"`
	Severity        string      `json:"severity"`
	Resource        ResourceRef `json:"resource"`
	EvidenceRefs    []string    `json:"evidenceRefs"`
	Confidence      string      `json:"confidence"`
	Explanation     string      `json:"explanation"`
	NextSteps       []string    `json:"nextSteps"`
	Completeness    string      `json:"completeness"`
	// GitOpsManaged means the resource carries a GitOps/Helm ownership label
	// (see GitOpsManagedFromHashedLabels), so a manual fix will likely be
	// overwritten.
	GitOpsManaged bool `json:"gitOpsManaged,omitempty"`
	// CorrelationQueries are ready-to-run PromQL/LogQL queries scoped to the
	// Resource, built from common conventions (Loki "namespace"/"pod" labels,
	// kube-state-metrics). They do not imply a backend is configured or that
	// the query returns data.
	CorrelationQueries []CorrelationQuery `json:"correlationQueries,omitempty"`
	// AIExplanation is an optional, advisory note from a local model
	// (internal/llm/local), added only to anomaly-detector Findings. It never
	// affects Severity, Confidence, Explanation or NextSteps, and its text is
	// sanitized by local.SanitizeExplanation.
	AIExplanation *AIExplanation `json:"aiExplanation,omitempty"`
	// AnomalySignal carries the detector values behind an anomaly-detector
	// Finding. It is set only when learned ranking is enabled, which uses
	// it as model input.
	AnomalySignal *AnomalySignal `json:"anomalySignal,omitempty"`
	// Rank is the learned priority (internal/ranking), set only when
	// ranking is enabled. It never changes Severity and never suppresses
	// or remediates anything.
	Rank *Rank `json:"rank,omitempty"`
	// Learned is context a learned pack adds (ADR 0003): it never changes
	// the finding's severity or hides it.
	Learned *LearnedContext `json:"learned,omitempty"`
	// Advisory marks a finding from an external analyzer or a local rule
	// for readers of the report. It is informational: K8G decides what is
	// advisory from the analyzer ID (AdvisoryAnalyzer), never from it.
	Advisory bool `json:"advisory,omitempty"`
}

// LearnedContext says what a learned pack knows about a finding.
type LearnedContext struct {
	Pack       string `json:"pack"`
	Generation int    `json:"generation"`
	Entry      string `json:"entry"`
	// Context is "routine-hour": the finding came at an hour when the
	// entry's routine repeats on most days.
	Context string `json:"context"`
	Detail  string `json:"detail"`
	Note    string `json:"note,omitempty"`
}

// AnomalySignal is the typed output of the anomaly detector that produced
// a Finding. Detector is an open enum: "ewma-mad-cusum" (univariate
// restart-count series) or "mlforest" (multivariate forest).
type AnomalySignal struct {
	Detector     string  `json:"detector"`
	ZScore       float64 `json:"zScore,omitempty"`
	TrendShift   bool    `json:"trendShift,omitempty"`
	Score        float64 `json:"score,omitempty"`
	TopDimension string  `json:"topDimension,omitempty"`
}

// Rank is an advisory, learned priority for a Finding or Incident. Score is
// the model's probability that the item is actionable; ModelVersion 0 is
// the built-in prior that reproduces severity order. Contributions are the
// largest per-feature terms of the score's logit.
type Rank struct {
	Score         float64            `json:"score"`
	ModelVersion  int                `json:"modelVersion"`
	Scope         string             `json:"scope"`
	Contributions []RankContribution `json:"contributions"`
}

// RankContribution is one feature's term (weight times value) in a Rank's
// logit.
type RankContribution struct {
	Feature      string  `json:"feature"`
	Value        float64 `json:"value"`
	Contribution float64 `json:"contribution"`
}

// AIExplanation is a sanitized, advisory free-text note from a local model.
// See Finding.AIExplanation.
type AIExplanation struct {
	Text  string `json:"text"`
	Model string `json:"model,omitempty"`
	// KnowledgePack identifies the knowledge pack whose reference notes
	// were in the prompt (internal/knowledge.Ref).
	KnowledgePack string `json:"knowledgePack,omitempty"`
}

// CorrelationQuery is one suggested query alongside a Finding.
type CorrelationQuery struct {
	// Type is "promql", "logql" or "profileql" (a Pyroscope selector for
	// 'k8g query pyroscope'). An open set: a reader must tolerate a type it
	// does not know rather than fail on it.
	Type        string `json:"type"`
	Query       string `json:"query"`
	Description string `json:"description,omitempty"`
}
type Node struct {
	ID       string      `json:"id"`
	Resource ResourceRef `json:"resource"`
	Observed bool        `json:"observed"`
}
type Edge struct {
	From         string    `json:"from"`
	To           string    `json:"to"`
	Relation     string    `json:"relation"`
	EvidenceRefs []string  `json:"evidenceRefs"`
	Confidence   string    `json:"confidence"`
	ObservedAt   time.Time `json:"observedAt"`
}
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}
type Report struct {
	Incidents     []Incident     `json:"incidents,omitempty"`
	Investigation *Investigation `json:"investigation,omitempty"`
	SchemaVersion string         `json:"schemaVersion"`
	Cluster       string         `json:"cluster"`
	Namespace     string         `json:"namespace"`
	Status        string         `json:"status"`
	Findings      []Finding      `json:"findings"`
	Coverage      []Coverage     `json:"coverage"`
	Evidence      []Evidence     `json:"evidence"`
	Topology      Graph          `json:"topology"`
	Model         struct {
		Mode  string `json:"mode"`
		Calls int    `json:"calls"`
	} `json:"model"`
	Remediation string   `json:"remediation"`
	Limitations []string `json:"limitations"`
	// AdvisorySeverityCap is the operator's declared
	// --external-analyzer-max-severity for this run ("" when none; see
	// AdvisorySeverityCap). It is never read from or written to a file, so
	// a stored or replayed report cannot raise it.
	AdvisorySeverityCap string `json:"-"`
}

// Incident is snapshot correlation, never a root-cause or authorization decision.
type Incident struct {
	Timeline     []IncidentObservation `json:"timeline,omitempty"`
	ID           string                `json:"id"`
	Resource     ResourceRef           `json:"resource"`
	Severity     string                `json:"severity"`
	Status       string                `json:"status"`
	FindingRefs  []string              `json:"findingRefs"`
	EvidenceRefs []string              `json:"evidenceRefs"`
	Rules        []string              `json:"rules"`
	Correlation  string                `json:"correlation"`
	// Rank is the learned priority; see Finding.Rank.
	Rank *Rank `json:"rank,omitempty"`
}

// IncidentObservation records evidence timestamps, never inferred onset/recovery.
type IncidentObservation struct {
	EvidenceID string      `json:"evidenceID"`
	ObservedAt time.Time   `json:"observedAt"`
	EventTime  string      `json:"eventTime,omitempty"`
	Resource   ResourceRef `json:"resource"`
}

// InvestigationStep is one read-only step of an advisory investigation over
// the collected snapshot.
type InvestigationStep struct {
	ID           string   `json:"id"`
	ReadOnly     bool     `json:"readOnly"`
	Question     string   `json:"question"`
	EvidenceRefs []string `json:"evidenceRefs"`
	Status       string   `json:"status"`
}
type Investigation struct {
	// RecentChanges lists what changed on the target's ownership root and
	// what it depends on shortly before its first failure signal
	// (internal/changes). Set by callers, not by the planner; nil when no
	// failing finding in that scope has a timestamped failure signal.
	RecentChanges *RecentChanges `json:"recentChanges,omitempty"`

	Hypotheses          []Hypothesis `json:"hypotheses,omitempty"`
	HypothesesTruncated bool         `json:"hypothesesTruncated,omitempty"`
	// HypothesisEdges relates entries of Hypotheses (evaluator.BuildGraph).
	// Set only by planner.RunAdaptive.
	HypothesisEdges []HypothesisEdge `json:"hypothesisEdges,omitempty"`
	// BlastRadius is the target's descendant set
	// (graph.CalculateBlastRadius). Set only by planner.RunAdaptive.
	BlastRadius *BlastRadius `json:"blastRadius,omitempty"`
	// PriorKnowledge is what a persisted Incident with the same fingerprint
	// (root resource UID) says about this one. Set by callers with an
	// incidentstore.Store (e.g. --incidents-db), not by the planner.
	PriorKnowledge *PriorIncidentKnowledge `json:"priorKnowledge,omitempty"`
	// ConcurrentIncidents are other incidents that overlapped in time in the
	// same cluster/namespace or are topology-graph neighbors of the target
	// (incidentstore.Store.CorrelateIncidents). Association only, not
	// causation. Set by callers with an incidentstore.Store.
	ConcurrentIncidents []ConcurrentIncident `json:"concurrentIncidents,omitempty"`
	// SimilarIncidents are past incidents retrieved for the advisor prompt
	// (hybrid retrieval with --embedding-model), as they were offered to
	// the model. Similarity is not causal proof. Set by callers, not by
	// the planner.
	SimilarIncidents []SimilarIncident `json:"similarIncidents,omitempty"`
	// ExternalProbes are results from planner.RunAdaptiveWithProbes's
	// concurrent log/metric/trace workers. They share the investigation
	// deadline, run alongside the snapshot-probe loop without blocking it,
	// and are merged at the end; a probe that misses the deadline is absent.
	ExternalProbes []ExternalProbeResult `json:"externalProbes,omitempty"`
	// ConnectivityPathDiagnosis is set by
	// evaluator.CorrelateConnectivityPath from ExternalProbes when
	// --probe-connectivity-path is used (RunAdaptiveWithProbes only).
	ConnectivityPathDiagnosis *ConnectivityPathDiagnosis `json:"connectivityPathDiagnosis,omitempty"`
	// TraceCorrelatedEdges are caller->callee relationships from trace span
	// structure (internal/tracegraph). Set by callers that fetch traces by the
	// IDs found in ExternalProbes after the planner returns; the planner has
	// no observability-backend dependency.
	TraceCorrelatedEdges []TraceCorrelatedEdge `json:"traceCorrelatedEdges,omitempty"`
	Probe                *Probe                `json:"probe,omitempty"`
	RunbookID            string                `json:"runbookID,omitempty"`
	RunbookVersion       string                `json:"runbookVersion,omitempty"`
	// RunbookVariant names the variant of RunbookID's trigger chosen by
	// runbook.SelectVariant from collected evidence (e.g.
	// "no-related-events"); empty means the default procedure. Set by
	// Run/RunBounded/RunAdaptive. Unlike RunbookMatchScore, this is an exact
	// choice among variants of the same trigger.
	RunbookVariant string `json:"runbookVariant,omitempty"`
	// RunbookMatchScore/RunbookMatchTrigger disclose an approximate runbook
	// match (runbook.LookupSimilar, local word overlap) used when no exact
	// trigger matched. Set only by planner.RunAdaptive; zero for exact
	// matches.
	RunbookMatchScore   float64 `json:"runbookMatchScore,omitempty"`
	RunbookMatchTrigger string  `json:"runbookMatchTrigger,omitempty"`
	// RunbookGenericFallback is true when planner.RunAdaptive found no
	// runbook, not even an approximate one, and continued with the generic
	// Events/Status/Topology candidates. Run/RunBounded instead stop with
	// StopReason "no-matching-runbook".
	RunbookGenericFallback bool                `json:"runbookGenericFallback,omitempty"`
	MaxSteps               int                 `json:"maxSteps,omitempty"`
	Mode                   string              `json:"mode"`
	Calls                  int                 `json:"calls"`
	Selection              string              `json:"selection"`
	DecisionSource         string              `json:"decisionSource"`
	FallbackReason         string              `json:"fallbackReason,omitempty"`
	Steps                  []InvestigationStep `json:"steps"`
	StopReason             string              `json:"stopReason"`
}

// HypothesisEdge relates two Hypotheses of the same investigation. Relations
// are structural, not causal:
//
//   - "same-resource": both explain the same Resource (they can coexist).
//   - "shares-evidence": both have at least one EvidenceRef in common.
type HypothesisEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
	// EvidenceRefs, for "shares-evidence" only, are the Evidence IDs common to
	// both hypotheses.
	EvidenceRefs []string `json:"evidenceRefs,omitempty"`
}

// BlastRadius is Root's descendant set (graph.Related), with how much of it
// was actually observed and whether coverage was incomplete, so callers can
// tell a full blast radius from a partial view.
type BlastRadius struct {
	Root          string   `json:"root"`
	Related       []string `json:"related"`
	ObservedCount int      `json:"observedCount"`
	TotalCount    int      `json:"totalCount"`
	// Coverage is ObservedCount/TotalCount, or 1 when TotalCount is 0.
	Coverage float64 `json:"coverage"`
	// Uncertain is true when the real blast radius could be larger: a related
	// node was referenced but never observed, or Bundle coverage was
	// incomplete for a resource kind the traversal touched.
	Uncertain bool `json:"uncertain"`
}

// PriorIncidentKnowledge is a past persisted Incident sharing this
// investigation's fingerprint (incidentstore.Store.PriorKnowledge). It is
// recognition, not causal proof.
type PriorIncidentKnowledge struct {
	IncidentID  string    `json:"incidentID"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	Occurrences int       `json:"occurrences"`
	Severity    string    `json:"severity"`
	// Lifecycle is "open" (still unresolved as of LastSeen) or "resolved".
	Lifecycle string `json:"lifecycle"`
	// Stale is true when LastSeen is older than the caller's maxAge. The
	// resource may have changed state without changing UID, so a stale record
	// is shown but should not be treated as current.
	Stale bool `json:"stale"`
	// OperatorNote is the newest note an operator recorded with an
	// actionable label on this incident, if any.
	OperatorNote *OperatorNote `json:"operatorNote,omitempty"`
}

// SimilarIncident is an identifier-only record of a retrieved past
// incident (the MCP/A2A search_runbooks tool, the advisor prompt and
// Investigation.SimilarIncidents), plus the operator's resolution note when
// one was recorded.
type SimilarIncident struct {
	Resource     string        `json:"resource"`
	Severity     string        `json:"severity,omitempty"`
	Lifecycle    string        `json:"lifecycle,omitempty"`
	Occurrences  int           `json:"occurrences,omitempty"`
	Rules        []string      `json:"rules,omitempty"`
	Remediations []string      `json:"remediations,omitempty"`
	LastSeen     string        `json:"lastSeen,omitempty"`
	OperatorNote *OperatorNote `json:"operatorNote,omitempty"`
}

// OperatorNote is free text an operator recorded with an actionable label
// on a past incident ('k8g incidents feedback --note'). K8G does not check
// it against evidence: Unverified is always true. Text is whitespace-
// collapsed, secret-redacted, stripped of control characters and capped
// at 280 characters when read.
type OperatorNote struct {
	Text  string `json:"text"`
	Actor string `json:"actor,omitempty"`
	// RecordedAt is when the label carrying the note was recorded.
	RecordedAt time.Time `json:"recordedAt"`
	Unverified bool      `json:"unverified"`
}

// ConcurrentIncident is another persisted Incident found by temporal overlap
// in the same cluster/namespace, a persisted topology-graph relation, or both
// (incidentstore.Store.CorrelateIncidents). It has no ownership relation to
// the target, so it signals co-occurrence only.
type ConcurrentIncident struct {
	IncidentID string      `json:"incidentID"`
	Resource   ResourceRef `json:"resource"`
	Severity   string      `json:"severity"`
	FirstSeen  time.Time   `json:"firstSeen"`
	LastSeen   time.Time   `json:"lastSeen"`
	// GraphRelated is true when the incident's root resource is a persisted
	// topology-graph neighbor of the target; false for temporal overlap only.
	GraphRelated bool `json:"graphRelated,omitempty"`
}

// ExternalProbeResult is a bounded, read-only result from one external
// observability backend (logs, metrics or traces), queried concurrently by
// planner.RunAdaptiveWithProbes. Probe names the result (e.g. "logs"); callers
// may use distinct names for several probes of one kind. Lines are untrusted
// plain text and only ever rendered. Err is set, with empty Lines, when the
// backend failed, so failure is never read as "no data".
type ExternalProbeResult struct {
	Probe string   `json:"probe"`
	Query string   `json:"query"`
	Lines []string `json:"lines,omitempty"`
	Err   string   `json:"err,omitempty"`
	// Start/End bound the wall-clock window of the Query call, recorded by the
	// planner rather than parsed from Lines. evaluator.CorrelateByTraceID uses
	// them to decide whether two probes are close enough in time to
	// corroborate each other.
	Start time.Time `json:"start,omitempty"`
	End   time.Time `json:"end,omitempty"`
}

// ConnectivityPathHop is one hop of a --probe-connectivity-path run, built by
// evaluator.CorrelateConnectivityPath from the "connectivity-path-hop-<N>"
// ExternalProbes entries. Index is 1-based, in flag order. Status is an
// internal/connectivity.Status value as plain text, so this package does not
// import internal/connectivity.
type ConnectivityPathHop struct {
	Index  int    `json:"index"`
	Query  string `json:"query"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// ConnectivityPathDiagnosis summarizes a --probe-connectivity-path chain
// (evaluator.CorrelateConnectivityPath). It reports the first broken hop
// only and does not guess why the hop failed.
type ConnectivityPathDiagnosis struct {
	Hops []ConnectivityPathHop `json:"hops"`
	// Healthy is true only when every hop reported
	// internal/connectivity.StatusReachable.
	Healthy bool `json:"healthy"`
	// BrokenAtHop (1-based, 0 when Healthy) is the first hop that was not
	// reachable; later hops say nothing about why it failed.
	BrokenAtHop int    `json:"brokenAtHop,omitempty"`
	Explanation string `json:"explanation"`
}

// TraceCorrelatedEdge is a caller->callee relationship read from a trace's
// parent/child spans (tracegraph.Correlate). It is not an Edge because Edge
// EvidenceRefs must be collected evidence IDs, which trace and span IDs are
// not. From/To are resolved only to resources already in collected evidence;
// FromService/ToService keep the span service names used, because the
// service-name-to-resource match is a loose heuristic.
type TraceCorrelatedEdge struct {
	From        ResourceRef `json:"from"`
	To          ResourceRef `json:"to"`
	FromService string      `json:"fromService"`
	ToService   string      `json:"toService"`
	// Backend is the observability backend the trace was fetched from --
	// "tempo" or "jaeger".
	Backend string `json:"backend"`
	// SampleCount is how many fetched traces contain this pair, counted once
	// per trace.
	SampleCount int `json:"sampleCount"`
}

// RecentChanges is a time-ordered list of changes between WindowStart and
// FirstFailureAt, the earliest timestamped failure signal of a warning or
// critical finding in Root's ownership scope. It is reconstructed from
// collected evidence only (Basis): Limitations name what that evidence
// cannot show, so an empty Changes list is never proof that nothing
// changed. It reports temporal precedence only, never causation.
type RecentChanges struct {
	// Basis is always "reconstructed-from-collected-evidence".
	Basis string `json:"basis"`
	// Root is the ownership root the view is scoped to (e.g. the Deployment
	// owning the investigated Pod).
	Root        ResourceRef `json:"root"`
	Window      string      `json:"window"`
	WindowStart string      `json:"windowStart"`
	// FirstFailureAt (RFC3339) comes from the evidence in
	// FirstFailureEvidenceRefs: a condition transition or an Event time.
	FirstFailureAt           string         `json:"firstFailureAt"`
	FirstFailureEvidenceRefs []string       `json:"firstFailureEvidenceRefs"`
	Changes                  []RecentChange `json:"changes"`
	// Truncated is true when more changes matched than are listed; the
	// ones closest to the failure are kept.
	Truncated bool `json:"truncated,omitempty"`
	// AfterFailure are changes in the same scope and window that happened
	// after FirstFailureAt. They cannot explain the failure: it was already
	// observed before them. They are listed so an operator about to blame a
	// deploy can see it landed on a workload that was already failing.
	AfterFailure []RecentChange `json:"afterFailure,omitempty"`
	// OldestEventAt is the earliest Event time in the collected evidence.
	// Events expire (after one hour by default), so event-based changes
	// before it cannot be shown.
	OldestEventAt string `json:"oldestEventAt,omitempty"`
	// Context is untimed state of the resources the scope depends on, such
	// as a Node that is cordoned at collection time.
	Context []string `json:"context,omitempty"`
	// Limitations name partial, forbidden or missing evidence and expired
	// Events that may hide changes.
	Limitations []string `json:"limitations,omitempty"`
}

// RecentChange is one change in RecentChanges. Kind is an open enum:
// "rollout", "scale", "autoscale", "created", "node", "disruption" or
// "gitops". Summary is built from collected fields only (no Event messages,
// ConfigMap or Secret data). Containers ties a Pod-level change to its
// containers' names and restart counts when the Pod was collected.
type RecentChange struct {
	At                   string              `json:"at"`
	Resource             ResourceRef         `json:"resource"`
	Kind                 string              `json:"kind"`
	Summary              string              `json:"summary"`
	Containers           []ContainerRestarts `json:"containers,omitempty"`
	EvidenceRefs         []string            `json:"evidenceRefs"`
	BeforeFailureSeconds int64               `json:"beforeFailureSeconds"`
	// Occurrences is the Event's count when the change comes from an Event
	// that repeated (for example a recurring autoscaler rescale); 0 otherwise.
	Occurrences int64 `json:"occurrences,omitempty"`
}

// ContainerRestarts is a container name with its restart count.
type ContainerRestarts struct {
	Name     string `json:"name"`
	Restarts int32  `json:"restarts"`
}

type Hypothesis struct {
	ID       string      `json:"id"`
	Resource ResourceRef `json:"resource"`
	Category string      `json:"category"`
	// State is one of the following, set by evaluator.Evaluate; the first
	// matching state wins:
	//   - "contradicted": ContradictingEvidenceRefs is non-empty.
	//   - "independently-confirmed": ConfirmingEvidenceRefs is non-empty.
	//   - "supporting-event-observed": EvidenceRefs (fresh, matching Events,
	//     or visited change evidence for category "recent-change") is
	//     non-empty.
	//   - "event-time-unusable": only ExcludedEvidenceRefs (stale or
	//     unparseable Event timing) was found.
	//   - "insufficient-evidence": none of the above; never treated as
	//     refutation.
	State                string   `json:"state"`
	EvidenceRefs         []string `json:"evidenceRefs"`
	ExcludedEvidenceRefs []string `json:"excludedEvidenceRefs"`
	// ContradictingEvidenceRefs are independently collected observations that
	// refute Category for Resource (e.g. the PVC of an "unbound-pvc"
	// hypothesis is Bound, every container of a "probe-failure" Pod is
	// Ready, every container of an image-pull Pod is running, or every
	// desired Pod of a workload blamed on a scheduling blocker was placed).
	// Set by Evaluate and never inferred from missing evidence. Rank
	// assigns Confidence 0 when set, so the hypothesis cannot rank as a cause.
	ContradictingEvidenceRefs []string `json:"contradictingEvidenceRefs,omitempty"`
	// ConfirmingEvidenceRefs are observations from a second, independent
	// source that agree with Category (e.g. the PVC is observed Pending, or a
	// container of a "probe-failure" Pod reports Ready "False"). They raise
	// Confidence by a small, bounded amount.
	ConfirmingEvidenceRefs []string `json:"confirmingEvidenceRefs,omitempty"`
	Explanation            string   `json:"explanation"`
	// Confidence (0..1) is set by evaluator.Rank: a bounded, deterministic
	// score used for ranking and to let planner.RunAdaptive stop early. Low
	// Confidence means "not enough evidence yet", not "disproven".
	Confidence float64 `json:"confidence,omitempty"`
	// Role is set by evaluator.Rank alongside Confidence:
	//   - "correlation": below ProbableCauseThreshold.
	//   - "probable-cause": at or above ProbableCauseThreshold, still not
	//     independently verified.
	// "proven-cause" is never assigned; it would require external
	// verification the evaluator does not have.
	Role string `json:"role,omitempty"`
	// ExternalProbeRefs are the names of external probes whose lines contain
	// Resource.Name literally (evaluator.AttachExternalProbes). A disclosure
	// only; it does not affect Confidence or Role.
	ExternalProbeRefs []string `json:"externalProbeRefs,omitempty"`
	// CorrelatedTraceIDs are trace IDs seen next to Resource.Name in one
	// probe's lines and also in a time-overlapping line from a different
	// probe (evaluator.CorrelateByTraceID). Unlike ExternalProbeRefs, they add
	// a bounded amount to Confidence.
	CorrelatedTraceIDs []string `json:"correlatedTraceIDs,omitempty"`
}

type Probe struct {
	ID                  string      `json:"id"`
	ReadOnly            bool        `json:"readOnly"`
	Resource            ResourceRef `json:"resource"`
	BaselineEvidenceRef string      `json:"baselineEvidenceRef"`
	Status              string      `json:"status"`
	Evidence            *Evidence   `json:"evidence,omitempty"`
}

// NetPolRule is one NetworkPolicy ingress or egress rule. Empty Peers
// matches every peer and empty Ports matches every port, as in Kubernetes.
type NetPolRule struct {
	Peers []NetPolPeer `json:"peers,omitempty"`
	Ports []NetPolPort `json:"ports,omitempty"`
}

// NetPolPeer is one from/to entry. Selectors hold hashed matchLabels; the
// Has* flags distinguish an empty selector (match all) from an absent one.
// Unsupported marks a selector that uses matchExpressions.
type NetPolPeer struct {
	PodSelector          map[string]string `json:"podSelector,omitempty"`
	HasPodSelector       bool              `json:"hasPodSelector,omitempty"`
	NamespaceSelector    map[string]string `json:"namespaceSelector,omitempty"`
	HasNamespaceSelector bool              `json:"hasNamespaceSelector,omitempty"`
	IPBlock              bool              `json:"ipBlock,omitempty"`
	Unsupported          bool              `json:"unsupported,omitempty"`
}

// NetPolPort is one ports entry. Port is empty for "every port of
// Protocol", a number, or a named port.
type NetPolPort struct {
	Protocol string `json:"protocol"`
	Port     string `json:"port,omitempty"`
	EndPort  int64  `json:"endPort,omitempty"`
	// L7 summarizes Cilium toPorts[].rules (HTTP, DNS, Kafka, l7proto) or
	// TLS SNI constraints that further restrict requests on this port.
	L7 []string `json:"l7,omitempty"`
}

// OrderedPolicy is a Calico (NetworkPolicy, GlobalNetworkPolicy) or Antrea
// (NetworkPolicy, ClusterNetworkPolicy) policy whose rules carry explicit
// actions and are evaluated in order. Selectors are Calico selector
// expressions with hashed keys and values (see internal/netreach/selector).
// Unsupported lists reasons the policy's selection cannot be evaluated.
type OrderedPolicy struct {
	Engine string `json:"engine"`
	Tier   string `json:"tier,omitempty"`
	// Order is Calico spec.order or Antrea spec.priority; lower first. A
	// Calico policy without order is evaluated after all others in its tier.
	Order       *float64       `json:"order,omitempty"`
	AppliedTo   []PolicyEntity `json:"appliedTo,omitempty"`
	Types       []string       `json:"types,omitempty"`
	Ingress     []OrderedRule  `json:"ingress,omitempty"`
	Egress      []OrderedRule  `json:"egress,omitempty"`
	Unsupported []string       `json:"unsupported,omitempty"`
}

// OrderedRule is one rule. Peers are alternatives for the remote side (empty
// matches every peer); Local further constrains the Pod the policy applies
// to (Calico destination of an ingress rule, source of an egress rule).
// Ports and NotPorts apply to the destination port.
type OrderedRule struct {
	// Action is Allow, Deny, Pass or Log (Calico), or Allow, Drop, Reject or
	// Pass (Antrea).
	Action      string         `json:"action"`
	AppliedTo   []PolicyEntity `json:"appliedTo,omitempty"`
	Protocol    string         `json:"protocol,omitempty"`
	NotProtocol string         `json:"notProtocol,omitempty"`
	IPVersion   int64          `json:"ipVersion,omitempty"`
	Peers       []PolicyEntity `json:"peers,omitempty"`
	Local       *PolicyEntity  `json:"local,omitempty"`
	Ports       []NetPolPort   `json:"ports,omitempty"`
	NotPorts    []NetPolPort   `json:"notPorts,omitempty"`
	L7          []string       `json:"l7,omitempty"`
	Unsupported []string       `json:"unsupported,omitempty"`
}

// PolicyEntity selects Pods. Every set criterion must match. Selector,
// NotSelector and ServiceAccounts are scoped by NamespaceSelector, else by
// SameNamespace (the policy's namespace) or SelfNamespace (the namespace of
// the Pod the policy applies to), else every namespace. NonPod marks a peer
// that selects only Nodes or other non-Pod endpoints.
type PolicyEntity struct {
	Selector               string   `json:"selector,omitempty"`
	NotSelector            string   `json:"notSelector,omitempty"`
	NamespaceSelector      string   `json:"namespaceSelector,omitempty"`
	SameNamespace          bool     `json:"sameNamespace,omitempty"`
	SelfNamespace          bool     `json:"selfNamespace,omitempty"`
	ServiceAccounts        []string `json:"serviceAccounts,omitempty"`
	ServiceAccountSelector string   `json:"serviceAccountSelector,omitempty"`
	Nets                   []string `json:"nets,omitempty"`
	NotNets                []string `json:"notNets,omitempty"`
	NonPod                 bool     `json:"nonPod,omitempty"`
	Unsupported            []string `json:"unsupported,omitempty"`
}

// PolicyTier is a Calico or Antrea Tier. Order is Calico spec.order or
// Antrea spec.priority; DefaultAction is Calico's end-of-tier action.
type PolicyTier struct {
	Engine        string   `json:"engine"`
	Order         *float64 `json:"order,omitempty"`
	DefaultAction string   `json:"defaultAction,omitempty"`
}

// NetworkPolicyEngine names the engine of a network policy reference:
// "kubernetes", "cilium", "calico" or "antrea", or "" for other kinds.
func NetworkPolicyEngine(r ResourceRef) string {
	group, _, _ := strings.Cut(r.APIVersion, "/")
	switch {
	case r.Kind == "CiliumNetworkPolicy" || r.Kind == "CiliumClusterwideNetworkPolicy":
		return "cilium"
	case (group == "crd.projectcalico.org" || group == "projectcalico.org") && (r.Kind == "NetworkPolicy" || r.Kind == "GlobalNetworkPolicy"):
		return "calico"
	case group == "crd.antrea.io" && (r.Kind == "NetworkPolicy" || r.Kind == "ClusterNetworkPolicy"):
		return "antrea"
	case r.Kind == "NetworkPolicy":
		return "kubernetes"
	}
	return ""
}

// ServicePort is one Service spec.ports entry. TargetPort is a number or a
// container port name; empty means the same number as Port.
type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Port       int64  `json:"port"`
	TargetPort string `json:"targetPort,omitempty"`
	Protocol   string `json:"protocol"`
}

// PodPort is one declared container port.
type PodPort struct {
	Name     string `json:"name,omitempty"`
	Port     int64  `json:"port"`
	Protocol string `json:"protocol"`
}
