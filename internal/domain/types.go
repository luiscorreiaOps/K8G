// Package domain defines the versioned, minimized evidence contract.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
func Hash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// GitOpsLabelKeys is the single source of truth for the well-known GitOps/
// Helm ownership label keys this project checks for -- previously three
// independent, manually-kept-in-sync copies in internal/analyzers,
// internal/actionplan and internal/remediation. The list itself now lives
// in exactly one place; how each caller checks it still legitimately
// differs (see GitOpsManagedFromHashedLabels below for the hashed-evidence
// case, and internal/remediation/engine.go's checkDeployment for the
// live-typed-object case with real string values and annotations).
var GitOpsLabelKeys = []string{"app.kubernetes.io/managed-by", "argocd.argoproj.io/instance", "kustomize.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/name"}

var gitOpsLabelKeyHashes = func() map[string]bool {
	out := make(map[string]bool, len(GitOpsLabelKeys))
	for _, k := range GitOpsLabelKeys {
		out[Hash(k)] = true
	}
	return out
}()

// GitOpsManagedFromHashedLabels detects a GitOps/Helm ownership label KEY's
// presence without ever decoding any label value: collected labels are
// hash(key)->hash(value) pairs, and this only checks whether a well-known
// ownership label key's hash is present among the map's keys. true means a
// manual fix is likely to be overwritten by the owning controller on its
// next sync, never a causal "who changed this" claim, and never proof of
// continuous reconciliation -- a label can be present even if the owning
// controller is no longer running or has stopped reconciling.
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
	// Ready mirrors this container's own status.containerStatuses[].ready as
	// "True"/"False", left "" when not collected at all (e.g. a bundle
	// replayed from before this field existed) -- distinct from Waiting/
	// Terminated being empty: a container can be actually Running (no
	// waiting or terminated reason, no restart) yet still Ready: false,
	// which is exactly a failing readiness probe with no other visible
	// symptom. Deliberately a tri-state string, not a bool: absence must
	// never be silently read as "not ready" (this project's evidence never
	// treats an unobserved field as a negative result).
	Ready string `json:"ready,omitempty"`
	// LivenessProbeFailureThreshold/PeriodSeconds/InitialDelaySeconds are
	// this container's own spec.livenessProbe settings (0 for every field
	// means no liveness probe is configured at all -- the Kubernetes API
	// server always defaults a CONFIGURED probe's own unset fields at
	// admission time, so a real probe is never actually all-zero).
	// Collected read-only for internal/remediation's "fix-probe" typed
	// operation to verify against (see actionplan.BuildProbeFix) -- never
	// interpreted or acted on by any analyzer.
	LivenessProbeFailureThreshold    int32 `json:"livenessProbeFailureThreshold,omitempty"`
	LivenessProbePeriodSeconds       int32 `json:"livenessProbePeriodSeconds,omitempty"`
	LivenessProbeInitialDelaySeconds int32 `json:"livenessProbeInitialDelaySeconds,omitempty"`
	// IsInit distinguishes an init container (spec.initContainers, from
	// status.initContainerStatuses) from a regular container -- an init
	// container crash-looping or OOM-killed blocks the Pod from ever
	// starting its regular containers at all, which is a materially
	// different situation from the same symptom in a regular container.
	IsInit bool `json:"isInit,omitempty"`
	// CPURequest/MemoryRequest are this container's own spec.resources.
	// requests.cpu/memory (empty when not set at all -- a real, common,
	// and distinct state from "set to a tiny value": an empty request
	// means the scheduler reserved nothing for this container and the
	// kubelet gives it no priority protection under node pressure).
	// Collected for Pod containers only (mirrors how Ready/Waiting/
	// Terminated/Restarts are meaningless at the Deployment/StatefulSet/
	// DaemonSet template level and so are also left empty there).
	CPURequest    string `json:"cpuRequest,omitempty"`
	MemoryRequest string `json:"memoryRequest,omitempty"`
}
type Condition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// LastTransitionTime (RFC3339) is whatever the API server itself last
	// recorded as the moment this Condition's Status last changed --
	// collected generically for every Kind alongside Type/Status/Reason,
	// used by analyzers that need to tell a fresh transition from one that
	// has lingered unaddressed for a long time.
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
	// CreatedReplicas is status.replicas (Deployment/StatefulSet only): how
	// many Pods the controller actually created, as distinct from Desired
	// (spec.replicas, what was asked for) and Available (status.
	// availableReplicas, created AND ready). Desired > CreatedReplicas
	// means the controller could not even CREATE the requested Pods at
	// all -- commonly a ResourceQuota denial -- a different, earlier-stage
	// signal than Desired > Available (created but not yet ready).
	CreatedReplicas      int64        `json:"createdReplicas,omitempty"`
	Generation           int64        `json:"generation,omitempty"`
	ObservedGeneration   int64        `json:"observedGeneration,omitempty"`
	ServiceType          string       `json:"serviceType,omitempty"`
	ServiceName          string       `json:"serviceName,omitempty"`
	ReadyEndpoints       int          `json:"readyEndpoints,omitempty"`
	EventReason          string       `json:"eventReason,omitempty"`
	EventCategory        string       `json:"eventCategory,omitempty"`
	EventCount           int64        `json:"eventCount,omitempty"`
	EventTime            string       `json:"eventTime,omitempty"`
	Regarding            *ResourceRef `json:"regarding,omitempty"`
	RiskySecurityContext bool         `json:"riskySecurityContext,omitempty"`
	// StorageClassName is a PersistentVolumeClaim's own spec.storageClassName
	// (an explicit empty string is distinct from never set: this project's
	// minimization already drops true-zero-value omitempty fields, so an
	// explicitly-empty StorageClassName -- "use the cluster default" -- and
	// "field truly absent" cannot be told apart here; the storage.missing-
	// storageclass analyzer below only ever acts on a non-empty name).
	StorageClassName string `json:"storageClassName,omitempty"`
	// VolumeName is a PersistentVolumeClaim's own spec.volumeName -- the
	// name of the PersistentVolume it is bound to (empty while unbound,
	// cluster-scoped like the PersistentVolume itself). Used only to draw
	// the PVC -> PersistentVolume storage-dependency graph edge; never
	// interpreted as a health signal on its own (storage.pvc-pending
	// already covers an unbound PVC from the PVC's own phase).
	VolumeName string `json:"volumeName,omitempty"`
	// PVCNames is a Pod-only list of the distinct PersistentVolumeClaim
	// names referenced by spec.volumes[].persistentVolumeClaim.claimName,
	// deduplicated and sorted -- used only to draw the Pod -> PVC
	// storage-dependency graph edge (mirrors how IngressBackendServices
	// is collected for the same purpose, below).
	PVCNames []string `json:"pvcNames,omitempty"`
	// CreatedAt (RFC3339) is metadata.creationTimestamp, collected
	// generically for every Kind -- used by analyzers that need a
	// resource's real age (e.g. a failed Job/Pod that has lingered
	// uncleaned for a long time, as opposed to one that just failed).
	CreatedAt string `json:"createdAt,omitempty"`
	// Schedule/Suspend/LastScheduleTime/LastSuccessfulTime are CronJob-only
	// (spec.schedule, spec.suspend, status.lastScheduleTime,
	// status.lastSuccessfulTime). Times are RFC3339 strings straight from
	// the API server, kept uninterpreted here -- see
	// internal/analyzers.Analyze's "CronJob" case for how they're compared.
	Schedule           string `json:"schedule,omitempty"`
	Suspend            bool   `json:"suspend,omitempty"`
	LastScheduleTime   string `json:"lastScheduleTime,omitempty"`
	LastSuccessfulTime string `json:"lastSuccessfulTime,omitempty"`
	// QuotaHard/QuotaUsed are ResourceQuota-only (status.hard/status.used):
	// plain resource-name -> quantity-string maps, not hashed -- unlike
	// Labels/Selector, a quota's keys are a small fixed vocabulary
	// (requests.cpu, pods, secrets, ...) and its values are plain resource
	// quantities, neither of which is identifying or sensitive the way an
	// arbitrary label value could be.
	QuotaHard map[string]string `json:"quotaHard,omitempty"`
	QuotaUsed map[string]string `json:"quotaUsed,omitempty"`
	// IngressAddresses/IngressBackendServices are Ingress-only.
	// IngressAddresses are the hostnames/IPs from
	// status.loadBalancer.ingress (public-facing by nature, not
	// sensitive); IngressBackendServices are the distinct Service names
	// referenced by spec.rules[].http.paths[].backend.service.name and
	// spec.defaultBackend.service.name, deduplicated and sorted, used to
	// cross-check against collected Services the same way Service's own
	// analyzer cross-checks EndpointSlices/Pods.
	IngressAddresses       []string `json:"ingressAddresses,omitempty"`
	IngressBackendServices []string `json:"ingressBackendServices,omitempty"`
	// CertNotAfter/CertNotBefore are cert-manager.io/v1 Certificate-only
	// (status.notAfter/status.notBefore, RFC3339) -- cert-manager's own
	// status subresource already reports real expiry with no Secret access
	// needed. Readiness is already captured generically via Conditions
	// (cert-manager sets a "Ready" condition on every Certificate).
	CertNotAfter  string `json:"certNotAfter,omitempty"`
	CertNotBefore string `json:"certNotBefore,omitempty"`
	// KumaMTLSCertExpiration/KumaDataplaneDisconnectedAt are Kuma service
	// mesh's own DataplaneInsight-only fields (RFC3339), read from the
	// real protojson shape Kuma's control plane writes (confirmed against
	// kumahq/kuma's api/mesh/v1alpha1/dataplane_insight.proto):
	// status.mTLS.certificateExpirationTime (directly analogous to
	// cert-manager's own CertNotAfter above) and the most recent entry in
	// status.subscriptions[]'s own disconnectTime (a non-empty value means
	// that sidecar has since dropped its xDS connection to the control
	// plane -- a traffic-black-hole / stale-config risk, since the
	// dataplane keeps serving its last-received Envoy config rather than
	// failing closed).
	KumaMTLSCertExpiration      string `json:"kumaMtlsCertExpiration,omitempty"`
	KumaDataplaneDisconnectedAt string `json:"kumaDataplaneDisconnectedAt,omitempty"`
	// PDBDisruptionsAllowed/PDBExpectedPods/PDBCurrentHealthy/
	// PDBDesiredHealthy are PodDisruptionBudget-only (status.disruptionsAllowed/
	// expectedPods/currentHealthy/desiredHealthy): plain non-sensitive
	// counters. PDBExpectedPods is kept alongside PDBDisruptionsAllowed
	// because disruptionsAllowed==0 is only a real "blocking voluntary
	// disruption" signal when the PDB actually matches pods right now
	// (expectedPods>0); a selector matching nothing yet (new PDB, scaled
	// to zero) also reports disruptionsAllowed==0 but means something
	// completely different.
	PDBDisruptionsAllowed int64 `json:"pdbDisruptionsAllowed,omitempty"`
	PDBExpectedPods       int64 `json:"pdbExpectedPods,omitempty"`
	PDBCurrentHealthy     int64 `json:"pdbCurrentHealthy,omitempty"`
	PDBDesiredHealthy     int64 `json:"pdbDesiredHealthy,omitempty"`
	// NetPolPolicyTypes/NetPolEgressRuleCount/NetPolEgressMayAllowDNS are
	// NetworkPolicy-only (spec.policyTypes/spec.egress). RuleCount==0 while
	// policyTypes includes "Egress" means ALL egress is denied (an absent
	// or empty spec.egress list under an Egress policyType is Kubernetes'
	// own deny-all semantics, not "unset"). MayAllowDNS is a conservative
	// derived signal, not a full policy evaluation: true the moment ANY
	// egress rule either has no ports restriction at all (so it allows
	// all ports, including 53, to whatever it targets) or explicitly
	// allows TCP/UDP port 53 -- so false only when every rule enumerates
	// specific ports and none of them is 53, the one case genuinely safe
	// to flag without knowing which real destination each rule's `to`
	// resolves to.
	NetPolPolicyTypes       []string `json:"netPolPolicyTypes,omitempty"`
	NetPolEgressRuleCount   int64    `json:"netPolEgressRuleCount,omitempty"`
	NetPolEgressMayAllowDNS bool     `json:"netPolEgressMayAllowDns,omitempty"`
	// RouteParentRefs/RouteBackendRefs are HTTPRoute/GRPCRoute-only
	// (spec.parentRefs[]/spec.rules[].backendRefs[]), used only to draw
	// dependency graph edges (same purpose as IngressBackendServices
	// above). Namespace defaults to the Route's own namespace when a ref
	// omits one, and Kind defaults to "Gateway" (parentRefs) / "Service"
	// (backendRefs) when omitted -- all per the Gateway API's own
	// defaulting rules. A ref naming any other Kind is skipped: this
	// project only models Gateway/Service dependency edges today, not
	// every possible custom parentRef/backendRef target.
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
	// HPAResourceMetrics pairs each autoscaling/v2 spec.metrics[] Resource
	// target with its status.currentMetrics[] counterpart of the same
	// resource name, giving the HPA's own current-vs-target numbers
	// directly -- not just its Conditions. Deliberately scoped to
	// type: Resource (cpu/memory) only: Pods/Object/External metrics name
	// an arbitrary metric from an arbitrary external backend (e.g. a
	// Prometheus adapter) with no semantics this project can interpret
	// without guessing, unlike Resource metrics, whose Utilization/
	// AverageValue meaning is fully defined by the Kubernetes API itself.
	HPAResourceMetrics []HPAResourceMetric `json:"hpaResourceMetrics,omitempty"`
	// NodeUnschedulable/NodeTaints are Node-only (spec.unschedulable,
	// spec.taints[].key -- only the key, never the value, since a taint's
	// value is free-form operator text with no bound on content). Used to
	// distinguish a deliberately drained/shutting-down Node (cordoned, or
	// carrying a known shutdown-related taint) from a genuine Ready
	// failure -- the former is an expected maintenance state, not an
	// incident.
	NodeUnschedulable bool     `json:"nodeUnschedulable,omitempty"`
	NodeTaints        []string `json:"nodeTaints,omitempty"`
	// PolicyResults is PolicyReport-only (wgpolicyk8s.io/v1alpha2,
	// top-level .results[], as Kyverno and other policy engines populate
	// it): one entry per (result, target resource) pair, pass/skip already
	// excluded at collection time. Each entry's own Resource is the
	// resource the policy result is ABOUT, which is virtually never this
	// Observation's own Ref (the PolicyReport object itself) -- the same
	// "this Evidence is about a DIFFERENT resource" pattern already used
	// by Regarding for Events, not a new one. Only the policy's own
	// structured name/rule/result/category/severity fields are kept; a
	// PolicyReport result's free-form "message" is never collected at
	// all, the same minimization discipline already applied to Event
	// messages (see EventCategory).
	PolicyResults []PolicyResult `json:"policyResults,omitempty"`
	// VulnerabilitySummary is set only for a Trivy Operator
	// VulnerabilityReport (aquasecurity.github.io/v1alpha1) that could be
	// attributed to a real target resource via its own well-known
	// trivy-operator.resource.* labels -- never set for any other Kind.
	// Only the report's own structured summary COUNTS are kept, the same
	// minimization discipline PolicyResult already applies: the full
	// per-CVE vulnerabilities[] list (free-text titles/descriptions, and
	// potentially hundreds of entries per image) is never collected at
	// all.
	VulnerabilitySummary *VulnerabilitySummary `json:"vulnerabilitySummary,omitempty"`
	// GatekeeperViolations is constraints.gatekeeper.sh/*-only (OPA
	// Gatekeeper's own dynamically-named Constraint Kinds, one per
	// installed ConstraintTemplate): one entry per status.violations[]
	// entry, read directly off the Constraint object's own audit
	// results -- no third-party PolicyReport bridge required. Same
	// "this Evidence is about a DIFFERENT resource" pattern as
	// PolicyResults above: each entry's own Resource is the resource
	// the violation is ABOUT (identified by that violation's own
	// group/version/kind/namespace/name -- Gatekeeper's audit results
	// carry no UID), virtually never this Observation's own Ref (the
	// Constraint object itself). Only ConstraintKind/ConstraintName/
	// EnforcementAction are kept; a violation's free-form "message" is
	// never collected at all, the same minimization discipline
	// PolicyResult/VulnerabilitySummary already apply.
	GatekeeperViolations []GatekeeperViolation `json:"gatekeeperViolations,omitempty"`
	// Misscheduled is a DaemonSet-only status.numberMisscheduled: the
	// number of Pods the controller itself reports running on a Node that
	// no longer matches this DaemonSet's current nodeSelector/affinity
	// (e.g. after an in-place scheduling constraint change) -- a
	// server-computed, objective count, not a heuristic.
	Misscheduled int64 `json:"misscheduled,omitempty"`
	// CurrentRevision/UpdateRevision are StatefulSet-only
	// (status.currentRevision/status.updateRevision): when they differ,
	// at least one Pod is still running the previous ControllerRevision.
	// Only compared, never dereferenced to actual revision content.
	CurrentRevision string `json:"currentRevision,omitempty"`
	UpdateRevision  string `json:"updateRevision,omitempty"`
	// UpdatedReplicas is Deployment/StatefulSet/DaemonSet status.updated
	// Replicas (DaemonSet's own field is updatedNumberScheduled): how many
	// replicas are on the CURRENT revision, as distinct from Available
	// (ready, on any revision) and Desired/CreatedReplicas.
	UpdatedReplicas int64 `json:"updatedReplicas,omitempty"`
	// RoleRefKind/RoleRefName are RoleBinding/ClusterRoleBinding-only
	// (spec.roleRef.kind/.name): which Role or ClusterRole this binding
	// grants. Used only to check that the referenced Role/ClusterRole
	// still exists among collected evidence (a dangling reference grants
	// nothing) -- never to resolve or report any subject's actual
	// effective permissions, and subjects[] themselves are never
	// collected at all since this feature has no use for them.
	RoleRefKind string `json:"roleRefKind,omitempty"`
	RoleRefName string `json:"roleRefName,omitempty"`
	// Rules is Role/ClusterRole-only: this exact object's own granted
	// rules (rbacv1.PolicyRule), never resolved against any binding here.
	// Verbs/apiGroups/resources are RBAC's own fixed vocabulary, not
	// business data, so (unlike Labels/Selector) they are collected in
	// plaintext -- the same treatment already given to RoleRefName above
	// and to every other ResourceRef.Name in this struct. Used only by
	// internal/rbacauth to compute one subject's effective permission
	// from already-collected evidence; never to enforce or deny anything
	// itself, and never a live SubjectAccessReview against the apiserver.
	Rules []PolicyRule `json:"rules,omitempty"`
	// Subjects is RoleBinding/ClusterRoleBinding-only: who this binding
	// grants its RoleRefKind/RoleRefName to (rbacv1.Subject). See Rules.
	Subjects []Subject `json:"subjects,omitempty"`
	// ServiceAccountName is a Pod-only spec.serviceAccountName: the real
	// identity this specific live Pod actually runs as, as distinct from
	// a Deployment/StatefulSet/DaemonSet's own template (which could
	// still differ before the next rollout). Used by internal/rbacauth
	// to resolve "this Pod's own effective permission" without requiring
	// the caller to already know or guess the subject name.
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
	// ServiceClusterIP is a Service-only spec.clusterIP. Added
	// specifically so the coredns.corefile-forward-loop check (see
	// CoreDNSForwardTargets) can tell whether a CoreDNS Corefile's own
	// forward directive targets the kube-dns/coredns Service's own
	// ClusterIP -- a self-referencing DNS forwarding loop. A ClusterIP is
	// already cluster-visible, non-identifying infrastructure addressing
	// (unlike a Pod/Node IP this project deliberately never collects), so
	// it is kept in plaintext like every other ResourceRef.Name.
	ServiceClusterIP string `json:"serviceClusterIp,omitempty"`
	// CoreDNSForwardTargets is ConfigMap-only, and only ever populated for
	// the one specifically-named "coredns" ConfigMap (see
	// collector.CoreDNSConfigMapGVR's own doc comment for why this
	// project reads that one named object rather than every ConfigMap).
	// It is the deduplicated, sorted set of upstream targets named by
	// every `forward` directive across the Corefile's own server blocks
	// -- never the raw Corefile text itself, which is read only
	// transiently during normalization and immediately discarded, the
	// same minimization discipline NetPolEgressMayAllowDNS already
	// applies to a NetworkPolicy's own full egress rule list. Used only
	// by the coredns.corefile-forward-loop analyzer to detect a
	// self-referencing forward (back at this same CoreDNS's own Service
	// ClusterIP/cluster-DNS name, or at loopback) -- never a full
	// simulation of CoreDNS's own runtime loop plugin, which does live,
	// dynamic probing this project's static analysis cannot reach.
	CoreDNSForwardTargets []string `json:"coreDnsForwardTargets,omitempty"`
	// SchedulingCandidates (Pod-only; populated only when
	// --include-scheduling-simulation is set AND this Pod is Phase=Pending
	// with no Node assigned yet) is this exact cluster's real, per-Node
	// verdict of whether each current candidate Node actually satisfies
	// this Pod's own node affinity/nodeSelector, taint/toleration, pod
	// affinity/anti-affinity and topology spread constraints right now --
	// a genuine simulation against real Node/Pod/Namespace objects
	// collected in this same run, not just a repeat of the category the
	// scheduler's own FailedScheduling event already named. Computed once
	// in internal/collect/kubernetes (where real, never-hashed typed
	// objects are still available) using official upstream matching code
	// throughout: k8s.io/component-helpers/scheduling/corev1/nodeaffinity
	// for node affinity/nodeSelector, k8s.io/component-helpers/scheduling/
	// corev1.TolerationsTolerateTaint for taints, and
	// k8s.io/apimachinery/pkg/apis/meta/v1.LabelSelectorAsSelector for
	// every label selector match (pod affinity/anti-affinity and topology
	// spread included) -- nothing here is a hand-rolled reimplementation
	// of a Kubernetes API matching rule. Deliberately out of scope:
	// resource-fit (CPU/memory/ephemeral-storage requests vs a Node's
	// Allocatable) -- a different, equally complex predicate already
	// tracked separately in FALTA.md -- and
	// RequiredDuringSchedulingRequiredDuringExecution for node/pod
	// (anti-)affinity, which upstream Kubernetes itself has never
	// implemented (see the "NOT YET IMPLEMENTED" comment on
	// k8s.io/api/core/v1's own NodeAffinity/PodAffinity/PodAntiAffinity
	// structs -- simulating a field no real cluster can ever populate
	// would be pure guesswork). Only the predicate CATEGORY that failed is
	// ever recorded here (see the SchedulingPredicate* constants) -- never
	// a label/annotation key or value, consistent with this project's
	// existing Labels/Selector hashing discipline (see NodeTaints above).
	SchedulingCandidates []SchedulingNodeVerdict `json:"schedulingCandidates,omitempty"`
}

// SchedulingPredicate* is the closed set of predicate categories
// SchedulingNodeVerdict.FailedPredicates can name -- mirrors the existing
// EventCategory closed-set-string convention rather than a typed enum, to
// stay consistent with the rest of this file.
const (
	SchedulingPredicateNodeAffinity    = "node-affinity"
	SchedulingPredicateTaintToleration = "taint-toleration"
	SchedulingPredicatePodAffinity     = "pod-affinity"
	SchedulingPredicatePodAntiAffinity = "pod-anti-affinity"
	SchedulingPredicateTopologySpread  = "topology-spread"
	// SchedulingPredicateNodeCordoned marks a Node that is excluded from
	// scheduling by its own spec.unschedulable flag (kubectl cordon) --
	// not a predicate the real scheduler evaluates per se, but reported
	// here for the same reason: it is a genuine, closed-set reason this
	// Node is not currently a real placement candidate.
	SchedulingPredicateNodeCordoned = "node-cordoned"
)

// SchedulingNodeVerdict is one candidate Node's outcome within a Pod's own
// SchedulingCandidates, as computed by internal/collect/kubernetes's real
// scheduling simulation (see SchedulingCandidates's own doc comment for the
// full methodology and scope). FailedPredicates empty means this Node
// genuinely satisfies every predicate this project simulates right now --
// a real placement candidate, modulo the resource-fit predicate this
// project does not simulate (see SchedulingCandidates's own doc comment).
// Node is a plain resource name (like Observation.Node itself), never
// hashed -- only label/selector content is privacy-sensitive here, not a
// Node's own identity.
type SchedulingNodeVerdict struct {
	Node             string   `json:"node"`
	FailedPredicates []string `json:"failedPredicates,omitempty"`
}

// HPAResourceMetric is one autoscaling/v2 Resource-type metric's target
// (spec.metrics[].resource.target) paired with its current value
// (status.currentMetrics[].resource.current of the same resource name), if
// the controller has reported one yet. See Observation.HPAResourceMetrics.
// TargetType is one of the API's own MetricTargetType enum values:
// "Utilization", "AverageValue" or "Value" (Value never appears in
// practice for a Resource metric, which always targets AverageUtilization
// or AverageValue, but is accepted verbatim rather than assumed absent).
// The API's own MetricValueStatus (current side) carries no equivalent
// type field, so which of CurrentAverageUtilization/CurrentAverageValue is
// populated is the only way to tell which one the controller reported.
// *Utilization is a percentage of the container's own resource request;
// *AverageValue is a resource.Quantity string (e.g. "100m" vs. "512Mi"),
// kept as the API returns it rather than parsed, since this project draws
// no further conclusion from its magnitude beyond surfacing it verbatim.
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

// Subject is one RoleBinding/ClusterRoleBinding subject. See
// Observation.Subjects. Namespace is empty for Kind "User"/"Group" (never
// namespaced) and for a ServiceAccount subject that omits it, which
// Kubernetes itself resolves to the binding's own namespace -- callers
// matching against this field must apply that same default, never treat
// an empty Namespace here as "matches no namespace".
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
	// Result is one of PolicyReport's own enum values: "fail", "warn" or
	// "error" ("pass"/"skip" are never collected -- nothing to report).
	Result   string `json:"result"`
	Category string `json:"category,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// VulnerabilitySummary is one Trivy Operator VulnerabilityReport's own
// structured severity counts, attributed to the real workload resource
// it scanned (via that report's own trivy-operator.resource.* labels --
// which carry no UID, a weaker identity than PolicyResult's own target
// refs get from Kyverno's result.resources[].uid).
type VulnerabilitySummary struct {
	Resource      ResourceRef `json:"resource"`
	Container     string      `json:"container,omitempty"`
	CriticalCount int         `json:"criticalCount"`
	HighCount     int         `json:"highCount"`
	MediumCount   int         `json:"mediumCount"`
	LowCount      int         `json:"lowCount"`
}

// GatekeeperViolation is one entry from an OPA Gatekeeper Constraint's own
// status.violations[], scoped to the one target resource it is about.
// EnforcementAction mirrors the Constraint's own spec.enforcementAction
// enum ("deny", "dryrun", "warn") for this one entry.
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
}
type Bundle struct {
	SchemaVersion   string     `json:"schemaVersion"`
	Cluster         string     `json:"cluster"`
	ClusterIdentity string     `json:"clusterIdentity"`
	Namespace       string     `json:"namespace"`
	CollectedAt     time.Time  `json:"collectedAt"`
	Evidence        []Evidence `json:"evidence"`
	Coverage        []Coverage `json:"coverage"`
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
	// GitOpsManaged is detected without decoding any label value: labels are
	// collected as hash(key)->hash(value) pairs, and this only checks
	// whether a well-known GitOps/Helm ownership label KEY's hash is present
	// -- never which value it holds. true means a manual fix here will
	// likely be overwritten by the owning controller, never a causal claim.
	GitOpsManaged bool `json:"gitOpsManaged,omitempty"`
	// CorrelationQueries are real, ready-to-run PromQL/LogQL queries scoped
	// to this Finding's own Resource -- not a generic "go check your
	// metrics" suggestion, a literal query an operator or an advisor (e.g.
	// via "k8g query prometheus/loki") can run immediately. Only built from
	// generic, near-universal conventions (the "namespace"/"pod" Loki
	// labels essentially every Kubernetes log shipper adds via its own
	// service discovery relabeling; kube-state-metrics' own
	// kube_pod_container_status_restarts_total for Pod restarts) -- never a
	// claim that a specific backend is actually configured or that the
	// query will return data, since neither is knowable from a read-only
	// snapshot alone.
	CorrelationQueries []CorrelationQuery `json:"correlationQueries,omitempty"`
	// AIExplanation is an optional, advisory-only free-text note from a
	// local/on-premises model (see internal/llm/local.Explainer), added
	// only to Findings a statistical anomaly detector produced (see
	// internal/monitor.Classifier) -- never to a rule-based analyzer
	// Finding. It never changes Severity/Confidence/Explanation/NextSteps,
	// which are already fully decided by deterministic code before a
	// model is ever consulted; a caller that omits or ignores this field
	// loses nothing load-bearing. Text has already passed this project's
	// untrusted-free-text controls (internal/evidence.RedactLine/Safe --
	// see local.SanitizeExplanation) before ever reaching this struct.
	AIExplanation *AIExplanation `json:"aiExplanation,omitempty"`
}

// AIExplanation is one sanitized, advisory-only free-text note a local
// model produced about a Finding it was never asked to decide, classify
// or confirm -- see Finding.AIExplanation.
type AIExplanation struct {
	Text  string `json:"text"`
	Model string `json:"model,omitempty"`
}

// CorrelationQuery is one suggested query alongside a Finding.
type CorrelationQuery struct {
	Type        string `json:"type"` // "promql" or "logql"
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
}

// IncidentObservation records evidence timestamps, never inferred onset/recovery.
type IncidentObservation struct {
	EvidenceID string      `json:"evidenceID"`
	ObservedAt time.Time   `json:"observedAt"`
	EventTime  string      `json:"eventTime,omitempty"`
	Resource   ResourceRef `json:"resource"`
}

// Investigation is advisory and operates only over the collected snapshot.
type InvestigationStep struct {
	ID           string   `json:"id"`
	ReadOnly     bool     `json:"readOnly"`
	Question     string   `json:"question"`
	EvidenceRefs []string `json:"evidenceRefs"`
	Status       string   `json:"status"`
}
type Investigation struct {
	Hypotheses          []Hypothesis `json:"hypotheses,omitempty"`
	HypothesesTruncated bool         `json:"hypothesesTruncated,omitempty"`
	// HypothesisEdges relates entries of Hypotheses to each other
	// (internal/evaluator.BuildGraph) -- set only by planner.RunAdaptive,
	// never by Run/RunBounded. Always empty unless Hypotheses is also set.
	HypothesisEdges []HypothesisEdge `json:"hypothesisEdges,omitempty"`
	// BlastRadius is the investigation target's own descendant set
	// (internal/graph.CalculateBlastRadius) -- set only by
	// planner.RunAdaptive, never by Run/RunBounded.
	BlastRadius *BlastRadius `json:"blastRadius,omitempty"`
	// PriorKnowledge, if set, is what a past, persisted Incident with the
	// SAME fingerprint (same root resource UID) can tell this
	// investigation -- see internal/incidentstore.PriorKnowledge. Set only
	// by a caller that has an incidentstore.Store available (e.g. the CLI's
	// --incidents-db); planner.RunAdaptive/RunBounded never set it
	// themselves (the planner package has no persistence dependency).
	PriorKnowledge *PriorIncidentKnowledge `json:"priorKnowledge,omitempty"`
	// ConcurrentIncidents are OTHER incidents (no ownership relation to
	// this investigation's own target at all) whose own observation
	// window overlapped it in the same cluster/namespace -- see
	// internal/incidentstore.Store.ConcurrentIncidents. Cross-service/
	// cross-dependency correlation BEYOND ownership, temporal
	// co-occurrence only, never a causal claim. Set only by a caller with
	// an incidentstore.Store available, same as PriorKnowledge.
	ConcurrentIncidents []ConcurrentIncident `json:"concurrentIncidents,omitempty"`
	// ExternalProbes, if non-empty, are planner.RunAdaptiveWithProbes's
	// real, network-backed concurrent workers (logs/metrics/traces,
	// however many a caller configured): each is queried in its OWN
	// goroutine, all started immediately and sharing this investigation's
	// own deadline as their budget ("shared budget") -- run alongside,
	// never blocking, the existing sequential snapshot-probe replanning
	// loop, folded in only at the very end. A probe that did not finish
	// before the shared deadline is simply absent from this slice (never
	// a partial/zero-value entry). Never set by RunAdaptive/RunBounded/Run.
	ExternalProbes []ExternalProbeResult `json:"externalProbes,omitempty"`
	// ConnectivityPathDiagnosis (nil unless --probe-connectivity-path was
	// used) is the end-to-end synthesis of an ordered chain of
	// connectivity hops, set by
	// internal/evaluator.CorrelateConnectivityPath from this same
	// ExternalProbes slice -- called from RunAdaptiveWithProbes alongside
	// AttachExternalProbes/CorrelateByTraceID, same fold-in point, same
	// never-blocks discipline. Never set by RunAdaptive/RunBounded/Run.
	ConnectivityPathDiagnosis *ConnectivityPathDiagnosis `json:"connectivityPathDiagnosis,omitempty"`
	// TraceCorrelatedEdges are caller->callee relationships read directly
	// off a distributed trace's own parent/child span structure (C5) --
	// set only by a caller that fetched full traces via
	// jaeger.Client.TraceByID/tempo.Client.TraceByID AFTER
	// RunAdaptiveWithProbes already returned, using trace IDs found in
	// this same Investigation's own ExternalProbes lines (see
	// internal/tracegraph). Never set by RunAdaptive/RunBounded/Run/
	// RunAdaptiveWithProbes itself -- internal/planner has no
	// observability-backend dependency, same reason ExternalProbes is
	// folded in from the outside rather than computed there.
	TraceCorrelatedEdges []TraceCorrelatedEdge `json:"traceCorrelatedEdges,omitempty"`
	Probe                *Probe                `json:"probe,omitempty"`
	RunbookID            string                `json:"runbookID,omitempty"`
	RunbookVersion       string                `json:"runbookVersion,omitempty"`
	// RunbookVariant discloses which conditional variant of RunbookID's
	// own trigger was actually selected (internal/runbook.SelectVariant,
	// a real, deterministic, evidence-based precondition over the
	// ALREADY-collected bundle -- e.g. "no-related-events") -- empty
	// means the trigger's own plain default procedure was used, the
	// exact same procedure a caller would have gotten before this field
	// existed. Set by Run/RunBounded/RunAdaptive alike (unlike
	// RunbookMatchScore/RunbookMatchTrigger below, this is never an
	// approximation: it only ever chooses among procedures that already
	// declared themselves variants of the SAME exact trigger).
	RunbookVariant string `json:"runbookVariant,omitempty"`
	// RunbookMatchScore/RunbookMatchTrigger disclose an APPROXIMATE
	// runbook match (internal/runbook.LookupSimilar, real local word-
	// overlap text search, no embeddings/vector store/model) used only
	// when no Finding analyzer had an exact trigger -- set only by
	// planner.RunAdaptive, never by Run/RunBounded (those only ever use
	// an exact Lookup, same as before). 1 would mean an exact match, but
	// RunAdaptive only ever sets these two fields for a genuinely
	// approximate one (omitted/zero whenever RunbookID came from an exact
	// Lookup, including every RunBounded/Run result).
	RunbookMatchScore   float64 `json:"runbookMatchScore,omitempty"`
	RunbookMatchTrigger string  `json:"runbookMatchTrigger,omitempty"`
	// RunbookGenericFallback is true when planner.RunAdaptive found no
	// runbook match at all -- not even LookupSimilar's approximate one
	// (RunbookMatchScore/RunbookMatchTrigger stay zero/empty, same as
	// RunbookID itself) -- and proceeded anyway with the universal,
	// runbook-independent Events/Status/Topology candidates rather than
	// stopping with zero evidence collected. Never set by Run/RunBounded,
	// which still stop with StopReason "no-matching-runbook" for an
	// unmatched trigger, same as before this field existed.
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

// HypothesisEdge relates two Hypotheses produced for the SAME
// investigation. Both relations are structural, derived only from what was
// actually observed -- never an inferred causal claim, same discipline as
// every Hypothesis itself ("absence never refutes a hypothesis").
//
//   - "same-resource": both hypotheses explain the same Resource -- these
//     can coexist, this is a co-location signal, not a contradiction.
//   - "shares-evidence": both hypotheses have at least one EvidenceRef in
//     common.
type HypothesisEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
	// EvidenceRefs (omitempty) discloses WHICH Evidence IDs ground this
	// edge -- set by internal/evaluator.BuildGraph only for a
	// "shares-evidence" Relation, where it is exactly the Evidence IDs
	// present in both hypotheses' own EvidenceRefs. A "same-resource" edge
	// leaves this empty: that relation is already fully explained by both
	// hypotheses' own Resource field, not by any one piece of evidence.
	// Provenance for the edge itself, distinct from (and never a
	// substitute for) each endpoint hypothesis's own EvidenceRefs/
	// ContradictingEvidenceRefs/ConfirmingEvidenceRefs.
	EvidenceRefs []string `json:"evidenceRefs,omitempty"`
}

// BlastRadius is Related's own descendant set (internal/graph.Related),
// annotated with how much of it was ever actually observed (not just
// inferred as an edge endpoint) and whether any touched resource type's
// own collection coverage was incomplete -- so a caller can distinguish
// "this is the full blast radius" from "this is the blast radius as far
// as we could see".
type BlastRadius struct {
	Root          string   `json:"root"`
	Related       []string `json:"related"`
	ObservedCount int      `json:"observedCount"`
	TotalCount    int      `json:"totalCount"`
	// Coverage is ObservedCount/TotalCount, 1 when TotalCount is 0 (an
	// isolated root with no related resources is fully covered by
	// definition).
	Coverage float64 `json:"coverage"`
	// Uncertain is true when the real blast radius could be larger than
	// Related: either a related node was only ever referenced (an owner
	// or selector target, say) and never independently observed, or the
	// source Bundle's own Coverage reports an incomplete listing for a
	// resource kind this traversal actually touched.
	Uncertain bool `json:"uncertain"`
}

// PriorIncidentKnowledge is what internal/incidentstore.Store.PriorKnowledge
// returns: recognized identity with a past, persisted Incident sharing this
// investigation's own fingerprint (same root resource UID, via the exact
// hash internal/incidents.Group already computes) -- never causal proof,
// and never reused once it is Stale.
type PriorIncidentKnowledge struct {
	IncidentID  string    `json:"incidentID"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	Occurrences int       `json:"occurrences"`
	Severity    string    `json:"severity"`
	// Lifecycle is "open" (still unresolved as of LastSeen) or "resolved".
	Lifecycle string `json:"lifecycle"`
	// Stale is true when LastSeen is older than the caller's own maxAge --
	// the underlying root resource could easily have changed state since
	// without its UID changing (e.g. a rolling update), so a stale record
	// is surfaced for visibility but should not be trusted as current.
	Stale bool `json:"stale"`
}

// ConcurrentIncident is one OTHER persisted Incident (see
// internal/incidentstore.Store.CorrelateIncidents) found via temporal
// overlap in the same cluster/namespace, a real persisted
// dependency-graph edge in the same cluster (GraphRelated), or both --
// deliberately not called "Correlated" or "Caused-by": no ownership edge
// connects it to this investigation's own target at all, so this is
// co-occurrence/association only, the same
// "shared-declared-owner-not-causal-proof" discipline every other
// Incident/Hypothesis in this project already applies, just without even
// the shared-owner part.
type ConcurrentIncident struct {
	IncidentID string      `json:"incidentID"`
	Resource   ResourceRef `json:"resource"`
	Severity   string      `json:"severity"`
	FirstSeen  time.Time   `json:"firstSeen"`
	LastSeen   time.Time   `json:"lastSeen"`
	// GraphRelated is true when this incident's root resource was found
	// as a real persisted topology-graph neighbor (see
	// internal/incidentstore.Store.GraphRelatedIncidents) of this
	// investigation's own target, rather than (or in addition to) merely
	// overlapping in time within the same namespace. Omitted (false) for
	// an incident found by temporal overlap alone.
	GraphRelated bool `json:"graphRelated,omitempty"`
}

// ExternalProbeResult is a bounded, read-only result from ONE
// operator-configured external observability backend (logs, metrics or
// traces -- e.g. internal/observability/loki.Client,
// prometheus.Client, tempo.Client), queried as a genuine concurrent
// worker alongside the sequential, purely-local snapshot-probe loop --
// see planner.RunAdaptiveWithProbes. Probe names this result (e.g.
// "logs", "metrics", "traces"); a caller running more than one
// concurrent probe of the same kind (e.g. two different Prometheus
// queries) is free to pick distinct Probe values for each. Lines are
// untrusted data straight from whatever the backend returned, already
// rendered to plain text by this result's own producer: never
// interpreted as instructions, never executed, only ever rendered as
// plain text, same discipline this project already applies to every
// other external-system response. Err records a probe failure in plain
// words -- a down/unreachable backend is never silently treated as "no
// data exists" (Lines stays empty AND Err is set).
type ExternalProbeResult struct {
	Probe string   `json:"probe"`
	Query string   `json:"query"`
	Lines []string `json:"lines,omitempty"`
	Err   string   `json:"err,omitempty"`
	// Start/End bound the real wall-clock window during which this
	// probe's own Query call ran -- set by planner.RunAdaptiveWithProbes
	// itself around that call, never parsed or guessed from Lines (which
	// stay untrusted free text). This is the disclosed temporal window
	// internal/evaluator.CorrelateByTraceID uses to decide whether two
	// different probes' results are close enough in time to corroborate
	// each other, rather than assuming every probe in a Result is
	// automatically "close enough" just because they were gathered in
	// the same investigation pass.
	Start time.Time `json:"start,omitempty"`
	End   time.Time `json:"end,omitempty"`
}

// ConnectivityPathHop is one ordered hop's outcome within a
// --probe-connectivity-path run, as synthesized by
// internal/evaluator.CorrelateConnectivityPath from the matching
// "connectivity-path-hop-<N>"-named ExternalProbeResult entries on this
// same Investigation's own ExternalProbes. Index is 1-based and matches
// the CLI flag's own occurrence order. Status mirrors
// internal/connectivity.Status's closed set, rendered as plain text here
// so this package never imports internal/connectivity.
type ConnectivityPathHop struct {
	Index  int    `json:"index"`
	Query  string `json:"query"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// ConnectivityPathDiagnosis is the end-to-end synthesis of an ordered
// --probe-connectivity-path chain of hops -- set on Investigation by
// internal/evaluator.CorrelateConnectivityPath, called from
// planner.RunAdaptiveWithProbes once its concurrent probes finish,
// exactly like ExternalProbes itself. Deliberately a strict,
// first-broken-hop reading of what each hop's own probe already
// established (see CorrelateConnectivityPath's own doc comment) -- never
// a guess at WHY a hop failed (NetworkPolicy, DNS, a node issue, ...),
// which would require correlating against unrelated evidence this
// synthesis has no access to.
type ConnectivityPathDiagnosis struct {
	Hops []ConnectivityPathHop `json:"hops"`
	// Healthy is true only when every hop reported
	// internal/connectivity.StatusReachable.
	Healthy bool `json:"healthy"`
	// BrokenAtHop (1-based, 0 when Healthy) is the first hop, in order,
	// that did not report reachable -- a later hop reporting reachable
	// past a broken one says nothing about why the one before it failed,
	// so this never looks past the first break.
	BrokenAtHop int    `json:"brokenAtHop,omitempty"`
	Explanation string `json:"explanation"`
}

// TraceCorrelatedEdge is a caller->callee relationship read directly off a
// distributed trace's own parent/child span structure (C5) -- see
// internal/tracegraph.Correlate. Deliberately NOT a domain.Edge: Edge's own
// EvidenceRefs is schema-required to be a real SHA256 evidence ID this
// project already collected and hashed (see report.v1alpha1.json's Edge
// $def), and a span/trace ID fetched from an external tracing backend at
// investigation time is not that -- putting one there would mean
// fabricating an EvidenceRefs entry. From/To are only ever resolved to a
// ResourceRef already present in the investigation's own collected
// evidence (internal/tracegraph.Correlate never fabricates one purely from
// a span's service name); FromService/ToService disclose the raw span-level
// service name that resolved to each, since the "service name ≈ resource
// name" heuristic that did the resolving (the same one already
// acknowledged in internal/cli/root.go's own Tempo/Jaeger probe queries) is
// deliberately loose and worth keeping visible rather than hidden behind
// the resolved ResourceRef alone.
type TraceCorrelatedEdge struct {
	From        ResourceRef `json:"from"`
	To          ResourceRef `json:"to"`
	FromService string      `json:"fromService"`
	ToService   string      `json:"toService"`
	// Backend is the observability backend the trace was fetched from --
	// "tempo" or "jaeger".
	Backend string `json:"backend"`
	// SampleCount is how many distinct fetched traces actually exhibited
	// this exact From/To/FromService/ToService/Backend pair -- counted at
	// most once per trace, never once per span pair within the same
	// trace.
	SampleCount int `json:"sampleCount"`
}

type Hypothesis struct {
	ID       string      `json:"id"`
	Resource ResourceRef `json:"resource"`
	Category string      `json:"category"`
	// State is exactly one of, in the priority internal/evaluator.Evaluate
	// assigns them (a hypothesis meeting more than one at once always takes
	// the higher one in this list):
	//   - "contradicted": ContradictingEvidenceRefs is non-empty -- a
	//     different, independently-collected observation is a positive fact
	//     incompatible with this category, not merely an absence of support.
	//   - "independently-confirmed": ConfirmingEvidenceRefs is non-empty --
	//     a second, independently-collected observation (not the triggering
	//     Event itself) agrees with this category.
	//   - "supporting-event-observed": EvidenceRefs (fresh, matching Events)
	//     is non-empty.
	//   - "event-time-unusable": only ExcludedEvidenceRefs (stale or
	//     unparseable Event timing) was found.
	//   - "insufficient-evidence": none of the above -- per this package's
	//     own rule, this is never treated as refutation.
	State                string   `json:"state"`
	EvidenceRefs         []string `json:"evidenceRefs"`
	ExcludedEvidenceRefs []string `json:"excludedEvidenceRefs"`
	// ContradictingEvidenceRefs (omitempty) are Evidence IDs that are a
	// positive, independently-collected fact refuting this hypothesis's own
	// Category for this Resource -- e.g. the PersistentVolumeClaim a
	// "unbound-pvc" hypothesis names is itself independently observed at
	// Phase "Bound", or a "probe-failure" hypothesis's own Pod currently
	// reports every container Ready: "True". Never inferred from the absence of evidence (that
	// would contradict this package's own "absence never refutes a
	// hypothesis" rule); set by internal/evaluator.Evaluate, which also
	// forces Confidence to 0 for any hypothesis carrying one (see
	// internal/evaluator's own confidence function) -- a contradicted
	// hypothesis can never rank as, or be mistaken for, a probable cause.
	ContradictingEvidenceRefs []string `json:"contradictingEvidenceRefs,omitempty"`
	// ConfirmingEvidenceRefs (omitempty) are Evidence IDs from a SECOND,
	// independent source (never the same Event evidence already counted in
	// EvidenceRefs) that corroborates this hypothesis's own Category --
	// e.g. the same PersistentVolumeClaim independently observed at Phase
	// "Pending", agreeing with a fresh "unbound-pvc" scheduler Event rather
	// than merely restating it; or a "probe-failure" hypothesis's own Pod
	// currently reporting at least one container Ready: "False", agreeing
	// with the Event from the kubelet's own live status rather than merely
	// restating it. Set by internal/evaluator.Evaluate, and
	// raises Confidence by a small, bounded amount (see
	// independentConfirmationBoost), distinct from, and weaker than, the
	// guarantee EvidenceRefs alone already provides.
	ConfirmingEvidenceRefs []string `json:"confirmingEvidenceRefs,omitempty"`
	Explanation            string   `json:"explanation"`
	// Confidence (0..1, omitted when zero/unset) is set by
	// internal/evaluator.Rank, never by Evaluate itself: a bounded,
	// deterministic function of how much fresh supporting evidence a
	// hypothesis has, used to rank hypotheses and to decide whether an
	// adaptive investigation (internal/planner.RunAdaptive) can stop
	// early. It is never a claim of certainty or proof -- "absence never
	// refutes a hypothesis" still holds; a low Confidence only ever means
	// "not enough supporting evidence seen yet", never "disproven".
	Confidence float64 `json:"confidence,omitempty"`
	// Role (omitted when empty/unset) is set by internal/evaluator.Rank
	// alongside Confidence, classifying a Hypothesis into exactly one of
	// two epistemic-strength levels this package can determine on its
	// own evidence alone:
	//   - "correlation": the common case -- evidence-backed (or not) but
	//     below ProbableCauseThreshold.
	//   - "probable-cause": Confidence at or above ProbableCauseThreshold
	//     -- still never independently verified.
	// Two further, stronger/weaker distinctions ("symptom",
	// "proven-cause") are deliberately NEVER assigned here:
	// "symptom" describes the observed Finding itself, not a candidate
	// explanation for it (Hypothesis IS the candidate-explanation
	// layer); "proven-cause" would require external verification (e.g. a
	// remediation that was applied and independently confirmed to
	// resolve the SAME incident) this evaluator has no access to -- it
	// is never inferred from Confidence alone, which would be
	// overclaiming certainty this project does not have.
	Role string `json:"role,omitempty"`
	// ExternalProbeRefs (omitted when empty) are the names (see
	// ExternalProbeResult.Probe, e.g. "logs", "metrics", "traces") of
	// external probes whose returned lines literally mention this
	// hypothesis's own Resource.Name -- set by
	// internal/evaluator.AttachExternalProbes, called from
	// planner.RunAdaptiveWithProbes once its concurrent probes finish.
	// Deliberately a disclosed, literal substring match, never a
	// category classifier guessing root cause from free-text log/metric/
	// trace lines (which would risk exactly the "quase certo seria
	// incorreto" approximation this project avoids elsewhere) -- it
	// never changes Confidence/Role, only discloses which external
	// signal, if any, also talks about this same resource.
	ExternalProbeRefs []string `json:"externalProbeRefs,omitempty"`
	// CorrelatedTraceIDs (omitted when empty) are trace IDs this
	// hypothesis's own Resource.Name was seen next to in an
	// ExternalProbeResult line, where that SAME trace ID also appears in
	// a temporally-overlapping line from a DIFFERENT probe -- i.e. two
	// independent observability backends corroborating each other on
	// the same request, not just one backend mentioning this resource.
	// Set by internal/evaluator.CorrelateByTraceID, a strictly stronger
	// signal than ExternalProbeRefs's plain single-probe substring
	// match, and unlike that field this one DOES feed Confidence (see
	// evaluator.confidence) -- bounded and additive, never a claim of
	// proof.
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
