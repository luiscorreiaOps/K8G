package analyzers

import (
	"fmt"
	"sort"
	"strings"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
)

// lingeringFailureThreshold is how long a Job's Failed condition or a
// Pod's Failed phase must persist before it is additionally flagged as
// "lingering" (on top of whatever finding already explains the failure
// itself) -- long enough that it is clearly not still mid-cleanup, short
// enough to still be a useful signal. 24h matches a commonly used
// production threshold for exactly this kind of check.
const lingeringFailureThreshold = 24 * time.Hour

func hpaStateContext(o domain.Observation) string {
	var details []string
	if o.HPATargetRef != nil {
		details = append(details, "target="+o.HPATargetRef.Kind+"/"+o.HPATargetRef.Name)
	}
	if o.HPAObservedReplicas {
		details = append(details, fmt.Sprintf("current=%d desired=%d", o.HPACurrentReplicas, o.HPADesiredReplicas))
	}
	if o.HPABoundsObserved {
		details = append(details, fmt.Sprintf("bounds=[%d,%d]", o.HPAMinReplicas, o.HPAMaxReplicas))
	}
	for _, hrm := range o.HPAResourceMetrics {
		if hrm.CurrentAverageUtilization != nil && hrm.TargetAverageUtilization != nil {
			details = append(details, fmt.Sprintf("%s=%d%%/target %d%%", hrm.Resource, *hrm.CurrentAverageUtilization, *hrm.TargetAverageUtilization))
		}
	}
	if len(details) == 0 {
		return ""
	}
	return " (" + strings.Join(details, ", ") + ")"
}

// coreDNSForwardTargetHost strips an optional ":port" suffix and a
// trailing "." from one of ConfigMap.CoreDNSForwardTargets own raw
// entries, for a plain, case-insensitive host comparison against a
// Service's own ClusterIP or cluster-DNS name (see
// coredns.corefile-forward-loop below). A bracketed IPv6 literal
// ("[::1]:53") has its port stripped the same way a bracket-free
// host:port pair does; a bare, bracket-free IPv6 literal with no port
// ("::1", "fd00::1") is deliberately left whole rather than guessed at,
// since a single trailing ":NNN" cannot be told apart from one more
// hextet of the address itself without brackets.
func coreDNSForwardTargetHost(target string) string {
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	if strings.HasPrefix(t, "[") {
		if end := strings.Index(t, "]"); end != -1 {
			return t[1:end]
		}
		return t
	}
	if strings.Count(t, ":") == 1 {
		return t[:strings.Index(t, ":")]
	}
	return t
}

// cronJobStaleGracePeriod is how long after a CronJob's lastScheduleTime
// to wait before considering an unsuccessful run unresolved rather than
// still in progress. 1h matches a commonly used production threshold for
// exactly this kind of check.
const cronJobStaleGracePeriod = time.Hour

func Analyze(b domain.Bundle) domain.Report {
	r := domain.Report{SchemaVersion: domain.Version, Cluster: b.Cluster, Namespace: b.Namespace, Status: "complete", Findings: []domain.Finding{}, Coverage: b.Coverage, Evidence: b.Evidence, Topology: graph.Build(b), Remediation: "not_executed", Limitations: []string{"Read-only snapshot; no runtime enforcement or remediation.", "No logs, metrics, Secret data, cloud evidence or causal proof collected.", "Cluster identity hashes endpoint and CA; it is not an immutable cluster UID.", "Event history can expire; complete means requested lists completed, not complete operational visibility.", "Node objects and their Ready/MemoryPressure/DiskPressure/PIDPressure conditions are collected when RBAC permits it (cluster-scoped, opt-in in the chart -- see nodeInsight.enabled); graph edges to an unobserved Node still only ever declare a reference, never fabricated health."}}
	r.Model.Mode = "off"
	for _, c := range b.Coverage {
		if c.Status != "complete" {
			r.Status = "partial"
		}
	}
	add := func(rule, severity, explanation, next string, e domain.Evidence, extra ...string) {
		refs := []string{e.ID}
		refs = append(refs, extra...)
		sort.Strings(refs)
		f := domain.Finding{ID: domain.Hash([]string{rule, e.Observation.Ref.Key(), explanation}), Analyzer: rule, AnalyzerVersion: "1", Severity: severity, Resource: e.Observation.Ref, EvidenceRefs: refs, Confidence: "high", Explanation: explanation, NextSteps: []string{next}, Completeness: r.Status, GitOpsManaged: domain.GitOpsManagedFromHashedLabels(e.Observation.Labels), CorrelationQueries: correlationQueriesFor(e.Observation.Ref)}
		r.Findings = append(r.Findings, f)
	}
	events := map[string][]domain.Evidence{}
	for _, e := range b.Evidence {
		if e.Observation.Regarding != nil {
			key := e.Observation.Regarding.Key()
			events[key] = append(events[key], e)
		}
	}
	for _, e := range b.Evidence {
		o := e.Observation
		switch o.Ref.Kind {
		case "Pod":
			for _, c := range o.Containers {
				kind := "Container"
				if c.IsInit {
					kind = "Init container"
				}
				if c.Waiting == "CrashLoopBackOff" {
					next := "Inspect authorized previous container logs, probes and recent changes."
					if c.IsInit {
						next = "Inspect authorized previous init container logs and recent changes; the Pod's regular containers will never start while this init container keeps failing."
					}
					add("pod.crash-loop", "warning", fmt.Sprintf("%s %s is in CrashLoopBackOff (%d restarts). Cause is unresolved.", kind, c.Name, c.Restarts), next, e)
				}
				if c.Terminated == "OOMKilled" || c.PreviousTermination == "OOMKilled" {
					next := "Compare memory usage and limits before proposing resource changes."
					if c.IsInit {
						next = "Compare memory usage and limits before proposing resource changes; the Pod's regular containers will never start while this init container keeps being OOMKilled."
					}
					add("pod.oom-killed", "warning", fmt.Sprintf("%s %s has an OOMKilled termination; memory limit: %s. This does not establish a memory leak.", kind, c.Name, c.MemoryLimit), next, e)
				}
				if c.Waiting == "ImagePullBackOff" || c.Waiting == "ErrImagePull" {
					explanation := fmt.Sprintf("Container %s cannot pull its image; registry cause is unresolved.", c.Name)
					refs := []string{}
					for _, ev := range events[o.Ref.Key()] {
						if ev.Observation.EventCategory != "unclassified" {
							explanation += " Related event category: " + ev.Observation.EventCategory + " (not causal proof)."
							refs = append(refs, ev.ID)
						}
					}
					add("pod.image-pull", "warning", explanation, "Verify image reference, registry connectivity and credential configuration without exposing secrets.", e, refs...)
				}
				// CreateContainerConfigError is the kubelet's own waiting
				// reason when a referenced ConfigMap/Secret (envFrom, a
				// specific key, or a projected volume) does not exist or
				// is missing the referenced key -- distinct from
				// CrashLoopBackOff/ImagePullBackOff: the container has
				// never even started once.
				if c.Waiting == "CreateContainerConfigError" {
					add("pod.container-config-error", "warning", fmt.Sprintf("Container %s has never started: the kubelet reports CreateContainerConfigError, typically a referenced ConfigMap/Secret (or one of its keys) that does not exist. Cause is unresolved.", c.Name), "Verify every ConfigMap/Secret this container's envFrom, env[].valueFrom and volumes actually reference exists in this namespace with the expected keys.", e)
				}
				// CreateContainerError is a distinct, later-stage kubelet
				// waiting reason: the container runtime itself failed
				// while creating the container (e.g. an invalid volume
				// mount or device request), after config resolution
				// already succeeded.
				if c.Waiting == "CreateContainerError" {
					add("pod.container-create-error", "warning", fmt.Sprintf("Container %s has never started: the kubelet reports CreateContainerError, a container runtime failure distinct from a missing ConfigMap/Secret. Cause is unresolved.", c.Name), "Inspect this container's volumeMounts, devices and runtime-specific requirements for a real mismatch.", e)
				}
			}
			if o.Phase == "Running" {
				var notReady []string
				for _, c := range o.Containers {
					if c.Ready == "False" && c.Waiting == "" && c.Terminated == "" {
						notReady = append(notReady, c.Name)
					}
				}
				if len(notReady) > 0 {
					add("pod.not-ready", "warning", fmt.Sprintf("Pod is Running but container(s) %s report Ready: false with no waiting or terminated state -- a common cause is a failing readiness probe. This Pod will not receive Service traffic. Cause is unresolved.", strings.Join(notReady, ", ")), "Inspect this container's readiness probe configuration, recent probe failure events and application startup behavior.", e)
				}
			}
			if o.Phase == "Pending" {
				reason := "Pending is a lifecycle state; scheduling or initialization cause is unresolved."
				for _, c := range o.Conditions {
					if c.Type == "PodScheduled" && c.Status == "False" {
						reason = "Pod scheduling failed (" + c.Reason + "); inspect scheduler and volume evidence."
					}
				}
				add("pod.pending", "warning", reason, "Review scheduler events, resource requests, taints and PVC binding.", e)
			}
			// o.SchedulingCandidates (only ever populated when
			// --include-scheduling-simulation collected this Pod, see its
			// own doc comment) is a materially higher-confidence signal than
			// the FailedScheduling event-category findings below: a real,
			// this-run simulation against every actual candidate Node, not
			// just a repeat of the category the scheduler's own event text
			// already named. These two findings are strictly additional,
			// never a replacement for the event-based ones, since they fire
			// from different evidence and can both legitimately be present
			// at once.
			if len(o.SchedulingCandidates) > 0 {
				blocked := true
				var openNodes []string
				categories := map[string]bool{}
				for _, v := range o.SchedulingCandidates {
					if len(v.FailedPredicates) == 0 {
						blocked = false
						openNodes = append(openNodes, v.Node)
						continue
					}
					for _, p := range v.FailedPredicates {
						categories[p] = true
					}
				}
				if blocked {
					var cats []string
					for c := range categories {
						cats = append(cats, c)
					}
					sort.Strings(cats)
					add("pod.unschedulable.confirmed", "warning", fmt.Sprintf("Real scheduling simulation against every current candidate Node confirms this Pod cannot be placed anywhere right now: every Node fails at least one of %s.", strings.Join(cats, ", ")), "Resolve the named predicate(s) against this Pod's own spec.affinity/spec.tolerations/spec.topologySpreadConstraints and the cluster's current Nodes.", e)
				} else {
					sort.Strings(openNodes)
					add("pod.unschedulable.candidate-exists", "info", fmt.Sprintf("Real scheduling simulation found %d candidate Node(s) (%s) that currently satisfy every node affinity/taint-toleration/pod affinity-anti-affinity/topology-spread constraint this Pod has, yet it remains Pending. The likely cause is something this simulation does not check (resource-fit against Node Allocatable, volume topology) or scheduler lag, not an affinity/taint/topology-spread conflict.", len(openNodes), strings.Join(openNodes, ", ")), "Compare this Pod's resource requests against the listed candidate Node(s)' Allocatable, and check for a pending PVC binding or scheduler backlog.", e)
				}
			}
			// A container with no CPU and/or memory request configured at
			// all is a distinct, static config fact from any live
			// saturation signal (internal/metricsprobe's pod.cpu-saturated/
			// pod.memory-saturated, which require a configured LIMIT and a
			// running Prometheus, and say nothing about requests): the
			// scheduler reserves no capacity for this container and the
			// kubelet gives it no priority protection under node memory
			// pressure, regardless of whether it is currently under strain.
			// Only checked for a Pod still actually running or pending --
			// a Succeeded/Failed Pod's own template is not itself
			// actionable (the fix belongs in its owning controller's
			// spec, not this one Pod instance).
			if o.Phase == "Running" || o.Phase == "Pending" {
				for _, c := range o.Containers {
					var missing []string
					if c.CPURequest == "" {
						missing = append(missing, "CPU")
					}
					if c.MemoryRequest == "" {
						missing = append(missing, "memory")
					}
					if len(missing) > 0 {
						kind := "Container"
						if c.IsInit {
							kind = "Init container"
						}
						add("pod.missing-resource-requests", "info", fmt.Sprintf("%s %s has no %s request(s) configured.", kind, c.Name, strings.Join(missing, "/")), "Set resources.requests for this container based on observed real usage, not a guess; an absent request is not itself proof of current resource strain.", e)
					}
				}
			}
			// FailedMount (kubelet, mount stage) and FailedAttachVolume
			// (attach-detach controller, attach stage) are two distinct
			// CSI lifecycle stages reported against this Pod -- a more
			// specific, actionable signal than the generic event.warning
			// bucket below, and distinguished from each other since their
			// likely causes and the component to inspect differ.
			for _, ev := range events[o.Ref.Key()] {
				switch ev.Observation.EventReason {
				case "FailedMount":
					add("volume.failed-mount", "warning", "Kubelet failed to mount a volume for this Pod (FailedMount). Cause is unresolved.", "Inspect the kubelet and CSI node plugin on this Pod's node, and whether the referenced volume/subPath actually exists.", e, ev.ID)
				case "FailedAttachVolume":
					add("volume.failed-attach", "warning", "The attach-detach controller failed to attach a volume for this Pod to its node (FailedAttachVolume). Cause is unresolved.", "Inspect the CSI controller plugin, the node's volume attachment limit, and whether the volume is already attached elsewhere (common with ReadWriteOnce).", e, ev.ID)
				case "Unhealthy":
					// Unhealthy is the kubelet's own event reason for a
					// failing liveness/readiness/startup probe -- a more
					// specific, actionable signal than the generic
					// event.warning bucket below. The probe's own
					// configured failureThreshold/periodSeconds/
					// initialDelaySeconds (collected but otherwise unused
					// by any analyzer) turn this into a concrete check
					// instead of a bare "a probe failed".
					var probes []string
					for _, c := range o.Containers {
						if c.LivenessProbeFailureThreshold > 0 || c.LivenessProbePeriodSeconds > 0 {
							probes = append(probes, fmt.Sprintf("%s (liveness probe: failureThreshold=%d, periodSeconds=%d, initialDelaySeconds=%d)", c.Name, c.LivenessProbeFailureThreshold, c.LivenessProbePeriodSeconds, c.LivenessProbeInitialDelaySeconds))
						}
					}
					explanation := "The kubelet reported an Unhealthy event for this Pod (a liveness, readiness or startup probe failed). Cause is unresolved."
					if len(probes) > 0 {
						explanation += " Configured liveness probe(s): " + strings.Join(probes, "; ") + "."
					}
					add("pod.probe-failing", "warning", explanation, "Inspect the probe's path/port/command against what the application actually serves, and whether failureThreshold/periodSeconds/initialDelaySeconds leave enough margin for slow startup or load.", e, ev.ID)
				case "FailedScheduling":
					// The scheduler's own FailedScheduling message already
					// names the exact predicate it could not satisfy;
					// EventCategory (internal/collect/kubernetes.EventCategory)
					// turns that into a stable category this analyzer can
					// switch on, so affinity/anti-affinity/taint/topology-
					// spread causes each get their own specific, actionable
					// finding. FailedScheduling is handled here, not in the
					// generic event.warning bucket below, so every such
					// event produces exactly one finding (the default case
					// below covers any category this analyzer does not yet
					// name specifically, e.g. insufficient CPU/memory).
					switch ev.Observation.EventCategory {
					case "node-affinity":
						add("pod.unschedulable", "warning", "Scheduler could not place this Pod: no node currently matches its required node affinity/selector (FailedScheduling). Cause is unresolved.", "Check this Pod's spec.affinity.nodeAffinity/nodeSelector against the labels actually present on candidate nodes.", e, ev.ID)
					case "pod-affinity":
						add("pod.unschedulable", "warning", "Scheduler could not place this Pod: no node currently satisfies its required pod affinity rules (FailedScheduling). Cause is unresolved.", "Check this Pod's spec.affinity.podAffinity against the Pods and topology key it depends on being colocated with.", e, ev.ID)
					case "pod-anti-affinity":
						add("pod.unschedulable", "warning", "Scheduler could not place this Pod: placing it on any candidate node would violate a pod anti-affinity rule (FailedScheduling). Cause is unresolved.", "Check this Pod's (or its peers') spec.affinity.podAntiAffinity against how many replicas are being spread and how many nodes/zones are actually available.", e, ev.ID)
					case "topology-spread":
						add("pod.unschedulable", "warning", "Scheduler could not place this Pod: no node satisfies its topology spread constraints (FailedScheduling). Cause is unresolved.", "Check this Pod's spec.topologySpreadConstraints (maxSkew/whenUnsatisfiable) against the number of zones/nodes actually available.", e, ev.ID)
					case "taint":
						add("pod.unschedulable", "warning", "Scheduler could not place this Pod: every candidate node carries a taint this Pod does not tolerate (FailedScheduling). Cause is unresolved.", "Check candidate nodes' taints against this Pod's spec.tolerations, and whether the taint is itself intentional (e.g. a dedicated-node or drain taint).", e, ev.ID)
					default:
						add("pod.unschedulable", "warning", "Scheduler could not place this Pod (FailedScheduling); category: "+ev.Observation.EventCategory+". Historical evidence may no longer describe current health.", "Inspect the FailedScheduling event's own message for the scheduler's exact reason (e.g. insufficient CPU/memory, volume topology) and correlate event time and target UID with current Pod status.", e, ev.ID)
					}
				default:
					// EventCategory "dns" ("no such host" in the raw message)
					// is a cross-cutting signal, not tied to one EventReason
					// the way FailedMount/Unhealthy/FailedScheduling above
					// are -- today it only ever surfaces as free text inside
					// pod.image-pull's own explanation (see that case above),
					// so any OTHER DNS failure (e.g. an application's own
					// lookup failing, reported via a generic "Failed" event)
					// produced no finding at all. FailedCreate/FailedBinding
					// are excluded here even though they fall into this
					// default case, since the generic event.warning bucket
					// below already covers them regardless of category --
					// this avoids ever double-firing on the same event.
					if ev.Observation.EventCategory == "dns" && ev.Observation.EventReason != "FailedCreate" && ev.Observation.EventReason != "FailedBinding" {
						add("pod.dns-resolution-failure", "warning", fmt.Sprintf("Kubelet reported a %s event for this Pod indicating a DNS lookup failure (no such host). Cause is unresolved.", ev.Observation.EventReason), "Verify this Pod's dnsPolicy/dnsConfig, CoreDNS's own health and reachability from this Pod's node, and that the hostname being resolved is correct.", e, ev.ID)
					}
				}
			}
			// A Pod in phase Failed (e.g. Evicted) is never cleaned up by
			// Kubernetes itself -- one lingering a long time past its own
			// creation is a real, separate signal from any analyzer above
			// that already explains WHY it failed.
			if o.Phase == "Failed" && o.CreatedAt != "" {
				if t, err := time.Parse(time.RFC3339, o.CreatedAt); err == nil && time.Since(t) > lingeringFailureThreshold {
					add("pod.failed-lingering", "warning", fmt.Sprintf("Pod has been in phase Failed since it was created at %s (over %s ago) and was never cleaned up.", o.CreatedAt, lingeringFailureThreshold), "Inspect the reason it failed (e.g. Evicted), then remove it once the underlying cause is addressed.", e)
				}
			}
		case "Deployment", "StatefulSet", "DaemonSet":
			if o.Desired > o.Available {
				msg := fmt.Sprintf("%s has %d/%d available replicas; this may be a rollout in progress.", o.Ref.Kind, o.Available, o.Desired)
				if o.ObservedGeneration < o.Generation {
					msg += " Controller has not observed the current generation."
				}
				add("workload.unavailable", "warning", msg, "Inspect owned Pods and rollout conditions; do not infer a root cause from replica counts alone.", e)
				// CoreDNS (or its GKE predecessor kube-dns) is the single
				// cluster-wide DNS resolver almost every other workload
				// depends on -- unlike an arbitrary Deployment's own
				// unavailability, this one has a blast radius spanning the
				// whole cluster, so it deserves a named, specifically-
				// addressed finding alongside the generic one above rather
				// than making a reader infer that from the Deployment's
				// name alone.
				if o.Ref.Kind == "Deployment" && (o.Ref.Name == "coredns" || o.Ref.Name == "kube-dns") {
					add("coredns.unavailable", "warning", fmt.Sprintf("CoreDNS has only %d/%d available replicas; cluster-wide DNS resolution may be degraded or unavailable for every other workload. Cause is unresolved.", o.Available, o.Desired), "Treat this as cluster-wide impact, not a single workload issue: inspect CoreDNS's own Pods/logs for crash-looping or config errors (e.g. a malformed Corefile) before investigating any Pod reporting DNS failures as a separate, unrelated problem.", e)
				}
			}
			// A different, earlier-stage signal than workload.unavailable
			// above: the controller could not even CREATE the requested
			// Pods at all (not "created but not ready yet"). DaemonSet is
			// excluded -- its "desired" (status.desiredNumberScheduled) is
			// node-topology-driven, not a simple requested count the way
			// spec.replicas is for Deployment/StatefulSet.
			if o.Ref.Kind != "DaemonSet" && o.Desired > o.CreatedReplicas {
				add("workload.replicas-not-created", "warning", fmt.Sprintf("%s requests %d replicas but only %d were created. A common cause is the namespace's ResourceQuota denying Pod creation; cause is otherwise unresolved.", o.Ref.Kind, o.Desired, o.CreatedReplicas), "Check for a FailedCreate event mentioning quota, and the namespace's ResourceQuota usage.", e)
			}
			// A DaemonSet reporting Pods scheduled onto a Node that no
			// longer matches its own current nodeSelector/affinity -- a
			// server-computed count, not inferred from replica math.
			if o.Ref.Kind == "DaemonSet" && o.Misscheduled > 0 {
				add("daemonset.misscheduled", "warning", fmt.Sprintf("DaemonSet reports %d Pod(s) running on a Node that no longer matches its current nodeSelector/affinity (status.numberMisscheduled). These Pods will be removed by the controller; cause of the mismatch (e.g. a recent spec or Node label change) is unresolved.", o.Misscheduled), "Compare this DaemonSet's spec.template.spec.nodeSelector/affinity against the Node labels of the misscheduled Pod(s).", e)
			}
			// A StatefulSet whose currentRevision/updateRevision differ
			// while fewer than the desired count are on the new revision:
			// at least one Pod is still running the previous
			// ControllerRevision. This is a different, more specific
			// signal than workload.unavailable above (which only compares
			// ready vs desired, blind to which revision a ready Pod is
			// actually running).
			if o.Ref.Kind == "StatefulSet" && o.CurrentRevision != "" && o.UpdateRevision != "" && o.CurrentRevision != o.UpdateRevision && o.UpdatedReplicas < o.Desired {
				add("statefulset.outdated-revision", "warning", fmt.Sprintf("StatefulSet has only %d/%d replicas on its current update revision; at least one Pod is still running the previous revision. This may be a rollout in progress or a stuck rollout (e.g. OrderedReady waiting on an unready predecessor).", o.UpdatedReplicas, o.Desired), "Inspect the Pod(s) still on the previous controller-revision-hash and whether the rollout is actively progressing.", e)
			}
		case "PodDisruptionBudget":
			// disruptionsAllowed==0 only means something once the
			// controller has actually observed current spec (otherwise a
			// brand-new PDB reads as 0 before its first reconcile) AND it
			// currently matches at least one Pod (expectedPods>0) --
			// otherwise 0 just means "no Pods match this selector yet",
			// not "voluntary disruption is blocked."
			if o.ObservedGeneration >= o.Generation && o.PDBExpectedPods > 0 && o.PDBDisruptionsAllowed == 0 {
				add("poddisruptionbudget.blocking-disruptions", "warning", fmt.Sprintf("PodDisruptionBudget allows 0 disruptions right now (%d/%d Pods healthy, %d expected). Any voluntary disruption (node drain, eviction) of a matching Pod will be rejected until this recovers.", o.PDBCurrentHealthy, o.PDBDesiredHealthy, o.PDBExpectedPods), "Inspect why fewer Pods are healthy than desired before attempting a drain/rollout that touches a matching Pod; do not bypass the PDB without authorization.", e)
			}
		case "PersistentVolumeClaim":
			if o.Phase == "Pending" {
				add("storage.pvc-pending", "warning", "PVC is Pending; binding/provisioning cause is unresolved.", "Inspect storage class, provisioner events and consumer scheduling.", e)
			}
			// ProvisioningFailed is the external-provisioner sidecar's own
			// event, reported against the PVC it is trying to satisfy --
			// a more specific, actionable signal than the generic
			// storage.pvc-pending above (dynamic provisioning was actually
			// attempted and rejected, not merely unbound).
			for _, ev := range events[o.Ref.Key()] {
				if ev.Observation.EventReason == "ProvisioningFailed" {
					add("storage.provisioning-failed", "warning", "Dynamic provisioning for this PersistentVolumeClaim was attempted and failed (ProvisioningFailed). Cause is unresolved.", "Inspect the CSI external-provisioner Pod's own logs and this PVC's StorageClass parameters, reclaimPolicy and any provisioner-side quota.", e, ev.ID)
				}
			}
			// A different, earlier/more-specific signal than
			// storage.pvc-pending's own "cause is unresolved": the
			// referenced StorageClass itself was never observed at all,
			// a common real typo/renamed-class cause -- only asserted
			// once StorageClass coverage is actually complete, same
			// "absence means something only once the list itself is
			// trustworthy" rule Ingress's own missing-backend-service
			// check already follows.
			if o.StorageClassName != "" && collector.Complete(b, "storageclasses") {
				exists := false
				for _, sv := range b.Evidence {
					if sv.Observation.Ref.Kind == "StorageClass" && sv.Observation.Ref.Name == o.StorageClassName {
						exists = true
						break
					}
				}
				if !exists {
					add("storage.missing-storageclass", "warning", fmt.Sprintf("PersistentVolumeClaim references StorageClass %q, which was not observed in this cluster.", o.StorageClassName), "Verify the StorageClass name and that it has not been deleted or renamed.", e)
				}
			}
		case "PersistentVolume":
			if o.Phase == "Failed" {
				add("pv.failed", "critical", "PersistentVolume is in phase Failed; the volume's own backing storage reported an error (e.g. a failed recycle/delete operation). Cause is unresolved.", "Inspect this PersistentVolume's own status.message/reason and its underlying storage backend/CSI driver.", e)
			}
		case "Job":
			for _, c := range o.Conditions {
				if c.Type == "Failed" && c.Status == "True" {
					add("job.failed", "warning", fmt.Sprintf("Job reached a Failed condition (%s); backoffLimit or activeDeadlineSeconds was exceeded. Cause is unresolved.", c.Reason), "Inspect Pod template, container logs and backoffLimit/activeDeadlineSeconds configuration.", e)
					// failedJobsHistoryLimit does not expire old failure
					// history on its own -- a Job that failed a long time
					// ago and was never cleaned up can linger silently
					// indefinitely. A distinct, additional finding once the
					// failure itself is stale, not a replacement for
					// job.failed above.
					if t, err := time.Parse(time.RFC3339, c.LastTransitionTime); err == nil && time.Since(t) > lingeringFailureThreshold {
						add("job.failed-lingering", "warning", fmt.Sprintf("Job has been in a Failed condition since %s (over %s ago) and was never cleaned up.", c.LastTransitionTime, lingeringFailureThreshold), "Investigate the cause, then remove the Job once resolved; failedJobsHistoryLimit does not expire old failures on its own.", e)
					}
				}
			}
		case "HorizontalPodAutoscaler":
			state := hpaStateContext(o)
			for _, c := range o.Conditions {
				if c.Type == "ScalingActive" && c.Status == "False" {
					add("hpa.scaling-inactive", "warning", fmt.Sprintf("HorizontalPodAutoscaler is not actively scaling (%s); it is not currently adjusting replicas.%s Cause is unresolved.", c.Reason, state), "Verify the target's resource requests and that a metrics source (e.g. metrics-server) is installed and reachable.", e)
				}
				// A different, EARLIER-stage signal than ScalingActive
				// above: the controller cannot even attempt to compute
				// a desired replica count at all (a missing/invalid
				// scale subresource on the target, most commonly) --
				// distinct from ScalingActive=False, which means the
				// controller CAN compute one but metrics are
				// unavailable/stale.
				if c.Type == "AbleToScale" && c.Status == "False" {
					add("hpa.unable-to-scale", "warning", fmt.Sprintf("HorizontalPodAutoscaler cannot scale its target at all (%s); this is earlier-stage than a metrics problem.%s Cause is unresolved.", c.Reason, state), "Verify the scaleTargetRef exists, has a scale subresource, and this HPA's own ServiceAccount can read/patch it.", e)
				}
				// ScalingLimited=True is not a failure: the HPA IS
				// actively scaling, but its own computed desired
				// replica count was clamped by minReplicas/maxReplicas
				// -- real, actionable (the configured bounds may be too
				// narrow for actual demand), but never conflated with
				// hpa.scaling-inactive/unable-to-scale above, which both
				// mean scaling is not happening at all.
				if c.Type == "ScalingLimited" && c.Status == "True" {
					add("hpa.scaling-limited", "warning", fmt.Sprintf("HorizontalPodAutoscaler's desired replica count is being clamped by its own minReplicas/maxReplicas bounds (%s).%s It would scale further if allowed to.", c.Reason, state), "Review whether this HPA's own minReplicas/maxReplicas still match real demand.", e)
				}
			}
			// A sharper, metric-level version of hpa.scaling-limited above:
			// that finding fires on the Conditions alone and says only
			// "clamped by bounds". Here the HPA's OWN reported current vs.
			// target utilization proves the clamp is actually biting --
			// replicas are pinned at maxReplicas AND the metric this HPA
			// scales on is still above its target, i.e. real unmet demand,
			// not just a ceiling that happens to match current load.
			if o.HPABoundsObserved && o.HPAObservedReplicas && o.HPACurrentReplicas == o.HPAMaxReplicas {
				for _, hrm := range o.HPAResourceMetrics {
					if hrm.CurrentAverageUtilization == nil || hrm.TargetAverageUtilization == nil {
						continue
					}
					if *hrm.CurrentAverageUtilization > *hrm.TargetAverageUtilization {
						add("hpa.at-ceiling-above-target", "warning", fmt.Sprintf("HorizontalPodAutoscaler is pinned at its maxReplicas ceiling (%d) while %s utilization (%d%%) is still above its target (%d%%).%s Demand exceeds what this ceiling allows.", o.HPAMaxReplicas, hrm.Resource, *hrm.CurrentAverageUtilization, *hrm.TargetAverageUtilization, state), "Raise maxReplicas, reduce per-pod resource demand, or lower the target utilization -- the workload needs more capacity than this HPA is allowed to provide.", e)
					}
				}
			}
		case "VerticalPodAutoscaler":
			for _, c := range o.Conditions {
				if c.Type == "RecommendationProvided" && c.Status == "False" {
					add("vpa.recommendation-unavailable", "warning", fmt.Sprintf("VerticalPodAutoscaler has no sizing recommendation yet (%s); CPU/memory requests cannot be right-sized from it until this clears.", c.Reason), "Verify the VPA's own targetRef matches running pods and that the VPA recommender component is healthy.", e)
				}
				if c.Type == "LowConfidence" && c.Status == "True" {
					add("vpa.low-confidence", "warning", fmt.Sprintf("VerticalPodAutoscaler's recommendation is low-confidence (%s), typically from too little history; treat its sizing numbers cautiously.", c.Reason), "Allow more observation time, or check for frequent pod restarts/recreations that keep resetting its usage history.", e)
				}
				if c.Type == "NoPodsMatched" && c.Status == "True" {
					add("vpa.no-pods-matched", "warning", fmt.Sprintf("VerticalPodAutoscaler's targetRef selector matches no running pods (%s); it cannot observe usage or recommend sizing.", c.Reason), "Verify the VPA's targetRef points at a real, currently-running workload in this namespace.", e)
				}
				if c.Type == "FetchingHistory" && c.Status == "True" {
					add("vpa.fetching-history", "info", fmt.Sprintf("VerticalPodAutoscaler is still fetching historical usage data (%s); recommendations are not yet stable.", c.Reason), "No action needed yet; re-check once this condition clears.", e)
				}
				if c.Type == "ConfigDeprecated" && c.Status == "True" {
					add("vpa.config-deprecated", "warning", fmt.Sprintf("VerticalPodAutoscaler's own configuration uses a deprecated field or value (%s).", c.Reason), "Update this VerticalPodAutoscaler's spec to the currently supported configuration shape.", e)
				}
				if c.Type == "ConfigUnsupported" && c.Status == "True" {
					add("vpa.config-unsupported", "warning", fmt.Sprintf("VerticalPodAutoscaler's own configuration is unsupported (%s); it cannot act on it as configured.", c.Reason), "Review this VerticalPodAutoscaler's spec against the installed VPA component's supported configuration.", e)
				}
			}
		case "Kustomization":
			// Flux's own Ready condition on a Kustomization directly
			// confirms (or refutes) real, current reconciliation --
			// unlike GitOpsManagedFromHashedLabels, which only ever
			// detects a well-known ownership label KEY's presence and
			// is silent on whether the owning controller is actually
			// still reconciling. Flux's own Reason vocabulary for a
			// failed reconciliation (BuildFailed, ReconciliationFailed,
			// HealthCheckFailed, ArtifactFailed, DependencyNotReady,
			// ...) is large and version-dependent, so it is surfaced
			// verbatim rather than enumerated here -- same reasoning as
			// hpa.scaling-inactive/hpa.unable-to-scale above, which
			// embed c.Reason directly instead of branching on it.
			for _, c := range o.Conditions {
				if c.Type == "Ready" && c.Status == "False" {
					add("gitops.kustomization-not-ready", "warning", fmt.Sprintf("Flux Kustomization is not Ready (%s); its managed resources may be out of sync with source control.", c.Reason), "Inspect this Kustomization's own events and its sourceRef's last fetch status.", e)
				}
			}
		case "HelmRelease":
			// Same reasoning as the Kustomization case above, for Flux's
			// other primary GitOps controller Kind.
			for _, c := range o.Conditions {
				if c.Type == "Ready" && c.Status == "False" {
					add("gitops.helmrelease-not-ready", "warning", fmt.Sprintf("Flux HelmRelease is not Ready (%s); its release may be out of sync with source control.", c.Reason), "Inspect this HelmRelease's own events and its chart source's last fetch status.", e)
				}
			}
		case "CronJob":
			// lastScheduleTime/lastSuccessfulTime are both real, documented
			// CronJobStatus fields: the former is set the moment the
			// controller creates a Job from the schedule, the latter only
			// once one of those Jobs actually completes successfully --
			// necessarily LATER than its own lastScheduleTime, never equal
			// to it (creation always precedes completion). So on an
			// ordinary success, lastSuccessfulTime ends up AFTER
			// lastScheduleTime, not equal to it -- confirmed live against
			// kind-k8g-lab, where an exact-equality check this analyzer
			// initially used produced a false positive on every successful
			// run. The correct signal is instead: has lastSuccessfulTime
			// caught up to (or passed) the CURRENT lastScheduleTime yet? If
			// not -- either still empty, or still referring to an older,
			// now-superseded run -- the most recent scheduled run has not
			// (yet) recorded success, which may simply mean it's still in
			// progress, so this is explicitly NOT "the run failed," only
			// "unresolved." No cron expression parsing is done here; this
			// never claims a run was missed on schedule, only that the
			// last one the controller did create has not succeeded yet.
			if !o.Suspend && o.Schedule != "" && o.LastScheduleTime != "" {
				scheduled, schedErr := time.Parse(time.RFC3339, o.LastScheduleTime)
				succeeded, succErr := time.Parse(time.RFC3339, o.LastSuccessfulTime)
				// A minimum elapsed-time gate (not just "hasn't succeeded
				// yet") avoids flagging a run that is simply still
				// legitimately in progress -- most scheduled Jobs complete
				// within minutes, so requiring at least this long since
				// the schedule fired before considering it unresolved
				// suppresses the still-running case almost entirely,
				// rather than only hedging around it in the wording.
				if schedErr == nil && (succErr != nil || !succeeded.After(scheduled)) && time.Since(scheduled) > cronJobStaleGracePeriod {
					add("cronjob.last-run-not-successful", "warning", fmt.Sprintf("CronJob's most recent scheduled run (lastScheduleTime=%s, over %s ago) has not recorded a success (lastSuccessfulTime=%q). Cause is unresolved.", o.LastScheduleTime, cronJobStaleGracePeriod, o.LastSuccessfulTime), "Inspect the most recent Job owned by this CronJob and its Pod logs.", e)
				}
			}
		case "Node":
			// MemoryPressure/DiskPressure/PIDPressure are real, documented
			// NodeCondition types the kubelet itself maintains -- unlike
			// most Conditions elsewhere in this project, True here means a
			// PROBLEM (inverted from the usual Ready-style "True is good"
			// convention), so each needs its own check rather than reusing
			// a generic "Status==True is bad" rule. Already collected for
			// free by Normalize's generic Conditions extraction; no
			// Node-specific normalize.go case was needed for Conditions.
			//
			// deliberatelyDrained covers a Node that is intentionally
			// cordoned (spec.unschedulable) or carrying a well-known
			// shutdown/maintenance taint -- an expected state during
			// rolling maintenance or scale-down, not an incident. Only
			// node.not-ready is gated on this: MemoryPressure/DiskPressure/
			// PIDPressure remain real problems worth surfacing even on an
			// intentionally-drained node (existing Pods still running
			// there are still affected).
			deliberatelyDrained := o.NodeUnschedulable
			for _, taint := range o.NodeTaints {
				if taint == "node.kubernetes.io/unschedulable" || taint == "node.cloudprovider.kubernetes.io/shutdown" || taint == "node.kubernetes.io/out-of-service" {
					deliberatelyDrained = true
				}
			}
			for _, c := range o.Conditions {
				switch {
				case c.Type == "MemoryPressure" && c.Status == "True":
					add("node.memory-pressure", "warning", fmt.Sprintf("Node is under memory pressure (%s). Scheduling new Pods here may be refused or existing Pods evicted. Cause is unresolved.", c.Reason), "Inspect node-level memory usage and consider cordoning before further scheduling.", e)
				case c.Type == "DiskPressure" && c.Status == "True":
					add("node.disk-pressure", "warning", fmt.Sprintf("Node is under disk pressure (%s). Image pulls or new Pods may be refused. Cause is unresolved.", c.Reason), "Inspect node-level disk usage and image/container garbage collection.", e)
				case c.Type == "PIDPressure" && c.Status == "True":
					add("node.pid-pressure", "warning", fmt.Sprintf("Node is under PID pressure (%s); it may be unable to start new processes. Cause is unresolved.", c.Reason), "Inspect node-level process count and any runaway workload consuming PIDs.", e)
				case c.Type == "Ready" && c.Status != "True" && !deliberatelyDrained:
					add("node.not-ready", "critical", fmt.Sprintf("Node is not Ready (%s). Pods scheduled here may be evicted or unreachable. Cause is unresolved.", c.Reason), "Inspect kubelet health, node conditions and recent node-level events.", e)
				}
			}
		case "ResourceQuota":
			// status.hard/status.used are both real, API-server-maintained
			// quota accounting -- no metrics server or cAdvisor needed,
			// unlike CPU throttling (not attempted: actual throttling
			// events aren't visible from API objects alone).
			// Quantities are compared via resource.Quantity's own exact
			// arithmetic (AsApproximateFloat64 avoided -- a Quantity's
			// textual forms like "100m" vs "0.1" must compare correctly).
			keys := make([]string, 0, len(o.QuotaHard))
			for k := range o.QuotaHard {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				hardStr, usedStr := o.QuotaHard[key], o.QuotaUsed[key]
				hard, err := apiresource.ParseQuantity(hardStr)
				if err != nil || hard.IsZero() {
					continue
				}
				used, err := apiresource.ParseQuantity(usedStr)
				if err != nil {
					continue
				}
				// Scaled-integer comparison (milli-units) rather than
				// floating point, so "100m" vs "0.1"-style textual
				// differences never cause a spurious mismatch.
				usedMilli, hardMilli := used.MilliValue(), hard.MilliValue()
				switch {
				case usedMilli >= hardMilli:
					add("quota.exceeded", "critical", fmt.Sprintf("ResourceQuota %q is at or over its hard limit (used %s / hard %s). New objects requiring this resource will be rejected.", key, used.String(), hard.String()), "Review workloads in this namespace consuming the quota or raise the ResourceQuota if justified.", e)
				case usedMilli*10 >= hardMilli*9:
					add("quota.near-limit", "warning", fmt.Sprintf("ResourceQuota %q is near its hard limit (used %s / hard %s, >=90%%).", key, used.String(), hard.String()), "Review workloads in this namespace consuming the quota before it is exhausted.", e)
				}
			}
		case "Certificate":
			// status.notAfter is maintained by cert-manager itself --
			// no Secret access needed, unlike parsing tls.crt directly.
			// Readiness (cert-manager's "Ready" condition) is intentionally
			// not alerted on here: a Certificate can be transiently
			// not-Ready during an ordinary renewal without being a
			// problem, whereas an actual expiry date is unambiguous.
			if o.CertNotAfter != "" {
				notAfter, err := time.Parse(time.RFC3339, o.CertNotAfter)
				if err == nil {
					switch until := time.Until(notAfter); {
					case until <= 0:
						add("cert.expired", "critical", fmt.Sprintf("Certificate expired at %s. Connections depending on it may now fail TLS verification.", o.CertNotAfter), "Inspect cert-manager's Issuer/ClusterIssuer and recent renewal attempts.", e)
					case until <= 30*24*time.Hour:
						add("cert.expiring-soon", "warning", fmt.Sprintf("Certificate expires at %s (within 30 days).", o.CertNotAfter), "Verify cert-manager's automatic renewal is functioning before expiry.", e)
					}
				}
			}
		case "DataplaneInsight":
			// status.mTLS.certificateExpirationTime is maintained by
			// Kuma's own control plane -- same cert-expiry reasoning and
			// thresholds as cert-manager's "Certificate" case above.
			if o.KumaMTLSCertExpiration != "" {
				notAfter, err := time.Parse(time.RFC3339, o.KumaMTLSCertExpiration)
				if err == nil {
					switch until := time.Until(notAfter); {
					case until <= 0:
						add("kuma.mtls-cert-expired", "critical", fmt.Sprintf("Kuma dataplane mTLS certificate expired at %s. mTLS connections depending on it may now fail verification.", o.KumaMTLSCertExpiration), "Inspect the Kuma control plane's CA backend and this dataplane's certificate rotation.", e)
					case until <= 30*24*time.Hour:
						add("kuma.mtls-cert-expiring-soon", "warning", fmt.Sprintf("Kuma dataplane mTLS certificate expires at %s (within 30 days).", o.KumaMTLSCertExpiration), "Verify the Kuma control plane's automatic certificate rotation is functioning before expiry.", e)
					}
				}
			}
			// A non-empty disconnectTime on the most recent subscription
			// means this sidecar has dropped its xDS connection to the
			// control plane -- it keeps serving its last-received Envoy
			// config rather than failing closed, a silent traffic-black-
			// hole / stale-config risk distinct from the Pod/container
			// itself being unhealthy.
			if o.KumaDataplaneDisconnectedAt != "" {
				add("kuma.dataplane-disconnected", "warning", fmt.Sprintf("Kuma dataplane disconnected from the control plane at %s. It continues serving its last-received Envoy configuration, which may now be stale.", o.KumaDataplaneDisconnectedAt), "Check the Kuma control plane's reachability from this node and this dataplane proxy's (kuma-dp/envoy) logs for the disconnect reason.", e)
			}
		case "PolicyReport":
			// Each result is about a DIFFERENT resource than this
			// Observation's own Ref (the PolicyReport object itself) --
			// Resource/EvidenceRefs/correlation queries below are all
			// scoped to that target, never to the PolicyReport. Only the
			// policy's own structured name/rule/result/category/severity
			// feed the Explanation; a PolicyReport result's free-form
			// "message" was never collected in the first place (see
			// Normalize's "PolicyReport" case).
			for _, pr := range o.PolicyResults {
				explanation := fmt.Sprintf("Kyverno policy %q", pr.Policy)
				if pr.Rule != "" {
					explanation += fmt.Sprintf(" (rule %q)", pr.Rule)
				}
				explanation += fmt.Sprintf(" reported result %q against this resource.", pr.Result)
				if pr.Category != "" {
					explanation += fmt.Sprintf(" Category: %s.", pr.Category)
				}
				if pr.Severity != "" {
					explanation += fmt.Sprintf(" Severity (as reported by the policy engine): %s.", pr.Severity)
				}
				severity := "warning"
				if pr.Result == "error" || pr.Severity == "critical" {
					severity = "critical"
				}
				id := domain.Hash([]string{"policy.violation", pr.Resource.Key(), explanation})
				r.Findings = append(r.Findings, domain.Finding{
					ID: id, Analyzer: "policy.violation", AnalyzerVersion: "1", Severity: severity,
					Resource: pr.Resource, EvidenceRefs: []string{e.ID}, Confidence: "high",
					Explanation: explanation, NextSteps: []string{"Review the policy's own rule definition and this resource's current manifest before remediating; a PolicyReport result is not independently causal proof of an incident."},
					Completeness: r.Status, CorrelationQueries: correlationQueriesFor(pr.Resource),
				})
			}
		case "VulnerabilityReport":
			if vs := o.VulnerabilitySummary; vs != nil && (vs.CriticalCount > 0 || vs.HighCount > 0) {
				severity := "warning"
				if vs.CriticalCount > 0 {
					severity = "critical"
				}
				container := vs.Container
				if container == "" {
					container = "its container"
				}
				explanation := fmt.Sprintf("Trivy Operator reports %d critical and %d high severity vulnerabilities for %s's image (%s), per a VulnerabilityReport scan.", vs.CriticalCount, vs.HighCount, vs.Resource.Name, container)
				id := domain.Hash([]string{"image.vulnerable", vs.Resource.Key(), explanation})
				r.Findings = append(r.Findings, domain.Finding{
					ID: id, Analyzer: "image.vulnerable", AnalyzerVersion: "1", Severity: severity,
					Resource: vs.Resource, EvidenceRefs: []string{e.ID}, Confidence: "high",
					Explanation: explanation, NextSteps: []string{"Review the full VulnerabilityReport (CVE list, fixed versions) before acting; a vulnerability count alone is not proof of active exploitation, and this project never collects the per-CVE free-text detail."},
					Completeness: r.Status, CorrelationQueries: correlationQueriesFor(vs.Resource),
				})
			}
		case "GatewayClass":
			for _, c := range o.Conditions {
				if c.Type == "Accepted" && c.Status == "False" {
					add("gatewayclass.not-accepted", "warning", fmt.Sprintf("GatewayClass is not Accepted (%s); no Gateway using it can be programmed by its controller. Cause is unresolved.", c.Reason), "Verify the GatewayClass's own controllerName and that its controller is installed and watching it.", e)
				}
			}
		case "Gateway":
			for _, c := range o.Conditions {
				if c.Type == "Programmed" && c.Status == "False" {
					add("gateway.not-programmed", "warning", fmt.Sprintf("Gateway is not Programmed (%s); its listeners are not currently being served by any controller. Cause is unresolved.", c.Reason), "Verify its GatewayClass is Accepted and inspect this Gateway's own per-listener conditions.", e)
				}
				if c.Type == "Accepted" && c.Status == "False" {
					add("gateway.not-accepted", "warning", fmt.Sprintf("Gateway is not Accepted (%s). Cause is unresolved.", c.Reason), "Inspect this Gateway's own spec (listeners, GatewayClass reference) for the rejection reason.", e)
				}
			}
		case "HTTPRoute":
			for _, c := range o.Conditions {
				if c.Type == "Accepted" && c.Status == "False" {
					add("httproute.not-accepted", "warning", fmt.Sprintf("HTTPRoute is not Accepted by a parent Gateway (%s). Cause is unresolved.", c.Reason), "Inspect this HTTPRoute's own parentRefs and hostnames against its parent Gateway's listeners.", e)
				}
				if c.Type == "ResolvedRefs" && c.Status == "False" {
					add("httproute.unresolved-refs", "warning", fmt.Sprintf("HTTPRoute has unresolved backend references (%s); at least one rule's backendRefs could not be resolved. Cause is unresolved.", c.Reason), "Verify every backendRefs Service/port referenced by this HTTPRoute exists in this namespace.", e)
				}
			}
		case "GRPCRoute":
			for _, c := range o.Conditions {
				if c.Type == "Accepted" && c.Status == "False" {
					add("grpcroute.not-accepted", "warning", fmt.Sprintf("GRPCRoute is not Accepted by a parent Gateway (%s). Cause is unresolved.", c.Reason), "Inspect this GRPCRoute's own parentRefs and hostnames against its parent Gateway's listeners.", e)
				}
				if c.Type == "ResolvedRefs" && c.Status == "False" {
					add("grpcroute.unresolved-refs", "warning", fmt.Sprintf("GRPCRoute has unresolved backend references (%s); at least one rule's backendRefs could not be resolved. Cause is unresolved.", c.Reason), "Verify every backendRefs Service/port referenced by this GRPCRoute exists in this namespace.", e)
				}
			}
		case "Ingress":
			if len(o.IngressAddresses) == 0 {
				add("ingress.no-address", "warning", "Ingress has no load balancer address assigned in status.loadBalancer.ingress. It is not currently reachable through any ingress controller address. Cause is unresolved (controller absent, still provisioning, or a different exposure mechanism).", "Verify an ingress controller is installed and watching this IngressClass.", e)
			}
			if collector.Complete(b, "services") {
				for _, name := range o.IngressBackendServices {
					exists := false
					for _, sv := range b.Evidence {
						if sv.Observation.Ref.Kind == "Service" && sv.Observation.Ref.Namespace == o.Ref.Namespace && sv.Observation.Ref.Name == name {
							exists = true
							break
						}
					}
					if !exists {
						add("ingress.missing-backend-service", "warning", fmt.Sprintf("Ingress references backend Service %q, which was not observed in this namespace.", name), "Verify the Service name/namespace and that it has not been deleted or renamed.", e)
					}
				}
			}
		case "Service":
			if o.ServiceType == "ExternalName" || len(o.Selector) == 0 {
				continue
			}
			count := 0
			refs := []string{}
			for _, ep := range b.Evidence {
				p := ep.Observation
				if p.Ref.Kind == "EndpointSlice" && p.Ref.Namespace == o.Ref.Namespace && p.ServiceName == o.Ref.Name {
					count += p.ReadyEndpoints
					refs = append(refs, ep.ID)
				}
			}
			if count == 0 && collector.Complete(b, "endpointslices") {
				msg := "Service has no ready endpoints in the collected EndpointSlices."
				if collector.Complete(b, "pods") {
					matches := 0
					for _, p := range b.Evidence {
						if p.Observation.Ref.Kind == "Pod" && p.Observation.Ref.Namespace == o.Ref.Namespace && graph.Matches(o.Selector, p.Observation.Labels) {
							matches++
							refs = append(refs, p.ID)
						}
					}
					if matches == 0 {
						msg += " No observed Pod matches its selector."
					} else {
						msg += " Matching Pods exist; inspect readiness and endpoint reconciliation."
					}
				}
				add("service.no-endpoints", "warning", msg, "Verify selectors and readiness; missing endpoints alone do not prove a network failure.", e, refs...)
			}
		case "ConfigMap":
			// Only ever populated for the one specifically-named
			// "coredns" ConfigMap (see Normalize's own "ConfigMap" case
			// and domain.Observation.CoreDNSForwardTargets's doc
			// comment). A narrow, deterministic self-forwarding check,
			// not a simulation of CoreDNS's own runtime loop plugin
			// (which does live, dynamic probing this static analysis
			// cannot reach): flags a forward target that is loopback, or
			// that resolves back to the kube-dns/coredns Service's own
			// ClusterIP or cluster-DNS name in this same namespace.
			if o.Ref.Name != "coredns" {
				continue
			}
			var reasons []string
			var refs []string
			for _, target := range o.CoreDNSForwardTargets {
				host := coreDNSForwardTargetHost(target)
				if host == "127.0.0.1" || host == "::1" || host == "localhost" {
					reasons = append(reasons, fmt.Sprintf("forward target %q is a loopback address -- CoreDNS would be forwarding queries back to itself", target))
					continue
				}
				for _, p := range b.Evidence {
					svc := p.Observation
					if svc.Ref.Kind != "Service" || svc.Ref.Namespace != o.Ref.Namespace {
						continue
					}
					if svc.Ref.Name != "kube-dns" && svc.Ref.Name != "coredns" {
						continue
					}
					selfDNSName := strings.ToLower(svc.Ref.Name + "." + svc.Ref.Namespace + ".svc.cluster.local")
					selfClusterIP := strings.ToLower(svc.ServiceClusterIP)
					if host == selfDNSName || (selfClusterIP != "" && selfClusterIP != "none" && host == selfClusterIP) {
						reasons = append(reasons, fmt.Sprintf("forward target %q resolves back to this same namespace's own %s Service", target, svc.Ref.Name))
						refs = append(refs, p.ID)
					}
				}
			}
			if len(reasons) > 0 {
				add("coredns.corefile-forward-loop", "critical", fmt.Sprintf("CoreDNS's own Corefile forwards queries back to itself: %s. This causes a cluster-wide DNS resolution loop.", strings.Join(reasons, "; ")), "Point the forward directive's upstream(s) at the node's real upstream resolver (commonly /etc/resolv.conf) or an external DNS server, never back at this cluster's own kube-dns/coredns Service or loopback.", e, refs...)
			}
		case "NetworkPolicy":
			// A non-empty spec.podSelector (a specific label subset, as
			// distinct from "{}" which deliberately selects every Pod in
			// the namespace and is never flagged here) that currently
			// matches zero observed Pods: this security control has no
			// effect right now, a purely structural fact independent of
			// any one Pod's traffic actually being blocked or allowed
			// (NetworkPolicies are additive; this project never claims to
			// evaluate the combined effect of multiple policies).
			if len(o.Selector) > 0 && collector.Complete(b, "pods") {
				matches := 0
				refs := []string{}
				for _, p := range b.Evidence {
					if p.Observation.Ref.Kind == "Pod" && p.Observation.Ref.Namespace == o.Ref.Namespace && graph.Matches(o.Selector, p.Observation.Labels) {
						matches++
						refs = append(refs, p.ID)
					}
				}
				if matches == 0 {
					add("networkpolicy.selects-no-pods", "info", "NetworkPolicy's spec.podSelector currently matches zero observed Pods in this namespace; it has no effect right now. This does not establish whether any other NetworkPolicy already permits or denies the intended traffic.", "Verify this NetworkPolicy's podSelector still matches the labels of the Pod(s) it was meant to protect.", e, refs...)
				} else if hasPolicyType(o.NetPolPolicyTypes, "Egress") {
					// Only asserted once this policy actually selects real
					// Pods (matches>0 above) and is genuinely restricting
					// egress (Egress declared in policyTypes) -- see
					// domain.Observation.NetPolEgressMayAllowDNS for why
					// this check is conservative: it only fires when DNS
					// is unambiguously unreachable, never on a rule this
					// project cannot fully evaluate (e.g. one restricted
					// to a specific destination it did not enumerate).
					if o.NetPolEgressRuleCount == 0 {
						add("networkpolicy.blocks-dns-egress", "warning", fmt.Sprintf("NetworkPolicy declares Egress with no egress rules at all, denying ALL outbound traffic (including DNS) from the %d Pod(s) it selects.", matches), "Add an egress rule allowing UDP/TCP port 53 to kube-dns/CoreDNS if these Pods need to resolve any name, plus whatever other egress they actually need.", e, refs...)
					} else if !o.NetPolEgressMayAllowDNS {
						add("networkpolicy.blocks-dns-egress", "warning", fmt.Sprintf("NetworkPolicy declares Egress rules that enumerate specific ports, none of them 53 (DNS), for the %d Pod(s) it selects. These Pods cannot resolve any name.", matches), "Add an egress rule allowing UDP/TCP port 53 to kube-dns/CoreDNS alongside the existing rules.", e, refs...)
					}
				}
			}
		case "RoleBinding":
			// A purely structural fact, independent of any subject's actual
			// effective permissions: this RoleBinding's own roleRef no
			// longer resolves to a real Role/ClusterRole, so it currently
			// grants nothing to any of its subjects. ClusterRole existence
			// is only checked when ClusterRole collection is itself
			// complete (rbacInsight.enabled) -- never treated as "unknown
			// therefore dangling".
			if o.RoleRefKind == "Role" && collector.Complete(b, "roles") {
				found := false
				for _, p := range b.Evidence {
					if p.Observation.Ref.Kind == "Role" && p.Observation.Ref.Namespace == o.Ref.Namespace && p.Observation.Ref.Name == o.RoleRefName {
						found = true
						break
					}
				}
				if !found {
					add("rolebinding.dangling-role-ref", "warning", fmt.Sprintf("RoleBinding references Role %q, which does not exist in this namespace. This binding currently grants nothing to any of its subjects.", o.RoleRefName), "Verify the referenced Role was not renamed or deleted; recreate it or repoint this RoleBinding's roleRef.", e)
				}
			} else if o.RoleRefKind == "ClusterRole" && collector.Complete(b, "clusterroles") {
				found := false
				for _, p := range b.Evidence {
					if p.Observation.Ref.Kind == "ClusterRole" && p.Observation.Ref.Name == o.RoleRefName {
						found = true
						break
					}
				}
				if !found {
					add("rolebinding.dangling-clusterrole-ref", "warning", fmt.Sprintf("RoleBinding references ClusterRole %q, which does not exist. This binding currently grants nothing to any of its subjects.", o.RoleRefName), "Verify the referenced ClusterRole was not renamed or deleted; recreate it or repoint this RoleBinding's roleRef.", e)
				}
			}
		case "ClusterRoleBinding":
			// ClusterRoleBinding's own roleRef.kind is always ClusterRole
			// (the Kubernetes API rejects any other value at admission),
			// same structural reasoning as RoleBinding above.
			if collector.Complete(b, "clusterroles") {
				found := false
				for _, p := range b.Evidence {
					if p.Observation.Ref.Kind == "ClusterRole" && p.Observation.Ref.Name == o.RoleRefName {
						found = true
						break
					}
				}
				if !found {
					add("clusterrolebinding.dangling-role-ref", "warning", fmt.Sprintf("ClusterRoleBinding references ClusterRole %q, which does not exist. This binding currently grants nothing to any of its subjects.", o.RoleRefName), "Verify the referenced ClusterRole was not renamed or deleted; recreate it or repoint this ClusterRoleBinding's roleRef.", e)
				}
			}
		case "Event":
			switch o.EventReason {
			// FailedMount, FailedAttachVolume, Unhealthy, FailedScheduling
			// and ProvisioningFailed get their own specific, resource-
			// correlated findings above (volume.failed-mount/
			// volume.failed-attach/pod.probe-failing/pod.unschedulable on
			// the Pod, storage.provisioning-failed on the PVC); this
			// generic bucket is for reasons that do not yet have one.
			case "FailedCreate", "FailedBinding":
				add("event.warning", "warning", "Observed "+o.EventReason+" event; category: "+o.EventCategory+". Historical evidence may no longer describe current health.", "Correlate event time and target UID with current workload status.", e)
			}
		}
		// Gatekeeper's own Constraint Kind names are dynamic (one per
		// installed ConstraintTemplate), so this cannot be a case in the
		// switch above (which matches a single, statically-known
		// r.Kind) -- o.GatekeeperViolations is instead populated for
		// ANY Kind under the constraints.gatekeeper.sh group (see
		// Normalize's own group-matched case), and checked directly
		// here. Same "each entry is about a DIFFERENT resource than
		// this Observation's own Ref" pattern as PolicyReport above:
		// Resource/EvidenceRefs/correlation queries are all scoped to
		// the violation's own target, never to the Constraint object.
		// enforcementAction is surfaced in the Explanation so a reader
		// can tell a "dryrun"/"warn" constraint (not yet blocking
		// anything) apart from "deny"; a violation's own free-form
		// "message" was never collected in the first place (see
		// GatekeeperViolation's own doc comment).
		for _, gv := range o.GatekeeperViolations {
			explanation := fmt.Sprintf("Gatekeeper constraint %q (%s) reports a violation against this resource.", gv.ConstraintName, gv.ConstraintKind)
			severity := "warning"
			switch gv.EnforcementAction {
			case "deny":
				severity = "critical"
			case "", "dryrun", "warn":
				explanation += fmt.Sprintf(" Enforcement action: %q (not actively blocking admission).", gv.EnforcementAction)
			}
			id := domain.Hash([]string{"gatekeeper.violation", gv.Resource.Key(), explanation})
			r.Findings = append(r.Findings, domain.Finding{
				ID: id, Analyzer: "gatekeeper.violation", AnalyzerVersion: "1", Severity: severity,
				Resource: gv.Resource, EvidenceRefs: []string{e.ID}, Confidence: "high",
				Explanation: explanation, NextSteps: []string{"Review the constraint's own rego/parameters and this resource's current manifest before remediating; a Gatekeeper violation is not independently causal proof of an incident."},
				Completeness: r.Status, CorrelationQueries: correlationQueriesFor(gv.Resource),
			})
		}
	}
	correlateReplicasNotCreatedWithQuota(r.Findings)
	// Severity first, then ID as the stable tie-break within the same
	// severity (unchanged from before this ranking existed) -- an
	// advisory "info" finding (e.g. pod.missing-resource-requests) must
	// never win Findings[0] over an actual "warning"/"critical" symptom
	// on the same resource just because its hash happens to sort lower;
	// callers (internal/planner, internal/localapi's scope()) treat
	// Findings[0] as THE primary finding to investigate for a
	// single-resource target.
	severityRank := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.Slice(r.Findings, func(i, j int) bool {
		si, sj := severityRank[r.Findings[i].Severity], severityRank[r.Findings[j].Severity]
		if si != sj {
			return si < sj
		}
		return r.Findings[i].ID < r.Findings[j].ID
	})
	return r
}

// correlationQueriesFor builds ready-to-run PromQL/LogQL queries scoped to
// one resource -- bridging a Finding to "k8g query prometheus/loki"
// (internal/observability) with a literal query, not a generic "go check
// your metrics" suggestion. Only uses conventions near-universal across
// real Kubernetes observability setups: the "namespace"/"pod" Loki labels
// essentially every log shipper (Promtail, Grafana Alloy, Fluent Bit)
// adds via its own Kubernetes service-discovery relabeling, and
// kube-state-metrics' own well-known metric names. A cluster-scoped
// resource (empty Namespace, e.g. Node) has no reliable namespace-scoped
// query to suggest, so it gets none.
func hasPolicyType(types []string, want string) bool {
	for _, t := range types {
		if t == want {
			return true
		}
	}
	return false
}

func correlationQueriesFor(ref domain.ResourceRef) []domain.CorrelationQuery {
	if ref.Namespace == "" {
		return nil
	}
	logql := fmt.Sprintf(`{namespace=%q}`, ref.Namespace)
	description := "Logs across the resource's namespace."
	var queries []domain.CorrelationQuery
	if ref.Kind == "Pod" {
		logql = fmt.Sprintf(`{namespace=%q, pod=%q}`, ref.Namespace, ref.Name)
		description = "Logs for this specific Pod."
		queries = append(queries, domain.CorrelationQuery{
			Type:        "promql",
			Query:       fmt.Sprintf(`kube_pod_container_status_restarts_total{namespace=%q, pod=%q}`, ref.Namespace, ref.Name),
			Description: "Restart count for this Pod's containers over time (requires kube-state-metrics).",
		})
	}
	queries = append(queries, domain.CorrelationQuery{Type: "logql", Query: logql, Description: description})
	return queries
}

// correlateReplicasNotCreatedWithQuota makes an existing correlation
// explicit instead of leaving two disconnected findings for a human to
// manually connect: a workload.replicas-not-created finding commonly has
// the same root cause as a quota.exceeded/quota.near-limit finding in the
// SAME namespace, since a ResourceQuota denial is the most common reason a
// controller cannot create the Pods it wants to. This only annotates the
// explanation when both already exist from the checks above -- it never
// infers a quota problem that wasn't independently found.
func correlateReplicasNotCreatedWithQuota(findings []domain.Finding) {
	quotaNamespaces := map[string]bool{}
	for _, f := range findings {
		if f.Analyzer == "quota.exceeded" || f.Analyzer == "quota.near-limit" {
			quotaNamespaces[f.Resource.Namespace] = true
		}
	}
	for i, f := range findings {
		if f.Analyzer == "workload.replicas-not-created" && quotaNamespaces[f.Resource.Namespace] {
			findings[i].Explanation += " This namespace also has a ResourceQuota finding, a likely related cause."
			// Finding.ID is a hash of (analyzer, resource, explanation);
			// recompute it after changing Explanation so the ID never
			// silently stops matching its own content.
			findings[i].ID = domain.Hash([]string{findings[i].Analyzer, findings[i].Resource.Key(), findings[i].Explanation})
		}
	}
}
