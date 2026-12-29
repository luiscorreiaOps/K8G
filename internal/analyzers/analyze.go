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

// lingeringFailureThreshold is how long a Job's Failed condition or a Pod's
// Failed phase must persist before it is also flagged as lingering, i.e.
// left behind rather than still being cleaned up.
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

// coreDNSForwardTargetHost lowercases one Observation.CoreDNSForwardTargets
// entry and strips its trailing "." and optional ":port", for comparison
// with a Service's ClusterIP or cluster-DNS name. A bracketed IPv6 literal
// ("[::1]:53") loses its port; a bare IPv6 literal ("fd00::1") is left
// whole, since without brackets a port cannot be told apart from a hextet.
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
// to wait before treating an unsuccessful run as unresolved rather than
// still in progress.
const cronJobStaleGracePeriod = time.Hour

// Analyze applies the rule-based analyzers to a collected bundle and returns
// a report whose findings are ordered by severity, then by ID.
func Analyze(b domain.Bundle) domain.Report {
	r := domain.Report{SchemaVersion: domain.Version, Cluster: b.Cluster, Namespace: b.Namespace, Status: "complete", Findings: []domain.Finding{}, Coverage: b.Coverage, Evidence: b.Evidence, Topology: graph.Build(b), Remediation: "not_executed", Limitations: []string{"Read-only snapshot; no runtime enforcement or remediation.", "The snapshot collects no logs, metrics, Secret data, cloud evidence or causal proof; telemetry probes, when configured, are reported under investigation.externalProbes.", "Cluster identity hashes endpoint and CA; it is not an immutable cluster UID.", "Event history can expire; complete means requested lists completed, not complete operational visibility.", "Node objects and their Ready/MemoryPressure/DiskPressure/PIDPressure conditions are collected when RBAC permits it (cluster-scoped, opt-in in the chart -- see nodeInsight.enabled); graph edges to an unobserved Node still only ever declare a reference, never fabricated health."}}
	r.Model.Mode = "off"
	for _, c := range b.Coverage {
		if c.Status != "complete" {
			r.Status = "partial"
		}
	}
	// A finding's ID is (rule, resource, explanation), so the same finding
	// raised again (for example once per repeated Event) adds its evidence
	// to the first instead of appearing twice.
	findingIndex := map[string]int{}
	add := func(rule, severity, explanation, next string, e domain.Evidence, extra ...string) {
		id := domain.Hash([]string{rule, e.Observation.Ref.Key(), explanation})
		if i, ok := findingIndex[id]; ok {
			f := &r.Findings[i]
			seen := map[string]bool{}
			for _, ref := range f.EvidenceRefs {
				seen[ref] = true
			}
			for _, ref := range append([]string{e.ID}, extra...) {
				if !seen[ref] {
					seen[ref] = true
					f.EvidenceRefs = append(f.EvidenceRefs, ref)
				}
			}
			sort.Strings(f.EvidenceRefs)
			return
		}
		refs := []string{e.ID}
		refs = append(refs, extra...)
		sort.Strings(refs)
		f := domain.Finding{ID: id, Analyzer: rule, AnalyzerVersion: "1", Severity: severity, Resource: e.Observation.Ref, EvidenceRefs: refs, Confidence: "high", Explanation: explanation, NextSteps: []string{next}, Completeness: r.Status, GitOpsManaged: domain.GitOpsManagedFromHashedLabels(e.Observation.Labels), CorrelationQueries: correlationQueriesFor(e.Observation.Ref)}
		f.CorrelationQueries = append(f.CorrelationQueries, profileQueriesFor(rule, e.Observation.Ref)...)
		findingIndex[id] = len(r.Findings)
		r.Findings = append(r.Findings, f)
	}
	x := graph.NewIndex(b)
	events := map[string][]domain.Evidence{}
	for _, e := range b.Evidence {
		if e.Observation.Regarding != nil {
			key := e.Observation.Regarding.Key()
			events[key] = append(events[key], e)
		}
	}
	disruptingNodes := map[string]domain.Evidence{}
	// unreadyNodes are Nodes whose Ready condition is False or Unknown; the
	// Pods on them get their own finding, since their status (last reported
	// by that node's kubelet) may still look healthy.
	unreadyNodes := map[string]domain.Evidence{}
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind != "Node" {
			continue
		}
		for _, c := range e.Observation.Conditions {
			if c.Type == "Ready" && c.Status != "True" && c.Status != "" {
				unreadyNodes[e.Observation.Ref.Name] = e
			}
		}
	}
	for _, e := range b.Evidence {
		if why, _ := nodeDisruption(e.Observation); e.Observation.Ref.Kind == "Node" && why != "" {
			disruptingNodes[e.Observation.Ref.Name] = e
		}
	}
	for _, e := range b.Evidence {
		o := e.Observation
		switch o.Ref.Kind {
		case "Pod":
			if ne, ok := unreadyNodes[o.Node]; ok && o.Node != "" && o.Phase != "Succeeded" && o.Phase != "Failed" {
				add("pod.on-unready-node", "warning", fmt.Sprintf("Pod runs on Node %s, which is not Ready; its status may be stale, and the node controller marks such Pods not ready and evicts them after the eviction timeout.", o.Node), "Inspect the Node's kubelet and network reachability (node.not-ready), and whether the workload keeps enough replicas on other Nodes.", e, ne.ID)
			}
			if ne, ok := disruptingNodes[o.Node]; ok && o.Node != "" && o.Phase != "Succeeded" && o.Phase != "Failed" {
				why, next := nodeDisruption(ne.Observation)
				add("pod.node-disrupting", "warning", fmt.Sprintf("Pod runs on Node %s, which is being removed or drained (%s); the Pod will be evicted and rescheduled.", o.Node, why), next, e, ne.ID)
			}
			if o.TerminatedByNodeShutdown {
				var extra []string
				if ne, ok := disruptingNodes[o.Node]; ok && o.Node != "" {
					extra = append(extra, ne.ID)
				}
				add("pod.node-disrupting", "warning", fmt.Sprintf("Pod was terminated by graceful node shutdown on Node %s (status reason Terminated, imminent node shutdown), as when GKE reclaims a Spot or preemptible VM or another provider shuts the Node down. A controller-owned Pod is recreated elsewhere; a bare Pod is not.", o.Node), "Make sure the workload shuts down within the node's shutdown grace period (about 15 seconds for regular Pods on GKE Spot and preemptible VMs), keeps spare replicas across zones and node pools, and is not the only copy on Spot capacity.", e, extra...)
			}
			if o.EvictedFor != "" {
				why, next := eviction(o.EvictedFor)
				add("pod.evicted", "warning", "The kubelet evicted this Pod: "+why+". Its controller, if any, creates a replacement; the evicted Pod stays in phase Failed until it is deleted.", next, e)
			}
			for _, c := range o.Containers {
				kind := "Container"
				if c.IsInit {
					kind = "Init container"
				}
				if what, next := exitCause(c.ExitCategory); what != "" {
					msg := fmt.Sprintf("%s %s exited reporting %s.", kind, c.Name, what)
					switch c.ExitCategory {
					case "no-space":
						add("pod.no-space-left", "warning", msg, next, e)
					case "read-only-filesystem":
						add("pod.read-only-filesystem", "warning", msg, next, e)
					case "too-many-open-files":
						add("pod.too-many-open-files", "warning", msg, next, e)
					}
				}
				if inCrashLoop(o.Phase, c) {
					next := "Inspect authorized previous container logs, probes and recent changes."
					if c.IsInit {
						next = "Inspect authorized previous init container logs and recent changes; the Pod's regular containers will never start while this init container keeps failing."
					}
					if c.ExitCategory == "" && !c.LogsOnError {
						next += " Its exit reason is not recorded: with terminationMessagePolicy: FallbackToLogsOnError the kubelet keeps the last log lines of a failed run as its termination message, and K8G reads causes such as a full disk (pod.no-space-left) from it."
					}
					state := "is in CrashLoopBackOff"
					if c.Waiting != "CrashLoopBackOff" {
						state = fmt.Sprintf("keeps exiting (%s) and is backing off before its next restart", c.Terminated)
					}
					cause := "Cause is unresolved."
					if what, _ := exitCause(c.ExitCategory); what != "" {
						cause = "It last exited reporting " + strings.SplitN(what, ":", 2)[0] + ", which its own finding explains."
					}
					add("pod.crash-loop", "warning", fmt.Sprintf("%s %s %s (%d restarts). %s", kind, c.Name, state, c.Restarts, cause), next, e)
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
				// CreateContainerConfigError: a referenced ConfigMap/Secret or one
				// of its keys is missing, so the container has never started.
				if c.Waiting == "CreateContainerConfigError" {
					add("pod.container-config-error", "warning", fmt.Sprintf("Container %s has never started: the kubelet reports CreateContainerConfigError, typically a referenced ConfigMap/Secret (or one of its keys) that does not exist. Cause is unresolved.", c.Name), "Verify every ConfigMap/Secret this container's envFrom, env[].valueFrom and volumes actually reference exists in this namespace with the expected keys.", e)
				}
				// CreateContainerError: config resolved, but the container
				// runtime failed to create the container (e.g. an invalid volume
				// mount or device request).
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
			// SchedulingCandidates is set only with
			// --include-scheduling-simulation. The simulation against every
			// candidate Node is stronger evidence than the FailedScheduling event
			// category, and these findings are emitted in addition to it.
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
			// Without requests the scheduler reserves no capacity for the
			// container and it gets no protection under node memory pressure.
			// Completed Pods are skipped: the fix belongs in the owning
			// controller's template.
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
			// Pod events with a specific cause get their own findings instead
			// of the generic event.warning. FailedMount (kubelet) and
			// FailedAttachVolume (attach-detach controller) are separate stages
			// with different components to inspect.
			var scheduling, unhealthy []domain.Evidence
			for _, ev := range events[o.Ref.Key()] {
				switch ev.Observation.EventReason {
				case "FailedMount":
					add("volume.failed-mount", "warning", "Kubelet failed to mount a volume for this Pod (FailedMount). Cause is unresolved.", "Inspect the kubelet and CSI node plugin on this Pod's node, and whether the referenced volume/subPath actually exists.", e, ev.ID)
				case "FailedAttachVolume":
					add("volume.failed-attach", "warning", "The attach-detach controller failed to attach a volume for this Pod to its node (FailedAttachVolume). Cause is unresolved.", "Inspect the CSI controller plugin, the node's volume attachment limit, and whether the volume is already attached elsewhere (common with ReadWriteOnce).", e, ev.ID)
				case "Unhealthy":
					unhealthy = append(unhealthy, ev)
				case "FailedScheduling":
					scheduling = append(scheduling, ev)
				default:
					// EventCategory "dns" ("no such host") can appear under any
					// reason. FailedCreate/FailedBinding are excluded because
					// event.warning already reports them.
					// A kubelet "Failed" event of a Pod stuck pulling its
					// image is the registry lookup, which pod.image-pull
					// reports with this category; it says nothing about the
					// Pod's own DNS.
					if ev.Observation.EventCategory == "dns" && ev.Observation.EventReason != "FailedCreate" && ev.Observation.EventReason != "FailedBinding" && !(ev.Observation.EventReason == "Failed" && pullingImage(o)) {
						add("pod.dns-resolution-failure", "warning", fmt.Sprintf("Kubelet reported a %s event for this Pod indicating a DNS lookup failure (no such host). Cause is unresolved.", ev.Observation.EventReason), "Verify this Pod's dnsPolicy/dnsConfig, CoreDNS's own health and reachability from this Pod's node, and that the hostname being resolved is correct.", e, ev.ID)
					}
				}
			}
			if len(unhealthy) > 0 {
				explanation, next := probeFailures(o, unhealthy, b.CollectedAt)
				ids := make([]string, len(unhealthy))
				for i, ev := range unhealthy {
					ids[i] = ev.ID
				}
				add("pod.probe-failing", "warning", explanation, next, e, ids...)
			}
			// FailedScheduling events outlive the problem: a Pod placed
			// since (for example once a new Node lost its not-ready taint)
			// is not unschedulable.
			if len(scheduling) > 0 && !scheduledNow(o) {
				unschedulable(e, scheduling, add)
			}
			// Failed Pods (e.g. Evicted) are not garbage-collected promptly;
			// one left long after creation is reported separately from
			// whatever explains the failure.
			if o.Phase == "Failed" && o.CreatedAt != "" {
				if t, err := time.Parse(time.RFC3339, o.CreatedAt); err == nil && time.Since(t) > lingeringFailureThreshold {
					add("pod.failed-lingering", "warning", fmt.Sprintf("Pod has been in phase Failed since it was created at %s (over %s ago) and was never cleaned up.", o.CreatedAt, lingeringFailureThreshold), "Inspect the reason it failed (e.g. Evicted), then remove it once the underlying cause is addressed.", e)
				}
			}
		case "Deployment", "StatefulSet", "DaemonSet":
			if o.Desired > o.Available {
				msg := fmt.Sprintf("%s has %d/%d available replicas; this may be a rollout in progress.", o.Ref.Kind, o.Available, o.Desired)
				switch {
				case o.ObservedGeneration < o.Generation:
					msg += " Controller has not observed the current generation."
				case o.Ref.Kind != "StatefulSet" && o.UpdatedReplicas >= o.Desired && o.Desired > 0:
					// Every replica already runs the current template, so no
					// rollout explains the shortfall; the Pods' own findings do.
					msg = fmt.Sprintf("%s has %d/%d available replicas, and all of them already run its current revision, so this is not a rollout in progress: its Pods' findings say why they are unavailable.", o.Ref.Kind, o.Available, o.Desired)
				}
				add("workload.unavailable", "warning", msg, "Inspect owned Pods and rollout conditions; do not infer a root cause from replica counts alone.", e)
				// CoreDNS (or kube-dns) serves cluster-wide DNS, so its
				// unavailability gets a dedicated finding.
				if o.Ref.Kind == "Deployment" && (o.Ref.Name == "coredns" || o.Ref.Name == "kube-dns") {
					add("coredns.unavailable", "warning", fmt.Sprintf("CoreDNS has only %d/%d available replicas; cluster-wide DNS resolution may be degraded or unavailable for every other workload. Cause is unresolved.", o.Available, o.Desired), "Treat this as cluster-wide impact, not a single workload issue: inspect CoreDNS's own Pods/logs for crash-looping or config errors (e.g. a malformed Corefile) before investigating any Pod reporting DNS failures as a separate, unrelated problem.", e)
				}
			}
			// The controller could not create the requested Pods at all.
			// DaemonSets are excluded: their desired count follows Node
			// topology, not spec.replicas.
			if o.Ref.Kind != "DaemonSet" && o.Desired > o.CreatedReplicas {
				add("workload.replicas-not-created", "warning", fmt.Sprintf("%s requests %d replicas but only %d were created. A common cause is the namespace's ResourceQuota denying Pod creation; cause is otherwise unresolved.", o.Ref.Kind, o.Desired, o.CreatedReplicas), "Check for a FailedCreate event mentioning quota, and the namespace's ResourceQuota usage.", e)
			}
			// status.numberMisscheduled is computed by the controller.
			if o.Ref.Kind == "DaemonSet" && o.Misscheduled > 0 {
				add("daemonset.misscheduled", "warning", fmt.Sprintf("DaemonSet reports %d Pod(s) running on a Node that no longer matches its current nodeSelector/affinity (status.numberMisscheduled). These Pods will be removed by the controller; cause of the mismatch (e.g. a recent spec or Node label change) is unresolved.", o.Misscheduled), "Compare this DaemonSet's spec.template.spec.nodeSelector/affinity against the Node labels of the misscheduled Pod(s).", e)
			}
			// Differing current/update revisions with fewer than desired
			// replicas updated means some Pods still run the previous
			// ControllerRevision, even if they are ready.
			if o.Ref.Kind == "StatefulSet" && o.CurrentRevision != "" && o.UpdateRevision != "" && o.CurrentRevision != o.UpdateRevision && o.UpdatedReplicas < o.Desired {
				add("statefulset.outdated-revision", "warning", fmt.Sprintf("StatefulSet has only %d/%d replicas on its current update revision; at least one Pod is still running the previous revision. This may be a rollout in progress or a stuck rollout (e.g. OrderedReady waiting on an unready predecessor).", o.UpdatedReplicas, o.Desired), "Inspect the Pod(s) still on the previous controller-revision-hash and whether the rollout is actively progressing.", e)
			}
		case "PodDisruptionBudget":
			// disruptionsAllowed is 0 before the first reconcile and when no
			// Pod matches, so it only signals blocked disruptions once the
			// generation is observed and expectedPods > 0.
			if o.ObservedGeneration >= o.Generation && o.PDBExpectedPods > 0 && o.PDBDisruptionsAllowed == 0 {
				add("poddisruptionbudget.blocking-disruptions", "warning", fmt.Sprintf("PodDisruptionBudget allows 0 disruptions right now (%d/%d Pods healthy, %d expected). Any voluntary disruption (node drain, eviction) of a matching Pod will be rejected until this recovers.", o.PDBCurrentHealthy, o.PDBDesiredHealthy, o.PDBExpectedPods), "Inspect why fewer Pods are healthy than desired before attempting a drain/rollout that touches a matching Pod; do not bypass the PDB without authorization.", e)
			}
		case "PersistentVolumeClaim":
			if o.Phase == "Pending" && !awaitingFirstConsumer(b, o) {
				add("storage.pvc-pending", "warning", "PVC is Pending; binding/provisioning cause is unresolved.", "Inspect storage class, provisioner events and consumer scheduling.", e)
			}
			// ProvisioningFailed comes from the CSI external-provisioner:
			// dynamic provisioning was attempted and rejected.
			for _, ev := range events[o.Ref.Key()] {
				if ev.Observation.EventReason == "ProvisioningFailed" {
					add("storage.provisioning-failed", "warning", "Dynamic provisioning for this PersistentVolumeClaim was attempted and failed (ProvisioningFailed). Cause is unresolved.", "Inspect the CSI external-provisioner Pod's own logs and this PVC's StorageClass parameters, reclaimPolicy and any provisioner-side quota.", e, ev.ID)
				}
			}
			// Absence is only meaningful when the StorageClass list is complete.
			if o.StorageClassName != "" && collector.Complete(b, "storageclasses") {
				exists := false
				for _, sv := range x.Of("StorageClass") {
					if sv.Observation.Ref.Name == o.StorageClassName {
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
					// A failed Job is not removed by time alone, so a stale
					// failure gets an additional finding.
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
				// AbleToScale=False: the controller cannot act on the target at
				// all (commonly a missing scale subresource), unlike
				// ScalingActive=False, which usually means missing metrics.
				if c.Type == "AbleToScale" && c.Status == "False" {
					add("hpa.unable-to-scale", "warning", fmt.Sprintf("HorizontalPodAutoscaler cannot scale its target at all (%s); this is earlier-stage than a metrics problem.%s Cause is unresolved.", c.Reason, state), "Verify the scaleTargetRef exists, has a scale subresource, and this HPA's own ServiceAccount can read/patch it.", e)
				}
				// ScalingLimited=True: the HPA is scaling, but its desired
				// replica count was clamped by minReplicas/maxReplicas.
				if c.Type == "ScalingLimited" && c.Status == "True" {
					add("hpa.scaling-limited", "warning", fmt.Sprintf("HorizontalPodAutoscaler's desired replica count is being clamped by its own minReplicas/maxReplicas bounds (%s).%s It would scale further if allowed to.", c.Reason, state), "Review whether this HPA's own minReplicas/maxReplicas still match real demand.", e)
				}
			}
			// At maxReplicas with a metric still above target is unmet
			// demand, not just a ceiling that happens to match current load.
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
			// Flux's Ready condition shows whether reconciliation succeeds,
			// which ownership labels alone cannot. Its Reason vocabulary is
			// large and version-dependent, so it is reported verbatim.
			for _, c := range o.Conditions {
				if c.Type == "Ready" && c.Status == "False" {
					add("gitops.kustomization-not-ready", "warning", fmt.Sprintf("Flux Kustomization is not Ready (%s); its managed resources may be out of sync with source control.", c.Reason), "Inspect this Kustomization's own events and its sourceRef's last fetch status.", e)
				}
			}
		case "HelmRelease":
			for _, c := range o.Conditions {
				if c.Type == "Ready" && c.Status == "False" {
					add("gitops.helmrelease-not-ready", "warning", fmt.Sprintf("Flux HelmRelease is not Ready (%s); its release may be out of sync with source control.", c.Reason), "Inspect this HelmRelease's own events and its chart source's last fetch status.", e)
				}
			}
		case "CronJob":
			// lastScheduleTime is set when a Job is created and
			// lastSuccessfulTime when one completes, so a successful latest run
			// leaves lastSuccessfulTime after lastScheduleTime. If it is not,
			// the latest run has not succeeded (it may still be running). The
			// schedule itself is not parsed, so missed runs are not detected.
			if !o.Suspend && o.Schedule != "" && o.LastScheduleTime != "" {
				scheduled, schedErr := time.Parse(time.RFC3339, o.LastScheduleTime)
				succeeded, succErr := time.Parse(time.RFC3339, o.LastSuccessfulTime)
				// The grace period keeps runs still in progress from being flagged.
				if schedErr == nil && (succErr != nil || !succeeded.After(scheduled)) && time.Since(scheduled) > cronJobStaleGracePeriod {
					add("cronjob.last-run-not-successful", "warning", fmt.Sprintf("CronJob's most recent scheduled run (lastScheduleTime=%s, over %s ago) has not recorded a success (lastSuccessfulTime=%q). Cause is unresolved.", o.LastScheduleTime, cronJobStaleGracePeriod, o.LastSuccessfulTime), "Inspect the most recent Job owned by this CronJob and its Pod logs.", e)
				}
			}
		case "Node":
			// For the kubelet's pressure conditions, True means a problem.
			//
			// A cordoned Node or one with a shutdown/out-of-service taint is
			// expected to go NotReady, so only node.not-ready is suppressed for
			// it; pressure still affects the Pods running there.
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
				case c.Type == "VMEventScheduled" && c.Status == "True":
					add("node.interruption", "warning", fmt.Sprintf("Node has an Azure scheduled event pending (Node Problem Detector condition VMEventScheduled=True since %s). The FreezeScheduled, RebootScheduled, RedeployScheduled, PreemptScheduled or TerminateScheduled Node event names the kind; AKS node auto-drain cordons and drains the Node for Redeploy and Preempt.", c.LastTransitionTime), aksScheduledEventNext, e)
				}
			}
			if _, ok := o.Labels[gkeScheduledMaintenanceLabel]; ok {
				add("node.interruption", "info", "Node has a pending GKE host maintenance event (label cloud.google.com/scheduled-maintenance-time). When it starts, GKE taints the Node with cloud.google.com/impending-node-termination and evicts its Pods.", gkeMaintenanceNext, e)
			}
		case "ResourceQuota":
			// status.hard/status.used are maintained by the API server.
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
				// Compare in milli-units, not floats, so "100m" and "0.1" are equal.
				usedMilli, hardMilli := used.MilliValue(), hard.MilliValue()
				switch {
				case usedMilli >= hardMilli:
					add("quota.exceeded", "critical", fmt.Sprintf("ResourceQuota %q is at or over its hard limit (used %s / hard %s). New objects requiring this resource will be rejected.", key, used.String(), hard.String()), "Review workloads in this namespace consuming the quota or raise the ResourceQuota if justified.", e)
				case usedMilli*10 >= hardMilli*9:
					add("quota.near-limit", "warning", fmt.Sprintf("ResourceQuota %q is near its hard limit (used %s / hard %s, >=90%%).", key, used.String(), hard.String()), "Review workloads in this namespace consuming the quota before it is exhausted.", e)
				}
			}
		case "Certificate":
			// status.notAfter comes from cert-manager, so no Secret is read.
			// The Ready condition is not used: it flaps during normal renewal.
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
			// status.mTLS.certificateExpirationTime is set by the Kuma
			// control plane.
			if o.KumaMTLSCertExpiration != "" {
				notAfter, err := time.Parse(time.RFC3339, o.KumaMTLSCertExpiration)
				if err == nil {
					threshold, window := kumaCertWarnThreshold(notAfter, o.KumaMTLSCertRegeneratedAt)
					switch until := time.Until(notAfter); {
					case until <= 0:
						add("kuma.mtls-cert-expired", "critical", fmt.Sprintf("Kuma dataplane mTLS certificate expired at %s. mTLS connections depending on it may now fail verification.", o.KumaMTLSCertExpiration), "Inspect the Kuma control plane's CA backend and this dataplane's certificate rotation.", e)
					case until <= threshold:
						add("kuma.mtls-cert-expiring-soon", "warning", fmt.Sprintf("Kuma dataplane mTLS certificate expires at %s (%s) and has not been rotated.", o.KumaMTLSCertExpiration, window), "Verify the Kuma control plane's automatic certificate rotation is functioning before expiry.", e)
					}
				}
			}
			// A disconnectTime on the latest subscription means the sidecar lost
			// its xDS connection and keeps serving its last, possibly stale,
			// Envoy config.
			if o.KumaDataplaneDisconnectedAt != "" {
				add("kuma.dataplane-disconnected", "warning", fmt.Sprintf("Kuma dataplane disconnected from the control plane at %s. It continues serving its last-received Envoy configuration, which may now be stale.", o.KumaDataplaneDisconnectedAt), "Check the Kuma control plane's reachability from this node and this dataplane proxy's (kuma-dp/envoy) logs for the disconnect reason.", e)
			}
		case "PolicyReport", "ClusterPolicyReport":
			// Each result is about another resource, so findings are attached
			// to that resource rather than to the PolicyReport. The free-form
			// result message is not collected.
			for _, pr := range o.PolicyResults {
				// A ClusterPolicyReport can name namespaced resources too;
				// a namespace-scoped report only reports on its own scope. A
				// result about a Namespace object belongs to that namespace.
				scope := pr.Resource.Namespace
				if pr.Resource.Kind == "Namespace" {
					scope = pr.Resource.Name
				}
				if scope != "" && !domain.InScope(b.Namespace, scope) {
					continue
				}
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
					for _, sv := range x.In("Service", o.Ref.Namespace) {
						if sv.Observation.Ref.Name == name {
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
			for _, ep := range x.In("EndpointSlice", o.Ref.Namespace) {
				p := ep.Observation
				if p.ServiceName == o.Ref.Name {
					count += p.ReadyEndpoints
					refs = append(refs, ep.ID)
				}
			}
			if count == 0 && collector.Complete(b, "endpointslices") {
				msg := "Service has no ready endpoints in the collected EndpointSlices."
				if collector.Complete(b, "pods") {
					matches := 0
					for _, p := range x.In("Pod", o.Ref.Namespace) {
						if graph.Matches(o.Selector, p.Observation.Labels) {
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
			// Static self-forwarding check on the "coredns" ConfigMap: flags a
			// forward target that is loopback or the kube-dns/coredns Service's
			// own ClusterIP or DNS name. It does not replace CoreDNS's runtime
			// loop plugin.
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
				for _, p := range x.In("Service", o.Ref.Namespace) {
					svc := p.Observation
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
			if domain.NetworkPolicyEngine(o.Ref) != "kubernetes" {
				break
			}
			// A non-empty podSelector that matches no Pod makes the policy a
			// no-op. An empty selector ("{}") selects every Pod and is skipped.
			if len(o.Selector) > 0 && collector.Complete(b, "pods") {
				matches := 0
				refs := []string{}
				for _, p := range x.In("Pod", o.Ref.Namespace) {
					if graph.Matches(o.Selector, p.Observation.Labels) {
						matches++
						refs = append(refs, p.ID)
					}
				}
				if matches == 0 {
					add("networkpolicy.selects-no-pods", "info", "NetworkPolicy's spec.podSelector currently matches zero observed Pods in this namespace; it has no effect right now. This does not establish whether any other NetworkPolicy already permits or denies the intended traffic.", "Verify this NetworkPolicy's podSelector still matches the labels of the Pod(s) it was meant to protect.", e, refs...)
				} else if hasPolicyType(o.NetPolPolicyTypes, "Egress") {
					// Fires only when DNS is certainly blocked: no egress rules,
					// or every rule lists ports and none is 53 (see
					// domain.Observation.NetPolEgressMayAllowDNS).
					if o.NetPolEgressRuleCount == 0 {
						add("networkpolicy.blocks-dns-egress", "warning", fmt.Sprintf("NetworkPolicy declares Egress with no egress rules at all, denying ALL outbound traffic (including DNS) from the %d Pod(s) it selects.", matches), "Add an egress rule allowing UDP/TCP port 53 to kube-dns/CoreDNS if these Pods need to resolve any name, plus whatever other egress they actually need.", e, refs...)
					} else if !o.NetPolEgressMayAllowDNS {
						add("networkpolicy.blocks-dns-egress", "warning", fmt.Sprintf("NetworkPolicy declares Egress rules that enumerate specific ports, none of them 53 (DNS), for the %d Pod(s) it selects. These Pods cannot resolve any name.", matches), "Add an egress rule allowing UDP/TCP port 53 to kube-dns/CoreDNS alongside the existing rules.", e, refs...)
					}
				}
			}
		case "RoleBinding":
			// A roleRef that does not resolve grants nothing. Absence is only
			// asserted when the Role/ClusterRole list is complete (ClusterRoles
			// need rbacInsight.enabled).
			if o.RoleRefKind == "Role" && collector.Complete(b, "roles") {
				found := false
				for _, p := range x.In("Role", o.Ref.Namespace) {
					if p.Observation.Ref.Name == o.RoleRefName {
						found = true
						break
					}
				}
				if !found {
					add("rolebinding.dangling-role-ref", "warning", fmt.Sprintf("RoleBinding references Role %q, which does not exist in this namespace. This binding currently grants nothing to any of its subjects.", o.RoleRefName), "Verify the referenced Role was not renamed or deleted; recreate it or repoint this RoleBinding's roleRef.", e)
				}
			} else if o.RoleRefKind == "ClusterRole" && collector.Complete(b, "clusterroles") {
				found := false
				for _, p := range x.Of("ClusterRole") {
					if p.Observation.Ref.Name == o.RoleRefName {
						found = true
						break
					}
				}
				if !found {
					add("rolebinding.dangling-clusterrole-ref", "warning", fmt.Sprintf("RoleBinding references ClusterRole %q, which does not exist. This binding currently grants nothing to any of its subjects.", o.RoleRefName), "Verify the referenced ClusterRole was not renamed or deleted; recreate it or repoint this RoleBinding's roleRef.", e)
				}
			}
		case "ClusterRoleBinding":
			// A ClusterRoleBinding's roleRef.kind is always ClusterRole.
			if collector.Complete(b, "clusterroles") {
				found := false
				for _, p := range x.Of("ClusterRole") {
					if p.Observation.Ref.Name == o.RoleRefName {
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
			// Reasons with a dedicated finding on the Pod or PVC are not
			// repeated here.
			case "FailedCreate", "FailedBinding":
				add("event.warning", "warning", "Observed "+o.EventReason+" event; category: "+o.EventCategory+". Historical evidence may no longer describe current health.", "Correlate event time and target UID with current workload status.", e)
			}
			if sig, ok := nodeInterruptionReasons[o.EventReason]; ok && o.Regarding != nil && (o.Regarding.Kind == "Node" || o.Regarding.Kind == "NodeClaim") {
				sig = sig.withDefaults()
				explanation := fmt.Sprintf("%s %s: %s (event %s at %s). %s", o.Regarding.Kind, o.Regarding.Name, sig.what, o.EventReason, o.EventTime, sig.impact)
				r.Findings = append(r.Findings, domain.Finding{
					ID: domain.Hash([]string{"node.interruption", o.Regarding.Key(), explanation}), Analyzer: "node.interruption", AnalyzerVersion: "1", Severity: sig.severity,
					Resource: *o.Regarding, EvidenceRefs: []string{e.ID}, Confidence: "high", Explanation: explanation,
					NextSteps:    []string{sig.next},
					Completeness: r.Status, CorrelationQueries: correlationQueriesFor(*o.Regarding),
				})
			}
		}
		// Gatekeeper constraint Kinds are dynamic (one per
		// ConstraintTemplate), so violations are checked outside the switch.
		// Findings are attached to the violating resource, and non-deny
		// enforcement actions are named because they do not block admission.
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
	// Policies that the network plugin does not enforce have no effect: one
	// finding per namespace, on the first policy by name.
	if enf := b.NetworkPolicyEnforcement; enf != nil && enf.Status == "not-enforced" {
		byNamespace := map[string][]domain.Evidence{}
		for _, e := range b.Evidence {
			if domain.NetworkPolicyEngine(e.Observation.Ref) != "" {
				byNamespace[e.Observation.Ref.Namespace] = append(byNamespace[e.Observation.Ref.Namespace], e)
			}
		}
		for ns, policies := range byNamespace {
			sort.Slice(policies, func(i, j int) bool { return policies[i].Observation.Ref.Name < policies[j].Observation.Ref.Name })
			var extra []string
			for _, p := range policies[1:] {
				extra = append(extra, p.ID)
			}
			scope := "namespace " + ns
			if ns == "" {
				scope = "the cluster"
			}
			add("networkpolicy.not-enforced", "warning",
				fmt.Sprintf("%s in %s %s no effect: the network plugin does not enforce NetworkPolicy (%s), so its rules do not restrict Pod traffic.", policyCount(len(policies)), scope, map[bool]string{true: "has", false: "have"}[len(policies) == 1], enf.Source),
				"Enable NetworkPolicy enforcement in the network plugin (on EKS, set enableNetworkPolicy to true in the VPC CNI add-on configuration), or install a policy engine such as Calico or Cilium.",
				policies[0], extra...)
		}
	}
	// Runs last: it reads every warning and critical finding above.
	precededFailures := findPrecededFailures(b, r)
	lowerAfterDisruption(r.Findings, precededFailures)
	for _, pf := range precededFailures {
		var extra []string
		for _, id := range pf.refs {
			if id != pf.root.ID {
				extra = append(extra, id)
			}
		}
		add("change.preceded-failure", "info", pf.explanation, pf.next, pf.root, extra...)
		r.Findings[len(r.Findings)-1].Confidence = pf.confidence
	}
	SortFindings(r.Findings)
	return r
}

// SortFindings orders findings by severity, then ID. Callers such as
// internal/planner treat Findings[0] as the primary finding, so an info
// finding must not outrank a warning on the same resource.
func SortFindings(findings []domain.Finding) {
	severityRank := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.Slice(findings, func(i, j int) bool {
		si, sj := severityRank[findings[i].Severity], severityRank[findings[j].Severity]
		if si != sj {
			return si < sj
		}
		return findings[i].ID < findings[j].ID
	})
}

func hasPolicyType(types []string, want string) bool {
	for _, t := range types {
		if t == want {
			return true
		}
	}
	return false
}

// correlationQueriesFor builds PromQL/LogQL queries scoped to one resource,
// for use with "k8g query prometheus/loki". It relies only on the common
// "namespace"/"pod" Loki labels and kube-state-metrics metric names.
// Cluster-scoped resources get no queries.
// profileQueriesFor returns the continuous-profiling query that belongs
// next to a finding, for the rules where a profile actually answers the
// question the finding raises. Only pod.oom-killed qualifies today: it says
// a container reached its memory limit, and the allocation profile of that
// Pod over the failure window is what names the allocation sites. CPU
// profiles are not attached to any rule: K8G has no CPU-throttling rule,
// and throttling is reported by 'k8g rightsize' instead.
//
// Like every CorrelationQuery, this implies no backend is configured and no
// claim that the query returns data.
func profileQueriesFor(rule string, ref domain.ResourceRef) []domain.CorrelationQuery {
	if rule != "pod.oom-killed" || ref.Kind != "Pod" || ref.Namespace == "" || ref.Name == "" {
		return nil
	}
	return []domain.CorrelationQuery{{
		Type:        "profileql",
		Query:       fmt.Sprintf(`memory:alloc_space:bytes:space:bytes{namespace=%q, pod=%q}`, ref.Namespace, ref.Name),
		Description: "Allocation profile for this Pod, to run over the window of the OOM kill ('k8g query pyroscope'; requires Grafana Pyroscope).",
	}}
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

// correlateReplicasNotCreatedWithQuota notes on each
// workload.replicas-not-created finding when its namespace also has a
// quota finding, since a ResourceQuota denial is the most common cause.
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
			// The ID hashes the explanation, so it must be recomputed.
			findings[i].ID = domain.Hash([]string{findings[i].Analyzer, findings[i].Resource.Key(), findings[i].Explanation})
		}
	}
}

// kumaCertWarnThreshold returns how close to expiry a Kuma dataplane
// certificate must be to be reported as expiring, and a description of
// that window. Kuma certificates are short-lived (24h by default) and
// rotated early, so when the issue time is known the window is the last
// 10% of the lifetime; otherwise it is 30 days.
func kumaCertWarnThreshold(notAfter time.Time, regeneratedAt string) (time.Duration, string) {
	if issued, err := time.Parse(time.RFC3339, regeneratedAt); err == nil {
		if lifetime := notAfter.Sub(issued); lifetime > 0 {
			return lifetime / 10, fmt.Sprintf("within the last 10%% of its %s lifetime", lifetime.Round(time.Minute))
		}
	}
	return 30 * 24 * time.Hour, "within 30 days"
}

// awaitingFirstConsumer reports whether a Pending PVC is simply waiting for
// its first consumer, as designed: its StorageClass binds
// WaitForFirstConsumer (the EBS CSI / EKS Auto Mode default) and no
// collected Pod uses the claim yet. Only asserted when StorageClasses and
// Pods were both completely collected; if any Pod does use the claim, a
// Pending PVC is a real problem and still reported.
func awaitingFirstConsumer(b domain.Bundle, pvc domain.Observation) bool {
	if pvc.StorageClassName == "" || !collector.Complete(b, "storageclasses") || !collector.Complete(b, "pods") {
		return false
	}
	waits := false
	for _, e := range b.Evidence {
		o := e.Observation
		switch {
		case o.Ref.Kind == "StorageClass" && o.Ref.Name == pvc.StorageClassName:
			waits = o.VolumeBindingMode == "WaitForFirstConsumer"
		case o.Ref.Kind == "Pod" && o.Ref.Namespace == pvc.Ref.Namespace:
			for _, name := range o.PVCNames {
				if name == pvc.Ref.Name {
					return false
				}
			}
		}
	}
	return waits
}

// crashLoopMinRestarts is how many restarts a stopped container needs
// before it counts as crash-looping when the kubelet does not report the
// CrashLoopBackOff waiting reason.
const crashLoopMinRestarts = 3

// inCrashLoop reports whether a container is crash-looping. Besides the
// "CrashLoopBackOff" waiting reason, newer kubelets (Kubernetes 1.37) keep
// the container in state.terminated during backoff, so a stopped container
// with repeated restarts also counts -- unless nothing will restart it: the
// Pod has finished (a completed Job Pod that needed retries), or it is an
// init container that finally completed.
func inCrashLoop(podPhase string, c domain.Container) bool {
	if c.Waiting == "CrashLoopBackOff" {
		return true
	}
	if podPhase == "Succeeded" || podPhase == "Failed" || (c.IsInit && c.Terminated == "Completed") {
		return false
	}
	return c.Waiting == "" && c.Terminated != "" && c.Restarts >= crashLoopMinRestarts
}

// nodeLifecycleSignal describes a platform signal that a Node is about to be
// interrupted, drained or removed. Empty impact, next and severity fall back
// to the defaults used for the original AWS signals.
type nodeLifecycleSignal struct {
	what, impact, next, severity string
}

const (
	defaultInterruptionImpact = "Pods on it are evicted and rescheduled."
	defaultInterruptionNext   = "Correlate the event time with Pod restarts and failed requests; for Spot capacity, spread replicas across capacity types and zones and keep PodDisruptionBudgets realistic."
	defaultDisruptionNext     = "Make sure the owning workload has spare replicas and a PodDisruptionBudget that allows the eviction, and check the autoscaler or interruption handler for why the Node is leaving."

	aksScheduledEventNext = "Correlate the event time with Pod restarts and failed requests; keep spare replicas across zones and PodDisruptionBudgets that allow one eviction so AKS node auto-drain can proceed, and use AKS planned maintenance windows to steer platform maintenance away from peak hours."
	aksSpotNext           = "Run only interruption-tolerant workloads on Spot node pools (kubernetes.azure.com/scalesetpriority=spot), keep regular-priority capacity for the rest, and enable the cluster autoscaler on the Spot pool so evicted nodes are replaced."
	aksAutoRepairNext     = "Find out why the Node went NotReady (kubelet, container runtime, disk or network) before the repair hides the cause; repeated repairs point to a node image, VM size or workload problem."
	aksUpgradeNext        = "Correlate the drain with Pod restarts; keep PodDisruptionBudgets that allow at least one eviction, a node pool max surge suited to the workload (AKS recommends 33% for production), a drain timeout longer than the slowest Pod shutdown, and a planned maintenance window for auto-upgrades."
	gkeMaintenanceNext    = "Keep spare replicas across zones and PodDisruptionBudgets that allow one eviction; on GKE use maintenance windows and exclusions to schedule upgrades, and Spot or preemptible node pools only for interruption-tolerant workloads."
	clusterAutoscalerNext = "Correlate the scale-down with Pod restarts; protect Pods that must not move with PodDisruptionBudgets or the cluster-autoscaler.kubernetes.io/safe-to-evict=\"false\" annotation, and review the autoscaler's scale-down thresholds."
)

func (s nodeLifecycleSignal) withDefaults() nodeLifecycleSignal {
	if s.impact == "" {
		s.impact = defaultInterruptionImpact
	}
	if s.next == "" {
		s.next = defaultInterruptionNext
	}
	if s.severity == "" {
		s.severity = "warning"
	}
	return s
}

// nodeInterruptionReasons are Event reasons, recorded on a Node or NodeClaim,
// that announce the Node is about to be interrupted or removed by the cloud
// provider or a node lifecycle controller: Karpenter and AWS Node Termination
// Handler on AWS; the AKS Node Problem Detector (Azure Scheduled Events), AKS
// node auto-repair and AKS node pool upgrades on Azure; and Cluster
// Autoscaler. GKE records preemption and host maintenance through taints,
// labels and Pod status instead (see nodeDrainTaints and nodeDisruption).
var nodeInterruptionReasons = map[string]nodeLifecycleSignal{
	"SpotInterrupted":             {what: "Spot capacity interruption notice"},
	"SpotRebalanceRecommendation": {what: "Spot rebalance recommendation (elevated interruption risk)"},
	"InstanceStopping":            {what: "the instance is stopping"},
	"InstanceTerminating":         {what: "the instance is terminating"},
	"InstanceUnhealthy":           {what: "the instance failed provider health checks"},
	"SpotInterruption":            {what: "Spot capacity interruption notice"},
	"RebalanceRecommendation":     {what: "Spot rebalance recommendation (elevated interruption risk)"},
	"ScheduledEvent":              {what: "a scheduled provider maintenance event"},
	"ASGLifecycle":                {what: "an Auto Scaling group termination lifecycle hook"},

	"PreemptScheduled":   {what: "Azure Spot eviction scheduled (Preempt scheduled event)", impact: "AKS node auto-drain cordons and drains it; Pods on it are evicted and rescheduled.", next: aksSpotNext},
	"RedeployScheduled":  {what: "Azure scheduled redeploy to another host (Redeploy scheduled event; ephemeral disks are lost)", impact: "AKS node auto-drain cordons and drains it; Pods on it are evicted and rescheduled.", next: aksScheduledEventNext},
	"TerminateScheduled": {what: "Azure scheduled VM deletion (Terminate scheduled event)", impact: "Pods on it stop when the VM is deleted; AKS drains it first only when Virtual Machine Scale Set terminate notifications are enabled.", next: aksScheduledEventNext},
	"RebootScheduled":    {what: "Azure scheduled VM reboot (Reboot scheduled event)", impact: "AKS does not drain it; Pods on it stop during the reboot and restart when the Node is back, losing non-persistent memory.", next: aksScheduledEventNext},
	"FreezeScheduled":    {what: "Azure scheduled VM freeze of a few seconds (Freeze scheduled event)", impact: "CPU and network may pause briefly; Pods are not evicted unless AKS pod eviction on freeze events is enabled.", next: aksScheduledEventNext, severity: "info"},

	"NodeRebootStart":   {what: "AKS node auto-repair reboot (Node NotReady for more than five minutes)", impact: "Pods on it are unavailable until the Node is Ready again.", next: aksAutoRepairNext},
	"NodeReimageStart":  {what: "AKS node auto-repair reimage (Node still NotReady after reboot)", impact: "Pods on it are unavailable until the Node is Ready again and node-local data is lost.", next: aksAutoRepairNext},
	"NodeRedeployStart": {what: "AKS node auto-repair redeploy (Node still NotReady after reimage)", impact: "Pods on it are unavailable until the Node is Ready again and node-local data is lost.", next: aksAutoRepairNext},
	"NodeRebootError":   {what: "AKS node auto-repair reboot failed", impact: "The Node is likely still NotReady and Pods on it are not serving.", next: aksAutoRepairNext},
	"NodeReimageError":  {what: "AKS node auto-repair reimage failed", impact: "The Node is likely still NotReady and Pods on it are not serving.", next: aksAutoRepairNext},
	"NodeRedeployError": {what: "AKS node auto-repair redeploy failed", impact: "The Node is likely still NotReady and Pods on it are not serving.", next: aksAutoRepairNext},

	"Drain": {what: "node drain (AKS node pool upgrade)", next: aksUpgradeNext},

	"ScaleDown": {what: "Cluster Autoscaler scale-down (node removal)", next: clusterAutoscalerNext},
}

// nodeDrainTaints are taints node lifecycle controllers set while removing a
// Node: Karpenter (v1 and pre-v1), Cluster Autoscaler, AWS Node Termination
// Handler, AKS node auto-drain and GKE host maintenance/graceful node
// shutdown.
var nodeDrainTaints = map[string]nodeLifecycleSignal{
	"karpenter.sh/disrupted":                                 {what: "Karpenter disruption"},
	"karpenter.sh/disruption":                                {what: "Karpenter disruption"},
	"ToBeDeletedByClusterAutoscaler":                         {what: "Cluster Autoscaler scale-down", next: clusterAutoscalerNext},
	"aws-node-termination-handler/spot-itn":                  {what: "Spot interruption notice"},
	"aws-node-termination-handler/rebalance-recommendation":  {what: "Spot rebalance recommendation"},
	"aws-node-termination-handler/scheduled-maintenance":     {what: "scheduled maintenance"},
	"aws-node-termination-handler/asg-lifecycle-termination": {what: "Auto Scaling group termination"},
	"cloud.google.com/impending-node-termination":            {what: "GKE impending node termination", next: gkeMaintenanceNext},
	"remediator.kubernetes.azure.com/unschedulable":          {what: "AKS node auto-drain for an Azure scheduled event", next: aksScheduledEventNext},
	"node.kubernetes.io/out-of-service":                      {what: "out-of-service"},
	"node.cloudprovider.kubernetes.io/shutdown":              {what: "cloud provider shutdown"},
}

// GKE host maintenance labels. Label keys and values are hashed in evidence,
// so they are compared by hash.
var (
	gkeActiveMaintenanceLabel    = domain.Hash("cloud.google.com/active-node-maintenance")
	gkeScheduledMaintenanceLabel = domain.Hash("cloud.google.com/scheduled-maintenance-time")
	gkeActiveMaintenanceValues   = map[string]string{domain.Hash("ONGOING"): "ONGOING", domain.Hash("terminating"): "terminating"}
)

// nodeDisruption describes why a Node is leaving and what to check next, or
// returns "" when it is not being drained or removed. A plain cordon is not
// enough: it stops new scheduling but does not evict running Pods.
func nodeDisruption(o domain.Observation) (why, next string) {
	for _, t := range o.NodeTaints {
		if sig, ok := nodeDrainTaints[t]; ok {
			if sig.next == "" {
				sig.next = defaultDisruptionNext
			}
			return sig.what + ", taint " + t, sig.next
		}
	}
	if v, ok := gkeActiveMaintenanceValues[o.Labels[gkeActiveMaintenanceLabel]]; ok {
		return "GKE host maintenance, label cloud.google.com/active-node-maintenance=" + v, gkeMaintenanceNext
	}
	return "", ""
}

func policyCount(n int) string {
	if n == 1 {
		return "1 network policy"
	}
	return fmt.Sprintf("%d network policies", n)
}

// unschedulable adds one pod.unschedulable finding for a Pod's
// FailedScheduling events. The scheduler and a node autoscaler (Karpenter)
// both record that reason with different messages; the autoscaler's lists
// the taints and requirements of its node pools, not what blocked the
// scheduler. So the latest scheduler category explains the finding, an
// autoscaler pool limit is added as context, and autoscaler-only messages
// are used only when nothing else was recorded. Every event is referenced.
func unschedulable(e domain.Evidence, events []domain.Evidence, add func(rule, severity, explanation, next string, e domain.Evidence, extra ...string)) {
	var refs []string
	var latest *domain.Evidence
	autoscalerLimit, noCompatiblePool := false, false
	for i, ev := range events {
		refs = append(refs, ev.ID)
		switch ev.Observation.EventCategory {
		case "autoscaler-limit":
			autoscalerLimit = true
		case "autoscaler-no-compatible-pool":
			noCompatiblePool = true
		case "unclassified":
		default:
			if latest == nil || ev.Observation.EventTime > latest.Observation.EventTime {
				latest = &events[i]
			}
		}
	}
	category := "unclassified"
	switch {
	case latest != nil:
		category = latest.Observation.EventCategory
	case autoscalerLimit:
		category = "autoscaler-limit"
	case noCompatiblePool:
		category = "autoscaler-no-compatible-pool"
	}
	explanation, next := "Scheduler could not place this Pod (FailedScheduling); category: "+category+". Historical evidence may no longer describe current health.", "Inspect the FailedScheduling event's own message for the scheduler's exact reason (e.g. insufficient CPU/memory, volume topology) and correlate event time and target UID with current Pod status."
	switch category {
	case "node-affinity":
		explanation, next = "Scheduler could not place this Pod: no node currently matches its required node affinity/selector (FailedScheduling). Cause is unresolved.", "Check this Pod's spec.affinity.nodeAffinity/nodeSelector against the labels actually present on candidate nodes."
	case "pod-affinity":
		explanation, next = "Scheduler could not place this Pod: no node currently satisfies its required pod affinity rules (FailedScheduling). Cause is unresolved.", "Check this Pod's spec.affinity.podAffinity against the Pods and topology key it depends on being colocated with."
	case "pod-anti-affinity":
		explanation, next = "Scheduler could not place this Pod: placing it on any candidate node would violate a pod anti-affinity rule (FailedScheduling). Cause is unresolved.", "Check this Pod's (or its peers') spec.affinity.podAntiAffinity against how many replicas are being spread and how many nodes/zones are actually available."
	case "topology-spread":
		explanation, next = "Scheduler could not place this Pod: no node satisfies its topology spread constraints (FailedScheduling). Cause is unresolved.", "Check this Pod's spec.topologySpreadConstraints (maxSkew/whenUnsatisfiable) against the number of zones/nodes actually available."
	case "taint":
		explanation, next = "Scheduler could not place this Pod: every candidate node carries a taint this Pod does not tolerate (FailedScheduling). Cause is unresolved.", "Check candidate nodes' taints against this Pod's spec.tolerations, and whether the taint is itself intentional (e.g. a dedicated-node or drain taint)."
	case "autoscaler-limit":
		explanation, next = "Scheduler could not place this Pod and the node autoscaler cannot add capacity: every eligible node pool is at its configured limit (FailedScheduling). Cause is unresolved.", "Check the NodePool spec.limits (Karpenter) or the node group maximum size (Cluster Autoscaler) against current usage, and whether the limit is intentional (for example a pool paused to save cost)."
	case "node-pod-capacity":
		explanation, next = "Scheduler could not place this Pod: every candidate node already runs its maximum number of Pods (FailedScheduling: Too many pods). Cause is unresolved.", "Compare the nodes' allocatable pods (kubelet maxPods; on EKS also the per-instance ENI/IP limit or prefix delegation) with what runs there, and whether the node autoscaler can add nodes."
	case "autoscaler-no-compatible-pool":
		explanation, next = "Scheduler could not place this Pod and the node autoscaler found no node pool compatible with it (FailedScheduling). Cause is unresolved.", "Compare this Pod's nodeSelector, affinity and tolerations with the requirements and taints of the node pools (Karpenter NodePools) that should run it."
	}
	if latest != nil && autoscalerLimit {
		explanation += " The node autoscaler also reported every eligible node pool at its configured limit."
	}
	add("pod.unschedulable", "warning", explanation, next, e, refs...)
}

// scheduledNow reports whether a Pod is placed on a Node: its PodScheduled
// condition is True or, without conditions, it has left the Pending phase.
func scheduledNow(o domain.Observation) bool {
	for _, c := range o.Conditions {
		if c.Type == "PodScheduled" {
			return c.Status == "True"
		}
	}
	return o.Phase != "" && o.Phase != "Pending"
}

// pullingImage reports whether a container of the Pod waits on an image
// pull.
func pullingImage(o domain.Observation) bool {
	for _, c := range o.Containers {
		if c.Waiting == "ErrImagePull" || c.Waiting == "ImagePullBackOff" {
			return true
		}
	}
	return false
}

// eviction explains an eviction category (collect/kubernetes
// EvictionCategory) and what to do about it.
func eviction(category string) (why, next string) {
	switch category {
	case "ephemeral-storage-limit":
		return "its containers used more local disk (writable layer, logs and emptyDir volumes) than their ephemeral-storage limits allow", "Find what the containers write to local disk (log files, temporary files, emptyDir data); move data that grows to a volume sized for it, or raise resources.limits.ephemeral-storage if the use is expected."
	case "emptydir-limit":
		return "an emptyDir volume grew past its sizeLimit", "Find what writes to the emptyDir volume; move data that grows to a PersistentVolumeClaim, or raise the volume's sizeLimit if the use is expected."
	case "node-memory":
		return "its Node ran low on memory (MemoryPressure); Pods using more memory than they request are evicted first", "Compare the Pod's memory use with its request (k8g rightsize), and check what else uses memory on that Node (node.memory-pressure)."
	case "node-disk":
		return "its Node ran low on disk (DiskPressure)", "Check the Node's disk use (images, container logs, emptyDir volumes) and set ephemeral-storage requests and limits so the heaviest writers are bounded."
	case "node-inodes":
		return "its Node ran out of inodes (many small files on its disk)", "Find what creates many small files on that Node (container logs, emptyDir volumes, image layers) and bound it."
	case "node-pids":
		return "its Node ran low on process IDs (PIDPressure)", "Find the Pods that start many processes or threads on that Node, and set a Pod PID limit on the kubelet."
	}
	return "for a reason K8G does not recognize", "Read the eviction message in the Pod's status (kubectl describe pod) for the resource that ran short."
}

// exitCause explains a container's exit category (collect/kubernetes
// ExitCategory): what the container reported and what to do.
func exitCause(category string) (what, next string) {
	switch category {
	case "no-space":
		return `"no space left on device": a filesystem it writes to is full, either in bytes or in inodes (a volume of many small files can run out of inodes with bytes free)`, "Check free bytes and free inodes of every volume it writes: with --prometheus-endpoint K8G reports pvc.capacity-saturated and pvc.inodes-saturated; by hand, df -h and df -i inside the container. Delete or move the data, or give the volume more space."
	case "read-only-filesystem":
		return `"read-only file system": it writes to a path mounted read-only (readOnlyRootFilesystem, a read-only volume, or a volume the storage driver remounted read-only after an error)`, "Mount a writable emptyDir or volume at the path it writes, or check the storage driver for a volume it remounted read-only after a disk error."
	case "too-many-open-files":
		return `"too many open files": it reached its open file descriptor limit`, "Look for a descriptor leak (connections or files never closed) before raising the limit."
	}
	return "", ""
}

// eventBurst is how many Events the kubelet records for one object in a
// burst before its spam filter (client-go's EventCorrelator: 25, then one
// every five minutes) drops the rest, so a count at or past it is a lower
// bound and the last recorded time can be minutes old.
const eventBurst = 25

// probeFailures explains a Pod's Unhealthy events: how many failed
// probes, over how long, and whether the Pod is flapping, going in and
// out of service while it keeps running. The Events alone cannot tell:
// the kubelet stops recording them after a burst. The Ready condition
// can: a Pod not ready now whose readiness last changed well after the
// failures began came back and failed again. Flapping needs all of: no
// container restarted (so readiness, not liveness, is failing), at least
// three failures, the Pod not ready now, and its last Ready change at
// least 30 seconds after the first failure and within two minutes of
// the snapshot. A Pod ready again after failing is only said to be back.
func probeFailures(o domain.Observation, unhealthy []domain.Evidence, collectedAt time.Time) (explanation, next string) {
	var total int64
	var first, last time.Time
	for _, ev := range unhealthy {
		total += max(ev.Observation.EventCount, 1)
		if t, err := time.Parse(time.RFC3339, ev.Observation.EventFirstTime); err == nil && (first.IsZero() || t.Before(first)) {
			first = t
		}
		if t, err := time.Parse(time.RFC3339, ev.Observation.EventTime); err == nil && t.After(last) {
			last = t
		}
	}
	if first.IsZero() || last.Before(first) {
		first = last
	}
	restarted := false
	var probes []string
	for _, c := range o.Containers {
		restarted = restarted || c.Restarts > 0
		if c.LivenessProbeFailureThreshold > 0 || c.LivenessProbePeriodSeconds > 0 {
			probes = append(probes, fmt.Sprintf("%s (liveness probe: failureThreshold=%d, periodSeconds=%d, initialDelaySeconds=%d)", c.Name, c.LivenessProbeFailureThreshold, c.LivenessProbePeriodSeconds, c.LivenessProbeInitialDelaySeconds))
		}
	}
	span := "within a minute"
	if d := last.Sub(first); d >= time.Minute {
		span = "over about " + d.Round(time.Minute).String()
		span = strings.TrimSuffix(span, "0s")
	}
	explanation = fmt.Sprintf("The kubelet recorded %d failed probe(s) for this Pod %s (Unhealthy events from a liveness, readiness or startup probe).", total, span)
	if total >= eventBurst {
		explanation += fmt.Sprintf(" The kubelet stops recording Events for one object after a burst of about %d, so there may be more.", eventBurst)
	}
	next = "Inspect the probe's path/port/command against what the application actually serves, and whether failureThreshold/periodSeconds/initialDelaySeconds leave enough margin for slow startup or load."
	var readyChanged time.Time
	ready := ""
	for _, c := range o.Conditions {
		if c.Type == "Ready" {
			readyChanged, _ = time.Parse(time.RFC3339, c.LastTransitionTime)
			ready = c.Status
		}
	}
	recent := !first.IsZero() && readyChanged.After(first.Add(30*time.Second)) && !collectedAt.IsZero() && collectedAt.Sub(readyChanged) <= 2*time.Minute
	flapping := !restarted && total >= 3 && recent && ready == "False"
	switch {
	case flapping:
		explanation += " No container was restarted, and the Pod is out of service again after coming back since the failures began: it is flapping, going in and out of its Services' endpoints instead of staying down."
		next = "Find why the application stops answering its readiness probe at intervals (a worker restarting inside the container, pauses, a dependency timing out); periodSeconds and failureThreshold decide how fast the Pod leaves and rejoins its Services' endpoints."
	case !restarted && total >= 3 && recent && ready == "True":
		explanation += " The Pod is ready again, for under two minutes, after failing; one snapshot cannot tell whether it stays: a later scan that finds it out of service again shows flapping."
	default:
		explanation += " Cause is unresolved."
	}
	if len(probes) > 0 {
		explanation += " Configured liveness probe(s): " + strings.Join(probes, "; ") + "."
	}
	return explanation, next
}
