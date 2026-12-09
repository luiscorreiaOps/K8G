package analyzers

import (
	"fmt"
	"sort"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
)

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
		f := domain.Finding{ID: domain.Hash([]string{rule, e.Observation.Ref.Key(), explanation}), Analyzer: rule, AnalyzerVersion: "1", Severity: severity, Resource: e.Observation.Ref, EvidenceRefs: refs, Confidence: "high", Explanation: explanation, NextSteps: []string{next}, Completeness: r.Status, GitOpsManaged: domain.GitOpsManagedFromHashedLabels(e.Observation.Labels)}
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
				if c.Waiting == "CrashLoopBackOff" {
					add("pod.crash-loop", "warning", fmt.Sprintf("Container %s is in CrashLoopBackOff (%d restarts). Cause is unresolved.", c.Name, c.Restarts), "Inspect authorized previous container logs, probes and recent changes.", e)
				}
				if c.Terminated == "OOMKilled" || c.PreviousTermination == "OOMKilled" {
					add("pod.oom-killed", "warning", fmt.Sprintf("Container %s has an OOMKilled termination; memory limit: %s. This does not establish a memory leak.", c.Name, c.MemoryLimit), "Compare memory usage and limits before proposing resource changes.", e)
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
		case "Deployment", "StatefulSet", "DaemonSet":
			if o.Desired > o.Available {
				msg := fmt.Sprintf("%s has %d/%d available replicas; this may be a rollout in progress.", o.Ref.Kind, o.Available, o.Desired)
				if o.ObservedGeneration < o.Generation {
					msg += " Controller has not observed the current generation."
				}
				add("workload.unavailable", "warning", msg, "Inspect owned Pods and rollout conditions; do not infer a root cause from replica counts alone.", e)
			}
		case "PersistentVolumeClaim":
			if o.Phase == "Pending" {
				add("storage.pvc-pending", "warning", "PVC is Pending; binding/provisioning cause is unresolved.", "Inspect storage class, provisioner events and consumer scheduling.", e)
			}
		case "Job":
			for _, c := range o.Conditions {
				if c.Type == "Failed" && c.Status == "True" {
					add("job.failed", "warning", fmt.Sprintf("Job reached a Failed condition (%s); backoffLimit or activeDeadlineSeconds was exceeded. Cause is unresolved.", c.Reason), "Inspect Pod template, container logs and backoffLimit/activeDeadlineSeconds configuration.", e)
				}
			}
		case "HorizontalPodAutoscaler":
			for _, c := range o.Conditions {
				if c.Type == "ScalingActive" && c.Status == "False" {
					add("hpa.scaling-inactive", "warning", fmt.Sprintf("HorizontalPodAutoscaler is not actively scaling (%s); it is not currently adjusting replicas. Cause is unresolved.", c.Reason), "Verify the target's resource requests and that a metrics source (e.g. metrics-server) is installed and reachable.", e)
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
				if schedErr == nil && (succErr != nil || !succeeded.After(scheduled)) {
					add("cronjob.last-run-not-successful", "warning", fmt.Sprintf("CronJob's most recent scheduled run (lastScheduleTime=%s) has not recorded a success (lastSuccessfulTime=%q); it may still be in progress. Cause is unresolved.", o.LastScheduleTime, o.LastSuccessfulTime), "Inspect the most recent Job owned by this CronJob and its Pod logs before concluding the run failed.", e)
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
			// Node-specific normalize.go case was needed.
			for _, c := range o.Conditions {
				switch {
				case c.Type == "MemoryPressure" && c.Status == "True":
					add("node.memory-pressure", "warning", fmt.Sprintf("Node is under memory pressure (%s). Scheduling new Pods here may be refused or existing Pods evicted. Cause is unresolved.", c.Reason), "Inspect node-level memory usage and consider cordoning before further scheduling.", e)
				case c.Type == "DiskPressure" && c.Status == "True":
					add("node.disk-pressure", "warning", fmt.Sprintf("Node is under disk pressure (%s). Image pulls or new Pods may be refused. Cause is unresolved.", c.Reason), "Inspect node-level disk usage and image/container garbage collection.", e)
				case c.Type == "PIDPressure" && c.Status == "True":
					add("node.pid-pressure", "warning", fmt.Sprintf("Node is under PID pressure (%s); it may be unable to start new processes. Cause is unresolved.", c.Reason), "Inspect node-level process count and any runaway workload consuming PIDs.", e)
				case c.Type == "Ready" && c.Status != "True":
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
		case "Event":
			switch o.EventReason {
			case "FailedScheduling", "FailedMount", "FailedAttachVolume", "FailedCreate", "Unhealthy", "FailedBinding", "ProvisioningFailed":
				add("event.warning", "warning", "Observed "+o.EventReason+" event; category: "+o.EventCategory+". Historical evidence may no longer describe current health.", "Correlate event time and target UID with current workload status.", e)
			}
		}
	}
	sort.Slice(r.Findings, func(i, j int) bool { return r.Findings[i].ID < r.Findings[j].ID })
	return r
}
