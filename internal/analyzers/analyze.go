package analyzers

import (
	"fmt"
	"sort"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
)

func Analyze(b domain.Bundle) domain.Report {
	r := domain.Report{SchemaVersion: domain.Version, Cluster: b.Cluster, Namespace: b.Namespace, Status: "complete", Findings: []domain.Finding{}, Coverage: b.Coverage, Evidence: b.Evidence, Topology: graph.Build(b), Remediation: "not_executed", Limitations: []string{"Read-only snapshot; no runtime enforcement or remediation.", "No logs, metrics, Secret data, cloud evidence or causal proof collected.", "Cluster identity hashes endpoint and CA; it is not an immutable cluster UID.", "Event history can expire; complete means requested lists completed, not complete operational visibility.", "Node edges are declared references; Node health was not collected."}}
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
