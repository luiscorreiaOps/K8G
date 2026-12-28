// Package evaluator attaches bounded, deterministic hypotheses to inspected
// evidence. Event categories are supporting signals, never exclusive root causes.
package evaluator

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
)

// FreshnessWindow is the maximum age, relative to collection time, of an
// Event counted as supporting evidence, unless the failure is still being
// retried (see Ongoing).
const FreshnessWindow = 10 * time.Minute

// fresh reports whether an Event time lies within FreshnessWindow before
// collectedAt.
func fresh(eventTime string, collectedAt time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, eventTime)
	return err == nil && !at.After(collectedAt) && collectedAt.Sub(at) <= FreshnessWindow
}

// Ongoing returns the objects whose failure is still being retried: a
// fresh BackOff Event regards them, or (for Pods) a container waits in
// ImagePullBackOff, ErrImagePull or CrashLoopBackOff. The kubelet
// rate-limits repeated Events per object, so after the first minutes the
// Event that names the cause (a pull "not found", a failed liveness probe)
// stops updating while the failure continues; for these objects that older
// cause still describes it.
func Ongoing(evidence []domain.Evidence, collectedAt time.Time) map[string]bool {
	ongoing := map[string]bool{}
	for _, e := range evidence {
		o := e.Observation
		switch o.Ref.Kind {
		case "Event":
			if o.Regarding != nil && o.EventReason == "BackOff" && fresh(o.EventTime, collectedAt) {
				ongoing[o.Regarding.Key()] = true
			}
		case "Pod":
			for _, c := range o.Containers {
				if c.Waiting == "ImagePullBackOff" || c.Waiting == "ErrImagePull" || c.Waiting == "CrashLoopBackOff" {
					ongoing[o.Ref.Key()] = true
				}
			}
		}
	}
	return ongoing
}

// Supports reports whether an Event observation can support a hypothesis:
// it has a category, and it is fresh or regards an object in ongoing.
func Supports(o domain.Observation, collectedAt time.Time, ongoing map[string]bool) bool {
	if o.EventCategory == "" || o.EventCategory == "unclassified" {
		return false
	}
	if fresh(o.EventTime, collectedAt) {
		return true
	}
	at, err := time.Parse(time.RFC3339Nano, o.EventTime)
	return err == nil && !at.After(collectedAt) && o.Regarding != nil && ongoing[o.Regarding.Key()]
}

// MaxHypotheses bounds Evaluate's result; reaching it reports truncation.
const MaxHypotheses = 32

// Evaluate only considers evidence visited by the planner. Absence never refutes
// a hypothesis, even when list coverage is complete, because Events can expire.
func Evaluate(b domain.Bundle, r domain.Report, steps []domain.InvestigationStep) ([]domain.Hypothesis, bool) {
	allowed := map[string]bool{}
	for _, s := range steps {
		for _, id := range s.EvidenceRefs {
			allowed[id] = true
		}
	}
	events := map[string][]domain.Evidence{}
	unscheduled := map[string]bool{}
	podPVCNames := map[string][]string{}
	pvcFacts := map[string]pvcFact{}
	podProbeFacts := map[string]podProbeFact{}
	podNode := map[string]string{}
	unreadyNode := map[string]string{}
	visitedPods := map[string]bool{}
	exits := map[string]podExitFact{}
	podImageFacts := map[string]podImageFact{}
	podReady := map[string]podReadyFact{}
	podScheduled := map[string]string{}
	workloadDesired := map[string]int64{}
	// collectedPods holds every Pod in the bundle, visited or not. It is only
	// used to block a refutation: a Pod the planner did not visit may be the
	// one that cannot be scheduled.
	collectedPods := map[string]bool{}
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Pod" {
			collectedPods[e.Observation.Ref.Key()] = true
		}
		if !allowed[e.ID] {
			continue
		}
		o := e.Observation
		if o.Ref.Kind == "Node" {
			for _, c := range o.Conditions {
				if c.Type == "Ready" && c.Status != "True" && c.Status != "" {
					unreadyNode[o.Ref.Name] = e.ID
				}
			}
		}
		if o.Ref.Kind == "Pod" && o.Node != "" {
			podNode[o.Ref.Key()] = o.Node
		}
		if workloadKinds[o.Ref.Kind] && o.Desired > 0 {
			workloadDesired[o.Ref.Key()] = o.Desired
		}
		if o.Ref.Kind == "Pod" {
			visitedPods[o.Ref.Key()] = true
			if fact, ok := podExits(e); ok {
				exits[o.Ref.Key()] = fact
			}
			for _, condition := range o.Conditions {
				if condition.Type == "PodScheduled" && condition.Status == "False" {
					unscheduled[o.Ref.Key()] = true
				}
				// A Pod the scheduler placed is a positive observation, not
				// the absence of a negative one: it refutes a hypothesis that
				// says scheduling is blocked right now.
				if condition.Type == "PodScheduled" && condition.Status == "True" {
					podScheduled[o.Ref.Key()] = e.ID
				}
			}
			if fact, ok := podImages(e); ok {
				podImageFacts[o.Ref.Key()] = fact
			}
			for _, condition := range o.Conditions {
				if condition.Type == "Ready" && condition.Status != "" {
					podReady[o.Ref.Key()] = podReadyFact{ID: e.ID, Ready: condition.Status == "True"}
				}
			}
			if len(o.PVCNames) > 0 {
				podPVCNames[o.Ref.Key()] = o.PVCNames
			}
			anyReadyObserved, anyReadyFalse, allReady := false, false, true
			for _, c := range o.Containers {
				if c.Ready == "" {
					continue
				}
				anyReadyObserved = true
				allReady = allReady && c.Ready == "True"
				// Only a container that has a probe can be held back by one;
				// a crashing container without probes is also not Ready.
				if c.Ready == "False" && c.Probed {
					anyReadyFalse = true
				}
			}
			if anyReadyObserved {
				podProbeFacts[o.Ref.Key()] = podProbeFact{ID: e.ID, AnyReadyFalse: anyReadyFalse, AllReady: allReady}
			}
		}
		if o.Ref.Kind == "Event" && o.Regarding != nil {
			key := o.Regarding.Key()
			events[key] = append(events[key], e)
		}
		if o.Ref.Kind == "PersistentVolumeClaim" && o.Phase != "" {
			pvcFacts[o.Ref.Namespace+"\x00"+o.Ref.Name] = pvcFact{ID: e.ID, Phase: o.Phase}
		}
	}
	var visited []domain.Evidence
	for _, e := range b.Evidence {
		if allowed[e.ID] {
			visited = append(visited, e)
		}
	}
	ongoing := Ongoing(visited, b.CollectedAt)
	candidates := map[string][]string{
		"pod.image-pull":                {"registry-auth", "image-not-found", "transport-timeout", "dns"},
		"pod.pending":                   {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "autoscaler-limit", "node-affinity", "pod-affinity", "pod-anti-affinity", "topology-spread", "node-pod-capacity"},
		"pod.crash-loop":                {"probe-failure", CategoryOOMKilled, CategoryApplicationExit},
		"pod.oom-killed":                {CategoryOOMKilled},
		"pod.container-config-error":    {CategoryMissingConfig},
		"workload.unavailable":          {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "autoscaler-limit", "node-affinity", "pod-affinity", "pod-anti-affinity", "topology-spread", "node-pod-capacity", "mount", "registry-auth", "image-not-found", "probe-failure", CategoryMissingConfig},
		"workload.replicas-not-created": {"insufficient-cpu", "insufficient-memory", "unbound-pvc", "taint", "autoscaler-limit", "node-affinity", "pod-affinity", "pod-anti-affinity", "topology-spread", "node-pod-capacity"},
	}
	result := []domain.Hypothesis{}
	seen := map[string]bool{}
	findings := append([]domain.Finding(nil), r.Findings...)
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	// The scheduling runbook reads Events first, so with a one-step budget
	// the Pod's own PodScheduled condition may not have been visited. The
	// pod.unschedulable finding (from its FailedScheduling Events) then
	// stands in for it; a visited Pod status always decides.
	unschedulableFinding := map[string]bool{}
	for _, f := range findings {
		if f.Analyzer == "pod.unschedulable" {
			unschedulableFinding[f.Resource.Key()] = true
		}
	}
	for _, f := range findings {
		if key := f.Resource.Key(); f.Analyzer == "pod.pending" && !unscheduled[key] && (visitedPods[key] || !unschedulableFinding[key]) {
			continue
		}
		// A workload's Events rarely carry the cause; its Pods' do (for
		// example FailedScheduling, Unhealthy, Failed pulls). Workload
		// findings also read the Events of the Pods and ReplicaSets below it.
		related := eventsFor(f.Resource, events, r.Topology)
		if unready := unreadyNodesFor(f.Resource, podNode, unreadyNode, r.Topology); len(unready) > 0 && (f.Analyzer == "workload.unavailable" || f.Analyzer == "pod.not-ready" || f.Analyzer == "pod.crash-loop") {
			id := domain.Hash([]string{"node-hypothesis-v1", f.Resource.Key()})
			if !seen[id] {
				seen[id] = true
				if len(result) == MaxHypotheses {
					return result, true
				}
				result = append(result, domain.Hypothesis{ID: id, Resource: f.Resource, Category: CategoryNodeNotReady, State: "independently-confirmed", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{}, ConfirmingEvidenceRefs: unready, Explanation: "A Node this resource's Pods run on is not Ready; their status may be stale and they will be evicted. Correlation with the Node's state, not causal proof."})
			}
		}
		if f.Analyzer == "service.no-endpoints" {
			for _, h := range serviceEndpointHypotheses(f, r.Topology, podReady, visitedPods, collectedPods, podsComplete(b)) {
				if text := stateExplanation(h.Category, f.Resource.Kind, len(h.ContradictingEvidenceRefs) > 0, len(h.ConfirmingEvidenceRefs) > 0); text != "" {
					h.Explanation = text
				}
				if seen[h.ID] {
					continue
				}
				seen[h.ID] = true
				if len(result) == MaxHypotheses {
					return result, true
				}
				result = append(result, h)
			}
		}
		for _, category := range candidates[f.Analyzer] {
			id := domain.Hash([]string{"event-hypothesis-v1", f.Resource.Key(), category})
			if seen[id] {
				continue
			}
			seen[id] = true
			if len(result) == MaxHypotheses {
				return result, true
			}
			h := domain.Hypothesis{ID: id, Resource: f.Resource, Category: category, State: "insufficient-evidence", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{}, Explanation: "Related event category is a supporting signal, not causal proof; alternatives may coexist."}
			for _, e := range related {
				if e.Observation.EventCategory != category {
					continue
				}
				if !Supports(e.Observation, b.CollectedAt, ongoing) {
					h.ExcludedEvidenceRefs = append(h.ExcludedEvidenceRefs, e.ID)
					continue
				}
				h.EvidenceRefs = append(h.EvidenceRefs, e.ID)
			}
			sort.Strings(h.EvidenceRefs)
			sort.Strings(h.ExcludedEvidenceRefs)
			if category == "unbound-pvc" && f.Resource.Kind == "Pod" {
				h.ContradictingEvidenceRefs, h.ConfirmingEvidenceRefs = pvcBoundnessEvidence(f.Resource, podPVCNames[f.Resource.Key()], pvcFacts)
			}
			if category == "probe-failure" && f.Resource.Kind == "Pod" {
				h.ContradictingEvidenceRefs, h.ConfirmingEvidenceRefs = probeFailureEvidence(f.Resource, podProbeFacts)
			}
			if imagePullCategories[category] && f.Resource.Kind == "Pod" {
				h.ContradictingEvidenceRefs, h.ConfirmingEvidenceRefs = imagePullEvidence(f.Resource, podImageFacts, len(h.EvidenceRefs) > 0)
			}
			if schedulingBlockerCategories[category] {
				h.ContradictingEvidenceRefs, h.ConfirmingEvidenceRefs = schedulingBlockerEvidence(f.Resource, podScheduled, unscheduled, visitedPods, collectedPods, workloadDesired, r.Topology)
			}
			if text := stateExplanation(category, f.Resource.Kind, len(h.ContradictingEvidenceRefs) > 0, len(h.ConfirmingEvidenceRefs) > 0); text != "" {
				h.Explanation = text
			}
			if fact, ok := exits[f.Resource.Key()]; ok && f.Resource.Kind == "Pod" {
				switch {
				case category == CategoryOOMKilled && len(fact.OOM) > 0:
					h.ConfirmingEvidenceRefs = []string{fact.ID}
					h.Explanation = fmt.Sprintf("Container(s) %s were terminated with reason OOMKilled: they reached their memory limit. This does not establish a memory leak.", strings.Join(fact.OOM, ", "))
				case category == CategoryMissingConfig && len(fact.Config) > 0:
					h.ConfirmingEvidenceRefs = []string{fact.ID}
					h.Explanation = fmt.Sprintf("Container(s) %s wait with CreateContainerConfigError: the kubelet cannot build them from a ConfigMap, Secret or key they reference. Which one is in the kubelet's Event message, which K8G does not collect.", strings.Join(fact.Config, ", "))
				case category == CategoryApplicationExit && len(fact.Exited) > 0:
					h.ConfirmingEvidenceRefs = []string{fact.ID}
					h.Explanation = fmt.Sprintf("Container(s) %s exited on their own (reason Error or Completed) and configure no probe that could have killed them: the process ended. Its logs (k8g logs) hold the exit cause.", strings.Join(fact.Exited, ", "))
				}
			}
			switch {
			case len(h.ContradictingEvidenceRefs) > 0:
				h.State = "contradicted"
			case len(h.ConfirmingEvidenceRefs) > 0:
				h.State = "independently-confirmed"
			case len(h.EvidenceRefs) > 0:
				h.State = "supporting-event-observed"
			case len(h.ExcludedEvidenceRefs) > 0:
				h.State = "event-time-unusable"
			}
			result = append(result, h)
		}
	}
	// One "recent-change" hypothesis per ownership root of a failing
	// finding when internal/changes finds changes before its first failure
	// signal. Like Event categories, it counts only change evidence the
	// planner visited, and its Confidence is capped (see confidence).
	roots := map[string]bool{}
	var set *changes.Set
	for _, f := range findings {
		if (f.Severity != "warning" && f.Severity != "critical") || f.Analyzer == changes.Rule {
			continue
		}
		if set == nil {
			set = changes.NewSet(b, r.Topology, r.Findings)
		}
		root := set.Root(f.Resource.Key())
		if roots[root] {
			continue
		}
		roots[root] = true
		view := set.ForTarget(root, changes.DefaultWindow)
		if view == nil {
			continue
		}
		relevant := set.Suspects(view)
		later := set.Later(view)
		if len(relevant) == 0 && len(later) == 0 {
			continue
		}
		if len(result) == MaxHypotheses {
			return result, true
		}
		h := domain.Hypothesis{ID: domain.Hash([]string{"change-hypothesis-v1", root}), Resource: view.Root, Category: CategoryRecentChange, State: "insufficient-evidence", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{}}
		if len(relevant) == 0 {
			// Every change found landed after the failure had already been
			// observed. That refutes the hypothesis only when the evidence
			// covers the whole window before the failure: with expired
			// Events, a coverage gap or a dependency not collected, a
			// change that did precede it may simply not be visible, and a
			// refutation never comes from missing evidence. The later
			// changes stay listed under recentChanges.afterFailure.
			if len(view.Limitations) > 0 {
				continue
			}
			// The observation that decides it is the first occurrence of
			// the failure signal itself, not its latest.
			h.State = "contradicted"
			h.Explanation = fmt.Sprintf("No change to this workload or what it depends on preceded its first failure signal (%s). The %d change(s) found within %s all landed after it, so none of them can explain it; the workload was already failing when they arrived (investigation.recentChanges.afterFailure).", view.FirstFailureAt, len(later), view.Window)
			h.ContradictingEvidenceRefs = append(h.ContradictingEvidenceRefs, view.FirstFailureEvidenceRefs...)
			sort.Strings(h.ContradictingEvidenceRefs)
			result = append(result, h)
			continue
		}
		view.Changes = relevant
		closest := view.Changes[len(view.Changes)-1]
		h.Explanation = fmt.Sprintf("%d change(s) to this workload or what it depends on preceded its first failure signal within %s, the closest %s before (investigation.recentChanges). Timing is a supporting signal, not causal proof.", len(view.Changes), view.Window, time.Duration(closest.BeforeFailureSeconds)*time.Second)
		visited := map[string]bool{}
		for _, c := range view.Changes {
			for _, id := range c.EvidenceRefs {
				if allowed[id] && !visited[id] {
					visited[id] = true
					h.EvidenceRefs = append(h.EvidenceRefs, id)
				}
			}
		}
		sort.Strings(h.EvidenceRefs)
		if len(h.EvidenceRefs) > 0 {
			h.State = "supporting-event-observed"
		}
		result = append(result, h)
	}
	return result, false
}

// CategoryOOMKilled and CategoryApplicationExit are crash causes read from
// the Pod's own container status, not from Events: the kubelet records
// OOMKilled, and a container without probes that terminates with Error or
// Completed ended by itself. Without a visited Pod status they stay
// insufficient-evidence.
const (
	CategoryOOMKilled       = "oom-killed"
	CategoryApplicationExit = "application-exit"
)

// CategoryMissingConfig is a Pod whose containers cannot be created from
// the ConfigMaps, Secrets or keys they reference, read from the Pod's own
// container status (CreateContainerConfigError).
const CategoryMissingConfig = "missing-config"

// statusCategories are confirmed by an observed status rather than by an
// Event; one such observation counts like one fresh supporting signal
// (see confidence).
var statusCategories = map[string]bool{CategoryOOMKilled: true, CategoryApplicationExit: true, CategoryNodeNotReady: true, CategoryMissingConfig: true}

// podExitFact lists a Pod's restarted containers by how they last ended.
type podExitFact struct {
	ID     string
	OOM    []string
	Exited []string
	Config []string
}

// podExits reads a visited Pod's container states. Only restarted or
// back-off containers count, so an init container that completed normally
// is never an "exit".
func podExits(e domain.Evidence) (podExitFact, bool) {
	fact := podExitFact{ID: e.ID}
	for _, c := range e.Observation.Containers {
		if c.Waiting == "CreateContainerConfigError" {
			fact.Config = append(fact.Config, c.Name)
			continue
		}
		if c.Restarts == 0 && c.Waiting != "CrashLoopBackOff" {
			continue
		}
		last := c.Terminated
		if last == "" {
			last = c.PreviousTermination
		}
		switch {
		case c.Terminated == "OOMKilled" || c.PreviousTermination == "OOMKilled":
			fact.OOM = append(fact.OOM, c.Name)
		case (last == "Error" || last == "Completed") && !c.Probed:
			fact.Exited = append(fact.Exited, c.Name)
		}
	}
	return fact, len(fact.OOM)+len(fact.Exited)+len(fact.Config) > 0
}

// CategoryRecentChange is the Hypothesis category for changes that preceded
// the first failure signal (internal/changes): a bad rollout, a cordoned
// Node, a rescale or a GitOps apply. Its EvidenceRefs are the visited change
// observations.
const CategoryRecentChange = "recent-change"

// recentChangeMaxConfidence caps a "recent-change" hypothesis below
// ProbableCauseThreshold: timing alone never makes a probable cause nor
// stops the adaptive planner early.
const recentChangeMaxConfidence = 0.6

// pvcFact is a PersistentVolumeClaim's observed Phase.
type pvcFact struct {
	ID    string
	Phase string
}

// pvcBoundnessEvidence checks an "unbound-pvc" hypothesis on a Pod against
// the observed Phase of each of its PVCs (matched by namespace and name):
// any claim "Pending" independently confirms it, and only every claim
// observed and "Bound" contradicts it. One Bound claim says nothing about
// the Pod's other claims, and a Pending one is exactly what holds the Pod,
// so a mix confirms; an unobserved claim or any other phase leaves the set
// incomplete and refutes nothing.
func pvcBoundnessEvidence(resource domain.ResourceRef, pvcNames []string, pvcFacts map[string]pvcFact) (contradicting, confirming []string) {
	complete := len(pvcNames) > 0
	for _, name := range pvcNames {
		fact, ok := pvcFacts[resource.Namespace+"\x00"+name]
		if !ok {
			complete = false
			continue
		}
		switch fact.Phase {
		case "Bound":
			contradicting = append(contradicting, fact.ID)
		case "Pending":
			confirming = append(confirming, fact.ID)
		default:
			complete = false
		}
	}
	if len(confirming) > 0 {
		sort.Strings(confirming)
		return nil, confirming
	}
	if !complete {
		return nil, nil
	}
	sort.Strings(contradicting)
	return contradicting, nil
}

// stateExplanation says why the observed state contradicts or confirms a
// hypothesis, for the categories checked against it. The default text
// speaks of a supporting Event, which is wrong once the collected state
// itself has decided: a reader must see why a candidate was ruled out or
// confirmed, not a sentence about Events. Contradicting wins, as it does
// for the state. "" keeps the default.
func stateExplanation(category, kind string, contradicted, confirmed bool) string {
	if !contradicted && !confirmed {
		return ""
	}
	switch {
	case category == CategorySelectorMismatch:
		if contradicted {
			return "This Service selects at least one observed Pod, so its selector does match something (contradictingEvidenceRefs). The endpoints are missing for another reason."
		}
		return "The Pod list of this namespace was complete and no Pod carries the labels this Service selects, so it matches nothing (confirmingEvidenceRefs)."
	case category == CategoryEndpointsNotReady:
		if contradicted {
			return "Every Pod this Service selects that was observed reports Ready, so readiness is not what leaves it without endpoints (contradictingEvidenceRefs). Look at endpoint reconciliation."
		}
		return "A Pod this Service selects reports Ready False, so no endpoint is published for it (confirmingEvidenceRefs)."
	case category == "unbound-pvc":
		if contradicted {
			return "Every PersistentVolumeClaim this Pod mounts is Bound, so an unbound claim does not hold it now (contradictingEvidenceRefs). An earlier Event may be stale."
		}
		return "A PersistentVolumeClaim this Pod mounts is Pending, so the Pod cannot start until it binds (confirmingEvidenceRefs)."
	case category == "probe-failure":
		if contradicted {
			return "Every container of this Pod reports Ready now, so a failing probe does not keep it out of service (contradictingEvidenceRefs). An earlier Event may be stale."
		}
		return "A container of this Pod that configures a probe reports Ready False, so its probe fails now (confirmingEvidenceRefs). The Event names which probe and why."
	case imagePullCategories[category]:
		if contradicted {
			return "Every container of this Pod is running, so its images were pulled and a pull failure is not current (contradictingEvidenceRefs). An earlier Event may be stale."
		}
		return "A container of this Pod waits on its image pull and an Event names this cause, so the pull fails now for this reason (confirmingEvidenceRefs)."
	case schedulingBlockerCategories[category] && contradicted:
		if kind == "Pod" {
			return "This Pod is scheduled onto a Node, so the scheduler is not blocked by this constraint for it (contradictingEvidenceRefs). An earlier FailedScheduling Event may be stale."
		}
		return "Every Pod this workload wants was observed scheduled onto a Node, so the scheduler is not blocked by this constraint for it (contradictingEvidenceRefs). An earlier FailedScheduling Event may be stale."
	}
	return ""
}

// podProbeFact is a Pod's container readiness, recorded only when at least
// one container reported Ready, so silence is never read as healthy.
type podProbeFact struct {
	ID            string
	AnyReadyFalse bool
	AllReady      bool
}

// probeFailureEvidence checks a "probe-failure" hypothesis on a Pod against
// its container Ready status, a source independent of the Event: any
// container that configures a probe and reports Ready "False" confirms it;
// all reported containers Ready contradicts it; anything else (including a
// not-ready container without probes) counts as neither.
func probeFailureEvidence(resource domain.ResourceRef, podProbeFacts map[string]podProbeFact) (contradicting, confirming []string) {
	fact, ok := podProbeFacts[resource.Key()]
	if !ok {
		return nil, nil
	}
	if fact.AnyReadyFalse {
		return nil, []string{fact.ID}
	}
	if fact.AllReady {
		return []string{fact.ID}, nil
	}
	return nil, nil
}

// A container's termination reason deliberately refutes nothing. Only the
// last and previous terminated states are collected, so "no observed
// termination reported OOMKilled" does not mean an earlier restart was not
// OOMKilled, and podExits leaves a probed container that exited with Error
// unclassified. Both directions would refute from missing evidence, which
// the Hypothesis contract forbids; termination reasons only confirm.
//
// imagePullCategories are the Event categories that say a container's image
// could not be pulled. They share one independent check: what the Pod's
// containers are doing now.
var imagePullCategories = map[string]bool{"registry-auth": true, "image-not-found": true, "transport-timeout": true, "dns": true}

// schedulingBlockerCategories are the Event categories that say the
// scheduler could not place a Pod. "unbound-pvc" is excluded (pvcBoundness
// checks the PVC itself, which is more specific) and so is "mount": a volume
// mount fails after the Pod is already scheduled, so being scheduled does
// not refute it.
var schedulingBlockerCategories = map[string]bool{
	"insufficient-cpu":    true,
	"insufficient-memory": true,
	"taint":               true,
	"autoscaler-limit":    true,
	"node-affinity":       true,
	"pod-affinity":        true,
	"pod-anti-affinity":   true,
	"topology-spread":     true,
	"node-pod-capacity":   true,
}

// podImageFact is what a Pod's containers report about their images,
// recorded only when at least one container's state was observed, so
// silence is never read as a running image.
type podImageFact struct {
	ID string
	// AnyImageWaiting is true when a container waits with an image-pull
	// reason.
	AnyImageWaiting bool
	// AllRunning is true when every container in the Pod is neither waiting
	// nor terminated: their images resolved and their processes started. A
	// container whose state was not collected makes it false, because "the
	// images resolved" cannot be claimed about a container nobody looked at.
	AllRunning bool
}

// imageWaitingReasons are the kubelet waiting reasons that mean the image
// itself could not be obtained.
var imageWaitingReasons = map[string]bool{"ImagePullBackOff": true, "ErrImagePull": true, "ErrImageNeverPull": true, "InvalidImageName": true, "ImageInspectError": true, "RegistryUnavailable": true}

// podImages reads one Pod observation into a podImageFact. Init containers
// count: an init container that cannot pull blocks the Pod as much as a
// regular one.
func podImages(e domain.Evidence) (podImageFact, bool) {
	fact := podImageFact{ID: e.ID, AllRunning: true}
	observed := false
	for _, c := range e.Observation.Containers {
		if c.Waiting == "" && c.Terminated == "" && c.Ready == "" {
			// Nothing about this container's state was collected, so the Pod
			// cannot be called fully running: the container nobody observed
			// could be the one that cannot pull.
			fact.AllRunning = false
			continue
		}
		observed = true
		if imageWaitingReasons[c.Waiting] {
			fact.AnyImageWaiting = true
		}
		if c.Waiting != "" || c.Terminated != "" {
			fact.AllRunning = false
		}
	}
	return fact, observed
}

// imagePullEvidence checks an image-pull hypothesis on a Pod against what
// its containers report now, a source independent of the Event: every
// container running (image resolved, process started) contradicts it, and a
// container waiting with an image-pull reason confirms it, but only when a
// supporting Event names this category. The waiting reason says the pull
// fails, not why: the four image-pull categories share it, so on its own it
// would confirm registry-auth, image-not-found, transport-timeout and dns at
// once. The Event names the cause; the container state confirms it is
// current. Anything else counts as neither.
func imagePullEvidence(resource domain.ResourceRef, podImageFacts map[string]podImageFact, eventNamesCategory bool) (contradicting, confirming []string) {
	fact, ok := podImageFacts[resource.Key()]
	if !ok {
		return nil, nil
	}
	if fact.AnyImageWaiting {
		if !eventNamesCategory {
			return nil, nil
		}
		return nil, []string{fact.ID}
	}
	if fact.AllRunning {
		return []string{fact.ID}, nil
	}
	return nil, nil
}

// schedulingBlockerEvidence checks a scheduling-blocker hypothesis against
// the PodScheduled condition of the Pods it concerns, a source independent
// of the FailedScheduling Event: the scheduler cannot be unable to place
// Pods it has placed.
//
// For a Pod, its own PodScheduled "True" contradicts the hypothesis. For a
// workload, every Pod must be accounted for before the hypothesis can be
// refuted: a Deployment whose three observed Pods are scheduled says nothing
// about two replicas that were never created, and those missing replicas are
// exactly what a scheduling blocker produces. So the contradiction needs the
// workload's desired replica count, at least that many observed Pods, and
// every one of them scheduled. Partial coverage therefore refutes nothing:
// a Pod of the workload that was collected but not visited (a rollout's new
// Pod, say, while the old ones still fill the count) leaves the set
// incomplete.
//
// It never confirms: PodScheduled "False" is what produced the finding in
// the first place, so reading it back would confirm the hypothesis with its
// own evidence.
func schedulingBlockerEvidence(resource domain.ResourceRef, podScheduled map[string]string, unscheduled, visitedPods, collectedPods map[string]bool, workloadDesired map[string]int64, g domain.Graph) (contradicting, confirming []string) {
	key := resource.Key()
	if resource.Kind == "Pod" {
		if id, ok := podScheduled[key]; ok {
			return []string{id}, nil
		}
		return nil, nil
	}
	if !workloadKinds[resource.Kind] {
		return nil, nil
	}
	desired, ok := workloadDesired[key]
	if !ok {
		return nil, nil
	}
	var ids []string
	for k := range graph.Related(g, key) {
		if !visitedPods[k] {
			if collectedPods[k] {
				return nil, nil
			}
			continue
		}
		if unscheduled[k] {
			return nil, nil
		}
		id, scheduled := podScheduled[k]
		if !scheduled {
			// A Pod whose PodScheduled condition was not observed leaves the
			// set incomplete.
			return nil, nil
		}
		ids = append(ids, id)
	}
	if len(ids) < int(desired) {
		return nil, nil
	}
	sort.Strings(ids)
	return ids, nil
}

// correlatedTraceIDBoost is added when CorrelatedTraceIDs is non-empty. It
// is smaller than the gain from one fresh Event: trace corroboration from
// external backends is weaker than an Event collected from the cluster.
const correlatedTraceIDBoost = 0.2

// independentConfirmationBoost is added when ConfirmingEvidenceRefs is
// non-empty: one additional in-cluster source agreeing with the Event.
const independentConfirmationBoost = 0.15

// confidence is a bounded, deterministic score of fresh supporting
// evidence, never a claim of proof. Absence of evidence or stale events
// never push it to zero: no evidence keeps a non-zero floor, stale events
// score slightly higher, and each fresh event raises it, capped at 1.
func confidence(h domain.Hypothesis) float64 {
	// A contradicting fact is positive evidence, not absence, so it
	// overrides everything else.
	if len(h.ContradictingEvidenceRefs) > 0 {
		return 0
	}
	var c float64
	// For status categories the status observation is the primary signal,
	// so it counts as one fresh signal rather than as a boost.
	statusOnly := len(h.EvidenceRefs) == 0 && len(h.ConfirmingEvidenceRefs) > 0 && statusCategories[h.Category]
	switch {
	case statusOnly:
		c = 0.7
	case len(h.EvidenceRefs) > 0:
		c = 0.55 + 0.15*float64(len(h.EvidenceRefs))
	case len(h.ExcludedEvidenceRefs) > 0:
		c = 0.25
	default:
		c = 0.1
	}
	if len(h.ConfirmingEvidenceRefs) > 0 && !statusOnly {
		c += independentConfirmationBoost
	}
	if len(h.CorrelatedTraceIDs) > 0 {
		c += correlatedTraceIDBoost
	}
	if c > 1 {
		c = 1
	}
	if h.Category == CategoryRecentChange && c > recentChangeMaxConfidence {
		c = recentChangeMaxConfidence
	}
	return c
}

// RoleCorrelation and RoleProbableCause are the only values of
// domain.Hypothesis.Role assigned here.
const RoleCorrelation = "correlation"
const RoleProbableCause = "probable-cause"

// ProbableCauseThreshold is the Confidence needed for RoleProbableCause.
// The planner's adaptive early stop uses the same constant.
const ProbableCauseThreshold = 0.85

func role(h domain.Hypothesis) string {
	if h.Confidence >= ProbableCauseThreshold {
		return RoleProbableCause
	}
	return RoleCorrelation
}

// AttachExternalProbes records in ExternalProbeRefs which successful probes
// returned a line containing the hypothesis's Resource.Name. It is a plain
// substring check: free-text lines are not classified into categories.
// Confidence and Role are unchanged, since a mention shows relevance, not
// proof. hyps is not modified.
func AttachExternalProbes(hyps []domain.Hypothesis, probes []domain.ExternalProbeResult) []domain.Hypothesis {
	if len(probes) == 0 {
		return hyps
	}
	out := make([]domain.Hypothesis, len(hyps))
	copy(out, hyps)
	for i := range out {
		name := out[i].Resource.Name
		if name == "" {
			continue
		}
		refs := map[string]bool{}
		for _, p := range probes {
			if p.Err != "" {
				continue
			}
			for _, line := range p.Lines {
				if strings.Contains(line, name) {
					refs[p.Probe] = true
					break
				}
			}
		}
		if len(refs) == 0 {
			continue
		}
		out[i].ExternalProbeRefs = make([]string, 0, len(refs))
		for probe := range refs {
			out[i].ExternalProbeRefs = append(out[i].ExternalProbeRefs, probe)
		}
		sort.Strings(out[i].ExternalProbeRefs)
	}
	return out
}

// traceIDPattern matches a 32-hex-character trace ID (W3C Trace Context) or
// a 16-character one (legacy Jaeger). Word boundaries prevent matching part
// of a longer hex run such as an image digest.
var traceIDPattern = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{16}\b`)

// traceIDWindowTolerance is the slack allowed when comparing two probes'
// [Start, End] windows, since concurrent backends do not answer at the
// same instant.
const traceIDWindowTolerance = 2 * time.Minute

// windowsOverlap reports whether a and b's windows are within
// traceIDWindowTolerance of each other. A zero Start or End is treated as
// unbounded, so missing window data does not prevent correlation.
func windowsOverlap(a, b domain.ExternalProbeResult) bool {
	if a.Start.IsZero() || a.End.IsZero() || b.Start.IsZero() || b.End.IsZero() {
		return true
	}
	return !a.Start.Add(-traceIDWindowTolerance).After(b.End) && !b.Start.Add(-traceIDWindowTolerance).After(a.End)
}

// CorrelateByTraceID finds trace IDs seen in lines from at least two
// different successful probes with overlapping windows, e.g. a traces and a
// logs probe describing the same request. Each such ID that appears on a
// line containing a hypothesis's Resource.Name is recorded in its
// CorrelatedTraceIDs, which, unlike ExternalProbeRefs, raises Confidence.
// hyps is not modified.
func CorrelateByTraceID(hyps []domain.Hypothesis, probes []domain.ExternalProbeResult) []domain.Hypothesis {
	if len(probes) < 2 {
		return hyps
	}
	type hit struct {
		probeIdx int
		line     string
	}
	byTraceID := map[string][]hit{}
	for pi, p := range probes {
		if p.Err != "" {
			continue
		}
		for _, line := range p.Lines {
			for _, id := range traceIDPattern.FindAllString(line, -1) {
				byTraceID[id] = append(byTraceID[id], hit{probeIdx: pi, line: line})
			}
		}
	}
	corroborated := map[string]bool{}
	for id, hits := range byTraceID {
		for i := range hits {
			for j := i + 1; j < len(hits); j++ {
				if hits[i].probeIdx == hits[j].probeIdx {
					continue
				}
				if windowsOverlap(probes[hits[i].probeIdx], probes[hits[j].probeIdx]) {
					corroborated[id] = true
				}
			}
		}
	}
	if len(corroborated) == 0 {
		return hyps
	}
	out := make([]domain.Hypothesis, len(hyps))
	copy(out, hyps)
	for i := range out {
		name := out[i].Resource.Name
		if name == "" {
			continue
		}
		ids := map[string]bool{}
		for id, hits := range byTraceID {
			if !corroborated[id] {
				continue
			}
			for _, h := range hits {
				if strings.Contains(h.line, name) {
					ids[id] = true
					break
				}
			}
		}
		if len(ids) == 0 {
			continue
		}
		out[i].CorrelatedTraceIDs = make([]string, 0, len(ids))
		for id := range ids {
			out[i].CorrelatedTraceIDs = append(out[i].CorrelatedTraceIDs, id)
		}
		sort.Strings(out[i].CorrelatedTraceIDs)
	}
	return out
}

// CorrelateConnectivityPath builds an end-to-end diagnosis from
// --probe-connectivity-path hops, i.e. probes named
// connectivity.ConnectivityPathHopPrefix plus a 1-based index. It returns
// nil when there are no hops. The path is healthy only if every hop is
// reachable; otherwise the first failing hop in order is reported, and
// later reachable hops do not change that. A probe error is reported as
// connectivity.StatusError.
func CorrelateConnectivityPath(probes []domain.ExternalProbeResult) *domain.ConnectivityPathDiagnosis {
	type indexedHop struct {
		idx int
		p   domain.ExternalProbeResult
	}
	var hops []indexedHop
	for _, p := range probes {
		if !strings.HasPrefix(p.Probe, connectivity.ConnectivityPathHopPrefix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(p.Probe, connectivity.ConnectivityPathHopPrefix))
		if err != nil {
			continue
		}
		hops = append(hops, indexedHop{idx: n, p: p})
	}
	if len(hops) == 0 {
		return nil
	}
	sort.Slice(hops, func(i, j int) bool { return hops[i].idx < hops[j].idx })

	diag := &domain.ConnectivityPathDiagnosis{Healthy: true}
	var brokenStatus connectivity.Status
	var brokenDetail string
	for _, h := range hops {
		var status connectivity.Status
		var detail string
		if h.p.Err != "" {
			status, detail = connectivity.StatusError, h.p.Err
		} else {
			status, detail = connectivity.ParseResultLine(strings.Join(h.p.Lines, "\n"))
		}
		diag.Hops = append(diag.Hops, domain.ConnectivityPathHop{
			Index:  h.idx,
			Query:  h.p.Query,
			Status: string(status),
			Detail: detail,
		})
		if diag.Healthy && status != connectivity.StatusReachable {
			diag.Healthy = false
			diag.BrokenAtHop = h.idx
			brokenStatus, brokenDetail = status, detail
		}
	}
	if diag.Healthy {
		diag.Explanation = fmt.Sprintf("all %d hop(s) reported reachable: the probed path is healthy end-to-end", len(diag.Hops))
	} else {
		diag.Explanation = fmt.Sprintf("hop %d reported %s (%s); every earlier hop in the path was confirmed reachable, so the path breaks at or before hop %d", diag.BrokenAtHop, brokenStatus, brokenDetail, diag.BrokenAtHop)
	}
	return diag
}

// Rank sets Confidence and Role on a copy of hyps and sorts it by
// Confidence, descending. The sort is stable, so ranking is deterministic.
func Rank(hyps []domain.Hypothesis) []domain.Hypothesis {
	out := make([]domain.Hypothesis, len(hyps))
	copy(out, hyps)
	for i := range out {
		out[i].Confidence = confidence(out[i])
		out[i].Role = role(out[i])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Confidence > out[j].Confidence })
	return out
}

// CategoryNodeNotReady is the hypothesis that the Node a resource's Pods
// run on is not Ready.
const CategoryNodeNotReady = "node-not-ready"

// workloadKinds own Pods directly or through ReplicaSets.
var workloadKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "ReplicaSet": true, "Job": true, "CronJob": true}

// eventsFor returns the visited Events about resource and, for a workload,
// about the resources below it in the topology (its ReplicaSets and Pods).
func eventsFor(resource domain.ResourceRef, events map[string][]domain.Evidence, g domain.Graph) []domain.Evidence {
	key := resource.Key()
	out := append([]domain.Evidence(nil), events[key]...)
	if !workloadKinds[resource.Kind] {
		return out
	}
	related := graph.Related(g, key)
	keys := make([]string, 0, len(related))
	for k := range related {
		if k != key {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, events[k]...)
	}
	return out
}

// unreadyNodesFor returns the visited evidence IDs of not-Ready Nodes that
// resource (a Pod) or the Pods below it (a workload) run on.
func unreadyNodesFor(resource domain.ResourceRef, podNode, unreadyNode map[string]string, g domain.Graph) []string {
	keys := []string{resource.Key()}
	if workloadKinds[resource.Kind] {
		for k := range graph.Related(g, resource.Key()) {
			keys = append(keys, k)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, k := range keys {
		if id, ok := unreadyNode[podNode[k]]; ok && podNode[k] != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// CategorySelectorMismatch and CategoryEndpointsNotReady are the two
// hypotheses a Service with no ready endpoints splits into. Unlike the
// event-category families they are built from structure: the Service's own
// selector edges and the readiness of the Pods they reach.
const (
	CategorySelectorMismatch  = "selector-mismatch"
	CategoryEndpointsNotReady = "endpoints-not-ready"
)

// podReadyFact is a Pod's own Ready condition, recorded only when the
// condition was observed, so silence is never read as not ready.
type podReadyFact struct {
	ID    string
	Ready bool
}

// podsComplete reports whether the Pod list of this bundle's scope was
// complete. Only then can "no Pod matches" mean anything: with a partial
// list, a Pod that matches may simply not have been collected.
//
// Only the core list counts: another resource named "pods" (PodMetrics, in
// metrics.k8s.io) says nothing about Pod labels. Every core entry must be
// complete, and with none the answer is no.
func podsComplete(b domain.Bundle) bool {
	seen := false
	for _, c := range b.Coverage {
		if c.Resource != corePodsResource {
			continue
		}
		if c.Status != "complete" {
			return false
		}
		seen = true
	}
	return seen
}

// corePodsResource is how the collector names the core Pod list in
// coverage (schema.GroupVersionResource.String of v1 pods).
const corePodsResource = "/v1, Resource=pods"

// serviceEndpointHypotheses turns a service.no-endpoints finding into the
// two candidates an operator actually has to tell apart, each with the
// independent observation that supports or refutes it:
//
//   - selector-mismatch: no observed Pod matches the Service's selector.
//     Confirmed by a complete Pod list with no match; contradicted by any
//     Pod the Service selects, since the selector then does match something.
//   - endpoints-not-ready: the Pods it selects are not Ready. Confirmed by
//     a selected Pod whose own Ready condition is False; contradicted by a
//     selected Pod that reports Ready True, because a ready backing Pod
//     means the gap is in endpoint reconciliation, not readiness.
//
// A Service that selects nothing yields only the first hypothesis, and one
// whose selected Pods never reported readiness yields neither state: a Pod
// nobody looked at is not evidence either way.
//
// Two things deliberately decide nothing, for the same reason the
// scheduling family refuses them. "No Pod matches" is read from the
// Service's own selector edges, so it is only an observation when the graph
// actually holds this Service: with no node for it, an empty edge set is
// absence of data, not absence of matches. And a selected Pod that was
// collected but never visited blocks the readiness refutation, because that
// Pod may be the one holding the Service without endpoints.
func serviceEndpointHypotheses(f domain.Finding, g domain.Graph, podReady map[string]podReadyFact, visitedPods, collectedPods map[string]bool, complete bool) []domain.Hypothesis {
	if f.Resource.Kind != "Service" {
		return nil
	}
	inGraph := false
	for _, n := range g.Nodes {
		if n.ID == f.Resource.Key() {
			inGraph = true
			break
		}
	}
	var selected []string
	for _, e := range g.Edges {
		if e.From == f.Resource.Key() && e.Relation == "selects" {
			selected = append(selected, e.To)
		}
	}
	sort.Strings(selected)

	mismatch := domain.Hypothesis{
		ID: domain.Hash([]string{"service-hypothesis-v1", f.Resource.Key(), CategorySelectorMismatch}), Resource: f.Resource,
		Category: CategorySelectorMismatch, State: "insufficient-evidence", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{},
		Explanation: "The Service may select no Pod at all, which is a label mistake rather than a readiness problem. Compare its selector with the Pods' labels.",
	}
	notReady := domain.Hypothesis{
		ID: domain.Hash([]string{"service-hypothesis-v1", f.Resource.Key(), CategoryEndpointsNotReady}), Resource: f.Resource,
		Category: CategoryEndpointsNotReady, State: "insufficient-evidence", EvidenceRefs: []string{}, ExcludedEvidenceRefs: []string{},
		Explanation: "The Pods this Service selects may be running but not Ready, so no endpoint is published for them. Readiness is the Pods' own condition, not the Service's.",
	}
	var ready, unready []string
	unvisited := false
	for _, key := range selected {
		fact, ok := podReady[key]
		if !ok || !visitedPods[key] {
			// Collected but not visited, or visited without a Ready
			// condition: either way this Pod's readiness is unknown, and it
			// may be the one the Service is missing.
			unvisited = unvisited || collectedPods[key]
			continue
		}
		if fact.Ready {
			ready = append(ready, fact.ID)
		} else {
			unready = append(unready, fact.ID)
		}
	}
	sort.Strings(ready)
	sort.Strings(unready)

	switch {
	case len(selected) > 0:
		// The selector matches: that refutes the mismatch outright, and the
		// evidence is the Service observation the finding already rests on.
		mismatch.ContradictingEvidenceRefs = append([]string(nil), f.EvidenceRefs...)
		mismatch.State = "contradicted"
	case complete && inGraph:
		// A complete Pod list with no match is a positive observation, not
		// an absence: every Pod was looked at and none carries the labels.
		mismatch.ConfirmingEvidenceRefs = append([]string(nil), f.EvidenceRefs...)
		mismatch.State = "independently-confirmed"
	}
	switch {
	case len(unready) > 0:
		// A selected Pod that is not Ready is what leaves the Service
		// without an endpoint, so it decides before any Ready one: a mix
		// confirms, exactly as a Pending claim next to a Bound one does.
		notReady.ConfirmingEvidenceRefs = unready
		notReady.State = "independently-confirmed"
	case len(ready) > 0 && !unvisited:
		// Every selected Pod that was observed reports Ready, and none was
		// left unvisited.
		notReady.ContradictingEvidenceRefs = ready
		notReady.State = "contradicted"
	}
	if len(selected) == 0 {
		// Nothing to be unready: the second hypothesis does not arise.
		return []domain.Hypothesis{mismatch}
	}
	return []domain.Hypothesis{mismatch, notReady}
}

// A "recent-change" hypothesis deliberately has no refutation. The changes
// it rests on are already filtered to those that preceded the first failure
// signal (internal/changes), so there is no later-change case left to
// refute, and nothing collected says a change was rolled back or that its
// effect ended: the previous spec is not in the snapshot. Refuting it would
// mean inferring from what the snapshot does not contain, which the
// Hypothesis contract forbids. Its confidence is capped below
// ProbableCauseThreshold instead (recentChangeMaxConfidence).
