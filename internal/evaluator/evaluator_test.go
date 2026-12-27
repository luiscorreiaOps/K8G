package evaluator

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func fixture() (domain.Bundle, domain.Report, []domain.InvestigationStep) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "app", UID: "uid"}
	b := domain.Bundle{CollectedAt: now, Evidence: []domain.Evidence{{ID: "event", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &ref, EventCategory: "registry-auth", EventTime: now.Add(-time.Minute).Format(time.RFC3339)}}}}
	r := domain.Report{Findings: []domain.Finding{{ID: "finding", Analyzer: "pod.image-pull", Resource: ref}}}
	return b, r, []domain.InvestigationStep{{EvidenceRefs: []string{"event"}}}
}
func TestOnlyInspectedFreshScopedEvidenceSupports(t *testing.T) {
	for _, mode := range []string{"fresh", "old", "future", "missing-time", "uninspected", "other-uid", "other-namespace", "unclassified"} {
		t.Run(mode, func(t *testing.T) {
			b, r, steps := fixture()
			o := &b.Evidence[0].Observation
			switch mode {
			case "old":
				o.EventTime = b.CollectedAt.Add(-11 * time.Minute).Format(time.RFC3339)
			case "future":
				o.EventTime = b.CollectedAt.Add(time.Minute).Format(time.RFC3339)
			case "missing-time":
				o.EventTime = ""
			case "uninspected":
				steps = nil
			case "other-uid":
				o.Regarding.UID = "new"
			case "other-namespace":
				o.Regarding.Namespace = "other"
			case "unclassified":
				o.EventCategory = "unclassified"
			}
			got, truncated := Evaluate(b, r, steps)
			if truncated || len(got) != 4 {
				t.Fatal(got, truncated)
			}
			want := "insufficient-evidence"
			if mode == "fresh" {
				want = "supporting-event-observed"
			}
			if mode == "old" || mode == "future" || mode == "missing-time" {
				want = "event-time-unusable"
			}
			if got[0].State != want {
				t.Fatal(got[0])
			}
			if mode == "fresh" && (len(got[0].EvidenceRefs) != 1 || got[0].EvidenceRefs[0] != "event") {
				t.Fatal(got)
			}
			for _, h := range got[1:] {
				if h.State != "insufficient-evidence" {
					t.Fatal("absence incorrectly refutes alternatives", h)
				}
			}
		})
	}
}
func TestHypothesisBudgetAndDedup(t *testing.T) {
	b, r, steps := fixture()
	original := r.Findings[0]
	r.Findings = append(r.Findings, original)
	got, truncated := Evaluate(b, r, steps)
	if len(got) != 4 || truncated {
		t.Fatal(len(got), truncated)
	}
	for i := 0; i < 20; i++ {
		f := original
		f.ID = fmt.Sprint(i)
		f.Resource.UID = f.ID
		r.Findings = append(r.Findings, f)
	}
	got, truncated = Evaluate(b, r, steps)
	if len(got) != MaxHypotheses || !truncated {
		t.Fatal(len(got), truncated)
	}
}
func TestMultipleSignalsMayCoexist(t *testing.T) {
	b, r, steps := fixture()
	other := b.Evidence[0]
	other.ID = "dns"
	other.Observation.EventCategory = "dns"
	b.Evidence = append(b.Evidence, other)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "dns")
	got, _ := Evaluate(b, r, steps)
	if got[0].State != "supporting-event-observed" || got[3].State != "supporting-event-observed" {
		t.Fatal(got)
	}
}

func TestPendingSchedulingRequiresInspectedFailedScheduling(t *testing.T) {
	for _, state := range []string{"True", "False", "Unknown"} {
		t.Run(state, func(t *testing.T) {
			b, r, steps := fixture()
			r.Findings[0].Analyzer = "pod.pending"
			status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: r.Findings[0].Resource, Conditions: []domain.Condition{{Type: "PodScheduled", Status: state}}}}
			b.Evidence = append(b.Evidence, status)
			got, _ := Evaluate(b, r, steps)
			if len(got) != 0 {
				t.Fatal("used uninspected scheduling status")
			}
			steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
			got, _ = Evaluate(b, r, steps)
			if state == "False" {
				if len(got) != 10 {
					t.Fatal(got)
				}
			} else if len(got) != 0 {
				t.Fatal("scheduling failure inferred from phase alone", got)
			}
		})
	}
}

func TestUnboundPVCHypothesisContradictedByIndependentlyObservedBoundPVC(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.pending"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "False"}}, PVCNames: []string{"data"}}}
	pvc := domain.Evidence{ID: "pvc", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: podRef.Namespace, Name: "data"}, Phase: "Bound"}}
	b.Evidence = append(b.Evidence, status, pvc)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status", "pvc")
	got, _ := Evaluate(b, r, steps)
	var found bool
	for _, h := range got {
		if h.Category != "unbound-pvc" {
			continue
		}
		found = true
		if h.State != "contradicted" {
			t.Fatalf("expected a Bound PVC to contradict the unbound-pvc hypothesis, got %+v", h)
		}
		if len(h.ContradictingEvidenceRefs) != 1 || h.ContradictingEvidenceRefs[0] != "pvc" {
			t.Fatalf("expected ContradictingEvidenceRefs=[pvc], got %+v", h.ContradictingEvidenceRefs)
		}
		if len(h.ConfirmingEvidenceRefs) != 0 {
			t.Fatalf("expected no confirming evidence for a Bound PVC, got %+v", h.ConfirmingEvidenceRefs)
		}
	}
	if !found {
		t.Fatal("expected an unbound-pvc candidate for pod.pending")
	}
	ranked := Rank(got)
	for _, h := range ranked {
		if h.Category == "unbound-pvc" {
			if h.Confidence != 0 {
				t.Fatalf("expected a contradicted hypothesis to be ranked at exactly 0 confidence, got %v", h.Confidence)
			}
			if h.Role != RoleCorrelation {
				t.Fatalf("expected a contradicted hypothesis to never be classified as a probable cause, got %v", h.Role)
			}
		}
	}
}

func TestUnboundPVCHypothesisIndependentlyConfirmedByObservedPendingPVC(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.pending"
	b.Evidence[0].Observation.EventCategory = "unbound-pvc"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "False"}}, PVCNames: []string{"data"}}}
	pvc := domain.Evidence{ID: "pvc", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: podRef.Namespace, Name: "data"}, Phase: "Pending"}}
	b.Evidence = append(b.Evidence, status, pvc)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status", "pvc")
	got, _ := Evaluate(b, r, steps)
	var found bool
	for _, h := range got {
		if h.Category != "unbound-pvc" {
			continue
		}
		found = true
		if h.State != "independently-confirmed" {
			t.Fatalf("expected a Pending PVC to independently confirm the unbound-pvc hypothesis, got %+v", h)
		}
		if len(h.ConfirmingEvidenceRefs) != 1 || h.ConfirmingEvidenceRefs[0] != "pvc" {
			t.Fatalf("expected ConfirmingEvidenceRefs=[pvc], got %+v", h.ConfirmingEvidenceRefs)
		}
		if len(h.ContradictingEvidenceRefs) != 0 {
			t.Fatalf("expected no contradicting evidence for a Pending PVC, got %+v", h.ContradictingEvidenceRefs)
		}
		if len(h.EvidenceRefs) != 1 || h.EvidenceRefs[0] != "event" {
			t.Fatalf("expected the fresh unbound-pvc Event to still count as its own EvidenceRefs, got %+v", h.EvidenceRefs)
		}
	}
	if !found {
		t.Fatal("expected an unbound-pvc candidate for pod.pending")
	}
}

func TestUnboundPVCHypothesisUnaffectedByUnrecognizedOrAbsentPVCPhase(t *testing.T) {
	for _, name := range []string{"unrecognized-phase", "pvc-never-observed"} {
		t.Run(name, func(t *testing.T) {
			b, r, steps := fixture()
			r.Findings[0].Analyzer = "pod.pending"
			podRef := r.Findings[0].Resource
			status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "False"}}, PVCNames: []string{"data"}}}
			b.Evidence = append(b.Evidence, status)
			steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
			if name == "unrecognized-phase" {
				pvc := domain.Evidence{ID: "pvc", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: podRef.Namespace, Name: "data"}, Phase: "Lost"}}
				b.Evidence = append(b.Evidence, pvc)
				steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "pvc")
			}
			got, _ := Evaluate(b, r, steps)
			for _, h := range got {
				if h.Category != "unbound-pvc" {
					continue
				}
				if len(h.ContradictingEvidenceRefs) != 0 || len(h.ConfirmingEvidenceRefs) != 0 {
					t.Fatalf("expected neither contradicting nor confirming evidence, got %+v", h)
				}
				if h.State == "contradicted" || h.State == "independently-confirmed" {
					t.Fatalf("unexpected State for an unrecognized/absent PVC phase: %+v", h)
				}
			}
		})
	}
}

func TestUnboundPVCContradictionRespectsEvidenceGating(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.pending"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "False"}}, PVCNames: []string{"data"}}}
	pvc := domain.Evidence{ID: "pvc", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: podRef.Namespace, Name: "data"}, Phase: "Bound"}}
	b.Evidence = append(b.Evidence, status, pvc)
	// "status" is visited (the pod.pending gate needs it) but "pvc" is not,
	// so its Bound fact must not count.
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got, _ := Evaluate(b, r, steps)
	for _, h := range got {
		if h.Category == "unbound-pvc" && (len(h.ContradictingEvidenceRefs) != 0 || h.State == "contradicted") {
			t.Fatalf("an uninspected PVC must never contradict a hypothesis, got %+v", h)
		}
	}
}

func TestWorkloadUnavailableAndCrashLoopHypotheses(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "workload.unavailable"
	b.Evidence[0].Observation.EventCategory = "probe-failure"
	got, truncated := Evaluate(b, r, steps)
	if truncated || len(got) != 15 {
		t.Fatalf("expected the full workload.unavailable candidate set (15), got %d: %+v", len(got), got)
	}
	var sawProbeFailure bool
	for _, h := range got {
		if h.Category == "probe-failure" {
			sawProbeFailure = true
			if h.State != "supporting-event-observed" || len(h.EvidenceRefs) != 1 {
				t.Fatalf("expected the probe-failure hypothesis to be supported by the inspected event, got %+v", h)
			}
		} else if h.State != "insufficient-evidence" {
			t.Fatal("absence incorrectly refutes alternatives", h)
		}
	}
	if !sawProbeFailure {
		t.Fatal("expected a probe-failure candidate for workload.unavailable")
	}

	r.Findings[0].Analyzer = "pod.crash-loop"
	got, truncated = Evaluate(b, r, steps)
	if truncated || len(got) != 3 || got[0].Category != "probe-failure" || got[1].Category != CategoryOOMKilled || got[2].Category != CategoryApplicationExit {
		t.Fatalf("expected probe-failure, oom-killed and application-exit candidates for pod.crash-loop, got %d: %+v", len(got), got)
	}
	if got[0].Category != "probe-failure" || got[0].State != "supporting-event-observed" {
		t.Fatalf("unexpected pod.crash-loop hypothesis: %+v", got[0])
	}
}

func TestProbeFailureHypothesisContradictedByIndependentlyObservedReadyContainers(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.crash-loop"
	b.Evidence[0].Observation.EventCategory = "probe-failure"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app", Ready: "True"}}}}
	b.Evidence = append(b.Evidence, status)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got := onlyCategory(Evaluate(b, r, steps))("probe-failure")
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 probe-failure candidate, got %+v", got)
	}
	h := got[0]
	if h.State != "contradicted" {
		t.Fatalf("expected a Ready=True container to contradict the probe-failure hypothesis, got %+v", h)
	}
	if len(h.ContradictingEvidenceRefs) != 1 || h.ContradictingEvidenceRefs[0] != "status" {
		t.Fatalf("expected ContradictingEvidenceRefs=[status], got %+v", h.ContradictingEvidenceRefs)
	}
	if len(h.ConfirmingEvidenceRefs) != 0 {
		t.Fatalf("expected no confirming evidence for all-Ready containers, got %+v", h.ConfirmingEvidenceRefs)
	}
	ranked := Rank(got)
	if ranked[0].Confidence != 0 || ranked[0].Role != RoleCorrelation {
		t.Fatalf("expected a contradicted hypothesis to be ranked at exactly 0 confidence and never a probable cause, got %+v", ranked[0])
	}
}

func TestProbeFailureHypothesisIndependentlyConfirmedByObservedNotReadyContainer(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.crash-loop"
	b.Evidence[0].Observation.EventCategory = "probe-failure"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "sidecar", Ready: "True"}, {Name: "app", Ready: "False", Probed: true}}}}
	b.Evidence = append(b.Evidence, status)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got := onlyCategory(Evaluate(b, r, steps))("probe-failure")
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 probe-failure candidate, got %+v", got)
	}
	h := got[0]
	if h.State != "independently-confirmed" {
		t.Fatalf("expected a Ready=False container to independently confirm the probe-failure hypothesis, got %+v", h)
	}
	if len(h.ConfirmingEvidenceRefs) != 1 || h.ConfirmingEvidenceRefs[0] != "status" {
		t.Fatalf("expected ConfirmingEvidenceRefs=[status], got %+v", h.ConfirmingEvidenceRefs)
	}
	if len(h.ContradictingEvidenceRefs) != 0 {
		t.Fatalf("expected no contradicting evidence when any container is Ready=False, got %+v", h.ContradictingEvidenceRefs)
	}
	if len(h.EvidenceRefs) != 1 || h.EvidenceRefs[0] != "event" {
		t.Fatalf("expected the fresh probe-failure Event to still count as its own EvidenceRefs, got %+v", h.EvidenceRefs)
	}
}

func TestProbeFailureHypothesisUnaffectedWhenNoContainerEverReportedReady(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.crash-loop"
	b.Evidence[0].Observation.EventCategory = "probe-failure"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app"}}}}
	b.Evidence = append(b.Evidence, status)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got := onlyCategory(Evaluate(b, r, steps))("probe-failure")
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 probe-failure candidate, got %+v", got)
	}
	h := got[0]
	if len(h.ContradictingEvidenceRefs) != 0 || len(h.ConfirmingEvidenceRefs) != 0 {
		t.Fatalf("expected neither contradicting nor confirming evidence when Ready was never reported, got %+v", h)
	}
	if h.State != "supporting-event-observed" {
		t.Fatalf("expected the hypothesis to remain merely supported by the Event, got %+v", h)
	}
}

func TestProbeFailureContradictionRespectsEvidenceGating(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.crash-loop"
	b.Evidence[0].Observation.EventCategory = "probe-failure"
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app", Ready: "True"}}}}
	b.Evidence = append(b.Evidence, status)
	// "status" is not visited, so its Ready=True fact must not count.
	got, _ := Evaluate(b, r, steps)
	for _, h := range got {
		if h.Category == "probe-failure" && (len(h.ContradictingEvidenceRefs) != 0 || h.State == "contradicted") {
			t.Fatalf("an uninspected container status must never contradict a hypothesis, got %+v", h)
		}
	}
}

func TestRankOrdersByConfidenceAndNeverMutatesInput(t *testing.T) {
	supported := domain.Hypothesis{ID: "a", EvidenceRefs: []string{"e1"}}
	stale := domain.Hypothesis{ID: "b", ExcludedEvidenceRefs: []string{"e2"}}
	bare := domain.Hypothesis{ID: "c"}
	input := []domain.Hypothesis{bare, supported, stale}
	ranked := Rank(input)
	if len(ranked) != 3 || ranked[0].ID != "a" || ranked[1].ID != "b" || ranked[2].ID != "c" {
		t.Fatalf("expected supported > stale > bare ordering, got %+v", ranked)
	}
	if ranked[0].Confidence <= ranked[1].Confidence || ranked[1].Confidence <= ranked[2].Confidence {
		t.Fatalf("expected strictly decreasing confidence, got %+v", ranked)
	}
	if ranked[2].Confidence <= 0 {
		t.Fatal("a hypothesis with no evidence either way must never be scored at or below zero confidence")
	}
	if input[0].Confidence != 0 || input[1].Confidence != 0 || input[2].Confidence != 0 {
		t.Fatal("Rank must not mutate its input slice")
	}
	more := domain.Hypothesis{ID: "d", EvidenceRefs: []string{"e1", "e2", "e3", "e4", "e5"}}
	rankedMore := Rank([]domain.Hypothesis{supported, more})
	if rankedMore[0].ID != "d" || rankedMore[0].Confidence != 1 {
		t.Fatalf("expected more supporting evidence to rank higher and saturate at 1, got %+v", rankedMore)
	}
	if rankedMore[0].Confidence <= rankedMore[1].Confidence {
		t.Fatal("more fresh supporting evidence must score strictly higher")
	}
}

func TestRankAssignsRoleConsistentlyWithConfidence(t *testing.T) {
	// 2 EvidenceRefs -> 0.55+0.15*2 = 0.85, exactly ProbableCauseThreshold.
	confident := domain.Hypothesis{ID: "confident", EvidenceRefs: []string{"e1", "e2"}}
	weak := domain.Hypothesis{ID: "weak", EvidenceRefs: []string{"e1"}}
	bare := domain.Hypothesis{ID: "bare"}
	ranked := Rank([]domain.Hypothesis{weak, bare, confident})
	for _, h := range ranked {
		switch h.ID {
		case "confident":
			if h.Role != RoleProbableCause {
				t.Fatalf("expected a Confidence >= ProbableCauseThreshold hypothesis to be RoleProbableCause, got %+v", h)
			}
		case "weak", "bare":
			if h.Role != RoleCorrelation {
				t.Fatalf("expected a below-threshold hypothesis to be RoleCorrelation, got %+v", h)
			}
		}
		if h.Role != RoleCorrelation && h.Role != RoleProbableCause {
			t.Fatalf("Role must always be exactly one of the two known values, got %q", h.Role)
		}
	}
}

func TestAttachExternalProbesRecordsOnlyProbesMentioningTheHypothesisResource(t *testing.T) {
	match := domain.Hypothesis{ID: "match", Resource: domain.ResourceRef{Name: "checkout-7f8b"}}
	noMatch := domain.Hypothesis{ID: "no-match", Resource: domain.ResourceRef{Name: "unrelated-pod"}}
	probes := []domain.ExternalProbeResult{
		{Probe: "logs", Lines: []string{"OOMKilled for checkout-7f8b"}},
		{Probe: "metrics", Lines: []string{"no relevant series here"}},
		{Probe: "traces", Err: "backend unreachable", Lines: []string{"checkout-7f8b"}},
	}
	got := AttachExternalProbes([]domain.Hypothesis{match, noMatch}, probes)
	for _, h := range got {
		switch h.ID {
		case "match":
			if len(h.ExternalProbeRefs) != 1 || h.ExternalProbeRefs[0] != "logs" {
				t.Fatalf("expected only the logs probe recorded (metrics has no mention, traces errored), got %+v", h)
			}
		case "no-match":
			if len(h.ExternalProbeRefs) != 0 {
				t.Fatalf("expected no probe refs for a hypothesis never mentioned by any successful probe, got %+v", h)
			}
		}
	}
	if match.ExternalProbeRefs != nil {
		t.Fatal("expected the input slice to never be mutated")
	}
}

func TestAttachExternalProbesIsANoOpWithoutProbes(t *testing.T) {
	hyps := []domain.Hypothesis{{ID: "h", Resource: domain.ResourceRef{Name: "p"}}}
	got := AttachExternalProbes(hyps, nil)
	if len(got) != 1 || len(got[0].ExternalProbeRefs) != 0 {
		t.Fatalf("expected an unchanged slice with no probes, got %+v", got)
	}
}

func TestConfidenceAppliesIndependentConfirmationBoostAndZerosOutContradicted(t *testing.T) {
	base := Rank([]domain.Hypothesis{{ID: "base", EvidenceRefs: []string{"e1"}}})[0].Confidence
	confirmed := Rank([]domain.Hypothesis{{ID: "confirmed", EvidenceRefs: []string{"e1"}, ConfirmingEvidenceRefs: []string{"pvc"}}})[0]
	if confirmed.Confidence <= base {
		t.Fatalf("expected independent confirmation to raise confidence above %v, got %v", base, confirmed.Confidence)
	}
	full := Rank([]domain.Hypothesis{{ID: "full", EvidenceRefs: []string{"e1", "e2", "e3", "e4"}, ConfirmingEvidenceRefs: []string{"pvc"}}})[0]
	if full.Confidence != 1 {
		t.Fatalf("expected an already-saturated hypothesis plus the boost to stay capped at exactly 1, got %v", full.Confidence)
	}
	contradicted := Rank([]domain.Hypothesis{{ID: "contradicted", EvidenceRefs: []string{"e1", "e2", "e3", "e4"}, ConfirmingEvidenceRefs: []string{"pvc"}, ContradictingEvidenceRefs: []string{"pvc2"}}})[0]
	if contradicted.Confidence != 0 {
		t.Fatalf("expected ContradictingEvidenceRefs to override every other signal, got %v", contradicted.Confidence)
	}
	if contradicted.Role != RoleCorrelation {
		t.Fatalf("expected a contradicted hypothesis to never be classified as a probable cause, got %v", contradicted.Role)
	}
}

const traceA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const traceB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestCorrelateByTraceIDRequiresTwoDifferentCorroboratingProbes(t *testing.T) {
	now := time.Now()
	match := domain.Hypothesis{ID: "match", Resource: domain.ResourceRef{Name: "checkout-7f8b"}}
	onlyOneProbe := domain.Hypothesis{ID: "only-one-probe", Resource: domain.ResourceRef{Name: "solo-pod"}}
	probes := []domain.ExternalProbeResult{
		{Probe: "traces", Start: now, End: now.Add(time.Second), Lines: []string{"trace " + traceA + " checkout-7f8b 120ms"}},
		{Probe: "logs", Start: now, End: now.Add(time.Second), Lines: []string{"request " + traceA + " for checkout-7f8b failed"}},
		// solo-pod's trace ID appears in only one probe: not corroborated.
		{Probe: "metrics", Start: now, End: now.Add(time.Second), Lines: []string{traceB + " solo-pod cpu spike"}},
	}
	got := CorrelateByTraceID([]domain.Hypothesis{match, onlyOneProbe}, probes)
	for _, h := range got {
		switch h.ID {
		case "match":
			if len(h.CorrelatedTraceIDs) != 1 || h.CorrelatedTraceIDs[0] != traceA {
				t.Fatalf("expected checkout-7f8b correlated on traceA (seen by both traces and logs), got %+v", h)
			}
		case "only-one-probe":
			if len(h.CorrelatedTraceIDs) != 0 {
				t.Fatalf("expected no correlation for a trace ID only one probe saw, got %+v", h)
			}
		}
	}
	if match.CorrelatedTraceIDs != nil {
		t.Fatal("expected the input slice to never be mutated")
	}
}

func TestCorrelateByTraceIDRejectsNonOverlappingWindows(t *testing.T) {
	now := time.Now()
	match := domain.Hypothesis{ID: "match", Resource: domain.ResourceRef{Name: "checkout-7f8b"}}
	probes := []domain.ExternalProbeResult{
		{Probe: "traces", Start: now, End: now.Add(time.Second), Lines: []string{traceA + " checkout-7f8b"}},
		// Same trace ID and resource, but an hour apart, beyond
		// traceIDWindowTolerance.
		{Probe: "logs", Start: now.Add(time.Hour), End: now.Add(time.Hour + time.Second), Lines: []string{traceA + " checkout-7f8b"}},
	}
	got := CorrelateByTraceID([]domain.Hypothesis{match}, probes)
	if len(got[0].CorrelatedTraceIDs) != 0 {
		t.Fatalf("expected no correlation across non-overlapping windows, got %+v", got[0])
	}
}

func TestCorrelateByTraceIDTreatsMissingWindowsAsUnbounded(t *testing.T) {
	match := domain.Hypothesis{ID: "match", Resource: domain.ResourceRef{Name: "checkout-7f8b"}}
	probes := []domain.ExternalProbeResult{
		{Probe: "traces", Lines: []string{traceA + " checkout-7f8b"}},
		{Probe: "logs", Lines: []string{traceA + " checkout-7f8b"}},
	}
	got := CorrelateByTraceID([]domain.Hypothesis{match}, probes)
	if len(got[0].CorrelatedTraceIDs) != 1 || got[0].CorrelatedTraceIDs[0] != traceA {
		t.Fatalf("expected probes with no recorded window to still correlate, got %+v", got[0])
	}
}

func TestCorrelateByTraceIDSkipsErroredProbes(t *testing.T) {
	match := domain.Hypothesis{ID: "match", Resource: domain.ResourceRef{Name: "checkout-7f8b"}}
	probes := []domain.ExternalProbeResult{
		{Probe: "traces", Err: "backend unreachable", Lines: []string{traceA + " checkout-7f8b"}},
		{Probe: "logs", Lines: []string{traceA + " checkout-7f8b"}},
	}
	got := CorrelateByTraceID([]domain.Hypothesis{match}, probes)
	if len(got[0].CorrelatedTraceIDs) != 0 {
		t.Fatalf("expected an errored probe's lines to never count, got %+v", got[0])
	}
}

func TestConfidenceAppliesCorrelatedTraceIDBoostBoundedAt1(t *testing.T) {
	base := domain.Hypothesis{ID: "h", EvidenceRefs: []string{"e1", "e2"}} // 0.55+0.15*2 = 0.85
	boosted := base
	boosted.CorrelatedTraceIDs = []string{traceA}
	ranked := Rank([]domain.Hypothesis{base, boosted})
	var baseConf, boostedConf float64
	for _, h := range ranked {
		if len(h.CorrelatedTraceIDs) == 0 {
			baseConf = h.Confidence
		} else {
			boostedConf = h.Confidence
		}
	}
	if boostedConf <= baseConf {
		t.Fatalf("expected a non-empty CorrelatedTraceIDs to raise confidence, got base=%v boosted=%v", baseConf, boostedConf)
	}
	if boostedConf > 1 {
		t.Fatalf("confidence must stay capped at 1, got %v", boostedConf)
	}

	full := domain.Hypothesis{ID: "full", EvidenceRefs: []string{"e1", "e2", "e3", "e4"}, CorrelatedTraceIDs: []string{traceA}}
	rankedFull := Rank([]domain.Hypothesis{full})
	if rankedFull[0].Confidence != 1 {
		t.Fatalf("expected an already-saturated hypothesis plus the boost to stay capped at exactly 1, got %v", rankedFull[0].Confidence)
	}
}

func connectivityHopResult(name string, status connectivity.Status, detail string) domain.ExternalProbeResult {
	return domain.ExternalProbeResult{Probe: name, Lines: []string{connectivity.FormatResultLine(status, detail)}}
}

func TestCorrelateConnectivityPathIsNilWithoutAnyHop(t *testing.T) {
	probes := []domain.ExternalProbeResult{{Probe: "logs", Lines: []string{"unrelated"}}}
	if got := CorrelateConnectivityPath(probes); got != nil {
		t.Fatalf("expected nil without any connectivity-path-hop- probe, got %+v", got)
	}
	if got := CorrelateConnectivityPath(nil); got != nil {
		t.Fatalf("expected nil for a nil probes slice, got %+v", got)
	}
}

func TestCorrelateConnectivityPathAllReachableIsHealthy(t *testing.T) {
	probes := []domain.ExternalProbeResult{
		{Probe: "logs", Lines: []string{"noise, never a hop"}},
		connectivityHopResult(connectivity.ConnectivityPathHopPrefix+"2", connectivity.StatusReachable, "connected"),
		connectivityHopResult(connectivity.ConnectivityPathHopPrefix+"1", connectivity.StatusReachable, "connected"),
	}
	got := CorrelateConnectivityPath(probes)
	if got == nil || !got.Healthy || got.BrokenAtHop != 0 {
		t.Fatalf("expected a healthy path with every hop reachable, got %+v", got)
	}
	if len(got.Hops) != 2 || got.Hops[0].Index != 1 || got.Hops[1].Index != 2 {
		t.Fatalf("expected hops sorted by index regardless of input order, got %+v", got.Hops)
	}
	if got.Explanation == "" {
		t.Fatal("expected a non-empty explanation")
	}
}

func TestCorrelateConnectivityPathReportsTheFirstBrokenHopOnly(t *testing.T) {
	probes := []domain.ExternalProbeResult{
		connectivityHopResult(connectivity.ConnectivityPathHopPrefix+"1", connectivity.StatusReachable, "connected"),
		connectivityHopResult(connectivity.ConnectivityPathHopPrefix+"2", connectivity.StatusRefused, "ECONNREFUSED"),
		connectivityHopResult(connectivity.ConnectivityPathHopPrefix+"3", connectivity.StatusReachable, "connected"),
	}
	got := CorrelateConnectivityPath(probes)
	if got == nil || got.Healthy {
		t.Fatalf("expected an unhealthy path once a hop is not reachable, got %+v", got)
	}
	if got.BrokenAtHop != 2 {
		t.Fatalf("expected the FIRST broken hop (2), even though hop 3 recovered, got %d", got.BrokenAtHop)
	}
	if len(got.Hops) != 3 || got.Hops[2].Status != string(connectivity.StatusReachable) {
		t.Fatalf("expected every hop recorded, including the recovered one, got %+v", got.Hops)
	}
}

func TestCorrelateConnectivityPathTreatsAnErroredHopAsStatusError(t *testing.T) {
	probes := []domain.ExternalProbeResult{
		{Probe: connectivity.ConnectivityPathHopPrefix + "1", Err: "exec stream failed"},
	}
	got := CorrelateConnectivityPath(probes)
	if got == nil || got.Healthy {
		t.Fatalf("expected an unhealthy path for an errored hop, got %+v", got)
	}
	if got.Hops[0].Status != string(connectivity.StatusError) || got.Hops[0].Detail != "exec stream failed" {
		t.Fatalf("expected the hop's own Err surfaced as StatusError detail, got %+v", got.Hops[0])
	}
}

// TestNotReadyWithoutProbeDoesNotConfirmProbeFailure: a crashing container
// is not Ready whether or not it has a probe; without one, its readiness is
// no evidence about probes either way.
func TestNotReadyWithoutProbeDoesNotConfirmProbeFailure(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.crash-loop"
	b.Evidence[0].Observation.EventCategory = "unclassified"
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: r.Findings[0].Resource, Containers: []domain.Container{{Name: "app", Ready: "False"}}}}
	b.Evidence = append(b.Evidence, status)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got := onlyCategory(Evaluate(b, r, steps))("probe-failure")
	if len(got) != 1 || got[0].State != "insufficient-evidence" || len(got[0].ConfirmingEvidenceRefs)+len(got[0].ContradictingEvidenceRefs) != 0 {
		t.Fatalf("a not-ready container without probes must neither confirm nor contradict probe-failure, got %+v", got)
	}
}

// onlyCategory filters Evaluate's result to one category.
func onlyCategory(hyps []domain.Hypothesis, _ bool) func(string) []domain.Hypothesis {
	return func(category string) []domain.Hypothesis {
		var out []domain.Hypothesis
		for _, h := range hyps {
			if h.Category == category {
				out = append(out, h)
			}
		}
		return out
	}
}

func TestCrashCausesFromContainerStatus(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.crash-loop"
	b.Evidence[0].Observation.EventCategory = "unclassified"
	ref := r.Findings[0].Resource
	cases := []struct {
		name         string
		containers   []domain.Container
		oom, appExit string
	}{
		{"oom", []domain.Container{{Name: "app", Restarts: 3, PreviousTermination: "OOMKilled", Waiting: "CrashLoopBackOff"}}, "independently-confirmed", "insufficient-evidence"},
		{"exit without probes", []domain.Container{{Name: "app", Restarts: 3, PreviousTermination: "Error"}}, "insufficient-evidence", "independently-confirmed"},
		{"init exit", []domain.Container{{Name: "init", IsInit: true, Restarts: 2, Terminated: "Error"}}, "insufficient-evidence", "independently-confirmed"},
		// A liveness probe can kill a container, so Error is not its own exit.
		{"exit with probe", []domain.Container{{Name: "app", Restarts: 3, PreviousTermination: "Error", Probed: true}}, "insufficient-evidence", "insufficient-evidence"},
		// A normally completed init container is not a crash.
		{"init completed", []domain.Container{{Name: "init", IsInit: true, Terminated: "Completed"}, {Name: "app", Ready: "True"}}, "insufficient-evidence", "insufficient-evidence"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b2 := b
			b2.Evidence = append(append([]domain.Evidence(nil), b.Evidence...), domain.Evidence{ID: "status", Observation: domain.Observation{Ref: ref, Containers: tc.containers}})
			s2 := append([]domain.InvestigationStep(nil), steps...)
			s2[0].EvidenceRefs = append(append([]string(nil), steps[0].EvidenceRefs...), "status")
			pick := onlyCategory(Evaluate(b2, r, s2))
			for category, want := range map[string]string{CategoryOOMKilled: tc.oom, CategoryApplicationExit: tc.appExit} {
				got := pick(category)
				if len(got) != 1 || got[0].State != want {
					t.Fatalf("%s: want %s, got %+v", category, want, got)
				}
				if want == "independently-confirmed" {
					if c := confidence(got[0]); c != 0.7 {
						t.Fatalf("%s: a status-confirmed crash cause counts as one fresh signal, got confidence %v", category, c)
					}
				}
			}
		})
	}
	// Without a visited Pod status nothing is confirmed.
	all, _ := Evaluate(b, r, steps)
	for _, h := range all {
		if h.State == "independently-confirmed" {
			t.Fatalf("no status visited, nothing may be confirmed: %+v", h)
		}
	}
}

func TestPendingPodUsesUnschedulableFindingWhenStatusNotVisited(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.pending"
	b.Evidence[0].Observation.EventCategory = "node-affinity"
	if got, _ := Evaluate(b, r, steps); len(got) != 0 {
		t.Fatalf("a Pending Pod with no scheduling signal yields no scheduling hypotheses, got %+v", got)
	}
	unsched := r.Findings[0]
	unsched.ID, unsched.Analyzer = "unsched", "pod.unschedulable"
	r.Findings = append(r.Findings, unsched)
	got := onlyCategory(Evaluate(b, r, steps))("node-affinity")
	if len(got) != 1 || got[0].State != "supporting-event-observed" {
		t.Fatalf("the pod.unschedulable finding stands in for an unvisited Pod status, got %+v", got)
	}
	// A visited status that shows the Pod scheduled always decides.
	b.Evidence = append(b.Evidence, domain.Evidence{ID: "status", Observation: domain.Observation{Ref: unsched.Resource, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "True"}}}})
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	if got := onlyCategory(Evaluate(b, r, steps))("node-affinity"); len(got) != 0 {
		t.Fatalf("a visited scheduled Pod status must win, got %+v", got)
	}
}

// TestStaleCauseCountsWhileBackOffContinues: the kubelet stops refreshing
// a repeated Event (the pull "not found") but keeps refreshing BackOff, so
// a stale categorized Event on an object that is still backing off keeps
// supporting its hypothesis; without a fresh BackOff it stays unusable.
func TestStaleCauseCountsWhileBackOffContinues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backOff time.Duration
		reason  string
		regards string
		want    string
	}{
		{"fresh backoff", time.Minute, "BackOff", "app", "supporting-event-observed"},
		{"stale backoff", 30 * time.Minute, "BackOff", "app", "event-time-unusable"},
		{"other reason", time.Minute, "Pulling", "app", "event-time-unusable"},
		{"other object", time.Minute, "BackOff", "other", "event-time-unusable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, r, steps := fixture()
			b.Evidence[0].Observation.EventCategory = "image-not-found"
			b.Evidence[0].Observation.EventTime = b.CollectedAt.Add(-20 * time.Minute).Format(time.RFC3339)
			regarding := *b.Evidence[0].Observation.Regarding
			if tc.regards != regarding.Name {
				regarding.Name, regarding.UID = tc.regards, tc.regards
			}
			b.Evidence = append(b.Evidence, domain.Evidence{ID: "backoff", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &regarding, EventReason: tc.reason, EventCategory: "unclassified", EventTime: b.CollectedAt.Add(-tc.backOff).Format(time.RFC3339)}})
			steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "backoff")
			got := onlyCategory(Evaluate(b, r, steps))("image-not-found")
			if len(got) != 1 || got[0].State != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, got)
			}
		})
	}
}

// TestMissingConfigFromContainerStatus: a visited Pod status with
// CreateContainerConfigError confirms missing-config; without that status,
// or with another waiting reason, it stays insufficient-evidence.
func TestMissingConfigFromContainerStatus(t *testing.T) {
	b, r, steps := fixture()
	r.Findings[0].Analyzer = "pod.container-config-error"
	b.Evidence[0].Observation.EventCategory = "unclassified"
	ref := r.Findings[0].Resource
	for _, tc := range []struct {
		waiting, want string
		visited       bool
	}{
		{"CreateContainerConfigError", "independently-confirmed", true},
		{"CreateContainerConfigError", "insufficient-evidence", false},
		{"ContainerCreating", "insufficient-evidence", true},
	} {
		b2 := b
		b2.Evidence = append(append([]domain.Evidence(nil), b.Evidence...), domain.Evidence{ID: "status", Observation: domain.Observation{Ref: ref, Containers: []domain.Container{{Name: "app", Waiting: tc.waiting}}}})
		s2 := append([]domain.InvestigationStep(nil), steps...)
		if tc.visited {
			s2[0].EvidenceRefs = append(append([]string(nil), steps[0].EvidenceRefs...), "status")
		}
		got := onlyCategory(Evaluate(b2, r, s2))(CategoryMissingConfig)
		if len(got) != 1 || got[0].State != tc.want {
			t.Fatalf("%s visited=%v: want %s, got %+v", tc.waiting, tc.visited, tc.want, got)
		}
		if tc.want == "independently-confirmed" && (confidence(got[0]) != 0.7 || !strings.Contains(got[0].Explanation, "app")) {
			t.Fatalf("confirmed hypothesis %+v", got[0])
		}
	}
}

func TestImagePullHypothesisContradictedByEveryContainerRunning(t *testing.T) {
	b, r, steps := fixture()
	podRef := r.Findings[0].Resource
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app", Ready: "True"}, {Name: "sidecar", Ready: "True"}}}}
	b.Evidence = append(b.Evidence, status)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got := onlyCategory(Evaluate(b, r, steps))("registry-auth")
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 registry-auth candidate, got %+v", got)
	}
	h := got[0]
	if h.State != "contradicted" {
		t.Fatalf("expected running containers to contradict an image-pull hypothesis, got %+v", h)
	}
	if len(h.ContradictingEvidenceRefs) != 1 || h.ContradictingEvidenceRefs[0] != "status" {
		t.Fatalf("expected ContradictingEvidenceRefs=[status], got %+v", h.ContradictingEvidenceRefs)
	}
	if ranked := Rank(got); ranked[0].Confidence != 0 || ranked[0].Role != RoleCorrelation {
		t.Fatalf("expected a contradicted hypothesis ranked at 0 confidence, got %+v", ranked[0])
	}
}

func TestImagePullHypothesisIndependentlyConfirmedByImageWaitingReason(t *testing.T) {
	for _, reason := range []string{"ImagePullBackOff", "ErrImagePull", "InvalidImageName", "ImageInspectError", "ErrImageNeverPull", "RegistryUnavailable"} {
		t.Run(reason, func(t *testing.T) {
			b, r, steps := fixture()
			podRef := r.Findings[0].Resource
			status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app", Waiting: reason}}}}
			b.Evidence = append(b.Evidence, status)
			steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
			got := onlyCategory(Evaluate(b, r, steps))("registry-auth")
			if len(got) != 1 || got[0].State != "independently-confirmed" {
				t.Fatalf("expected waiting reason %s to independently confirm the image-pull hypothesis, got %+v", reason, got)
			}
			if len(got[0].ContradictingEvidenceRefs) != 0 {
				t.Fatalf("expected no contradicting evidence while a container waits on its image, got %+v", got[0].ContradictingEvidenceRefs)
			}
		})
	}
}

func TestImagePullHypothesisUnaffectedByPartialOrUncollectedContainerState(t *testing.T) {
	for _, mode := range []string{"uncollected", "one-terminated", "one-container-not-observed"} {
		t.Run(mode, func(t *testing.T) {
			b, r, steps := fixture()
			podRef := r.Findings[0].Resource
			containers := []domain.Container{{Name: "app"}}
			switch mode {
			case "one-terminated":
				containers = []domain.Container{{Name: "app", Ready: "True"}, {Name: "init", Terminated: "Error", IsInit: true}}
			case "one-container-not-observed":
				// One container is running and nothing was collected about
				// the other: refuting here would refute from absence, since
				// the unobserved container could be the one that cannot pull.
				containers = []domain.Container{{Name: "app", Ready: "True"}, {Name: "sidecar"}}
			}
			status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: containers}}
			b.Evidence = append(b.Evidence, status)
			steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
			got := onlyCategory(Evaluate(b, r, steps))("registry-auth")
			if len(got) != 1 {
				t.Fatalf("expected exactly 1 registry-auth candidate, got %+v", got)
			}
			if len(got[0].ContradictingEvidenceRefs) != 0 || len(got[0].ConfirmingEvidenceRefs) != 0 {
				t.Fatalf("expected %s container state to neither confirm nor contradict, got %+v", mode, got[0])
			}
		})
	}
}

// schedulingFixture is a Deployment finding whose Event says the scheduler
// could not place its Pods, with desiredReplicas declared and podCount Pods
// observed as scheduled.
func schedulingFixture(desiredReplicas int64, podCount int, lastPodUnscheduled bool) (domain.Bundle, domain.Report, []domain.InvestigationStep) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	workload := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web", UID: "w"}
	b := domain.Bundle{CollectedAt: now, Evidence: []domain.Evidence{
		{ID: "event", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &workload, EventCategory: "insufficient-cpu", EventTime: now.Add(-time.Minute).Format(time.RFC3339)}},
		{ID: "workload", Observation: domain.Observation{Ref: workload, Desired: desiredReplicas}},
	}}
	g := domain.Graph{}
	refs := []string{"event", "workload"}
	for i := 0; i < podCount; i++ {
		pod := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: fmt.Sprintf("web-%d", i), UID: fmt.Sprintf("p%d", i)}
		status := "True"
		if lastPodUnscheduled && i == podCount-1 {
			status = "False"
		}
		id := fmt.Sprintf("pod-%d", i)
		b.Evidence = append(b.Evidence, domain.Evidence{ID: id, Observation: domain.Observation{Ref: pod, Conditions: []domain.Condition{{Type: "PodScheduled", Status: status}}}})
		g.Edges = append(g.Edges, domain.Edge{From: workload.Key(), To: pod.Key(), Relation: "owns"})
		refs = append(refs, id)
	}
	r := domain.Report{Findings: []domain.Finding{{ID: "finding", Analyzer: "workload.unavailable", Resource: workload}}, Topology: g}
	return b, r, []domain.InvestigationStep{{EvidenceRefs: refs}}
}

func TestSchedulingBlockerContradictedOnlyWhenEveryDesiredPodIsScheduled(t *testing.T) {
	cases := []struct {
		name               string
		desired            int64
		pods               int
		lastPodUnscheduled bool
		contradicted       bool
	}{
		{name: "every desired Pod scheduled", desired: 2, pods: 2, contradicted: true},
		{name: "fewer Pods than replicas were created", desired: 3, pods: 2},
		{name: "one observed Pod is not scheduled", desired: 2, pods: 2, lastPodUnscheduled: true},
		{name: "no replica count to compare against", desired: 0, pods: 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, r, steps := schedulingFixture(c.desired, c.pods, c.lastPodUnscheduled)
			got := onlyCategory(Evaluate(b, r, steps))("insufficient-cpu")
			if len(got) != 1 {
				t.Fatalf("expected exactly 1 insufficient-cpu candidate, got %+v", got)
			}
			if c.contradicted {
				if got[0].State != "contradicted" || len(got[0].ContradictingEvidenceRefs) != c.pods {
					t.Fatalf("expected a complete scheduled Pod set to contradict the hypothesis with one ref per Pod, got %+v", got[0])
				}
				return
			}
			if len(got[0].ContradictingEvidenceRefs) != 0 {
				t.Fatalf("expected no contradiction from an incomplete Pod set, got %+v", got[0])
			}
		})
	}
}

func TestMountAndUnboundPVCAreNotRefutedByScheduling(t *testing.T) {
	for _, category := range []string{"mount", "unbound-pvc"} {
		t.Run(category, func(t *testing.T) {
			b, r, steps := schedulingFixture(2, 2, false)
			b.Evidence[0].Observation.EventCategory = category
			got := onlyCategory(Evaluate(b, r, steps))(category)
			if len(got) != 1 {
				t.Fatalf("expected exactly 1 %s candidate, got %+v", category, got)
			}
			if len(got[0].ContradictingEvidenceRefs) != 0 {
				t.Fatalf("expected %s to survive a scheduled Pod set: it happens after scheduling, got %+v", category, got[0])
			}
		})
	}
}

// The waiting reason says an image cannot be pulled, not why, so it must not
// confirm the image-pull categories no Event names: with one registry-auth
// Event only registry-auth is confirmed.
func TestImageWaitingConfirmsOnlyTheCategoryAnEventNames(t *testing.T) {
	b, r, steps := fixture()
	podRef := r.Findings[0].Resource
	b.Evidence = append(b.Evidence, domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app", Waiting: "ImagePullBackOff"}}}})
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got, _ := Evaluate(b, r, steps)
	for _, h := range got {
		want := "insufficient-evidence"
		if h.Category == "registry-auth" {
			want = "independently-confirmed"
		}
		if h.State != want || (want != "independently-confirmed" && len(h.ConfirmingEvidenceRefs) != 0) {
			t.Fatalf("%s: expected %s, got %+v", h.Category, want, h)
		}
	}
}

// During a rollout the old Pods can fill the replica count while the new Pod
// is Pending; when the planner did not visit that Pod, the scheduled set is
// incomplete and must not refute the blocker.
func TestSchedulingBlockerNotRefutedPastAnUnvisitedPod(t *testing.T) {
	b, r, steps := schedulingFixture(3, 4, true)
	steps[0].EvidenceRefs = steps[0].EvidenceRefs[:len(steps[0].EvidenceRefs)-1]
	got := onlyCategory(Evaluate(b, r, steps))("insufficient-cpu")
	if len(got) != 1 || len(got[0].ContradictingEvidenceRefs) != 0 {
		t.Fatalf("expected an unvisited Pod of the workload to block the contradiction, got %+v", got)
	}
}

// One Bound claim says nothing about the Pod's other claims: a Pending one
// holds the Pod, and an unobserved one leaves the set incomplete.
func TestUnboundPVCHypothesisNeedsEveryClaimBoundToBeContradicted(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]string // claim name -> observed phase, "" for not collected
		want   string
	}{
		{name: "every claim bound", claims: map[string]string{"data": "Bound", "logs": "Bound"}, want: "contradicted"},
		{name: "one bound and one pending", claims: map[string]string{"data": "Bound", "logs": "Pending"}, want: "independently-confirmed"},
		{name: "one bound and one not collected", claims: map[string]string{"data": "Bound", "logs": ""}, want: "insufficient-evidence"},
		{name: "one bound and one lost", claims: map[string]string{"data": "Bound", "logs": "Lost"}, want: "insufficient-evidence"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, r, steps := fixture()
			r.Findings[0].Analyzer = "pod.pending"
			podRef := r.Findings[0].Resource
			b.Evidence = append(b.Evidence, domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "False"}}, PVCNames: []string{"data", "logs"}}})
			steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
			for name, phase := range c.claims {
				if phase == "" {
					continue
				}
				b.Evidence = append(b.Evidence, domain.Evidence{ID: "pvc-" + name, Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: podRef.Namespace, Name: name}, Phase: phase}})
				steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "pvc-"+name)
			}
			got := onlyCategory(Evaluate(b, r, steps))("unbound-pvc")
			if len(got) != 1 || got[0].State != c.want {
				t.Fatalf("expected %s, got %+v", c.want, got)
			}
			if c.want == "independently-confirmed" && (len(got[0].ContradictingEvidenceRefs) != 0 || len(got[0].ConfirmingEvidenceRefs) != 1 || got[0].ConfirmingEvidenceRefs[0] != "pvc-logs") {
				t.Fatalf("expected only the Pending claim to confirm, got %+v", got[0])
			}
		})
	}
}

// serviceFixture is a Service with no ready endpoints, selecting the Pods
// given as (name, ready) pairs, with the Pod list declared complete or not.
func serviceFixture(complete bool, pods map[string]string) (domain.Bundle, domain.Report, []domain.InvestigationStep) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	svc := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Service", Namespace: "demo", Name: "checkout", UID: "s1"}
	status := "partial"
	if complete {
		status = "complete"
	}
	b := domain.Bundle{CollectedAt: now,
		Coverage: []domain.Coverage{{Resource: "/v1, Resource=pods", Namespace: "demo", Status: status}},
		Evidence: []domain.Evidence{{ID: "service", Observation: domain.Observation{Ref: svc}}}}
	// graph.Build puts the Service in Nodes; the evaluator treats an absent
	// node as absence of data rather than absence of matches.
	g := domain.Graph{Nodes: []domain.Node{{ID: svc.Key(), Resource: svc, Observed: true}}}
	refs := []string{"service"}
	names := make([]string, 0, len(pods))
	for name := range pods {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pod := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "u-" + name}
		id := "pod-" + name
		conditions := []domain.Condition{}
		if pods[name] != "" {
			conditions = append(conditions, domain.Condition{Type: "Ready", Status: pods[name]})
		}
		b.Evidence = append(b.Evidence, domain.Evidence{ID: id, Observation: domain.Observation{Ref: pod, Conditions: conditions}})
		g.Edges = append(g.Edges, domain.Edge{From: svc.Key(), To: pod.Key(), Relation: "selects"})
		refs = append(refs, id)
	}
	r := domain.Report{Findings: []domain.Finding{{ID: "finding", Analyzer: "service.no-endpoints", Resource: svc, EvidenceRefs: []string{"service"}}}, Topology: g}
	return b, r, []domain.InvestigationStep{{EvidenceRefs: refs}}
}

func TestServiceWithoutEndpointsSplitsIntoTwoDecidableHypotheses(t *testing.T) {
	cases := []struct {
		name           string
		complete       bool
		pods           map[string]string
		mismatchState  string
		notReadyState  string
		notReadyAbsent bool
	}{
		{name: "no Pod matches and the list is complete", complete: true, mismatchState: "independently-confirmed", notReadyAbsent: true},
		{name: "no Pod matches but the list is partial", mismatchState: "insufficient-evidence", notReadyAbsent: true},
		{name: "a selected Pod is not Ready", complete: true, pods: map[string]string{"checkout-1": "False"},
			mismatchState: "contradicted", notReadyState: "independently-confirmed"},
		{name: "a selected Pod is Ready", complete: true, pods: map[string]string{"checkout-1": "True"},
			mismatchState: "contradicted", notReadyState: "contradicted"},
		{name: "readiness was never observed", complete: true, pods: map[string]string{"checkout-1": ""},
			mismatchState: "contradicted", notReadyState: "insufficient-evidence"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, r, steps := serviceFixture(c.complete, c.pods)
			by := onlyCategory(Evaluate(b, r, steps))
			mismatch := by(CategorySelectorMismatch)
			if len(mismatch) != 1 {
				t.Fatalf("expected one selector-mismatch hypothesis, got %+v", mismatch)
			}
			if mismatch[0].State != c.mismatchState {
				t.Errorf("selector-mismatch: expected %s, got %s", c.mismatchState, mismatch[0].State)
			}
			notReady := by(CategoryEndpointsNotReady)
			if c.notReadyAbsent {
				if len(notReady) != 0 {
					t.Fatalf("a Service that selects nothing cannot have unready endpoints, got %+v", notReady)
				}
				return
			}
			if len(notReady) != 1 {
				t.Fatalf("expected one endpoints-not-ready hypothesis, got %+v", notReady)
			}
			if notReady[0].State != c.notReadyState {
				t.Errorf("endpoints-not-ready: expected %s, got %s", c.notReadyState, notReady[0].State)
			}
		})
	}
}

// When the collected state decides a hypothesis, its explanation must say
// why, not repeat the sentence about a supporting Event.
func TestStateDecidedHypothesesExplainWhy(t *testing.T) {
	const eventText = "Related event category is a supporting signal"
	check := func(t *testing.T, h domain.Hypothesis, state, says string) {
		t.Helper()
		if h.State != state {
			t.Fatalf("expected %s, got %+v", state, h)
		}
		if strings.Contains(h.Explanation, eventText) || !strings.Contains(h.Explanation, says) {
			t.Fatalf("expected the %s explanation to say %q, got %q", state, says, h.Explanation)
		}
	}
	t.Run("workload scheduled", func(t *testing.T) {
		b, r, steps := schedulingFixture(2, 2, false)
		got := onlyCategory(Evaluate(b, r, steps))("insufficient-cpu")
		if len(got) != 1 {
			t.Fatalf("expected 1 candidate, got %+v", got)
		}
		check(t, got[0], "contradicted", "Every Pod this workload wants was observed scheduled")
	})
	t.Run("image pull confirmed", func(t *testing.T) {
		b, r, steps := fixture()
		podRef := r.Findings[0].Resource
		b.Evidence = append(b.Evidence, domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "app", Waiting: "ImagePullBackOff"}}}})
		steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
		got := onlyCategory(Evaluate(b, r, steps))("registry-auth")
		if len(got) != 1 {
			t.Fatalf("expected 1 candidate, got %+v", got)
		}
		check(t, got[0], "independently-confirmed", "the pull fails now")
	})
	t.Run("pvc bound", func(t *testing.T) {
		b, r, steps := fixture()
		r.Findings[0].Analyzer = "pod.pending"
		podRef := r.Findings[0].Resource
		b.Evidence = append(b.Evidence,
			domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Conditions: []domain.Condition{{Type: "PodScheduled", Status: "False"}}, PVCNames: []string{"data"}}},
			domain.Evidence{ID: "pvc", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: podRef.Namespace, Name: "data"}, Phase: "Bound"}})
		steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status", "pvc")
		got := onlyCategory(Evaluate(b, r, steps))("unbound-pvc")
		if len(got) != 1 {
			t.Fatalf("expected 1 candidate, got %+v", got)
		}
		check(t, got[0], "contradicted", "is Bound")
	})
}

// TestServiceMismatchNeedsTheServiceInTheGraph: with no node for the
// Service, an empty edge set means nobody looked, not that nothing matches.
func TestServiceMismatchNeedsTheServiceInTheGraph(t *testing.T) {
	b, r, steps := serviceFixture(true, nil)
	r.Topology = domain.Graph{}
	got := onlyCategory(Evaluate(b, r, steps))(CategorySelectorMismatch)
	if len(got) != 1 {
		t.Fatalf("expected one selector-mismatch hypothesis, got %+v", got)
	}
	if got[0].State != "insufficient-evidence" {
		t.Fatalf("an absent graph must confirm nothing, got %s", got[0].State)
	}
}

// TestServiceReadinessNotRefutedPastAnUnvisitedPod mirrors the scheduling
// family: a selected Pod collected but not visited may be the one the
// Service is missing, so one Ready Pod does not refute the hypothesis.
func TestServiceReadinessNotRefutedPastAnUnvisitedPod(t *testing.T) {
	b, r, steps := serviceFixture(true, map[string]string{"checkout-1": "True", "checkout-2": "False"})
	// Drop the last Pod from what the planner visited; it stays collected.
	steps[0].EvidenceRefs = steps[0].EvidenceRefs[:len(steps[0].EvidenceRefs)-1]
	got := onlyCategory(Evaluate(b, r, steps))(CategoryEndpointsNotReady)
	if len(got) != 1 {
		t.Fatalf("expected one endpoints-not-ready hypothesis, got %+v", got)
	}
	if len(got[0].ContradictingEvidenceRefs) != 0 {
		t.Fatalf("an unvisited selected Pod must block the refutation, got %+v", got[0])
	}
}

func TestServiceHypothesesRankContradictedAtZero(t *testing.T) {
	b, r, steps := serviceFixture(true, map[string]string{"checkout-1": "True"})
	ranked := Rank(onlyCategory(Evaluate(b, r, steps))(CategoryEndpointsNotReady))
	if len(ranked) != 1 {
		t.Fatalf("expected one hypothesis, got %+v", ranked)
	}
	if ranked[0].Confidence != 0 || ranked[0].Role != RoleCorrelation {
		t.Fatalf("a contradicted hypothesis must rank at zero and never as a probable cause, got %+v", ranked[0])
	}
}

// TestServiceReadinessDecidedByTheUnreadyPod mirrors the claim case: a
// selected Pod that is not Ready is what leaves the Service without an
// endpoint, so a mix of Ready and not-Ready confirms instead of refuting.
func TestServiceReadinessDecidedByTheUnreadyPod(t *testing.T) {
	b, r, steps := serviceFixture(true, map[string]string{"checkout-1": "True", "checkout-2": "False"})
	got := onlyCategory(Evaluate(b, r, steps))(CategoryEndpointsNotReady)
	if len(got) != 1 {
		t.Fatalf("expected one endpoints-not-ready hypothesis, got %+v", got)
	}
	if got[0].State != "independently-confirmed" {
		t.Fatalf("a not-Ready selected Pod must decide: got %s (%+v)", got[0].State, got[0])
	}
	if len(got[0].ContradictingEvidenceRefs) != 0 || len(got[0].ConfirmingEvidenceRefs) != 1 {
		t.Fatalf("only the not-Ready Pod may be cited, got %+v", got[0])
	}
}

// TestServiceHypothesesExplainWhatDecidedThem: once the collected state
// decides, the text must say which observation did it, not keep the
// sentence written for an undecided candidate.
func TestServiceHypothesesExplainWhatDecidedThem(t *testing.T) {
	cases := []struct {
		name     string
		pods     map[string]string
		complete bool
		category string
		says     string
	}{
		{"selector matches nothing", nil, true, CategorySelectorMismatch, "no Pod carries the labels"},
		{"selector matches a Pod", map[string]string{"checkout-1": "True"}, true, CategorySelectorMismatch, "does match something"},
		{"a selected Pod is not Ready", map[string]string{"checkout-1": "False"}, true, CategoryEndpointsNotReady, "reports Ready False"},
		{"every selected Pod is Ready", map[string]string{"checkout-1": "True"}, true, CategoryEndpointsNotReady, "readiness is not what leaves it"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, r, steps := serviceFixture(c.complete, c.pods)
			got := onlyCategory(Evaluate(b, r, steps))(c.category)
			if len(got) != 1 {
				t.Fatalf("expected one %s hypothesis, got %+v", c.category, got)
			}
			if !strings.Contains(got[0].Explanation, c.says) {
				t.Fatalf("expected the explanation to say %q, got %q", c.says, got[0].Explanation)
			}
			if strings.Contains(got[0].Explanation, "may select no Pod at all") ||
				strings.Contains(got[0].Explanation, "may be running but not Ready") {
				t.Fatalf("a decided hypothesis kept the undecided text: %q", got[0].Explanation)
			}
		})
	}
}

// TestServiceMismatchReadsTheCorePodList: only the core Pod list says
// every Pod was looked at. A complete list of another resource named
// "pods" (PodMetrics, from metrics.k8s.io) says nothing about Pod labels,
// so it must not stand in for a partial core list.
func TestServiceMismatchReadsTheCorePodList(t *testing.T) {
	b, r, steps := serviceFixture(false, nil)
	b.Coverage = append([]domain.Coverage{{Resource: "metrics.k8s.io/v1beta1, Resource=pods", Namespace: "demo", Status: "complete"}}, b.Coverage...)
	mismatch := onlyCategory(Evaluate(b, r, steps))(CategorySelectorMismatch)
	if len(mismatch) != 1 || mismatch[0].State != "insufficient-evidence" {
		t.Fatalf("a complete PodMetrics list must not confirm a selector mismatch over a partial Pod list: %+v", mismatch)
	}
}
