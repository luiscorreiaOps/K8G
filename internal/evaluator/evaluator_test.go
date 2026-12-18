package evaluator

import (
	"fmt"
	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"testing"
	"time"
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
				if len(got) != 4 {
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
	// "status" is allowed (required for the pod.pending gate itself) but
	// "pvc" is never visited by any step -- its Bound fact must not count.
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
	if truncated || len(got) != 8 {
		t.Fatalf("expected the full workload.unavailable candidate set (8), got %d: %+v", len(got), got)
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
	if truncated || len(got) != 1 {
		t.Fatalf("expected exactly 1 candidate (probe-failure) for pod.crash-loop, got %d: %+v", len(got), got)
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
	got, _ := Evaluate(b, r, steps)
	if len(got) != 1 || got[0].Category != "probe-failure" {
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
	status := domain.Evidence{ID: "status", Observation: domain.Observation{Ref: podRef, Containers: []domain.Container{{Name: "sidecar", Ready: "True"}, {Name: "app", Ready: "False"}}}}
	b.Evidence = append(b.Evidence, status)
	steps[0].EvidenceRefs = append(steps[0].EvidenceRefs, "status")
	got, _ := Evaluate(b, r, steps)
	if len(got) != 1 || got[0].Category != "probe-failure" {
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
	got, _ := Evaluate(b, r, steps)
	if len(got) != 1 || got[0].Category != "probe-failure" {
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
	// "status" is never visited by any step -- its Ready=True fact must not count.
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
		// solo-pod's trace ID appears in only ONE probe -- never corroborated.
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
		// Same trace ID, same resource -- but gathered an hour apart, well
		// past traceIDWindowTolerance: not real corroboration of the same
		// request.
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
