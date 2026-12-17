package planner

import (
	"context"
	"errors"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
	"testing"
	"time"
)

type fake struct {
	value string
	err   error
}

func (f fake) Choose(context.Context, string, []string) (string, error) { return f.value, f.err }
func TestFallbackAndBoundedChoices(t *testing.T) {
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.image-pull"}}}
	for _, a := range []Advisor{nil, fake{"A", nil}, fake{"B", nil}, fake{"DELETE", nil}, fake{"", errors.New("offline")}} {
		result := Run(context.Background(), domain.Bundle{}, r, a)
		if len(result.Steps) != 1 || !result.Steps[0].ReadOnly || result.Calls > 1 {
			t.Fatal(result)
		}
		if result.Selection != "A" && result.Selection != "B" {
			t.Fatal("unsafe selection")
		}
		if result.Steps[0].ID != "inspect-related-events" && result.Steps[0].ID != "inspect-workload-status" {
			t.Fatal("unregistered operation")
		}
	}
}

func TestTypedBudgetAndProvenance(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}, {ID: "event", Observation: domain.Observation{Regarding: &ref}}, {ID: "foreign", Observation: domain.Observation{Ref: domain.ResourceRef{Name: "other"}}}}}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	for _, budget := range []int{1, 2} {
		got, err := RunBounded(context.Background(), b, r, nil, budget)
		if err != nil || len(got.Steps) != budget || got.Calls != 0 || got.RunbookID != "pod-lifecycle" || got.Selection != "B" {
			t.Fatalf("%+v %v", got, err)
		}
		if len(got.Steps[0].EvidenceRefs) != 1 || got.Steps[0].EvidenceRefs[0] != "status" {
			t.Fatal(got)
		}
		if budget == 2 && (got.StopReason != "runbook-complete" || got.Steps[1].EvidenceRefs[0] != "event") {
			t.Fatal(got)
		}
	}
	for _, budget := range []int{-1, 0, 3, 100} {
		if _, err := RunBounded(context.Background(), b, r, nil, budget); err == nil {
			t.Fatal("invalid budget")
		}
	}
	got, _ := RunBounded(context.Background(), b, r, fake{"garbage", nil}, 2)
	if got.Selection != "B" || got.Calls != 1 || got.DecisionSource != "deterministic" {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, _ = RunBounded(ctx, b, r, fake{"A", nil}, 2)
	if got.Calls != 0 || len(got.Steps) != 0 || got.StopReason != "cancelled" {
		t.Fatal(got)
	}
	r.Findings[0].Analyzer = "unknown"
	got, _ = RunBounded(context.Background(), b, r, fake{"A", nil}, 2)
	if got.Calls != 0 || len(got.Steps) != 0 || got.StopReason != "no-matching-runbook" {
		t.Fatal(got)
	}
}

func TestAdvisorAbstentionIsDisclosedDistinctlyFromInvalidOrUnavailable(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}

	abstained, err := RunBounded(context.Background(), b, r, fake{"ABSTAIN", nil}, 1)
	if err != nil || abstained.FallbackReason != "model-abstained" || abstained.DecisionSource != "deterministic" {
		t.Fatalf("expected a distinctly disclosed abstention falling back to the deterministic default, got %+v %v", abstained, err)
	}

	invalid, err := RunBounded(context.Background(), b, r, fake{"garbage", nil}, 1)
	if err != nil || invalid.FallbackReason != "invalid-choice" {
		t.Fatalf("expected garbage output to stay in the invalid-choice bucket, got %+v %v", invalid, err)
	}

	unavailable, err := RunBounded(context.Background(), b, r, fake{"", errors.New("offline")}, 1)
	if err != nil || unavailable.FallbackReason != "local-model-unavailable-or-invalid-output" {
		t.Fatalf("expected a transport error to stay in the unavailable bucket, got %+v %v", unavailable, err)
	}
}

func TestRunAdaptiveStopsEarlyOnceConfident(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	event := func(id string) domain.Evidence {
		return domain.Evidence{ID: id, Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &ref, EventCategory: "registry-auth", EventTime: now.Add(-time.Minute).Format(time.RFC3339)}}
	}
	b := domain.Bundle{CollectedAt: now, Evidence: []domain.Evidence{event("e1"), event("e2"), {ID: "status", Observation: domain.Observation{Ref: ref}}}}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.image-pull", Resource: ref}}}

	got, err := RunAdaptive(context.Background(), b, r, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Selection != "A" || got.RunbookID != "image-pull" {
		t.Fatalf("unexpected runbook selection: %+v", got)
	}
	if len(got.Steps) != 1 || got.Steps[0].ID != "inspect-related-events" {
		t.Fatalf("expected adaptive to stop after exactly the first (confirming) step, got %+v", got.Steps)
	}
	if got.StopReason != "hypothesis-confirmed-early-stop" {
		t.Fatalf("expected an early-stop reason, got %q", got.StopReason)
	}
	if len(got.Hypotheses) == 0 || got.Hypotheses[0].Confidence < adaptiveConfidenceStopThreshold {
		t.Fatalf("expected a confidently ranked leading hypothesis, got %+v", got.Hypotheses)
	}
	if len(got.HypothesisEdges) == 0 {
		t.Fatal("expected same-resource edges among the multiple candidate hypotheses for this one Pod")
	}
	if got.BlastRadius == nil || got.BlastRadius.Root != ref.Key() || got.BlastRadius.Coverage != 1 || got.BlastRadius.Uncertain {
		t.Fatalf("expected a BlastRadius rooted at the investigation target with no related resources, got %+v", got.BlastRadius)
	}

	// The same fixture through RunBounded must be completely unaffected: it
	// always spends its full budget and never ranks or stops early.
	bounded, err := RunBounded(context.Background(), b, r, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded.Steps) != 2 || bounded.StopReason != "runbook-complete" {
		t.Fatalf("RunBounded's existing behavior must be unaffected by RunAdaptive, got %+v", bounded)
	}
	if bounded.Hypotheses[0].Confidence != 0 {
		t.Fatal("RunBounded must never set Confidence (that is RunAdaptive-only)")
	}
	if bounded.HypothesisEdges != nil || bounded.BlastRadius != nil {
		t.Fatalf("RunBounded must never set HypothesisEdges/BlastRadius (that is RunAdaptive-only), got %+v", bounded)
	}
}

func TestRunAdaptiveReordersProbesByInformationGain(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	event := func(id string) domain.Evidence {
		return domain.Evidence{ID: id, Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &ref}}
	}
	// pod-lifecycle's own Steps are ["inspect-workload-status",
	// "inspect-related-events"], so RunBounded (and the unmodified
	// model-chosen order) always tries workload-status FIRST for this
	// analyzer -- but this fixture gives "events" far more available
	// evidence (5 matching Events) than workload-status (0 non-Event
	// evidence for the target at all), so RunAdaptive's information-gain
	// reorder should run "events" first instead.
	b := domain.Bundle{Evidence: []domain.Evidence{event("e1"), event("e2"), event("e3"), event("e4"), event("e5")}}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}

	bounded, err := RunBounded(context.Background(), b, r, nil, 1)
	if err != nil || bounded.Selection != "B" || len(bounded.Steps) != 1 || bounded.Steps[0].ID != "inspect-workload-status" {
		t.Fatalf("expected RunBounded's existing, unreordered behavior (workload-status first, per the runbook), got %+v %v", bounded, err)
	}

	adaptive, err := RunAdaptive(context.Background(), b, r, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(adaptive.Steps) != 1 || adaptive.Steps[0].ID != "inspect-related-events" {
		t.Fatalf("expected RunAdaptive to reorder to the higher-information-gain probe (events, 5 matches vs 0), got %+v", adaptive.Steps)
	}
	if len(adaptive.Steps[0].EvidenceRefs) != 5 {
		t.Fatalf("expected all 5 matching events to be surfaced, got %+v", adaptive.Steps[0].EvidenceRefs)
	}
}

func TestRunAdaptiveExploresTopologyAsAGenuineThirdCandidate(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	rs := domain.ResourceRef{Cluster: "c", Kind: "ReplicaSet", Namespace: "ns", Name: "rs", UID: "rs"}
	// The target Pod has no Event evidence and no evidence about itself
	// beyond the owner reference -- the OWNING ReplicaSet (a topology
	// neighbor, never in `targets`, never reachable through the Events or
	// Status probes) has 5 separate evidence entries instead, so Topology
	// is the only candidate with any real information gain at all.
	b := domain.Bundle{Cluster: "c", Evidence: append([]domain.Evidence{
		{ID: "pod", Observation: domain.Observation{Ref: pod, Owners: []domain.ResourceRef{rs}}},
	}, rsEvidence(rs, 5)...)}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: pod}}, Topology: graph.Build(b)}

	bounded, err := RunBounded(context.Background(), b, r, nil, 1)
	if err != nil || len(bounded.Steps) != 1 || bounded.Steps[0].ID == runbook.Topology {
		t.Fatalf("expected RunBounded to never consider Topology at all (RunAdaptive-only), got %+v %v", bounded, err)
	}

	adaptive, err := RunAdaptive(context.Background(), b, r, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(adaptive.Steps) != 1 || adaptive.Steps[0].ID != runbook.Topology {
		t.Fatalf("expected RunAdaptive to explore and select the higher-information-gain Topology candidate, got %+v", adaptive.Steps)
	}
	if len(adaptive.Steps[0].EvidenceRefs) != 5 {
		t.Fatalf("expected all 5 neighboring ReplicaSet evidence entries surfaced, got %+v", adaptive.Steps[0].EvidenceRefs)
	}
}

// TestRunAdaptiveOffersTheModelAGenuineThirdCandidate reproduces the real
// gap this test closes: previously, RunAdaptive's advisor prompt only
// ever offered a binary A/B choice between Events and Status, even
// though its own candidate list already holds a genuine third candidate
// (Topology) -- the model could never express "prioritize Topology" at
// all, no matter how it answered. With all 3 candidates tied at zero
// estimated information gain (an empty bundle: no Events, Status or
// Topology evidence for anything), the final order is decided purely by
// which one the model put first (sort.SliceStable preserves ties), so a
// "C" answer selecting Topology first is observable only if the model
// was actually asked about it.
func TestRunAdaptiveOffersTheModelAGenuineThirdCandidate(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	b := domain.Bundle{Cluster: "c"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: pod}}, Topology: graph.Build(b)}

	got, err := RunAdaptive(context.Background(), b, r, fake{"C", nil}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Selection != "C" || got.DecisionSource != "local-model-advisory" {
		t.Fatalf("expected the model's own C answer to be honored, got %+v", got)
	}
	if len(got.Steps) != 1 || got.Steps[0].ID != runbook.Topology {
		t.Fatalf("expected the model's C choice to prioritize Topology first among tied candidates, got %+v", got.Steps)
	}

	// ABSTAIN and the existing fallback semantics are unaffected by the
	// extra label: the deterministic default (never "C") is used.
	abstained, err := RunAdaptive(context.Background(), b, r, fake{"ABSTAIN", nil}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if abstained.FallbackReason != "model-abstained" || abstained.Selection == "C" {
		t.Fatalf("expected ABSTAIN to be honestly disclosed and never fall back to C, got %+v", abstained)
	}

	// A bare "C" must still be rejected as invalid in non-adaptive mode,
	// where only A/B are ever offered -- RunBounded's own fixed
	// two-candidate behavior is completely unaffected.
	bounded, err := RunBounded(context.Background(), b, r, fake{"C", nil}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bounded.FallbackReason != "invalid-choice" || bounded.Selection == "C" {
		t.Fatalf("expected RunBounded to reject a bare C (only A/B offered), got %+v", bounded)
	}
}

// RunAdaptive's own step budget is one higher than RunBounded's
// (maxAdaptiveSteps vs maxBoundedSteps): its candidate list holds a third
// compiled probe, Topology, that RunBounded never considers at all. A
// budget of 3 must be accepted and spend all three candidates when no
// early stop fires.
func TestRunAdaptiveAcceptsAThirdStepBudgetForItsOwnExtraTopologyCandidate(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	rs := domain.ResourceRef{Cluster: "c", Kind: "ReplicaSet", Namespace: "ns", Name: "rs", UID: "rs"}
	b := domain.Bundle{Cluster: "c", Evidence: append([]domain.Evidence{
		{ID: "status", Observation: domain.Observation{Ref: pod, Owners: []domain.ResourceRef{rs}}},
		{ID: "event", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &pod}},
	}, rsEvidence(rs, 2)...)}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: pod}}, Topology: graph.Build(b)}

	got, err := RunAdaptive(context.Background(), b, r, nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Steps) != 3 || got.StopReason != "runbook-complete" {
		t.Fatalf("expected all 3 compiled adaptive candidates to run (Events, Status and Topology) with no early stop, got %+v", got)
	}
	seen := map[string]bool{}
	for _, s := range got.Steps {
		seen[s.ID] = true
	}
	if !seen["inspect-related-events"] || !seen["inspect-workload-status"] || !seen[runbook.Topology] {
		t.Fatalf("expected exactly the 3 known compiled candidates, got %+v", got.Steps)
	}

	// RunBounded must still reject the same budget: its own candidate
	// list never grows a 3rd entry, Topology or otherwise.
	if _, err := RunBounded(context.Background(), b, r, nil, 3); err == nil {
		t.Fatal("expected RunBounded to still reject a 3-step budget")
	}
}

func rsEvidence(rs domain.ResourceRef, n int) []domain.Evidence {
	out := make([]domain.Evidence, n)
	for i := range out {
		out[i] = domain.Evidence{ID: domain.Hash([]any{"rs", i}), Observation: domain.Observation{Ref: rs}}
	}
	return out
}

func TestRunAdaptiveFallsBackToApproximateRunbookMatch(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Name: "checkout", UID: "u"}
	// "workload.replicas-not-created" has no exact runbook trigger (same
	// real gap this project found live earlier), but shares the
	// "workload" token with "workload.unavailable" (workload-availability
	// procedure).
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "workload.replicas-not-created", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	bounded, err := RunBounded(context.Background(), b, r, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bounded.StopReason != "no-matching-runbook" || bounded.RunbookID != "" {
		t.Fatalf("RunBounded's existing exact-match-only behavior must be unaffected, got %+v", bounded)
	}

	adaptive, err := RunAdaptive(context.Background(), b, r, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if adaptive.RunbookID != "workload-availability" {
		t.Fatalf("expected RunAdaptive to fall back to the approximately-matched runbook, got %+v", adaptive)
	}
	if adaptive.RunbookMatchTrigger != "workload.unavailable" {
		t.Fatalf("expected the actual matched trigger to be disclosed, got %q", adaptive.RunbookMatchTrigger)
	}
	if adaptive.RunbookMatchScore <= 0 || adaptive.RunbookMatchScore >= 1 {
		t.Fatalf("expected a real approximate (not exact, not zero) score disclosed, got %v", adaptive.RunbookMatchScore)
	}
}

// TestRunAdaptiveFallsBackToGenericProbesForATrulyUnknownFailure covers the
// real remaining gap this test closes: even runbook.LookupSimilar's own
// fuzzy fallback (TestRunAdaptiveFallsBackToApproximateRunbookMatch above)
// still gives up on a genuinely novel failure mode sharing zero tokens with
// every known trigger -- RunAdaptive used to stop immediately with zero
// evidence collected in that case. Events/Status/Topology are universal,
// runbook-independent reads, always safe to run regardless of which
// failure mode this is, so RunAdaptive must fall back to them instead.
func TestRunAdaptiveFallsBackToGenericProbesForATrulyUnknownFailure(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Name: "api", UID: "u"}
	// Shares zero tokens ("network","dns","resolution","failure") with any
	// compiled trigger (runbook.Decode's allowed set) -- LookupSimilar's
	// own score for this is exactly 0, below MinSimilarityScore.
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "network.dns-resolution-failure", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	bounded, err := RunBounded(context.Background(), b, r, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bounded.StopReason != "no-matching-runbook" || bounded.RunbookGenericFallback {
		t.Fatalf("RunBounded must still stop rather than guess at a genuinely unknown failure, got %+v", bounded)
	}

	adaptive, err := RunAdaptive(context.Background(), b, r, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !adaptive.RunbookGenericFallback || adaptive.RunbookID != "" || adaptive.RunbookMatchScore != 0 || adaptive.RunbookMatchTrigger != "" {
		t.Fatalf("expected RunAdaptive to disclose a generic fallback with no runbook identity at all, got %+v", adaptive)
	}
	if len(adaptive.Steps) != 1 || !adaptive.Steps[0].ReadOnly {
		t.Fatalf("expected the universal probes to still run despite no runbook match, got %+v", adaptive.Steps)
	}
}

type fakeLogProbe struct {
	delay time.Duration
	lines []string
	err   error
}

func (f fakeLogProbe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return f.lines, f.err
}

func externalProbe(result domain.Investigation, name string) *domain.ExternalProbeResult {
	for i := range result.ExternalProbes {
		if result.ExternalProbes[i].Probe == name {
			return &result.ExternalProbes[i]
		}
	}
	return nil
}

func TestRunAdaptiveWithProbesFoldsInAFastConcurrentProbe(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	probes := []NamedProbe{{Name: "logs", Probe: fakeLogProbe{lines: []string{"line1", "line2"}}, Query: `{app="p"}`, Limit: 10}}
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, nil)
	if err != nil {
		t.Fatal(err)
	}
	logs := externalProbe(got, "logs")
	if logs == nil || logs.Query != `{app="p"}` || len(logs.Lines) != 2 || logs.Err != "" {
		t.Fatalf("expected a real log sample folded into the result, got %+v", got.ExternalProbes)
	}
	// The existing, already-tested synchronous investigation behavior
	// must be completely unaffected by the concurrent probe. StopReason is
	// "snapshot-query-budget-exhausted", not "runbook-complete": adaptive
	// mode's 3rd compiled candidate (Topology) is still left unexplored by
	// this budget of 2.
	if len(got.Steps) != 2 || got.StopReason != "snapshot-query-budget-exhausted" {
		t.Fatalf("expected the existing sequential investigation to proceed exactly as before, got %+v", got)
	}
}

func TestRunAdaptiveWithProbesFoldsInMultipleNamedProbesConcurrently(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	probes := []NamedProbe{
		{Name: "logs", Probe: fakeLogProbe{lines: []string{"l1"}, delay: 5 * time.Millisecond}, Query: `{app="p"}`, Limit: 10},
		{Name: "metrics", Probe: fakeLogProbe{lines: []string{"m1", "m2"}}, Query: `up{pod="p"}`},
		{Name: "traces", Probe: fakeLogProbe{err: errors.New("tempo unreachable")}, Query: `{}`},
	}
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ExternalProbes) != 3 {
		t.Fatalf("expected all three concurrent probes folded in, got %+v", got.ExternalProbes)
	}
	if logs := externalProbe(got, "logs"); logs == nil || len(logs.Lines) != 1 {
		t.Fatalf("expected the logs probe result, got %+v", got.ExternalProbes)
	}
	if metrics := externalProbe(got, "metrics"); metrics == nil || len(metrics.Lines) != 2 {
		t.Fatalf("expected the metrics probe result, got %+v", got.ExternalProbes)
	}
	if traces := externalProbe(got, "traces"); traces == nil || traces.Err != "tempo unreachable" {
		t.Fatalf("expected the traces probe's disclosed failure, got %+v", got.ExternalProbes)
	}
}

// TestRunAdaptiveWithProbesIncorporatesResultsIntoHypothesesNotJustTheReport
// confirms external probe results are incorporated into the evaluator's own
// Hypotheses (see evaluator.AttachExternalProbes), not merely appended to
// ExternalProbes as a disconnected report attachment.
func TestRunAdaptiveWithProbesIncorporatesResultsIntoHypothesesNotJustTheReport(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "checkout-abc123", UID: "checkout-abc123"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	probes := []NamedProbe{
		{Name: "logs", Probe: fakeLogProbe{lines: []string{"OOMKilled for checkout-abc123"}}, Query: `{app="checkout"}`, Limit: 10},
		{Name: "metrics", Probe: fakeLogProbe{lines: []string{"unrelated series"}}, Query: `up{}`},
	}
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hypotheses) == 0 {
		t.Fatalf("expected pod.crash-loop to yield at least one hypothesis, got %+v", got)
	}
	for _, h := range got.Hypotheses {
		if len(h.ExternalProbeRefs) != 1 || h.ExternalProbeRefs[0] != "logs" {
			t.Fatalf("expected each hypothesis for checkout-abc123 to record the logs probe (the only one mentioning it) and not metrics, got %+v", h)
		}
	}
}

func TestRunAdaptiveWithProbesRecordsAProbeFailureWithoutFailingTheInvestigation(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	probes := []NamedProbe{{Name: "logs", Probe: fakeLogProbe{err: errors.New("log backend unreachable")}, Query: `{app="p"}`, Limit: 10}}
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 1, probes, nil)
	if err != nil {
		t.Fatal(err)
	}
	logs := externalProbe(got, "logs")
	if logs == nil || logs.Err != "log backend unreachable" || len(logs.Lines) != 0 {
		t.Fatalf("expected a disclosed probe failure, never silently treated as \"no logs\", got %+v", got.ExternalProbes)
	}
}

func TestRunAdaptiveWithProbesNeverBlocksOnASlowProbe(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	probes := []NamedProbe{{Name: "logs", Probe: fakeLogProbe{delay: time.Hour, lines: []string{"too-late"}}, Query: `{app="p"}`, Limit: 10}}
	got, err := RunAdaptiveWithProbes(ctx, b, r, nil, 2, probes, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > time.Second {
		t.Fatalf("expected RunAdaptiveWithProbes to return promptly once ctx expires rather than waiting on the slow probe, took %v", elapsed)
	}
	if len(got.ExternalProbes) != 0 {
		t.Fatalf("expected no probe result at all when the probe never finished in time, got %+v", got.ExternalProbes)
	}
	if len(got.Steps) != 2 || got.StopReason != "snapshot-query-budget-exhausted" {
		t.Fatalf("expected the existing sequential investigation to still complete normally despite the slow concurrent probe, got %+v", got)
	}
}

// TestRunAdaptiveWithProbesRecordsAndCorrelatesByTraceID confirms
// RunAdaptiveWithProbes (1) stamps a real, non-zero Start/End window on
// each ExternalProbeResult and (2) re-ranks after folding probes in, so a
// trace ID two different probes corroborate for the same resource (see
// evaluator.CorrelateByTraceID) actually raises that hypothesis's own
// Confidence above a plain EvidenceRefs-only baseline -- not just
// disclosed via ExternalProbeRefs the way a single-probe mention is.
func TestRunAdaptiveWithProbesRecordsAndCorrelatesByTraceID(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "checkout-abc123", UID: "checkout-abc123"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	const traceID = "abababababababababababababababab"
	probes := []NamedProbe{
		{Name: "traces", Probe: fakeLogProbe{lines: []string{traceID + " checkout-abc123 120ms"}}, Query: `{}`},
		{Name: "logs", Probe: fakeLogProbe{lines: []string{"request " + traceID + " for checkout-abc123 failed"}}, Query: `{app="checkout"}`},
	}
	start := time.Now()
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"traces", "logs"} {
		p := externalProbe(got, name)
		if p == nil || p.Start.Before(start) || p.Start.After(p.End) || p.End.After(time.Now()) {
			t.Fatalf("expected %s probe to carry a real window bounding its own Query call, got %+v", name, p)
		}
	}
	if len(got.Hypotheses) == 0 {
		t.Fatalf("expected pod.crash-loop to yield at least one hypothesis, got %+v", got)
	}
	for _, h := range got.Hypotheses {
		if len(h.CorrelatedTraceIDs) != 1 || h.CorrelatedTraceIDs[0] != traceID {
			t.Fatalf("expected the shared trace ID corroborated by both traces and logs to be recorded, got %+v", h)
		}
		if h.Confidence <= 0.1 {
			t.Fatalf("expected the trace-ID correlation to have raised Confidence above the bare floor, got %+v", h)
		}
	}
}

func TestRunAdaptiveWithProbesSkipsWhenNotConfigured(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ExternalProbes) != 0 {
		t.Fatalf("expected no probe results at all with no probes configured, got %+v", got.ExternalProbes)
	}
}

// TestRunAdaptiveWithProbesPerProbeTimeoutCutsThatProbeOffEarly confirms a
// probe's own Timeout bounds it independently of the shared ctx: a probe
// whose backend would take an hour, given a 20ms Timeout under a ctx with
// no deadline of its own at all, still fails promptly with its own result
// recorded (disclosed, never silently dropped) rather than ever running
// for the parent's (here, unbounded) budget.
func TestRunAdaptiveWithProbesPerProbeTimeoutCutsThatProbeOffEarly(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	start := time.Now()
	probes := []NamedProbe{{Name: "logs", Probe: fakeLogProbe{delay: time.Hour, lines: []string{"too-late"}}, Query: `{app="p"}`, Timeout: 20 * time.Millisecond}}
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > time.Second {
		t.Fatalf("expected the probe's own Timeout to cut it off promptly despite an unbounded parent ctx, took %v", elapsed)
	}
	logs := externalProbe(got, "logs")
	if logs == nil || logs.Err == "" {
		t.Fatalf("expected a disclosed timeout failure for the over-budget probe, got %+v", got.ExternalProbes)
	}
	if logs.End.Sub(logs.Start) > time.Second {
		t.Fatalf("expected the probe's own recorded window to reflect its 20ms Timeout, not the full hour delay, got %v", logs.End.Sub(logs.Start))
	}
}

// TestRunAdaptiveWithProbesTimeoutNeverExceedsTheSharedDeadline confirms a
// probe's Timeout longer than the shared ctx deadline never overrides it:
// the shared deadline still governs, exactly as before Timeout existed.
func TestRunAdaptiveWithProbesTimeoutNeverExceedsTheSharedDeadline(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	probes := []NamedProbe{{Name: "logs", Probe: fakeLogProbe{delay: time.Hour, lines: []string{"too-late"}}, Query: `{app="p"}`, Timeout: time.Hour}}
	got, err := RunAdaptiveWithProbes(ctx, b, r, nil, 2, probes, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > time.Second {
		t.Fatalf("expected the shared ctx deadline to still cut the investigation short despite a much longer per-probe Timeout, took %v", elapsed)
	}
	if len(got.ExternalProbes) != 0 {
		t.Fatalf("expected no probe result at all when the shared ctx expired before the probe's own Timeout, got %+v", got.ExternalProbes)
	}
}

// TestRunAdaptiveWithProbesSendsProgressForEveryFinishedProbe confirms
// progress receives exactly one event per configured probe, matching that
// probe's own final ExternalProbeResult, once RunAdaptiveWithProbes
// returns -- a real, observable "evento de progresso" distinct from (and
// available before) the folded-in final Result.
func TestRunAdaptiveWithProbesSendsProgressForEveryFinishedProbe(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	probes := []NamedProbe{
		{Name: "logs", Probe: fakeLogProbe{lines: []string{"line1"}}, Query: `{app="p"}`},
		{Name: "metrics", Probe: fakeLogProbe{err: errors.New("backend down")}, Query: `up`},
	}
	progress := make(chan domain.ExternalProbeResult, len(probes))
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, progress)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]domain.ExternalProbeResult{}
	for len(seen) < len(probes) {
		select {
		case p := <-progress:
			seen[p.Probe] = p
		default:
			t.Fatalf("expected one progress event per probe to already be buffered once RunAdaptiveWithProbes returned, got %d/%d", len(seen), len(probes))
		}
	}
	for _, name := range []string{"logs", "metrics"} {
		want := externalProbe(got, name)
		got, ok := seen[name]
		if want == nil || !ok || got.Err != want.Err || len(got.Lines) != len(want.Lines) {
			t.Fatalf("expected progress event for %s to match its final ExternalProbeResult, progress=%+v final=%+v", name, got, want)
		}
	}
}

// TestRunAdaptiveWithProbesProgressSendNeverBlocks confirms an unbuffered,
// never-drained progress channel can never stall a probe's own goroutine
// or this function's return -- the same "never blocks" guarantee the
// internal completion channel already had before progress existed.
func TestRunAdaptiveWithProbesProgressSendNeverBlocks(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	probes := []NamedProbe{{Name: "logs", Probe: fakeLogProbe{lines: []string{"line1"}}, Query: `{app="p"}`}}
	progress := make(chan domain.ExternalProbeResult) // unbuffered, never read
	start := time.Now()
	got, err := RunAdaptiveWithProbes(context.Background(), b, r, nil, 2, probes, progress)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("expected an unread, unbuffered progress channel to never block the investigation")
	}
	if externalProbe(got, "logs") == nil {
		t.Fatalf("expected the probe result to still fold into the final Result despite nobody draining progress, got %+v", got)
	}
}

func TestRunAdaptiveRejectsInvalidBudgetAndRespectsCancellation(t *testing.T) {
	for _, budget := range []int{-1, 0, 4, 100} {
		if _, err := RunAdaptive(context.Background(), domain.Bundle{}, domain.Report{}, nil, budget); err == nil {
			t.Fatal("invalid budget")
		}
	}
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := RunAdaptive(ctx, domain.Bundle{}, r, nil, 2)
	if err != nil || len(got.Steps) != 0 || got.StopReason != "cancelled" {
		t.Fatalf("%+v %v", got, err)
	}
}

// TestRunBoundedHonorsATopologyStepDeclaredByTheProcedureItself reproduces
// the real gap this closes: a runbook.Procedure can now name Topology as
// one of its own two Steps (service-no-endpoints-topology, selected when
// a "service.no-endpoints" finding has no related Events yet), and
// RunBounded -- never RunAdaptive -- must actually run it, surfacing
// topology evidence with no model call and no adaptive-only machinery
// involved at all.
func TestRunBoundedHonorsATopologyStepDeclaredByTheProcedureItself(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	rs := domain.ResourceRef{Cluster: "c", Kind: "ReplicaSet", Namespace: "ns", Name: "rs", UID: "rs"}
	// No Event evidence at all, so the no-related-events precondition
	// selects service-no-endpoints-topology (Steps: Status, Topology)
	// over the plain default (Status, Events).
	b := domain.Bundle{Cluster: "c", Evidence: append([]domain.Evidence{
		{ID: "pod", Observation: domain.Observation{Ref: pod, Owners: []domain.ResourceRef{rs}}},
	}, rsEvidence(rs, 3)...)}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "service.no-endpoints", Resource: pod}}}
	r.Topology = graph.Build(b)

	got, err := RunBounded(context.Background(), b, r, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.RunbookID != "service-no-endpoints-topology" || got.Selection != "B" {
		t.Fatalf("expected the no-related-events topology variant (Status first, Selection B), got %+v", got)
	}
	if len(got.Steps) != 2 || got.Steps[0].ID != runbook.Status || got.Steps[1].ID != runbook.Topology {
		t.Fatalf("expected status then topology, got %+v", got.Steps)
	}
	if len(got.Steps[1].EvidenceRefs) != 3 {
		t.Fatalf("expected RunBounded itself (never RunAdaptive) to resolve topology neighbors and surface the owning ReplicaSet's own evidence, got %+v", got.Steps[1])
	}

	// Once related Events exist, the plain default (Events/Status, no
	// Topology at all) applies instead -- completely unaffected by this
	// variant's existence.
	b.Evidence = append(b.Evidence, domain.Evidence{ID: "ev", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &pod}})
	fallback, err := RunBounded(context.Background(), b, r, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.RunbookID != "workload-availability" {
		t.Fatalf("expected the plain default once related events exist, got %+v", fallback)
	}
}
