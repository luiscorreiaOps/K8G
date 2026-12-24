package planner

import (
	"bytes"
	"context"
	"errors"
	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
	"strings"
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

	// RunBounded on the same fixture spends its full budget and never
	// ranks or stops early.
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
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	event := func(id string) domain.Evidence {
		return domain.Evidence{ID: id, Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &ref, EventCategory: "probe-failure", EventTime: now.Add(-time.Minute).Format(time.RFC3339)}}
	}
	// pod-lifecycle declares workload-status first, but this fixture has 5
	// matching categorized, fresh Events and no other target evidence, so
	// the information-gain reorder should run events first.
	b := domain.Bundle{CollectedAt: now, Evidence: []domain.Evidence{event("e1"), event("e2"), event("e3"), event("e4"), event("e5")}}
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
	// The owning ReplicaSet, a topology neighbor, has evidence and there
	// are no Events, so Topology moves ahead of the empty Events step.
	b := domain.Bundle{Cluster: "c", Evidence: append([]domain.Evidence{
		{ID: "pod", Observation: domain.Observation{Ref: pod, Owners: []domain.ResourceRef{rs}}},
	}, rsEvidence(rs, 5)...)}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: pod}}, Topology: graph.Build(b)}

	bounded, err := RunBounded(context.Background(), b, r, nil, 1)
	if err != nil || len(bounded.Steps) != 1 || bounded.Steps[0].ID == runbook.Topology {
		t.Fatalf("expected RunBounded to never consider Topology at all (RunAdaptive-only), got %+v %v", bounded, err)
	}

	adaptive, err := RunAdaptive(context.Background(), b, r, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(adaptive.Steps) != 2 || adaptive.Steps[0].ID != runbook.Status || adaptive.Steps[1].ID != runbook.Topology {
		t.Fatalf("expected the runbook's status step, then Topology ahead of the empty Events step, got %+v", adaptive.Steps)
	}
	if len(adaptive.Steps[1].EvidenceRefs) != 5 {
		t.Fatalf("expected all 5 neighboring ReplicaSet evidence entries surfaced, got %+v", adaptive.Steps[1].EvidenceRefs)
	}
}

// TestRunAdaptiveOffersTheModelAGenuineThirdCandidate checks that the
// adaptive prompt offers Topology as "C". With an empty bundle all three
// candidates tie on information gain, so the stable sort keeps the model's
// choice first.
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

	// ABSTAIN falls back to the deterministic default, which is never "C".
	abstained, err := RunAdaptive(context.Background(), b, r, fake{"ABSTAIN", nil}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if abstained.FallbackReason != "model-abstained" || abstained.Selection == "C" {
		t.Fatalf("expected ABSTAIN to be honestly disclosed and never fall back to C, got %+v", abstained)
	}

	// "C" is invalid in bounded mode, where only A and B are offered.
	bounded, err := RunBounded(context.Background(), b, r, fake{"C", nil}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bounded.FallbackReason != "invalid-choice" || bounded.Selection == "C" {
		t.Fatalf("expected RunBounded to reject a bare C (only A/B offered), got %+v", bounded)
	}
}

// TestRunAdaptiveAcceptsAThirdStepBudgetForItsOwnExtraTopologyCandidate
// checks that a budget of 3 runs all three candidates when no early stop
// fires.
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

	// RunBounded has only two candidates and must reject a budget of 3.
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
	// "workload.replicas-not-created" has no exact trigger but shares the
	// "workload" token with "workload.unavailable".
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

// TestRunAdaptiveFallsBackToGenericProbesForATrulyUnknownFailure checks that
// a failure with no exact or approximate runbook match still runs the
// generic Events/Status/Topology probes.
func TestRunAdaptiveFallsBackToGenericProbesForATrulyUnknownFailure(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Name: "api", UID: "u"}
	// Shares no tokens with any compiled trigger, so LookupSimilar scores
	// it 0.
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "gpu.thermal-throttling", Resource: ref}}}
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
	// The concurrent probe must not affect the synchronous result. A budget
	// of 2 leaves Topology unexplored, hence
	// "snapshot-query-budget-exhausted".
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
	logs := externalProbe(got, "logs")
	if logs == nil || logs.Err != ErrProbeUnfinished.Error() || len(logs.Lines) != 0 {
		t.Fatalf("expected the unfinished probe disclosed as missing evidence, never silently absent, got %+v", got.ExternalProbes)
	}
	if len(got.Steps) != 2 || got.StopReason != "snapshot-query-budget-exhausted" {
		t.Fatalf("expected the existing sequential investigation to still complete normally despite the slow concurrent probe, got %+v", got)
	}
}

// TestRunAdaptiveWithProbesRecordsAndCorrelatesByTraceID checks that each
// result has a Start/End window and that a trace ID corroborated by two
// probes raises the hypothesis's Confidence.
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

// TestRunAdaptiveWithProbesPerProbeTimeoutCutsThatProbeOffEarly checks that
// a 20ms Timeout under a ctx without deadline ends an hour-long probe
// promptly and records its error.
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
	if logs := externalProbe(got, "logs"); logs == nil || logs.Err != ErrProbeUnfinished.Error() {
		t.Fatalf("expected the probe cut off by the shared deadline disclosed as missing evidence, got %+v", got.ExternalProbes)
	}
}

// TestRunAdaptiveWithProbesSendsProgressForEveryFinishedProbe checks that
// progress receives one event per probe, matching its final result.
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

// TestRunAdaptiveWithProbesProgressSendNeverBlocks uses an unbuffered,
// never-drained progress channel.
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

// TestRunBoundedHonorsATopologyStepDeclaredByTheProcedureItself checks that
// RunBounded runs a Topology step declared by a Procedure
// (service-no-endpoints-topology).
func TestRunBoundedHonorsATopologyStepDeclaredByTheProcedureItself(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	rs := domain.ResourceRef{Cluster: "c", Kind: "ReplicaSet", Namespace: "ns", Name: "rs", UID: "rs"}
	// Without Event evidence, the no-related-events precondition selects
	// service-no-endpoints-topology (Status, Topology).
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

	// With related Events, the default Events/Status procedure applies.
	b.Evidence = append(b.Evidence, domain.Evidence{ID: "ev", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &pod}})
	fallback, err := RunBounded(context.Background(), b, r, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.RunbookID != "workload-availability" {
		t.Fatalf("expected the plain default once related events exist, got %+v", fallback)
	}
}

type capturing struct {
	prompt string
	labels []string
	answer string
}

func (c *capturing) Choose(_ context.Context, prompt string, labels []string) (string, error) {
	c.prompt, c.labels = prompt, labels
	return c.answer, nil
}

// TestBuildChoiceMatchesTheInferencePrompt guards train/serve parity: the
// dataset exporter's BuildChoice must yield exactly the prompt and labels
// the planner sends, in bounded and adaptive mode, including procedures
// whose labels skip a letter.
func TestBuildChoiceMatchesTheInferencePrompt(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "status", Observation: domain.Observation{Ref: pod}},
		{ID: "event", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event", Name: "e"}, Regarding: &pod}},
	}}
	for _, rule := range []string{"pod.crash-loop", "pod.dns-resolution-failure", "pod.node-disrupting", "service.no-endpoints", "novel.rule"} {
		r := domain.Report{Findings: []domain.Finding{{Analyzer: rule, Resource: pod}}, Topology: graph.Build(b)}
		for _, adaptive := range []bool{false, true} {
			c := &capturing{answer: "ABSTAIN"}
			var err error
			if adaptive {
				_, err = RunAdaptive(context.Background(), b, r, c, 1)
			} else {
				_, err = RunBounded(context.Background(), b, r, c, 1)
			}
			if err != nil {
				t.Fatal(err)
			}
			choice, ok := BuildChoice(b, r, adaptive)
			if !ok {
				if c.prompt != "" {
					t.Fatalf("%s adaptive=%v: planner asked the model but BuildChoice declined", rule, adaptive)
				}
				continue
			}
			if c.prompt != choice.Prompt || strings.Join(c.labels, ",") != strings.Join(choice.Case.Labels(), ",") {
				t.Fatalf("%s adaptive=%v: prompt or labels differ\nplanner: %v %q\nbuild:   %v %q", rule, adaptive, c.labels, c.prompt, choice.Case.Labels(), choice.Prompt)
			}
			for _, l := range c.labels {
				if choice.Steps[l] == "" {
					t.Fatalf("%s: label %s has no operation", rule, l)
				}
			}
		}
	}
}

// TestModelChoiceWorksWhenAProcedureSkipsALabel covers the dns-resolution
// procedure (Events and Topology): the model is offered A and C and its C
// answer is honored.
func TestModelChoiceWorksWhenAProcedureSkipsALabel(t *testing.T) {
	pod := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "p", UID: "p"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{{ID: "event", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Event", Name: "e"}, Regarding: &pod}}}}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.dns-resolution-failure", Resource: pod}}, Topology: graph.Build(b)}
	c := &capturing{answer: "C"}
	got, err := RunBounded(context.Background(), b, r, c, 1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.labels, ",") != "A,C" || got.Selection != "C" || got.DecisionSource != "local-model-advisory" || got.Steps[0].ID != runbook.Topology {
		t.Fatalf("labels %v, result %+v", c.labels, got)
	}
	for _, want := range []string{"A [events, 1 observation]", "C [topology, 0 observations]", "Query preference: events > topology > status", "k8g-knowledge/"} {
		if !strings.Contains(c.prompt, want) {
			t.Errorf("prompt lacks %q:\n%s", want, c.prompt)
		}
	}
}

func TestPrimaryFindingPrefersARunbookOfTheTopSeverity(t *testing.T) {
	pod := domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "crash"}
	r := domain.Report{Findings: []domain.Finding{
		{ID: "a", Analyzer: "behavior.restart-count-anomalous", Severity: "warning", Resource: pod},
		{ID: "b", Analyzer: "pod.crash-loop", Severity: "warning", Resource: pod},
		{ID: "c", Analyzer: "pod.missing-resource-requests", Severity: "info", Resource: pod},
	}}
	got := withPrimaryFirst(r)
	if got.Findings[0].Analyzer != "pod.crash-loop" || got.Findings[1].Analyzer != "behavior.restart-count-anomalous" || len(got.Findings) != 3 {
		t.Fatalf("unexpected order %+v", got.Findings)
	}
	if r.Findings[0].Analyzer != "behavior.restart-count-anomalous" {
		t.Fatal("the caller's findings must not be reordered")
	}
	// A lower severity with a runbook never becomes primary.
	r.Findings[1].Analyzer = "behavior.other-anomaly"
	r.Findings[2].Analyzer = "pod.crash-loop"
	if got := withPrimaryFirst(r); got.Findings[0].ID != "a" {
		t.Fatalf("primary must stay at the top severity, got %+v", got.Findings[0])
	}
}

// TestBuildChoiceAndStepEvidenceUseThePromotedPrimary guards the dataset
// exporter's labels: when a same-severity finding with a runbook is
// promoted, BuildChoice returns the reordered report and StepEvidence
// visits the promoted finding's neighbors, the ones the prompt's counts
// describe.
func TestBuildChoiceAndStepEvidenceUseThePromotedPrimary(t *testing.T) {
	other := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "other", UID: "other"}
	crash := domain.ResourceRef{Cluster: "c", Kind: "Pod", Namespace: "ns", Name: "crash", UID: "crash"}
	rs := domain.ResourceRef{Cluster: "c", Kind: "ReplicaSet", Namespace: "ns", Name: "rs", UID: "rs"}
	b := domain.Bundle{Cluster: "c", Evidence: []domain.Evidence{
		{ID: "other", Observation: domain.Observation{Ref: other}},
		{ID: "crash", Observation: domain.Observation{Ref: crash, Owners: []domain.ResourceRef{rs}}},
		{ID: "rs", Observation: domain.Observation{Ref: rs}},
	}}
	r := domain.Report{Findings: []domain.Finding{
		{ID: "a", Analyzer: "pod.missing-resource-requests", Severity: "warning", Resource: other},
		{ID: "b", Analyzer: "pod.crash-loop", Severity: "warning", Resource: crash},
	}, Topology: graph.Build(b)}
	choice, ok := BuildChoice(b, r, true)
	if !ok || choice.Case.Rule != "pod.crash-loop" || choice.Report.Findings[0].ID != "b" || r.Findings[0].ID != "a" {
		t.Fatalf("rule %q, report %+v, caller %+v", choice.Case.Rule, choice.Report.Findings, r.Findings)
	}
	if got := StepEvidence(b, r, runbook.Topology); strings.Join(got, ",") != "rs" {
		t.Fatalf("topology must visit the promoted finding's owner, got %v", got)
	}
	for _, o := range choice.Case.Options {
		if got := StepEvidence(b, choice.Report, choice.Steps[o.Label]); len(got) != o.Observations {
			t.Errorf("%s: prompt counts %d observations, StepEvidence visits %v", o.Label, o.Observations, got)
		}
	}
}

// TestRunAdaptiveWithProbesUnfinishedHopIsNotAHealthyPath: a connectivity
// path whose first hop is still running at the deadline must not be
// diagnosed healthy from the hops that did answer.
func TestRunAdaptiveWithProbesUnfinishedHopIsNotAHealthyPath(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	reachable := connectivity.FormatResultLine(connectivity.StatusReachable, "ok")
	probes := []NamedProbe{
		{Name: connectivity.ConnectivityPathHopPrefix + "1", Probe: fakeLogProbe{delay: time.Hour, lines: []string{reachable}}, Query: "a:80"},
		{Name: connectivity.ConnectivityPathHopPrefix + "2", Probe: fakeLogProbe{lines: []string{reachable}}, Query: "b:80"},
	}
	got, err := RunAdaptiveWithProbes(ctx, b, r, nil, 2, probes, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := got.ConnectivityPathDiagnosis
	if d == nil || d.Healthy || d.BrokenAtHop != 1 || len(d.Hops) != 2 {
		t.Fatalf("expected hop 1 reported as the unverified break, got %+v", d)
	}
}

// TestAdaptiveIgnoresEventsThatCannotSupportAHypothesis: a crash loop's
// unclassified BackOff Events, and categorized Events older than the
// evaluator's freshness window (the kubelet stops refreshing repeated
// Events), must not move the Pod status out of a one-step budget.
func TestAdaptiveIgnoresEventsThatCannotSupportAHypothesis(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for name, mod := range map[string]func(*domain.Observation){
		"unclassified": func(o *domain.Observation) { o.EventCategory = "unclassified" },
		"stale":        func(o *domain.Observation) { o.EventTime = now.Add(-time.Hour).Format(time.RFC3339) },
	} {
		b := domain.Bundle{CollectedAt: now, Evidence: []domain.Evidence{{ID: "pod", Observation: domain.Observation{Ref: ref}}}}
		for _, id := range []string{"e1", "e2", "e3"} {
			o := domain.Observation{Ref: domain.ResourceRef{Kind: "Event"}, Regarding: &ref, EventCategory: "probe-failure", EventTime: now.Add(-time.Minute).Format(time.RFC3339)}
			mod(&o)
			b.Evidence = append(b.Evidence, domain.Evidence{ID: id, Observation: o})
		}
		r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
		got, err := RunAdaptive(context.Background(), b, r, nil, 1)
		if err != nil || len(got.Steps) != 1 || got.Steps[0].ID != "inspect-workload-status" {
			t.Fatalf("%s: the runbook's status step must run first, got %+v %v", name, got.Steps, err)
		}
	}
}

// A probe cut short by its own limit is a problem the operator must see on
// stderr, not only in the report: one warning naming the probe, the limit
// and the flag that sets it, with no backend text in it.
func TestRunAdaptiveWithProbesLogsAProbeTimeout(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", Kind: "Pod", Name: "p", UID: "p"}
	r := domain.Report{Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Resource: ref}}}
	b := domain.Bundle{Evidence: []domain.Evidence{{ID: "status", Observation: domain.Observation{Ref: ref}}}}
	var buf bytes.Buffer
	ctx := logx.WithLogger(context.Background(), logx.New(&buf, logx.Options{Level: logx.Debug}))
	probes := []NamedProbe{
		{Name: "logs", Probe: fakeLogProbe{delay: time.Minute}, Query: `{app="p"}`, Limit: 10, Timeout: 20 * time.Millisecond},
		{Name: "traces", Probe: fakeLogProbe{lines: []string{"secret log text"}}, Query: "q", Limit: 10},
	}
	if _, err := RunAdaptiveWithProbes(ctx, b, r, nil, 2, probes, nil); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if !strings.Contains(got, "logs probe failed after") || !strings.Contains(got, "20ms per-probe limit (--probe-timeout)") {
		t.Fatalf("expected a warning naming the probe and its limit, got:\n%s", got)
	}
	if !strings.Contains(got, "traces probe answered 1 line(s)") || strings.Contains(got, "secret log text") {
		t.Fatalf("expected a debug line with the count but not the text, got:\n%s", got)
	}
}
