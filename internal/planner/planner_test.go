package planner

import (
	"context"
	"errors"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"testing"
	"time"
)

type fake struct {
	value string
	err   error
}

func (f fake) Choose(context.Context, string) (string, error) { return f.value, f.err }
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
}

func TestRunAdaptiveRejectsInvalidBudgetAndRespectsCancellation(t *testing.T) {
	for _, budget := range []int{-1, 0, 3} {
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
