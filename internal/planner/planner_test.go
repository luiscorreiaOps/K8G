package planner

import (
	"context"
	"errors"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"testing"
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
