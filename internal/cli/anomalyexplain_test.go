package cli

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// countingExplainer records every prompt it was asked to Explain, in call
// order, so a test can assert both the TOTAL number of real model calls
// (the --anomaly-ai-max-findings budget) and WHICH findings, in which
// order, actually received one -- explainAnomalies must never call the
// model more times than its budget allows, regardless of how many
// anomalyFindings it was handed.
type countingExplainer struct {
	prompts []string
	// failOn, if non-empty, makes Explain return an error for any prompt
	// containing this substring -- one failing Finding must never abort
	// the budget loop for the ones after it.
	failOn string
	// empty, if true, makes every call return "", nil (a model that ran
	// but had nothing useful to say) -- also must never attach a note or
	// abort the loop.
	empty bool
}

func (c *countingExplainer) Explain(ctx context.Context, prompt string) (string, error) {
	c.prompts = append(c.prompts, prompt)
	if c.failOn != "" && strings.Contains(prompt, c.failOn) {
		return "", fmt.Errorf("simulated model failure")
	}
	if c.empty {
		return "", nil
	}
	return "note about " + prompt, nil
}

func anomalyFindingsFixture(n int) []domain.Finding {
	findings := make([]domain.Finding, n)
	for i := range findings {
		name := fmt.Sprintf("pod-%d", i)
		findings[i] = domain.Finding{
			ID:          domain.Hash([]string{"behavior.restart-count-anomalous", name}),
			Analyzer:    "behavior.restart-count-anomalous",
			Resource:    domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: name},
			Explanation: "anomaly for " + name,
		}
	}
	return findings
}

// TestExplainAnomaliesNeverExceedsTheConfiguredBudget covers the
// --anomaly-ai-max-findings bound itself: given more anomalyFindings than
// the budget allows, explainAnomalies must stop requesting model calls
// (and so stop attaching AIExplanation) exactly at the budget, in the
// same order anomalyFindings was handed in -- never a random subset, and
// never more real calls than the operator's own configured limit,
// regardless of how many anomalies a single pass actually detected.
func TestExplainAnomaliesNeverExceedsTheConfiguredBudget(t *testing.T) {
	findings := anomalyFindingsFixture(5)
	report := &domain.Report{Findings: append([]domain.Finding{}, findings...)}
	explainer := &countingExplainer{}
	explainAnomalies(context.Background(), report, findings, explainer, "test-model", 2)
	if len(explainer.prompts) != 2 {
		t.Fatalf("expected exactly 2 real model calls (the budget), got %d: %v", len(explainer.prompts), explainer.prompts)
	}
	var annotated int
	for i, f := range report.Findings {
		if f.AIExplanation != nil {
			annotated++
			if i >= 2 {
				t.Fatalf("expected only the first 2 (budget-ordered) findings annotated, but index %d (%s) was", i, f.Resource.Name)
			}
			if f.AIExplanation.Model != "test-model" {
				t.Fatalf("expected the model name threaded through, got %q", f.AIExplanation.Model)
			}
		}
	}
	if annotated != 2 {
		t.Fatalf("expected exactly 2 annotated findings, got %d", annotated)
	}
}

// TestExplainAnomaliesSkipsAFailedCallWithoutAbortingTheRemainingBudget
// covers isolation between findings: one Explain call failing (or
// returning an empty string, a model that ran but had nothing useful to
// say) must leave that one Finding's AIExplanation unset without
// consuming the rest of the operator's budget on the findings after it.
func TestExplainAnomaliesSkipsAFailedCallWithoutAbortingTheRemainingBudget(t *testing.T) {
	findings := anomalyFindingsFixture(3)
	report := &domain.Report{Findings: append([]domain.Finding{}, findings...)}
	explainer := &countingExplainer{failOn: "pod-0"}
	explainAnomalies(context.Background(), report, findings, explainer, "test-model", 3)
	if len(explainer.prompts) != 3 {
		t.Fatalf("expected all 3 within budget to be attempted despite the first failing, got %d calls", len(explainer.prompts))
	}
	if report.Findings[0].AIExplanation != nil {
		t.Fatalf("expected the failed call to leave AIExplanation unset, got %+v", report.Findings[0].AIExplanation)
	}
	if report.Findings[1].AIExplanation == nil || report.Findings[2].AIExplanation == nil {
		t.Fatalf("expected the findings after the failed one to still be annotated")
	}
}

// TestExplainAnomaliesNoopsWithoutAnExplainerOrABudget mirrors the CLI's
// own gating (--anomaly-ai-explain requires --llm choice and
// --baseline-file): a nil explainer (no --llm choice/--anomaly-ai-explain)
// or a non-positive budget must never attempt a single model call.
func TestExplainAnomaliesNoopsWithoutAnExplainerOrABudget(t *testing.T) {
	findings := anomalyFindingsFixture(2)
	report := &domain.Report{Findings: append([]domain.Finding{}, findings...)}
	explainAnomalies(context.Background(), report, findings, nil, "test-model", 5)
	for _, f := range report.Findings {
		if f.AIExplanation != nil {
			t.Fatalf("expected no annotation with a nil explainer")
		}
	}
	explainer := &countingExplainer{}
	explainAnomalies(context.Background(), report, findings, explainer, "test-model", 0)
	if len(explainer.prompts) != 0 {
		t.Fatalf("expected zero calls with a zero budget, got %d", len(explainer.prompts))
	}
}
