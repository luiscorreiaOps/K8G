package cli

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
)

// countingExplainer records each Explain prompt in call order, so tests can
// assert both the number of model calls and which findings received one.
type countingExplainer struct {
	prompts []string
	// failOn makes Explain fail for prompts containing this substring.
	failOn string
	// empty makes every call return "", nil.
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

// TestExplainAnomaliesNeverExceedsTheConfiguredBudget: with more findings
// than the budget, calls stop exactly at the budget, in input order.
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
			if f.AIExplanation.KnowledgePack != knowledge.Ref() {
				t.Fatalf("expected the knowledge pack recorded next to the model, got %q", f.AIExplanation.KnowledgePack)
			}
		}
	}
	if annotated != 2 {
		t.Fatalf("expected exactly 2 annotated findings, got %d", annotated)
	}
	if explainer.prompts[0] != knowledge.ExplainPrompt(findings[0]) || !strings.Contains(explainer.prompts[0], "Resource: Pod/demo/pod-0. anomaly for pod-0") {
		t.Fatalf("expected the knowledge pack Explain prompt, got %q", explainer.prompts[0])
	}
}

// TestExplainAnomaliesSkipsAFailedCallWithoutAbortingTheRemainingBudget: a
// failed or empty Explain leaves that Finding's AIExplanation unset and the
// loop continues with the next findings.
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

// TestExplainAnomaliesNoopsWithoutAnExplainerOrABudget: a nil explainer or
// a non-positive budget makes no model call.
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
