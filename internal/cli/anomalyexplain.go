package cli

import (
	"context"
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// explainAnomalies asks explainer, when non-nil, for a sanitized AI note on
// at most maxFindings of anomalyFindings and attaches it to the matching
// report.Findings entry by Finding.ID. maxFindings is the operator's budget
// of model calls per run or sample. A failed or empty Explain leaves
// AIExplanation unset and never fails the run.
func explainAnomalies(ctx context.Context, report *domain.Report, anomalyFindings []domain.Finding, explainer local.Explainer, modelName string, maxFindings int) {
	if explainer == nil || maxFindings <= 0 {
		return
	}
	for i, f := range anomalyFindings {
		if i >= maxFindings {
			return
		}
		prompt := fmt.Sprintf("Resource: %s/%s/%s. %s", f.Resource.Kind, f.Resource.Namespace, f.Resource.Name, f.Explanation)
		text, err := explainer.Explain(ctx, prompt)
		if err != nil || text == "" {
			continue
		}
		for j := range report.Findings {
			if report.Findings[j].ID == f.ID {
				report.Findings[j].AIExplanation = &domain.AIExplanation{Text: text, Model: modelName}
				break
			}
		}
	}
}
