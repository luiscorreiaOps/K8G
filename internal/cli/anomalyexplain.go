package cli

import (
	"context"
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// explainAnomalies asks explainer (when non-nil) for a short, sanitized
// AI note on up to maxFindings of anomalyFindings -- the Findings
// monitor.Classifier.Classify just produced this pass -- attaching it to
// the matching entry of report.Findings (matched by Finding.ID, a stable
// hash unaffected by AIExplanation itself). Never more than maxFindings
// real model calls per investigate run or watch sample, regardless of how
// many anomalies were actually detected -- an explicit, operator-set
// budget, the same posture as this project's other model call limits
// (see --model-rate-limit/--model-token-limit/--model-time-limit). A
// failed or empty Explain call simply leaves that Finding's AIExplanation
// unset; it never fails the investigation/sample itself, mirroring the
// existing "falls back to deterministic" behavior of the A/B advisor.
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
