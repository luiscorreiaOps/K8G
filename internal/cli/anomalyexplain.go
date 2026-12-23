package cli

import (
	"context"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// explainAnomalies asks explainer, when non-nil, for a sanitized AI note on
// at most maxFindings of anomalyFindings and attaches it to the matching
// report.Findings entry by Finding.ID. maxFindings is the operator's budget
// of model calls per run or sample. A failed or empty Explain leaves
// AIExplanation unset and never fails the run. The prompt comes from
// knowledge.ExplainPrompt, the same builder the fine-tuning dataset uses.
func explainAnomalies(ctx context.Context, report *domain.Report, anomalyFindings []domain.Finding, explainer local.Explainer, modelName string, maxFindings int) {
	if explainer == nil || maxFindings <= 0 {
		return
	}
	log := logx.From(ctx).Named("advisor")
	for i, f := range anomalyFindings {
		if i >= maxFindings {
			log.Infof("anomaly explanations capped at %d of %d finding(s) (--anomaly-ai-max-findings)", maxFindings, len(anomalyFindings))
			return
		}
		started := time.Now()
		usage := &telemetry.GenAIUsage{}
		text, err := explainer.Explain(telemetry.WithGenAIUsage(ctx, usage), knowledge.ExplainPrompt(f))
		elapsed := logx.Duration(time.Since(started))
		outcome := telemetry.AdvisorSelected
		if err != nil {
			outcome = telemetry.AdvisorErrorOutcome(err)
		} else if text == "" {
			outcome = telemetry.AdvisorInvalid
		}
		telemetry.RecordAdvisorCall(ctx, "explain", outcome, *usage)
		if err != nil {
			if logx.IsReported(err) {
				log.Infof("anomaly explanation for %s not requested (%s); the finding is reported without a note", f.Analyzer, err)
			} else {
				log.Warnf("anomaly explanation for %s failed after %s (%s); the finding is reported without a note", f.Analyzer, elapsed, err)
			}
			continue
		}
		if text == "" {
			log.Warnf("anomaly explanation for %s was empty after sanitizing and the grounding check (%s); the finding is reported without a note", f.Analyzer, elapsed)
			continue
		}
		log.Infof("anomaly explanation for %s from %s in %s (%d chars)", f.Analyzer, modelName, elapsed, len(text))
		for j := range report.Findings {
			if report.Findings[j].ID == f.ID {
				report.Findings[j].AIExplanation = &domain.AIExplanation{Text: text, Model: modelName, KnowledgePack: knowledge.Ref()}
				break
			}
		}
	}
}
