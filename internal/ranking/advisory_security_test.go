package ranking

import (
	"context"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// A forged critical external finding gets no more priority than the same
// finding at warning unless the operator declared the cap critical.
func TestRankCountsAdvisorySeverityAtTheCap(t *testing.T) {
	now := time.Now()
	score := func(severity, declared string) float64 {
		t.Helper()
		ref := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Namespace: "shop", Name: "checkout", UID: "u1"}
		r := domain.Report{Status: "complete", AdvisorySeverityCap: declared, Findings: []domain.Finding{
			{ID: "1", Analyzer: "ext.forged.page", Severity: severity, Confidence: "high", Completeness: "complete", Resource: ref},
		}}
		if _, err := (Ranker{Model: Prior(), Scope: ScopeGlobal, Now: now}).Apply(context.Background(), &r, nil); err != nil {
			t.Fatal(err)
		}
		return r.Findings[0].Rank.Score
	}
	if critical, warning := score("critical", ""), score("warning", ""); critical != warning {
		t.Fatalf("default cap: critical %v, warning %v", critical, warning)
	}
	if critical, warning := score("critical", "critical"), score("warning", "critical"); critical <= warning {
		t.Fatalf("declared critical: critical %v, warning %v", critical, warning)
	}
}
