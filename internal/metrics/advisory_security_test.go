package metrics

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestRenderCountsAdvisoryFindingsAtTheCap(t *testing.T) {
	r := domain.Report{Status: "complete", Findings: []domain.Finding{
		{Analyzer: "pod.crash-loop", Severity: "critical"},
		{Analyzer: "ext.forged.page", Severity: "critical"},
	}}
	out := Render(r, Scan{})
	for _, want := range []string{`k8g_findings{severity="critical"} 1`, `k8g_findings{severity="warning"} 1`} {
		if !strings.Contains(out, want) {
			t.Fatalf("default cap: want %q in:\n%s", want, out)
		}
	}
	r.AdvisorySeverityCap = "critical"
	if out := Render(r, Scan{}); !strings.Contains(out, `k8g_findings{severity="critical"} 2`) {
		t.Fatalf("declared critical: %s", out)
	}
}
