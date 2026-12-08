package metrics

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestRenderCountsBySeverityAndStatus(t *testing.T) {
	r := domain.Report{
		Status:   "partial",
		Findings: []domain.Finding{{Severity: "warning"}, {Severity: "warning"}, {Severity: "critical"}},
		Incidents: []domain.Incident{
			{Severity: "warning"},
		},
		Coverage: []domain.Coverage{{Status: "complete"}, {Status: "partial"}, {Status: "partial"}},
	}
	out := Render(r)
	for _, want := range []string{
		`k8g_findings_total{severity="warning"} 2`,
		`k8g_findings_total{severity="critical"} 1`,
		`k8g_incidents_total{severity="warning"} 1`,
		`k8g_coverage_entries_total{status="complete"} 1`,
		`k8g_coverage_entries_total{status="partial"} 2`,
		`k8g_scan_complete 0`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestRenderCompleteStatusGauge(t *testing.T) {
	out := Render(domain.Report{Status: "complete"})
	if !strings.Contains(out, "k8g_scan_complete 1") {
		t.Fatalf("expected k8g_scan_complete 1 for a complete scan, got:\n%s", out)
	}
}

func TestRenderOmitsEmptyLabelSets(t *testing.T) {
	out := Render(domain.Report{Status: "complete"})
	if strings.Contains(out, `k8g_findings_total{severity=`) {
		t.Fatalf("expected no findings label lines when there are no findings, got:\n%s", out)
	}
}

func TestRenderNeverEmitsResourceIdentifiers(t *testing.T) {
	r := domain.Report{
		Status: "complete",
		Findings: []domain.Finding{{
			Severity: "warning",
			Resource: domain.ResourceRef{Cluster: "secret-cluster-id", Namespace: "secret-ns", Name: "secret-pod-name"},
		}},
	}
	out := Render(r)
	for _, sensitive := range []string{"secret-cluster-id", "secret-ns", "secret-pod-name"} {
		if strings.Contains(out, sensitive) {
			t.Fatalf("rendered metrics must never contain resource identifiers, found %q in:\n%s", sensitive, out)
		}
	}
}
