package metrics

import (
	"fmt"
	"strings"
	"testing"
	"time"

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
	out := Render(r, Scan{})
	for _, want := range []string{
		`k8g_findings{severity="warning"} 2`,
		`k8g_findings{severity="critical"} 1`,
		`k8g_incidents{severity="warning"} 1`,
		`k8g_coverage_entries{status="complete"} 1`,
		`k8g_coverage_entries{status="partial"} 2`,
		`k8g_scan_complete 0`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestRenderCompleteStatusGauge(t *testing.T) {
	out := Render(domain.Report{Status: "complete"}, Scan{})
	if !strings.Contains(out, "k8g_scan_complete 1") {
		t.Fatalf("expected k8g_scan_complete 1 for a complete scan, got:\n%s", out)
	}
}

// TestRenderEmitsZeroes: an empty scan reports 0 for every severity and
// status, so dashboards and alerts see zero rather than no series.
func TestRenderEmitsZeroes(t *testing.T) {
	out := Render(domain.Report{Status: "complete"}, Scan{})
	for _, want := range []string{
		`k8g_findings{severity="critical"} 0`,
		`k8g_findings{severity="info"} 0`,
		`k8g_incidents{severity="warning"} 0`,
		`k8g_coverage_entries{status="unavailable"} 0`,
		`k8g_scan_objects 0`,
		`k8g_build_info{version="unknown"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "k8g_findings_by_rule{") || strings.Contains(out, "k8g_scan_timestamp_seconds ") {
		t.Fatalf("no rule series and no timestamp without findings and a scan time:\n%s", out)
	}
}

func TestRenderRulesFreshnessAndBounds(t *testing.T) {
	r := domain.Report{Status: "complete", Coverage: []domain.Coverage{{Status: "complete", Objects: 7}, {Status: "partial", Objects: 3}}}
	for i := range 130 {
		r.Findings = append(r.Findings, domain.Finding{Severity: "warning", Analyzer: fmt.Sprintf("ext.lab.rule-%03d", i)})
	}
	r.Findings = append(r.Findings, domain.Finding{Severity: "critical", Analyzer: "pod.crash-loop"}, domain.Finding{Severity: "critical", Analyzer: "pod.crash-loop"},
		domain.Finding{Severity: "info", Analyzer: "ext.x.bad\n\"}{evil=\"1"})
	at := time.Unix(1_800_000_000, 0)
	out := Render(r, Scan{At: at, Duration: 1500 * time.Millisecond, Version: "1.2.3"})
	for _, want := range []string{
		`k8g_findings_by_rule{rule="pod.crash-loop",severity="critical"} 2`,
		`k8g_findings_by_rule{rule="other",severity="warning"}`,
		`k8g_scan_objects 10`,
		`k8g_scan_timestamp_seconds 1800000000`,
		`k8g_scan_duration_seconds 1.500`,
		`k8g_build_info{version="1.2.3"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "k8g_findings_by_rule{"); n > maxRuleSeries+len(severities) {
		t.Fatalf("%d rule series, more than the bound", n)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "evil") && !strings.HasPrefix(line, "k8g_findings_by_rule{rule=\"ext.x.bad_\\\"}{evil=\\\"1\"") && !strings.Contains(line, `rule="other"`) {
			t.Fatalf("a rule name broke the exposition format: %q", line)
		}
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
	out := Render(r, Scan{})
	for _, sensitive := range []string{"secret-cluster-id", "secret-ns", "secret-pod-name"} {
		if strings.Contains(out, sensitive) {
			t.Fatalf("rendered metrics must never contain resource identifiers, found %q in:\n%s", sensitive, out)
		}
	}
}
