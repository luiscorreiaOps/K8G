// Package metrics renders a scan report as Prometheus text exposition format
// and serves it on an authenticated, loopback-only HTTP endpoint. Labels stay
// coarse and categorical (severity, status); no resource name, namespace or
// other potentially sensitive value is ever emitted as a label or value.
package metrics

import (
	"fmt"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Render produces Prometheus/OpenMetrics text version 0.0.4 exposition for one
// report: no counters are retained between calls, so each render reflects
// only the most recent scan passed in.
func Render(r domain.Report) string {
	var b strings.Builder
	findingsBySeverity := map[string]int{}
	for _, f := range r.Findings {
		findingsBySeverity[f.Severity]++
	}
	incidentsBySeverity := map[string]int{}
	for _, i := range r.Incidents {
		incidentsBySeverity[i.Severity]++
	}
	coverageByStatus := map[string]int{}
	for _, c := range r.Coverage {
		coverageByStatus[c.Status]++
	}
	writeMetric(&b, "k8g_findings_total", "Findings in the most recent scan, by severity.", "severity", findingsBySeverity)
	writeMetric(&b, "k8g_incidents_total", "Correlated incidents in the most recent scan, by severity.", "severity", incidentsBySeverity)
	writeMetric(&b, "k8g_coverage_entries_total", "Collection coverage entries in the most recent scan, by status.", "status", coverageByStatus)
	complete := 0
	if r.Status == "complete" {
		complete = 1
	}
	fmt.Fprintf(&b, "# HELP k8g_scan_complete Whether the most recent scan's coverage was fully complete (1) or partial (0).\n# TYPE k8g_scan_complete gauge\nk8g_scan_complete %d\n", complete)
	return b.String()
}

func writeMetric(b *strings.Builder, name, help, label string, counts map[string]int) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=%q} %d\n", name, label, k, counts[k])
	}
}
