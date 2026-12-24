// Package metrics renders a scan report as Prometheus text exposition format
// and serves it on an authenticated, loopback-only HTTP endpoint. Labels stay
// coarse and categorical (severity, status, rule, version); no resource
// name, namespace or other potentially sensitive value is ever emitted as a
// label or value.
package metrics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Scan describes the collection behind a report: when it finished, how
// long collection and analysis took, and the K8G version that ran it.
type Scan struct {
	At       time.Time
	Duration time.Duration
	Version  string
}

// Every severity and coverage status is always emitted, zero included, so
// a dashboard or alert sees 0 rather than an absent series.
var (
	severities       = []string{"critical", "warning", "info"}
	coverageStatuses = []string{"complete", "partial", "unavailable"}
)

// maxRuleSeries bounds the per-rule series one render emits; rules beyond
// it (by finding count) are summed under rule="other".
const maxRuleSeries = 100

// Render produces Prometheus/OpenMetrics text version 0.0.4 exposition for one
// report: no counters are retained between calls, so each render reflects
// only the most recent scan passed in.
func Render(r domain.Report, scan Scan) string {
	var b strings.Builder
	findingsBySeverity := zeroed(severities)
	type ruleKey struct{ rule, severity string }
	byRule := map[ruleKey]int{}
	for _, f := range r.Findings {
		// Alerts are written on these series, so an advisory finding
		// counts at most at the advisory cap, as in incidents.
		severity := domain.EffectiveSeverity(f, r.AdvisorySeverityCap)
		findingsBySeverity[severity]++
		byRule[ruleKey{f.Analyzer, severity}]++
	}
	incidentsBySeverity := zeroed(severities)
	for _, i := range r.Incidents {
		incidentsBySeverity[i.Severity]++
	}
	coverageByStatus := zeroed(coverageStatuses)
	objects := 0
	for _, c := range r.Coverage {
		coverageByStatus[c.Status]++
		objects += c.Objects
	}
	writeMetric(&b, "k8g_findings", "Findings in the most recent scan, by severity.", "severity", findingsBySeverity)
	writeMetric(&b, "k8g_incidents", "Correlated incidents in the most recent scan, by severity.", "severity", incidentsBySeverity)
	writeMetric(&b, "k8g_coverage_entries", "Collection coverage entries in the most recent scan, by status.", "status", coverageByStatus)

	keys := make([]ruleKey, 0, len(byRule))
	for k := range byRule {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if byRule[keys[i]] != byRule[keys[j]] {
			return byRule[keys[i]] > byRule[keys[j]]
		}
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		return keys[i].severity < keys[j].severity
	})
	other := map[string]int{}
	if len(keys) > maxRuleSeries {
		for _, k := range keys[maxRuleSeries:] {
			other[k.severity] += byRule[k]
		}
		keys = keys[:maxRuleSeries]
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		return keys[i].severity < keys[j].severity
	})
	b.WriteString("# HELP k8g_findings_by_rule Findings in the most recent scan, by rule and severity.\n# TYPE k8g_findings_by_rule gauge\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "k8g_findings_by_rule{rule=%q,severity=%q} %d\n", labelValue(k.rule), labelValue(k.severity), byRule[k])
	}
	for _, s := range severities {
		if other[s] > 0 {
			fmt.Fprintf(&b, "k8g_findings_by_rule{rule=\"other\",severity=%q} %d\n", s, other[s])
		}
	}

	complete := 0
	if r.Status == "complete" {
		complete = 1
	}
	fmt.Fprintf(&b, "# HELP k8g_scan_complete Whether the most recent scan's coverage was fully complete (1) or partial (0).\n# TYPE k8g_scan_complete gauge\nk8g_scan_complete %d\n", complete)
	fmt.Fprintf(&b, "# HELP k8g_scan_objects Objects collected by the most recent scan.\n# TYPE k8g_scan_objects gauge\nk8g_scan_objects %d\n", objects)
	if !scan.At.IsZero() {
		fmt.Fprintf(&b, "# HELP k8g_scan_timestamp_seconds When the most recent scan finished, as a Unix time.\n# TYPE k8g_scan_timestamp_seconds gauge\nk8g_scan_timestamp_seconds %d\n", scan.At.Unix())
	}
	fmt.Fprintf(&b, "# HELP k8g_scan_duration_seconds How long the most recent collection and analysis took.\n# TYPE k8g_scan_duration_seconds gauge\nk8g_scan_duration_seconds %s\n", strconv.FormatFloat(scan.Duration.Seconds(), 'f', 3, 64))
	version := scan.Version
	if version == "" {
		version = "unknown"
	}
	fmt.Fprintf(&b, "# HELP k8g_build_info The K8G version serving these metrics.\n# TYPE k8g_build_info gauge\nk8g_build_info{version=%q} 1\n", labelValue(version))
	return b.String()
}

func zeroed(keys []string) map[string]int {
	m := make(map[string]int, len(keys))
	for _, k := range keys {
		m[k] = 0
	}
	return m
}

// labelValue keeps a label value printable and short: rule names and
// versions are plain identifiers, but an external analyzer's rule is
// third-party text.
func labelValue(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return '_'
		}
		return r
	}, s)
	if len(s) > 128 {
		s = s[:128]
	}
	return s
}

func writeMetric(b *strings.Builder, name, help, label string, counts map[string]int) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=%q} %d\n", name, label, labelValue(k), counts[k])
	}
}
