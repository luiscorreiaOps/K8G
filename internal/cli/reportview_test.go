package cli

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func viewFixture() domain.Report {
	ref := func(kind, name string) domain.ResourceRef {
		return domain.ResourceRef{Kind: kind, Namespace: "demo", Name: name}
	}
	return domain.Report{
		Namespace: "demo",
		Status:    "partial",
		Findings: []domain.Finding{
			{Severity: "info", Analyzer: "pod.missing-resource-requests", Resource: ref("Pod", "oom"), Explanation: "No CPU request."},
			{Severity: "warning", Analyzer: "pod.oom-killed", Resource: ref("Pod", "oom"), Explanation: strings.Repeat("Container stress has an OOMKilled termination. ", 4)},
			{Severity: "critical", Analyzer: "workload.unavailable", Resource: ref("Deployment", "checkout"), Explanation: "0/2 available."},
		},
		Coverage: []domain.Coverage{
			{Resource: "/v1, Resource=pods", Status: "complete", Objects: 4, Pages: 1},
			{Resource: "/v1, Resource=events", Status: "partial", Objects: 2, Pages: 1, Reason: "forbidden"},
		},
	}
}

// The text report lists each resource once, its findings under it, wraps
// observations to the terminal and closes with a tally.
func TestReportTextLayout(t *testing.T) {
	v := &reportView{width: 60}
	r := viewFixture()
	v.header(r, "scan")
	v.findings(r.Findings)
	v.coverage(r.Coverage)
	v.tally(r, "scan")
	out := v.b.String()
	order := []string{
		"[K8G] scan  demo",
		"Findings (3 on 2 resources)",
		"Deployment demo/checkout",
		"x critical  workload.unavailable",
		"Pod demo/oom  2 findings",
		"|- ! warning   pod.oom-killed",
		"`- i info      pod.missing-resource-requests",
		"Coverage (1 of 2 lists complete)",
		"! partial  events  2 objects, 1 page",
		"forbidden",
		"1 other list read in full, 4 objects",
		"findings  * 1 critical  * 1 warning  * 1 info",
		"coverage  ! partial",
	}
	at := 0
	for _, want := range order {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("missing %q after offset %d in:\n%s", want, at, out)
		}
		at += i + len(want)
	}
	if strings.Count(out, "Pod demo/oom") != 1 {
		t.Fatalf("a resource must be listed once:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if ansi.StringWidth(l) > 60 {
			t.Fatalf("line wider than the terminal: %q", l)
		}
	}
}

// --explain notes come before the tally, so the tally stays last.
func TestReportTextExplainBeforeTally(t *testing.T) {
	var b strings.Builder
	if err := renderReportText(&b, viewFixture(), "scan", true); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	notes, tally := strings.Index(out, "What these findings mean"), strings.LastIndex(out, "coverage  ! partial")
	if notes < 0 || tally < notes {
		t.Fatalf("notes at %d, tally at %d:\n%s", notes, tally, out)
	}
}
