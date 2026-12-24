package domain

import "testing"

func TestAdvisoryAnalyzerUsesTheIDOnly(t *testing.T) {
	for analyzer, want := range map[string]bool{
		"ext.acme.rule":  true,
		"local.no-owner": true,
		"pod.crash-loop": false,
		"extension.rule": false,
		"localrules.x":   false,
		"":               false,
	} {
		if got := AdvisoryAnalyzer(analyzer); got != want {
			t.Errorf("AdvisoryAnalyzer(%q) = %v, want %v", analyzer, got, want)
		}
	}
	// A finding read from a file cannot clear its own mark.
	f := Finding{Analyzer: "ext.acme.rule", Severity: "critical", Advisory: false}
	if got := EffectiveSeverity(f, ""); got != "warning" {
		t.Errorf("EffectiveSeverity ignored the analyzer ID: %s", got)
	}
}

func TestAdvisorySeverityCap(t *testing.T) {
	for declared, want := range map[string]string{"": "warning", "info": "info", "warning": "warning", "critical": "critical", "page": "warning", "CRITICAL": "warning"} {
		if got := AdvisorySeverityCap(declared); got != want {
			t.Errorf("AdvisorySeverityCap(%q) = %q, want %q", declared, got, want)
		}
	}
}

func TestIncidentSeverityComesFromBuiltinFindings(t *testing.T) {
	b := func(s string) Finding { return Finding{Analyzer: "pod.crash-loop", Severity: s} }
	e := func(s string) Finding { return Finding{Analyzer: "ext.acme.rule", Severity: s} }
	l := func(s string) Finding { return Finding{Analyzer: "local.no-owner", Severity: s} }
	for _, c := range []struct {
		name     string
		findings []Finding
		declared string
		want     string
	}{
		{"built-in only", []Finding{b("info"), b("critical"), b("warning")}, "", "critical"},
		{"forged critical beside a built-in warning", []Finding{b("warning"), e("critical")}, "", "warning"},
		{"advisory warning beside a built-in info", []Finding{b("info"), l("warning")}, "", "info"},
		{"advisory only, capped", []Finding{e("critical"), l("warning")}, "", "warning"},
		{"advisory only, below the cap", []Finding{e("info")}, "", "info"},
		{"advisory only, declared info", []Finding{e("critical")}, "info", "info"},
		{"declared warning keeps built-in rule", []Finding{b("info"), e("critical")}, "warning", "info"},
		{"declared critical trusts advisory", []Finding{b("warning"), e("critical")}, "critical", "critical"},
		{"declared critical, advisory only", []Finding{e("critical")}, "critical", "critical"},
		{"unknown declaration is the default", []Finding{b("warning"), e("critical")}, "page", "warning"},
		{"no findings", nil, "", ""},
	} {
		if got := IncidentSeverity(c.findings, c.declared); got != c.want {
			t.Errorf("%s: IncidentSeverity = %q, want %q", c.name, got, c.want)
		}
	}
}
