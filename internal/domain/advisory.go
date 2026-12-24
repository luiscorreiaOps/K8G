package domain

import "strings"

// Advisory findings come from outside K8G's built-in analyzers: external
// analyzers (analyzer IDs "ext.<name>.<rule>") and a cluster's local rules
// ("local.<name>"). K8G checks that they refer to collected objects but not
// their reasoning, so a compromised or careless source could report any
// severity. They keep their own severity in reports, marked advisory, but
// what they may decide is bounded:
//
//   - An incident's severity is that of its built-in findings. An incident
//     made only of advisory findings takes their severity, at most the
//     advisory cap.
//   - Gates that act on severity (--fail-on, metrics by severity, learned
//     ranking priors) count an advisory finding at most at the cap.
//
// The advisory cap is warning unless the operator declared
// --external-analyzer-max-severity (also externalAnalyzers.maxSeverity in
// --config and the Helm chart). Declaring critical says the operator trusts
// those sources like built-in analyzers: their findings then count toward
// every incident, up to critical.
const (
	// ExternalAnalyzerPrefix starts the analyzer IDs of external analyzer
	// findings.
	ExternalAnalyzerPrefix = "ext."
	// LocalRulePrefix starts the analyzer IDs of local rule findings.
	LocalRulePrefix = "local."
	// DefaultAdvisorySeverityCap is the advisory cap when none is declared.
	DefaultAdvisorySeverityCap = "warning"
)

// AdvisoryAnalyzer reports whether analyzer is an external analyzer or a
// local rule. It looks only at the ID, never at Finding.Advisory, so a
// finding read from a file cannot declare itself built-in.
func AdvisoryAnalyzer(analyzer string) bool {
	return strings.HasPrefix(analyzer, ExternalAnalyzerPrefix) || strings.HasPrefix(analyzer, LocalRulePrefix)
}

// AdvisorySeverityCap returns the highest severity advisory findings may
// give an incident or a gate: declared when it is info, warning or
// critical, and DefaultAdvisorySeverityCap otherwise (nothing declared).
func AdvisorySeverityCap(declared string) string {
	switch declared {
	case "info", "warning", "critical":
		return declared
	}
	return DefaultAdvisorySeverityCap
}

// EffectiveSeverity is the severity f counts with in incidents and gates:
// its own for a built-in finding, at most AdvisorySeverityCap(capDeclared)
// for an advisory one. The finding itself is not changed.
func EffectiveSeverity(f Finding, capDeclared string) string {
	if !AdvisoryAnalyzer(f.Analyzer) {
		return f.Severity
	}
	limit := AdvisorySeverityCap(capDeclared)
	if SeverityRank(f.Severity) < SeverityRank(limit) {
		return limit
	}
	return f.Severity
}

// IncidentSeverity is the severity of an incident made of findings (see the
// rules above). It is "" only for no findings.
func IncidentSeverity(findings []Finding, capDeclared string) string {
	limit := AdvisorySeverityCap(capDeclared)
	builtin, advisory := "", ""
	for _, f := range findings {
		if AdvisoryAnalyzer(f.Analyzer) {
			advisory = higherSeverity(advisory, EffectiveSeverity(f, limit))
		} else {
			builtin = higherSeverity(builtin, f.Severity)
		}
	}
	switch {
	case builtin == "":
		return advisory
	case limit == "critical":
		return higherSeverity(builtin, advisory)
	}
	return builtin
}

// higherSeverity returns the more urgent of a and b ("" is the least).
func higherSeverity(a, b string) string {
	if a == "" || b != "" && SeverityRank(b) < SeverityRank(a) {
		return b
	}
	return a
}
