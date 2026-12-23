package extanalyzer

import (
	"strings"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
)

// Drop reasons, reported per analyzer in the report's limitations.
const (
	dropUnknownResource   = "resource not in the request"
	dropAmbiguousResource = "ambiguous resource"
	dropInvalidRule       = "invalid rule ID"
	dropInvalidSeverity   = "invalid severity"
	dropEmptyExplanation  = "empty explanation"
	dropDuplicate         = "duplicate"
	dropOverLimit         = "over the findings limit"
)

var severityNames = map[pb.Severity]string{pb.Severity_SEVERITY_INFO: "info", pb.Severity_SEVERITY_WARNING: "warning", pb.Severity_SEVERITY_CRITICAL: "critical"}
var confidenceNames = map[pb.Confidence]string{pb.Confidence_CONFIDENCE_LOW: "low", pb.Confidence_CONFIDENCE_MEDIUM: "medium", pb.Confidence_CONFIDENCE_HIGH: "high"}

// converted is the outcome of validating one response.
type converted struct {
	findings []domain.Finding
	dropped  map[string]int
	capped   int
}

// convert validates resp against the objects that were sent and returns
// the findings K8G accepts. completeness is the report status recorded on
// each finding.
func convert(name string, d description, resp *pb.AnalyzeResponse, sent []domain.Evidence, o Options, completeness string) converted {
	out := converted{dropped: map[string]int{}}
	byName := map[string][]domain.Evidence{}
	for _, e := range sent {
		r := e.Observation.Ref
		key := r.Kind + "\x00" + r.Namespace + "\x00" + r.Name
		byName[key] = append(byName[key], e)
	}
	limit := o.MaxFindings
	if d.maxFindings > 0 && d.maxFindings < limit {
		limit = d.maxFindings
	}
	seen := map[string]bool{}
	for _, f := range resp.GetFindings() {
		rule := f.GetRuleId()
		if !ruleRE.MatchString(rule) || strings.Contains(rule, "..") {
			out.dropped[dropInvalidRule]++
			continue
		}
		severity, ok := severityNames[f.GetSeverity()]
		if !ok {
			out.dropped[dropInvalidSeverity]++
			continue
		}
		e, reason := resolve(f.GetResource(), byName)
		if reason != "" {
			out.dropped[reason]++
			continue
		}
		explanation := sanitize(f.GetExplanation(), maxExplanation)
		if explanation == "" {
			out.dropped[dropEmptyExplanation]++
			continue
		}
		if severityRank[severity] > severityRank[o.MaxSeverity] {
			severity = o.MaxSeverity
			out.capped++
		}
		next := []string{}
		for _, step := range f.GetNextSteps() {
			if len(next) == maxNextSteps {
				break
			}
			if s := sanitize(step, maxNextStep); s != "" {
				next = append(next, s)
			}
		}
		confidence, ok := confidenceNames[f.GetConfidence()]
		if !ok {
			confidence = "low"
		}
		id := RulePrefix + name + "." + rule
		ref := e.Observation.Ref
		findingID := domain.Hash([]string{id, ref.Key(), explanation})
		if seen[findingID] {
			out.dropped[dropDuplicate]++
			continue
		}
		if len(out.findings) == limit {
			out.dropped[dropOverLimit]++
			continue
		}
		seen[findingID] = true
		out.findings = append(out.findings, domain.Finding{
			ID: findingID, Analyzer: id, AnalyzerVersion: d.version, Severity: severity, Resource: ref,
			EvidenceRefs: []string{e.ID}, Confidence: confidence, Explanation: explanation, NextSteps: next,
			Completeness: completeness, GitOpsManaged: domain.GitOpsManagedFromHashedLabels(e.Observation.Labels),
		})
	}
	return out
}

// resolve finds the one sent object a finding refers to. api_version and
// uid narrow the match when set; they never widen it.
func resolve(r *pb.ObjectRef, byName map[string][]domain.Evidence) (domain.Evidence, string) {
	if r == nil {
		return domain.Evidence{}, dropUnknownResource
	}
	var match []domain.Evidence
	for _, e := range byName[r.GetKind()+"\x00"+r.GetNamespace()+"\x00"+r.GetName()] {
		ref := e.Observation.Ref
		if (r.GetApiVersion() == "" || r.GetApiVersion() == ref.APIVersion) && (r.GetUid() == "" || r.GetUid() == ref.UID) {
			match = append(match, e)
		}
	}
	switch len(match) {
	case 0:
		return domain.Evidence{}, dropUnknownResource
	case 1:
		return match[0], ""
	}
	return domain.Evidence{}, dropAmbiguousResource
}

// sanitize makes analyzer text safe to store and display: whitespace
// collapsed to single spaces, secret and PII shapes redacted, control and
// format characters removed, and the result capped at max runes.
func sanitize(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	s = evidence.RedactLine(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > max {
		s = string(runes[:max-3]) + "..."
	}
	return strings.TrimSpace(s)
}
