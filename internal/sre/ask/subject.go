package ask

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
)

// Bounds of one Subject. Each text is cut to maxText bytes; the lists
// keep their first entries.
const (
	maxText       = 240
	maxEvidence   = 12
	maxTimeline   = 12
	maxHypotheses = 8
	maxFindings   = 10
	maxLists      = 24
	maxKnowledge  = 6
)

// Subject is one item's data, the only data a question about it sends.
// Every text in it is cluster or file text: cleaned and bounded here, and
// sent to the model as delimited data, never as instructions.
type Subject struct {
	Kind Kind `json:"kind"`
	// Target names the item for people ("Pod demo/web").
	Target string `json:"target"`
	// Key identifies the item within its snapshot, for caches.
	Key        string            `json:"-"`
	Facts      map[string]string `json:"facts,omitempty"`
	Evidence   []EvidenceItem    `json:"evidence,omitempty"`
	Timeline   []string          `json:"timeline,omitempty"`
	Hypotheses []string          `json:"hypotheses,omitempty"`
	Findings   []string          `json:"findings,omitempty"`
	Lists      []string          `json:"lists,omitempty"`
	Knowledge  []string          `json:"knowledge,omitempty"`
	// Resources are the resources an answer may point to, written
	// Kind/namespace/name (Kind/name for a Node), for questions that ask
	// for one (Answer.Pointers).
	Resources []string `json:"resources,omitempty"`
	// Refs are the resources the item names, for pseudonymization.
	Refs []domain.ResourceRef `json:"-"`

	byID map[string]string
	ev   map[string]domain.Evidence
}

// EvidenceItem is one evidence excerpt and the label a citation uses.
type EvidenceItem struct {
	Label   string `json:"label"`
	ID      string `json:"-"`
	Summary string `json:"summary"`
}

func clean(s string) string { return evidence.SafeText(s, maxText) }

func newSubject(kind Kind, target, key string, b domain.Bundle) *Subject {
	s := &Subject{Kind: kind, Target: clean(target), Key: key, Facts: map[string]string{}, byID: map[string]string{}, ev: map[string]domain.Evidence{}}
	for _, e := range b.Evidence {
		s.ev[e.ID] = e
	}
	return s
}

func (s *Subject) fact(name, value string) {
	if v := clean(value); v != "" {
		s.Facts[name] = v
	}
}

// cite adds the evidence with id, when the snapshot has it and there is
// room, and returns its label ("E3"), or "" when it is not sent.
func (s *Subject) cite(id string) string {
	if l, ok := s.byID[id]; ok {
		return l
	}
	e, ok := s.ev[id]
	if !ok || len(s.Evidence) >= maxEvidence {
		return ""
	}
	l := fmt.Sprintf("E%d", len(s.Evidence)+1)
	s.byID[id] = l
	s.Evidence = append(s.Evidence, EvidenceItem{Label: l, ID: id, Summary: clean(summarize(e))})
	s.Refs = append(s.Refs, e.Observation.Ref)
	return l
}

// cites is the labels of ids that are sent, as "[E1][E2]".
func (s *Subject) cites(ids []string) string {
	var b strings.Builder
	for _, id := range ids {
		if l := s.cite(id); l != "" {
			b.WriteString("[" + l + "]")
		}
	}
	return b.String()
}

func appendBounded(list []string, max int, text string) []string {
	if len(list) >= max {
		return list
	}
	if t := clean(text); t != "" {
		return append(list, t)
	}
	return list
}

// summarize is one evidence excerpt: the resource and its observed state,
// from the collected fields only.
func summarize(e domain.Evidence) string {
	o := e.Observation
	parts := []string{refText(o.Ref)}
	if o.Phase != "" {
		parts = append(parts, "phase "+o.Phase)
	}
	if o.Desired > 0 || o.Available > 0 {
		parts = append(parts, fmt.Sprintf("available %d of %d", o.Available, o.Desired))
	}
	for _, c := range o.Containers {
		var st []string
		if c.Waiting != "" {
			st = append(st, "waiting "+c.Waiting)
		}
		if c.Terminated != "" {
			st = append(st, "terminated "+c.Terminated)
		}
		if c.PreviousTermination != "" {
			st = append(st, "last terminated "+c.PreviousTermination)
		}
		if c.Restarts > 0 {
			st = append(st, fmt.Sprintf("%d restarts", c.Restarts))
		}
		if c.Ready == "False" {
			st = append(st, "not ready")
		}
		if len(st) > 0 {
			parts = append(parts, "container "+c.Name+" "+strings.Join(st, ", "))
		}
	}
	for _, c := range o.Conditions {
		if c.Status != "True" {
			parts = append(parts, "condition "+c.Type+"="+c.Status+reason(c.Reason))
		}
	}
	if o.EventReason != "" {
		ev := "event " + o.EventReason
		if o.EventCount > 1 {
			ev += fmt.Sprintf(" x%d", o.EventCount)
		}
		if o.Regarding != nil {
			ev += " about " + refText(*o.Regarding)
		}
		if o.EventTime != "" {
			ev += " at " + o.EventTime
		}
		parts = append(parts, ev)
	}
	if o.Node != "" {
		parts = append(parts, "node "+o.Node)
	}
	return strings.Join(parts, "; ")
}

func reason(r string) string {
	if r == "" {
		return ""
	}
	return " (" + r + ")"
}

func refText(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return r.Kind + " " + r.Name
	}
	return r.Kind + " " + r.Namespace + "/" + r.Name
}

func (s *Subject) knowledge(rules ...string) {
	for _, rule := range rules {
		e, ok := knowledge.Lookup(rule)
		if !ok {
			continue
		}
		s.Knowledge = appendBounded(s.Knowledge, maxKnowledge, rule+": "+e.Meaning)
		if len(rules) == 1 {
			s.Knowledge = appendBounded(s.Knowledge, maxKnowledge, "typical causes: "+strings.Join(e.Causes, "; "))
			s.Knowledge = appendBounded(s.Knowledge, maxKnowledge, "read-only checks: "+strings.Join(e.Checks, "; "))
		}
	}
}

// FromFinding is a finding's data: its rule, resource, observation, next
// steps, evidence and the knowledge pack's notes on its rule.
func FromFinding(f domain.Finding, b domain.Bundle) Subject {
	s := newSubject(KindFinding, f.Analyzer+" on "+refText(f.Resource), "finding/"+f.ID, b)
	s.Refs = append(s.Refs, f.Resource)
	s.fact("rule", f.Analyzer)
	s.fact("severity", f.Severity)
	s.fact("confidence", f.Confidence)
	s.fact("resource", refText(f.Resource))
	s.fact("observation", f.Explanation)
	s.fact("completeness", f.Completeness)
	if len(f.NextSteps) > 0 {
		s.fact("next steps", strings.Join(f.NextSteps, "; "))
	}
	for _, id := range f.EvidenceRefs {
		s.cite(id)
	}
	s.knowledge(f.Analyzer)
	return *s
}

// FromIncident is an incident's data: its workload, rules, the findings
// it groups, their evidence and its timeline.
func FromIncident(inc domain.Incident, r domain.Report, b domain.Bundle) Subject {
	s := newSubject(KindIncident, refText(inc.Resource), "incident/"+inc.ID, b)
	s.Refs = append(s.Refs, inc.Resource)
	s.fact("workload", refText(inc.Resource))
	s.fact("severity", inc.Severity)
	s.fact("status", inc.Status)
	s.fact("rules", strings.Join(inc.Rules, ", "))
	s.fact("correlation", inc.Correlation)
	in := map[string]bool{}
	for _, id := range inc.FindingRefs {
		in[id] = true
	}
	for _, f := range domain.SortedFindings(r.Findings) {
		if in[f.ID] {
			s.Refs = append(s.Refs, f.Resource)
			s.Findings = appendBounded(s.Findings, maxFindings, f.Severity+" "+f.Analyzer+" on "+refText(f.Resource)+": "+f.Explanation+" "+s.cites(f.EvidenceRefs))
		}
	}
	timeline := append([]domain.IncidentObservation(nil), inc.Timeline...)
	sort.SliceStable(timeline, func(i, j int) bool { return timeline[i].ObservedAt.Before(timeline[j].ObservedAt) })
	for _, t := range timeline {
		at := t.EventTime
		if at == "" {
			at = t.ObservedAt.UTC().Format(time.RFC3339)
		}
		s.Timeline = appendBounded(s.Timeline, maxTimeline, at+" "+refText(t.Resource)+" "+s.cites([]string{t.EvidenceID}))
	}
	for _, id := range inc.EvidenceRefs {
		s.cite(id)
	}
	s.knowledge(inc.Rules...)
	return *s
}

// FromInvestigation is an investigation's data: its steps, ranked
// hypotheses with their evidence, recent changes and findings in scope.
// r is the investigation's report (domain.Report.Investigation set).
func FromInvestigation(r domain.Report, target string, b domain.Bundle) Subject {
	s := newSubject(KindInvestigation, target, "investigation/"+target, b)
	inv := r.Investigation
	if inv == nil {
		s.fact("status", "no investigation result")
		return *s
	}
	s.fact("target", target)
	if ns, kind, name, err := domain.ParseTarget(target); err == nil {
		s.Refs = append(s.Refs, domain.ResourceRef{Kind: kind, Namespace: ns, Name: name})
	}
	s.fact("stopped", inv.StopReason)
	if inv.RunbookID != "" {
		s.fact("runbook", inv.RunbookID+" v"+inv.RunbookVersion)
	}
	var steps []string
	for _, st := range inv.Steps {
		steps = append(steps, st.ID+" "+st.Status)
	}
	s.fact("steps", strings.Join(steps, "; "))
	hs := append([]domain.Hypothesis(nil), inv.Hypotheses...)
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].Confidence > hs[j].Confidence })
	for _, h := range hs {
		if h.State == "insufficient-evidence" && h.Role == "" {
			continue
		}
		s.Refs = append(s.Refs, h.Resource)
		text := fmt.Sprintf("%s %s on %s (confidence %.2f)", h.State, h.Category, refText(h.Resource), h.Confidence)
		if h.Role != "" {
			text += " role " + h.Role
		}
		text += ": " + h.Explanation
		if c := s.cites(h.EvidenceRefs); c != "" {
			text += " supported by " + c
		}
		if c := s.cites(h.ContradictingEvidenceRefs); c != "" {
			text += " contradicted by " + c
		}
		s.Hypotheses = appendBounded(s.Hypotheses, maxHypotheses, text)
	}
	if rc := inv.RecentChanges; rc != nil {
		if rc.FirstFailureAt != "" {
			s.Timeline = appendBounded(s.Timeline, maxTimeline, rc.FirstFailureAt+" first failure "+s.cites(rc.FirstFailureEvidenceRefs))
		}
		for _, c := range rc.Changes {
			s.Refs = append(s.Refs, c.Resource)
			s.Timeline = appendBounded(s.Timeline, maxTimeline, c.At+" "+c.Kind+" "+refText(c.Resource)+": "+c.Summary+" "+s.cites(c.EvidenceRefs))
		}
	}
	var rules []string
	for _, f := range domain.SortedFindings(r.Findings) {
		s.Refs = append(s.Refs, f.Resource)
		s.Findings = appendBounded(s.Findings, maxFindings, f.Severity+" "+f.Analyzer+" on "+refText(f.Resource))
		if len(rules) < 3 {
			rules = append(rules, f.Analyzer)
		}
	}
	s.knowledge(rules...)
	return *s
}

// FromCoverage is what a snapshot could and could not read: every list
// that is not complete, with its reason, and the collection's notes.
func FromCoverage(r domain.Report, notes []string) Subject {
	s := newSubject(KindCoverage, "coverage of "+scope(r.Namespace), "coverage", domain.Bundle{})
	// Every namespace the coverage names is a ref, so a denied one
	// refuses the question and each is pseudonymized.
	s.namespaceRefs(r.Namespace)
	for _, c := range r.Coverage {
		s.namespaceRefs(c.Namespace)
		s.namespaceRefs(c.IncompleteNamespaces...)
	}
	complete, total := 0, 0
	for _, c := range domain.SortedCoverage(r.Coverage) {
		if c.Status == "unavailable" {
			continue
		}
		total++
		if c.Status == "complete" {
			complete++
			continue
		}
		line := fmt.Sprintf("%s %s: %d objects in %d pages", domain.ResourceLabel(c.Resource), c.Status, c.Objects, c.Pages)
		if c.Reason != "" {
			line += ", " + c.Reason
		}
		if len(c.IncompleteNamespaces) > 0 {
			line += " in " + strings.Join(c.IncompleteNamespaces, ",")
		}
		s.Lists = appendBounded(s.Lists, maxLists, line)
	}
	s.fact("scope", scope(r.Namespace))
	s.fact("complete lists", fmt.Sprintf("%d of %d", complete, total))
	s.fact("snapshot status", r.Status)
	for _, n := range notes {
		s.Lists = appendBounded(s.Lists, maxLists, "note: "+n)
	}
	return *s
}

// namespaceRefs adds a namespace ref for each namespace of each scope
// ("demo,payments"), without the all-namespaces scope "*".
func (s *Subject) namespaceRefs(scopes ...string) {
	for _, sc := range scopes {
		for _, ns := range domain.SplitNamespaces(sc) {
			if ns != "*" && !slices.ContainsFunc(s.Refs, func(r domain.ResourceRef) bool { return r.Kind == "Namespace" && r.Namespace == ns }) {
				s.Refs = append(s.Refs, domain.ResourceRef{Kind: "Namespace", Namespace: ns})
			}
		}
	}
}

func scope(ns string) string {
	if ns == "*" {
		return "all namespaces"
	}
	return "namespace " + ns
}
