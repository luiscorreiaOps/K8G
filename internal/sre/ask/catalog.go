// Package ask holds K8G's focused AI questions: a fixed catalog of
// questions about one selected item (a finding, an incident, an
// investigation or the coverage of a snapshot), the prompt each builds
// from that item's data only, and the validation every answer passes
// before anyone sees it.
//
// It is never an open chat. A caller picks a question from the catalog
// and an item; nothing typed by a person reaches the model. The model
// explains or proposes; K8G's rules and gates decide. An answer never
// triggers an action, never changes data and is always marked
// unverified.
//
// # Adding questions
//
// A question is one entry of catalog with a Kind, a stable ID, a short
// Label and the fixed Ask sent as the instruction. A new kind of item
// also needs a Subject builder (see FromFinding) that copies only that
// item's own data. The SRE cases of internal/sre are the next kind:
//
//   - "case/handoff": a summary of the case for the next on-call;
//   - "case/response": what slowed detection, acknowledgement or
//     recovery, from the case timeline and its metrics.
//
// They are reserved (see Reserved) and not answered until a FromCase
// builder exists.
package ask

import (
	"fmt"
	"strings"
)

// Kind is the kind of item a question is about.
type Kind string

const (
	KindFinding       Kind = "finding"
	KindIncident      Kind = "incident"
	KindInvestigation Kind = "investigation"
	KindCoverage      Kind = "coverage"
	// KindCase is reserved for the SRE cases of internal/sre.
	KindCase Kind = "case"
)

// Question is one fixed question.
type Question struct {
	Kind Kind `json:"kind"`
	// ID is stable; Name ("finding/explain") is what the CLI takes.
	ID    string `json:"id"`
	Label string `json:"label"`
	// Ask is the fixed instruction the model receives.
	Ask string `json:"-"`
	// MaxLines bounds the answer the model is asked for and what is kept.
	MaxLines int `json:"maxLines"`
}

// Name is the question's catalog name: kind/id.
func (q Question) Name() string { return string(q.Kind) + "/" + q.ID }

// catalog is every question, in display order; the first question of a
// kind is its default (what the console's auto mode asks).
var catalog = []Question{
	{Kind: KindFinding, ID: "explain", Label: "What does this finding mean here?", MaxLines: 8,
		Ask: "Explain what this finding means for this resource, using its evidence: what is wrong, what it affects and how sure the evidence makes you."},
	{Kind: KindFinding, ID: "next-check", Label: "What should I check first?", MaxLines: 10,
		Ask: "Name the one read-only check to run first, then for each likely cause say which result of that check confirms it and which rules it out."},
	{Kind: KindIncident, ID: "summary", Label: "What is happening?", MaxLines: 8,
		Ask: "Summarize this incident: what is happening, which workload is affected and how confident the evidence makes you."},
	{Kind: KindIncident, ID: "next-check", Label: "What should I check first?", MaxLines: 10,
		Ask: "Name the one read-only check to run first for this incident, then for each likely cause say which result of that check confirms it and which rules it out."},
	{Kind: KindInvestigation, ID: "hypotheses", Label: "Why does the leading hypothesis lead?", MaxLines: 10,
		Ask: "Explain why the leading hypothesis leads, from its evidence, and what evidence would change the ranking."},
	{Kind: KindCoverage, ID: "gaps", Label: "What could the partial lists hide?", MaxLines: 10,
		Ask: "The lists marked partial or failed were not read completely. Say what kinds of problems they could hide here and which read-only check would fill each gap."},
}

// Reserved are question names kept for kinds that are not answered yet.
var Reserved = []string{"case/handoff", "case/response"}

// Catalog returns every question, in display order.
func Catalog() []Question { return append([]Question(nil), catalog...) }

// For returns the questions about kind, the default first.
func For(kind Kind) []Question {
	var out []Question
	for _, q := range catalog {
		if q.Kind == kind {
			out = append(out, q)
		}
	}
	return out
}

// Default is the first question about kind.
func Default(kind Kind) (Question, bool) {
	qs := For(kind)
	if len(qs) == 0 {
		return Question{}, false
	}
	return qs[0], true
}

// Lookup finds a question by name ("finding/explain"), in any case.
func Lookup(name string) (Question, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, q := range catalog {
		if q.Name() == name {
			return q, nil
		}
	}
	for _, r := range Reserved {
		if r == name {
			return Question{}, fmt.Errorf("question %s is reserved for SRE cases and not available yet", name)
		}
	}
	return Question{}, fmt.Errorf("unknown question %q; 'k8g ask list' shows the catalog", name)
}
