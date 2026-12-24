// Package incidentreport drafts a postmortem for one persisted incident
// from stored records only: the incident row, its investigation history,
// its remediation attempts and its ranking labels. No model is called and
// nothing is inferred: a statement in the draft restates a stored record
// and names it as its source, and a section with no record says so.
package incidentreport

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// SchemaVersion identifies the JSON form of Report.
const SchemaVersion = "k8g.incident-report/v1alpha1"

// Fixed texts of empty sections and of the hypothesis caveat.
const (
	NoEvidence    = "No evidence recorded."
	NoActionItems = "No action items recorded."
	NotCausal     = "Hypotheses are not causal proof; each keeps the state the evaluator gave it."
)

// Section titles, in report order.
const (
	SectionSummary      = "Summary"
	SectionTimeline     = "Timeline"
	SectionImpact       = "Impact"
	SectionRootCause    = "Root cause"
	SectionDetection    = "Detection"
	SectionResolution   = "Resolution"
	SectionCase         = "Case response"
	SectionActionItems  = "Action items"
	SectionEvidenceGaps = "Evidence gaps"
)

// Bounds on what one report reads and lists.
const (
	MaxInvestigations = 50
	MaxRemediations   = 100
	maxEntries        = 100
)

// Input is everything the report may use, as read from the store.
type Input struct {
	Record incidentstore.Record
	// Investigations, Remediations and Feedback are the incident's stored
	// rows, in any order.
	Investigations []incidentstore.InvestigationRecord
	Remediations   []incidentstore.RemediationRecord
	Feedback       []incidentstore.FeedbackRecord
	// Case is the incident's case when a person recorded something on it
	// (nil otherwise: the report then has no case section).
	Case *sre.Case
}

// Report is the drafted postmortem.
type Report struct {
	SchemaVersion string `json:"schemaVersion"`
	IncidentID    string `json:"incidentID"`
	// Basis is always "stored-records-only": no model, no live cluster.
	Basis    string    `json:"basis"`
	Sections []Section `json:"sections"`
}

// Section is one heading of the draft. Empty is true when no stored
// record supports it; Entries then holds only the fixed empty text.
type Section struct {
	Title   string  `json:"title"`
	Note    string  `json:"note,omitempty"`
	Empty   bool    `json:"empty"`
	Entries []Entry `json:"entries"`
}

// Entry is one statement and the stored record it restates.
type Entry struct {
	// At is the record's own time, for timed statements.
	At     *time.Time `json:"at,omitempty"`
	Text   string     `json:"text"`
	Source string     `json:"source,omitempty"`
}

// Build drafts the report. Every free-text value is sanitized with
// evidence.Safe (operator notes also with evidence.RedactLine).
func Build(in Input) Report {
	r := Report{SchemaVersion: SchemaVersion, IncidentID: safe(in.Record.ID), Basis: "stored-records-only"}
	invs := append([]incidentstore.InvestigationRecord(nil), in.Investigations...)
	sort.SliceStable(invs, func(i, j int) bool { return invs[i].StartedAt.Before(invs[j].StartedAt) })
	if len(invs) > MaxInvestigations {
		invs = invs[len(invs)-MaxInvestigations:]
	}
	rems := append([]incidentstore.RemediationRecord(nil), in.Remediations...)
	sort.SliceStable(rems, func(i, j int) bool { return rems[i].StartedAt.Before(rems[j].StartedAt) })
	if len(rems) > MaxRemediations {
		rems = rems[len(rems)-MaxRemediations:]
	}
	labels := append([]incidentstore.FeedbackRecord(nil), in.Feedback...)
	sort.SliceStable(labels, func(i, j int) bool { return labels[i].CreatedAt.Before(labels[j].CreatedAt) })

	tl := timeline(in.Record, invs, rems, labels)
	if in.Case != nil {
		tl = append(tl, caseTimeline(*in.Case)...)
		sort.SliceStable(tl, func(i, j int) bool { return tl[i].At.Before(*tl[j].At) })
	}
	r.Sections = []Section{
		section(SectionSummary, "", summary(in.Record), NoEvidence),
		section(SectionTimeline, "", tl, NoEvidence),
		section(SectionImpact, "", impact(invs), NoEvidence),
		section(SectionRootCause, NotCausal, rootCause(invs), NoEvidence),
		section(SectionDetection, "", detection(in.Record, invs), NoEvidence),
		section(SectionResolution, "", resolution(in.Record, rems, labels), NoEvidence),
	}
	if in.Case != nil {
		r.Sections = append(r.Sections, section(SectionCase, CaseNote, caseResponse(*in.Case), NoEvidence))
	}
	r.Sections = append(r.Sections,
		section(SectionActionItems, "", actionItems(rems, labels), NoActionItems),
		section(SectionEvidenceGaps, "", gaps(in.Record, invs), NoEvidence),
	)
	return r
}

func section(title, note string, entries []Entry, empty string) Section {
	if len(entries) > maxEntries {
		entries = append(entries[:maxEntries:maxEntries], Entry{Text: fmt.Sprintf("%d more entries not listed.", len(entries)-maxEntries)})
	}
	if len(entries) == 0 {
		return Section{Title: title, Empty: true, Entries: []Entry{{Text: empty}}}
	}
	return Section{Title: title, Note: note, Entries: entries}
}

// safe collapses whitespace and strips control and format characters with
// evidence.Safe's length cap.
func safe(s string) string {
	return strings.TrimSpace(evidence.Safe(strings.Join(strings.Fields(s), " ")))
}

// note is safe with secret shapes redacted, for operator free text.
func note(s string) string {
	return safe(evidence.RedactLine(strings.Join(strings.Fields(s), " ")))
}

func ref(r domain.ResourceRef) string {
	parts := []string{safe(r.Kind)}
	if r.Namespace != "" {
		parts = append(parts, safe(r.Namespace))
	}
	return strings.Join(append(parts, safe(r.Name)), "/")
}

func at(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

const sourceIncident = "incident record"

func investigationSource(i incidentstore.InvestigationRecord) string {
	return "investigation " + stamp(i.StartedAt)
}

func remediationSource(r incidentstore.RemediationRecord) string {
	return "remediation plan " + safe(r.PlanID)
}

func labelSource(f incidentstore.FeedbackRecord) string {
	return fmt.Sprintf("ranking label %d", f.ID)
}

func summary(rec incidentstore.Record) []Entry {
	if rec.ID == "" {
		return nil
	}
	resource := ref(rec.Incident.Resource)
	if rec.Incident.Resource.Name == "" {
		resource = safe(rec.ResourceKind) + "/" + safe(rec.ResourceName)
	}
	out := []Entry{{Text: fmt.Sprintf("%s in cluster %s: severity %s, lifecycle %s, %d occurrence(s) between %s and %s.", resource, safe(rec.Cluster), safe(rec.Severity), safe(rec.Lifecycle), rec.Occurrences, stamp(rec.FirstSeen), stamp(rec.LastSeen)), Source: sourceIncident}}
	if len(rec.Incident.Rules) > 0 {
		rules := make([]string, len(rec.Incident.Rules))
		for i, rule := range rec.Incident.Rules {
			rules[i] = safe(rule)
		}
		out = append(out, Entry{Text: "Rules: " + strings.Join(rules, ", ") + ".", Source: sourceIncident})
	}
	return out
}

func timeline(rec incidentstore.Record, invs []incidentstore.InvestigationRecord, rems []incidentstore.RemediationRecord, labels []incidentstore.FeedbackRecord) []Entry {
	var out []Entry
	add := func(t time.Time, text, source string) {
		if !t.IsZero() {
			out = append(out, Entry{At: at(t), Text: text, Source: source})
		}
	}
	if rec.ID != "" {
		add(rec.FirstSeen, "First seen.", sourceIncident)
		for _, o := range rec.Incident.Timeline {
			add(o.ObservedAt, fmt.Sprintf("Evidence %s observed on %s.", safe(o.EvidenceID), ref(o.Resource)), sourceIncident)
		}
	}
	for _, inv := range invs {
		if rc := inv.Investigation.RecentChanges; rc != nil {
			for _, c := range rc.Changes {
				if t, err := time.Parse(time.RFC3339, c.At); err == nil {
					add(t, fmt.Sprintf("Change (%s) on %s: %s", safe(c.Kind), ref(c.Resource), safe(c.Summary)), investigationSource(inv))
				}
			}
			if t, err := time.Parse(time.RFC3339, rc.FirstFailureAt); err == nil {
				add(t, "First failure signal of "+ref(rc.Root)+".", investigationSource(inv))
			}
		}
		add(inv.StartedAt, fmt.Sprintf("Investigation started; stopped with %s.", safe(inv.Investigation.StopReason)), investigationSource(inv))
	}
	for _, r := range rems {
		add(r.StartedAt, fmt.Sprintf("Remediation %s on %s started.", safe(r.Operation), remediationTarget(r)), remediationSource(r))
		if r.FinishedAt != nil {
			add(*r.FinishedAt, fmt.Sprintf("Remediation %s finished with status %s.", safe(r.Operation), safe(r.Status)), remediationSource(r))
		}
	}
	for _, f := range labels {
		text := fmt.Sprintf("Labelled %s by %s (%s).", safe(f.Label), safe(f.Actor), safe(f.Source))
		add(f.CreatedAt, text, labelSource(f))
	}
	if rec.ID != "" {
		if rec.LastSeen.After(rec.FirstSeen) {
			add(rec.LastSeen, "Last seen.", sourceIncident)
		}
		if rec.ResolvedAt != nil {
			add(*rec.ResolvedAt, "Marked resolved: a later complete collection no longer observed it.", sourceIncident)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(*out[j].At) })
	return out
}

func remediationTarget(r incidentstore.RemediationRecord) string {
	return ref(domain.ResourceRef{Kind: r.ResourceKind, Namespace: r.ResourceNamespace, Name: r.ResourceName})
}

// latest returns the newest investigation for which has is true.
func latest(invs []incidentstore.InvestigationRecord, has func(domain.Investigation) bool) (incidentstore.InvestigationRecord, bool) {
	for i := len(invs) - 1; i >= 0; i-- {
		if has(invs[i].Investigation) {
			return invs[i], true
		}
	}
	return incidentstore.InvestigationRecord{}, false
}

func impact(invs []incidentstore.InvestigationRecord) []Entry {
	var out []Entry
	if inv, ok := latest(invs, func(i domain.Investigation) bool { return i.BlastRadius != nil }); ok {
		b := inv.Investigation.BlastRadius
		text := fmt.Sprintf("Blast radius of %s: %d related resource(s), %d of %d observed (coverage %.2f).", safe(b.Root), len(b.Related), b.ObservedCount, b.TotalCount, b.Coverage)
		if b.Uncertain {
			text += " It may be larger: part of it was not observed."
		}
		out = append(out, Entry{Text: text, Source: investigationSource(inv)})
	}
	if inv, ok := latest(invs, func(i domain.Investigation) bool { return len(i.ConcurrentIncidents) > 0 }); ok {
		for _, c := range inv.Investigation.ConcurrentIncidents {
			relation := "overlapped in time"
			if c.GraphRelated {
				relation = "is a persisted topology neighbour"
			}
			out = append(out, Entry{Text: fmt.Sprintf("Concurrent incident %s on %s (severity %s) %s; co-occurrence only.", safe(c.IncidentID), ref(c.Resource), safe(c.Severity), relation), Source: investigationSource(inv)})
		}
	}
	return out
}

func rootCause(invs []incidentstore.InvestigationRecord) []Entry {
	inv, ok := latest(invs, func(i domain.Investigation) bool { return len(i.Hypotheses) > 0 })
	if !ok {
		return nil
	}
	var out []Entry
	for _, h := range inv.Investigation.Hypotheses {
		text := fmt.Sprintf("Hypothesis %s on %s: state %s", safe(h.Category), ref(h.Resource), safe(h.State))
		if h.Role != "" {
			text += fmt.Sprintf(", role %s, confidence %.2f", safe(h.Role), h.Confidence)
		}
		text += fmt.Sprintf(", %d supporting, %d confirming, %d contradicting evidence reference(s). Not causal proof.", len(h.EvidenceRefs), len(h.ConfirmingEvidenceRefs), len(h.ContradictingEvidenceRefs))
		if e := safe(h.Explanation); e != "" {
			text += " " + e
		}
		out = append(out, Entry{Text: text, Source: investigationSource(inv)})
	}
	if inv.Investigation.HypothesesTruncated {
		out = append(out, Entry{Text: "More hypotheses were found than the investigation kept.", Source: investigationSource(inv)})
	}
	return out
}

func detection(rec incidentstore.Record, invs []incidentstore.InvestigationRecord) []Entry {
	var out []Entry
	if rec.ID != "" {
		text := fmt.Sprintf("Detected at %s from %d finding(s)", stamp(rec.FirstSeen), len(rec.Incident.FindingRefs))
		if c := safe(rec.Incident.Correlation); c != "" {
			text += ", correlated by " + c + " (not causal proof)"
		}
		out = append(out, Entry{Text: text + ".", Source: sourceIncident})
	}
	for _, inv := range invs {
		i := inv.Investigation
		if i.RunbookID == "" && i.DecisionSource == "" {
			continue
		}
		text := "Investigation"
		if i.RunbookID != "" {
			text += " followed runbook " + safe(i.RunbookID)
			if i.RunbookVariant != "" {
				text += " (" + safe(i.RunbookVariant) + ")"
			}
		}
		if i.DecisionSource != "" {
			text += ", step order from " + safe(i.DecisionSource)
		}
		out = append(out, Entry{At: at(inv.StartedAt), Text: text + fmt.Sprintf(", %d step(s).", len(i.Steps)), Source: investigationSource(inv)})
	}
	return out
}

// actionableNotes are operator labels "actionable" with a note.
func actionableNotes(labels []incidentstore.FeedbackRecord) []incidentstore.FeedbackRecord {
	var out []incidentstore.FeedbackRecord
	for _, f := range labels {
		if f.Source == "operator" && f.Label == "actionable" && note(f.Note) != "" {
			out = append(out, f)
		}
	}
	return out
}

// operatorNote renders f's note, marked unverified, after prefix.
func operatorNote(prefix string, f incidentstore.FeedbackRecord) string {
	text := note(f.Note)
	if r := []rune(text); len(r) > incidentstore.MaxOperatorNoteRunes {
		text = string(r[:incidentstore.MaxOperatorNoteRunes])
	}
	return fmt.Sprintf("%s (unverified; %s): %s", prefix, safe(f.Actor), text)
}

func resolution(rec incidentstore.Record, rems []incidentstore.RemediationRecord, labels []incidentstore.FeedbackRecord) []Entry {
	var out []Entry
	if rec.ResolvedAt != nil {
		out = append(out, Entry{At: at(*rec.ResolvedAt), Text: "Marked resolved: a later complete collection no longer observed it.", Source: sourceIncident})
	}
	for _, r := range rems {
		out = append(out, Entry{At: at(r.StartedAt), Text: fmt.Sprintf("Remediation %s on %s: status %s, stage %s.", safe(r.Operation), remediationTarget(r), safe(r.Status), safe(r.Stage)), Source: remediationSource(r)})
	}
	for _, f := range actionableNotes(labels) {
		out = append(out, Entry{At: at(f.CreatedAt), Text: operatorNote("Operator note", f), Source: labelSource(f)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(*out[j].At) })
	return out
}

// followUp names remediation statuses that leave work open.
var followUp = map[string]string{
	"verification-failed":   "verification failed",
	"rolled-back":           "was rolled back",
	"apply-outcome-unknown": "outcome unknown",
	"slo-not-met":           "SLO not met",
	"dependency-unhealthy":  "a dependency was unhealthy",
}

func actionItems(rems []incidentstore.RemediationRecord, labels []incidentstore.FeedbackRecord) []Entry {
	var out []Entry
	for _, r := range rems {
		if why, ok := followUp[r.Status]; ok {
			out = append(out, Entry{Text: fmt.Sprintf("Follow up remediation %s on %s: %s.", safe(r.Operation), remediationTarget(r), why), Source: remediationSource(r)})
		}
	}
	for _, f := range actionableNotes(labels) {
		out = append(out, Entry{Text: operatorNote("Review the operator note", f), Source: labelSource(f)})
	}
	return out
}

// gapStates are hypothesis states that mean evidence was missing.
var gapStates = map[string]string{
	"insufficient-evidence": "no supporting evidence was found",
	"event-time-unusable":   "the only events were stale or had unusable times",
}

// gapStops are stop reasons that cut an investigation short.
var gapStops = map[string]string{
	"cancelled":                         "it was cancelled or hit its deadline",
	"snapshot-query-budget-exhausted":   "its query budget ran out",
	"no-matching-runbook":               "no runbook matched",
	"no-findings-in-available-evidence": "no findings were in the available evidence",
}

func gaps(rec incidentstore.Record, invs []incidentstore.InvestigationRecord) []Entry {
	var out []Entry
	if rec.ID != "" && len(invs) == 0 {
		out = append(out, Entry{Text: "No investigation is stored for this incident.", Source: sourceIncident})
	}
	if rec.ID != "" && rec.SnapshotPath == "" {
		out = append(out, Entry{Text: "No evidence snapshot was stored for this incident.", Source: sourceIncident})
	}
	for _, inv := range invs {
		i := inv.Investigation
		if why, ok := gapStops[i.StopReason]; ok {
			out = append(out, Entry{Text: "Investigation incomplete: " + why + ".", Source: investigationSource(inv)})
		}
		if rc := i.RecentChanges; rc != nil {
			for _, l := range rc.Limitations {
				out = append(out, Entry{Text: "Recent changes: " + safe(l), Source: investigationSource(inv)})
			}
		}
		for _, p := range i.ExternalProbes {
			if p.Err != "" {
				out = append(out, Entry{Text: fmt.Sprintf("Probe %s failed: %s", safe(p.Probe), safe(p.Err)), Source: investigationSource(inv)})
			}
		}
	}
	if inv, ok := latest(invs, func(i domain.Investigation) bool { return len(i.Hypotheses) > 0 }); ok {
		for _, h := range inv.Investigation.Hypotheses {
			if why, ok := gapStates[h.State]; ok {
				out = append(out, Entry{Text: fmt.Sprintf("Hypothesis %s on %s: %s.", safe(h.Category), ref(h.Resource), why), Source: investigationSource(inv)})
			}
		}
		if b := inv.Investigation.BlastRadius; b != nil && b.Uncertain {
			out = append(out, Entry{Text: "Blast radius uncertain: part of it was not observed.", Source: investigationSource(inv)})
		}
	}
	return out
}

// CaseNote qualifies the case response section.
const CaseNote = "Response times as recorded with 'k8g cases' (internal/sre); time to detect is from the earliest stored evidence, not the true start."

func caseSource(e sre.Event) string { return fmt.Sprintf("case event %d", e.Seq) }

// caseTimeline restates the case events: what K8G observed and what
// people recorded.
func caseTimeline(c sre.Case) []Entry {
	var out []Entry
	for _, e := range c.Timeline {
		if e.At.IsZero() {
			continue
		}
		var text string
		if e.Observed() {
			text = fmt.Sprintf("Case %s, observed by K8G.", safe(e.Kind))
		} else {
			text = fmt.Sprintf("Case %s by %s (unverified; recorded by %s).", safe(e.Kind), safe(e.Actor), safe(e.RecordedBy))
		}
		if e.Owner != "" {
			text += " Owner: " + safe(e.Owner) + "."
		}
		if n := sre.CleanNote(e.Note); n != "" {
			text += " Note: " + n
		}
		out = append(out, Entry{At: at(e.At), Text: text, Source: caseSource(e)})
	}
	return out
}

// caseResponse states each episode's response times.
func caseResponse(c sre.Case) []Entry {
	var out []Entry
	for _, ep := range c.Episodes {
		var parts []string
		for _, m := range []sre.Metric{sre.MTTD, sre.MTTA, sre.MTTM, sre.MTTR, sre.TimeToRecover} {
			if d, ok := ep.Duration(m); ok {
				parts = append(parts, fmt.Sprintf("%s %s", strings.ToLower(sre.Labels[m]), d.Round(time.Second)))
			}
		}
		text := fmt.Sprintf("Episode %d (%s), status %s", ep.Number, safe(ep.StartedBy), safe(ep.Status))
		if len(parts) > 0 {
			text += ": " + strings.Join(parts, ", ")
		}
		if ep.StillObserved {
			text += "; resolved while K8G still observed it"
		}
		start := ep.StartedAt
		if ep.DetectedAt != nil {
			start = *ep.DetectedAt
		}
		out = append(out, Entry{At: at(start), Text: text + ".", Source: "case"})
	}
	if c.Owner != "" {
		out = append(out, Entry{Text: "Owner: " + safe(c.Owner) + ".", Source: "case"})
	}
	return out
}
