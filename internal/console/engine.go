package console

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

// Engine is the SelectionEngine and the Asker over K8G's own engines:
// internal/sre/correlate selects, summarizes, compares and correlates;
// internal/sre/ask routes typed words, gathers workload/why-down and
// answers it without a model. The console only shows what they return:
// every analysis lives in internal/sre, and Engine only turns results
// into the console's sections and the k8g commands that repeat them.
//
// A Source embeds an *Engine to offer the selection actions and "Ask
// K8G". Every field is optional.
type Engine struct {
	// File is the evidence file the console reads, "" when it collects
	// from a cluster; the commands shown read the same file.
	File string
	// NamespaceScope is the console's namespace scope ("*" for all), for the
	// commands shown when it collects from a cluster.
	NamespaceScope func() string
	// Language is the answer language (en, pt-BR) the commands shown
	// name when it is not English.
	Language func() string
	// AI asks the model; nil, no model or answers off means K8G answers
	// workload/why-down itself and the other questions need a model.
	AI AI
	// Investigator investigates a workload for workload/why-down; nil uses
	// the console's own Investigate.
	Investigator func(ctx context.Context, snap *Snapshot, target string) (domain.Report, error)
}

// query is q as correlate reads it. The console's status words that
// correlate lacks are mapped (problem: with-findings, ok: healthy, any:
// none); a severity is refused there, since correlate selects by state.
func (e *Engine) query(q SelectQuery) (correlate.Query, error) {
	cq := correlate.Query{Namespace: q.Namespace, Kinds: q.Kinds, Labels: q.Labels, Owner: q.Owner, Node: q.Node, Name: q.Name, Limit: min(q.Limit, correlate.MaxLimit)}
	if cq.Limit < 0 {
		cq.Limit = 0
	}
	switch q.Status {
	case "", "any":
	case "problem":
		cq.Status = correlate.StatusWithFindings
	case "ok":
		cq.Status = correlate.StatusHealthy
	case "critical", "warning", "info":
		return cq, fmt.Errorf("%w: status:%s is a severity; the selection engine selects by state: %s", correlate.ErrInvalid, q.Status, strings.Join(correlate.Statuses, ", "))
	default:
		if _, err := correlate.ParseStatus(q.Status); err != nil {
			return cq, err
		}
		cq.Status = q.Status
	}
	// A short owner takes the query's one namespace, as the CLI does.
	if cq.Owner != "" && strings.Count(cq.Owner, "/") == 1 && cq.Namespace != "" && !strings.Contains(cq.Namespace, ",") {
		cq.Owner = cq.Namespace + "/" + cq.Owner
	}
	return cq, nil
}

// members is the selection of exactly sel in snap.
func members(snap *Snapshot, sel []domain.ResourceRef) (correlate.Selection, error) {
	if len(sel) > correlate.MaxRefs {
		sel = sel[:correlate.MaxRefs]
	}
	return correlate.Select(snap.Bundle, snap.Report, correlate.Query{Refs: sel, Limit: min(max(len(sel), 1), correlate.MaxLimit)})
}

// Select runs q over snap.
func (e *Engine) Select(ctx context.Context, snap *Snapshot, q SelectQuery) ([]domain.ResourceRef, int, error) {
	cq, err := e.query(q)
	if err != nil {
		return nil, 0, err
	}
	sel, err := correlate.Select(snap.Bundle, snap.Report, cq)
	if err != nil {
		return nil, 0, err
	}
	return sel.Members, sel.Total, ctx.Err()
}

// Summary is correlate.Summarize of the marked resources.
func (e *Engine) Summary(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef) (SelectionReport, error) {
	s, err := members(snap, sel)
	if err != nil {
		return SelectionReport{}, err
	}
	sum := correlate.Summarize(snap.Bundle, snap.Report, s)
	rep := SelectionReport{Title: "Summary"}
	rep.Sections = summarySections(s, sum)
	rep.Notes = append(rep.Notes, unresolved(s)...)
	rep.Notes = append(rep.Notes, sum.Notes...)
	return rep, ctx.Err()
}

// Compare sets the marked resources against the rest of their owners or
// namespaces.
func (e *Engine) Compare(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef) (SelectionReport, error) {
	s, err := members(snap, sel)
	if err != nil {
		return SelectionReport{}, err
	}
	c := correlate.Compare(snap.Bundle, snap.Report, s)
	rep := SelectionReport{Title: "Compared with the rest"}
	sec := ReportSection{Title: fmt.Sprintf("%d selected, %d rest", c.Selected, c.Rest),
		Note: "differences, not causes"}
	sec.Lines = append(sec.Lines, "within "+strings.Join(c.Scope, ", ")+fmt.Sprintf("; restarts per member %.2f selected, %.2f rest", c.SelectedRestarts.Mean, c.RestRestarts.Mean))
	shown := 0
	for _, d := range c.Differences {
		if !d.Notable && shown >= 10 {
			break
		}
		shown++
		mark := ""
		if d.Notable {
			mark = "  notable"
		}
		sec.Lines = append(sec.Lines, fmt.Sprintf("%s %s: %d (%.0f%%) selected, %d (%.0f%%) rest%s", d.Dimension, evidence.Safe(d.Value), d.Selected, d.SelectedShare*100, d.Rest, d.RestShare*100, mark))
	}
	if shown == 0 {
		sec.Lines = append(sec.Lines, "no dimension differs")
	}
	rep.Sections = []ReportSection{sec}
	rep.Notes = append(unresolved(s), c.Notes...)
	return rep, ctx.Err()
}

// Correlate relates the marked resources to with: structure and timing,
// never a cause.
func (e *Engine) Correlate(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef, with domain.ResourceRef) (SelectionReport, error) {
	s, err := members(snap, sel)
	if err != nil {
		return SelectionReport{}, err
	}
	c, err := correlate.Correlate(snap.Bundle, snap.Report, s, with)
	if err != nil {
		return SelectionReport{}, err
	}
	rep := SelectionReport{Title: "Correlation with " + correlate.FormatRef(c.With)}
	var state []string
	if !c.WithObserved {
		state = append(state, "not in the snapshot; relations are read from the members' side")
	}
	state = append(state, c.WithState...)
	for _, f := range c.WithFindings {
		state = append(state, f.Severity+" "+f.Rule)
	}
	if c.FailingMembers > 0 {
		state = append(state, fmt.Sprintf("%d of %d members have a dated failure signal, from %s to %s", c.FailingMembers, c.Members, c.FirstFailureAt, c.LastFailureAt))
	}
	if len(state) > 0 {
		rep.Sections = append(rep.Sections, ReportSection{Title: "The other resource", Note: correlate.FormatRef(c.With), Lines: state})
	}
	rel := ReportSection{Title: fmt.Sprintf("Relations (%d)", len(c.Relations)), Note: "window " + c.Window + "; relations and timing, not causes"}
	if c.NoRelation {
		rel.Lines = append(rel.Lines, "no relation found between the members and "+correlate.FormatRef(c.With))
	}
	for _, r := range c.Relations {
		l := r.Kind + " (" + r.Coverage + ", " + r.Type + "): " + r.Summary
		if len(r.Sample) > 0 {
			var names []string
			for _, m := range r.Sample[:min(5, len(r.Sample))] {
				names = append(names, m.Name)
			}
			l += "; e.g. " + strings.Join(names, ", ")
			if r.Holds > len(names) {
				l += fmt.Sprintf(" and %d more", r.Holds-len(names))
			}
		}
		rel.Lines = append(rel.Lines, l)
	}
	rep.Sections = append(rep.Sections, rel, ReportSection{Title: "Checked", Lines: c.Checked})
	if len(c.NotObservable) > 0 {
		rep.Sections = append(rep.Sections, ReportSection{Title: "Not observable", Note: "what this snapshot cannot show", Lines: c.NotObservable})
	}
	rep.Notes = unresolved(s)
	return rep, ctx.Err()
}

// Suggest is what the marked resources are worth correlating with
// (correlate.Related): Nodes of failing members, what they read, the
// Services selecting them, Services with no ready endpoint.
func (e *Engine) Suggest(snap *Snapshot, sel []domain.ResourceRef) []Suggestion {
	s, err := members(snap, sel)
	if err != nil || s.Total == 0 {
		return nil
	}
	var out []Suggestion
	for _, c := range correlate.Related(snap.Bundle, snap.Report, s) {
		why := c.Why
		if c.Members > 0 {
			why += fmt.Sprintf(" (%d)", c.Members)
		}
		out = append(out, Suggestion{Ref: c.Ref, Why: why})
	}
	return out
}

// summarySections are a summary's parts, as 'k8g select' prints them.
func summarySections(s correlate.Selection, sum correlate.Summary) []ReportSection {
	head := ReportSection{Title: fmt.Sprintf("%d %s", s.Total, plural(s.Total, "member", "members")), Note: "read-only"}
	var st []string
	for _, c := range sum.Statuses {
		if c.Members > 0 {
			st = append(st, fmt.Sprintf("%s %d", c.Value, c.Members))
		}
	}
	head.Lines = append(head.Lines, "status: "+orNone(strings.Join(st, ", ")), "phase: "+countText(sum.Phases, 6), "nodes: "+countText(sum.Nodes, 8))
	if len(sum.Zones) > 0 {
		head.Lines = append(head.Lines, "zones: "+countText(sum.Zones, 6))
	}
	restarts := fmt.Sprintf("restarts: %d in all, %d members restarted, most %d", sum.Restarts.Sum, sum.Restarts.Members, sum.Restarts.Max)
	if len(sum.Restarts.Top) > 0 {
		restarts += " (" + sum.Restarts.Top[0].Ref.Name + ")"
	}
	head.Lines = append(head.Lines, restarts)
	if sum.Age.Known > 0 {
		head.Lines = append(head.Lines, fmt.Sprintf("created: %s to %s, median %s", sum.Age.Oldest, sum.Age.Newest, sum.Age.Median))
	}
	for _, v := range sum.Versions {
		l := fmt.Sprintf("version: %s: %d members", v.Name, v.Members)
		if len(v.Images) > 0 {
			l += ", " + strings.Join(v.Images, " ")
		}
		head.Lines = append(head.Lines, l)
	}
	out := []ReportSection{head}
	if len(sum.Findings) > 0 {
		sec := ReportSection{Title: "Findings on the members"}
		for _, f := range sum.Findings {
			sec.Lines = append(sec.Lines, fmt.Sprintf("%s %s: %d %s", f.Severity, f.Rule, f.Members, plural(f.Members, "member", "members")))
		}
		out = append(out, sec)
	}
	if len(sum.Events) > 0 {
		sec := ReportSection{Title: "Events about the members"}
		for _, ev := range sum.Events {
			l := fmt.Sprintf("%s (%s): %d members, %d occurrences", ev.Reason, orNone(ev.Category), ev.Members, ev.Occurrences)
			if ev.First != "" {
				l += fmt.Sprintf(", %s to %s", ev.First, ev.Last)
			}
			sec.Lines = append(sec.Lines, l)
		}
		out = append(out, sec)
	}
	if len(sum.Concentrations) > 0 || len(sum.Outliers) > 0 {
		sec := ReportSection{Title: "Stands out"}
		for _, c := range sum.Concentrations {
			sec.Lines = append(sec.Lines, fmt.Sprintf("%d of %d %s members share %s %s", c.Members, c.Of, c.Status, c.Dimension, c.Value))
		}
		for _, o := range sum.Outliers {
			sec.Lines = append(sec.Lines, correlate.FormatRef(o.Ref)+": "+o.Reason)
		}
		out = append(out, sec)
	}
	return out
}

func unresolved(s correlate.Selection) []string {
	if len(s.Unresolved) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d marked %s not in this snapshot", len(s.Unresolved), plural(len(s.Unresolved), "resource is", "resources are"))}
}

func countText(cs []correlate.Count, n int) string {
	var parts []string
	for i, c := range cs {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(cs)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", c.Value, c.Members))
	}
	return orNone(strings.Join(parts, ", "))
}

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// maxCLIRefs is how many members a shown command names with --ref; more
// go in a --refs-file.
const maxCLIRefs = 6

// SelectCLI is the k8g select or correlate command that repeats action:
// by the query's flags, else by the members.
func (e *Engine) SelectCLI(action string, q *SelectQuery, sel []domain.ResourceRef, with *domain.ResourceRef) string {
	words := []string{"k8g", "select"}
	raw := -1 // the index of a placeholder word, shown unquoted
	if action == "correlate" {
		words[1] = "correlate"
	}
	words = append(words, e.source(q)...)
	switch {
	case q != nil:
		cq, err := e.query(*q)
		if err != nil {
			return ""
		}
		for _, k := range cq.Kinds {
			words = append(words, "--kind", k)
		}
		for _, f := range [][2]string{{"-l", cq.Labels}, {"--owner", cq.Owner}, {"--node", cq.Node}, {"--name", cq.Name}, {"--status", cq.Status}} {
			if f[1] != "" {
				words = append(words, f[0], f[1])
			}
		}
		if q.Limit > 0 && q.Limit != correlate.DefaultLimit {
			words = append(words, "--limit", fmt.Sprint(cq.Limit))
		}
	case len(sel) > maxCLIRefs:
		words = append(words, "--refs-file", fmt.Sprintf("<a file with the %d marked, one namespace/Kind/name per line>", len(sel)))
		raw = len(words) - 1
	default:
		for _, r := range sel {
			words = append(words, "--ref", refArg(r))
		}
	}
	switch {
	case action == "compare":
		words = append(words, "--compare")
	case action == "correlate" && with != nil:
		words = append(words, "--with", refArg(*with))
	}
	return shellLineRaw(words, raw)
}

// source is where a shown command reads: the console's file, or the
// cluster in the console's scope.
func (e *Engine) source(q *SelectQuery) []string {
	var out []string
	if e.File != "" {
		out = append(out, "--file", e.File)
	} else if e.NamespaceScope != nil && (q == nil || q.Namespace == "") {
		switch sc := e.NamespaceScope(); {
		case sc == "*":
			out = append(out, "-A")
		case sc != "":
			out = append(out, "-n", sc)
		}
	}
	if q != nil && q.Namespace != "" {
		out = append(out, "-n", q.Namespace)
	}
	return out
}

func refArg(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return r.Kind + "/" + r.Name
	}
	return r.Namespace + "/" + r.Kind + "/" + r.Name
}

// shellLine joins words as a POSIX shell would read them back, every
// word sanitized: it is shown to be copied, never run.
func shellLine(words []string) string { return shellLineRaw(words, -1) }

// shellLineRaw is shellLine with the word at index raw shown as written:
// a placeholder the console wrote for the reader to replace. Only the
// position marks it, so text from a name or typed by the user that
// merely looks like "<...>" is quoted like any other word.
func shellLineRaw(words []string, raw int) string {
	out := make([]string, len(words))
	for i, w := range words {
		if i == raw {
			out[i] = evidence.Safe(w)
			continue
		}
		out[i] = shellWord(evidence.Safe(w))
	}
	return strings.Join(out, " ")
}

func shellWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./~:@%+=,") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// AISubject is the selection/correlation subject: the marked resources
// correlated with with. Without a resource to relate to there is no
// question (ok false).
func (e *Engine) AISubject(snap *Snapshot, sel []domain.ResourceRef, with *domain.ResourceRef) (ask.Subject, domain.Report, bool) {
	if with == nil || snap == nil {
		return ask.Subject{}, domain.Report{}, false
	}
	s, err := members(snap, sel)
	if err != nil || s.Total == 0 {
		return ask.Subject{}, domain.Report{}, false
	}
	c, err := correlate.Correlate(snap.Bundle, snap.Report, s, *with)
	if err != nil {
		return ask.Subject{}, domain.Report{}, false
	}
	return ask.FromSelection(s, correlate.Summarize(snap.Bundle, snap.Report, s), c, snap.Bundle), snap.Report, true
}

// Route sends typed words to one fixed question and target with
// ask.Route, locally. The text is not kept.
func (e *Engine) Route(snap *Snapshot, text string) Routed {
	r := ask.Route(text, ask.NewIndex(snap.Bundle, snap.Report))
	out := Routed{Question: r.Question.Name(), Label: r.Question.Label, Candidates: r.Candidates, Reason: r.Reason}
	switch {
	case r.Question.Kind == ask.KindCoverage:
		out.NoTarget = true
	case r.Target.Name != "":
		t := r.Target
		out.Target = &t
	}
	return out
}

// Why answers question about target. workload/why-down is gathered by
// ask.NewWhyDown over the workload's investigation; with a model (and
// answers not off) the model answers it, else K8G's own WhyDownFallback.
// The other routed questions need a model.
func (e *Engine) Why(ctx context.Context, snap *Snapshot, question string, target domain.ResourceRef) (WhyAnswer, error) {
	q, err := ask.Lookup(question)
	if err != nil {
		return WhyAnswer{}, err
	}
	model := e.AI != nil && e.AI.AIModel() != "" && e.AI.AIMode() != AIOff
	var (
		s   ask.Subject
		rep = snap.Report
	)
	switch {
	case q.Name() == QuestionWhyDown:
		w, subj, err := e.whyDown(ctx, snap, target)
		if err != nil {
			return WhyAnswer{}, err
		}
		if !model {
			return whyAnswer(ask.WhyDownFallback(w, subj, e.askOptions())), nil
		}
		s = subj
	case q.Kind == ask.KindWorkload:
		// workload/rightsize is about usage history the console does not
		// read; 'k8g rightsize' and 'k8g ask workload/rightsize' do.
		return WhyAnswer{}, fmt.Errorf("%s needs the usage history from Prometheus: run :rightsize %s, or 'k8g ask %s %s --prometheus-endpoint URL' in a terminal", q.Name(), strings.ToLower(target.Kind)+"/"+target.Name, q.Name(), refArg(target))
	default:
		if !model {
			return WhyAnswer{}, fmt.Errorf("%s needs an AI model: set one on the Preferences screen (p); only workload/why-down is answered without one", q.Name())
		}
		if s, rep, err = e.subject(ctx, snap, q, target); err != nil {
			return WhyAnswer{}, err
		}
	}
	a, err := e.AI.Ask(ctx, snap, q, s, rep)
	if err != nil {
		return WhyAnswer{}, err
	}
	return whyAnswer(a), nil
}

func (e *Engine) investigate(ctx context.Context, snap *Snapshot, t string) (domain.Report, error) {
	if e.Investigator != nil {
		return e.Investigator(ctx, snap, t)
	}
	return Investigate(ctx, snap, t)
}

// whyDown gathers workload/why-down's data about target.
func (e *Engine) whyDown(ctx context.Context, snap *Snapshot, target domain.ResourceRef) (ask.WhyDown, ask.Subject, error) {
	if k, ok := correlate.CanonicalKind(target.Kind); ok {
		target.Kind = k
	}
	workload, ok := correlate.Workload(snap.Bundle, target)
	if !ok {
		return ask.WhyDown{}, ask.Subject{}, errors.New(refLabel(target) + " is not in this snapshot")
	}
	var inv *domain.Investigation
	if r, err := e.investigate(ctx, snap, refArg(workload)); err == nil && r.Investigation != nil {
		inv = r.Investigation
	} else if errors.Is(err, context.Canceled) {
		return ask.WhyDown{}, ask.Subject{}, err
	}
	w, err := ask.NewWhyDown(snap.Bundle, snap.Report, target, inv)
	if err != nil {
		return ask.WhyDown{}, ask.Subject{}, err
	}
	return w, ask.FromWhyDown(w, snap.Bundle), nil
}

// subject finds the item a routed question other than why-down is
// about, as 'k8g ask' does.
func (e *Engine) subject(ctx context.Context, snap *Snapshot, q ask.Question, t domain.ResourceRef) (ask.Subject, domain.Report, error) {
	r := snap.Report
	same := func(ref domain.ResourceRef) bool {
		return strings.EqualFold(ref.Kind, t.Kind) && ref.Name == t.Name && ref.Namespace == t.Namespace
	}
	switch q.Kind {
	case ask.KindCoverage:
		return ask.FromCoverage(r, snap.Notes), r, nil
	case ask.KindFinding:
		for _, f := range domain.SortedFindings(r.Findings) {
			if same(f.Resource) {
				return ask.FromFinding(f, snap.Bundle), r, nil
			}
		}
		return ask.Subject{}, r, errors.New("no finding on " + refLabel(t) + " in this snapshot")
	case ask.KindIncident:
		for _, inc := range r.Incidents {
			if same(inc.Resource) {
				return ask.FromIncident(inc, r, snap.Bundle), r, nil
			}
		}
		return ask.Subject{}, r, errors.New("no incident for " + refLabel(t) + " in this snapshot")
	case ask.KindInvestigation:
		rep, err := e.investigate(ctx, snap, refArg(t))
		if err != nil {
			return ask.Subject{}, r, err
		}
		return ask.FromInvestigation(rep, refArg(t), snap.Bundle), rep, nil
	}
	return ask.Subject{}, r, errors.New(q.Name() + " cannot be asked from the console")
}

// whyAnswer splits an answer's lines into the parts the answer page
// shows: the alternatives (Alternative..., Also...) and the check
// (Check...), in any answer language (ask.WhyDownPart), apart from the rest, which is the cause. Lines a model
// writes otherwise all stay in the cause, in order.
func whyAnswer(a ask.Answer) WhyAnswer {
	w := WhyAnswer{Answer: a, Pointers: a.Pointers, Deterministic: a.Deterministic}
	for _, l := range a.Lines {
		switch part, rest := ask.WhyDownPart(l); part {
		case ask.PartAlternative:
			w.Alternatives = append(w.Alternatives, l)
		case ask.PartCheck:
			w.Checks = append(w.Checks, rest)
		default:
			w.Cause = append(w.Cause, l)
		}
	}
	return w
}

// AskCLI is the k8g ask command that repeats the question: about target,
// or with text. The text is shown, never logged.
func (e *Engine) AskCLI(question string, target *domain.ResourceRef, text string) string {
	words := []string{"k8g", "ask"}
	switch {
	case target != nil && target.Name != "":
		words = append(words, question, refArg(*target))
	case text != "":
		words = append(words, "--text", text)
	default:
		words = append(words, question)
	}
	words = append(words, e.source(nil)...)
	if e.Language != nil {
		if l := e.Language(); l != "" && l != string(ask.LanguageEnglish) {
			words = append(words, "--language", l)
		}
	}
	return shellLine(words)
}

// askOptions holds the answer language of the console's setting, so the
// answer K8G gives without a model is in the same language a model's
// would be.
func (e *Engine) askOptions() ask.Options {
	var o ask.Options
	if e.Language != nil {
		if l, err := ask.ParseLanguage(e.Language()); err == nil {
			o.Language = l
		}
	}
	return o
}
