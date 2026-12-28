package cli

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// reportView lays out a report for people the way doctor does: a header,
// sections under a titled rule, details wrapped to the terminal and a
// one-line tally. -o json and -o yaml keep every field.
type reportView struct {
	caps  tui.Caps
	width int
	b     strings.Builder
}

// renderReportText prints the report of scan, investigate, diagnose,
// replay, incidents, topology and watch. command names the command in the
// header; "topology" lists relations instead of findings.
func renderReportText(out io.Writer, r domain.Report, command string, explain bool) error {
	v := newReportView(out)
	v.header(r, command)
	if r.Investigation != nil && r.Investigation.RecentChanges != nil {
		v.recentChanges(*r.Investigation.RecentChanges)
	}
	if command == "topology" {
		v.topology(r.Topology)
	} else {
		v.findings(r.Findings)
	}
	if r.Investigation != nil {
		v.investigation(r.Investigation)
	}
	v.incidents(r.Incidents)
	v.coverage(r.Coverage)
	if explain {
		v.explanations(r.Findings)
	}
	v.tally(r, command)
	_, err := io.WriteString(out, v.b.String())
	return err
}

// reportMeasure is the widest the report's text runs, however wide the
// terminal.
const reportMeasure = 100

// newReportView lays out for out: its colors and its terminal width, kept
// to a readable measure on wide terminals.
func newReportView(out io.Writer) *reportView {
	// One cell short of the edge, where terminals wrap.
	v := &reportView{width: min(max(doctorWidth(out)-1, 0), reportMeasure)}
	if tw, ok := out.(*tui.Writer); ok {
		v.caps = tw.Caps()
	}
	return v
}

// title is a report header: the badge, the command, its subject and
// dimmed facts.
func (v *reportView) title(command, subject string, facts ...string) {
	l := "\n " + v.caps.Badge(tui.Fox, "K8G") + " " + v.caps.Paint(tui.Strong, command)
	if subject != "" {
		l += "  " + subject
	}
	if len(facts) > 0 {
		l += v.caps.Paint(tui.Meta, "  "+strings.Join(facts, v.sep()))
	}
	v.line(l)
}

// flush writes the report to out.
func (v *reportView) flush(out io.Writer) error {
	_, err := io.WriteString(out, v.b.String())
	return err
}

// field writes a labelled value under an item: the label dim in a column
// of labelW cells at indent, the value wrapped beside it.
func (v *reportView) field(indent, labelW int, label, value string) {
	room := 0
	if v.width > 0 {
		room = v.width - indent - labelW - 3
	}
	for i, l := range wrapWords(value, room) {
		lead := strings.Repeat(" ", indent+labelW+2)
		if i == 0 {
			lead = strings.Repeat(" ", indent) + v.caps.Paint(tui.Meta, label) + strings.Repeat(" ", labelW-len(label)+2)
		}
		v.line(lead + l)
	}
}

func (v *reportView) line(s string) { v.b.WriteString(s + "\n") }

// sep separates items on one line: a middle dot, or a comma in ASCII.
func (v *reportView) sep() string {
	if v.caps.Unicode {
		return " · "
	}
	return ", "
}

func (v *reportView) heading(title string) {
	v.line("\n" + doctorHeading(v.caps, title, v.width))
}

// resource is a resource name in three tones: the kind in its own color,
// the namespace dim and the name bold ("Pod demo/oom-test").
func (v *reportView) resource(r domain.ResourceRef) string {
	s := v.caps.Paint(tui.Kind, evidence.Safe(r.Kind)) + " "
	if r.Namespace != "" {
		s += v.caps.Paint(tui.Meta, evidence.Safe(r.Namespace)+"/")
	}
	return s + v.caps.Paint(tui.Strong, evidence.Safe(r.Name))
}

// wrapped writes text at indent, wrapped to the terminal; continuation
// lines are indented by hang more cells.
func (v *reportView) wrapped(indent, hang int, role tui.Role, text string) {
	room := 0
	if v.width > 0 {
		room = v.width - indent - hang - 1
	}
	for i, l := range wrapWords(text, room) {
		pad := indent
		if i > 0 {
			pad += hang
		}
		v.line(strings.Repeat(" ", pad) + v.caps.Paint(role, l))
	}
}

// block writes what write prints, indented by three spaces: runs of
// tab-separated lines as aligned tables (tinted like any K8G table), other
// lines wrapped to the terminal.
func (v *reportView) block(write func(w io.Writer)) {
	var raw bytes.Buffer
	write(&raw)
	var table []string
	flush := func() {
		if len(table) == 0 {
			return
		}
		var buf bytes.Buffer
		tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
		for _, l := range table {
			fmt.Fprintln(tw, l)
		}
		_ = tw.Flush()
		for _, l := range strings.Split(tui.Tint(strings.TrimRight(buf.String(), "\n"), v.caps), "\n") {
			v.line("   " + strings.TrimRight(l, " "))
		}
		table = nil
	}
	for _, l := range strings.Split(strings.TrimRight(raw.String(), "\n"), "\n") {
		switch {
		case strings.Contains(l, "\t"):
			table = append(table, l)
		case strings.TrimSpace(l) == "":
			flush()
		default:
			flush()
			// Caveat lines (the ones Tint dims) stay dim when wrapped.
			role := tui.Plain
			if tui.Tint(l, tui.Caps{Color: true}) != l {
				role = tui.Meta
			}
			v.wrapped(3, 2, role, l)
		}
	}
	flush()
}

// severityMark is the mark and color of a severity.
func (v *reportView) severityMark(sev string) (string, tui.Role) {
	g := v.caps.G()
	switch sev {
	case "critical":
		return g.Cross, tui.Critical
	case "warning":
		return "!", tui.Warning
	case "info":
		return "i", tui.Info
	}
	return g.Dot, tui.Meta
}

func scopeLabel(ns string) string {
	switch ns {
	case "", "*":
		return "all namespaces"
	}
	return evidence.Safe(ns)
}

func refText(r domain.ResourceRef) string {
	return evidence.Safe(r.Kind) + "/" + evidence.Safe(r.Namespace) + "/" + evidence.Safe(r.Name)
}

func (v *reportView) header(r domain.Report, command string) {
	meta := []string{"model " + r.Model.Mode, "no remediation executed"}
	v.line("\n " + v.caps.Badge(tui.Fox, "K8G") + " " + v.caps.Paint(tui.Strong, command) + "  " + scopeLabel(r.Namespace) + v.caps.Paint(tui.Meta, "  "+strings.Join(meta, v.sep())))
}

func (v *reportView) recentChanges(rc domain.RecentChanges) {
	v.heading("Recent changes")
	root := refText(rc.Root)
	v.wrapped(3, 0, tui.Meta, fmt.Sprintf("Reconstructed from collected evidence, from %s to the first failure signal of %s at %s (window %s; timing only, not causal proof).", rc.WindowStart, root, rc.FirstFailureAt, rc.Window))
	if len(rc.Changes) == 0 {
		v.wrapped(3, 0, tui.Plain, "None found in the collected evidence for this window.")
	}
	for _, c := range rc.Changes {
		line := fmt.Sprintf("%s %s: %s", c.Resource.Kind, c.Resource.Name, c.Summary)
		if len(c.Containers) > 0 {
			var parts []string
			for _, ct := range c.Containers {
				parts = append(parts, fmt.Sprintf("%s (restarts %d)", ct.Name, ct.Restarts))
			}
			line += "; containers " + strings.Join(parts, ", ")
		}
		// The time and distance to the failure lead; what changed follows.
		v.line("   " + v.caps.Paint(tui.Meta, fmt.Sprintf("%s  %s before", c.At, time.Duration(c.BeforeFailureSeconds)*time.Second)))
		v.wrapped(5, 0, tui.Plain, evidence.Safe(line))
	}
	if rc.Truncated {
		v.wrapped(3, 0, tui.Meta, "Older changes omitted.")
	}
	if len(rc.AfterFailure) > 0 {
		v.wrapped(3, 0, tui.Meta, "After the first failure signal, so none of these can explain it:")
		for _, c := range rc.AfterFailure {
			v.line("   " + v.caps.Paint(tui.Meta, c.At))
			v.wrapped(5, 0, tui.Plain, evidence.Safe(fmt.Sprintf("%s %s: %s", c.Resource.Kind, c.Resource.Name, c.Summary)))
		}
	}
	for _, c := range rc.Context {
		v.wrapped(3, 2, tui.Meta, evidence.Safe("context: "+c))
	}
	for _, l := range rc.Limitations {
		v.wrapped(3, 2, tui.Meta, evidence.Safe("limitation: "+l))
	}
}

// findings lists each resource once with its findings under it as a
// tree, the most severe resources first (see domain.GroupedFindings).
func (v *reportView) findings(fs []domain.Finding) {
	groups := domain.GroupedFindings(fs)
	g := v.caps.G()
	if len(fs) == 0 {
		v.heading("Findings")
		v.line("   " + v.caps.Paint(tui.OK, g.Check) + " " + v.caps.Paint(tui.Meta, "No findings from available evidence; this is not a cluster health guarantee."))
		return
	}
	v.heading(fmt.Sprintf("Findings (%d on %d %s)", len(fs), len(groups), pluralWord(len(groups), "resource", "resources")))
	for _, gr := range groups {
		v.line("")
		// The dot takes the color of the resource's worst finding.
		_, worst := v.severityMark(gr.Findings[0].Severity)
		for _, f := range gr.Findings[1:] {
			if domain.SeverityRank(f.Severity) < domain.SeverityRank(gr.Findings[0].Severity) {
				_, worst = v.severityMark(f.Severity)
			}
		}
		head := "   " + v.caps.Paint(worst, g.Dot) + " " + v.resource(gr.Resource)
		if n := len(gr.Findings); n > 1 {
			head += v.caps.Paint(tui.Meta, fmt.Sprintf("  %d findings", n))
		}
		v.line(head)
		for i, f := range gr.Findings {
			branch, stem := g.Tee, g.Pipe
			if i == len(gr.Findings)-1 {
				branch, stem = g.Elbow, "   "
			}
			mark, role := v.severityMark(f.Severity)
			// Severity words are padded so the rule names line up.
			first := "   " + v.caps.Paint(tui.Meta, branch) + v.caps.Paint(role, mark+" "+f.Severity) + strings.Repeat(" ", max(0, len("critical")-len(f.Severity))) + "  " + v.caps.Paint(tui.Rule, evidence.Safe(f.Analyzer))
			// An external analyzer's or local rule's finding keeps its
			// severity here but is marked: it counts toward incidents and
			// --fail-on at most as the advisory cap allows.
			if domain.AdvisoryAnalyzer(f.Analyzer) {
				first += v.caps.Paint(tui.Meta, "  advisory")
			}
			if f.Rank != nil {
				first += v.caps.Paint(tui.Meta, "  priority "+priorityText(f.Rank))
			}
			v.line(first)
			lead := "   " + v.caps.Paint(tui.Meta, stem) + "  "
			v.under(lead, tui.Plain, evidence.Safe(f.Explanation))
			if f.AIExplanation != nil {
				// Already sanitized by local.SanitizeExplanation; Safe is
				// applied again as defense in depth.
				v.under(lead, tui.Meta, "AI note (unverified): "+evidence.Safe(f.AIExplanation.Text))
			}
			if f.Learned != nil {
				v.under(lead, tui.Meta, fmt.Sprintf("Learned (%s, generation %d): routine hour, %s", evidence.Safe(f.Learned.Pack), f.Learned.Generation, evidence.Safe(f.Learned.Detail)))
			}
		}
	}
}

// under writes text wrapped after lead (a tree stem and indent), lead
// repeated on every line.
func (v *reportView) under(lead string, role tui.Role, text string) {
	room := 0
	if v.width > 0 {
		room = v.width - ansiWidth(lead) - 1
	}
	for _, l := range wrapWords(text, room) {
		v.line(lead + v.caps.Paint(role, l))
	}
}

func (v *reportView) topology(t domain.Graph) {
	names := map[string]string{}
	for _, n := range t.Nodes {
		names[n.ID] = refText(n.Resource)
	}
	// By source object, then relation and target.
	edges := slices.Clone(t.Edges)
	slices.SortStableFunc(edges, func(a, b domain.Edge) int {
		return cmp.Or(strings.Compare(names[a.From], names[b.From]), strings.Compare(a.Relation, b.Relation), strings.Compare(names[a.To], names[b.To]))
	})
	v.heading(fmt.Sprintf("Topology (%d %s)", len(edges), pluralWord(len(edges), "relation", "relations")))
	if len(edges) == 0 {
		v.line("   " + v.caps.Paint(tui.Meta, "No relations in the collected evidence."))
		return
	}
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "FROM\tRELATION\tTO")
		for _, e := range edges {
			fmt.Fprintf(w, "%s\t%s\t%s\n", names[e.From], evidence.Safe(e.Relation), names[e.To])
		}
	})
}

func (v *reportView) investigation(inv *domain.Investigation) {
	v.heading("Investigation")
	v.block(func(w io.Writer) {
		renderInvestigation(w, inv)
	})
	var notes bytes.Buffer
	renderOperatorNotes(&notes, inv)
	for _, l := range strings.Split(strings.TrimRight(notes.String(), "\n"), "\n") {
		if l != "" {
			v.wrapped(3, 2, tui.Plain, l)
		}
	}
}

func (v *reportView) incidents(is []domain.Incident) {
	if len(is) == 0 {
		return
	}
	v.heading(fmt.Sprintf("Incidents (%d)", len(is)))
	g := v.caps.G()
	for _, i := range domain.SortedIncidents(is) {
		_, role := v.severityMark(i.Severity)
		meta := []string{i.Severity, fmt.Sprintf("%d %s", len(i.FindingRefs), pluralWord(len(i.FindingRefs), "finding", "findings"))}
		if i.Rank != nil {
			meta = append(meta, "priority "+priorityText(i.Rank))
		}
		v.line("   " + v.caps.Paint(role, g.Dot) + " " + v.resource(i.Resource) + v.caps.Paint(tui.Meta, "  "+strings.Join(meta, v.sep())))
		v.line("     " + v.caps.Paint(tui.Meta, i.ID))
	}
	v.line("   " + v.caps.Paint(tui.Meta, "Grouped by owning workload; ownership correlation is not causal proof."))
}

// coverage names each list that was not read in full, with the reason;
// the complete ones are one line (-o json has every list's counts).
func (v *reportView) coverage(cs []domain.Coverage) {
	if len(cs) == 0 {
		return
	}
	g := v.caps.G()
	complete, objects := 0, 0
	var gaps []domain.Coverage
	for _, c := range domain.SortedCoverage(cs) {
		if c.Status == "complete" {
			complete++
			objects += c.Objects
			continue
		}
		gaps = append(gaps, c)
	}
	v.heading(fmt.Sprintf("Coverage (%d of %d lists complete)", complete, len(cs)))
	for _, c := range gaps {
		role, mark := tui.Warning, "!"
		if c.Status == "failed" {
			role, mark = tui.Critical, g.Cross
		}
		v.line("   " + v.caps.Paint(role, mark+" "+evidence.Safe(c.Status)) + "  " + evidence.Safe(domain.ResourceLabel(c.Resource)) + v.caps.Paint(tui.Meta, fmt.Sprintf("  %d %s, %d %s", c.Objects, pluralWord(c.Objects, "object", "objects"), c.Pages, pluralWord(c.Pages, "page", "pages"))))
		if c.Reason != "" {
			v.wrapped(5, 0, tui.Plain, evidence.Safe(c.Reason))
		}
	}
	if complete > 0 {
		what := "lists"
		if len(gaps) > 0 {
			what = "other lists"
		}
		text := fmt.Sprintf("%d %s read in full, %d %s", complete, pluralWord(complete, strings.TrimSuffix(what, "s"), what), objects, pluralWord(objects, "object", "objects"))
		hint := "  (each list: -o json)"
		if v.width > 0 && 5+len(text)+len(hint) > v.width {
			hint = ""
		}
		v.line("   " + v.caps.Paint(tui.OK, g.Check) + " " + text + v.caps.Paint(tui.Meta, hint))
	}
}

// tally closes the report with one line of counts, worst first.
func (v *reportView) tally(r domain.Report, command string) {
	g := v.caps.G()
	v.line("\n" + v.caps.Paint(tui.Meta, " "+strings.Repeat(g.Rule, doctorRuleWidth(v.width))))
	// Three labeled groups: the findings by severity (each with the
	// console's colored dot, a zero dimmed), the coverage, the incidents.
	label := func(s string) string { return v.caps.Paint(tui.Meta, s) + "  " }
	var parts []string
	if command != "topology" {
		count := map[string]int{}
		for _, f := range r.Findings {
			count[f.Severity]++
		}
		var sevs []string
		for _, s := range []string{"critical", "warning", "info"} {
			_, role := v.severityMark(s)
			n := count[s]
			if n == 0 {
				role = tui.Meta
			}
			sevs = append(sevs, v.caps.Paint(role, g.Dot)+" "+v.caps.Paint(role, fmt.Sprintf("%d %s", n, s)))
		}
		parts = append(parts, label("findings")+strings.Join(sevs, "  "))
	}
	switch r.Status {
	case "complete":
		parts = append(parts, label("coverage")+v.caps.Paint(tui.OK, g.Check+" complete"))
	case "failed":
		parts = append(parts, label("coverage")+v.caps.Paint(tui.Critical, g.Cross+" failed"))
	default:
		parts = append(parts, label("coverage")+v.caps.Paint(tui.Warning, "! "+evidence.Safe(r.Status)))
	}
	if n := len(r.Incidents); n > 0 {
		parts = append(parts, label("incidents")+fmt.Sprintf("%d", n))
	}
	room := 0
	if v.width > 0 {
		room = v.width - 2
	}
	sep := "   " + v.caps.Paint(tui.Meta, "|") + "   "
	if v.caps.Unicode {
		sep = "   " + v.caps.Paint(tui.Meta, "│") + "   "
	}
	for _, l := range wrapList(parts, sep, room) {
		v.line(" " + l)
	}
}

// explanations prints, once per finding rule, the knowledge pack's
// plain-language note: what the rule means, its likely causes, how the
// evidence tells them apart and read-only checks, followed by commands that
// only read the first affected resource. Nothing here comes from a model.
func (v *reportView) explanations(findings []domain.Finding) {
	type group struct {
		rule  string
		first domain.ResourceRef
		count int
	}
	var groups []*group
	byRule := map[string]*group{}
	for _, f := range findings {
		g, ok := byRule[f.Analyzer]
		if !ok {
			g = &group{rule: f.Analyzer, first: f.Resource}
			byRule[f.Analyzer] = g
			groups = append(groups, g)
		}
		g.count++
	}
	if len(groups) == 0 {
		return
	}
	slices.SortStableFunc(groups, func(a, b *group) int { return strings.Compare(a.rule, b.rule) })
	v.heading("What these findings mean")
	label := func(s string) { v.line("     " + v.caps.Paint(tui.Keyword, s)) }
	for i, g := range groups {
		if i > 0 {
			v.line("")
		}
		v.line("   " + v.caps.Paint(tui.Strong, evidence.Safe(g.rule)) + v.caps.Paint(tui.Meta, fmt.Sprintf("  %d %s", g.count, pluralWord(g.count, "finding", "findings"))))
		entry, ok := knowledge.Lookup(g.rule)
		if !ok {
			v.wrapped(5, 0, tui.Meta, "No built-in note for this rule (for example a rule from an external analyzer); see the finding's own explanation.")
			continue
		}
		v.note(entry)
		if cmds := readOnlyCommands(g.rule, g.first); len(cmds) > 0 {
			label("Read-only commands for " + resourceLabel(g.first))
			// Commands stay on one line so they can be copied.
			for _, c := range cmds {
				v.line("       " + v.caps.Paint(tui.Meta, "$ ") + c)
			}
		}
	}
}

// note writes a knowledge pack entry: its meaning, likely causes, how the
// evidence tells them apart and read-only checks.
func (v *reportView) note(e knowledge.Entry) {
	label := func(s string) { v.line("     " + v.caps.Paint(tui.Keyword, s)) }
	items := func(xs []string) {
		for _, x := range xs {
			v.wrapped(7, 2, tui.Plain, "- "+x)
		}
	}
	v.wrapped(5, 0, tui.Plain, e.Meaning)
	if len(e.Causes) > 0 {
		label("Likely causes")
		items(e.Causes)
	}
	if e.Evidence != "" {
		label("How to tell them apart")
		v.wrapped(7, 0, tui.Plain, e.Evidence)
	}
	if len(e.Checks) > 0 {
		label("Checks")
		items(e.Checks)
	}
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func ansiWidth(s string) int { return ansi.StringWidth(s) }
