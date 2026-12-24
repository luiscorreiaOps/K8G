package console

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Screens, in tab order.
const (
	tabOverview = iota
	tabFindings
	tabIncidents
	tabMap
	tabCoverage
	tabHelp
	tabCount
)

// tabs are the screen names; the first letter is the screen's key.
var tabs = [tabCount]string{"Overview", "Findings", "Incidents", "Map", "Coverage", "Help"}

// detail is a page opened over the current screen (a finding, an
// investigation, a rule explanation) with its own scroll position.
type detail struct {
	p   page
	off int
}

// state is the console's model, shared by the terminal UI and the plain
// line mode. It never touches the terminal.
type state struct {
	src     Source
	caps    tui.Caps
	snap    *Snapshot
	err     string
	tab     int
	cursor  [tabCount]int
	off     [tabCount]int
	filter  string
	mapRoot string
	stack   []detail
	flash   string
	busy    string
}

func newState(src Source, caps tui.Caps) *state {
	return &state{src: src, caps: caps}
}

// current returns the page on screen.
func (s *state) current() page {
	if n := len(s.stack); n > 0 {
		return s.stack[n-1].p
	}
	return s.screen(s.tab)
}

func (s *state) push(p page) { s.stack = append(s.stack, detail{p: p}) }

// back closes the page on top; on a map tree it returns to the map
// chooser. It reports false when there was nothing to go back from.
func (s *state) back() bool {
	if len(s.stack) == 0 {
		if s.tab == tabMap && s.mapRoot != "" {
			s.mapRoot = ""
			s.cursor[tabMap] = 0
			return true
		}
		return false
	}
	s.stack = s.stack[:len(s.stack)-1]
	return true
}

func (s *state) setTab(t int) {
	s.stack = nil
	s.tab = (t + tabCount) % tabCount
}

// setSnapshot installs a new snapshot, keeping the screen. Pages opened
// over it describe the old snapshot, so they close.
func (s *state) setSnapshot(snap *Snapshot) {
	s.snap, s.err, s.stack = snap, "", nil
	if s.mapRoot != "" && !s.observed(s.mapRoot) {
		s.mapRoot = ""
	}
	s.cursor, s.off = [tabCount]int{}, [tabCount]int{}
}

// offset is the scroll offset of the current page.
func (s *state) offset() *int {
	if n := len(s.stack); n > 0 {
		return &s.stack[n-1].off
	}
	return &s.off[s.tab]
}

func (s *state) observed(key string) bool {
	if s.snap == nil {
		return false
	}
	for _, n := range s.snap.Report.Topology.Nodes {
		if n.ID == key {
			return true
		}
	}
	return false
}

// screen builds a tab's page from the snapshot.
func (s *state) screen(t int) page {
	if t == tabHelp {
		return s.help()
	}
	if s.snap == nil {
		p := page{title: tabs[t]}
		if s.err != "" {
			p.head = []line{txt(tui.Critical, "Collection failed"), txt(safe(s.err)), nil, txt("Press ", tui.Keyword, "r", " to retry, or run ", tui.Keyword, "k8g doctor", " in another terminal to check access.")}
		} else {
			p.head = []line{txt(tui.Meta, "Collecting evidence from "+safe(s.src.Label())+"...")}
		}
		return p
	}
	switch t {
	case tabFindings:
		return s.findings()
	case tabIncidents:
		return s.incidents()
	case tabMap:
		return s.mapPage()
	case tabCoverage:
		return s.coverage()
	}
	return s.overview()
}

func ref(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return safe(r.Kind + "/" + r.Name)
	}
	return safe(r.Kind + "/" + r.Namespace + "/" + r.Name)
}

// refSegs is r in three tones, as K8G's text reports show resources: the
// kind in its own color, the namespace dim and the name plain, padded to
// width cells.
func refSegs(r domain.ResourceRef, width int) []any {
	kind, ns, name := safe(r.Kind), "", safe(r.Name)
	if r.Namespace != "" {
		ns = safe(r.Namespace) + "/"
	}
	pad := max(0, width-ansi.StringWidth(kind+" "+ns+name))
	return []any{tui.Kind, kind + " ", tui.Meta, ns, name + strings.Repeat(" ", pad)}
}

// refWidth is the widest resource of rs in refSegs form, at most limit.
func refWidth(limit int, rs ...domain.ResourceRef) int {
	w := 0
	for _, r := range rs {
		s := safe(r.Kind) + " " + safe(r.Name)
		if r.Namespace != "" {
			s += " " + safe(r.Namespace)
		}
		w = max(w, ansi.StringWidth(s))
	}
	return min(w, limit)
}

// targetLabel shows an investigate target ("ns/Kind/name") the way
// refSegs shows a resource ("Kind ns/name").
func targetLabel(tgt string) string {
	parts := strings.Split(tgt, "/")
	switch len(parts) {
	case 3:
		return safe(parts[1] + " " + parts[0] + "/" + parts[2])
	case 2:
		return safe(parts[0] + " " + parts[1])
	}
	return safe(tgt)
}

// target is the investigate/map argument for r.
func target(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return safe(r.Kind + "/" + r.Name)
	}
	return safe(r.Namespace + "/" + r.Kind + "/" + r.Name)
}

var severityOrder = map[string]int{"critical": 0, "warning": 1, "info": 2}

func (s *state) sortedFindings() []domain.Finding {
	fs := domain.SortedFindings(s.snap.Report.Findings)
	if s.filter == "" {
		return fs
	}
	var out []domain.Finding
	q := strings.ToLower(s.filter)
	for _, f := range fs {
		if strings.Contains(strings.ToLower(ref(f.Resource)+" "+f.Analyzer+" "+f.Severity+" "+f.Explanation), q) {
			out = append(out, f)
		}
	}
	return out
}

func (s *state) sortedIncidents() []domain.Incident {
	is := domain.SortedIncidents(s.snap.Report.Incidents)
	if s.filter == "" {
		return is
	}
	var out []domain.Incident
	q := strings.ToLower(s.filter)
	for _, i := range is {
		if strings.Contains(strings.ToLower(ref(i.Resource)+" "+strings.Join(i.Rules, " ")+" "+i.Severity), q) {
			out = append(out, i)
		}
	}
	return out
}

func counts(fs []domain.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.Severity]++
	}
	return m
}

func (s *state) coverageSummary() (complete, total int, status string) {
	for _, c := range s.snap.Report.Coverage {
		if c.Status == "unavailable" {
			continue
		}
		total++
		if c.Status == "complete" {
			complete++
		}
	}
	return complete, total, s.snap.Report.Status
}

// worst is the highest severity among the findings, or "" when none.
func (s *state) worst() string {
	if s.snap == nil {
		return ""
	}
	best := ""
	for _, f := range s.snap.Report.Findings {
		if best == "" || severityOrder[f.Severity] < severityOrder[best] {
			best = f.Severity
		}
	}
	return best
}

func (s *state) overview() page {
	r := s.snap.Report
	g := s.caps.G()
	complete, total, status := s.coverageSummary()
	scope := r.Namespace
	if scope == "*" {
		scope = "all namespaces"
	}
	id := r.Cluster
	if len(id) > 12 {
		id = id[:12]
	}
	// A name and version, when known, come before the ID, which is what
	// K8G itself goes by.
	var about []string
	if n := s.snap.Cluster.Name; n != "" {
		about = append(about, "cluster "+safe(n))
	}
	if v := s.snap.Cluster.Version; v != "" {
		about = append(about, "Kubernetes "+safe(v))
	}
	about = append(about, "id "+safe(id))
	sep := " · "
	if !s.caps.Unicode {
		sep = ", "
	}
	info := []line{
		txt(tui.Strong, "K8G console", tui.Meta, "  KubeGuardrail read-only evidence console"),
		txt(tui.Meta, "source    ", safe(s.src.Label()), tui.Meta, "  "+strings.Join(about, sep)),
		txt(tui.Meta, "scope     ", safe(scope), tui.Meta, fmt.Sprintf("  collected %s in %s", s.snap.Bundle.CollectedAt.UTC().Format("15:04:05 UTC"), s.snap.Took.Round(100*time.Millisecond))),
		txt(tui.Meta, "coverage  ", tui.CoverageRole(status), g.Dot+" "+status, tui.Meta, fmt.Sprintf("  %d/%d lists complete, %d objects", complete, total, len(s.snap.Bundle.Evidence))),
	}
	// The mark on the left, the source facts beside it.
	var head []line
	for i, runs := range s.caps.FoxArt() {
		l := line{{tui.Plain, " "}}
		width := 0
		for _, r := range runs {
			l = append(l, seg{r.Role, r.Text})
			width += len([]rune(r.Text))
		}
		if i < len(info) && len(info[i]) > 0 {
			l = append(l, seg{tui.Plain, strings.Repeat(" ", 14-width)})
			l = append(l, info[i]...)
		}
		head = append(head, l)
	}
	head = append(head, nil)
	c := counts(r.Findings)
	max := 1
	for _, v := range c {
		if v > max {
			max = v
		}
	}
	head = append(head, txt(tui.Strong, " FINDINGS", tui.Meta, fmt.Sprintf("  %d total", len(r.Findings))))
	for _, sev := range []string{"critical", "warning", "info"} {
		n := c[sev]
		width := 24
		filled := n * width / max
		if n > 0 && filled == 0 {
			filled = 1
		}
		head = append(head, txt(" ", tui.SeverityRole(sev), fmt.Sprintf("%-9s", sev), tui.SeverityRole(sev), strings.Repeat(g.Bar, filled), tui.Meta, strings.Repeat(g.BarEmpty, width-filled), fmt.Sprintf(" %d", n)))
	}
	head = append(head, nil, txt(tui.Strong, " INCIDENTS", tui.Meta, "  grouped by owning workload; open one to investigate"))
	p := page{title: tabs[tabOverview], head: head, empty: "  No incidents: no findings to group in this snapshot."}
	p.items = s.incidentItems(5)
	return p
}

// stripStyle removes the escapes Paint added (for width math).
func stripStyle(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '\x1b':
			in = true
		case in && r == 'm':
			in = false
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *state) incidentItems(limit int) []item {
	var items []item
	for i, inc := range s.sortedIncidents() {
		if limit > 0 && i == limit {
			break
		}
		inc := inc
		rules := strings.Join(inc.Rules, ", ")
		items = append(items, item{
			l:   txt(" ", tui.SeverityRole(inc.Severity), s.caps.G().Dot+" "+fmt.Sprintf("%-8s", inc.Severity), " ", refSegs(inc.Resource, 44), tui.Meta, fmt.Sprintf(" %2d %-8s  ", len(inc.FindingRefs), plural(len(inc.FindingRefs), "finding", "findings")), tui.Rule, safe(rules)),
			act: func(st *state) *job { return &job{kind: "investigate", target: target(inc.Resource)} },
		})
	}
	return items
}

func (s *state) findings() page {
	fs := s.sortedFindings()
	head := []line{txt(tui.Meta, fmt.Sprintf(" %d %s", len(fs), plural(len(fs), "finding", "findings")), tui.Meta, filterNote(s.filter), tui.Meta, "  Enter or click opens one; / filters")}
	p := page{title: tabs[tabFindings], head: head, empty: "  No findings from available evidence; this is not a cluster health guarantee."}
	// Columns are as wide as their widest entry, so the observation keeps
	// the rest of the row.
	var refs []domain.ResourceRef
	ruleW := 0
	for _, f := range fs {
		refs = append(refs, f.Resource)
		ruleW = max(ruleW, len(safe(f.Analyzer)))
	}
	refW := refWidth(40, refs...)
	for _, f := range fs {
		f := f
		p.items = append(p.items, item{
			l:   txt(" ", tui.SeverityRole(f.Severity), s.caps.G().Dot+" "+fmt.Sprintf("%-8s", f.Severity), " ", refSegs(f.Resource, refW), "  ", tui.Rule, fmt.Sprintf("%-*s", min(ruleW, 30), safe(f.Analyzer)), "  ", tui.Meta, safe(f.Explanation)),
			act: func(st *state) *job { st.push(st.findingDetail(f)); return nil },
		})
	}
	return p
}

func filterNote(f string) string {
	if f == "" {
		return ""
	}
	return "  filter: " + safe(f)
}

func (s *state) incidents() page {
	head := []line{txt(tui.Meta, fmt.Sprintf(" %d incident(s)", len(s.sortedIncidents())), tui.Meta, filterNote(s.filter), tui.Meta, "  ownership correlation is not causal proof; Enter investigates")}
	return page{title: tabs[tabIncidents], head: head, items: s.incidentItems(0), empty: "  No incidents in this snapshot."}
}

func (s *state) coverage() page {
	complete, total, _ := s.coverageSummary()
	head := []line{
		txt(tui.Meta, fmt.Sprintf(" %d of %d lists complete; a partial list means absence proves nothing", complete, total)),
		txt(tui.Strong, "      RESOURCE                       STATUS       OBJECTS  PAGES  REASON"),
	}
	p := page{title: tabs[tabCoverage], head: head}
	for _, c := range domain.SortedCoverage(s.snap.Report.Coverage) {
		reason := c.Reason
		if len(c.IncompleteNamespaces) > 0 {
			reason += " in " + strings.Join(c.IncompleteNamespaces, ",")
		}
		p.items = append(p.items, item{l: txt(" ", fmt.Sprintf("%-30s", resourceName(c.Resource)), " ", tui.CoverageRole(c.Status), fmt.Sprintf("%-12s", c.Status), fmt.Sprintf(" %7d  %5d  ", c.Objects, c.Pages), tui.Meta, safe(reason))})
	}
	for _, n := range s.snap.Notes {
		p.items = append(p.items, item{l: txt(tui.Warning, " note ", safe(n))})
	}
	return p
}

func (s *state) findingDetail(f domain.Finding) page {
	g := s.caps.G()
	body := []line{
		txt(" ", tui.SeverityRole(f.Severity), g.Dot+" "+f.Severity, "  ", tui.Rule, safe(f.Analyzer)),
		txt(" ", refSegs(f.Resource, 0)),
		nil,
		txt(tui.Strong, " OBSERVATION"),
		txt("   ", safe(f.Explanation)),
	}
	if len(f.NextSteps) > 0 {
		body = append(body, nil, txt(tui.Strong, " NEXT STEP"))
		for _, n := range f.NextSteps {
			body = append(body, txt("   ", safe(n)))
		}
	}
	if e, ok := knowledge.Lookup(f.Analyzer); ok {
		body = append(body, nil, txt(tui.Strong, " WHAT IT MEANS", tui.Meta, "  built-in knowledge pack, no model"), txt("   ", e.Meaning))
		for _, c := range e.Causes {
			body = append(body, txt("   ", tui.Meta, g.Pointer+" ", c))
		}
		body = append(body, txt(tui.Meta, "   checks"))
		for _, c := range e.Checks {
			body = append(body, txt("   ", tui.Meta, g.Pointer+" ", c))
		}
	}
	body = append(body, nil, txt(tui.Strong, " EVIDENCE", tui.Meta, fmt.Sprintf("  %d reference(s), confidence %s", len(f.EvidenceRefs), safe(f.Confidence))))
	for _, id := range f.EvidenceRefs {
		if len(id) > 12 {
			id = id[:12]
		}
		body = append(body, txt(tui.Meta, "   "+safe(id)))
	}
	t := target(f.Resource)
	return page{title: "Finding", body: body, buttons: []button{
		{"1", "Investigate", func(st *state) *job { return &job{kind: "investigate", target: t} }},
		{"2", "Map", func(st *state) *job { st.openMap(f.Resource.Key()); return nil }},
	}}
}

// openMap shows the map rooted at key.
func (s *state) openMap(key string) {
	s.mapRoot = key
	s.setTab(tabMap)
	s.cursor[tabMap] = 0
}

func (s *state) investigation(r domain.Report, tgt string) page {
	inv := r.Investigation
	g := s.caps.G()
	body := []line{txt(" ", tui.Strong, "INVESTIGATION", "  ", targetLabel(tgt))}
	if inv == nil {
		return page{title: "Investigation", body: append(body, txt(tui.Meta, "   no investigation result"))}
	}
	runbook := "none (generic events, status and topology steps)"
	if inv.RunbookID != "" {
		runbook = inv.RunbookID + " v" + inv.RunbookVersion
	}
	body = append(body, txt(tui.Meta, "   runbook ", safe(runbook), tui.Meta, fmt.Sprintf("   %d of %d step(s), stopped: %s", len(inv.Steps), inv.MaxSteps, safe(inv.StopReason))), nil, txt(tui.Strong, " STEPS"))
	for i, st := range inv.Steps {
		body = append(body, txt(tui.Meta, fmt.Sprintf("   %d  ", i+1), fmt.Sprintf("%-28s", safe(st.ID)), " ", tuiStatus(st.Status), fmt.Sprintf("%-26s", safe(st.Status)), tui.Meta, fmt.Sprintf(" %d observation(s)", len(st.EvidenceRefs))))
	}
	body = append(body, nil, txt(tui.Strong, " HYPOTHESES", tui.Meta, "  ranked by evidence, not proven causes"))
	var waiting []string
	shown := 0
	for _, h := range inv.Hypotheses {
		if h.State == "insufficient-evidence" && h.Role == "" {
			if !slices.Contains(waiting, h.Category) {
				waiting = append(waiting, h.Category)
			}
			continue
		}
		role, glyph := s.caps.Hypothesis(h.State)
		body = append(body, txt("   ", role, glyph+" "+fmt.Sprintf("%-26s", h.State), " ", tui.Keyword, fmt.Sprintf("%-20s", safe(h.Category)), " ", tui.Meta, safe(h.Explanation)))
		shown++
	}
	if shown == 0 {
		body = append(body, txt(tui.Meta, "   no hypothesis has evidence yet"))
	}
	if len(waiting) > 0 {
		body = append(body, txt("   ", tui.Meta, g.Empty+" candidates without evidence yet (not ruled out): ", tui.Meta, strings.Join(waiting, ", ")))
	}
	if rc := inv.RecentChanges; rc != nil && len(rc.Changes) > 0 {
		body = append(body, nil, txt(tui.Strong, " RECENT CHANGES", tui.Meta, "  before first failure "+safe(rc.FirstFailureAt)))
		for _, c := range rc.Changes {
			body = append(body, txt(tui.Meta, "   "+safe(c.At)+"  ", fmt.Sprintf("%-14s", safe(c.Kind)), " ", ref(c.Resource), tui.Meta, "  "+safe(c.Summary)))
		}
	}
	if len(r.Findings) > 0 {
		body = append(body, nil, txt(tui.Strong, " FINDINGS IN SCOPE"))
		for _, f := range r.Findings {
			body = append(body, txt("   ", tui.SeverityRole(f.Severity), g.Dot+" "+fmt.Sprintf("%-8s", f.Severity), " ", tui.Rule, fmt.Sprintf("%-30s", safe(f.Analyzer)), " ", refSegs(f.Resource, 0)))
		}
	}
	key := ""
	if ns, kind, name, err := domain.ParseTarget(tgt); err == nil {
		for _, n := range s.snap.Report.Topology.Nodes {
			if n.Observed && strings.EqualFold(n.Resource.Kind, kind) && n.Resource.Name == name && (ns == "" || n.Resource.Namespace == ns) {
				key = n.ID
			}
		}
	}
	p := page{title: "Investigation", body: body}
	if key != "" {
		p.buttons = []button{{"1", "Map", func(st *state) *job { st.openMap(key); return nil }}}
	}
	return p
}

func tuiStatus(status string) tui.Role {
	switch status {
	case "snapshot-evidence-found", "external-evidence-found":
		return tui.OK
	case "no-snapshot-evidence", "skipped":
		return tui.Meta
	}
	return tui.Warning
}

func (s *state) help() page {
	k := func(key, what string) line { return txt("   ", tui.Keyword, fmt.Sprintf("%-28s", key), what) }
	body := []line{
		txt(tui.Strong, " NAVIGATE", tui.Meta, "  every action works by mouse, number, arrows or command"),
		k("click", "select a row, click again to open; click a tab or a [n] button"),
		k("1-9 (and 10+ Enter)", "open row or button by number"),
		k("up/down  j/k", "move; PgUp/PgDn, Home/End; mouse wheel scrolls"),
		k("Enter", "open the selected row"),
		k("Esc  Backspace", "back"),
		k("Tab  Shift+Tab  left/right", "next or previous screen"),
		k("o f i m c h", "Overview, Findings, Incidents, Map, Coverage, Help"),
		k("/", "filter findings and incidents"),
		k("r", "collect a new snapshot"),
		k("s", "text mode: the terminal takes the mouse, drag to select and copy; s again to return (Shift+drag also selects in most terminals)"),
		k(":", "type a command"),
		k("q  Ctrl+C", "quit"),
		nil,
		txt(tui.Strong, " COMMANDS"),
		k(":investigate <target>", "investigate [namespace/]kind/name (alias :inv)"),
		k(":map <target>", "topology map around a resource"),
		k(":explain <rule>", "what a finding rule means (e.g. pod.crash-loop)"),
		k(":ns <a,b> | :ns all", "change the namespace scope and collect again"),
		k(":find <text>", "filter; :find alone clears it"),
		k(":open <n>", "open row n"),
		k(":scan", "collect again"),
		k(":overview ... :help", "go to a screen"),
		k(":quit", "leave"),
		nil,
		txt(tui.Strong, " SAFETY"),
		txt("   Read-only: the console lists and analyzes; it never changes the cluster,"),
		txt("   runs no shell and accepts only the commands above. Text from the cluster"),
		txt("   is sanitized before display. Correlations are not causal proof."),
	}
	return page{title: tabs[tabHelp], body: body}
}

// resourceName is a coverage resource in kubectl's short form.
func resourceName(r string) string { return safe(domain.ResourceLabel(r)) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
