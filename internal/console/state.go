package console

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Screens, in tab order.
const (
	tabOverview = iota
	tabFindings
	tabIncidents
	tabMap
	tabCoverage
	tabSRE
	tabSettings
	tabHelp
	tabCount
)

// tabs are the screen names.
var tabs = [tabCount]string{"Overview", "Findings", "Incidents", "Map", "Coverage", "SRE", "Preferences", "Help"}

// tabKeys are the keys that open the screens: the first letter of each
// name. No page button may use one, nor p.
var tabKeys = [tabCount]string{"o", "f", "i", "m", "c", "s", "p", "h"}

// tabKey is the key that opens screen t (, also opens Preferences).
func tabKey(t int) string { return tabKeys[t] }

// tabKeyAt is where t's key is in its name, for the tab line.
func tabKeyAt(t int) int {
	return max(strings.Index(strings.ToLower(tabs[t]), tabKeys[t]), 0)
}

// detail is a page opened over the current screen (a finding, an
// investigation, a rule explanation) with its own scroll position.
type detail struct {
	p   page
	off int
	cur int
	// filter is a live page's own filter; hoff scrolls a page that does
	// not wrap sideways.
	filter string
	hoff   int
	// built is the live page built for builtFor.
	built    *page
	builtFor liveKey
}

// liveKey is what a live page was built from.
type liveKey struct {
	seq    int
	sreSeq int
	filter string
	caps   tui.Caps
	marks  int
	width  int
}

// state is the console's model, shared by the terminal UI and the plain
// line mode. It never touches the terminal.
type state struct {
	// textMode mirrors the model's: the terminal has the mouse, and the
	// Overview's mark is drawn dim so the mode shows at a glance.
	textMode bool
	// historyErr is why the last action was not logged; clearAsked is
	// when a first c asked to clear the action log.
	historyErr string
	clearAsked time.Time
	src        Source
	caps       tui.Caps
	snap       *Snapshot
	err        string
	tab        int
	cursor     [tabCount]int
	off        [tabCount]int
	filter     string
	mapRoot    string
	stack      []detail
	flash      string
	// flashRole colors flash: Critical for errors, Warning for refusals,
	// Info for information.
	flashRole tui.Role
	// running lists jobs in the background; notices are short-lived
	// header lines about finished ones.
	running []activity
	notices []notice
	nextID  int
	// sort is each list screen's order; cache holds built list screens.
	sort   [tabCount]sortSpec
	cache  map[int]cachedPage
	tables map[int]cachedTable
	// answers are the AI answers of this snapshot (snapSeq counts
	// snapshots), so a redraw never asks again.
	answers map[string]aiEntry
	snapSeq int
	// baseCaps is what the terminal can show; caps is it with the display
	// settings applied. messageFor is how long footer messages stay (0:
	// the default).
	baseCaps   tui.Caps
	messageFor time.Duration
	// loc is the zone times are shown in (display.timezone); nil is this
	// machine's.
	loc *time.Location
	// resetAsked is when a first Enter asked to reset the settings.
	resetAsked time.Time
	// saved and savedAt mark the setting just saved ("*": all of them,
	// after a reset or an import), so its row shows it for savedFor.
	saved   string
	savedAt time.Time
	// index is the snapshot's resource index, for search.
	index *resIndex
	// width is the terminal's width, for pages that lay text out.
	width int
	// sel is the marked resources; markSeq counts its changes.
	sel     selection
	markSeq int
	// sre is the SRE screen's data and form; sreSeq counts its changes.
	sre    sreState
	sreSeq int
}

func newState(src Source, caps tui.Caps) *state {
	s := &state{src: src, caps: caps, baseCaps: caps}
	s.applyDisplay()
	return s
}

// current returns the page on screen.
func (s *state) current() page {
	if n := len(s.stack); n > 0 {
		d := &s.stack[n-1]
		if d.p.live == nil {
			return s.settle(spaced(subTone(s.withAI(d.p))))
		}
		key := liveKey{s.snapSeq, s.sreSeq, d.filter, s.caps, s.markSeq, s.width}
		if d.built == nil || d.builtFor != key {
			p := d.p.live(s, d.filter)
			d.built, d.builtFor = &p, key
		}
		return s.settle(spaced(subTone(s.withAI(*d.built))))
	}
	return s.settle(spaced(s.screen(s.tab)))
}

// settle keeps the cursor of a settled page on a row that opens: a list
// that starts with a section heading selects its first row, and a list
// that shrank selects its last. Other pages keep their cursor, so their
// text above the rows stays in view.
func (s *state) settle(p page) page {
	i := s.cursorPos()
	if !p.settled || i < len(p.items) && p.items[i].act != nil {
		return p
	}
	for j := min(i, len(p.items)); j < len(p.items); j++ {
		if p.items[j].act != nil {
			s.setCursor(j)
			return p
		}
	}
	for j := min(i, len(p.items)) - 1; j >= 0; j-- {
		if p.items[j].act != nil {
			s.setCursor(j)
			return p
		}
	}
	return p
}

// filterRef is the filter the screen on top answers to: a live page's
// own, the list filter on Findings, Incidents, Coverage and Map, or nil
// where there is no list to filter (Overview, Help, Settings, a detail
// page); / then opens the resource search.
func (s *state) filterRef() *string {
	if n := len(s.stack); n > 0 {
		if s.stack[n-1].p.live != nil {
			return &s.stack[n-1].filter
		}
		return nil
	}
	switch s.tab {
	case tabFindings, tabIncidents, tabCoverage, tabMap:
		if s.snap != nil {
			return &s.filter
		}
	}
	return nil
}

// setFilter filters the list on screen and puts the cursor on its first
// row, the best match.
func (s *state) setFilter(text string) {
	f := s.filterRef()
	if f == nil {
		return
	}
	*f = text
	if len(s.stack) == 0 {
		for _, t := range []int{tabFindings, tabIncidents, tabCoverage, tabMap} {
			s.cursor[t], s.off[t] = 0, 0
		}
		return
	}
	d := &s.stack[len(s.stack)-1]
	d.cur, d.off = 0, 0
}

// find runs :find and the / filter's Enter: it filters the list on
// screen, or opens the resource search where there is none.
func (s *state) find(text string) {
	if s.filterRef() != nil {
		s.setFilter(text)
		return
	}
	if s.snap == nil {
		s.fail("no snapshot yet; search works once the collection finishes")
		return
	}
	s.push(s.findPage())
	s.setFilter(text)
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
	top := s.stack[len(s.stack)-1]
	if d := s.sre.draft; top.p.title == formTitle && d != nil && d.dirty && !d.warned {
		d.warned = true
		s.warn("unsaved changes: w saves them, Esc again drops them")
		return true
	}
	s.stack = s.stack[:len(s.stack)-1]
	if top.p.title == formTitle {
		s.sre.draft = nil
		s.sreTouched()
	}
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
	s.snapSeq++
	// The SRE figures are read again with it, and a closed form's draft
	// goes.
	s.sre.draft, s.sre.field = nil, nil
	if !s.sre.loading {
		s.sre.loaded, s.sre.items, s.sre.err = false, nil, ""
	}
	s.answers = nil
	if s.mapRoot != "" && !s.observed(s.mapRoot) {
		s.mapRoot = ""
	}
	s.cursor, s.off = [tabCount]int{}, [tabCount]int{}
	s.keepSelection()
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
	if t == tabSettings {
		return s.settingsPage()
	}
	if t == tabSRE {
		return s.srePage()
	}
	if s.snap == nil {
		if s.err != "" {
			return s.failedPage(t)
		}
		return page{title: tabs[t], body: []line{nil, answerRole(tui.Info, "COLLECTING", "evidence from "+safe(s.src.Label())), nil,
			txt("   ", tui.Meta, "the screens fill in when it finishes; the header shows how long it has run")}}
	}
	switch t {
	case tabFindings:
		return s.listPage(t, s.findings)
	case tabIncidents:
		return s.listPage(t, s.incidents)
	case tabMap:
		return s.mapPage()
	case tabCoverage:
		return s.listPage(t, s.coverage)
	}
	return s.cached(t, s.overview)
}

func ref(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return safe(r.Kind + "/" + r.Name)
	}
	return safe(r.Kind + "/" + r.Namespace + "/" + r.Name)
}

// refLabel is r as headings show it: "Pod demo/web".
func refLabel(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return safe(r.Kind + " " + r.Name)
	}
	return safe(r.Kind + " " + r.Namespace + "/" + r.Name)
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

// refCell is refSegs with the kind padded to kindWidth, so the names of
// a column of resources start in one place.
func refCell(r domain.ResourceRef, kindWidth int) []any {
	segs := refSegs(r, 0)
	segs[1] = segs[1].(string) + strings.Repeat(" ", max(0, kindWidth-ansi.StringWidth(safe(r.Kind))))
	return segs
}

// kindWidth is the widest kind among refs.
func kindWidth(refs ...domain.ResourceRef) int {
	w := 0
	for _, r := range refs {
		w = max(w, ansi.StringWidth(safe(r.Kind)))
	}
	return w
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
	q := parseQuery(s.filter)
	if q.empty() {
		return fs
	}
	var out []domain.Finding
	for _, f := range fs {
		if q.match(findingText(f)) {
			out = append(out, f)
		}
	}
	return out
}

func (s *state) sortedIncidents() []domain.Incident {
	is := domain.SortedIncidents(s.snap.Report.Incidents)
	q := parseQuery(s.filter)
	if q.empty() {
		return is
	}
	var out []domain.Incident
	for _, i := range is {
		if q.match(incidentText(i)) {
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

// Fixer is a Source that knows what to do about a failed collection's
// error: the advice 'k8g doctor' gives for the same message.
type Fixer interface {
	Fix(err string) string
}

// failedPage is every screen while the last collection failed: what
// failed, why, and what to do about it.
func (s *state) failedPage(t int) page {
	k := func(key, what string) line { return txt("   ", tui.Keyword, keyCol(key, 26), what) }
	body := []line{nil, answerRole(tui.Critical, "ERROR", tui.Strong, "Collection failed", tui.Meta, "  "+safe(s.src.Label())), nil,
		s.section("CAUSE", ""), txt("   ", safeLong(s.err)), nil,
		s.section("WHAT TO DO", "read-only; nothing here changes the cluster"),
	}
	if f, ok := s.src.(Fixer); ok {
		if fix := f.Fix(s.err); fix != "" {
			body = append(body, txt("   ", safeLong(fix)), nil)
		}
	}
	body = append(body,
		k("r", "collect again"),
		k(":doctor", "check access and what K8G can read, right here"),
	)
	if s.canScope() {
		body = append(body, k(":ns <namespace>", "narrow the scope when a list is denied (:ns all for every namespace)"))
	}
	body = append(body,
		k("--context, --kubeconfig", "start the console on another context or kubeconfig"),
		k("--file <snapshot.json>", "explore a saved snapshot offline"),
	)
	return page{title: tabs[t], body: body}
}

// canScope reports whether the source's scope can change (a cluster,
// not a saved file).
func (s *state) canScope() bool {
	if rn, ok := s.runner(); ok {
		return rn.RunSetup().Live
	}
	return true
}

// brandRole colors the K8G badge in the header as a status light: green
// once a collection succeeded with nothing above info, the worst
// severity's color with findings above it, red while the last collection
// failed, and neutral while there is no snapshot yet.
func (s *state) brandRole() tui.Role {
	switch {
	case s.err != "":
		return tui.Critical
	case s.snap == nil:
		return tui.Strong
	}
	switch s.worst() {
	case "critical":
		return tui.Critical
	case "warning":
		return tui.Warning
	}
	return tui.OK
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
		scope = "All namespaces"
	}
	sep := " · "
	if !s.caps.Unicode {
		sep = ", "
	}
	// The context (the name the user picked, often an alias) leads; the
	// kubeconfig cluster name follows when it differs, then the version,
	// and the ID when nothing else names the cluster.
	cluster := strings.TrimPrefix(s.src.Label(), "context ")
	var about []string
	if n := s.snap.Cluster.Name; n != "" && n != cluster {
		about = append(about, "cluster "+safe(n))
	}
	if v := s.snap.Cluster.Version; v != "" {
		about = append(about, "Kubernetes "+safe(v))
	}
	if id := r.Cluster; id != "" && s.snap.Cluster.Name == "" {
		about = append(about, "id "+safe(id[:min(len(id), 12)]))
	}
	label := func(name string) seg { return seg{tui.Meta, fmt.Sprintf("%-11s", name)} }
	info := []line{
		txt(tui.Strong, "KubeGuardrail"),
		txt(tui.Meta, "Kubernetes operational intelligence"),
		append(line{label("Cluster")}, txt(tui.Plain, safe(cluster), tui.Meta, "  "+strings.Join(about, sep))...),
		append(line{label("Scope")}, txt(tui.Plain, safe(scope))...),
		// The collection's clock time, then how long it took: "took" so
		// the duration is not read as the snapshot's age.
		append(line{label("Collected")}, txt(tui.Plain, clockStamp(s.snap.Bundle.CollectedAt, time.Now(), s.zone()), tui.Meta, sep+"took "+s.snap.Took.Round(100*time.Millisecond).String())...),
		append(line{label("Coverage")}, txt(tui.CoverageRole(status), g.Dot+" "+capital(status), tui.Meta, fmt.Sprintf("  %d/%d lists%s%d objects", complete, total, sep, len(s.snap.Bundle.Evidence)))...),
	}
	// The mark on the left, the cluster facts beside it; the facts may
	// run longer than the mark.
	art := s.caps.FoxArt()
	var head []line
	for i := range max(len(art), len(info)) {
		l := line{{tui.Plain, " "}}
		width := 0
		if i < len(art) {
			for _, r := range art[i] {
				role := r.Role
				if s.textMode {
					role = tui.Meta
				}
				l = append(l, seg{role, r.Text})
				width += len([]rune(r.Text))
			}
		}
		if i < len(info) && len(info[i]) > 0 {
			l = append(l, seg{tui.Plain, strings.Repeat(" ", 14-width)})
			l = append(l, info[i]...)
		}
		head = append(head, l)
	}
	head = append(head, nil)
	c := counts(r.Findings)
	most := 1
	for _, v := range c {
		most = max(most, v)
	}
	head = append(head, s.section("FINDINGS", fmt.Sprintf("%d total", len(r.Findings))))
	for _, sev := range []string{"critical", "warning", "info"} {
		n := c[sev]
		width := 24
		filled := n * width / most
		if n > 0 && filled == 0 {
			filled = 1
		}
		head = append(head, txt("   ", tui.SeverityRole(sev), fmt.Sprintf("%-9s", sev), tui.SeverityRole(sev), strings.Repeat(g.Bar, filled), tui.Meta, strings.Repeat(g.BarEmpty, width-filled), fmt.Sprintf(" %d", n)))
	}
	head = append(head, nil, s.section("INCIDENTS", "grouped by owning workload; open one to investigate"))
	p := page{title: tabs[tabOverview], head: head, empty: "  No incidents: no findings to group in this snapshot."}
	top := s.sortedIncidents()
	top = top[:min(len(top), 5)]
	if rows, acts := s.incidentRows(top); len(rows) > 0 {
		heading := []line{txt(colHead, "  SEVERITY"), txt(colHead, "RESOURCE"), txt(colHead, "FINDINGS"), txt(colHead, "RULES")}
		aligned := align(g.Ellipsis, "  ", incidentCols, append([][]line{heading}, rows...)...)
		for i, l := range aligned[1:] {
			r := top[i].Resource
			p.items = append(p.items, item{l: append(txt(" "), l...), act: acts[i], ai: incidentAI(top[i]), res: &r})
		}
	}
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

// incidentRows are the incident list's cells and what Enter does.
func (s *state) incidentRows(is []domain.Incident) ([][]line, []func(*state) *job) {
	rows := make([][]line, len(is))
	acts := make([]func(*state) *job, len(is))
	kw := 0
	for _, inc := range is {
		kw = max(kw, kindWidth(inc.Resource))
	}
	for i, inc := range is {
		n := len(inc.FindingRefs)
		rows[i] = []line{
			txt(tui.SeverityRole(inc.Severity), s.caps.G().Dot+" "+inc.Severity),
			txt(refCell(inc.Resource, kw)),
			txt(tui.Meta, fmt.Sprintf("%d %s", n, plural(n, "finding", "findings"))),
			txt(tui.Rule, safe(strings.Join(inc.Rules, ", "))),
		}
		acts[i] = func(st *state) *job { return &job{kind: "investigate", target: target(inc.Resource)} }
	}
	return rows, acts
}

// findingAI is the AI item of a finding, or nil without a snapshot.
func (s *state) findingAI(f domain.Finding) *aiItem {
	if s.snap == nil {
		return nil
	}
	r := f.Resource
	return &aiItem{subj: ask.FromFinding(f, s.snap.Bundle), rep: s.snap.Report, ref: &r, failing: f.Severity == "critical" || f.Severity == "warning"}
}

// incidentAI is the AI item of an incident.
func incidentAI(inc domain.Incident) func(*state) *aiItem {
	return func(st *state) *aiItem {
		if st.snap == nil {
			return nil
		}
		r := inc.Resource
		return &aiItem{subj: ask.FromIncident(inc, st.snap.Report, st.snap.Bundle), rep: st.snap.Report, ref: &r, failing: inc.Severity == "critical" || inc.Severity == "warning"}
	}
}

var incidentCols = []col{{}, {max: 48}, {}, {}}

func (s *state) incidents() table {
	is := domain.SortedIncidents(s.snap.Report.Incidents)
	p := page{title: tabs[tabIncidents], empty: "  No incidents in this snapshot."}
	rows, acts := s.incidentRows(is)
	heads, cols := []string{"  SEVERITY", "RESOURCE", "FINDINGS", "RULES"}, incidentCols
	key := func(i, col int) sortKey { return incidentKey(is[i], col) }
	hist := s.snap.History
	if hist != nil {
		// With --db, how often and since when each incident was recorded
		// goes before the rules, which take the rest of the row.
		for i, inc := range is {
			rows[i] = append(rows[i][:3:3], append(seenCells(hist, inc.ID, s.zone()), rows[i][3])...)
		}
		heads = []string{"  SEVERITY", "RESOURCE", "FINDINGS", "SEEN", "FIRST SEEN", "LAST SEEN", "RULES"}
		cols = []col{{}, {max: 48}, {}, {right: true}, {}, {}, {}}
		key = func(i, col int) sortKey {
			h, ok := hist[is[i].ID]
			switch col {
			case 4:
				return sortKey{n: h.Occurrences}
			case 5:
				if !ok {
					return sortKey{}
				}
				return sortKey{n: int(h.FirstSeen.Unix())}
			case 6:
				if !ok {
					return sortKey{}
				}
				return sortKey{n: int(h.LastSeen.Unix())}
			case 7:
				return incidentKey(is[i], 4)
			}
			return incidentKey(is[i], col)
		}
	}
	tb := s.newTable(tabIncidents, p, heads, cols, rows, key)
	tb.search = make([]string, len(is))
	for i := range tb.items {
		tb.items[i].act = acts[i]
		tb.items[i].ai = incidentAI(is[i])
		r := is[i].Resource
		tb.items[i].res = &r
		tb.search[i] = incidentText(is[i])
	}
	tb.head = func(n int) []line {
		return []line{titled("INCIDENTS", countLine(n, len(is), "incident", "incidents", parseQuery(s.filter)))}
	}
	tb.p.foot = []line{footnote("ownership correlation is not causal proof: an incident groups findings by owning workload")}
	if hist != nil {
		tb.p.foot = append(tb.p.foot, footnote("SEEN, FIRST SEEN and LAST SEEN come from --db; a dash means --db has no record of it, not that it is new"))
	}
	tb.keys = [][2]string{{"Enter", "investigate"}, {"a", "ask AI"}, {"/", "filter"}}
	return tb
}

// seenCells are an incident's --db history cells: how many times it was
// recorded, first and last time, or dashes when --db has no record.
func seenCells(hist map[string]IncidentSeen, id string, loc *time.Location) []line {
	h, ok := hist[id]
	if !ok {
		return []line{txt(tui.Meta, "-"), txt(tui.Meta, "-"), txt(tui.Meta, "-")}
	}
	at := func(t time.Time) line { return txt(tui.Meta, t.In(loc).Format("2006-01-02 15:04")) }
	return []line{txt(fmt.Sprintf("%dx", h.Occurrences)), at(h.FirstSeen), at(h.LastSeen)}
}

func (s *state) findings() table {
	fs := domain.SortedFindings(s.snap.Report.Findings)
	p := page{title: tabs[tabFindings], empty: "  No findings from available evidence; this is not a cluster health guarantee."}
	// Columns are as wide as their widest entry, so the observation keeps
	// the rest of the row.
	rows := make([][]line, len(fs))
	kw := 0
	for _, f := range fs {
		kw = max(kw, kindWidth(f.Resource))
	}
	for i, f := range fs {
		rows[i] = []line{txt(tui.SeverityRole(f.Severity), s.caps.G().Dot+" "+f.Severity), txt(refCell(f.Resource, kw)), txt(tui.Rule, safe(f.Analyzer)), txt(tui.Meta, safe(f.Explanation))}
	}
	tb := s.newTable(tabFindings, p, []string{"  SEVERITY", "RESOURCE", "RULE", "OBSERVATION"}, []col{{}, {max: 48}, {max: 34}, {}}, rows, func(i, col int) sortKey { return findingKey(fs[i], col) })
	tb.search = make([]string, len(fs))
	for i := range tb.items {
		f := fs[i]
		tb.items[i].act = func(st *state) *job { st.push(st.findingDetail(f)); return nil }
		tb.items[i].ai = func(st *state) *aiItem { return st.findingAI(f) }
		r := f.Resource
		tb.items[i].res = &r
		tb.search[i] = findingText(f)
	}
	tb.head = func(n int) []line {
		return []line{titled("FINDINGS", countLine(n, len(fs), "finding", "findings", parseQuery(s.filter)))}
	}
	tb.keys = [][2]string{{"Enter", "open"}, {"a", "ask AI"}, {"/", "filter"}}
	return tb
}

func (s *state) coverage() table {
	complete, total, _ := s.coverageSummary()
	head := []line{
		titled("COVERAGE", summary(fmt.Sprintf("%d of %d lists complete", complete, total))),
	}
	p := page{title: tabs[tabCoverage]}
	cs := domain.SortedCoverage(s.snap.Report.Coverage)
	rows := make([][]line, len(cs))
	for i, c := range cs {
		reason := c.Reason
		if len(c.IncompleteNamespaces) > 0 {
			reason += " in " + strings.Join(c.IncompleteNamespaces, ",")
		}
		rows[i] = []line{txt(resourceName(c.Resource)), txt(tui.CoverageRole(c.Status), c.Status), txt(fmt.Sprint(c.Objects)), txt(fmt.Sprint(c.Pages)), txt(tui.Meta, safe(reason))}
	}
	p.head = head
	p.foot = []line{footnote("a partial list means absence proves nothing: what it misses may exist")}
	tb := s.newTable(tabCoverage, p, []string{"RESOURCE", "STATUS", "OBJECTS", "PAGES", "REASON"}, []col{{max: 48}, {}, {right: true}, {right: true}, {}}, rows, func(i, col int) sortKey { return coverageKey(cs[i], col) })
	tb.search = make([]string, len(cs))
	for i, c := range cs {
		tb.search[i] = coverageText(c)
	}
	tb.head = func(n int) []line {
		q := parseQuery(s.filter)
		if q.empty() {
			return head
		}
		return []line{titled("COVERAGE", countLine(n, len(cs), "list", "lists", q))}
	}
	tb.keys = [][2]string{{"a", "ask AI what the partial lists may hide"}, {"/", "filter"}}
	for _, n := range s.snap.Notes {
		tb.extra = append(tb.extra, item{l: txt(tui.Warning, " note ", safe(n))})
	}
	return tb
}

func (s *state) findingDetail(f domain.Finding) page {
	g := s.caps.G()
	body := []line{
		answer("FINDING", tui.SeverityRole(f.Severity), g.Dot+" "+f.Severity, "  ", tui.Rule, safe(f.Analyzer)),
		txt("            ", refSegs(f.Resource, 0)),
		nil,
		s.section("OBSERVATION", "what K8G saw"),
		txt("   ", safeLong(f.Explanation)),
	}
	if len(f.NextSteps) > 0 {
		body = append(body, nil, s.section("NEXT STEP", "what to check first"))
		for _, n := range f.NextSteps {
			body = append(body, txt("   ", tui.Keyword, g.Arrow+" ", safeLong(n)))
		}
	}
	if e, ok := knowledge.Lookup(f.Analyzer); ok {
		body = append(body, nil, s.section("WHAT IT MEANS", "built-in knowledge pack, no model"), txt("   ", e.Meaning), nil, txt("   ", tui.Strong, "Likely causes"))
		for _, c := range e.Causes {
			body = append(body, txt("   ", tui.Meta, g.Pointer+" ", c))
		}
		body = append(body, nil, txt("   ", tui.Strong, "Checks"))
		for _, c := range e.Checks {
			body = append(body, txt("   ", tui.Meta, g.Pointer+" ", c))
		}
	}
	body = append(body, nil, s.section("EVIDENCE", fmt.Sprintf("%d %s, confidence %s", len(f.EvidenceRefs), plural(len(f.EvidenceRefs), "observation", "observations"), safe(f.Confidence))))
	if f.Completeness != "" && f.Completeness != "complete" {
		body = append(body, txt("   ", tui.Warning, "read from "+safe(f.Completeness)+" lists: what they miss may change this finding"))
	}
	// Each reference names the object it observed and when, from the
	// snapshot; the short ID ties it to the exported evidence.
	byID := map[string]domain.Evidence{}
	if s.snap != nil {
		for _, e := range s.snap.Bundle.Evidence {
			byID[e.ID] = e
		}
	}
	for _, id := range f.EvidenceRefs {
		short := id
		if len(short) > 12 {
			short = short[:12]
		}
		e, ok := byID[id]
		if !ok {
			body = append(body, txt(tui.Meta, "   "+safe(short)+"  not in this snapshot"))
			continue
		}
		when := "observed " + clockStamp(e.ObservedAt, time.Now(), s.zone())
		if e.Observation.EventTime != "" {
			when = "event " + safe(e.Observation.EventTime)
		}
		body = append(body, txt("   ", refSegs(e.Observation.Ref, 0), tui.Meta, "  "+when+"  "+safe(short)))
	}
	t := target(f.Resource)
	return page{title: "Finding", about: safe(f.Analyzer) + " on " + refLabel(f.Resource), body: body, buttons: []button{
		{"1", "Investigate", func(st *state) *job { return &job{kind: "investigate", target: t} }},
		{"2", "Map", func(st *state) *job { st.openMap(f.Resource.Key()); return nil }},
		{"a", "Ask AI", func(st *state) *job { return st.aiChooser() }},
	}, ai: s.findingAI(f)}
}

// openMap shows the map rooted at key.
func (s *state) openMap(key string) {
	// A new map is not filtered by an earlier search.
	s.mapRoot, s.filter = key, ""
	s.setTab(tabMap)
	s.cursor[tabMap] = 0
}

func (s *state) investigation(r domain.Report, tgt string) page {
	inv := r.Investigation
	g := s.caps.G()
	ell := g.Ellipsis
	body := []line{answer("INVESTIGATION", targetLabel(tgt))}
	if inv == nil {
		return page{title: "Investigation", about: targetLabel(tgt), body: append(body, txt(tui.Meta, "   no investigation result"))}
	}
	runbook := "none (generic events, status and topology steps)"
	if inv.RunbookID != "" {
		runbook = inv.RunbookID + " v" + inv.RunbookVersion
	}
	body = append(body, txt(tui.Meta, "                   runbook ", safe(runbook), tui.Meta, fmt.Sprintf("   %d of %d step(s), stopped: %s", len(inv.Steps), inv.MaxSteps, safe(inv.StopReason))), nil, s.section("STEPS", "what was looked at, in order"))
	var steps [][]line
	for i, st := range inv.Steps {
		n := len(st.EvidenceRefs)
		steps = append(steps, []line{txt(tui.Meta, fmt.Sprint(i+1)), txt(safe(st.ID)), txt(tuiStatus(st.Status), safe(st.Status)), txt(tui.Meta, fmt.Sprintf("%d %s", n, plural(n, "observation", "observations")))})
	}
	body = append(body, indent("   ", align(ell, "  ", []col{{right: true}, {}, {}, {}}, steps...))...)
	body = append(body, nil, s.section("HYPOTHESES", "ranked by evidence, not proven causes"))
	var waiting []string
	var hyps [][]line
	var why []line
	shown := 0
	for _, h := range inv.Hypotheses {
		if h.State == "insufficient-evidence" && h.Role == "" {
			if !slices.Contains(waiting, h.Category) {
				waiting = append(waiting, h.Category)
			}
			continue
		}
		role, glyph := s.caps.Hypothesis(h.State)
		hyps = append(hyps, []line{txt(role, glyph+" "+h.State), txt(tui.Keyword, safe(h.Category))})
		// What the hypothesis says is the point of the screen: plain
		// text on its own line, not a gray column cut at the edge.
		why = append(why, txt("     ", safeLong(h.Explanation)))
		shown++
	}
	for i, l := range indent("   ", align(ell, "  ", []col{{}, {max: 30}}, hyps...)) {
		if i > 0 {
			body = append(body, nil)
		}
		body = append(body, l, why[i])
	}
	if shown == 0 {
		body = append(body, txt(tui.Meta, "   no hypothesis has evidence yet"))
	}
	if len(waiting) > 0 {
		body = append(body, txt("   ", tui.Meta, g.Empty+" candidates without evidence yet (not ruled out): ", tui.Meta, strings.Join(waiting, ", ")))
	}
	if rc := inv.RecentChanges; rc != nil && len(rc.Changes) > 0 {
		body = append(body, nil, s.section("RECENT CHANGES", "before the first failure, "+safe(rc.FirstFailureAt)))
		var changes [][]line
		for _, c := range rc.Changes {
			changes = append(changes, []line{txt(tui.Meta, safe(c.At)), txt(safe(c.Kind)), txt(refSegs(c.Resource, 0)), txt(tui.Meta, safe(c.Summary))})
		}
		body = append(body, indent("   ", align(ell, "  ", []col{{}, {}, {max: 48}, {}}, changes...))...)
	}
	if len(r.Findings) > 0 {
		body = append(body, nil, s.section("FINDINGS IN SCOPE", ""))
		var fs [][]line
		for _, f := range r.Findings {
			fs = append(fs, []line{txt(tui.SeverityRole(f.Severity), g.Dot+" "+f.Severity), txt(tui.Rule, safe(f.Analyzer)), txt(refSegs(f.Resource, 0))})
		}
		body = append(body, indent("   ", align(ell, "  ", []col{{}, {max: 34}, {}}, fs...))...)
	}
	key := ""
	if ns, kind, name, err := domain.ParseTarget(tgt); err == nil {
		for _, n := range s.snap.Report.Topology.Nodes {
			if n.Observed && sameResource(n.Resource, ns, kind, name) {
				key = n.ID
			}
		}
	}
	p := page{title: "Investigation", about: targetLabel(tgt), body: body}
	if s.snap != nil {
		p.ai = &aiItem{subj: ask.FromInvestigation(r, tgt, s.snap.Bundle), rep: r}
	}
	if key != "" {
		p.buttons = []button{{"1", "Map", func(st *state) *job { st.openMap(key); return nil }}}
	}
	p.buttons = append(p.buttons, button{"a", "Ask AI", func(st *state) *job { return st.aiChooser() }})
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
	k := func(key, what string) line { return txt("   ", tui.Keyword, keyCol(key, 28), what) }
	body := []line{
		s.section("NAVIGATE", "every action works by mouse, number, arrows or command"),
		k("click", "select a row, click again to open; click a tab or a [n] button"),
		k("1-9 (and 10+ Enter)", "open row or button by number"),
		k("up/down  j/k", "move; PgUp/PgDn, Home/End; mouse wheel scrolls"),
		k("Enter", "open the selected row"),
		k("Esc  Backspace", "back; on a screen, Esc three times goes to Overview; holding Esc 5s on Overview asks to quit"),
		k("Tab  Shift+Tab  left/right", "next or previous screen"),
		k("o f i m c s p h", "Overview, Findings, Incidents, Map, Coverage, SRE, Preferences (also ,), Help"),
		k("/", "filter the list on screen as you type; elsewhere search every resource"),
		k("Space  Shift+click", "mark the selected row's resource; mark a range"),
		k("Shift+left/right  < >", "sort Findings, Incidents, Coverage or the SRE tables by the previous or next column; scroll a command's output sideways"),
		k("Shift+up/down", "sort ascending or descending; or click a column heading (again flips it)"),
		k("r", "collect a new snapshot"),
		k("a", "ask the AI model a fixed question about the selected finding or incident, the open page, or Coverage"),
		k("x", "cancel the AI questions, k8g command or selection action running"),
		k("u", "on Preferences, unset the selected one"),
		k("t", "text mode: the terminal takes the mouse, drag to select and copy; t again or Esc to return (Shift+drag also selects in most terminals)"),
		k("e", "where a command is shown (IN A TERMINAL), copy it as one line"),
		k(":", "type a command"),
		k("q", "asks whether to leave (y or Enter leaves, n stays)"),
		k("Ctrl+C", "quit at once"),
		nil,
		s.section("COMMANDS", ""),
		k(":investigate <target>", "investigate [namespace/]kind/name (alias :inv)"),
		k(":map <target>", "topology map around a resource"),
		k(":sre [target]", "the SRE screen, or a resource's SLOs and incidents over a period"),
		k(":explain <rule>", "what a finding rule means (e.g. pod.crash-loop)"),
		k(":ns <a,b> | :ns all", "change the namespace scope and collect again"),
		k(":find <text>", "filter the list, or search every resource; :find alone clears it"),
		k(":select <query>|all|none", "mark resources: words, kind:, ns:, label:, owner:, node:, status:"),
		k(":selection", "the marked resources: summary, compare, correlate"),
		k(":correlate <target>", "correlate the marked resources with one other"),
		k(":doctor, :version, ...", "run a read-only k8g command; type : to see which"),
		k(":ask <your words>", "Ask K8G: routes your words to a fixed question and a resource"),
		k(":sort [column] [asc|desc]", "sort the list; :sort alone restores the default order"),
		k(":open <n>", "open row n"),
		k(":ask", "the AI questions of the selected item, like a"),
		k(":cancel", "cancel what is running in the background, like x"),
		k(":scan", "collect again"),
		k(":overview ... :help", "go to a screen (:preferences, or :settings)"),
		k(":quit", "leave"),
		nil,
	}
	body = append(body, s.section("SRE", "s opens it; needs --sre-file to change SLOs and SLAs"),
		k("Enter", "an SLO or SLA: its figures; w edits it, d removes it"),
		k("n  l", "a new SLO, a new SLA: a form, written only on w (Save)"),
		k("v", "choose a resource: its SLOs and incidents; n there adds an SLO from a template"),
		k("y", "the period: 24h, 7d, 30d, this or last month, a YYYY-MM or A..B"),
		k("v", "on a form, preview the declaration and what Save would refuse"),
		nil)
	body = append(body, s.callout("read-only for the cluster",
		"it lists and analyzes; it never changes the cluster, runs no shell",
		"and accepts only the commands above; the k8g commands it runs are",
		"a closed read-only list. The only file it writes besides its own",
		"preferences is --sre-file on this machine, each change logged in",
		"sre-audit.log. Text from the cluster and from commands is",
		"sanitized before display. Correlations are not causal proof.",
		"AI answers are fixed questions about one item, unverified;",
		"K8G's rules decide, and nothing an answer suggests is run.")...)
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

// capital upper-cases a word's first letter.
func capital(w string) string {
	if w == "" {
		return w
	}
	return strings.ToUpper(w[:1]) + w[1:]
}

// findingText and incidentText are what the / filter searches, folded.
func findingText(f domain.Finding) string {
	return fold(ref(f.Resource) + " " + f.Analyzer + " " + f.Severity + " " + safe(f.Explanation))
}

func incidentText(i domain.Incident) string {
	return fold(ref(i.Resource) + " " + safe(strings.Join(i.Rules, " ")) + " " + i.Severity)
}

// coverageText is what the / filter searches in a coverage row.
func coverageText(c domain.Coverage) string {
	return fold(resourceName(c.Resource) + " " + c.Resource + " " + c.Status + " " + safe(c.Reason) + " " + strings.Join(c.IncompleteNamespaces, " "))
}

// investigationFailed is the page of an investigation that failed: the
// same shape as a failed collection.
func (s *state) investigationFailed(tgt, took string, err error) page {
	k := func(key, what string) line { return txt("   ", tui.Keyword, keyCol(key, 26), what) }
	body := []line{answerRole(tui.Critical, "ERROR", tui.Strong, "Investigation failed", "  ", targetLabel(tgt), tui.Meta, "  after "+took), nil,
		s.section("CAUSE", ""), txt("   ", safeLong(err.Error())), nil,
		s.section("WHAT TO DO", "read-only; nothing here changes the cluster"),
		k(":investigate "+safe(tgt), "try again"),
		k("r", "collect a new snapshot first, if the resource changed"),
		k(":doctor", "check access and what K8G can read, right here"),
	}
	return page{title: "Investigation failed", about: targetLabel(tgt), body: body}
}

// keyCol pads a key to its column, always leaving two spaces before the
// text that follows, even when the key is as wide as the column.
func keyCol(key string, width int) string {
	if n := utf8.RuneCountInString(key); n+2 > width {
		return key + "  "
	}
	return fmt.Sprintf("%-*s", width, key)
}

// clockStamp is t in loc with the zone's name, and its date when that is
// not now's date: a snapshot read from --file may be days old, and a bare
// time of day would read as today.
func clockStamp(t, now time.Time, loc *time.Location) string {
	t, now = t.In(loc), now.In(loc)
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04:05 MST")
	}
	return t.Format("2006-01-02 15:04:05 MST")
}

// zone is the zone the console shows times in.
func (s *state) zone() *time.Location {
	if s.loc == nil {
		return time.Local
	}
	return s.loc
}
