package console

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/progress"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// SREOverview is what the SRE screen lists: each SLO over its window and
// each SLA over the period chosen; Errors say why an SLA ("sla/<name>")
// could not be evaluated.
type SREOverview struct {
	SLOs   []sre.SLOStatus
	SLAs   []sre.SLAStatus
	Errors map[string]string
}

// SREBackend is implemented by a source whose console shows and changes
// SLOs and SLAs: the SRE screen. Reads and changes go through the same
// code as 'k8g slo' and 'k8g sla' (status, report, set, remove); every
// change is checked as a whole file, written to --sre-file and recorded
// in sre-audit.log next to it. Nothing reaches the cluster.
type SREBackend interface {
	// SREFiles are the console's --sre-file and --db, "" when not given.
	SREFiles() (file, db string)
	SREDeclarations() (sre.Declarations, error)
	// SREStatus evaluates part of the declarations: every SLO over its
	// window, or every SLA over slaPeriod (current, previous, YYYY-MM).
	// The other part's list is empty. Parts may run at once; the
	// backend bounds how many evaluations run together.
	SREStatus(ctx context.Context, slaPeriod string, part SREPart) (SREOverview, error)
	// SREReport measures SLOs over period: those named, all of them, or
	// one resource's ([NAMESPACE/]KIND/NAME) with its incidents.
	// cluster limits a resource's incidents to one cluster's cases.
	SREReport(ctx context.Context, names []string, forRef, cluster, period string) (sre.ItemReport, error)
	// SREIncidents are the response metrics of the episodes of --db
	// detected over period ("" is the last 30 days) in cluster ("" for
	// all) and namespaces (none for all), as 'k8g cases metrics'
	// computes them.
	SREIncidents(ctx context.Context, cluster string, namespaces []string, period string) (sre.Metrics, error)
	SREEdit(e sre.Edit) (sre.EditResult, error)
	SREPreview(e sre.Edit) ([]byte, sre.EditResult, error)
}

// SREPart is a part of the declarations SREStatus evaluates.
type SREPart int

const (
	// SRESLOs are the SLOs, each over its window.
	SRESLOs SREPart = iota
	// SRESLAs are the SLAs, over their period.
	SRESLAs
)

// sreState is the SRE screen's data and its open form.
type sreState struct {
	decl    sre.Declarations
	declErr string
	ov      *SREOverview
	// byPeriod is every SLO over period, when a period is chosen.
	byPeriod  *sre.ItemReport
	periodErr string
	// inc are the response metrics of the screen's period, with --db.
	inc     *sre.Metrics
	incErr  string
	err     string
	loaded  bool
	loading bool
	// seen is true once the declarations were read: the screen then
	// shows them while each module fills its part.
	seen bool
	// mods are the screen's modules, each loaded on its own; gen counts
	// the loads, so a module of a replaced load is dropped.
	mods [modCount]sreModule
	gen  int
	at   time.Time
	// period is "" (each SLO's own window) or a report period.
	period string
	// items are resource reports by itemKey.
	items map[string]itemEntry
	// draft is the open SLO or SLA form; field is the one the input line
	// edits.
	draft *sreDraft
	field *formField
}

// The SRE screen loads in modules, each on its own: a slow one (an SLA
// evaluates its SLOs again) never holds back the others, and each says
// how far it is while it loads.
const (
	modSLOs = iota
	modSLAs
	modPeriod
	modIncidents
	modCount
)

var modNames = [modCount]string{"slos", "slas", "period", "incidents"}

// sreModule is one module's load.
type sreModule struct {
	loading bool
	// have: the module's figures (possibly of the load before) are shown.
	have bool
	err  string
	// prog is the real progress of a module that reports it.
	prog *scanProgress
}

func modIndex(name string) int {
	for i, n := range modNames {
		if n == name {
			return i
		}
	}
	return -1
}

type itemEntry struct {
	rep     *sre.ItemReport
	err     string
	loading bool
}

func itemKey(ref, period string) string { return ref + "|" + period }

// sreBackend returns the source's SRE backend.
func (s *state) sreBackend() (SREBackend, bool) {
	b, ok := s.src.(SREBackend)
	return b, ok
}

// sreTouched marks the SRE data changed, so live SRE pages rebuild.
func (s *state) sreTouched() { s.sreSeq++ }

// slaPeriodOf is the SLA period of a report period: a calendar month is
// that month; any other period shows the current one.
func slaPeriodOf(period string) string {
	switch {
	case period == "month":
		return "current"
	case period == "previous-month":
		return "previous"
	case len(period) == 7 && period[4] == '-':
		return period
	}
	return "current"
}

// sreWanted is the load the SRE screen needs now: when it (or a page of
// it) is on screen and has not loaded, or an item page waits for its
// report.
func (s *state) sreWanted() *job {
	if _, ok := s.sreBackend(); !ok {
		return nil
	}
	if s.tab == tabSRE && !s.sre.loaded && !s.sre.loading && s.sre.err == "" {
		return &job{kind: "sre", target: "overview"}
	}
	// A resource page whose report was dropped (a save reloads them all)
	// loads it again.
	if n := len(s.stack); n > 0 && s.stack[n-1].p.title == itemTitle {
		ref := s.stack[n-1].p.about
		if _, ok := s.sre.items[itemKey(ref, itemPeriod(s.sre.period))]; !ok {
			return s.loadItem(ref, false)
		}
	}
	return nil
}

// itemTitle is the title of a resource's SRE page; its about is the
// resource.
const itemTitle = "Resource"

// sreReload loads the screen again: declarations, statuses and, with a
// period, every SLO over it.
func (s *state) sreReload() *job {
	// A load running is replaced: its modules stop and their results,
	// of the old period or file, are dropped.
	s.sre.err = ""
	s.sre.items = nil
	return &job{kind: "sre", target: "overview"}
}

// sreMsg is a finished SRE load.
type sreMsg struct {
	id int
	// gen is the load the message belongs to (see sreState.gen).
	gen       int
	target    string
	decl      sre.Declarations
	declErr   error
	ov        *SREOverview
	ovErr     error
	byPeriod  *sre.ItemReport
	periodErr error
	item      *sre.ItemReport
	itemErr   error
	inc       *sre.Metrics
	incErr    error
	period    string
}

// runSRE does one SRE read: "overview" (the declarations), a module
// ("mod:slos", "mod:slas", "mod:period", "mod:incidents"), or
// "item:<ref>" (a resource's report over the period).
func runSRE(ctx context.Context, b SREBackend, target, cluster string, namespaces []string, period string) sreMsg {
	msg := sreMsg{target: target, period: period}
	quiet := progress.Without(ctx)
	switch target {
	case "overview":
		msg.decl, msg.declErr = b.SREDeclarations()
	case "mod:slos", "mod:slas":
		// The backend reports a step per SLO or SLA evaluated.
		part := SRESLOs
		if target == "mod:slas" {
			part = SRESLAs
		}
		ov, err := b.SREStatus(ctx, slaPeriodOf(period), part)
		msg.ov, msg.ovErr = &ov, err
	case "mod:period":
		rep, err := b.SREReport(quiet, nil, "", "", period)
		msg.byPeriod, msg.periodErr = &rep, err
	case "mod:incidents":
		m, err := b.SREIncidents(quiet, cluster, namespaces, period)
		msg.inc, msg.incErr = &m, err
	default:
		if ref, ok := strings.CutPrefix(target, "item:"); ok {
			rep, err := b.SREReport(quiet, nil, ref, cluster, itemPeriod(period))
			msg.item, msg.itemErr = &rep, err
		}
	}
	return msg
}

// sreStart begins a load of the screen and returns its generation.
func (s *state) sreStart() int {
	s.sre.gen++
	s.sre.loading = true
	for i := range s.sre.mods {
		s.sre.mods[i].loading, s.sre.mods[i].prog = false, nil
	}
	return s.sre.gen
}

// sreModules are the modules to load once the declarations are read;
// a module with nothing to read is done at once.
func (s *state) sreModules(now time.Time) []*job {
	_, db := s.sreFiles()
	d := s.sre.decl
	want := [modCount]bool{len(d.SLOs) > 0, len(d.SLAs) > 0, s.sre.period != "" && len(d.SLOs) > 0, db != ""}
	var jobs []*job
	for i, w := range want {
		m := &s.sre.mods[i]
		m.loading, m.prog = w, nil
		if w {
			jobs = append(jobs, &job{kind: "sre", target: "mod:" + modNames[i]})
			continue
		}
		m.have, m.err = true, ""
		switch i {
		case modSLOs:
			s.sreSetStatus(nil, nil, "slo/")
		case modSLAs:
			s.sreSetStatus(nil, nil, "sla/")
		case modPeriod:
			s.sre.byPeriod, s.sre.periodErr = nil, ""
		case modIncidents:
			s.sre.inc, s.sre.incErr = nil, ""
		}
	}
	s.sreSettle(now)
	return jobs
}

// sreSettle ends the load when no module is left.
func (s *state) sreSettle(now time.Time) {
	for _, m := range s.sre.mods {
		if m.loading {
			return
		}
	}
	s.sre.loading, s.sre.loaded, s.sre.at = false, true, now
}

// sreSetStatus installs the SLOs (prefix "slo/") or the SLAs ("sla/") of
// a status read, keeping the other part.
func (s *state) sreSetStatus(slos []sre.SLOStatus, slas []sre.SLAStatus, prefix string) {
	ov := s.sre.ov
	if ov == nil {
		ov = &SREOverview{}
		s.sre.ov = ov
	}
	if ov.Errors == nil {
		ov.Errors = map[string]string{}
	}
	for k := range ov.Errors {
		if strings.HasPrefix(k, prefix) {
			delete(ov.Errors, k)
		}
	}
	if prefix == "slo/" {
		ov.SLOs = slos
	} else {
		ov.SLAs = slas
	}
}

// itemPeriod is the period a resource report covers: the screen's, or
// the last 7 days when each SLO keeps its window.
func itemPeriod(period string) string {
	if period == "" {
		return "7d"
	}
	return period
}

// sreDone installs a finished load.
func (s *state) sreDone(msg sreMsg, now time.Time) []*job {
	defer s.sreTouched()
	if ref, ok := strings.CutPrefix(msg.target, "item:"); ok {
		if s.sre.items == nil {
			s.sre.items = map[string]itemEntry{}
		}
		e := itemEntry{rep: msg.item}
		if msg.itemErr != nil {
			e = itemEntry{err: msg.itemErr.Error()}
		}
		s.sre.items[itemKey(ref, itemPeriod(msg.period))] = e
		return nil
	}
	if msg.gen != s.sre.gen {
		// A load since replaced this one (a period change, a save).
		return nil
	}
	if msg.target == "overview" {
		s.sre.seen = true
		if msg.declErr != nil {
			s.sre.declErr = msg.declErr.Error()
			s.sre.ov, s.sre.byPeriod = nil, nil
			s.sre.loading, s.sre.loaded, s.sre.at = false, true, now
			return nil
		}
		s.sre.decl, s.sre.declErr = msg.decl, ""
		return s.sreModules(now)
	}
	i := modIndex(strings.TrimPrefix(msg.target, "mod:"))
	if i < 0 {
		return nil
	}
	m := &s.sre.mods[i]
	m.loading, m.prog, m.have, m.err = false, nil, true, ""
	errText := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}
	switch i {
	case modSLOs, modSLAs:
		ov := msg.ov
		if ov == nil {
			ov = &SREOverview{}
		}
		prefix := "slo/"
		if i == modSLAs {
			prefix = "sla/"
		}
		s.sreSetStatus(ov.SLOs, ov.SLAs, prefix)
		for k, v := range ov.Errors {
			if strings.HasPrefix(k, prefix) {
				s.sre.ov.Errors[k] = v
			}
		}
		m.err = errText(msg.ovErr)
	case modPeriod:
		s.sre.byPeriod, s.sre.periodErr = msg.byPeriod, errText(msg.periodErr)
		m.err = s.sre.periodErr
	case modIncidents:
		s.sre.inc, s.sre.incErr = msg.inc, errText(msg.incErr)
		if msg.incErr != nil {
			s.sre.inc = nil
		}
		m.err = s.sre.incErr
	}
	s.sreSettle(now)
	return nil
}

// stateRole colors an SLO, SLA or period state.
func stateRole(state string) tui.Role {
	switch state {
	case sre.StateOK, sre.SLAMet:
		return tui.OK
	case sre.StateAtRisk:
		return tui.Warning
	case sre.StateExhausted, sre.SLABreached, sre.PeriodBelow:
		return tui.Critical
	case sre.StatePeriodStart:
		return tui.Info
	}
	return tui.Meta
}

func pctText(p *float64, digits int) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.*f%%", digits, *p)
}

// periodLabel names the screen's period.
func periodLabel(period string) string {
	switch period {
	case "":
		return "each SLO's window"
	case "24h", "7d", "30d":
		return "last " + period
	case "month":
		return "this month"
	case "previous-month":
		return "previous month"
	}
	return period
}

// sreLoading is the screen until the declarations are read, which
// takes a moment: the modules then show the file while they fill it.
func (s *state) sreLoading() []item {
	return []item{
		{l: s.section("LOADING", "")},
		{l: txt("   ", tui.Loading, "reading the SRE file")},
	}
}

// modWhat says what a module reads while it loads.
func (s *state) modWhat(i int) string {
	switch i {
	case modSLOs:
		return "evaluating each SLO's SLI"
	case modSLAs:
		return "evaluating the SLAs over their SLOs"
	case modPeriod:
		return "measuring every SLO over " + periodLabel(s.sre.period)
	}
	return "reading the incidents of --db"
}

// modLine is a loading module's line: its bar, when it reports how far
// it is, and what it reads now, with its count.
func (s *state) modLine(i int) item {
	m := s.sre.mods[i]
	g := s.caps.G()
	const width = 16
	what := s.modWhat(i) + "..."
	l := txt("   ")
	if p := m.prog; p != nil && p.seen {
		filled := int(p.step.Fraction() * width)
		bar := s.caps.Paint(tui.Kind, strings.Repeat(g.Bar, filled)) + s.caps.Paint(tui.Meta, strings.Repeat(g.BarEmpty, width-filled))
		if !s.caps.Unicode {
			bar = "[" + bar + "]"
		}
		l = txt("   " + bar + "  ")
		switch t := p.fitted(max(24, s.width-width-12), g.Ellipsis); {
		case strings.TrimSpace(p.step.What) == "":
			// Nothing evaluated yet: what the module does, with its count.
			what = fmt.Sprintf("%s  %d of %d", s.modWhat(i), p.step.Done, p.step.Total)
		case t != "" && t != doneText:
			what = t
		}
	}
	return item{l: append(l, txt(tui.Loading, what)...)}
}

// modCount is a loading module's count for the header: "SLOs 30 of 350".
func (s *state) modCount(i int) string {
	name := map[int]string{modSLOs: "SLOs", modSLAs: "SLAs", modPeriod: "the period", modIncidents: "incidents"}[i]
	if p := s.sre.mods[i].prog; p != nil && p.seen && p.step.Total > 0 {
		return fmt.Sprintf("%s %d of %d", name, min(p.step.Done, p.step.Total), p.step.Total)
	}
	return name
}

// loadingModules lists the modules still loading, for the header.
func (s *state) loadingModules() string {
	var out []string
	for i, m := range s.sre.mods {
		if m.loading {
			out = append(out, s.modCount(i))
		}
	}
	return strings.Join(out, ", ")
}

// modState is a module's line under its section: its progress while it
// loads, else its error; nothing when its figures are shown.
func (s *state) modState(i int) []item {
	m := s.sre.mods[i]
	switch {
	case m.loading:
		return []item{s.modLine(i)}
	case m.err != "":
		return []item{{l: txt("   ", tui.Critical, safeLong(m.err))}}
	}
	return nil
}

// srePage is the SRE screen.
func (s *state) srePage() page {
	p := page{title: tabs[tabSRE], settled: true}
	b, ok := s.sreBackend()
	if !ok {
		p.head = []line{answer("SRE"), nil, note("this console has no SRE screen")}
		return p
	}
	file, db := b.SREFiles()
	src := file
	if src == "" {
		src = "no --sre-file"
	}
	// Two lines: where the declarations are (written only there, never
	// to the cluster), then what is shown and when it was read. The keys
	// are the buttons below; r is the console's own.
	head := []line{answer("SRE", tui.Meta, safe(src), tui.Meta, "   on this machine; the cluster is only read")}
	if !s.sre.seen {
		// Nothing is known yet, so no count and no "none yet" reads as an
		// empty file.
		p.head = append(head, txt(" ", tui.Meta, periodLabel(s.sre.period)+"  ·  loading..."), nil)
		p.items = s.sreLoading()
		return p
	}
	facts := []string{count(len(s.sre.decl.SLOs), "SLO", "SLOs"), count(len(s.sre.decl.SLAs), "SLA", "SLAs"), periodLabel(s.sre.period)}
	if s.sre.declErr != "" {
		// A file refused is not an empty one: no count of what it holds.
		facts = []string{"the file was refused, nothing in it is shown", periodLabel(s.sre.period)}
	}
	if db == "" {
		facts = append(facts, "no --db")
	}
	if s.sort[tabSRE].col != 0 && s.sre.declErr == "" {
		facts = append(facts, s.sortLabelOf(tabSRE))
	}
	switch {
	case s.sre.loading:
		// Each module shows its figures when it has them; the line says
		// which are still loading. A reload keeps the figures shown.
		label := "loading: "
		if !s.sre.at.IsZero() {
			label = "reading again: "
		}
		if t := s.loadingModules(); t != "" {
			facts = append(facts, label+t)
		} else {
			facts = append(facts, strings.TrimSuffix(label, ": ")+"...")
		}
	case s.sre.loaded:
		facts = append(facts, "updated "+s.sre.at.In(s.zone()).Format("15:04:05")+" (r reads again)")
	}
	head = append(head, txt(" ", tui.Meta, strings.Join(facts, "  ·  ")), nil)
	if file == "" {
		p.foot = []line{footnote("start the console with --sre-file PATH to declare SLOs and SLAs here (a new file is created on the first save)")}
	}
	var validate []string
	if s.sre.declErr != "" {
		// What is wrong, then the command that says it in full: fix the
		// file in an editor, then r.
		validate = []string{"k8g", "slo", "validate", "--sre-file", file}
		// The whole message, wrapped: which limit or line, and by how much.
		width := 100
		if s.width > 0 {
			width = max(40, s.width-4)
		}
		head = append(head, wrap(txt(" ", tui.Critical, safeLong(s.sre.declErr)), width, 3)...)
		head = append(head, txt(" ", tui.Meta, "fix the file in an editor, then press r"), nil)
		from := len(head)
		head = append(head, s.shellCommand("what is wrong with the file, in full", validate...)...)
		if p.headCopy == nil {
			p.headCopy = map[int]string{}
		}
		for i := from + 1; i < len(head); i++ {
			p.headCopy[i] = commandLine(validate...)
		}
		head = append(head, nil)
	}
	p.head = head
	p.buttons = []button{
		{"y", "Period", func(st *state) *job { st.push(st.periodChooser()); return nil }},
		{"n", "New SLO", func(st *state) *job { return st.newSLO() }},
		{"l", "New SLA", func(st *state) *job { return st.newSLA() }},
		{"v", "Resource", func(st *state) *job { st.push(st.resourceChooser()); return nil }},
	}
	if validate != nil {
		p.buttons = append(p.buttons, copyCommand(validate...))
	} else if args, ok := s.incidentArgs(); ok {
		p.buttons = append(p.buttons, copyCommand(args...))
	}
	ell := s.caps.G().Ellipsis
	if s.sre.declErr != "" {
		// Nothing below would be true of the file: it was not read.
		return p
	}
	p.items = append(p.items, s.sreOverview()...)
	// SLOs.
	note := "over each one's window; burn rate over the last hour (1x spends the budget exactly in the window)"
	if s.sre.period != "" {
		note = "over " + periodLabel(s.sre.period) + "; Enter shows the window, burn rates and alerts"
	}
	p.items = append(p.items, item{l: s.section("SLOS", note)}, item{})
	if s.sre.period != "" {
		p.items = append(p.items, s.modState(modPeriod)...)
	} else {
		p.items = append(p.items, s.modState(modSLOs)...)
	}
	if len(s.sre.decl.SLOs) == 0 {
		p.items = append(p.items, item{l: txt("   ", tui.Meta, "none yet: n writes one, v starts from a Pod or workload")})
	}
	var rows [][]line
	slos := s.sre.decl.SLOs
	sloIdx := s.sreOrder(len(slos), func(i, col int) sortKey { return s.sloKey(slos[i], col) })
	for _, i := range sloIdx {
		rows = append(rows, s.sloRow(slos[i]))
	}
	if len(rows) > 0 {
		titles := []string{"NAME", "STATE", "OBJECTIVE", "ATTAINED", "BUDGET LEFT", "BURN 1H", "WINDOW"}
		if s.sre.period != "" {
			titles = []string{"NAME", "STATE", "OBJECTIVE", "ATTAINED", "USED", "COVERAGE"}
		}
		rows = append([][]line{s.headingCells(tabSRE, titles, false)}, rows...)
	}
	// The name gives way first, so the figures fit an 80-column screen.
	name := 40
	if s.width > 0 {
		name = min(40, max(14, s.width-70))
	}
	// The SLO and SLA tables share the NAME width, so STATE starts in one
	// column in both.
	shared := len("NAME")
	for _, d := range s.sre.decl.SLOs {
		shared = max(shared, ansi.StringWidth(safe(d.Name)))
	}
	for _, a := range s.sre.decl.SLAs {
		shared = max(shared, ansi.StringWidth(safe(a.Name)))
	}
	shared = min(shared, name)
	cols := []col{{max: name, min: shared}, {max: 10}, {max: 9, right: true}, {max: 9, right: true}, {max: 11, right: true}, {max: 8, right: true}, {}}
	if s.sre.period != "" {
		cols = []col{{max: name, min: shared}, {max: 10}, {max: 9, right: true}, {max: 9, right: true}, {max: 9, right: true}, {}}
	}
	aligned, widths := alignWidths(ell, "  ", cols, rows...)
	for i, l := range aligned {
		if i == 0 {
			p.items = append(p.items, item{l: append(txt("   "), l...), sorts: spans(3, "  ", widths, len(widths))})
			continue
		}
		d := slos[sloIdx[i-1]]
		p.items = append(p.items, item{l: append(txt("   "), l...), id: "slo/" + d.Name, act: func(st *state) *job { st.push(st.sloPage(d.Name)); return nil }})
	}
	// SLAs.
	p.items = append(p.items, item{}, item{l: s.section("SLAS", "over "+map[bool]string{true: "the period of " + periodLabel(s.sre.period), false: "their current period"}[slaPeriodOf(s.sre.period) != "current"])}, item{})
	p.items = append(p.items, s.modState(modSLAs)...)
	if len(s.sre.decl.SLAs) == 0 {
		p.items = append(p.items, item{l: txt("   ", tui.Meta, "none yet: l builds one over your SLOs")})
	}
	rows = nil
	slas := s.sre.decl.SLAs
	slaIdx := s.sreOrder(len(slas), func(i, col int) sortKey { return s.slaKey(slas[i], col) })
	for _, i := range slaIdx {
		rows = append(rows, s.slaRow(slas[i]))
	}
	if len(rows) > 0 {
		// Only NAME and STATE sort the SLAs; the arrow shows on them.
		head := []line{txt(colHead, "NAME"), txt(colHead, "STATE"), txt(colHead, "PERIOD"), txt(colHead, "WITH")}
		if col := s.sort[tabSRE].col; col == 1 || col == 2 {
			copy(head[:2], s.headingCells(tabSRE, []string{"NAME", "STATE"}, false))
		}
		rows = append([][]line{head}, rows...)
	}
	aligned, widths = alignWidths(ell, "  ", []col{{max: name, min: shared}, {max: 15}, {max: 16}, {}}, rows...)
	for i, l := range aligned {
		if i == 0 {
			p.items = append(p.items, item{l: append(txt("   "), l...), sorts: spans(3, "  ", widths, 2)})
			continue
		}
		a := slas[slaIdx[i-1]]
		p.items = append(p.items, item{l: append(txt("   "), l...), id: "sla/" + a.Name, act: func(st *state) *job { st.push(st.slaPage(a.Name)); return nil }})
	}
	if s.sre.err != "" {
		p.items = append(p.items, item{}, item{l: txt(" ", tui.Critical, safeLong(s.sre.err))})
	}
	return p
}

// sloRow is one SLO's row: its window status, or its figures over the
// period chosen.
func (s *state) sloRow(d sre.SLO) []line {
	objective := txt(tui.Meta, fmt.Sprintf("%g%%", d.Objective))
	if s.sre.period != "" {
		pending := []line{txt(tui.Strong, safe(d.Name)), txt(tui.Meta, "..."), objective, txt(""), txt(""), txt("")}
		if s.sre.byPeriod == nil {
			return pending
		}
		for _, st := range s.sre.byPeriod.SLOs {
			if st.Name == d.Name {
				return []line{txt(tui.Strong, safe(d.Name)), txt(stateRole(st.State), st.State), objective, txt(pctText(st.AttainmentPercent, 3)), txt(stateRole(st.State), pctText(st.Budget.ConsumedPercent, 1)), txt(tui.Meta, fmt.Sprintf("%.0f%%", st.Coverage.Percent))}
			}
		}
		return pending
	}
	pending := []line{txt(tui.Strong, safe(d.Name)), txt(tui.Meta, "..."), objective, txt(""), txt(""), txt(""), txt(tui.Meta, d.Window)}
	if s.sre.ov == nil {
		return pending
	}
	for _, st := range s.sre.ov.SLOs {
		if st.Name == d.Name {
			return []line{txt(tui.Strong, safe(d.Name)), txt(stateRole(st.State), st.State), objective, txt(pctText(st.AttainmentPercent, 3)), txt(stateRole(st.State), pctText(st.Budget.RemainingPercent, 1)), burnText(st), txt(tui.Meta, d.Window)}
		}
	}
	return pending
}

func (s *state) slaRow(a sre.SLA) []line {
	row := []line{txt(tui.Strong, safe(a.Name)), txt(tui.Meta, "..."), txt(tui.Meta, a.Period), txt(tui.Meta, safe(a.Party))}
	if st, ok := s.slaStatus(a.Name); ok {
		state := st.State
		if !st.Final && state != sre.SLANotInEffect {
			state += map[bool]string{true: "", false: " so far"}[st.State == sre.SLABreached]
		}
		row[1], row[2] = txt(stateRole(st.State), state), txt(tui.Meta, safe(st.Period.Label))
	}
	return row
}

func (s *state) slaStatus(name string) (sre.SLAStatus, bool) {
	if s.sre.ov == nil {
		return sre.SLAStatus{}, false
	}
	for _, st := range s.sre.ov.SLAs {
		if st.Name == name && st.Party != "" {
			return st, true
		}
	}
	return sre.SLAStatus{}, false
}

func (s *state) sloStatus(name string) (sre.SLOStatus, bool) {
	if s.sre.ov == nil {
		return sre.SLOStatus{}, false
	}
	for _, st := range s.sre.ov.SLOs {
		if st.Name == name {
			return st, true
		}
	}
	return sre.SLOStatus{}, false
}

// periodChooser offers the periods; Enter on one reloads the screen.
func (s *state) periodChooser() page {
	p := page{title: "Period", about: "SRE period", head: []line{answer("PERIOD", tui.Meta, "what the SRE screen and resource reports measure"), nil}}
	opts := append([]string{""}, sre.ReportPeriods...)
	for _, o := range opts {
		mark := ""
		if o == s.sre.period {
			mark = "  " + s.caps.G().Check + " current"
		}
		label := periodLabel(o)
		if o == "" {
			label = "each SLO's own window (burn rates, alerts, forecast)"
		}
		p.items = append(p.items, item{l: txt("  ", label, tui.Meta, mark), act: func(st *state) *job {
			st.back()
			return st.setSREPeriod(o)
		}})
	}
	p.items = append(p.items, item{l: txt("  ", tui.Meta, "another: YYYY-MM, Nd, Nh, or FROM..TO (dates or RFC 3339 times)"), act: func(st *state) *job {
		st.back()
		st.sre.field = &formField{label: "period", get: func() string { return st.sre.period },
			set: func(st *state, v string) error {
				if v == "" {
					return nil
				}
				_, err := sre.ParseReportPeriod(v, time.Now(), time.UTC)
				return err
			},
			after: func(st *state) *job {
				if st.sre.period == "" {
					return nil
				}
				return st.setSREPeriod(st.sre.period)
			}}
		// set only checks; the period is applied by after, from what was
		// typed, kept here.
		inner := st.sre.field.set
		st.sre.field.set = func(st *state, v string) error {
			if err := inner(st, v); err != nil {
				return err
			}
			if v != "" {
				st.sre.period = v
			}
			return nil
		}
		return &job{kind: "input", target: "sre:period"}
	}})
	return p
}

// setSREPeriod changes the period and reloads.
func (s *state) setSREPeriod(period string) *job {
	s.sre.period = period
	// Figures of the old period would read as the new one's while it
	// loads: they go, and the rows wait for theirs.
	s.sre.byPeriod, s.sre.ov, s.sre.inc, s.sre.incErr = nil, nil, nil, ""
	for i := range s.sre.mods {
		s.sre.mods[i].have, s.sre.mods[i].err = false, ""
	}
	// Other figures: the screen starts again from its top.
	s.off[tabSRE], s.cursor[tabSRE] = 0, 0
	s.sreTouched()
	s.say("period: " + periodLabel(period))
	return s.sreReload()
}

// sloPage is one SLO: its window status, its figures over the period
// chosen, its declaration and what can be done with it.
func (s *state) sloPage(name string) page {
	return page{title: "SLO", about: name, live: func(st *state, _ string) page { return st.sloDetail(name) }}
}

func (s *state) sloDetail(name string) page {
	d, ok := s.sre.decl.FindSLO(name)
	p := page{title: "SLO", about: safe(name)}
	if !ok {
		p.body = []line{answer("SLO", tui.Strong, safe(name)), nil, note("this SLO is no longer declared")}
		return p
	}
	body := []line{answer("SLO", tui.Strong, safe(name))}
	if d.Description != "" {
		body = append(body, txt("        ", tui.Meta, safe(d.Description)))
	}
	facts := []string{fmt.Sprintf("objective %g%%", d.Objective), "window " + d.Window, "SLI " + d.SLI.Kind()}
	if d.Service != "" {
		facts = append(facts, "service "+d.Service)
	}
	body = append(body, txt("        ", tui.Meta, safe(strings.Join(facts, "  ·  "))), nil)
	if st, ok := s.sloStatus(name); ok {
		span := ""
		if !st.WindowStart.IsZero() {
			span = st.WindowStart.In(s.zone()).Format("Jan 2 15:04") + " to " + st.WindowEnd.In(s.zone()).Format("Jan 2 15:04")
		}
		body = append(body, s.section("WINDOW", span), nil)
		body = append(body, kv("state", txt(stateRole(st.State), st.State)))
		if st.Error != "" {
			body = append(body, kv("error", txt(tui.Critical, safeLong(st.Error))))
		}
		if e := s.sre.ov; e != nil && e.Errors["slo/"+name] != "" {
			body = append(body, kv("error", txt(tui.Critical, safeLong(e.Errors["slo/"+name]))))
		}
		body = append(body, kv("attained", txt(pctText(st.AttainmentPercent, 3), tui.Meta, fmt.Sprintf("   objective %g%%", d.Objective))))
		if st.Quality.UnknownCluster {
			body = append(body, kv("check", txt(tui.Warning, sre.UnknownClusterNote)))
		}
		body = append(body, kv("budget", txt(pctText(st.Budget.RemainingPercent, 1)+" left", tui.Meta, "   used "+pctText(st.Budget.ConsumedPercent, 1))))
		body = append(body, kv("coverage", txt(fmt.Sprintf("%.1f%%", st.Coverage.Percent), tui.Meta, fmt.Sprintf("   %d %s", st.Coverage.GapCount, plural(st.Coverage.GapCount, "gap", "gaps")))))
		if st.Forecast.Reason != "" || st.Forecast.ExhaustsAt != nil {
			f := st.Forecast.State
			if st.Forecast.ExhaustsAt != nil {
				f += ": runs out " + st.Forecast.ExhaustsAt.In(s.zone()).Format("Jan 2 15:04")
			}
			body = append(body, kv("forecast", txt(f, tui.Meta, "   "+safe(st.Forecast.Reason))))
		}
		var burns []string
		for _, br := range st.BurnRates {
			if br.BurnRate != nil {
				burns = append(burns, fmt.Sprintf("%s %.2fx", br.Window, *br.BurnRate))
			}
		}
		if len(burns) > 0 {
			body = append(body, kv("burn", txt(strings.Join(burns, "  "))))
		}
		for _, a := range st.Alerts {
			role := tui.Meta
			if a.State == sre.AlertFiring {
				role = tui.Critical
			}
			body = append(body, kv("alert", txt(role, a.State, tui.Meta, fmt.Sprintf("   %s (%s, %s and %s over %.1f)", a.Name, a.Severity, a.Long, a.Short, a.Threshold))))
		}
	} else if s.sre.loading {
		body = append(body, txt("   ", tui.Meta, "loading..."))
	}
	if s.sre.period != "" && s.sre.byPeriod != nil {
		for _, st := range s.sre.byPeriod.SLOs {
			if st.Name != name {
				continue
			}
			body = append(body, nil, s.section(strings.ToUpper(periodLabel(s.sre.period)), s.sre.byPeriod.Period.Label), nil)
			body = append(body, kv("state", txt(stateRole(st.State), st.State)))
			body = append(body, kv("attained", txt(pctText(st.AttainmentPercent, 3), tui.Meta, "   budget used "+pctText(st.Budget.ConsumedPercent, 1)+fmt.Sprintf(", coverage %.1f%%", st.Coverage.Percent))))
			if st.Quality.UnknownCluster {
				body = append(body, kv("check", txt(tui.Warning, sre.UnknownClusterNote)))
			}
			if st.Error != "" {
				body = append(body, kv("error", txt(tui.Critical, safeLong(st.Error))))
			}
		}
	}
	body = append(body, nil, s.section("SLI", ""), nil)
	for _, l := range sliLines(d) {
		body = append(body, kv(l[0], txt(tui.Meta, safeLong(l[1]))))
	}
	if d.Subject != nil {
		body = append(body, kv("subject", txt(safe(d.Subject.String()), tui.Meta, "   v opens its SRE report")))
	}
	var users []string
	for _, a := range s.sre.decl.SLAs {
		for _, c := range a.Availability {
			if slices.Contains(c.SLOs, name) && !slices.Contains(users, a.Name) {
				users = append(users, a.Name)
			}
		}
	}
	if len(users) > 0 {
		body = append(body, kv("in SLA", txt(safe(strings.Join(users, ", ")))))
	}
	// The same reads as the console: an incident SLI needs --db.
	file, db := s.sreFiles()
	args := []string{"k8g", "slo", "status", name, "--sre-file", file}
	if db != "" {
		args = append(args, "--db", db)
	}
	body = append(body, nil)
	cmdFrom := len(body)
	body = append(body, s.shellCommand("this SLO's state, budget, burn rates and alerts", args...)...)
	cmdTo := len(body)
	p.body = body
	p.buttons = []button{
		{"w", "Edit", func(st *state) *job { return st.editSLO(name) }},
		{"d", "Remove", func(st *state) *job { st.push(st.confirmRemove(sre.KindSLO, name)); return nil }},
		copyCommand(args...),
	}
	if d.Subject != nil {
		ref := d.Subject.String()
		p.buttons = append(p.buttons, button{"v", "Resource", func(st *state) *job { return st.openItem(ref) }})
	}
	from, to := commandLines(cmdFrom, cmdTo)
	p.clickCopies(from, to, commandLine(args...))
	return p
}

// kv is a labelled line of a detail page.
func kv(label string, value line) line {
	return append(txt("   ", tui.Meta, fmt.Sprintf("%-10s", label), "  "), value...)
}

// sliLines describe an SLI as label, value pairs.
func sliLines(d sre.SLO) [][2]string {
	var out [][2]string
	switch {
	case d.SLI.Ratio != nil:
		r := d.SLI.Ratio
		if r.Good != "" {
			out = append(out, [2]string{"good", r.Good})
		} else {
			out = append(out, [2]string{"bad", r.Bad})
		}
		out = append(out, [2]string{"total", r.Total}, [2]string{"step", stepOr(r.Step)})
	case d.SLI.Latency != nil:
		l := d.SLI.Latency
		out = append(out, [2]string{"query", l.Query}, [2]string{"threshold", l.Threshold}, [2]string{"step", stepOr(l.Step)})
	case d.SLI.Incidents != nil:
		i := d.SLI.Incidents
		scope := strings.Trim(i.Namespace+"/"+i.Resource, "/")
		out = append(out, [2]string{"incidents", scope}, [2]string{"since", i.WatchedSince})
		if i.MinSeverity != "" {
			out = append(out, [2]string{"severity", i.MinSeverity + " and worse"})
		}
	}
	return out
}

func stepOr(s string) string {
	if s == "" {
		return "5m (default)"
	}
	return s
}

func (s *state) sreFiles() (string, string) {
	if b, ok := s.sreBackend(); ok {
		return b.SREFiles()
	}
	return "", ""
}

// slaPage is one SLA over the screen's period.
func (s *state) slaPage(name string) page {
	return page{title: "SLA", about: name, live: func(st *state, _ string) page { return st.slaDetail(name) }}
}

func (s *state) slaDetail(name string) page {
	a, ok := s.sre.decl.FindSLA(name)
	p := page{title: "SLA", about: safe(name)}
	if !ok {
		p.body = []line{answer("SLA", tui.Strong, safe(name)), nil, note("this SLA is no longer declared")}
		return p
	}
	body := []line{answer("SLA", tui.Strong, safe(name)), txt("        ", tui.Meta, safe(fmt.Sprintf("with %s  ·  service %s  ·  owner %s  ·  per %s, %s", a.Party, a.Service, a.Owner, a.Period, a.Timezone))), nil}
	st, have := s.slaStatus(name)
	if e := s.sre.ov; e != nil && e.Errors["sla/"+name] != "" {
		body = append(body, kv("error", txt(tui.Critical, safeLong(e.Errors["sla/"+name]))))
	}
	if have {
		final := "so far"
		if st.Final {
			final = "final"
		}
		body = append(body, s.section(strings.ToUpper(safe(st.Period.Label)), final), nil, kv("state", txt(stateRole(st.State), st.State)))
		if st.Maintenance.PlannedSeconds > 0 {
			body = append(body, kv("maintenance", txt(humanDur(st.Maintenance.Seconds)+" so far", tui.Meta, " of "+humanDur(st.Maintenance.PlannedSeconds)+" planned")))
		}
		for _, c := range st.Availability {
			body = append(body, nil, kv("commitment", txt(tui.Strong, safe(strings.Join(c.SLOs, ", ")), fmt.Sprintf(" at %g%%", c.Target), "  ", stateRole(c.State), c.State)))
			for _, r := range c.Results {
				body = append(body, kv("", txt(safe(r.SLO)+"  ", pctText(r.AttainmentPercent, 3), tui.Meta, fmt.Sprintf("   down %s of %s allowed, coverage %.0f%%", humanDur(r.DowntimeSeconds), humanDur(r.AllowedDowntimeSeconds), r.CoveragePercent))))
				if r.Error != "" {
					body = append(body, kv("", txt(tui.Critical, safeLong(r.Error))))
				}
			}
			if c.Credit != nil {
				body = append(body, kv("credit", txt(tui.Warning, safe(c.Credit.Text))))
			}
		}
		if r := st.Response; r != nil {
			body = append(body, nil, kv("response", txt(stateRole(r.State), r.State, tui.Meta, fmt.Sprintf("   %s clock  ·  met %d, breached %d, pending %d, unknown %d", r.Clock, r.Met, r.Breached, r.Pending, r.Unknown))))
			if r.CompliancePercent != nil {
				target := ""
				if r.Target != nil {
					target = "   target " + pctText(r.Target, 0)
				}
				body = append(body, kv("compliance", txt(pctText(r.CompliancePercent, 1), tui.Meta, target)))
			}
			shown := 0
			for _, c := range r.Cases {
				if c.Outcome == sre.OutcomeMet || shown >= 8 {
					continue
				}
				shown++
				body = append(body, kv("", txt(stateRole(c.Outcome), fmt.Sprintf("%-9s", c.Outcome), tui.Meta, " "+c.DetectedAt.In(s.zone()).Format("Jan 2 15:04")+"  "+safe(strings.Trim(c.Namespace+"/"+c.Resource, "/"))+"  "+safe(c.SLASeverity))))
			}
		}
	} else if s.sre.loading {
		body = append(body, txt("   ", tui.Meta, "loading..."))
	}
	file, db := s.sreFiles()
	args := []string{"k8g", "sla", "status", name, "--sre-file", file}
	if db != "" {
		args = append(args, "--db", db)
	}
	body = append(body, nil)
	cmdFrom := len(body)
	body = append(body, s.shellCommand("this SLA's commitments and credit", args...)...)
	cmdTo := len(body)
	p.body = body
	p.buttons = []button{
		{"w", "Edit", func(st *state) *job { return st.editSLA(name) }},
		{"d", "Remove", func(st *state) *job { st.push(st.confirmRemove(sre.KindSLA, name)); return nil }},
		{"y", "Period", func(st *state) *job { st.push(st.periodChooser()); return nil }},
		copyCommand(args...),
	}
	from, to := commandLines(cmdFrom, cmdTo)
	p.clickCopies(from, to, commandLine(args...))
	return p
}

func humanDur(sec float64) string {
	d := time.Duration(sec * float64(time.Second))
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%.1fd", d.Hours()/24)
	case d >= time.Hour:
		return fmt.Sprintf("%.1fh", d.Hours())
	case d >= time.Minute:
		return fmt.Sprintf("%.0fm", d.Minutes())
	}
	return fmt.Sprintf("%.0fs", d.Seconds())
}

// confirmRemove asks before a declaration is removed from the file.
func (s *state) confirmRemove(kind, name string) page {
	body := []line{answer("REMOVE", tui.Strong, strings.ToUpper(kind)+" "+safe(name)), nil,
		txt("   Removes it from the SRE file; the change is recorded in sre-audit.log."),
		nil, txt("   Press ", tui.Keyword, "1", " to remove it, Esc to keep it.")}
	return page{title: "Remove", about: name, body: body, buttons: []button{
		{"1", "Remove", func(st *state) *job {
			st.back()
			// Refused if it changed in the file since the screen read it.
			var was any
			if kind == sre.KindSLO {
				if d, ok := st.sre.decl.FindSLO(name); ok {
					was = d
				}
			} else if a, ok := st.sre.decl.FindSLA(name); ok {
				was = a
			}
			return st.applyEdit(sre.Edit{Remove: name, RemoveKind: kind, Was: sre.Fingerprint(was)}, true)
		}},
	}}
}

// applyEdit sends one change to the backend: on success the forms close
// and the screen reloads; on failure the form stays, with why.
func (s *state) applyEdit(e sre.Edit, closeDetail bool) *job {
	b, ok := s.sreBackend()
	if !ok {
		return nil
	}
	res, err := b.SREEdit(e)
	if err != nil {
		msg := formMessage(err.Error())
		if strings.Contains(msg, "after this edit started") {
			msg += "; r reads the file again"
		}
		s.fail(safeLong(msg))
		return nil
	}
	if res.Action == sre.EditUnchanged {
		s.say("nothing changed")
	} else {
		msg := fmt.Sprintf("%s %s %s; recorded in sre-audit.log", res.Kind, safe(res.Name), res.Action)
		if len(res.Changed) > 0 {
			msg += " (" + safe(strings.Join(res.Changed, ", ")) + ")"
		}
		s.flash, s.flashRole = msg, tui.OK
	}
	if closeDetail {
		// The page of what was removed has nothing left to show.
		s.stack = nil
	}
	s.sre.draft = nil
	s.sre.loaded = false
	s.sreTouched()
	return s.sreReload()
}

// openItem opens one resource's SRE page ([NAMESPACE/]KIND/NAME) and
// loads its report over the screen's period.
func (s *state) openItem(ref string) *job {
	if ns, kind, name := splitRef(ref); sre.CheckResource(ns, kind, name) != nil {
		s.fail("not a resource: " + safe(ref) + "; it is namespace/kind/name, such as shop/deployment/checkout")
		return nil
	}
	s.push(page{title: itemTitle, about: ref, live: func(st *state, _ string) page { return st.itemDetail(ref) }})
	return s.loadItem(ref, false)
}

func (s *state) loadItem(ref string, again bool) *job {
	key := itemKey(ref, itemPeriod(s.sre.period))
	if e, ok := s.sre.items[key]; ok && !again && (e.loading || e.rep != nil) {
		return nil
	}
	if s.sre.items == nil {
		s.sre.items = map[string]itemEntry{}
	}
	s.sre.items[key] = itemEntry{loading: true}
	s.sreTouched()
	return &job{kind: "sre", target: "item:" + ref}
}

// itemDetail is one resource: its SLOs over the period and its
// incidents, with ways to add an SLO for it.
func (s *state) itemDetail(ref string) page {
	p := page{title: itemTitle, about: ref}
	period := itemPeriod(s.sre.period)
	e := s.sre.items[itemKey(ref, period)]
	body := []line{answer("RESOURCE", tui.Strong, safe(ref)), txt("        ", tui.Meta, "SRE figures over "+periodLabel(period)+"; y changes the period"), nil}
	switch {
	case e.loading || (e.rep == nil && e.err == ""):
		body = append(body, txt("   ", tui.Meta, "loading..."))
	case e.err != "":
		body = append(body, txt(" ", tui.Critical, safeLong(e.err)))
	case e.rep != nil:
		rep := e.rep
		body = append(body, s.section("SLOS", rep.Period.Label), nil)
		if len(rep.SLOs) == 0 {
			body = append(body, txt("   ", tui.Meta, "no SLO is about it yet: n adds one (availability from kube-state-metrics, or its incidents)"))
		}
		var rows [][]line
		for _, st := range rep.SLOs {
			rows = append(rows, []line{txt(tui.Strong, safe(st.Name)), txt(stateRole(st.State), st.State), txt(pctText(st.AttainmentPercent, 3)), txt(tui.Meta, fmt.Sprintf("objective %g%%", st.Objective)), txt(tui.Meta, "budget used "+pctText(st.Budget.ConsumedPercent, 1)), txt(tui.Meta, fmt.Sprintf("coverage %.0f%%", st.Coverage.Percent))})
		}
		for _, l := range align(s.caps.G().Ellipsis, "  ", []col{{max: 36}, {max: 8}, {max: 9, right: true}, {max: 18}, {max: 18}, {}}, rows...) {
			body = append(body, append(txt("   "), l...))
		}
		for _, st := range rep.SLOs {
			if st.Error != "" {
				body = append(body, txt("   ", tui.Warning, safe(st.Name)+": "+safeLong(st.Error)))
			}
		}
		body = append(body, nil, s.section("INCIDENTS", "from --db"), nil)
		switch inc := rep.Incidents; {
		case inc == nil:
			body = append(body, txt("   ", tui.Meta, "start the console with --db to see this resource's incidents"))
		case inc.Episodes == 0 && len(rep.Warnings) > 0:
			// The console's cluster is the one it observes, never mistyped:
			// --db simply has no incident of it yet.
			body = append(body, txt("   ", tui.Meta, "none recorded: --db has no incident of this cluster yet"))
		case inc.Episodes == 0:
			body = append(body, txt("   ", tui.Meta, "none recorded in the period"))
		default:
			body = append(body, kv("episodes", txt(fmt.Sprintf("%d in %d %s", inc.Episodes, inc.Cases, map[bool]string{true: "case", false: "cases"}[inc.Cases == 1]))))
			body = append(body, kv("open", txt(humanDur(inc.OpenSeconds), tui.Meta, fmt.Sprintf("   %.2f%% of the period", inc.OpenPercent))))
			for _, m := range inc.Metrics {
				if m.MeanSeconds == nil || m.Metric == sre.MTTD || m.Metric == sre.MTBF {
					continue
				}
				body = append(body, kv(strings.ToLower(string(m.Metric)), txt(humanDur(*m.MeanSeconds), tui.Meta, fmt.Sprintf("   mean of %d; median %s", m.N, humanDur(*m.MedianSeconds)))))
			}
			for _, ep := range inc.Recent {
				body = append(body, kv("", txt(tui.Meta, ep.Started.In(s.zone()).Format("Jan 2 15:04")+"  ", stateRole(ep.Status), fmt.Sprintf("%-12s", ep.Status), tui.Meta, " "+fmt.Sprintf("%-8s", safe(ep.Severity))+" for "+humanDur(ep.OpenFor))))
			}
		}
	}
	file, db := s.sreFiles()
	args := []string{"k8g", "slo", "report", "--for", ref, "--period", period, "--sre-file", file}
	if db != "" {
		args = append(args, "--db", db)
		if c := s.sreCluster(); c != "" {
			args = append(args, "--cluster", c)
		}
	}
	body = append(body, nil)
	cmdFrom := len(body)
	body = append(body, s.shellCommand("this resource's SLOs and incidents over "+periodLabel(period), args...)...)
	cmdTo := len(body)
	p.body = body
	p.buttons = []button{
		{"n", "Add an SLO", func(st *state) *job { st.push(st.templateChooser(ref)); return nil }},
		{"y", "Period", func(st *state) *job { st.push(st.periodChooser()); return nil }},
		copyCommand(args...),
	}
	from, to := commandLines(cmdFrom, cmdTo)
	p.clickCopies(from, to, commandLine(args...))
	return p
}

// resourceChooser lists the snapshot's Pods and workloads; / filters,
// Enter opens one's SRE page.
func (s *state) resourceChooser() page {
	return page{title: "Resources", about: "choose a resource", live: func(st *state, filter string) page { return st.resourceList(filter) }}
}

// sreKinds are the kinds the chooser lists.
var sreKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "Pod": true, "Service": true, "Job": true, "CronJob": true}

func (s *state) resourceList(filter string) page {
	p := page{title: "Resources", about: "choose a resource", match: parseQuery(filter),
		head:  []line{answer("RESOURCE", tui.Meta, "choose a Pod or workload for its SRE figures"), s.keys([2]string{"/", "filter"}, [2]string{"Enter", "open"}, [2]string{":sre ns/kind/name", "any resource"}), nil},
		empty: "No Pods or workloads match in this snapshot."}
	if s.snap == nil {
		p.empty = "No snapshot yet; the list fills in when the collection finishes."
		return p
	}
	type res struct{ ns, kind, name string }
	var all []res
	for _, n := range s.snap.Report.Topology.Nodes {
		if r := n.Resource; sreKinds[r.Kind] && r.Namespace != "" {
			all = append(all, res{r.Namespace, r.Kind, r.Name})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.ns != b.ns {
			return a.ns < b.ns
		}
		if a.kind != b.kind {
			return kindRank(a.kind) < kindRank(b.kind)
		}
		return a.name < b.name
	})
	q := strings.ToLower(strings.TrimSpace(filter))
	shown := 0
	for _, r := range all {
		ref := sreRef(r.ns + "/" + r.kind + "/" + r.name)
		if q != "" && !strings.Contains(strings.ToLower(ref), q) {
			continue
		}
		if shown++; shown > 500 {
			p.items = append(p.items, item{l: txt("   ", tui.Meta, "more match: type more of the name")})
			break
		}
		p.items = append(p.items, item{l: txt("  ", tui.Kind, fmt.Sprintf("%-12s", r.kind), tui.Meta, safe(r.ns)+"/", tui.Strong, safe(r.name)), act: func(st *state) *job {
			st.back()
			return st.openItem(ref)
		}})
	}
	return p
}

// templateChooser offers the SLIs a resource's SLO can start from.
func (s *state) templateChooser(ref string) page {
	p := page{title: "New SLO", about: ref, head: []line{answer("NEW SLO", tui.Strong, safe(ref)), txt("        ", tui.Meta, "what to measure; the next screen shows every field before anything is saved"), nil}}
	ns, kind, name := splitRef(ref)
	prom := s.sre.decl.Prometheus != nil
	avail := "the share of desired replicas available, from kube-state-metrics"
	if strings.EqualFold(kind, "pod") {
		avail = "the share of samples the Pod was Ready, from kube-state-metrics"
	}
	if !prom {
		avail += " (needs prometheus.url in the SRE file)"
	}
	_, db := s.sreFiles()
	inc := "the share of time it had no open incident, from the cases of --db"
	if db == "" {
		inc += " (needs --db)"
	}
	add := func(label, about, sli string) {
		p.items = append(p.items, item{l: txt("  ", tui.Keyword, fmt.Sprintf("%-14s", label), tui.Meta, about), act: func(st *state) *job {
			t, err := sre.TemplateSLO(sre.Template{SLI: sli, Namespace: ns, Kind: kind, Resource: name, Objective: 99.5, Window: "30d", Cluster: st.sreCluster(), Now: time.Now()})
			if err != nil {
				st.fail(safe(err.Error()))
				return nil
			}
			st.back()
			st.openDraft(&sreDraft{kind: sre.KindSLO, slo: t, isNew: true})
			return nil
		}})
	}
	add("Availability", avail, sre.TemplateAvailability)
	add("Incidents", inc, sre.TemplateIncidents)
	return p
}

// splitRef reads NAMESPACE/KIND/NAME.
func splitRef(ref string) (ns, kind, name string) {
	parts := strings.SplitN(ref, "/", 3)
	if len(parts) == 3 {
		return parts[0], parts[1], parts[2]
	}
	return "", "", ref
}

// sreRef spells a target namespace/kind/name with the kind in lower case,
// as 'k8g slo report --for' takes it.
func sreRef(t string) string {
	ns, kind, name := splitRef(t)
	return ns + "/" + strings.ToLower(kind) + "/" + name
}

// indexed are a validation message's list positions.
var indexed = regexp.MustCompile(`(availability|maintenance)\[(\d+)\]`)

// formMessage names a declaration's list items as the form does
// (commitment 2, maintenance window 1) instead of by index.
func formMessage(msg string) string {
	return indexed.ReplaceAllStringFunc(msg, func(m string) string {
		sub := indexed.FindStringSubmatch(m)
		n, _ := strconv.Atoi(sub[2])
		if sub[1] == "availability" {
			return fmt.Sprintf("commitment %d", n+1)
		}
		return fmt.Sprintf("maintenance window %d", n+1)
	})
}

// count is n with the noun in the singular or plural.
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// sreCluster is the cluster the console observes, as its cases record
// it: a resource's incidents are that cluster's, never those of a
// resource of the same name in another cluster sharing --db.
func (s *state) sreCluster() string {
	if s.snap == nil {
		return ""
	}
	return s.snap.Report.Cluster
}

// burnText is an SLO's burn rate over the last hour, as 'k8g slo
// status' shows it: above 1 the budget goes faster than the window
// allows.
func burnText(st sre.SLOStatus) line {
	for _, b := range st.BurnRates {
		if b.Window != "1h" || b.BurnRate == nil {
			continue
		}
		role := tui.Plain
		if *b.BurnRate > 1 {
			role = tui.Warning
		}
		return txt(role, fmt.Sprintf("%.2fx", *b.BurnRate))
	}
	return txt(tui.Meta, "-")
}

// sreNamespaces are the namespaces the console observes, none when it
// observes them all.
func (s *state) sreNamespaces() []string {
	if s.snap == nil {
		return nil
	}
	ns := s.snap.Report.Namespace
	if ns == "" || ns == "*" {
		return nil
	}
	return strings.Split(ns, ",")
}

// stat is one figure of a strip: a label over its value.
type stat struct {
	label string
	value line
}

// strip lays stats out as two lines, labels over values, each in a column
// of the same width, so each figure keeps its place from one read to the
// next and a problem shows by its color. A column is never narrower than
// its label; stats that do not fit the screen go on to a second strip.
func (s *state) strip(stats []stat) []item {
	w := 2
	for _, st := range stats {
		w = max(w, ansi.StringWidth(st.label)+2, ansi.StringWidth(st.value.plain())+2)
	}
	per := len(stats)
	if s.width > 0 {
		w = max(w, min(20, (s.width-12)/max(len(stats), 1)))
		// The list puts 5 columns of row numbers before the strip's 3.
		per = max(1, (s.width-8)/w)
	}
	var out []item
	for len(stats) > 0 {
		row := stats[:min(per, len(stats))]
		stats = stats[len(row):]
		labels, values := txt("   "), txt("   ")
		for i, st := range row {
			pad := func(n int) string {
				if i == len(row)-1 {
					return ""
				}
				return strings.Repeat(" ", w-n)
			}
			labels = append(labels, txt(tui.Meta, st.label+pad(ansi.StringWidth(st.label)))...)
			values = append(values, st.value...)
			values = append(values, txt(pad(ansi.StringWidth(st.value.plain())))...)
		}
		out = append(out, item{l: labels}, item{l: values})
	}
	return out
}

// sreOverview is the screen's first part: how many SLOs and SLAs are in
// each state, in fixed places, and, with --db, the incidents of the
// period in the scope the console observes, as 'k8g cases metrics'
// computes them. Nothing is shown before the first read.
func (s *state) sreOverview() []item {
	ov := s.sre.ov
	if !s.sre.seen {
		return nil
	}
	mods := s.sre.mods
	sloMod := modSLOs
	if s.sre.period != "" {
		sloMod = modPeriod
	}
	// Each part counts once its module has read it; the others say they
	// still load.
	slosIn := mods[sloMod].have
	slasIn := mods[modSLAs].have
	var out []item
	of := func(n, total int, st string) stat {
		role := stateRole(st)
		if n == 0 {
			role = tui.Meta
		}
		return stat{value: txt(role, fmt.Sprintf("%d/%d", n, total))}
	}
	var stats []stat
	if ov != nil || s.sre.byPeriod != nil {
		n := map[string]int{}
		total := 0
		switch {
		case !slosIn:
		case s.sre.period == "" && ov != nil:
			for _, o := range ov.SLOs {
				n[o.State]++
			}
			total = len(ov.SLOs)
			for _, c := range []struct{ label, state string }{{"ok", sre.StateOK}, {"at-risk", sre.StateAtRisk}, {"exhausted", sre.StateExhausted}} {
				st := of(n[c.state], total, c.state)
				st.label = c.label
				stats = append(stats, st)
			}
			if other := total - n[sre.StateOK] - n[sre.StateAtRisk] - n[sre.StateExhausted]; other > 0 {
				stats = append(stats, stat{"no data", txt(tui.Meta, fmt.Sprintf("%d/%d", other, total))})
			}
		case s.sre.byPeriod != nil:
			for _, o := range s.sre.byPeriod.SLOs {
				n[o.State]++
			}
			total = len(s.sre.byPeriod.SLOs)
			for _, c := range []struct{ label, state string }{{"met", sre.PeriodMet}, {"below", sre.PeriodBelow}} {
				st := of(n[c.state], total, c.state)
				st.label = c.label
				stats = append(stats, st)
			}
			if other := total - n[sre.PeriodMet] - n[sre.PeriodBelow]; other > 0 {
				stats = append(stats, stat{"no data", txt(tui.Meta, fmt.Sprintf("%d/%d", other, total))})
			}
		}
		if slasIn && ov != nil && len(ov.SLAs) > 0 {
			b, r := 0, 0
			for _, a := range ov.SLAs {
				switch a.State {
				case sre.SLABreached:
					b++
				case sre.SLAAtRisk:
					r++
				}
			}
			st := of(b, len(ov.SLAs), sre.SLABreached)
			st.label = "SLA breached"
			stats = append(stats, st)
			if r > 0 {
				st := of(r, len(ov.SLAs), sre.SLAAtRisk)
				st.label = "SLA at-risk"
				stats = append(stats, st)
			}
		}
	}
	var waiting []string
	if mods[sloMod].loading && !slosIn {
		waiting = append(waiting, s.modCount(sloMod))
	}
	if mods[modSLAs].loading && !slasIn {
		waiting = append(waiting, s.modCount(modSLAs))
	}
	if len(stats) > 0 || len(waiting) > 0 {
		out = append(out, item{l: s.section("RELIABILITY", periodLabel(s.sre.period))}, item{})
		out = append(out, s.strip(stats)...)
		if len(waiting) > 0 {
			out = append(out, item{l: txt("   ", tui.Loading, "still loading: "+strings.Join(waiting, ", ")+"; the rest is shown")})
		}
		out = append(out, item{})
	}
	_, db := s.sreFiles()
	note := "mean times, " + incidentPeriod(s.sre.period)
	switch {
	case db == "":
		out = append(out, item{l: s.section("INCIDENTS", "")}, item{}, item{l: txt("   ", tui.Meta, "start the console with --db to add the incidents and their MTTD, MTTA, MTTR and MTBF")}, item{})
	case mods[modIncidents].loading && s.sre.inc == nil:
		out = append(out, item{l: s.section("INCIDENTS", note)}, item{}, s.modLine(modIncidents), item{})
	case s.sre.incErr != "":
		out = append(out, item{l: s.section("INCIDENTS", note)}, item{}, item{l: txt("   ", tui.Critical, safeLong(s.sre.incErr))}, item{})
	case s.sre.inc != nil:
		m := s.sre.inc
		out = append(out, item{l: s.section("INCIDENTS", note+", "+s.incidentScope())}, item{})
		dash := "-"
		if s.caps.Unicode {
			dash = "—"
		}
		count := txt(tui.Meta, "0")
		if m.Episodes > 0 {
			count = txt(tui.Strong, fmt.Sprint(m.Episodes))
		}
		stats := []stat{{"incidents", count}}
		for _, want := range []sre.Metric{sre.MTTD, sre.MTTA, sre.MTTR, sre.MTBF} {
			v := txt(tui.Meta, dash)
			for _, sm := range m.Metrics {
				// MT is mean time: the mean, as 'cases metrics' heads it.
				if sm.Metric == want && sm.MeanSeconds != nil {
					v = txt(tui.Plain, humanDur(*sm.MeanSeconds))
				}
			}
			stats = append(stats, stat{string(want), v})
		}
		out = append(out, s.strip(stats)...)
		if m.Truncated {
			out = append(out, item{l: txt("   ", tui.Warning, "only the most recently active cases were read")})
		}
		// The command of these figures, under them; a click or Enter on
		// it copies it.
		args := s.incidentCommand(db, m)
		out = append(out, item{})
		for i, l := range s.shellCommand("these incident figures, with each case's times", args...) {
			it := item{l: append(txt("  "), l...)}
			if i > 0 {
				// A click on any of its lines copies the whole command.
				it.copy = commandLine(args...)
			}
			out = append(out, it)
		}
		out = append(out, item{})
	}
	return out
}

// incidentPeriod names the period the incidents cover.
func incidentPeriod(period string) string {
	if period == "" {
		return "last 30 days"
	}
	return periodLabel(period)
}

// incidentScope names where the incidents were read.
func (s *state) incidentScope() string {
	ns := s.sreNamespaces()
	where := "every namespace"
	switch len(ns) {
	case 0:
	case 1:
		where = "namespace " + safe(ns[0])
	default:
		where = fmt.Sprintf("%d namespaces", len(ns))
	}
	if s.sreCluster() == "" {
		return where
	}
	return where + " of this cluster"
}

// incidentArgs is the command of the overview's incidents, when shown.
func (s *state) incidentArgs() ([]string, bool) {
	_, db := s.sreFiles()
	if db == "" || s.sre.inc == nil || s.sre.incErr != "" {
		return nil, false
	}
	return s.incidentCommand(db, s.sre.inc), true
}

// rollingRE is a period that ends now: Nh or Nd.
var rollingRE = regexp.MustCompile(`^[0-9]+[hd]$`)

// incidentCommand is 'k8g cases metrics' over the same episodes and the
// same namespaces.
func (s *state) incidentCommand(db string, m *sre.Metrics) []string {
	args := []string{"k8g", "cases", "metrics", "--db", db}
	// A rolling period reads the same from now on: --since 30d.
	if p := cmp.Or(s.sre.period, "30d"); rollingRE.MatchString(p) {
		args = append(args, "--since", p)
	} else {
		if m.Since != nil {
			args = append(args, "--since", m.Since.UTC().Format(time.RFC3339))
		}
		if m.Until != nil {
			args = append(args, "--until", m.Until.UTC().Format(time.RFC3339))
		}
	}
	if c := s.sreCluster(); c != "" {
		args = append(args, "--cluster", c)
	}
	if ns := s.sreNamespaces(); len(ns) > 0 {
		args = append(args, "--namespace", strings.Join(ns, ","))
	}
	return args
}

// shellCommand shows args as a command to type in a terminal, under an
// IN A TERMINAL heading that says what it gives (note): a $ prompt, each
// argument quoted for a POSIX shell when it needs it, lines broken only
// between arguments with a trailing backslash, so a path or a cluster
// digest is never cut and the lines paste as one command.
func (s *state) shellCommand(note string, args ...string) []line {
	head := s.section("IN A TERMINAL", note)
	width := s.width - 14
	if s.width <= 0 {
		width = 100
	}
	if width < 40 {
		width = 40
	}
	// An argument is shown whole or the command is not shown: a path cut
	// short or stripped of a character would run something else.
	for _, a := range args {
		if utf8.RuneCountInString(a) > 1024 || strings.IndexFunc(a, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) >= 0 {
			return []line{head, txt("   ", tui.Meta, "not shown: a path or value holds control characters or is too long")}
		}
	}
	var words []string
	for i := 0; i < len(args); i++ {
		w := shellWord(args[i])
		// A flag and its value stay together when they fit.
		if strings.HasPrefix(args[i], "--") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			if v := shellWord(args[i+1]); len(w)+1+len(v) <= width-4 {
				w += " " + v
				i++
			}
		}
		words = append(words, w)
	}
	var lines []string
	cur := ""
	for _, w := range words {
		if cur != "" && len(cur)+1+len(w)+2 > width {
			lines = append(lines, cur+" \\")
			cur = "  " + w
			continue
		}
		if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	lines = append(lines, cur)
	out := []line{head, txt("   ", tui.Meta, "$ ", tui.Command, lines[0])}
	for _, l := range lines[1:] {
		out = append(out, txt("     ", tui.Command, l))
	}
	return out
}
