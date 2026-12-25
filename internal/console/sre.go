package console

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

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
	// SREStatus evaluates every SLO over its window and every SLA over
	// slaPeriod (current, previous, YYYY-MM).
	SREStatus(ctx context.Context, slaPeriod string) (SREOverview, error)
	// SREReport measures SLOs over period: those named, all of them, or
	// one resource's ([NAMESPACE/]KIND/NAME) with its incidents.
	// cluster limits a resource's incidents to one cluster's cases.
	SREReport(ctx context.Context, names []string, forRef, cluster, period string) (sre.ItemReport, error)
	SREEdit(e sre.Edit) (sre.EditResult, error)
	SREPreview(e sre.Edit) ([]byte, sre.EditResult, error)
}

// sreState is the SRE screen's data and its open form.
type sreState struct {
	decl    sre.Declarations
	declErr string
	ov      *SREOverview
	// byPeriod is every SLO over period, when a period is chosen.
	byPeriod  *sre.ItemReport
	periodErr string
	err       string
	loaded    bool
	loading   bool
	at        time.Time
	// period is "" (each SLO's own window) or a report period.
	period string
	// items are resource reports by itemKey.
	items map[string]itemEntry
	// draft is the open SLO or SLA form; field is the one the input line
	// edits.
	draft *sreDraft
	field *formField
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
	if s.sre.loading {
		s.warn("the SRE figures are still loading")
		return nil
	}
	s.sre.err = ""
	s.sre.items = nil
	return &job{kind: "sre", target: "overview"}
}

// sreMsg is a finished SRE load.
type sreMsg struct {
	id        int
	target    string
	decl      sre.Declarations
	declErr   error
	ov        *SREOverview
	ovErr     error
	byPeriod  *sre.ItemReport
	periodErr error
	item      *sre.ItemReport
	itemErr   error
	period    string
}

// runSRE does an SRE load: "overview", or "item:<ref>" (a resource's
// report over the period).
func runSRE(ctx context.Context, b SREBackend, target, cluster, period string) sreMsg {
	msg := sreMsg{target: target, period: period}
	if ref, ok := strings.CutPrefix(target, "item:"); ok {
		rep, err := b.SREReport(ctx, nil, ref, cluster, itemPeriod(period))
		msg.item, msg.itemErr = &rep, err
		return msg
	}
	msg.decl, msg.declErr = b.SREDeclarations()
	if msg.declErr != nil {
		return msg
	}
	ov, err := b.SREStatus(ctx, slaPeriodOf(period))
	msg.ov, msg.ovErr = &ov, err
	if period != "" && len(msg.decl.SLOs) > 0 {
		rep, err := b.SREReport(ctx, nil, "", "", period)
		msg.byPeriod, msg.periodErr = &rep, err
	}
	return msg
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
func (s *state) sreDone(msg sreMsg, now time.Time) {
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
		return
	}
	s.sre.loading, s.sre.loaded, s.sre.at = false, true, now
	if msg.declErr != nil {
		s.sre.declErr = msg.declErr.Error()
		s.sre.ov, s.sre.byPeriod = nil, nil
		return
	}
	s.sre.decl, s.sre.declErr = msg.decl, ""
	s.sre.ov, s.sre.err = msg.ov, ""
	if msg.ovErr != nil {
		s.sre.err = msg.ovErr.Error()
	}
	s.sre.byPeriod, s.sre.periodErr = msg.byPeriod, ""
	if msg.periodErr != nil {
		s.sre.periodErr = msg.periodErr.Error()
	}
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
	head := []line{answer("SRE", tui.Meta, safe(src))}
	facts := []string{count(len(s.sre.decl.SLOs), "SLO", "SLOs"), count(len(s.sre.decl.SLAs), "SLA", "SLAs"), "period: " + periodLabel(s.sre.period)}
	if db == "" {
		facts = append(facts, "no --db")
	}
	switch {
	case s.sre.loading:
		facts = append(facts, "loading...")
	case s.sre.loaded:
		facts = append(facts, "updated "+s.sre.at.Local().Format("15:04:05"))
	}
	head = append(head, txt(" ", tui.Meta, strings.Join(facts, "   ")))
	if l := s.sreAttention(); l != nil {
		head = append(head, l)
	}
	head = append(head, s.keys([2]string{"Enter", "open"}, [2]string{"p", "period"}, [2]string{"n", "new SLO"}, [2]string{"l", "new SLA"}, [2]string{"v", "a resource"}, [2]string{"r", "read again"}), nil)
	if file == "" {
		head = append(head, note("start the console with --sre-file PATH to declare SLOs and SLAs here (a new file is created on the first save)"), nil)
	} else {
		head = append(head, note("changes are written to this file on this machine and logged in sre-audit.log; the cluster is only read"), nil)
	}
	if s.sre.declErr != "" {
		head = append(head, txt(" ", tui.Critical, safeLong(s.sre.declErr)), txt(" ", tui.Meta, "fix the file in an editor ('k8g slo validate' says what is wrong), then press r"), nil)
	}
	p.head = head
	p.buttons = []button{
		{"p", "Period", func(st *state) *job { st.push(st.periodChooser()); return nil }},
		{"n", "New SLO", func(st *state) *job { return st.newSLO() }},
		{"l", "New SLA", func(st *state) *job { return st.newSLA() }},
		{"v", "Resource", func(st *state) *job { st.push(st.resourceChooser()); return nil }},
	}
	ell := s.caps.G().Ellipsis
	// SLOs.
	note := "over each one's window"
	if s.sre.period != "" {
		note = "over " + periodLabel(s.sre.period) + "; Enter shows the window, burn rates and alerts"
	}
	p.items = append(p.items, item{l: s.section("SLOS", note)})
	if len(s.sre.decl.SLOs) == 0 {
		p.items = append(p.items, item{l: txt("   ", tui.Meta, "none yet: n writes one, w starts from a Pod or workload")})
	}
	var rows [][]line
	for _, d := range s.sre.decl.SLOs {
		rows = append(rows, s.sloRow(d))
	}
	if len(rows) > 0 {
		rows = append([][]line{{txt(tui.Meta, "NAME"), txt(tui.Meta, "STATE"), txt(tui.Meta, "ATTAINED"), txt(tui.Meta, map[bool]string{true: "BUDGET USED", false: "BUDGET LEFT"}[s.sre.period != ""]), txt(tui.Meta, map[bool]string{true: "COVERAGE", false: "WINDOW"}[s.sre.period != ""]), txt(tui.Meta, "ABOUT")}}, rows...)
	}
	for i, l := range align(ell, "  ", []col{{max: 36}, {max: 10}, {max: 9, right: true}, {max: 11, right: true}, {max: 14}, {}}, rows...) {
		if i == 0 {
			p.items = append(p.items, item{l: append(txt("   "), l...)})
			continue
		}
		d := s.sre.decl.SLOs[i-1]
		p.items = append(p.items, item{l: append(txt("   "), l...), id: "slo/" + d.Name, act: func(st *state) *job { st.push(st.sloPage(d.Name)); return nil }})
	}
	// SLAs.
	p.items = append(p.items, item{}, item{l: s.section("SLAS", "over "+map[bool]string{true: "the period of " + periodLabel(s.sre.period), false: "their current period"}[slaPeriodOf(s.sre.period) != "current"])})
	if len(s.sre.decl.SLAs) == 0 {
		p.items = append(p.items, item{l: txt("   ", tui.Meta, "none yet: l builds one over your SLOs")})
	}
	rows = nil
	for _, a := range s.sre.decl.SLAs {
		rows = append(rows, s.slaRow(a))
	}
	if len(rows) > 0 {
		rows = append([][]line{{txt(tui.Meta, "NAME"), txt(tui.Meta, "STATE"), txt(tui.Meta, "PERIOD"), txt(tui.Meta, "WITH"), txt(tui.Meta, "COMMITMENTS")}}, rows...)
	}
	for i, l := range align(ell, "  ", []col{{max: 36}, {max: 15}, {max: 16}, {max: 20}, {}}, rows...) {
		if i == 0 {
			p.items = append(p.items, item{l: append(txt("   "), l...)})
			continue
		}
		a := s.sre.decl.SLAs[i-1]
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
	about := d.Service
	if d.Subject != nil {
		about = d.Subject.String()
	}
	if about == "" {
		about = d.SLI.Kind()
	}
	pending := []line{txt(tui.Strong, safe(d.Name)), txt(tui.Meta, "..."), txt(""), txt(""), txt(tui.Meta, d.Window), txt(tui.Meta, safe(about))}
	if s.sre.period != "" {
		if s.sre.byPeriod == nil {
			return pending
		}
		for _, st := range s.sre.byPeriod.SLOs {
			if st.Name == d.Name {
				return []line{txt(tui.Strong, safe(d.Name)), txt(stateRole(st.State), st.State), txt(pctText(st.AttainmentPercent, 3)), txt(pctText(st.Budget.ConsumedPercent, 1)), txt(tui.Meta, fmt.Sprintf("%.0f%%", st.Coverage.Percent)), txt(tui.Meta, safe(about))}
			}
		}
		return pending
	}
	if s.sre.ov == nil {
		return pending
	}
	for _, st := range s.sre.ov.SLOs {
		if st.Name == d.Name {
			return []line{txt(tui.Strong, safe(d.Name)), txt(stateRole(st.State), st.State), txt(pctText(st.AttainmentPercent, 3)), txt(pctText(st.Budget.RemainingPercent, 1)), txt(tui.Meta, d.Window), txt(tui.Meta, safe(about))}
		}
	}
	return pending
}

func (s *state) slaRow(a sre.SLA) []line {
	var parts []string
	if n := len(a.Availability); n > 0 {
		parts = append(parts, fmt.Sprintf("%d availability", n))
	}
	if a.Response != nil {
		parts = append(parts, "response times")
	}
	if n := len(a.Maintenance); n > 0 {
		parts = append(parts, fmt.Sprintf("%d maintenance", n))
	}
	row := []line{txt(tui.Strong, safe(a.Name)), txt(tui.Meta, "..."), txt(tui.Meta, a.Period), txt(tui.Meta, safe(a.Party)), txt(tui.Meta, strings.Join(parts, ", "))}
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
	s.sre.byPeriod = nil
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
			span = st.WindowStart.Local().Format("Jan 2 15:04") + " to " + st.WindowEnd.Local().Format("Jan 2 15:04")
		}
		body = append(body, s.section("WINDOW", span))
		body = append(body, kv("state", txt(stateRole(st.State), st.State)))
		if st.Error != "" {
			body = append(body, kv("error", txt(tui.Critical, safeLong(st.Error))))
		}
		if e := s.sre.ov; e != nil && e.Errors["slo/"+name] != "" {
			body = append(body, kv("error", txt(tui.Critical, safeLong(e.Errors["slo/"+name]))))
		}
		body = append(body, kv("attained", txt(pctText(st.AttainmentPercent, 3), tui.Meta, fmt.Sprintf("   objective %g%%", d.Objective))))
		body = append(body, kv("budget", txt(pctText(st.Budget.RemainingPercent, 1)+" left", tui.Meta, "   used "+pctText(st.Budget.ConsumedPercent, 1))))
		body = append(body, kv("coverage", txt(fmt.Sprintf("%.1f%%", st.Coverage.Percent), tui.Meta, fmt.Sprintf("   %d gaps", st.Coverage.GapCount))))
		if st.Forecast.Reason != "" || st.Forecast.ExhaustsAt != nil {
			f := st.Forecast.State
			if st.Forecast.ExhaustsAt != nil {
				f += ": runs out " + st.Forecast.ExhaustsAt.Local().Format("Jan 2 15:04")
			}
			body = append(body, kv("forecast", txt(f, tui.Meta, "   "+safe(st.Forecast.Reason))))
		}
		var burns []string
		for _, br := range st.BurnRates {
			if br.BurnRate != nil {
				burns = append(burns, fmt.Sprintf("%s %.2f", br.Window, *br.BurnRate))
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
			body = append(body, nil, s.section(strings.ToUpper(periodLabel(s.sre.period)), s.sre.byPeriod.Period.Label))
			body = append(body, kv("state", txt(stateRole(st.State), st.State)))
			body = append(body, kv("attained", txt(pctText(st.AttainmentPercent, 3), tui.Meta, "   budget used "+pctText(st.Budget.ConsumedPercent, 1)+fmt.Sprintf(", coverage %.1f%%", st.Coverage.Percent))))
			if st.Error != "" {
				body = append(body, kv("error", txt(tui.Critical, safeLong(st.Error))))
			}
		}
	}
	body = append(body, nil, s.section("SLI", ""))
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
	file, _ := s.sreFiles()
	body = append(body, nil, txt(" ", tui.Meta, "same from a shell: ", tui.Keyword, "k8g slo status "+safe(name)+" --sre-file "+safe(file)))
	p.body = body
	p.buttons = []button{
		{"w", "Edit", func(st *state) *job { return st.editSLO(name) }},
		{"d", "Remove", func(st *state) *job { st.push(st.confirmRemove(sre.KindSLO, name)); return nil }},
	}
	if d.Subject != nil {
		ref := d.Subject.String()
		p.buttons = append(p.buttons, button{"v", "Resource", func(st *state) *job { return st.openItem(ref) }})
	}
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
		body = append(body, s.section(strings.ToUpper(safe(st.Period.Label)), final), kv("state", txt(stateRole(st.State), st.State)))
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
				body = append(body, kv("", txt(stateRole(c.Outcome), fmt.Sprintf("%-9s", c.Outcome), tui.Meta, " "+c.DetectedAt.Local().Format("Jan 2 15:04")+"  "+safe(strings.Trim(c.Namespace+"/"+c.Resource, "/"))+"  "+safe(c.SLASeverity))))
			}
		}
	} else if s.sre.loading {
		body = append(body, txt("   ", tui.Meta, "loading..."))
	}
	file, db := s.sreFiles()
	cmd := "k8g sla status " + safe(name) + " --sre-file " + safe(file)
	if db != "" {
		cmd += " --db " + safe(db)
	}
	body = append(body, nil, txt(" ", tui.Meta, "same from a shell: ", tui.Keyword, cmd))
	p.body = body
	p.buttons = []button{
		{"w", "Edit", func(st *state) *job { return st.editSLA(name) }},
		{"d", "Remove", func(st *state) *job { st.push(st.confirmRemove(sre.KindSLA, name)); return nil }},
		{"p", "Period", func(st *state) *job { st.push(st.periodChooser()); return nil }},
	}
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
	body := []line{answer("RESOURCE", tui.Strong, safe(ref)), txt("        ", tui.Meta, "SRE figures over "+periodLabel(period)+"; p changes the period"), nil}
	switch {
	case e.loading || (e.rep == nil && e.err == ""):
		body = append(body, txt("   ", tui.Meta, "loading..."))
	case e.err != "":
		body = append(body, txt(" ", tui.Critical, safeLong(e.err)))
	case e.rep != nil:
		rep := e.rep
		body = append(body, s.section("SLOS", rep.Period.Label))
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
		body = append(body, nil, s.section("INCIDENTS", "from --db"))
		switch inc := rep.Incidents; {
		case inc == nil:
			body = append(body, txt("   ", tui.Meta, "start the console with --db to see this resource's incidents"))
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
				body = append(body, kv("", txt(tui.Meta, ep.Started.Local().Format("Jan 2 15:04")+"  ", stateRole(ep.Status), fmt.Sprintf("%-12s", ep.Status), tui.Meta, " "+fmt.Sprintf("%-8s", safe(ep.Severity))+" for "+humanDur(ep.OpenFor))))
			}
		}
	}
	file, db := s.sreFiles()
	cmd := "k8g slo report --for " + safe(ref) + " --period " + period + " --sre-file " + safe(file)
	if db != "" {
		cmd += " --db " + safe(db)
		if c := s.sreCluster(); c != "" {
			cmd += " --cluster " + safe(c)
		}
	}
	body = append(body, nil, txt(" ", tui.Meta, "same from a shell: ", tui.Keyword, cmd))
	p.body = body
	p.buttons = []button{
		{"n", "Add an SLO", func(st *state) *job { st.push(st.templateChooser(ref)); return nil }},
		{"p", "Period", func(st *state) *job { st.push(st.periodChooser()); return nil }},
	}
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

// sreAttention is one line counting what needs attention on the screen:
// broken contracts first, then spent budgets and what is at risk; nil
// when nothing does. Each count names a state the rows below show.
func (s *state) sreAttention() line {
	var breached, slaRisk, exhausted, sloRisk, below int
	if ov := s.sre.ov; ov != nil {
		for _, a := range ov.SLAs {
			switch a.State {
			case sre.SLABreached:
				breached++
			case sre.SLAAtRisk:
				slaRisk++
			}
		}
		if s.sre.period == "" {
			for _, o := range ov.SLOs {
				switch o.State {
				case sre.StateExhausted:
					exhausted++
				case sre.StateAtRisk:
					sloRisk++
				}
			}
		}
	}
	if r := s.sre.byPeriod; r != nil && s.sre.period != "" {
		for _, o := range r.SLOs {
			if o.State == sre.PeriodBelow {
				below++
			}
		}
	}
	var out line
	add := func(n int, role tui.Role, what string) {
		if n == 0 {
			return
		}
		if out == nil {
			out = txt(" ")
		} else {
			out = append(out, txt(tui.Meta, "  ·  ")...)
		}
		out = append(out, txt(role, fmt.Sprintf("%d %s", n, what))...)
	}
	add(breached, tui.Critical, "SLA breached")
	add(exhausted, tui.Critical, "SLO budget exhausted")
	add(below, tui.Critical, "SLO below objective")
	add(slaRisk, tui.Warning, "SLA at risk")
	add(sloRisk, tui.Warning, "SLO at risk")
	return out
}
