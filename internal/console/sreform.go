package console

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// formTitle is the title of an SLO or SLA form, so Esc can ask before
// unsaved changes are dropped.
const formTitle = "Form"

// sreDraft is an SLO or SLA being written: nothing reaches the file
// until Save, which checks it with the whole file first.
type sreDraft struct {
	kind string
	slo  sre.SLO
	sla  sre.SLA
	// orig is the declaration's name in the file, "" for a new one.
	orig  string
	isNew bool
	// base is the declaration as the form opened, to tell a change; was
	// is the file's (sre.Edit.Was), so a save over a change made
	// elsewhere meanwhile is refused.
	base   string
	was    []byte
	dirty  bool
	warned bool
}

// current is the declaration the form holds, as JSON.
func (d *sreDraft) current() string {
	if d.kind == sre.KindSLO {
		return string(mustJSON(d.slo))
	}
	return string(mustJSON(d.sla))
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

// formField is one row of a form: a value chosen from options, typed on
// the input line, or a sub-form.
type formField struct {
	label, help string
	value       string
	options     []string
	// custom adds "type another value" to the options; multi chooses
	// several (comma-joined).
	custom, multi bool
	get           func() string
	set           func(st *state, v string) error
	open          func(st *state) *job
	// after runs once a typed value is set, instead of marking the draft
	// changed (the period, which is no draft's).
	after func(st *state) *job
}

// prompt names the field on the input line.
func (f formField) prompt() string {
	if f.label != "" {
		return f.label
	}
	return strings.TrimLeft(f.value, "+- ")
}

// clone copies a declaration through its JSON form, so a draft never
// shares slices or maps with the declarations on screen.
func clone[T any](v T) T {
	var out T
	raw, _ := json.Marshal(v)
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *state) newSLO() *job {
	if !s.sreWritable() {
		return nil
	}
	s.openDraft(&sreDraft{kind: sre.KindSLO, isNew: true, slo: sre.SLO{Objective: 99.5, Window: "30d", SLI: sre.SLI{Ratio: &sre.RatioSLI{Step: "5m"}}}})
	return nil
}

func (s *state) newSLA() *job {
	if !s.sreWritable() {
		return nil
	}
	if len(s.sre.decl.SLOs) == 0 {
		s.warn("an SLA is measured over SLOs or response times; declare an SLO first (n), or add response times in the form")
	}
	s.openDraft(&sreDraft{kind: sre.KindSLA, isNew: true, sla: sre.SLA{Period: sre.PeriodMonth, Timezone: "UTC"}})
	return nil
}

func (s *state) editSLO(name string) *job {
	d, ok := s.sre.decl.FindSLO(name)
	if !ok || !s.sreWritable() {
		return nil
	}
	s.openDraft(&sreDraft{kind: sre.KindSLO, slo: clone(d), orig: name, was: sre.Fingerprint(d)})
	return nil
}

func (s *state) editSLA(name string) *job {
	a, ok := s.sre.decl.FindSLA(name)
	if !ok || !s.sreWritable() {
		return nil
	}
	s.openDraft(&sreDraft{kind: sre.KindSLA, sla: clone(a), orig: name, was: sre.Fingerprint(a)})
	return nil
}

// sreWritable says the console has a --sre-file to write.
func (s *state) sreWritable() bool {
	file, _ := s.sreFiles()
	if file == "" {
		s.warn("start the console with --sre-file PATH to declare SLOs and SLAs (a new file is created on the first save)")
		return false
	}
	if s.sre.declErr != "" {
		s.warn("the SRE file does not read; fix it in an editor first ('k8g slo validate' says what is wrong)")
		return false
	}
	return true
}

func (s *state) openDraft(d *sreDraft) {
	d.base = d.current()
	if d.was == nil {
		d.was = sre.Fingerprint(nil)
	}
	// A new declaration from a template is a change already.
	d.dirty = d.isNew
	s.sre.draft = d
	s.push(page{title: formTitle, about: d.kind, live: func(st *state, _ string) page { return st.formPage() }})
}

// formPage is the open form: its fields, then Save and Preview.
func (s *state) formPage() page {
	d := s.sre.draft
	p := page{title: formTitle}
	if d == nil {
		p.body = []line{note("the form was closed")}
		return p
	}
	name, what := d.slo.Name, "SLO"
	if d.kind == sre.KindSLA {
		name, what = d.sla.Name, "SLA"
	}
	verb := "EDIT " + what
	if d.isNew {
		verb = "NEW " + what
	}
	p.about = strings.ToLower(verb)
	status := txt(tui.Meta, "no changes yet")
	if d.dirty {
		status = txt(tui.Warning, "unsaved changes")
	}
	head := []line{append(answer(verb, tui.Strong, safe(dashIf(name))), append(txt("   "), status...)...),
		s.keys([2]string{"Enter", "change the field"}, [2]string{"w", "save (write)"}, [2]string{"v", "preview"}, [2]string{"Esc", "close"}), nil}
	p.head = head
	var sections []formSection
	if d.kind == sre.KindSLO {
		sections = s.sloSections(d)
	} else {
		sections = s.slaSections(d)
	}
	ell := s.caps.G().Ellipsis
	for si, sec := range sections {
		if si > 0 {
			p.items = append(p.items, item{})
		}
		p.items = append(p.items, item{l: s.section(sec.title, sec.note)})
		var rows [][]line
		for _, f := range sec.fields {
			v := txt(safe(f.value))
			if f.value == "" {
				v = txt(tui.Meta, "-")
			}
			if f.open != nil && f.label == "" {
				v = txt(tui.Keyword, safe(f.value))
			}
			rows = append(rows, []line{txt(tui.Strong, f.label), v, txt(tui.Meta, f.help)})
		}
		for i, l := range align(ell, "  ", []col{{max: 22}, {max: 64}, {}}, rows...) {
			f := sec.fields[i]
			p.items = append(p.items, item{l: append(txt("   "), l...), act: func(st *state) *job { return st.editField(f) }})
		}
	}
	run := "▸"
	if !s.caps.Unicode {
		run = ">"
	}
	p.items = append(p.items, item{}, item{l: s.section("SAVE", "nothing is written before this, and only to the file on this machine")},
		item{l: txt("   ", tui.Keyword, run+" Save", tui.Meta, "   checks it with the whole file, then writes it and sre-audit.log"), act: func(st *state) *job { return st.saveDraft() }},
		item{l: txt("   ", tui.Keyword, run+" Preview", tui.Meta, "   the declaration as it would be written, and what changes"), act: func(st *state) *job { st.previewDraft(); return nil }})
	p.buttons = []button{
		{"w", "Save", func(st *state) *job { return st.saveDraft() }},
		{"v", "Preview", func(st *state) *job { st.previewDraft(); return nil }},
	}
	return p
}

type formSection struct {
	title, note string
	fields      []formField
}

func dashIf(s string) string {
	if s == "" {
		return "(unnamed)"
	}
	return s
}

// touched notes a change to the draft: it is dirty while it differs
// from what the form opened with.
func (s *state) touched() {
	if d := s.sre.draft; d != nil {
		d.dirty = d.isNew || d.current() != d.base
		d.warned = false
	}
	s.sreTouched()
}

// text is a field typed on the input line; an empty value clears it.
func (s *state) text(label, help string, p *string) formField {
	return formField{label: label, help: help, value: *p, get: func() string { return *p }, set: func(st *state, v string) error { *p = v; return nil }}
}

// choice is a field set from options; custom also takes a typed value.
func (s *state) choice(label, help string, p *string, custom bool, options ...string) formField {
	f := s.text(label, help, p)
	f.options, f.custom = options, custom
	return f
}

func (s *state) sloSections(d *sreDraft) []formSection {
	o := &d.slo
	obj := strconv.FormatFloat(o.Objective, 'f', -1, 64)
	objective := formField{label: "objective %", help: "50 to 99.999", value: obj, options: []string{"99", "99.5", "99.9", "99.95", "99.99"}, custom: true,
		get: func() string { return strconv.FormatFloat(o.Objective, 'f', -1, 64) },
		set: func(st *state, v string) error {
			f, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), "%"), 64)
			if err != nil {
				return fmt.Errorf("the objective is a percent, such as 99.5")
			}
			o.Objective = f
			return nil
		}}
	subject := ""
	if o.Subject != nil {
		subject = o.Subject.String()
	}
	main := formSection{title: "SLO", note: "what is promised", fields: []formField{
		s.text("name", "lowercase letters, digits and -", &o.Name),
		objective,
		s.choice("window", "rolling Nd or calendar-month", &o.Window, true, "7d", "28d", "30d", sre.WindowCalendarMonth),
		s.text("service", "optional", &o.Service),
		s.text("description", "optional, one line", &o.Description),
		{label: "resource", help: "namespace/Kind/name it is about (optional)", value: subject, get: func() string { return subject },
			set: func(st *state, v string) error {
				if v == "" {
					o.Subject = nil
					return nil
				}
				ns, kind, name := splitRef(v)
				if ns == "" {
					return fmt.Errorf("the resource is namespace/Kind/name")
				}
				o.Subject = &sre.Subject{Namespace: ns, Resource: sre.CanonicalKind(kind) + "/" + name}
				return nil
			}},
	}}
	kind := o.SLI.Kind()
	indicator := formField{label: "measures", help: "ratio of events, latency per step, or incidents", value: kind, options: []string{sre.SLIRatio, sre.SLILatency, sre.SLIIncidents},
		get: func() string { return kind },
		set: func(st *state, v string) error {
			if v == o.SLI.Kind() {
				return nil
			}
			switch v {
			case sre.SLIRatio:
				o.SLI = sre.SLI{Ratio: &sre.RatioSLI{Step: "5m"}}
			case sre.SLILatency:
				o.SLI = sre.SLI{Latency: &sre.LatencySLI{Step: "5m"}}
			case sre.SLIIncidents:
				// Of the observed cluster, as a resource's template: one --db
				// may record several.
				o.SLI = sre.SLI{Incidents: &sre.IncidentSLI{Cluster: st.sreCluster(), WatchedSince: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)}}
				if o.Subject != nil {
					o.SLI.Incidents.Namespace = o.Subject.Namespace
					o.SLI.Incidents.Resource = o.Subject.Resource
				}
			default:
				return fmt.Errorf("choose ratio, latency or incidents")
			}
			return nil
		}}
	sli := formSection{title: "INDICATOR", note: "PromQL uses $window as the range; it becomes the step", fields: []formField{indicator}}
	steps := []string{"1m", "5m", "10m", "15m", "30m", "1h"}
	switch {
	case o.SLI.Ratio != nil:
		r := o.SLI.Ratio
		counts := "good"
		q := &r.Good
		if r.Bad != "" {
			counts, q = "bad", &r.Bad
		}
		sli.fields = append(sli.fields,
			formField{label: "counts", help: "the first query counts good or bad events", value: counts, options: []string{"good", "bad"}, get: func() string { return counts },
				set: func(st *state, v string) error {
					switch {
					case v == "bad" && r.Bad == "":
						r.Bad, r.Good = r.Good, ""
					case v == "good" && r.Good == "":
						r.Good, r.Bad = r.Bad, ""
					}
					return nil
				}},
			s.text(counts+" events", "per step, such as sum(increase(x[$window]))", q),
			s.text("total events", "per step", &r.Total),
			s.choice("step", "", &r.Step, false, steps...))
	case o.SLI.Latency != nil:
		l := o.SLI.Latency
		sli.fields = append(sli.fields,
			s.text("latency query", "seconds per step, such as a histogram_quantile", &l.Query),
			s.choice("threshold", "a step is good at or under it", &l.Threshold, true, "100ms", "300ms", "500ms", "1s", "2s"),
			s.choice("step", "", &l.Step, false, steps...))
	case o.SLI.Incidents != nil:
		i := o.SLI.Incidents
		sli.fields = append(sli.fields,
			formField{label: "cluster", help: "empty: every cluster in --db", value: i.Cluster, options: []string{"this cluster", "every cluster"}, custom: true,
				get: func() string { return i.Cluster },
				set: func(st *state, v string) error {
					switch v = strings.TrimSpace(v); v {
					case "this cluster":
						v = st.sreCluster()
					case "every cluster":
						v = ""
					}
					i.Cluster = v
					return nil
				}},
			s.text("namespace", "of the incidents counted", &i.Namespace),
			s.text("resource", "Kind/name of their root resource (optional)", &i.Resource),
			s.choice("min severity", "empty counts every incident", &i.MinSeverity, false, "", "info", "warning", "critical"),
			s.choice("counts from", "detection or earliest evidence", &i.Start, false, "", "detected", "onset"),
			formField{label: "watched since", help: "RFC 3339; earlier time is unknown, never good", value: i.WatchedSince, options: []string{"now"}, custom: true,
				get: func() string { return i.WatchedSince },
				set: func(st *state, v string) error {
					if v == "now" {
						v = time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
					}
					i.WatchedSince = v
					return nil
				}})
	}
	return []formSection{main, sli}
}

func (s *state) slaSections(d *sreDraft) []formSection {
	a := &d.sla
	failOn := strings.Join(a.FailOn, ",")
	main := formSection{title: "SLA", note: "who it is with and how it is measured", fields: []formField{
		s.text("name", "lowercase letters, digits and -", &a.Name),
		s.text("with", "the party, such as customer-a or internal:payments", &a.Party),
		s.text("service", "", &a.Service),
		s.text("owner", "who answers for it", &a.Owner),
		s.choice("period", "measured per", &a.Period, false, sre.PeriodMonth, sre.PeriodQuarter),
		s.choice("time zone", "of periods, maintenance and business hours", &a.Timezone, true, "UTC", "America/Sao_Paulo", "America/New_York", "Europe/Lisbon"),
		s.text("effective from", "YYYY-MM-DD, optional", &a.EffectiveFrom),
		s.text("effective until", "YYYY-MM-DD, optional", &a.EffectiveUntil),
		{label: "check fails on", help: "states that fail 'k8g sla check' (empty: breached)", value: failOn, options: []string{sre.SLABreached, sre.SLAAtRisk, sre.SLAUnknown}, multi: true,
			get: func() string { return strings.Join(a.FailOn, ",") },
			set: func(st *state, v string) error { a.FailOn = splitList(v); return nil }},
	}}
	avail := formSection{title: "AVAILABILITY", note: "targets over SLOs, with credits"}
	for i, c := range a.Availability {
		avail.fields = append(avail.fields, formField{label: fmt.Sprintf("commitment %d", i+1), value: commitmentText(c), help: "Enter edits", open: func(st *state) *job {
			st.push(st.commitmentPage(i))
			return nil
		}})
	}
	avail.fields = append(avail.fields, formField{value: "+ add a commitment", open: func(st *state) *job {
		a.Availability = append(a.Availability, sre.AvailabilityCommitment{Target: 99})
		st.touched()
		st.push(st.commitmentPage(len(a.Availability) - 1))
		return nil
	}})
	maint := formSection{title: "MAINTENANCE", note: "time left out of availability"}
	for i, m := range a.Maintenance {
		maint.fields = append(maint.fields, formField{label: dashIf(m.Name), value: windowText(m), help: "Enter edits", open: func(st *state) *job {
			st.push(st.windowPage(i))
			return nil
		}})
	}
	maint.fields = append(maint.fields, formField{value: "+ add a window", open: func(st *state) *job {
		a.Maintenance = append(a.Maintenance, sre.MaintenanceWindow{Weekly: &sre.WeeklyWindow{Days: []string{"sun"}, Start: "02:00", Duration: "2h"}})
		st.touched()
		st.push(st.windowPage(len(a.Maintenance) - 1))
		return nil
	}})
	resp := formSection{title: "RESPONSE TIMES", note: "acknowledge, mitigate and resolve limits, from the cases of --db"}
	if a.Response == nil {
		resp.fields = append(resp.fields, formField{value: "+ add response times", open: func(st *state) *job {
			a.Response = &sre.ResponseCommitment{Clock: sre.Clock24x7, Severities: map[string]string{"critical": "sev1", "warning": "sev2"},
				Targets: map[string]sre.ResponseTarget{"sev1": {Acknowledge: "15m", Resolve: "4h"}, "sev2": {Acknowledge: "1h", Resolve: "24h"}}}
			// Scoped to what the console observes, so the new commitment is
			// valid as added; the form changes it.
			if st.snap != nil {
				a.Response.Scope = sre.Scope{Cluster: st.snap.Report.Cluster, Namespace: st.snap.Report.Namespace}
			}
			st.touched()
			return nil
		}})
	} else {
		resp.fields = s.responseFields(a.Response, func() { a.Response = nil })
	}
	return []formSection{main, avail, maint, resp}
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func commitmentText(c sre.AvailabilityCommitment) string {
	t := fmt.Sprintf("%s at %g%%", strings.Join(c.SLOs, ", "), c.Target)
	if len(c.SLOs) == 0 {
		t = fmt.Sprintf("no SLO chosen, at %g%%", c.Target)
	}
	if n := len(c.Credits); n > 0 {
		t += fmt.Sprintf(", %d credit %s", n, map[bool]string{true: "tier", false: "tiers"}[n == 1])
	}
	return t
}

func windowText(m sre.MaintenanceWindow) string {
	switch {
	case m.Weekly != nil:
		return fmt.Sprintf("weekly %s at %s for %s", strings.Join(m.Weekly.Days, ","), m.Weekly.Start, m.Weekly.Duration)
	case m.Once != nil:
		return "once " + m.Once.From + " to " + m.Once.Until
	}
	return "-"
}

// responseFields are the response commitment's rows, inline in the SLA
// form.
func (s *state) responseFields(r *sre.ResponseCommitment, drop func()) []formField {
	fs := []formField{
		s.text("namespace", "of the cases covered", &r.Scope.Namespace),
		s.text("resource", "Kind/name of their root resource (optional)", &r.Scope.Resource),
		{label: "clock", help: "when the timers run", value: r.Clock, options: []string{sre.Clock24x7, sre.ClockBusinessHours}, get: func() string { return r.Clock },
			set: func(st *state, v string) error {
				r.Clock = v
				if v == sre.ClockBusinessHours && r.BusinessHours == nil {
					r.BusinessHours = &sre.BusinessHours{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "18:00"}
				}
				if v == sre.Clock24x7 {
					r.BusinessHours = nil
				}
				return nil
			}},
	}
	if b := r.BusinessHours; b != nil {
		fs = append(fs,
			formField{label: "business days", value: strings.Join(b.Days, ","), options: weekdayNames, multi: true, get: func() string { return strings.Join(b.Days, ",") },
				set: func(st *state, v string) error { b.Days = splitList(v); return nil }},
			s.text("business start", "HH:MM local", &b.Start),
			s.text("business end", "HH:MM local (24:00 is midnight)", &b.End))
	}
	for _, sev := range []string{"critical", "warning", "info"} {
		v := r.Severities[sev]
		fs = append(fs, formField{label: sev + " is", help: "the SLA severity it maps to; empty: not covered", value: v, get: func() string { return r.Severities[sev] },
			set: func(st *state, v string) error {
				if r.Severities == nil {
					r.Severities = map[string]string{}
				}
				if v == "" {
					delete(r.Severities, sev)
					return nil
				}
				r.Severities[sev] = v
				if r.Targets == nil {
					r.Targets = map[string]sre.ResponseTarget{}
				}
				if _, ok := r.Targets[v]; !ok {
					r.Targets[v] = sre.ResponseTarget{Acknowledge: "1h"}
				}
				return nil
			}})
	}
	names := make([]string, 0, len(r.Targets))
	for n := range r.Targets {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		for _, part := range []string{"acknowledge", "mitigate", "resolve"} {
			t := r.Targets[n]
			cur := map[string]string{"acknowledge": t.Acknowledge, "mitigate": t.Mitigate, "resolve": t.Resolve}[part]
			fs = append(fs, formField{label: n + " " + part, help: "a duration, 1m to 720h; empty: no limit", value: cur, options: []string{"15m", "30m", "1h", "4h", "8h", "24h"}, custom: true,
				get: func() string { return cur },
				set: func(st *state, v string) error {
					t := r.Targets[n]
					switch part {
					case "acknowledge":
						t.Acknowledge = v
					case "mitigate":
						t.Mitigate = v
					default:
						t.Resolve = v
					}
					if t == (sre.ResponseTarget{}) {
						delete(r.Targets, n)
						return nil
					}
					r.Targets[n] = t
					return nil
				}})
		}
	}
	target := ""
	if r.Target != nil {
		target = strconv.FormatFloat(*r.Target, 'f', -1, 64)
	}
	fs = append(fs, formField{label: "cases on time %", help: "optional share of cases that must meet their limits", value: target, options: []string{"90", "95", "99"}, custom: true,
		get: func() string { return target },
		set: func(st *state, v string) error {
			if v == "" {
				r.Target = nil
				return nil
			}
			f, err := strconv.ParseFloat(strings.TrimSuffix(v, "%"), 64)
			if err != nil {
				return fmt.Errorf("a percent, such as 90")
			}
			r.Target = &f
			return nil
		}},
		formField{value: "- remove response times", open: func(st *state) *job { drop(); st.touched(); return nil }})
	return fs
}

var weekdayNames = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

// commitmentPage edits availability commitment i of the SLA draft.
func (s *state) commitmentPage(i int) page {
	return page{title: "Commitment", about: fmt.Sprintf("commitment %d", i+1), live: func(st *state, _ string) page {
		d := st.sre.draft
		if d == nil || i >= len(d.sla.Availability) {
			return page{title: "Commitment", body: []line{note("this commitment was removed; Esc returns to the SLA")}}
		}
		c := &d.sla.Availability[i]
		var names []string
		for _, o := range st.sre.decl.SLOs {
			names = append(names, o.Name)
		}
		target := strconv.FormatFloat(c.Target, 'f', -1, 64)
		stricter := map[bool]string{true: "yes", false: "no"}[c.AllowStricterThanSLO]
		fields := []formField{
			{label: "SLOs", help: "measured together; each must meet the target", value: strings.Join(c.SLOs, ","), options: names, multi: true,
				get: func() string { return strings.Join(c.SLOs, ",") }, set: func(st *state, v string) error { c.SLOs = splitList(v); return nil }},
			{label: "target %", help: "normally looser than the SLOs' objectives", value: target, options: []string{"95", "99", "99.5", "99.9"}, custom: true,
				get: func() string { return target },
				set: func(st *state, v string) error {
					f, err := strconv.ParseFloat(strings.TrimSuffix(v, "%"), 64)
					if err != nil {
						return fmt.Errorf("a percent, such as 99")
					}
					c.Target = f
					return nil
				}},
			{label: "stricter than SLO", help: "allow a target above an SLO's objective", value: stricter, options: []string{"no", "yes"},
				get: func() string { return stricter }, set: func(st *state, v string) error { c.AllowStricterThanSLO = v == "yes"; return nil }},
		}
		for j, t := range c.Credits {
			cur := fmt.Sprintf("%g=%g", t.Below, t.Credit)
			fields = append(fields, formField{label: fmt.Sprintf("credit %d", j+1), help: "BELOW=CREDIT, such as 99=10; empty removes it", value: fmt.Sprintf("below %g%%: %g%% credit", t.Below, t.Credit),
				get: func() string { return cur },
				set: func(st *state, v string) error {
					if v == "" {
						c.Credits = slices.Delete(c.Credits, j, j+1)
						return nil
					}
					tier, err := parseTier(v)
					if err == nil {
						c.Credits[j] = tier
					}
					return err
				}})
		}
		fields = append(fields,
			formField{value: "+ add a credit tier", help: "BELOW=CREDIT", get: func() string { return "" },
				set: func(st *state, v string) error {
					tier, err := parseTier(v)
					if err == nil {
						c.Credits = append(c.Credits, tier)
					}
					return err
				}},
			formField{value: "- remove this commitment", open: func(st *state) *job {
				d.sla.Availability = slices.Delete(d.sla.Availability, i, i+1)
				st.touched()
				st.back()
				return nil
			}})
		return st.subForm("COMMITMENT", fmt.Sprintf("%d of %s", i+1, dashIf(d.sla.Name)), fields)
	}}
}

func parseTier(v string) (sre.CreditTier, error) {
	b, c, ok := strings.Cut(strings.ReplaceAll(v, "%", ""), "=")
	below, err1 := strconv.ParseFloat(strings.TrimSpace(b), 64)
	credit, err2 := strconv.ParseFloat(strings.TrimSpace(c), 64)
	if !ok || err1 != nil || err2 != nil {
		return sre.CreditTier{}, fmt.Errorf("a credit tier is BELOW=CREDIT, such as 99=10")
	}
	return sre.CreditTier{Below: below, Credit: credit}, nil
}

// windowPage edits maintenance window i of the SLA draft.
func (s *state) windowPage(i int) page {
	return page{title: "Maintenance", about: fmt.Sprintf("window %d", i+1), live: func(st *state, _ string) page {
		d := st.sre.draft
		if d == nil || i >= len(d.sla.Maintenance) {
			return page{title: "Maintenance", body: []line{note("this window was removed; Esc returns to the SLA")}}
		}
		m := &d.sla.Maintenance[i]
		kind := "weekly"
		if m.Once != nil {
			kind = "once"
		}
		fields := []formField{
			st.text("name", "optional", &m.Name),
			{label: "repeats", value: kind, options: []string{"weekly", "once"}, get: func() string { return kind },
				set: func(st *state, v string) error {
					if v == kind {
						return nil
					}
					if v == "once" {
						now := time.Now().UTC().Truncate(time.Hour)
						m.Weekly, m.Once = nil, &sre.OnceWindow{From: now.Add(24 * time.Hour).Format(time.RFC3339), Until: now.Add(26 * time.Hour).Format(time.RFC3339)}
					} else {
						m.Once, m.Weekly = nil, &sre.WeeklyWindow{Days: []string{"sun"}, Start: "02:00", Duration: "2h"}
					}
					return nil
				}},
		}
		if w := m.Weekly; w != nil {
			fields = append(fields,
				formField{label: "days", value: strings.Join(w.Days, ","), options: weekdayNames, multi: true, get: func() string { return strings.Join(w.Days, ",") },
					set: func(st *state, v string) error { w.Days = splitList(v); return nil }},
				st.text("starts", "HH:MM in the SLA's time zone", &w.Start),
				st.choice("lasts", "1m to 72h", &w.Duration, true, "30m", "1h", "2h", "4h"))
		}
		if o := m.Once; o != nil {
			fields = append(fields, st.text("from", "RFC 3339 with an offset", &o.From), st.text("until", "RFC 3339, at most 31 days later", &o.Until))
		}
		fields = append(fields, formField{value: "- remove this window", open: func(st *state) *job {
			d.sla.Maintenance = slices.Delete(d.sla.Maintenance, i, i+1)
			st.touched()
			st.back()
			return nil
		}})
		return st.subForm("MAINTENANCE", fmt.Sprintf("window %d of %s", i+1, dashIf(d.sla.Name)), fields)
	}}
}

// subForm lays out a part of the SLA form; Esc returns to it.
func (s *state) subForm(badge, about string, fields []formField) page {
	p := page{title: strings.ToLower(badge), about: about, settled: true, head: []line{answer(badge, tui.Meta, safe(about)), s.keys([2]string{"Enter", "change"}, [2]string{"w", "save the SLA"}, [2]string{"Esc", "back to the SLA"}), nil},
		buttons: []button{{"w", "Save", func(st *state) *job { return st.saveDraft() }}}}
	var rows [][]line
	for _, f := range fields {
		v := txt(safe(f.value))
		if f.label == "" {
			v = txt(tui.Keyword, safe(f.value))
		} else if f.value == "" {
			v = txt(tui.Meta, "-")
		}
		rows = append(rows, []line{txt(tui.Strong, f.label), v, txt(tui.Meta, f.help)})
	}
	for i, l := range align(s.caps.G().Ellipsis, "  ", []col{{max: 22}, {max: 64}, {}}, rows...) {
		f := fields[i]
		p.items = append(p.items, item{l: append(txt("   "), l...), act: func(st *state) *job { return st.editField(f) }})
	}
	return p
}

// editField opens what changes one field: its sub-form, a chooser, or
// the input line.
func (s *state) editField(f formField) *job {
	if f.open != nil {
		return f.open(s)
	}
	if f.multi {
		s.push(s.multiChooser(f))
		return nil
	}
	if len(f.options) > 0 {
		s.push(s.chooser(f))
		return nil
	}
	s.sre.field = &f
	return &job{kind: "input", target: "sre:" + f.prompt()}
}

// chooser offers a field's options.
func (s *state) chooser(f formField) page {
	p := page{title: "Choose", about: f.label, head: []line{answer("CHOOSE", tui.Strong, safe(f.label)), txt("        ", tui.Meta, safe(f.help)), nil}}
	cur := f.get()
	for _, o := range f.options {
		mark := ""
		if o == cur {
			mark = "  " + s.caps.G().Check + " current"
		}
		label := o
		if o == "" {
			label = "(none)"
		}
		p.items = append(p.items, item{l: txt("  ", label, tui.Meta, mark), act: func(st *state) *job {
			st.back()
			st.setField(f, o)
			return nil
		}})
	}
	if f.custom {
		p.items = append(p.items, item{l: txt("  ", tui.Meta, "type another value"), act: func(st *state) *job {
			st.back()
			st.sre.field = &f
			return &job{kind: "input", target: "sre:" + f.prompt()}
		}})
	}
	return p
}

// multiChooser toggles a field's options; Enter on Done goes back.
func (s *state) multiChooser(f formField) page {
	return page{title: "Choose", about: f.label, live: func(st *state, _ string) page {
		p := page{title: "Choose", about: f.label, head: []line{answer("CHOOSE", tui.Strong, safe(f.label)), txt("        ", tui.Meta, "Enter adds or removes one; Esc when done"), nil}}
		cur := splitList(f.get())
		if len(f.options) == 0 {
			p.empty = "  Nothing to choose from yet."
		}
		for _, o := range f.options {
			on := slices.Contains(cur, o)
			box := "[ ] "
			if on {
				box = "[" + st.caps.G().Check + "] "
			}
			p.items = append(p.items, item{l: txt("  ", tui.Keyword, box, safe(o)), act: func(st *state) *job {
				next := splitList(f.get())
				if i := slices.Index(next, o); i >= 0 {
					next = slices.Delete(next, i, i+1)
				} else {
					// Kept in the options' order.
					next = append(next, o)
					slices.SortStableFunc(next, func(a, b string) int { return slices.Index(f.options, a) - slices.Index(f.options, b) })
				}
				st.setField(f, strings.Join(next, ","))
				return nil
			}})
		}
		return p
	}}
}

// setField applies a value to the draft.
func (s *state) setField(f formField, v string) {
	if f.set == nil {
		return
	}
	if err := f.set(s, strings.TrimSpace(v)); err != nil {
		s.fail(safe(err.Error()))
		return
	}
	s.touched()
}

// edit is the change Save makes.
func (d *sreDraft) edit() sre.Edit {
	e := sre.Edit{Was: d.was}
	name := d.slo.Name
	if d.kind == sre.KindSLO {
		e.SLO = &d.slo
	} else {
		e.SLA, name = &d.sla, d.sla.Name
	}
	if d.orig != "" && d.orig != name {
		e.Replaces = d.orig
	}
	return e
}

// saveDraft checks and writes the draft.
func (s *state) saveDraft() *job {
	d := s.sre.draft
	if d == nil {
		return nil
	}
	name := d.slo.Name
	if d.kind == sre.KindSLA {
		name = d.sla.Name
	}
	if name == "" {
		s.fail("give it a name first")
		return nil
	}
	taken := false
	if d.kind == sre.KindSLO {
		_, taken = s.sre.decl.FindSLO(name)
	} else {
		_, taken = s.sre.decl.FindSLA(name)
	}
	if taken && (d.isNew || d.orig != name) {
		s.fail(d.kind + " " + safe(name) + " is already declared: choose another name")
		return nil
	}
	j := s.applyEdit(d.edit(), false)
	if s.flashRole == tui.Critical {
		return nil
	}
	// Saved: the form closes.
	for n := len(s.stack); n > 0; n-- {
		if s.stack[n-1].p.title == formTitle {
			s.stack = s.stack[:n-1]
			break
		}
	}
	return j
}

// previewDraft shows the declaration as it would be written.
func (s *state) previewDraft() {
	d := s.sre.draft
	b, ok := s.sreBackend()
	if d == nil || !ok {
		return
	}
	_, res, err := b.SREPreview(d.edit())
	body := []line{answer("PREVIEW", tui.Meta, "nothing is written; w on the form saves")}
	if err != nil {
		body = append(body, nil, txt(" ", tui.Critical, safeLong(formMessage(err.Error()))), nil, txt(" ", tui.Meta, "Save would refuse it for this reason; Esc returns to the form"))
	} else {
		body = append(body, txt("        ", tui.Meta, res.Action+map[bool]string{true: ": " + strings.Join(res.Changed, ", "), false: ""}[len(res.Changed) > 0]), nil)
		var v any = d.slo
		if d.kind == sre.KindSLA {
			v = d.sla
		}
		raw, _ := sre.DeclarationYAML(v)
		for _, l := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			// The indentation is the YAML's structure: kept, the rest
			// cleaned.
			ind := len(l) - len(strings.TrimLeft(l, " "))
			body = append(body, txt("   "+strings.Repeat(" ", ind), safeLong(l[ind:])))
		}
	}
	s.push(page{title: "Preview", about: d.kind, body: body, nowrap: true})
}

// sreInput applies what the input line typed to the field it edits; an
// empty value clears an optional one.
func (s *state) sreInput(text string) *job {
	f := s.sre.field
	s.sre.field = nil
	if f == nil || f.set == nil {
		return nil
	}
	if err := f.set(s, strings.TrimSpace(text)); err != nil {
		s.fail(safe(err.Error()))
		return nil
	}
	if f.after != nil {
		return f.after(s)
	}
	s.touched()
	return nil
}

// draftOpen refuses a new snapshot over a form with unsaved changes: it
// would close the form.
func (s *state) draftOpen() bool {
	if d := s.sre.draft; d != nil && d.dirty {
		s.warn("a form has unsaved changes: w saves them, Esc closes it; then r collects again")
		return true
	}
	return false
}
