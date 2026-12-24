package sre

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	// SLA periods, maintenance windows and business hours are local times
	// of a declared zone: the zone database travels with the binary, so a
	// container without one computes the same periods.
	_ "time/tzdata"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// SLA period kinds.
const (
	PeriodMonth   = "month"
	PeriodQuarter = "quarter"
)

// SLA and commitment states, worst first.
const (
	SLABreached    = "breached"
	SLAAtRisk      = "at-risk"
	SLAUnknown     = "unknown"
	SLAMet         = "met"
	SLANotInEffect = "not-in-effect"
)

// Response clocks.
const (
	Clock24x7          = "24x7"
	ClockBusinessHours = "business-hours"
)

// Bounds of an SLA declaration.
const (
	MaxMaintenanceWindows = 50
	MaxCreditTiers        = 10
	MaxResponseSeverities = 10
	MaxResponseTarget     = 30 * 24 * time.Hour
	MaxWeeklyWindow       = 72 * time.Hour
	MaxOnceWindow         = 31 * 24 * time.Hour
	// MaxCaseResults bounds the cases a response status lists.
	MaxCaseResults = 200
)

// SLA is a commitment to someone: availability targets over declared
// SLOs and response times by severity, measured per calendar period in a
// declared time zone.
type SLA struct {
	Name string `json:"name"`
	// Party is who the commitment is with ("customer-a",
	// "internal:payments"). It is sent to a model only as "party-1".
	Party   string `json:"party"`
	Service string `json:"service"`
	Owner   string `json:"owner"`
	// EffectiveFrom and EffectiveUntil are local dates (YYYY-MM-DD) of
	// Timezone, both included.
	EffectiveFrom  string `json:"effectiveFrom,omitempty"`
	EffectiveUntil string `json:"effectiveUntil,omitempty"`
	// Period is "month" or "quarter".
	Period string `json:"period"`
	// Timezone is an IANA zone ("America/Sao_Paulo", "UTC").
	Timezone     string                   `json:"timezone"`
	Availability []AvailabilityCommitment `json:"availability,omitempty"`
	Maintenance  []MaintenanceWindow      `json:"maintenance,omitempty"`
	Response     *ResponseCommitment      `json:"response,omitempty"`
	// FailOn is what makes 'k8g sla check' fail: breached, at-risk,
	// unknown. Undeclared, it is [breached].
	FailOn []string `json:"failOn,omitempty"`
}

// AvailabilityCommitment is a contractual target over one or more
// declared SLOs, each measured with its own SLI over the period.
type AvailabilityCommitment struct {
	SLOs []string `json:"slos"`
	// Target is in percent, normally looser than the SLOs' objectives.
	Target float64 `json:"target"`
	// AllowStricterThanSLO declares a target above an SLO's objective on
	// purpose; without it such a target is refused.
	AllowStricterThanSLO bool         `json:"allowStricterThanSLO,omitempty"`
	Credits              []CreditTier `json:"credits,omitempty"`
}

// CreditTier applies when attainment is strictly below Below (percent):
// Credit percent, shown as text only.
type CreditTier struct {
	Below  float64 `json:"below"`
	Credit float64 `json:"credit"`
}

// MaintenanceWindow is time excluded from availability: weekly at a
// local time, or once between two instants.
type MaintenanceWindow struct {
	Name   string        `json:"name,omitempty"`
	Weekly *WeeklyWindow `json:"weekly,omitempty"`
	Once   *OnceWindow   `json:"once,omitempty"`
}

// WeeklyWindow starts at Start (HH:MM local) on each of Days and lasts
// Duration of elapsed time.
type WeeklyWindow struct {
	Days     []string `json:"days"`
	Start    string   `json:"start"`
	Duration string   `json:"duration"`
}

// OnceWindow is [From, Until), RFC 3339 instants.
type OnceWindow struct {
	From  string `json:"from"`
	Until string `json:"until"`
}

// ResponseCommitment holds response times by severity, from the cases of
// --db in Scope.
type ResponseCommitment struct {
	Scope Scope `json:"scope"`
	// Clock is "24x7" or "business-hours" (with BusinessHours): when the
	// response timers run. It must be declared.
	Clock         string         `json:"clock"`
	BusinessHours *BusinessHours `json:"businessHours,omitempty"`
	// Severities maps incident severities (critical, warning, info) to the
	// SLA's severity names; an unmapped severity is not covered.
	Severities map[string]string `json:"severities"`
	// Targets are the limits of each SLA severity.
	Targets map[string]ResponseTarget `json:"targets"`
	// Target is the optional share of cases that must meet their limits,
	// in percent.
	Target *float64 `json:"target,omitempty"`
}

// Scope selects cases, like an incident SLI.
type Scope struct {
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Resource  string `json:"resource,omitempty"`
}

// ResponseTarget are the limits of one SLA severity; each is optional,
// one is required. Acknowledge runs to the first human response,
// mitigate to mitigated, resolve to resolved (the MTTA, MTTM and MTTR
// definitions).
type ResponseTarget struct {
	Acknowledge string `json:"acknowledge,omitempty"`
	Mitigate    string `json:"mitigate,omitempty"`
	Resolve     string `json:"resolve,omitempty"`
}

// BusinessHours are local hours on Days; End before Start runs past
// midnight into the next day, and End "24:00" is midnight.
type BusinessHours struct {
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

var weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// parseClock reads HH:MM (00:00 to 23:59, or 24:00 when end is true) as
// minutes since midnight.
func parseClock(s string, end bool) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	h, err1 := strconv.Atoi(s[:2])
	m, err2 := strconv.Atoi(s[3:])
	if err1 != nil || err2 != nil || h < 0 || m < 0 || m > 59 {
		return 0, false
	}
	if h == 24 && m == 0 && end {
		return 24 * 60, true
	}
	if h > 23 {
		return 0, false
	}
	return h*60 + m, true
}

func parseDate(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

func validDays(where, field string, days []string) error {
	if len(days) == 0 || len(days) > 7 {
		return fieldError(where, field, "must list 1 to 7 of mon, tue, wed, thu, fri, sat, sun")
	}
	seen := map[string]bool{}
	for _, d := range days {
		if _, ok := weekdays[d]; !ok || seen[d] {
			return fieldError(where, field, "must list distinct days among mon, tue, wed, thu, fri, sat, sun")
		}
		seen[d] = true
	}
	return nil
}

func validPercent(where, field string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v >= 100 {
		return fieldError(where, field, "must be a percent above 0 and below 100")
	}
	return nil
}

// Validate checks one SLA field by field; its SLO references are checked
// by Resolve.
func (a SLA) Validate() error {
	where := "sla " + strconv.Quote(evidence.Safe(a.Name))
	if !nameRE.MatchString(a.Name) {
		return fieldError(where, "name", "must be 1 to 63 lowercase letters, digits and -, starting and ending with a letter or digit")
	}
	if !labelRE.MatchString(a.Party) {
		return fieldError(where, "party", "must be 1 to 64 ASCII letters, digits and . _ : / -, such as customer-a or internal:payments")
	}
	if evidence.RedactLine(a.Party) != a.Party {
		return fieldError(where, "party", "looks like a secret")
	}
	if !labelRE.MatchString(a.Service) {
		return fieldError(where, "service", "must be 1 to 64 ASCII letters, digits and . _ : / -")
	}
	if err := ValidateIdentity("owner", a.Owner); err != nil {
		return fieldError(where, "owner", "is invalid: %v", err)
	}
	if a.Period != PeriodMonth && a.Period != PeriodQuarter {
		return fieldError(where, "period", "must be month or quarter")
	}
	if a.Timezone == "" || len(a.Timezone) > 64 {
		return fieldError(where, "timezone", "must be an IANA time zone such as UTC or America/Sao_Paulo")
	}
	if _, err := time.LoadLocation(a.Timezone); err != nil || a.Timezone == "Local" {
		return fieldError(where, "timezone", "must be an IANA time zone such as UTC or America/Sao_Paulo")
	}
	var from, until time.Time
	if a.EffectiveFrom != "" {
		var ok bool
		if from, ok = parseDate(a.EffectiveFrom); !ok {
			return fieldError(where, "effectiveFrom", "must be a date, YYYY-MM-DD")
		}
	}
	if a.EffectiveUntil != "" {
		var ok bool
		if until, ok = parseDate(a.EffectiveUntil); !ok {
			return fieldError(where, "effectiveUntil", "must be a date, YYYY-MM-DD")
		}
		if !from.IsZero() && until.Before(from) {
			return fieldError(where, "effectiveUntil", "must not be before effectiveFrom")
		}
	}
	if len(a.Availability) == 0 && a.Response == nil {
		return fieldError(where, "availability", "or response must be declared")
	}
	for i, c := range a.Availability {
		f := fmt.Sprintf("availability[%d]", i)
		if len(c.SLOs) == 0 || len(c.SLOs) > 10 {
			return fieldError(where, f+".slos", "must name 1 to 10 declared SLOs")
		}
		for _, s := range c.SLOs {
			if !nameRE.MatchString(s) {
				return fieldError(where, f+".slos", "must name declared SLOs")
			}
		}
		if err := validPercent(where, f+".target", c.Target); err != nil {
			return err
		}
		if c.Target > MaxObjective {
			return fieldError(where, f+".target", "must be at most %g: 100%% leaves no allowed downtime", MaxObjective)
		}
		if len(c.Credits) > MaxCreditTiers {
			return fieldError(where, f+".credits", "may hold at most %d tiers", MaxCreditTiers)
		}
		tiers := slices.Clone(c.Credits)
		slices.SortFunc(tiers, func(x, y CreditTier) int { return -cmpFloat(x.Below, y.Below) })
		for j, t := range tiers {
			if err := validPercent(where, f+".credits.below", t.Below); err != nil {
				return err
			}
			if t.Below > c.Target {
				return fieldError(where, f+".credits.below", "%g is above the target %g: a credit applies only below the target", t.Below, c.Target)
			}
			if math.IsNaN(t.Credit) || t.Credit <= 0 || t.Credit > 100 {
				return fieldError(where, f+".credits.credit", "must be a percent above 0 and at most 100")
			}
			if j > 0 && (t.Below == tiers[j-1].Below || t.Credit < tiers[j-1].Credit) {
				return fieldError(where, f+".credits", "need distinct below values, and a lower below needs a credit at least as large")
			}
		}
	}
	if len(a.Maintenance) > MaxMaintenanceWindows {
		return fieldError(where, "maintenance", "may hold at most %d windows", MaxMaintenanceWindows)
	}
	for i, m := range a.Maintenance {
		f := fmt.Sprintf("maintenance[%d]", i)
		if m.Name != "" {
			if err := validText(where, f+".name", m.Name, 64); err != nil {
				return err
			}
		}
		if (m.Weekly == nil) == (m.Once == nil) {
			return fieldError(where, f, "must declare exactly one of weekly and once")
		}
		if w := m.Weekly; w != nil {
			if err := validDays(where, f+".weekly.days", w.Days); err != nil {
				return err
			}
			if _, ok := parseClock(w.Start, false); !ok {
				return fieldError(where, f+".weekly.start", "must be HH:MM, local time")
			}
			d, err := time.ParseDuration(w.Duration)
			if err != nil || d < time.Minute || d > MaxWeeklyWindow {
				return fieldError(where, f+".weekly.duration", "must be a duration from 1m to 72h")
			}
		}
		if o := m.Once; o != nil {
			from, err1 := time.Parse(time.RFC3339, o.From)
			until, err2 := time.Parse(time.RFC3339, o.Until)
			if err1 != nil || err2 != nil {
				return fieldError(where, f+".once", "from and until must be RFC 3339 times with an offset")
			}
			if !until.After(from) || until.Sub(from) > MaxOnceWindow {
				return fieldError(where, f+".once", "until must be after from, at most 31 days later")
			}
		}
	}
	if r := a.Response; r != nil {
		if err := r.validate(where); err != nil {
			return err
		}
	}
	for _, s := range a.FailOn {
		switch s {
		case SLABreached, SLAAtRisk, SLAUnknown:
		default:
			return fieldError(where, "failOn", "may list breached, at-risk and unknown")
		}
	}
	return nil
}

func (r *ResponseCommitment) validate(where string) error {
	sc := IncidentSLI{Cluster: r.Scope.Cluster, Namespace: r.Scope.Namespace, Resource: r.Scope.Resource, WatchedSince: "2000-01-01T00:00:00Z"}
	if err := sc.validate(where); err != nil {
		return fieldError(where, "response.scope", "is invalid: %v", strings.ReplaceAll(err.Error(), where+": sli.incidents", "scope"))
	}
	switch r.Clock {
	case Clock24x7:
		if r.BusinessHours != nil {
			return fieldError(where, "response.businessHours", "needs clock: business-hours")
		}
	case ClockBusinessHours:
		b := r.BusinessHours
		if b == nil {
			return fieldError(where, "response.businessHours", "is required with clock: business-hours")
		}
		if err := validDays(where, "response.businessHours.days", b.Days); err != nil {
			return err
		}
		s, ok1 := parseClock(b.Start, false)
		e, ok2 := parseClock(b.End, true)
		if !ok1 || !ok2 || s == e {
			return fieldError(where, "response.businessHours", "start and end must be different HH:MM local times (end 24:00 is midnight)")
		}
	default:
		return fieldError(where, "response.clock", "must be declared: 24x7 or business-hours")
	}
	if len(r.Severities) == 0 || len(r.Severities) > 3 {
		return fieldError(where, "response.severities", "must map 1 to 3 incident severities (critical, warning, info) to SLA severities")
	}
	if len(r.Targets) == 0 || len(r.Targets) > MaxResponseSeverities {
		return fieldError(where, "response.targets", "must declare 1 to %d SLA severities", MaxResponseSeverities)
	}
	for k, v := range r.Severities {
		switch k {
		case "critical", "warning", "info":
		default:
			return fieldError(where, "response.severities", "keys must be critical, warning or info")
		}
		if _, ok := r.Targets[v]; !ok {
			return fieldError(where, "response.severities."+k, "names %q, which has no response.targets entry", evidence.Safe(v))
		}
	}
	for k, t := range r.Targets {
		if !labelRE.MatchString(k) {
			return fieldError(where, "response.targets", "keys must be 1 to 64 ASCII letters, digits and . _ : / -")
		}
		n := 0
		for name, raw := range map[string]string{"acknowledge": t.Acknowledge, "mitigate": t.Mitigate, "resolve": t.Resolve} {
			if raw == "" {
				continue
			}
			n++
			d, err := time.ParseDuration(raw)
			if err != nil || d < time.Minute || d > MaxResponseTarget {
				return fieldError(where, "response.targets."+k+"."+name, "must be a duration from 1m to 720h")
			}
		}
		if n == 0 {
			return fieldError(where, "response.targets."+k, "must declare acknowledge, mitigate or resolve")
		}
	}
	if r.Target != nil {
		if t := *r.Target; math.IsNaN(t) || t <= 0 || t > 100 {
			return fieldError(where, "response.target", "must be a percent above 0 and at most 100")
		}
	}
	return nil
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Location is the SLA's time zone; Validate has checked it.
func (a SLA) Location() *time.Location {
	loc, err := time.LoadLocation(a.Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

// Period is a measurement period: [Start, End) between local midnights.
type Period struct {
	Label string    `json:"label"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// PeriodAt is the period of kind that holds t, in loc.
func PeriodAt(kind string, loc *time.Location, t time.Time) Period {
	l := t.In(loc)
	y, m := l.Year(), l.Month()
	if kind == PeriodQuarter {
		m = time.Month((int(m)-1)/3*3 + 1)
	}
	return periodFrom(kind, loc, y, m)
}

func periodFrom(kind string, loc *time.Location, y int, m time.Month) Period {
	months := 1
	label := fmt.Sprintf("%04d-%02d", y, m)
	if kind == PeriodQuarter {
		months = 3
		label = fmt.Sprintf("%04d-Q%d", y, (int(m)-1)/3+1)
	}
	return Period{Label: label, Start: Wall(loc, y, m, 1, 0, 0), End: Wall(loc, y, m+time.Month(months), 1, 0, 0)}
}

// ParsePeriod reads a period label: "current", "previous", YYYY-MM for a
// month, YYYY-Qn for a quarter.
func ParsePeriod(kind string, loc *time.Location, label string, now time.Time) (Period, error) {
	cur := PeriodAt(kind, loc, now)
	switch label {
	case "", "current":
		return cur, nil
	case "previous":
		return PeriodAt(kind, loc, cur.Start.Add(-time.Second)), nil
	}
	if kind == PeriodQuarter {
		var y, q int
		if n, err := fmt.Sscanf(label, "%4d-Q%1d", &y, &q); err != nil || n != 2 || q < 1 || q > 4 || len(label) != 7 || y < 2000 || y > 2200 {
			return Period{}, fmt.Errorf("a quarter is YYYY-Qn, such as 2026-Q4, or current or previous")
		}
		return periodFrom(kind, loc, y, time.Month((q-1)*3+1)), nil
	}
	t, err := time.Parse("2006-01", label)
	if err != nil || t.Year() < 2000 || t.Year() > 2200 {
		return Period{}, fmt.Errorf("a month is YYYY-MM, such as 2026-12, or current or previous")
	}
	return periodFrom(kind, loc, t.Year(), t.Month()), nil
}

// localDays calls fn for each local calendar date from the date of from
// minus before days to the date of to plus one, with its weekday.
func localDays(loc *time.Location, from, to time.Time, before int, fn func(y int, m time.Month, d int, wd time.Weekday)) {
	f := from.In(loc)
	day := time.Date(f.Year(), f.Month(), f.Day()-before, 0, 0, 0, 0, time.UTC)
	t := to.In(loc)
	last := time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC)
	for !day.After(last) {
		fn(day.Year(), day.Month(), day.Day(), day.Weekday())
		day = day.AddDate(0, 0, 1)
	}
}

// MaintenanceIn is the union of the declared maintenance windows that
// touch r, cut to r. A weekly window starts at its local wall time (see
// Wall for skipped and repeated times) and lasts its duration of elapsed
// time, so a window across a daylight-saving change ends at the same
// elapsed length, not the same wall time.
func (a SLA) MaintenanceIn(r Interval) []Interval {
	loc := a.Location()
	var out []Interval
	for _, m := range a.Maintenance {
		if w := m.Weekly; w != nil {
			start, _ := parseClock(w.Start, false)
			d, _ := time.ParseDuration(w.Duration)
			days := map[time.Weekday]bool{}
			for _, s := range w.Days {
				days[weekdays[s]] = true
			}
			localDays(loc, r.From, r.To, 4, func(y int, mo time.Month, dd int, wd time.Weekday) {
				if days[wd] {
					s := Wall(loc, y, mo, dd, start/60, start%60)
					out = append(out, Interval{s, s.Add(d)})
				}
			})
		}
		if o := m.Once; o != nil {
			from, _ := time.Parse(time.RFC3339, o.From)
			until, _ := time.Parse(time.RFC3339, o.Until)
			out = append(out, Interval{from.UTC(), until.UTC()})
		}
	}
	return Intersect(out, []Interval{r})
}

// BusinessHoursIn is the response clock's running time within r: all of r
// for 24x7; else each listed day's hours from Start to End (into the next
// day when End is before Start), local wall times read as Wall does.
func (r *ResponseCommitment) BusinessHoursIn(loc *time.Location, in Interval) []Interval {
	if r.Clock != ClockBusinessHours || r.BusinessHours == nil {
		return []Interval{in}
	}
	b := r.BusinessHours
	s, _ := parseClock(b.Start, false)
	e, _ := parseClock(b.End, true)
	days := map[time.Weekday]bool{}
	for _, d := range b.Days {
		days[weekdays[d]] = true
	}
	var out []Interval
	localDays(loc, in.From, in.To, 1, func(y int, m time.Month, d int, wd time.Weekday) {
		if !days[wd] {
			return
		}
		from := Wall(loc, y, m, d, s/60, s%60)
		endDay := d
		if e <= s {
			endDay++
		}
		to := Wall(loc, y, m, endDay, e/60, e%60)
		out = append(out, Interval{from, to})
	})
	return Intersect(out, []Interval{in})
}

// Effective is the part of p the SLA is in effect: from the local
// midnight of EffectiveFrom to the local midnight after EffectiveUntil.
func (a SLA) Effective(p Period) Interval {
	loc := a.Location()
	iv := Interval{p.Start, p.End}
	if t, ok := parseDate(a.EffectiveFrom); ok {
		iv.From = laterOf(iv.From, Wall(loc, t.Year(), t.Month(), t.Day(), 0, 0))
	}
	if t, ok := parseDate(a.EffectiveUntil); ok {
		iv.To = earlierOf(iv.To, Wall(loc, t.Year(), t.Month(), t.Day()+1, 0, 0))
	}
	return iv
}

// FailsOn is the declared check policy, [breached] when undeclared.
func (a SLA) FailsOn() []string {
	if len(a.FailOn) == 0 {
		return []string{SLABreached}
	}
	return a.FailOn
}
