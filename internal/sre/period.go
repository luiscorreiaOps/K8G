package sre

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ItemReportVersion identifies the JSON of 'k8g slo report'.
const ItemReportVersion = "k8g.sre-item-report/v1alpha1"

// MaxReportSpan bounds a report period: a quarter and a day.
const MaxReportSpan = 93 * 24 * time.Hour

// Period states of an SLO over a report period.
const (
	// PeriodMet: attainment at or above the objective.
	PeriodMet = "met"
	// PeriodBelow: attainment under the objective.
	PeriodBelow = "below"
)

// ReportPeriods are the periods the console offers, in order; any other
// spelling of ParseReportPeriod works in the CLI.
var ReportPeriods = []string{"24h", "7d", "30d", "month", "previous-month"}

// ReportPeriod is a period a report covers, [From, To), and how to name
// it.
type ReportPeriod struct {
	Spec  string   `json:"spec"`
	Label string   `json:"label"`
	Span  Interval `json:"span"`
}

// ParseReportPeriod reads a report period at now, in loc for calendar
// periods:
//
//	Nh, Nd          the last N hours (1 to 72) or days (1 to 93)
//	today, month    since the start of the day or month, to now
//	previous-month  the whole previous month
//	YYYY-MM         that month (to now while it runs)
//	A..B            dates (YYYY-MM-DD, B included) or RFC 3339 times
//
// Times are cut to the minute; a period must end after it starts, not
// start in the future, and span at most MaxReportSpan.
func ParseReportPeriod(spec string, now time.Time, loc *time.Location) (ReportPeriod, error) {
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc).Truncate(time.Minute)
	p := ReportPeriod{Spec: spec}
	day := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc) }
	month := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc) }
	bad := errors.New("the period is Nh (1 to 72), Nd (1 to 93), today, month, previous-month, YYYY-MM, or FROM..TO with dates (YYYY-MM-DD) or RFC 3339 times")
	switch {
	case spec == "today":
		p.Span, p.Label = Interval{day(now), now}, "today"
	case spec == "month":
		p.Span, p.Label = Interval{month(now), now}, now.Format("January 2006")+" so far"
	case spec == "previous-month":
		start := month(now).AddDate(0, -1, 0)
		p.Span, p.Label = Interval{start, start.AddDate(0, 1, 0)}, start.Format("January 2006")
	case strings.Contains(spec, ".."):
		a, b, _ := strings.Cut(spec, "..")
		from, _, err1 := parseWhen(a, loc)
		to, toDay, err2 := parseWhen(b, loc)
		if err1 != nil || err2 != nil {
			return p, bad
		}
		if toDay {
			to = to.AddDate(0, 0, 1)
		}
		p.Span = Interval{from, to}
		p.Label = a + " to " + b
	case len(spec) == 7 && spec[4] == '-':
		t, err := time.ParseInLocation("2006-01", spec, loc)
		if err != nil {
			return p, bad
		}
		p.Span, p.Label = Interval{t, t.AddDate(0, 1, 0)}, t.Format("January 2006")
	default:
		n, unit := 0, time.Duration(0)
		if v, ok := strings.CutSuffix(spec, "h"); ok {
			n, unit = atoiExact(v), time.Hour
			if n > 72 {
				return p, bad
			}
		} else if v, ok := strings.CutSuffix(spec, "d"); ok {
			n, unit = atoiExact(v), 24*time.Hour
			if n > 93 {
				return p, bad
			}
		}
		if n < 1 {
			return p, bad
		}
		p.Span, p.Label = Interval{now.Add(-time.Duration(n) * unit), now}, "last "+spec
	}
	if !p.Span.From.Before(now) {
		return p, errors.New("the period starts now or in the future: nothing to report yet")
	}
	if p.Span.To.After(now) {
		p.Span.To = now
		if !strings.HasSuffix(p.Label, "so far") && !strings.HasPrefix(p.Label, "last ") && p.Label != "today" {
			p.Label += " so far"
		}
	}
	if !p.Span.To.After(p.Span.From) {
		return p, errors.New("the period must end after it starts")
	}
	if p.Span.To.Sub(p.Span.From) > MaxReportSpan {
		return p, fmt.Errorf("the period spans more than %d days: choose a shorter one", int(MaxReportSpan/(24*time.Hour)))
	}
	p.Span = Interval{p.Span.From.UTC(), p.Span.To.UTC()}
	return p, nil
}

func atoiExact(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || strconv.Itoa(n) != s {
		return 0
	}
	return n
}

// parseWhen reads a date (the start of that day in loc; day is true) or
// an RFC 3339 time.
func parseWhen(s string, loc *time.Location) (time.Time, bool, error) {
	if t, err := time.ParseInLocation("2006-01-02", s, loc); err == nil {
		return t, true, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, false, err
}

// PeriodFetch is what an SLI read for a report over p covers: p, from the
// step boundary at or before its start.
func (s SLO) PeriodFetch(p Interval) Interval {
	return Interval{p.From.UTC().Truncate(s.SLI.Step()), p.To}
}

// PeriodProblem says why s cannot be read over p (too many steps), or "".
func (s SLO) PeriodProblem(p Interval) string {
	if s.SLI.Incidents != nil {
		return ""
	}
	if n := int(p.To.Sub(p.From) / s.SLI.Step()); n > MaxPoints {
		return fmt.Sprintf("a period this long needs %d steps of %s, more than %d: choose a shorter period", n, stepText(s.SLI.Step()), MaxPoints)
	}
	return ""
}

// SLOPeriodStatus is one SLO measured over a report period: its
// objective applied to the period, whatever its declared window.
type SLOPeriodStatus struct {
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	Service     string  `json:"service,omitempty"`
	Subject     string  `json:"subject,omitempty"`
	SLI         string  `json:"sli"`
	Unit        string  `json:"unit"`
	Objective   float64 `json:"objective"`
	Window      string  `json:"window"`
	// State is met, below or no-data.
	State             string      `json:"state"`
	AttainmentPercent *float64    `json:"attainmentPercent,omitempty"`
	Good              float64     `json:"good"`
	Bad               float64     `json:"bad"`
	Total             float64     `json:"total"`
	Budget            ErrorBudget `json:"budget"`
	Coverage          Coverage    `json:"coverage"`
	Quality           DataQuality `json:"quality"`
	Error             string      `json:"error,omitempty"`
}

// EvaluateSLOPeriod measures s over p from its data. Pure.
func EvaluateSLOPeriod(s SLO, d SLIData, p Interval) SLOPeriodStatus {
	st := SLOPeriodStatus{Name: s.Name, Description: s.Description, Service: s.Service, SLI: s.SLI.Kind(), Unit: s.SLI.Unit(), Objective: s.Objective, Window: s.Window, Quality: d.Quality, State: StateNoData}
	if s.Subject != nil {
		st.Subject = s.Subject.String()
	}
	t := d.Tally([]Interval{p})
	st.Good, st.Bad, st.Total = t.Good, t.Bad, t.Total
	st.Coverage = coverageOf(d, t, p)
	b := s.Budget()
	st.Budget = ErrorBudget{Fraction: b, Allowed: b * t.Total, Consumed: t.Bad, Remaining: b*t.Total - t.Bad}
	if att, ok := t.Attainment(); ok {
		st.AttainmentPercent = fptr(100 * att)
		if st.Budget.Allowed > 0 {
			c := 100 * st.Budget.Consumed / st.Budget.Allowed
			st.Budget.ConsumedPercent, st.Budget.RemainingPercent = fptr(c), fptr(100-c)
		}
		st.State = PeriodMet
		if 100*att < s.Objective {
			st.State = PeriodBelow
		}
	}
	return st
}

// ItemReport is 'k8g slo report': the SLOs measured over one period and,
// for a resource, its incidents in that period.
type ItemReport struct {
	SchemaVersion string       `json:"schemaVersion"`
	EvaluatedAt   time.Time    `json:"evaluatedAt"`
	Period        ReportPeriod `json:"period"`
	Subject       string       `json:"subject,omitempty"`
	// Cluster is the cluster the resource's incidents were read for;
	// empty reads the cases of every cluster in --db.
	Cluster string            `json:"cluster,omitempty"`
	SLOs    []SLOPeriodStatus `json:"slos"`
	// Warnings are what the reader should check before trusting the
	// figures, such as a cluster --db has no incident of.
	Warnings []string `json:"warnings,omitempty"`
	// Incidents are the resource's cases in the period, from --db; absent
	// without a resource or without --db.
	Incidents *ItemIncidents `json:"incidents,omitempty"`
	Limits    []string       `json:"limits"`
}

// ItemIncidents are one resource's incident episodes that overlap a
// period.
type ItemIncidents struct {
	Cases    int `json:"cases"`
	Episodes int `json:"episodes"`
	// OpenSeconds is the time inside the period at least one episode was
	// open; OpenPercent is it over the period.
	OpenSeconds float64 `json:"openSeconds"`
	OpenPercent float64 `json:"openPercent"`
	// Metrics are the response times of the episodes that started in the
	// period ('k8g cases metrics').
	Metrics []Summary `json:"metrics"`
	// Recent are the latest episodes, at most MaxItemEpisodes.
	Recent    []ItemEpisode `json:"recent,omitempty"`
	Truncated bool          `json:"truncated,omitempty"`
}

// ItemEpisode is one episode in an item report.
type ItemEpisode struct {
	IncidentID string     `json:"incidentID"`
	Severity   string     `json:"severity,omitempty"`
	Status     string     `json:"status"`
	Started    time.Time  `json:"started"`
	Ended      *time.Time `json:"ended,omitempty"`
	OpenFor    float64    `json:"openSeconds"`
}

// MaxItemEpisodes bounds the episodes an item report lists.
const MaxItemEpisodes = 10

// ItemLimits are stated with every item report.
var ItemLimits = []string{
	"Each SLO's objective is applied to the period chosen, whatever its declared window: 'k8g slo status' shows the window, burn rates and alerts.",
	"A step without data is a gap: it counts neither as good nor as bad, and coverage says how much of the period had data.",
	"Incidents are what K8G recorded with --db: one it did not observe is not here, and open time counts from detection.",
}

// SubjectSLOs are the SLOs about the resource kind/name in namespace:
// those whose subject is it, and incident SLIs scoped to it (in cluster,
// when given).
func SubjectSLOs(d Declarations, cluster, namespace, kind, name string) []SLO {
	var out []SLO
	for _, s := range d.SLOs {
		switch {
		case s.Subject != nil && s.Subject.Is(namespace, kind, name):
		case s.Subject == nil && s.SLI.Incidents != nil && s.SLI.Incidents.Resource != "" && s.SLI.Incidents.Namespace == namespace &&
			s.SLI.Incidents.Matches(Case{Namespace: namespace, Resource: kind + "/" + name, Cluster: cmp.Or(cluster, s.SLI.Incidents.Cluster)}):
		default:
			continue
		}
		out = append(out, s)
	}
	return out
}

// ResourceIncidents summarizes the episodes of the cases about the
// resource kind/name in namespace (of cluster, when given) that overlap
// p, at now. Without a cluster, a resource of the same name in another
// cluster recorded in the same database counts too.
func ResourceIncidents(cases []Case, truncated bool, cluster, namespace, kind, name string, p Interval, now time.Time) ItemIncidents {
	scope := IncidentSLI{Cluster: cluster, Namespace: namespace, Resource: kind + "/" + name}
	var mine []Case
	var open []Interval
	var eps []ItemEpisode
	out := ItemIncidents{Truncated: truncated}
	for _, c := range cases {
		if !scope.Matches(c) {
			continue
		}
		counted := false
		for _, ep := range c.Episodes {
			span, ok := EpisodeSpan(ep, false, now)
			if !ok || !span.To.After(p.From) || !span.From.Before(p.To) {
				continue
			}
			counted = true
			out.Episodes++
			open = append(open, span)
			e := ItemEpisode{IncidentID: c.IncidentID, Status: ep.Status, Started: span.From, OpenFor: span.Seconds()}
			if c.Observed != nil {
				e.Severity = c.Observed.Severity
			}
			if ep.EndedAt != nil {
				e.Ended = ep.EndedAt
			}
			eps = append(eps, e)
		}
		if counted {
			out.Cases++
			mine = append(mine, c)
		}
	}
	out.OpenSeconds = Measure(Intersect(open, []Interval{p}))
	if s := p.Seconds(); s > 0 {
		out.OpenPercent = 100 * out.OpenSeconds / s
	}
	out.Metrics = Compute(mine, p.From, p.To).Metrics
	slices.SortFunc(eps, func(a, b ItemEpisode) int { return b.Started.Compare(a.Started) })
	if len(eps) > MaxItemEpisodes {
		eps = eps[:MaxItemEpisodes]
	}
	out.Recent = eps
	return out
}
