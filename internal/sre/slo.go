package sre

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SLOReportVersion identifies the JSON of 'k8g slo status' and 'check'.
const SLOReportVersion = "k8g.slo-report/v1alpha1"

// Bucket is one step of a Prometheus SLI: [Start+i*Step, Start+(i+1)*Step).
// Present is false when the step has no usable data (a gap); a gap is
// unknown, never good. Good and Total are events (ratio) or seconds
// (latency: Step, or 0 for a step without traffic).
type Bucket struct {
	Present bool
	Good    float64
	Total   float64
}

// DataQuality counts what the reader set aside, so a report says how far
// its data can be trusted.
type DataQuality struct {
	// Series is the most series one query returned (they are summed).
	Series int `json:"series,omitempty"`
	// InvalidPoints were NaN, infinite, negative or unreadable values.
	InvalidPoints int `json:"invalidPoints,omitempty"`
	// OffGridPoints had a timestamp off the step grid or outside the
	// range asked for (a skewed clock or a hostile server).
	OffGridPoints int `json:"offGridPoints,omitempty"`
	// DuplicatePoints repeated a timestamp within one series.
	DuplicatePoints int `json:"duplicatePoints,omitempty"`
	// ClampedPoints had more good (or bad) events than total; they were
	// capped at total.
	ClampedPoints int `json:"clampedPoints,omitempty"`
	// NoTrafficSteps had no events (latency: no value to compare).
	NoTrafficSteps int `json:"noTrafficSteps,omitempty"`
	// BadAbsentSteps had a total but no bad value because the bad query
	// returned no series at all in the read (no errors recorded yet);
	// they were read as 0 bad events and count as covered.
	BadAbsentSteps int `json:"badAbsentSteps,omitempty"`
	// Cases matched an incident SLI; Clusters is how many clusters they
	// came from.
	Cases    int `json:"cases,omitempty"`
	Clusters int `json:"clusters,omitempty"`
	// SkippedEpisodes ended before they started (clocks of different
	// machines disagreeing) and were left out.
	SkippedEpisodes int `json:"skippedEpisodes,omitempty"`
	// UnknownSeverity cases had no severity to compare with minSeverity
	// (their incident row is gone) and were left out.
	UnknownSeverity int `json:"unknownSeverity,omitempty"`
	// Truncated says the case bound of the database was reached.
	Truncated bool `json:"truncated,omitempty"`
	// UnknownCluster says the incident SLI names a cluster --db has no
	// incident of at all: a cluster with none yet and a cluster value
	// that matches nothing (mistyped, or recorded from another endpoint)
	// read the same, as time without an incident.
	UnknownCluster bool `json:"unknownCluster,omitempty"`
}

// UnknownClusterNote explains DataQuality.UnknownCluster.
const UnknownClusterNote = "--db has no incident of the declared cluster: a cluster with none yet and a cluster value that matches nothing read the same; 'k8g cases list -o json' shows the cluster values --db holds"

// SLIData is what an SLI read returned: step buckets (Prometheus) or, for
// an incident SLI, the bad intervals and the watched time.
type SLIData struct {
	Kind    string
	Step    time.Duration
	Start   time.Time
	Buckets []Bucket
	Bad     []Interval
	Watched []Interval
	Quality DataQuality
}

// End is the end of the last bucket.
func (d SLIData) End() time.Time { return d.Start.Add(time.Duration(len(d.Buckets)) * d.Step) }

// Tally is an SLI measured over a set of intervals, in its unit (events or
// seconds), and how much of the set had data, in seconds.
type Tally struct {
	Good     float64
	Bad      float64
	Total    float64
	Covered  float64
	Expected float64
}

// Attainment is Good/Total; ok is false without traffic.
func (t Tally) Attainment() (float64, bool) {
	if t.Total <= 0 {
		return 0, false
	}
	return t.Good / t.Total, true
}

// Coverage is Covered/Expected, 0 when nothing was expected.
func (t Tally) Coverage() float64 {
	if t.Expected <= 0 {
		return 0
	}
	return t.Covered / t.Expected
}

// Tally measures the SLI over in. A Prometheus step that in covers only in
// part counts in proportion to the part covered (fraction f = overlap /
// step of its good and total); a step without data adds to Expected only.
// An incident SLI is exact: Total is the watched time of in, Bad its part
// inside an episode.
func (d SLIData) Tally(in []Interval) Tally {
	in = Union(in)
	t := Tally{Expected: Measure(in)}
	if d.Kind == SLIIncidents {
		watched := Intersect(in, d.Watched)
		t.Covered = Measure(watched)
		t.Total = t.Covered
		t.Bad = Measure(Intersect(watched, d.Bad))
		t.Good = t.Total - t.Bad
		return t
	}
	step := d.Step.Seconds()
	if step <= 0 {
		return t
	}
	for _, iv := range in {
		i0 := int(math.Floor(iv.From.Sub(d.Start).Seconds() / step))
		i1 := int(math.Ceil(iv.To.Sub(d.Start).Seconds() / step))
		i0, i1 = max(i0, 0), min(i1, len(d.Buckets))
		for i := i0; i < i1; i++ {
			b := d.Buckets[i]
			if !b.Present {
				continue
			}
			bs := d.Start.Add(time.Duration(i) * d.Step)
			ov := Interval{laterOf(bs, iv.From), earlierOf(bs.Add(d.Step), iv.To)}.Seconds()
			if ov <= 0 {
				continue
			}
			f := ov / step
			t.Covered += ov
			t.Good += b.Good * f
			t.Total += b.Total * f
		}
	}
	t.Bad = t.Total - t.Good
	return t
}

// Gaps are the parts of in without data, in order.
func (d SLIData) Gaps(in []Interval) []Interval {
	if d.Kind == SLIIncidents {
		return Subtract(in, d.Watched)
	}
	var have []Interval
	for i, b := range d.Buckets {
		if b.Present {
			bs := d.Start.Add(time.Duration(i) * d.Step)
			have = append(have, Interval{bs, bs.Add(d.Step)})
		}
	}
	return Subtract(in, have)
}

// SLOWindow is the evaluation of an SLO at now: End is now rounded down to
// the step; the window is [End-W, End) for a rolling W, or from the first
// of End's month (UTC) for calendar-month.
func (s SLO) SLOWindow(now time.Time) Interval {
	step := s.SLI.Step()
	end := now.UTC().Truncate(step)
	if w, ok := s.Rolling(); ok {
		return Interval{end.Add(-w), end}
	}
	return Interval{time.Date(end.Year(), end.Month(), 1, 0, 0, 0, 0, time.UTC), end}
}

// periodStart says a calendar-month window has just begun: empty, or
// under ForecastWindow old with data but no traffic. A young window with
// no data at all is still no-data: a gap is not excused by the date.
func periodStart(s SLO, win Interval, t Tally) bool {
	if _, rolling := s.Rolling(); rolling {
		return false
	}
	age := win.To.Sub(win.From)
	return age <= 0 || (age < ForecastWindow && t.Covered > 0 && t.Total <= 0)
}

// periodSeconds is the length the budget is spread over: the rolling
// window, or the whole calendar month of End.
func (s SLO) periodSeconds(win Interval) float64 {
	if w, ok := s.Rolling(); ok {
		return w.Seconds()
	}
	start := win.From
	return start.AddDate(0, 1, 0).Sub(start).Seconds()
}

// FetchRange is what an SLI read must cover at now: the SLO window and at
// least the longest burn window (3d) before its end.
func (s SLO) FetchRange(now time.Time) Interval {
	w := s.SLOWindow(now)
	if from := w.To.Add(-longestBurn); from.Before(w.From) {
		w.From = from
	}
	return w
}

// span is the longest FetchRange, for the step bound.
func (s SLO) span() time.Duration {
	if w, ok := s.Rolling(); ok {
		return max(w, longestBurn)
	}
	return 31 * 24 * time.Hour
}

const longestBurn = 72 * time.Hour

// BurnPair is one multiwindow burn alert: it fires when both the long and
// the short window burn at or above Threshold, which is the burn that
// spends BudgetShare of the budget within Long. Thresholds scale with the
// SLO window: 14.4, 6, 3 and 1 for 30 days.
type BurnPair struct {
	Name        string
	Severity    string
	Long, Short time.Duration
	BudgetShare float64
}

// BurnPairs are the standard multiwindow pairs.
var BurnPairs = []BurnPair{
	{Name: "page-1h", Severity: "page", Long: time.Hour, Short: 5 * time.Minute, BudgetShare: 0.02},
	{Name: "page-6h", Severity: "page", Long: 6 * time.Hour, Short: 30 * time.Minute, BudgetShare: 0.05},
	{Name: "ticket-1d", Severity: "ticket", Long: 24 * time.Hour, Short: 2 * time.Hour, BudgetShare: 0.10},
	{Name: "ticket-3d", Severity: "ticket", Long: 72 * time.Hour, Short: 6 * time.Hour, BudgetShare: 0.10},
}

// BurnWindows are the windows burn rates are reported for, shortest first.
var BurnWindows = []time.Duration{5 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 6 * time.Hour, 24 * time.Hour, 72 * time.Hour}

// ForecastWindow is the burn window the exhaustion forecast uses.
const ForecastWindow = time.Hour

// SLO states.
const (
	StateOK        = "ok"
	StateAtRisk    = "at-risk"
	StateExhausted = "exhausted"
	StateNoData    = "no-data"
	// StatePeriodStart is a calendar month too young to measure: its
	// window is empty (the first step after midnight UTC on the 1st) or
	// under an hour old with data but no traffic yet. It is not no-data,
	// so a cron run at midnight does not fail on it every month.
	StatePeriodStart = "period-start"
)

// Forecast states.
const (
	ForecastUnknown   = "unknown"
	ForecastExhausted = "exhausted"
	ForecastNone      = "none"
	ForecastAt        = "at"
)

// Alert states.
const (
	AlertFiring = "firing"
	AlertOK     = "ok"
	AlertNoData = "no-data"
	// AlertUnevaluable is an alert whose long or short window the SLI's
	// step does not divide: it can never fire (SLO.UnevaluableAlerts).
	AlertUnevaluable = "unevaluable"
)

// stepServes says a burn window w can be measured in whole steps.
func stepServes(step, w time.Duration) bool { return step > 0 && w >= step && w%step == 0 }

// UnevaluableAlerts are the burn pairs whose long or short window the
// SLI's step does not divide: with a step of 10m to 30m page-1h (short 5m)
// never fires, and with 1h no page alert does.
func (s SLO) UnevaluableAlerts() []BurnPair {
	step := s.SLI.Step()
	var out []BurnPair
	for _, p := range BurnPairs {
		if !stepServes(step, p.Long) || !stepServes(step, p.Short) {
			out = append(out, p)
		}
	}
	return out
}

// CanFire says at least one alert of severity ("" for any) can be
// evaluated with the SLI's step.
func (s SLO) CanFire(severity string) bool {
	dead := s.UnevaluableAlerts()
	for _, p := range BurnPairs {
		if (severity == "" || p.Severity == severity) && !slices.ContainsFunc(dead, func(d BurnPair) bool { return d.Name == p.Name }) {
			return true
		}
	}
	return false
}

// StepWarning says which alerts the step leaves unevaluable, or "".
func (s SLO) StepWarning() string {
	if p := s.StepProblem(); p != "" {
		return "slo " + strconv.Quote(s.Name) + ": " + p
	}
	return ""
}

// StepProblem is StepWarning without the SLO's name.
func (s SLO) StepProblem() string {
	dead := s.UnevaluableAlerts()
	if len(dead) == 0 {
		return ""
	}
	names := make([]string, len(dead))
	for i, p := range dead {
		names[i] = p.Name + " (" + stepText(p.Long) + " and " + stepText(p.Short) + ")"
	}
	verb := "that alert never fires"
	if len(dead) > 1 {
		verb = "those alerts never fire"
	}
	return "its step " + stepText(s.SLI.Step()) + " does not divide the windows of " + strings.Join(names, ", ") + ", so " + verb + "; a step of 1m or 5m serves every alert"
}

// SLOReport is 'k8g slo status -o json'.
type SLOReport struct {
	SchemaVersion string      `json:"schemaVersion"`
	EvaluatedAt   time.Time   `json:"evaluatedAt"`
	SLOs          []SLOStatus `json:"slos"`
	Limits        []string    `json:"limits"`
}

// SLOStatus is one SLO evaluated at one time.
type SLOStatus struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Service     string `json:"service,omitempty"`
	SLI         string `json:"sli"`
	// Unit is what Good, Bad and Total count: events or seconds.
	Unit string `json:"unit"`
	// Objective is in percent.
	Objective   float64   `json:"objective"`
	Window      string    `json:"window"`
	Step        string    `json:"step"`
	WindowStart time.Time `json:"windowStart"`
	WindowEnd   time.Time `json:"windowEnd"`
	State       string    `json:"state"`
	// AttainmentPercent is 100 * Good / Total; absent without traffic.
	AttainmentPercent *float64    `json:"attainmentPercent,omitempty"`
	Good              float64     `json:"good"`
	Bad               float64     `json:"bad"`
	Total             float64     `json:"total"`
	Budget            ErrorBudget `json:"budget"`
	Coverage          Coverage    `json:"coverage"`
	BurnRates         []BurnRate  `json:"burnRates"`
	Alerts            []BurnAlert `json:"alerts"`
	Forecast          Forecast    `json:"forecast"`
	Quality           DataQuality `json:"quality"`
	Error             string      `json:"error,omitempty"`
}

// ErrorBudget is the budget of the window in the SLI's unit.
type ErrorBudget struct {
	// Fraction is 1 - objective/100.
	Fraction float64 `json:"fraction"`
	// Allowed is Fraction * Total; Consumed is Bad; Remaining is Allowed -
	// Consumed (negative once overspent).
	Allowed   float64 `json:"allowed"`
	Consumed  float64 `json:"consumed"`
	Remaining float64 `json:"remaining"`
	// ConsumedPercent is 100 * Consumed / Allowed, the window's burn rate
	// in percent; RemainingPercent is 100 - ConsumedPercent. Absent
	// without traffic.
	ConsumedPercent  *float64 `json:"consumedPercent,omitempty"`
	RemainingPercent *float64 `json:"remainingPercent,omitempty"`
}

// Coverage says how much of a range had data.
type Coverage struct {
	Percent         float64 `json:"percent"`
	CoveredSeconds  float64 `json:"coveredSeconds"`
	ExpectedSeconds float64 `json:"expectedSeconds"`
	// Gaps are the first MaxGaps ranges without data; GapCount is all.
	Gaps     []Interval `json:"gaps,omitempty"`
	GapCount int        `json:"gapCount"`
}

// MaxGaps bounds the gaps a coverage lists.
const MaxGaps = 10

// BurnRate is the error ratio of one window divided by the budget
// fraction.
type BurnRate struct {
	Window          string   `json:"window"`
	ErrorRatio      *float64 `json:"errorRatio,omitempty"`
	BurnRate        *float64 `json:"burnRate,omitempty"`
	CoveragePercent float64  `json:"coveragePercent"`
	// Unavailable says why no rate was computed.
	Unavailable string `json:"unavailable,omitempty"`
}

// BurnAlert is a multiwindow alert state: computed and shown, never sent.
type BurnAlert struct {
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	Long      string   `json:"long"`
	Short     string   `json:"short"`
	Threshold float64  `json:"threshold"`
	LongBurn  *float64 `json:"longBurn,omitempty"`
	ShortBurn *float64 `json:"shortBurn,omitempty"`
	State     string   `json:"state"`
}

// Forecast is when the budget runs out at the current (1h) burn.
type Forecast struct {
	State       string     `json:"state"`
	BurnWindow  string     `json:"burnWindow"`
	BurnRate    *float64   `json:"burnRate,omitempty"`
	SecondsLeft *float64   `json:"secondsLeft,omitempty"`
	ExhaustsAt  *time.Time `json:"exhaustsAt,omitempty"`
	Reason      string     `json:"reason"`
}

// SLOLimits are stated with every SLO report.
var SLOLimits = []string{
	"K8G reads SLIs from the declared queries and the --db cases; it does not replace Prometheus, and it never infers an SLI from Kubernetes objects.",
	"A step without data is a gap: it counts neither as good nor as bad, and coverage says how much of each window had data.",
	"A step that a window covers in part counts in proportion to the part covered.",
	"Alerts are computed states shown here; K8G sends them nowhere.",
	"The forecast assumes the 1h burn rate and the window's average traffic go on: a rolling window lets its oldest steps leave, and a calendar month's allowance grows with its traffic.",
	"An incident SLI counts the time from watchedSince as watched: K8G cannot tell from the database when it was not running.",
}

// EvaluateSLO computes the status of s from its data at now. Pure: the
// same data and now give the same status.
func EvaluateSLO(s SLO, d SLIData, now time.Time) SLOStatus {
	win := s.SLOWindow(now)
	b := s.Budget()
	st := SLOStatus{Name: s.Name, Description: s.Description, Service: s.Service, SLI: s.SLI.Kind(), Unit: s.SLI.Unit(), Objective: s.Objective,
		Window: s.Window, Step: stepText(s.SLI.Step()), WindowStart: win.From, WindowEnd: win.To, Quality: d.Quality,
		BurnRates: []BurnRate{}, Alerts: []BurnAlert{}}
	t := d.Tally([]Interval{win})
	st.Good, st.Bad, st.Total = t.Good, t.Bad, t.Total
	st.Coverage = coverageOf(d, t, win)
	st.Budget = ErrorBudget{Fraction: b, Allowed: b * t.Total, Consumed: t.Bad}
	st.Budget.Remaining = st.Budget.Allowed - st.Budget.Consumed
	att, ok := t.Attainment()
	if ok {
		st.AttainmentPercent = fptr(100 * att)
		consumed := (1 - att) / b
		st.Budget.ConsumedPercent = fptr(100 * consumed)
		st.Budget.RemainingPercent = fptr(100 * (1 - consumed))
	}
	burns := map[time.Duration]*float64{}
	for _, w := range BurnWindows {
		br := BurnRate{Window: stepText(w)}
		step := s.SLI.Step()
		if !stepServes(step, w) {
			br.Unavailable = "the step (" + stepText(step) + ") does not divide this window"
			st.BurnRates = append(st.BurnRates, br)
			continue
		}
		bt := d.Tally([]Interval{{win.To.Add(-w), win.To}})
		br.CoveragePercent = 100 * bt.Coverage()
		if a, ok := bt.Attainment(); ok {
			br.ErrorRatio = fptr(1 - a)
			br.BurnRate = fptr((1 - a) / b)
			burns[w] = br.BurnRate
		} else if bt.Covered > 0 {
			br.Unavailable = "no traffic"
		} else {
			br.Unavailable = "no data"
		}
		st.BurnRates = append(st.BurnRates, br)
	}
	period := s.periodSeconds(win)
	firing := false
	dead := s.UnevaluableAlerts()
	for _, p := range BurnPairs {
		a := BurnAlert{Name: p.Name, Severity: p.Severity, Long: stepText(p.Long), Short: stepText(p.Short), Threshold: p.BudgetShare * period / p.Long.Seconds(), LongBurn: burns[p.Long], ShortBurn: burns[p.Short], State: AlertNoData}
		switch {
		case slices.ContainsFunc(dead, func(d BurnPair) bool { return d.Name == p.Name }):
			a.State = AlertUnevaluable
		case a.LongBurn != nil && a.ShortBurn != nil:
			a.State = AlertOK
			if *a.LongBurn >= a.Threshold && *a.ShortBurn >= a.Threshold {
				a.State = AlertFiring
				firing = true
			}
		}
		st.Alerts = append(st.Alerts, a)
	}
	st.Forecast = forecastSLO(s, d, win, t, st.Budget.RemainingPercent, burns[ForecastWindow])
	switch {
	case !ok && periodStart(s, win, t):
		st.State = StatePeriodStart
	case !ok:
		st.State = StateNoData
	case st.Budget.Remaining <= 0:
		st.State = StateExhausted
	case firing:
		st.State = StateAtRisk
	default:
		st.State = StateOK
	}
	return st
}

// forecastSLO says when the budget runs out if the 1h burn B and the
// window's average traffic rate (total / seconds with data) go on. The
// budget is a ratio, allowed = b * total, so the model follows the window
// kind (docs/sre.md, Forecast):
//
//   - calendar-month: nothing leaves and the allowance grows with the
//     traffic. With e the seconds of the month with data and c the
//     consumed fraction, the budget runs out after
//     t = e * (1 - c) / (B - 1) seconds, only when B > 1; as a fraction of
//     the month, x = E * (1 - c) / (B - 1) with E = e / period.
//   - rolling: the oldest steps leave as new ones enter. The window is
//     replayed step by step: old good and bad leave, new traffic enters at
//     the average rate with B * b of it bad, and the first time bad
//     reaches b * total is when it runs out; never within one window means
//     never at that burn.
//
// A time past the month end, or past what a time.Duration holds, is none.
func forecastSLO(s SLO, d SLIData, win Interval, t Tally, remainingPercent, burn *float64) Forecast {
	f := Forecast{State: ForecastUnknown, BurnWindow: stepText(ForecastWindow), BurnRate: burn}
	switch {
	case remainingPercent == nil:
		f.Reason = "no traffic in the window"
		return f
	case *remainingPercent <= 0:
		f.State, f.Reason = ForecastExhausted, "the error budget is spent"
		return f
	case burn == nil:
		f.Reason = "no data or traffic in the last " + stepText(ForecastWindow)
		return f
	case *burn <= 0:
		f.State, f.Reason = ForecastNone, "no errors in the last "+stepText(ForecastWindow)
		return f
	}
	B, b := *burn, s.Budget()
	var left, horizon float64
	if _, rolling := s.Rolling(); rolling {
		var ok bool
		if left, ok = rollingLeft(d, win, t, b, B); !ok {
			f.State, f.Reason = ForecastNone, "at this burn the rolling window's budget lasts: errors leave as fast as they come"
			return f
		}
		horizon = win.To.Sub(win.From).Seconds()
	} else {
		if B <= 1 {
			f.State, f.Reason = ForecastNone, "at a burn rate of 1 or less a calendar month's budget lasts: it grows with the traffic"
			return f
		}
		c := 1 - *remainingPercent/100
		left = t.Covered * (1 - c) / (B - 1)
		horizon = win.From.AddDate(0, 1, 0).Sub(win.To).Seconds()
	}
	// Compare in seconds before converting: a burn just over 1 gives a left
	// far past the month (or a time.Duration overflow that wraps negative
	// and lands centuries back), which is no exhaustion, never "at".
	if !(left >= 0 && left < horizon && left < maxForecastSeconds) {
		f.State, f.Reason = ForecastNone, "at this burn the budget lasts until the month ends"
		return f
	}
	when := win.To.Add(time.Duration(left * float64(time.Second))).UTC()
	f.State, f.SecondsLeft, f.ExhaustsAt = ForecastAt, fptr(left), &when
	f.Reason = "at the burn rate of the last " + stepText(ForecastWindow)
	return f
}

// maxReplaySlices bounds the steps a rolling forecast replays.
const maxReplaySlices = 4320

// rollingLeft replays a rolling window forward (see forecastSLO): g is
// bad - b * total of the window shifted by u seconds, linear within a
// slice, so the first slice where it turns non-negative is interpolated.
func rollingLeft(d SLIData, win Interval, t Tally, b, B float64) (float64, bool) {
	if t.Covered <= 0 || t.Total <= 0 {
		return 0, false
	}
	rate := t.Total / t.Covered
	step := d.Step
	if step <= 0 {
		return 0, false
	}
	n := int((win.To.Sub(win.From) + step - 1) / step)
	slice := time.Duration((n+maxReplaySlices-1)/maxReplaySlices) * step
	oldBad, oldTotal := t.Bad, t.Total
	prevU, prevG := 0.0, oldBad-b*oldTotal
	for from := win.From; from.Before(win.To); from = from.Add(slice) {
		to := earlierOf(from.Add(slice), win.To)
		out := d.Tally([]Interval{{from, to}})
		oldBad -= out.Bad
		oldTotal -= out.Total
		u := to.Sub(win.From).Seconds()
		g := oldBad + B*b*rate*u - b*(oldTotal+rate*u)
		if g >= 0 {
			return prevU + (u-prevU)*(-prevG)/(g-prevG), true
		}
		prevU, prevG = u, g
	}
	return 0, false
}

// maxForecastSeconds is the longest left a time.Duration holds.
const maxForecastSeconds = float64(math.MaxInt64) / float64(time.Second)

func coverageOf(d SLIData, t Tally, in Interval) Coverage {
	c := Coverage{CoveredSeconds: t.Covered, ExpectedSeconds: t.Expected}
	if t.Expected > 0 {
		c.Percent = 100 * t.Covered / t.Expected
	}
	gaps := d.Gaps([]Interval{in})
	c.GapCount = len(gaps)
	if len(gaps) > MaxGaps {
		gaps = gaps[:MaxGaps]
	}
	c.Gaps = gaps
	return c
}

// stepText writes a duration the way declarations do: 5m, 1h, 3d.
func stepText(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return itoa(int(d/(24*time.Hour))) + "d"
	case d >= time.Hour && d%time.Hour == 0:
		return itoa(int(d/time.Hour)) + "h"
	case d >= time.Minute && d%time.Minute == 0:
		return itoa(int(d/time.Minute)) + "m"
	}
	return d.String()
}

func itoa(n int) string { return strconv.Itoa(n) }

func fptr(f float64) *float64 { return &f }
