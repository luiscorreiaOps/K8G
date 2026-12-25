package sre

import (
	"fmt"
	"slices"
	"time"
)

// SLAReportVersion identifies the JSON of 'k8g sla status' and 'report'.
const SLAReportVersion = "k8g.sla-report/v1alpha1"

// SLAReport is the report of one or more SLAs over a period each.
type SLAReport struct {
	SchemaVersion string      `json:"schemaVersion"`
	EvaluatedAt   time.Time   `json:"evaluatedAt"`
	SLAs          []SLAStatus `json:"slas"`
	Limits        []string    `json:"limits"`
}

// SLAStatus is one SLA over one period.
type SLAStatus struct {
	Name     string `json:"name"`
	Party    string `json:"party"`
	Service  string `json:"service"`
	Owner    string `json:"owner"`
	Timezone string `json:"timezone"`
	Period   Period `json:"period"`
	// Effective is the part of the period the SLA is in effect; absent
	// when it is in effect for none of it.
	Effective *Interval `json:"effective,omitempty"`
	// EvaluatedUntil is the end of the data used: the period end, or now
	// rounded down while the period runs.
	EvaluatedUntil time.Time `json:"evaluatedUntil"`
	// Final is true once the period has ended.
	Final        bool                 `json:"final"`
	State        string               `json:"state"`
	Maintenance  MaintenanceSummary   `json:"maintenance"`
	Availability []AvailabilityStatus `json:"availability"`
	Response     *ResponseStatus      `json:"response,omitempty"`
	FailOn       []string             `json:"failOn"`
	// Fails says the state is one of FailOn ('k8g sla check').
	Fails bool `json:"fails"`
}

// MaintenanceSummary is the maintenance time of the period so far.
type MaintenanceSummary struct {
	// Seconds is the maintenance time from the period's effective start
	// to EvaluatedUntil; PlannedSeconds is all of the period's.
	Seconds        float64    `json:"seconds"`
	PlannedSeconds float64    `json:"plannedSeconds"`
	Windows        []Interval `json:"windows,omitempty"`
	WindowCount    int        `json:"windowCount"`
}

// AvailabilityStatus is one availability commitment over the period.
type AvailabilityStatus struct {
	SLOs    []string          `json:"slos"`
	Target  float64           `json:"target"`
	State   string            `json:"state"`
	Results []SLAAvailability `json:"results"`
	Credit  *CreditResult     `json:"credit,omitempty"`
}

// SLAAvailability is one SLO's SLI measured over the period, maintenance
// excluded. Downtime is in equivalent seconds of full outage: (1 -
// attainment) * coverage * elapsed countable time.
type SLAAvailability struct {
	SLO string `json:"slo"`
	SLI string `json:"sli"`
	// AttainmentPercent is measured over the data there is; Worst counts
	// time without data as down, Best as up.
	AttainmentPercent      *float64 `json:"attainmentPercent,omitempty"`
	WorstPercent           *float64 `json:"worstPercent,omitempty"`
	BestPercent            *float64 `json:"bestPercent,omitempty"`
	CoveragePercent        float64  `json:"coveragePercent"`
	CountableSeconds       float64  `json:"countableSeconds"`
	ElapsedSeconds         float64  `json:"elapsedSeconds"`
	AllowedDowntimeSeconds float64  `json:"allowedDowntimeSeconds"`
	DowntimeSeconds        float64  `json:"downtimeSeconds"`
	UnknownSeconds         float64  `json:"unknownSeconds"`
	// RemainingDowntimeMinutes is (allowed - downtime) / 60, negative once
	// overspent.
	RemainingDowntimeMinutes float64 `json:"remainingDowntimeMinutes"`
	// RecentErrorRatio is the error ratio of the last hour, the burn the
	// forecast projects over the rest of the period.
	RecentErrorRatio         *float64 `json:"recentErrorRatio,omitempty"`
	ProjectedDowntimeSeconds *float64 `json:"projectedDowntimeSeconds,omitempty"`
	// MaintenanceBad is what the SLI counted as bad during maintenance, in
	// its unit; it does not count against the SLA.
	MaintenanceBad float64 `json:"maintenanceBad"`
	Unit           string  `json:"unit"`
	State          string  `json:"state"`
	Error          string  `json:"error,omitempty"`
}

// CreditResult is the credit tier that applies, as text only.
type CreditResult struct {
	Tier          *CreditTier `json:"tier,omitempty"`
	CreditPercent float64     `json:"creditPercent"`
	Text          string      `json:"text"`
	// Provisional says the period runs or its data is incomplete.
	Provisional bool `json:"provisional"`
}

// ResponseStatus is the response commitment over the cases that started
// in the period.
type ResponseStatus struct {
	Clock             string         `json:"clock"`
	State             string         `json:"state"`
	Target            *float64       `json:"target,omitempty"`
	CompliancePercent *float64       `json:"compliancePercent,omitempty"`
	Met               int            `json:"met"`
	Breached          int            `json:"breached"`
	Pending           int            `json:"pending"`
	Unknown           int            `json:"unknown"`
	NotCovered        int            `json:"notCovered"`
	Cases             []CaseResponse `json:"cases"`
	// CasesShown is less than the cases evaluated when the list was cut
	// to MaxCaseResults (breached first).
	CasesEvaluated int  `json:"casesEvaluated"`
	Truncated      bool `json:"truncated,omitempty"`
}

// CaseResponse is one episode's response against its limits.
type CaseResponse struct {
	IncidentID  string        `json:"incidentID"`
	Episode     int           `json:"episode"`
	Cluster     string        `json:"cluster,omitempty"`
	Namespace   string        `json:"namespace,omitempty"`
	Resource    string        `json:"resource,omitempty"`
	Severity    string        `json:"severity,omitempty"`
	SLASeverity string        `json:"slaSeverity,omitempty"`
	DetectedAt  time.Time     `json:"detectedAt"`
	Outcome     string        `json:"outcome"`
	Timers      []TimerResult `json:"timers"`
}

// TimerResult is one response timer of a case.
type TimerResult struct {
	Name         string     `json:"name"`
	Limit        string     `json:"limit"`
	LimitSeconds float64    `json:"limitSeconds"`
	StartedAt    time.Time  `json:"startedAt"`
	StoppedAt    *time.Time `json:"stoppedAt,omitempty"`
	// ElapsedSeconds is clock time (business hours, or all of it) from
	// start to stop, or to now while it runs.
	ElapsedSeconds float64    `json:"elapsedSeconds"`
	Deadline       *time.Time `json:"deadline,omitempty"`
	Outcome        string     `json:"outcome"`
}

// Case outcomes.
const (
	OutcomeMet        = "met"
	OutcomeBreached   = "breached"
	OutcomePending    = "pending"
	OutcomeUnknown    = "unknown"
	OutcomeNotCovered = "not-covered"
)

// SLALimits are stated with every SLA report.
var SLALimits = []string{
	"Availability is measured with each SLO's SLI over the period in the SLA's time zone; maintenance time is left out and shown apart.",
	"Time without data is unknown, never met: a period is met only when it would be even if that time were down.",
	"Downtime is in equivalent minutes of full outage: the error ratio times the measured time.",
	"At risk means the error ratio of the last hour, kept for the rest of the period, would spend the allowed downtime.",
	"Response timers start when K8G detected the episode and stop at the first human response (acknowledge), mitigated or resolved, as recorded with 'k8g cases'; maintenance does not pause them.",
	"Credits are computed text only: K8G handles no money and sends nothing.",
}

// stateRank orders states worst first.
func stateRank(s string) int {
	switch s {
	case SLABreached:
		return 0
	case SLAAtRisk:
		return 1
	case SLAUnknown:
		return 2
	case SLAMet:
		return 3
	}
	return 4
}

func worse(a, b string) string {
	if a == "" || stateRank(b) < stateRank(a) {
		return b
	}
	return a
}

// SLAInput is the data an SLA evaluation reads: each referenced SLO's
// declaration and SLI data (covering the period, and the hour before
// EvaluatedUntil), or the error that kept it from being read; and the
// cases of the response scope.
type SLAInput struct {
	SLOs           map[string]SLO
	Data           map[string]SLIData
	Errors         map[string]string
	Cases          []Case
	CasesTruncated bool
}

// SLAWindow is what an SLA evaluation at now over p reads: from the
// period start (or an hour before the evaluation end, if earlier) to the
// evaluation end, the period end or now, whichever is first.
func SLAWindow(p Period, now time.Time, step time.Duration) (until time.Time, fetch Interval) {
	until = earlierOf(p.End, now.UTC().Truncate(step))
	from := p.Start
	if h := until.Add(-ForecastWindow); h.Before(from) {
		from = h
	}
	return until, Interval{from, until}
}

// EvaluateSLA computes the status of a over period p at now.
func EvaluateSLA(a SLA, p Period, in SLAInput, now time.Time) SLAStatus {
	now = now.UTC()
	st := SLAStatus{Name: a.Name, Party: a.Party, Service: a.Service, Owner: a.Owner, Timezone: a.Timezone, Period: p,
		Availability: []AvailabilityStatus{}, FailOn: a.FailsOn(), Final: !now.Before(p.End)}
	eff := a.Effective(p)
	st.EvaluatedUntil = earlierOf(p.End, now)
	if !eff.To.After(eff.From) || !now.After(eff.From) {
		st.State = SLANotInEffect
		return st
	}
	st.Effective = &eff
	maint := a.MaintenanceIn(eff)
	st.Maintenance.PlannedSeconds = Measure(maint)
	st.Maintenance.WindowCount = len(maint)
	st.Maintenance.Windows = maint[:min(len(maint), 20)]
	elapsedMaint := Intersect(maint, []Interval{{eff.From, earlierOf(eff.To, now)}})
	st.Maintenance.Seconds = Measure(elapsedMaint)
	for _, c := range a.Availability {
		as := AvailabilityStatus{SLOs: c.SLOs, Target: c.Target, Results: []SLAAvailability{}}
		minAtt := -1.0
		complete := true
		for _, name := range c.SLOs {
			r := evaluateAvailability(c, in.SLOs[name], in.Data[name], in.Errors[name], eff, maint, now, st.Final)
			r.SLO = name
			as.State = worse(as.State, r.State)
			if r.AttainmentPercent != nil && (minAtt < 0 || *r.AttainmentPercent < minAtt) {
				minAtt = *r.AttainmentPercent
			}
			complete = complete && r.CoveragePercent >= 100
			as.Results = append(as.Results, r)
		}
		if len(c.Credits) > 0 {
			as.Credit = creditFor(c.Credits, minAtt, !st.Final || !complete || as.State == SLAUnknown)
		}
		st.State = worse(st.State, as.State)
		st.Availability = append(st.Availability, as)
	}
	if a.Response != nil {
		rs := evaluateResponse(a, eff, in.Cases, in.CasesTruncated, now, st.Final)
		st.Response = &rs
		st.State = worse(st.State, rs.State)
	}
	if st.State == "" {
		st.State = SLAMet
	}
	st.Fails = slices.Contains(st.FailOn, st.State)
	return st
}

// evaluateAvailability measures one SLO's SLI over the effective period
// eff without maintenance. With L the countable seconds of the whole
// period and E those elapsed, a the attainment over the data, c its
// coverage and r the last hour's error ratio:
//
//	downtime  = (1 - a) * c * E
//	unknown   = (1 - c) * E
//	allowed   = (1 - target/100) * L
//	projected = downtime + r * (L - E)
//
// breached: downtime > allowed; at risk (period running): projected >
// allowed; unknown: downtime + unknown > allowed, or no last-hour data
// while the period runs; met otherwise.
func evaluateAvailability(c AvailabilityCommitment, slo SLO, d SLIData, readErr string, eff Interval, maint []Interval, now time.Time, final bool) SLAAvailability {
	r := SLAAvailability{SLI: slo.SLI.Kind(), Unit: slo.SLI.Unit(), State: SLAUnknown}
	until := earlierOf(eff.To, now)
	if !final {
		until = earlierOf(until, now.Truncate(slo.SLI.Step()))
	}
	countable := Subtract([]Interval{eff}, maint)
	elapsed := Intersect(countable, []Interval{{eff.From, until}})
	future := Intersect(countable, []Interval{{until, eff.To}})
	L, E := Measure(countable), Measure(elapsed)
	r.CountableSeconds, r.ElapsedSeconds = L, E
	allowed := (1 - c.Target/100) * L
	r.AllowedDowntimeSeconds = allowed
	if readErr != "" {
		r.Error = readErr
		r.UnknownSeconds = E
		r.RemainingDowntimeMinutes = allowed / 60
		return r
	}
	t := d.Tally(elapsed)
	r.MaintenanceBad = d.Tally(Intersect(maint, []Interval{{eff.From, until}})).Bad
	cov := t.Coverage()
	r.CoveragePercent = 100 * cov
	errRatio := 0.0
	if att, ok := t.Attainment(); ok {
		r.AttainmentPercent = fptr(100 * att)
		errRatio = 1 - att
	}
	down := errRatio * cov * E
	unknown := (1 - cov) * E
	r.DowntimeSeconds, r.UnknownSeconds = down, unknown
	r.RemainingDowntimeMinutes = (allowed - down) / 60
	if E > 0 {
		r.WorstPercent = fptr(100 * (1 - (down+unknown)/E))
		r.BestPercent = fptr(100 * (1 - down/E))
	}
	recent := d.Tally(Intersect(countable, []Interval{{until.Add(-ForecastWindow), until}}))
	if a, ok := recent.Attainment(); ok {
		r.RecentErrorRatio = fptr(1 - a)
	} else if recent.Covered > 0 {
		r.RecentErrorRatio = fptr(0)
	}
	if r.RecentErrorRatio != nil {
		r.ProjectedDowntimeSeconds = fptr(down + *r.RecentErrorRatio*Measure(future))
	}
	switch {
	case down > allowed:
		r.State = SLABreached
	case !final && r.ProjectedDowntimeSeconds != nil && *r.ProjectedDowntimeSeconds > allowed:
		r.State = SLAAtRisk
	case E > 0 && t.Covered == 0:
		r.State = SLAUnknown
	case down+unknown > allowed:
		r.State = SLAUnknown
	case !final && r.RecentErrorRatio == nil && Measure(future) > 0:
		r.State = SLAUnknown
	default:
		r.State = SLAMet
	}
	return r
}

// creditFor is the tier for attainment att (percent; negative when
// unknown): the tier with the lowest Below that att is strictly below.
func creditFor(tiers []CreditTier, att float64, provisional bool) *CreditResult {
	res := &CreditResult{Provisional: provisional}
	if att < 0 {
		res.Text = "unknown: no attainment was measured"
		return res
	}
	for _, t := range tiers {
		if att < t.Below && (res.Tier == nil || t.Below < res.Tier.Below) {
			res.Tier = &CreditTier{Below: t.Below, Credit: t.Credit}
		}
	}
	if res.Tier == nil {
		res.Text = fmt.Sprintf("no credit: attainment %.4f%% is not below any tier", att)
	} else {
		res.CreditPercent = res.Tier.Credit
		res.Text = fmt.Sprintf("%g%% credit: attainment %.4f%% is below %g%%", res.Tier.Credit, att, res.Tier.Below)
	}
	if provisional {
		res.Text += " (provisional)"
	}
	return res
}

// evaluateResponse checks every episode detected in eff against its
// severity's limits.
func evaluateResponse(a SLA, eff Interval, cases []Case, truncated bool, now time.Time, final bool) ResponseStatus {
	r := a.Response
	rs := ResponseStatus{Clock: r.Clock, Target: r.Target, Cases: []CaseResponse{}, Truncated: truncated}
	loc := a.Location()
	horizon := Interval{eff.From.Add(-48 * time.Hour), laterOf(now, eff.To).Add(MaxResponseTarget + 31*24*time.Hour)}
	clock := r.BusinessHoursIn(loc, horizon)
	scope := IncidentSLI{Cluster: r.Scope.Cluster, Namespace: r.Scope.Namespace, Resource: r.Scope.Resource}
	var results []CaseResponse
	for _, c := range cases {
		if !scope.Matches(c) {
			continue
		}
		for _, ep := range c.Episodes {
			if ep.DetectedAt == nil || ep.DetectedAt.Before(eff.From) || !ep.DetectedAt.Before(eff.To) || ep.DetectedAt.After(now) {
				continue
			}
			cr := CaseResponse{IncidentID: c.IncidentID, Episode: ep.Number, Cluster: c.Cluster, Namespace: c.Namespace, Resource: c.Resource, DetectedAt: *ep.DetectedAt, Timers: []TimerResult{}}
			if c.Observed != nil {
				cr.Severity = c.Observed.Severity
			}
			switch {
			case cr.Severity == "":
				cr.Outcome = OutcomeUnknown
			case r.Severities[cr.Severity] == "":
				cr.Outcome = OutcomeNotCovered
			default:
				cr.SLASeverity = r.Severities[cr.Severity]
				cr.Timers, cr.Outcome = timers(r.Targets[cr.SLASeverity], ep, clock, now)
			}
			results = append(results, cr)
		}
	}
	for _, cr := range results {
		switch cr.Outcome {
		case OutcomeMet:
			rs.Met++
		case OutcomeBreached:
			rs.Breached++
		case OutcomePending:
			rs.Pending++
		case OutcomeUnknown:
			rs.Unknown++
		case OutcomeNotCovered:
			rs.NotCovered++
		}
	}
	rs.CasesEvaluated = len(results)
	if decided := rs.Met + rs.Breached; decided > 0 {
		rs.CompliancePercent = fptr(100 * float64(rs.Met) / float64(decided))
	}
	all := rs.Met + rs.Breached + rs.Pending + rs.Unknown
	switch {
	case r.Target == nil && rs.Breached > 0:
		rs.State = SLABreached
	case r.Target == nil && rs.Unknown > 0:
		rs.State = SLAUnknown
	case r.Target == nil:
		rs.State = SLAMet
	case all == 0:
		rs.State = SLAMet
	default:
		worst := 100 * float64(rs.Met) / float64(all)
		best := 100 * float64(rs.Met+rs.Pending+rs.Unknown) / float64(all)
		switch {
		case best < *r.Target && final:
			rs.State = SLABreached
		case best < *r.Target:
			rs.State = SLAAtRisk
		case worst >= *r.Target:
			rs.State = SLAMet
		case rs.CompliancePercent != nil && *rs.CompliancePercent < *r.Target:
			rs.State = SLAAtRisk
		default:
			rs.State = SLAUnknown
		}
	}
	slices.SortStableFunc(results, func(x, y CaseResponse) int {
		if d := outcomeRank(x.Outcome) - outcomeRank(y.Outcome); d != 0 {
			return d
		}
		return x.DetectedAt.Compare(y.DetectedAt)
	})
	if len(results) > MaxCaseResults {
		results = results[:MaxCaseResults]
		rs.Truncated = true
	}
	rs.Cases = append(rs.Cases, results...)
	return rs
}

func outcomeRank(o string) int {
	switch o {
	case OutcomeBreached:
		return 0
	case OutcomePending:
		return 1
	case OutcomeUnknown:
		return 2
	case OutcomeMet:
		return 3
	}
	return 4
}

// timers evaluates the declared limits of one episode: each runs on the
// clock from detected to its stop (first response, mitigated, resolved);
// a stop after now has not happened as of now.
// At or under the limit is met; past it breached, whether stopped or
// still running; running and under it, pending. A stop before the start
// (clocks disagreeing) is unknown.
func timers(t ResponseTarget, ep Episode, clock []Interval, now time.Time) ([]TimerResult, string) {
	start := *ep.DetectedAt
	outcome := OutcomeMet
	var out []TimerResult
	for _, spec := range []struct {
		name, limit string
		stop        *time.Time
	}{{"acknowledge", t.Acknowledge, ep.FirstResponseAt}, {"mitigate", t.Mitigate, ep.MitigatedAt}, {"resolve", t.Resolve, ep.ResolvedAt}} {
		if spec.limit == "" {
			continue
		}
		limit, _ := time.ParseDuration(spec.limit)
		tr := TimerResult{Name: spec.name, Limit: spec.limit, LimitSeconds: limit.Seconds(), StartedAt: start}
		tr.Deadline = deadline(clock, start, limit)
		// A stop recorded after now (an --at in the past) has not
		// happened yet as of now: the timer is still running.
		stop := spec.stop
		if stop != nil && stop.After(now) {
			stop = nil
		}
		end := now
		if stop != nil {
			tr.StoppedAt = stop
			end = *stop
		}
		switch {
		case end.Before(start):
			tr.Outcome = OutcomeUnknown
		default:
			tr.ElapsedSeconds = Measure(Intersect(clock, []Interval{{start, end}}))
			switch {
			case tr.ElapsedSeconds <= tr.LimitSeconds && stop != nil:
				tr.Outcome = OutcomeMet
			case tr.ElapsedSeconds > tr.LimitSeconds:
				tr.Outcome = OutcomeBreached
			default:
				tr.Outcome = OutcomePending
			}
		}
		if outcomeRank(tr.Outcome) < outcomeRank(outcome) {
			outcome = tr.Outcome
		}
		out = append(out, tr)
	}
	return out, outcome
}

// deadline is the instant the clock has run limit from start; nil past
// the clock's horizon.
func deadline(clock []Interval, start time.Time, limit time.Duration) *time.Time {
	left := limit
	for _, iv := range clock {
		if !iv.To.After(start) {
			continue
		}
		from := laterOf(iv.From, start)
		if avail := iv.To.Sub(from); avail >= left {
			t := from.Add(left)
			return &t
		} else {
			left -= avail
		}
	}
	return nil
}
