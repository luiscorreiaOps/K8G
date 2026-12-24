package ask

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// FromSLO is the data of an evaluated SLO (internal/sre.EvaluateSLO): its
// objective, window, attainment, budget, burn rates, alert states,
// forecast, coverage and data quality. The declared PromQL is not sent:
// the figures are what the question is about.
func FromSLO(st sre.SLOStatus) Subject {
	s := newSubject(KindSLO, "SLO "+st.Name, "slo:"+st.Name+":"+st.WindowEnd.Format("20060102T150405"), domain.Bundle{})
	s.fact("objective", fmt.Sprintf("%g%% over %s", st.Objective, st.Window))
	s.fact("sli", st.SLI+" ("+st.Unit+"), step "+st.Step)
	s.fact("window", st.WindowStart.Format("2006-01-02T15:04Z")+" to "+st.WindowEnd.Format("2006-01-02T15:04Z"))
	s.fact("state", st.State)
	s.fact("attainment", pctText(st.AttainmentPercent))
	s.fact("budget consumed", pctText(st.Budget.ConsumedPercent))
	s.fact("budget remaining", pctText(st.Budget.RemainingPercent))
	s.fact("good, bad, total", fmt.Sprintf("%.6g, %.6g, %.6g %s", st.Good, st.Bad, st.Total, st.Unit))
	s.fact("coverage", fmt.Sprintf("%.2f%% of the window had data, %d gap(s)", st.Coverage.Percent, st.Coverage.GapCount))
	f := st.Forecast
	fc := f.State + ": " + f.Reason
	if f.ExhaustsAt != nil {
		fc += ", runs out at " + f.ExhaustsAt.Format("2006-01-02T15:04Z")
	}
	s.fact("forecast", fc)
	if st.Error != "" {
		s.fact("read error", st.Error)
	}
	for _, b := range st.BurnRates {
		line := "burn rate over " + b.Window + ": "
		if b.BurnRate != nil {
			line += fmt.Sprintf("%.4g (error ratio %.6g), coverage %.1f%%", *b.BurnRate, *b.ErrorRatio, b.CoveragePercent)
		} else {
			line += "none, " + b.Unavailable
		}
		s.Lists = appendBounded(s.Lists, maxLists, line)
	}
	for _, a := range st.Alerts {
		s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("alert %s (%s, %s and %s, threshold %.4g): %s", a.Name, a.Severity, a.Long, a.Short, a.Threshold, a.State))
	}
	if q := qualityText(st.Quality); q != "" {
		s.fact("data quality", q)
	}
	return *s
}

// FromSLA is the data of one SLA period (internal/sre.EvaluateSLA). The
// party is sent only as "party-1" and the owner as "person-1", whatever
// they are; breached cases are sent by resource, which a model outside
// this machine receives pseudonymized (Refs).
func FromSLA(st sre.SLAStatus) Subject {
	s := newSubject(KindSLA, "SLA "+st.Name+" "+st.Period.Label, "sla:"+st.Name+":"+st.Period.Label, domain.Bundle{})
	s.fact("party", "party-1")
	s.fact("owner", "person-1")
	s.fact("service", st.Service)
	s.fact("period", st.Period.Label+" in "+st.Timezone+", "+map[bool]string{true: "ended", false: "running"}[st.Final])
	s.fact("state", st.State)
	s.fact("maintenance", fmt.Sprintf("%.0f minutes so far of %.0f planned, excluded", st.Maintenance.Seconds/60, st.Maintenance.PlannedSeconds/60))
	for _, a := range st.Availability {
		for _, r := range a.Results {
			line := fmt.Sprintf("availability target %g%% over SLO %s (%s): %s; attainment %s, coverage %.2f%%, downtime %.1f of %.1f allowed minutes, %.1f minutes left, unknown %.1f minutes",
				a.Target, r.SLO, r.SLI, r.State, pctText(r.AttainmentPercent), r.CoveragePercent, r.DowntimeSeconds/60, r.AllowedDowntimeSeconds/60, r.RemainingDowntimeMinutes, r.UnknownSeconds/60)
			if r.RecentErrorRatio != nil && r.ProjectedDowntimeSeconds != nil {
				line += fmt.Sprintf(", last-hour error ratio %.6g projects %.1f minutes by the period end", *r.RecentErrorRatio, *r.ProjectedDowntimeSeconds/60)
			}
			if r.Error != "" {
				line += ", read error: " + r.Error
			}
			s.Lists = appendBounded(s.Lists, maxLists, line)
		}
		if a.Credit != nil {
			s.Lists = appendBounded(s.Lists, maxLists, "credit: "+a.Credit.Text)
		}
	}
	if r := st.Response; r != nil {
		target := "none"
		if r.Target != nil {
			target = fmt.Sprintf("%g%%", *r.Target)
		}
		s.fact("response", fmt.Sprintf("%s clock, compliance %s against %s: %s; %d met, %d breached, %d pending, %d unknown, %d not covered", r.Clock, pctText(r.CompliancePercent), target, r.State, r.Met, r.Breached, r.Pending, r.Unknown, r.NotCovered))
		for _, c := range r.Cases {
			if c.Outcome != sre.OutcomeBreached && c.Outcome != sre.OutcomePending {
				continue
			}
			var ts []string
			for _, t := range c.Timers {
				ts = append(ts, fmt.Sprintf("%s %.0f of %.0f minutes %s", t.Name, t.ElapsedSeconds/60, t.LimitSeconds/60, t.Outcome))
			}
			s.Timeline = appendBounded(s.Timeline, maxTimeline, fmt.Sprintf("%s %s case on %s (%s as %s): %s", c.DetectedAt.Format("2006-01-02T15:04Z"), c.Outcome, c.Resource, c.Severity, c.SLASeverity, strings.Join(ts, "; ")))
			if kind, name, ok := strings.Cut(c.Resource, "/"); ok {
				s.Refs = append(s.Refs, domain.ResourceRef{Cluster: c.Cluster, Kind: kind, Namespace: c.Namespace, Name: name})
			}
		}
	}
	return *s
}

func pctText(p *float64) string {
	if p == nil {
		return "unknown (no traffic or no data)"
	}
	return fmt.Sprintf("%.4f%%", *p)
}

func qualityText(q sre.DataQuality) string {
	var parts []string
	add := func(n int, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, what))
		}
	}
	add(q.InvalidPoints, "invalid points")
	add(q.OffGridPoints, "off-grid points")
	add(q.DuplicatePoints, "duplicate points")
	add(q.ClampedPoints, "capped points")
	add(q.NoTrafficSteps, "steps without traffic")
	add(q.Cases, "cases")
	add(q.SkippedEpisodes, "skipped episodes")
	if q.Truncated {
		parts = append(parts, "case list truncated")
	}
	return strings.Join(parts, ", ")
}
