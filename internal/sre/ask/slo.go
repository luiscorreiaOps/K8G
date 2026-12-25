package ask

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// FromSLO is the data of an evaluated SLO (internal/sre.EvaluateSLO): its
// objective, window, attainment, budget, burn rates, alert states,
// forecast, coverage and data quality. The declared PromQL is not sent,
// the SLO is named "slo-1" (SLOPseudonyms; a name can carry a customer),
// and a read error is sent only as its class (ReadErrorClass): the
// figures are what the question is about.
func FromSLO(st sre.SLOStatus) Subject {
	s := newSubject(KindSLO, "SLO "+sloLabel(1), "slo:"+st.Name+":"+st.WindowEnd.Format("20060102T150405"), domain.Bundle{})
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
		s.fact("read error", ReadErrorClass(st.Error))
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
// they are, and the SLA and its SLOs only as "sla-1", "slo-1", "slo-2"
// (SLAPseudonyms), since a name such as customer-a-gold names the party;
// breached cases are sent by resource, which a model outside this machine
// receives pseudonymized (Refs). A read error is sent only as its class.
func FromSLA(st sre.SLAStatus) Subject {
	slos := slaSLOLabels(st)
	s := newSubject(KindSLA, "SLA "+slaLabel+" "+st.Period.Label, "sla:"+st.Name+":"+st.Period.Label, domain.Bundle{})
	s.fact("party", "party-1")
	s.fact("owner", "person-1")
	s.fact("service", st.Service)
	s.fact("period", st.Period.Label+" in "+st.Timezone+", "+map[bool]string{true: "ended", false: "running"}[st.Final])
	s.fact("state", st.State)
	s.fact("maintenance", fmt.Sprintf("%.0f minutes so far of %.0f planned, excluded", st.Maintenance.Seconds/60, st.Maintenance.PlannedSeconds/60))
	for _, a := range st.Availability {
		for _, r := range a.Results {
			line := fmt.Sprintf("availability target %g%% over SLO %s (%s): %s; attainment %s, coverage %.2f%%, downtime %.1f of %.1f allowed minutes, %.1f minutes left, unknown %.1f minutes",
				a.Target, slos[r.SLO], r.SLI, r.State, pctText(r.AttainmentPercent), r.CoveragePercent, r.DowntimeSeconds/60, r.AllowedDowntimeSeconds/60, r.RemainingDowntimeMinutes, r.UnknownSeconds/60)
			if r.RecentErrorRatio != nil && r.ProjectedDowntimeSeconds != nil {
				line += fmt.Sprintf(", last-hour error ratio %.6g projects %.1f minutes by the period end", *r.RecentErrorRatio, *r.ProjectedDowntimeSeconds/60)
			}
			if r.Error != "" {
				line += ", read error: " + ReadErrorClass(r.Error)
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

// Pseudonyms of SRE declarations in a subject.
const slaLabel = "sla-1"

func sloLabel(n int) string { return fmt.Sprintf("slo-%d", n) }

// slaSLOLabels names the SLOs of st's availability commitments slo-1,
// slo-2, ... in order of first appearance.
func slaSLOLabels(st sre.SLAStatus) map[string]string {
	labels := map[string]string{}
	for _, a := range st.Availability {
		for _, r := range a.Results {
			if _, ok := labels[r.SLO]; !ok {
				labels[r.SLO] = sloLabel(len(labels) + 1)
			}
		}
	}
	return labels
}

// SLOPseudonyms maps the pseudonym FromSLO sends to the SLO's name, for
// RestoreNames.
func SLOPseudonyms(st sre.SLOStatus) map[string]string {
	return map[string]string{sloLabel(1): st.Name}
}

// SLAPseudonyms maps the pseudonyms FromSLA sends (sla-1, slo-1, ...) to
// the declared names, for RestoreNames.
func SLAPseudonyms(st sre.SLAStatus) map[string]string {
	out := map[string]string{slaLabel: st.Name}
	for name, label := range slaSLOLabels(st) {
		out[label] = name
	}
	return out
}

// RestoreNames puts the declared names back in a validated answer, on
// this machine, where it names a pseudonym of names (SLOPseudonyms,
// SLAPseudonyms) as a whole token: "slo-1" becomes the SLO's name, never
// "slo-10". The names are declaration names (lowercase letters, digits
// and -), so nothing the restore adds can change what was validated.
func RestoreNames(a Answer, names map[string]string) Answer {
	a.Target = restoreTokens(a.Target, names)
	lines := make([]string, len(a.Lines))
	for i, l := range a.Lines {
		lines[i] = restoreTokens(l, names)
	}
	a.Lines = lines
	return a
}

// restoreTokens replaces, in one pass, each whole token of text (a run of
// letters, digits, - and _) that is a key of names by its value. One pass
// means a restored name is never read again, so a declared name that
// looks like another pseudonym ("slo-2") stays as it is.
func restoreTokens(text string, names map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(text); {
		if !tokenByte(text[i]) {
			b.WriteByte(text[i])
			i++
			continue
		}
		j := i
		for j < len(text) && tokenByte(text[j]) {
			j++
		}
		if name, ok := names[text[i:j]]; ok {
			b.WriteString(name)
		} else {
			b.WriteString(text[i:j])
		}
		i = j
	}
	return b.String()
}

func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// Read error classes: the only part of a read error a question sends.
// Prometheus and database errors can quote label sets and values (a
// duplicate-series error lists the series' labels, customer names
// included), so their text stays on this machine.
const (
	ReadErrorTimeout     = "timeout"
	ReadErrorUnreachable = "unreachable"
	ReadErrorBadQuery    = "bad query"
	ReadErrorNoData      = "no data"
)

// ReadErrorClass is the fixed class of an SLI read error message
// (internal/cli's 'cannot read the SLI from Prometheus: ...' or 'cannot
// read cases: ...'): timeout, unreachable, bad query or no data.
func ReadErrorClass(msg string) string {
	m := strings.ToLower(msg)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(m, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("deadline exceeded", "timeout", "timed out"):
		return ReadErrorTimeout
	case has("no data", "no series"):
		return ReadErrorNoData
	case has("query failed", "bad_data", "parse error", "series, more than", "series: a latency", "expected a range", "steps of", "malformed", "invalid prometheus response", "invalid matrix", "unsupported result", "not a prometheus sli"):
		return ReadErrorBadQuery
	}
	return ReadErrorUnreachable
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
	add(q.BadAbsentSteps, "steps with no bad series (read as 0 bad)")
	add(q.Cases, "cases")
	add(q.SkippedEpisodes, "skipped episodes")
	if q.Truncated {
		parts = append(parts, "case list truncated")
	}
	return strings.Join(parts, ", ")
}
