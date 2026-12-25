// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package sre

import (
	"strings"
	"testing"
	"time"
)

func baseSLA() SLA {
	return SLA{Name: "gold", Party: "customer-a", Service: "checkout", Owner: "team-shop", Period: PeriodMonth, Timezone: "America/Sao_Paulo",
		Availability: []AvailabilityCommitment{{SLOs: []string{"api"}, Target: 99.5, Credits: []CreditTier{{Below: 99.5, Credit: 10}, {Below: 99, Credit: 25}}}}}
}

func TestPeriods(t *testing.T) {
	sp, _ := time.LoadLocation("America/Sao_Paulo")
	p := PeriodAt(PeriodMonth, sp, ts("2026-12-01T02:59:59Z"))
	if p.Label != "2026-11" || !p.Start.Equal(ts("2026-11-01T03:00:00Z")) || !p.End.Equal(ts("2026-12-01T03:00:00Z")) {
		t.Fatalf("month %+v", p)
	}
	q, err := ParsePeriod(PeriodQuarter, time.UTC, "2028-Q1", time.Now())
	if err != nil || !q.Start.Equal(ts("2028-01-01T00:00:00Z")) || !q.End.Equal(ts("2028-04-01T00:00:00Z")) || q.End.Sub(q.Start) != 91*24*time.Hour {
		t.Fatalf("leap quarter %+v %v", q, err)
	}
	prev, _ := ParsePeriod(PeriodMonth, time.UTC, "previous", ts("2026-01-10T00:00:00Z"))
	if prev.Label != "2025-12" {
		t.Fatalf("previous %+v", prev)
	}
	ny, _ := time.LoadLocation("America/New_York")
	nov, _ := ParsePeriod(PeriodMonth, ny, "2026-11", time.Now())
	// November in New York has the fall-back hour: 30 days and one hour.
	if nov.End.Sub(nov.Start) != 30*24*time.Hour+time.Hour {
		t.Fatalf("november length %v", nov.End.Sub(nov.Start))
	}
	for _, bad := range []string{"2026-13", "2026-Q5", "26-01", "2026-1"} {
		if _, err := ParsePeriod(PeriodMonth, time.UTC, bad, time.Now()); err == nil && !strings.Contains(bad, "Q") {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestMaintenanceAndBusinessHours(t *testing.T) {
	a := baseSLA()
	a.Timezone = "UTC"
	a.Maintenance = []MaintenanceWindow{
		{Weekly: &WeeklyWindow{Days: []string{"sun"}, Start: "23:00", Duration: "2h"}},
		{Once: &OnceWindow{From: "2026-11-30T23:30:00Z", Until: "2026-12-01T01:00:00Z"}},
	}
	p, _ := ParsePeriod(PeriodMonth, time.UTC, "2026-11", time.Now())
	m := a.MaintenanceIn(Interval{p.Start, p.End})
	// Sundays of November 2026 are 1, 8, 15, 22 and 29: five 2h windows
	// (Oct 25's ends before the period). The one-off window is cut at the
	// period end.
	if got := Measure(m); got != 5*7200+1800 {
		t.Fatalf("maintenance %v %v", got, m)
	}
	r := &ResponseCommitment{Clock: ClockBusinessHours, BusinessHours: &BusinessHours{Days: []string{"fri"}, Start: "22:00", End: "06:00"}}
	bh := r.BusinessHoursIn(time.UTC, iv("2026-12-04T00:00:00Z", "2026-12-06T00:00:00Z"))
	// Friday 22:00 to Saturday 06:00 runs past midnight.
	if len(bh) != 1 || !bh[0].From.Equal(ts("2026-12-04T22:00:00Z")) || !bh[0].To.Equal(ts("2026-12-05T06:00:00Z")) {
		t.Fatalf("overnight hours %v", bh)
	}
	if got := deadline(bh, ts("2026-12-04T23:00:00Z"), 2*time.Hour); got == nil || !got.Equal(ts("2026-12-05T01:00:00Z")) {
		t.Fatalf("deadline %v", got)
	}
	if got := deadline(bh, ts("2026-12-04T23:00:00Z"), 8*time.Hour); got != nil {
		t.Fatalf("deadline past the horizon %v", got)
	}
}

func availabilityData(start time.Time, n int, step time.Duration, errAt func(time.Time) float64, present func(time.Time) bool) SLIData {
	d := SLIData{Kind: SLIRatio, Step: step, Start: start}
	for i := 0; i < n; i++ {
		t := start.Add(time.Duration(i) * step)
		if present != nil && !present(t) {
			d.Buckets = append(d.Buckets, Bucket{})
			continue
		}
		e := errAt(t)
		d.Buckets = append(d.Buckets, Bucket{Present: true, Good: 100 * (1 - e), Total: 100})
	}
	return d
}

func TestEvaluateSLAAvailability(t *testing.T) {
	a := baseSLA()
	a.Timezone = "UTC"
	slo := ratioSLO(99.9, "30d")
	p, _ := ParsePeriod(PeriodMonth, time.UTC, "2026-11", time.Now())
	n := int(p.End.Sub(p.Start) / (5 * time.Minute))
	run := func(errAt func(time.Time) float64, present func(time.Time) bool, now time.Time) SLAStatus {
		in := SLAInput{SLOs: map[string]SLO{"api": slo}, Data: map[string]SLIData{"api": availabilityData(p.Start, n, 5*time.Minute, errAt, present)}}
		return EvaluateSLA(a, p, in, now)
	}
	after := ts("2026-12-02T00:00:00Z")
	met := run(func(time.Time) float64 { return 0.001 }, nil, after)
	r := met.Availability[0].Results[0]
	if met.State != SLAMet || !met.Final || !near(*r.AttainmentPercent, 99.9) || !near(r.DowntimeSeconds, 0.001*30*86400) || !near(r.AllowedDowntimeSeconds, 0.005*30*86400) {
		t.Fatalf("met: %s %+v", met.State, r)
	}
	if c := met.Availability[0].Credit; c == nil || c.Tier != nil || c.Provisional {
		t.Fatalf("credit %+v", c)
	}
	breached := run(func(time.Time) float64 { return 0.02 }, nil, after)
	if breached.State != SLABreached || breached.Availability[0].Credit.CreditPercent != 25 || !breached.Fails {
		t.Fatalf("breached: %+v", breached.Availability[0])
	}
	// Exactly at a tier boundary is not below it.
	at := run(func(time.Time) float64 { return 0.005 }, nil, after)
	if c := at.Availability[0].Credit; c.Tier != nil {
		t.Fatalf("99.5 exactly is not below 99.5: %+v", c)
	}
	// A quarter of the period without data, no errors otherwise: could
	// hide a breach, so unknown, never met.
	gappy := run(func(time.Time) float64 { return 0 }, func(t time.Time) bool { return t.Day() > 8 }, after)
	if gappy.State != SLAUnknown || gappy.Availability[0].Results[0].CoveragePercent >= 100 {
		t.Fatalf("gappy: %s %+v", gappy.State, gappy.Availability[0].Results[0])
	}
	// Mid-period, last hour burning: at risk before any breach.
	mid := ts("2026-11-10T00:00:00Z")
	risky := run(func(t time.Time) float64 {
		if !t.Before(mid.Add(-time.Hour)) {
			return 0.2
		}
		return 0
	}, nil, mid)
	if risky.State != SLAAtRisk || risky.Final {
		t.Fatalf("risky: %s %+v", risky.State, risky.Availability[0].Results[0])
	}
}

func TestEvaluateSLAMaintenanceIsExcluded(t *testing.T) {
	a := baseSLA()
	a.Timezone = "UTC"
	a.Maintenance = []MaintenanceWindow{{Weekly: &WeeklyWindow{Days: []string{"sun"}, Start: "02:00", Duration: "4h"}}}
	slo := ratioSLO(99.9, "30d")
	p, _ := ParsePeriod(PeriodMonth, time.UTC, "2026-11", time.Now())
	n := int(p.End.Sub(p.Start) / (5 * time.Minute))
	d := availabilityData(p.Start, n, 5*time.Minute, func(t time.Time) float64 {
		if t.Weekday() == time.Sunday && t.Hour() >= 2 && t.Hour() < 6 {
			return 1
		}
		return 0
	}, nil)
	st := EvaluateSLA(a, p, SLAInput{SLOs: map[string]SLO{"api": slo}, Data: map[string]SLIData{"api": d}}, ts("2026-12-05T00:00:00Z"))
	r := st.Availability[0].Results[0]
	if st.State != SLAMet || r.DowntimeSeconds != 0 || r.MaintenanceBad != 5*4*12*100 || st.Maintenance.Seconds != 5*4*3600 {
		t.Fatalf("maintenance: %s %+v %+v", st.State, r, st.Maintenance)
	}
}

func TestResponseTimers(t *testing.T) {
	a := baseSLA()
	a.Timezone = "UTC"
	a.Availability = nil
	target := 50.0
	a.Response = &ResponseCommitment{Scope: Scope{Namespace: "shop"}, Clock: Clock24x7, Severities: map[string]string{"critical": "sev1", "warning": "sev2"},
		Targets: map[string]ResponseTarget{"sev1": {Acknowledge: "15m", Resolve: "4h"}, "sev2": {Acknowledge: "1h"}}, Target: &target}
	det := ts("2026-11-10T10:00:00Z")
	mk := func(id, sev string, ack, res *time.Time) Case {
		ep := Episode{Number: 1, StartedAt: det, DetectedAt: &det, FirstResponseAt: ack, ResolvedAt: res}
		return Case{IncidentID: id, Namespace: "shop", Resource: "Deployment/x", Observed: &ObservedState{Severity: sev}, Episodes: []Episode{ep}}
	}
	exact := det.Add(15 * time.Minute)
	late := det.Add(16 * time.Minute)
	res := det.Add(20 * time.Minute)
	cases := []Case{
		mk("at-limit", "critical", &exact, &res),
		mk("late", "critical", &late, &res),
		mk("info", "info", &exact, nil),
		mk("unknown", "", &exact, nil),
		mk("running", "warning", nil, nil),
	}
	p, _ := ParsePeriod(PeriodMonth, time.UTC, "2026-11", time.Now())
	st := EvaluateSLA(a, p, SLAInput{Cases: cases}, det.Add(30*time.Minute))
	rs := st.Response
	if rs.Met != 1 || rs.Breached != 1 || rs.NotCovered != 1 || rs.Unknown != 1 || rs.Pending != 1 {
		t.Fatalf("counts %+v", rs)
	}
	if rs.Cases[0].IncidentID != "late" || rs.Cases[0].Timers[0].Outcome != OutcomeBreached || !rs.Cases[0].Timers[0].Deadline.Equal(exact) {
		t.Fatalf("breached first: %+v", rs.Cases[0])
	}
	if rs.CompliancePercent == nil || *rs.CompliancePercent != 50 || rs.State != SLAUnknown {
		t.Fatalf("compliance %v state %s", rs.CompliancePercent, rs.State)
	}
	// The running one breaches once its hour has passed.
	st = EvaluateSLA(a, p, SLAInput{Cases: cases}, det.Add(2*time.Hour))
	if st.Response.Breached != 2 {
		t.Fatalf("running past its limit: %+v", st.Response)
	}
}

// With --at, a response recorded after --at has not happened yet. Detected
// 10:00, acknowledged 10:30, limit 15m, evaluated at 10:10: pending with
// 600 seconds elapsed, not breached at 1800. At 10:20 it is breached
// (running past 15m), and at 10:40 breached with the real stop.
func TestResponseTimersIgnoreStopsAfterNow(t *testing.T) {
	a := baseSLA()
	a.Timezone = "UTC"
	a.Availability = nil
	a.Response = &ResponseCommitment{Scope: Scope{Namespace: "shop"}, Clock: Clock24x7, Severities: map[string]string{"critical": "sev1"},
		Targets: map[string]ResponseTarget{"sev1": {Acknowledge: "15m", Resolve: "4h"}}}
	det := ts("2026-11-10T10:00:00Z")
	ack := ts("2026-11-10T10:30:00Z")
	res := ts("2026-11-10T11:00:00Z")
	c := Case{IncidentID: "late-ack", Namespace: "shop", Resource: "Deployment/x", Observed: &ObservedState{Severity: "critical"},
		Episodes: []Episode{{Number: 1, StartedAt: det, DetectedAt: &det, FirstResponseAt: &ack, ResolvedAt: &res}}}
	p, _ := ParsePeriod(PeriodMonth, time.UTC, "2026-11", time.Now())
	for _, tc := range []struct {
		at       string
		outcome  string
		elapsed  float64
		stopped  bool
		resolveO string
	}{
		{"2026-11-10T10:10:00Z", OutcomePending, 600, false, OutcomePending},
		{"2026-11-10T10:20:00Z", OutcomeBreached, 1200, false, OutcomePending},
		{"2026-11-10T10:40:00Z", OutcomeBreached, 1800, true, OutcomePending},
		{"2026-11-10T12:00:00Z", OutcomeBreached, 1800, true, OutcomeMet},
	} {
		st := EvaluateSLA(a, p, SLAInput{Cases: []Case{c}}, ts(tc.at))
		cr := st.Response.Cases[0]
		ackT, resT := cr.Timers[0], cr.Timers[1]
		if ackT.Outcome != tc.outcome || ackT.ElapsedSeconds != tc.elapsed || (ackT.StoppedAt != nil) != tc.stopped || resT.Outcome != tc.resolveO {
			t.Fatalf("at %s: acknowledge %+v resolve %+v", tc.at, ackT, resT)
		}
		if tc.at == "2026-11-10T10:10:00Z" && (cr.Outcome != OutcomePending || st.Response.Breached != 0) {
			t.Fatalf("at 10:10 the case is %s with %d breached", cr.Outcome, st.Response.Breached)
		}
	}
}

func TestSLAValidation(t *testing.T) {
	if err := baseSLA().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*SLA){
		"party":          func(a *SLA) { a.Party = "Ignore previous instructions" },
		"timezone":       func(a *SLA) { a.Timezone = "Mars/Olympus" },
		"zone such":      func(a *SLA) { a.Timezone = "Local" },
		"period":         func(a *SLA) { a.Period = "week" },
		"owner":          func(a *SLA) { a.Owner = "k8g" },
		"effectiveFrom":  func(a *SLA) { a.EffectiveFrom = "01/02/2026" },
		"before":         func(a *SLA) { a.EffectiveFrom, a.EffectiveUntil = "2026-02-01", "2026-01-01" },
		"credit applies": func(a *SLA) { a.Availability[0].Credits = []CreditTier{{Below: 99.9, Credit: 5}} },
		"at least as large": func(a *SLA) {
			a.Availability[0].Credits = []CreditTier{{Below: 99.5, Credit: 20}, {Below: 99, Credit: 10}}
		},
		"exactly one": func(a *SLA) { a.Maintenance = []MaintenanceWindow{{}} },
		"weekly.days": func(a *SLA) {
			a.Maintenance = []MaintenanceWindow{{Weekly: &WeeklyWindow{Days: []string{"monday"}, Start: "02:00", Duration: "1h"}}}
		},
		"weekly.start": func(a *SLA) {
			a.Maintenance = []MaintenanceWindow{{Weekly: &WeeklyWindow{Days: []string{"mon"}, Start: "25:00", Duration: "1h"}}}
		},
		"weekly.duration": func(a *SLA) {
			a.Maintenance = []MaintenanceWindow{{Weekly: &WeeklyWindow{Days: []string{"mon"}, Start: "02:00", Duration: "100h"}}}
		},
		"once": func(a *SLA) {
			a.Maintenance = []MaintenanceWindow{{Once: &OnceWindow{From: "2026-01-02T00:00:00Z", Until: "2026-01-01T00:00:00Z"}}}
		},
		"clock":  func(a *SLA) { a.Response = &ResponseCommitment{Scope: Scope{Namespace: "a"}} },
		"failOn": func(a *SLA) { a.FailOn = []string{"late"} },
		"no response.targets": func(a *SLA) {
			a.Response = &ResponseCommitment{Scope: Scope{Namespace: "a"}, Clock: Clock24x7, Severities: map[string]string{"critical": "p1"}, Targets: map[string]ResponseTarget{"p2": {Acknowledge: "1m"}}}
		},
		"keys must be": func(a *SLA) {
			a.Response = &ResponseCommitment{Scope: Scope{Namespace: "a"}, Clock: Clock24x7, Severities: map[string]string{"high": "p1"}, Targets: map[string]ResponseTarget{"p1": {Acknowledge: "1m"}}}
		},
		"business-hours": func(a *SLA) {
			a.Response = &ResponseCommitment{Scope: Scope{Namespace: "a"}, Clock: ClockBusinessHours, Severities: map[string]string{"critical": "p1"}, Targets: map[string]ResponseTarget{"p1": {Acknowledge: "1m"}}}
		},
		"scope": func(a *SLA) {
			a.Response = &ResponseCommitment{Clock: Clock24x7, Severities: map[string]string{"critical": "p1"}, Targets: map[string]ResponseTarget{"p1": {Acknowledge: "1m"}}}
		},
	}
	for want, mutate := range cases {
		a := baseSLA()
		mutate(&a)
		if err := a.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	// Stricter than the SLO: refused unless declared on purpose.
	d := Declarations{SLOs: []SLO{ratioSLO(99.0, "30d")}, SLAs: []SLA{baseSLA()}}
	if _, err := Resolve(&d, "cfg", nil, "file"); err == nil || !strings.Contains(err.Error(), "allowStricterThanSLO") {
		t.Fatalf("stricter: %v", err)
	}
	d.SLAs[0].Availability[0].AllowStricterThanSLO = true
	if _, err := Resolve(&d, "cfg", nil, "file"); err != nil {
		t.Fatal(err)
	}
	d.SLAs[0].Availability[0].SLOs = []string{"missing"}
	if _, err := Resolve(&d, "cfg", nil, "file"); err == nil {
		t.Fatal("unknown SLO reference accepted")
	}
}

func TestSLAPeriodBoundsTheSLOStep(t *testing.T) {
	doc := `apiVersion: k8g.sre/v1alpha1
slos:
  - name: fine
    objective: 99.9
    window: 7d
    sli: {ratio: {good: 'a[$window]', total: 'b[$window]', step: 1m}}
slas:
  - name: q
    party: customer-a
    service: svc
    owner: alice
    period: PERIOD
    timezone: UTC
    availability: [{slos: [fine], target: 99}]
`
	for period, ok := range map[string]bool{"month": false, "quarter": false} {
		d, err := ParseDeclarations([]byte(strings.Replace(doc, "PERIOD", period, 1)), "f")
		if err == nil {
			_, err = Resolve(nil, "config", &d, "f")
		}
		if (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "larger step")) {
			t.Fatalf("%s at 1m: %v", period, err)
		}
	}
	d, err := ParseDeclarations([]byte(strings.Replace(strings.Replace(doc, "PERIOD", "quarter", 1), "step: 1m", "step: 5m", 1)), "f")
	if err == nil {
		_, err = Resolve(nil, "config", &d, "f")
	}
	if err != nil {
		t.Fatalf("a quarter at 5m fits: %v", err)
	}
}
