package sre

import (
	"math"
	"strings"
	"testing"
	"time"
)

func ratioSLO(obj float64, window string) SLO {
	return SLO{Name: "api", Objective: obj, Window: window, SLI: SLI{Ratio: &RatioSLI{Good: `sum(increase(ok[$window]))`, Total: `sum(increase(all[$window]))`}}}
}

// series fills the buckets of s's fetch range at now with total events per
// step and an error ratio from errAt; present says which steps have data.
func series(s SLO, now time.Time, total float64, errAt func(time.Time) float64, present func(time.Time) bool) SLIData {
	fr := s.FetchRange(now)
	step := s.SLI.Step()
	d := SLIData{Kind: s.SLI.Kind(), Step: step, Start: fr.From}
	for t := fr.From; t.Before(fr.To); t = t.Add(step) {
		if present != nil && !present(t) {
			d.Buckets = append(d.Buckets, Bucket{})
			continue
		}
		e := errAt(t)
		d.Buckets = append(d.Buckets, Bucket{Present: true, Good: total * (1 - e), Total: total})
	}
	return d
}

func near(a, b float64) bool { return math.Abs(a-b) <= 1e-9*math.Max(1, math.Abs(b)) }

func TestEvaluateSLOSteadyBurn(t *testing.T) {
	now := ts("2026-12-15T12:02:30Z")
	s := ratioSLO(99.9, "30d")
	st := EvaluateSLO(s, series(s, now, 1000, func(time.Time) float64 { return 0.0005 }, nil), now)
	if !st.WindowEnd.Equal(ts("2026-12-15T12:00:00Z")) || !st.WindowStart.Equal(ts("2026-11-15T12:00:00Z")) {
		t.Fatalf("window %s..%s", st.WindowStart, st.WindowEnd)
	}
	if st.State != StateOK || !near(*st.AttainmentPercent, 99.95) || !near(*st.Budget.ConsumedPercent, 50) {
		t.Fatalf("state %s att %v consumed %v", st.State, *st.AttainmentPercent, *st.Budget.ConsumedPercent)
	}
	for _, b := range st.BurnRates {
		if b.BurnRate == nil || !near(*b.BurnRate, 0.5) || b.CoveragePercent != 100 {
			t.Fatalf("burn %s = %v", b.Window, b.BurnRate)
		}
	}
	if st.Forecast.State != ForecastNone {
		t.Fatalf("a rolling window at burn 0.5 is not forecast to run out: %+v", st.Forecast)
	}
	if st.Coverage.Percent != 100 || st.Coverage.GapCount != 0 {
		t.Fatalf("coverage %+v", st.Coverage)
	}
}

func TestEvaluateSLOFastBurnPagesAndForecasts(t *testing.T) {
	now := ts("2026-12-15T12:00:00Z")
	s := ratioSLO(99.9, "30d")
	outage := now.Add(-50 * time.Minute)
	st := EvaluateSLO(s, series(s, now, 1000, func(t time.Time) float64 {
		if !t.Before(outage) {
			return 0.05
		}
		return 0
	}, nil), now)
	var page *BurnAlert
	for i := range st.Alerts {
		if st.Alerts[i].Name == "page-1h" {
			page = &st.Alerts[i]
		}
	}
	// 50 of the last 60 minutes at 5% errors: the 1h burn is 0.05*50/60/0.001.
	if page == nil || page.State != AlertFiring || !near(*page.LongBurn, 0.05*50/60/s.Budget()) || !near(page.Threshold, 14.4) {
		t.Fatalf("page alert %+v", page)
	}
	if st.State != StateAtRisk || st.Forecast.State != ForecastAt {
		t.Fatalf("state %s forecast %+v", st.State, st.Forecast)
	}
	want := (*st.Budget.RemainingPercent / 100) * 30 * 86400 / *page.LongBurn
	if !near(*st.Forecast.SecondsLeft, want) {
		t.Fatalf("forecast %v want %v", *st.Forecast.SecondsLeft, want)
	}
}

func TestEvaluateSLOGapsAreNotGood(t *testing.T) {
	now := ts("2026-12-15T12:00:00Z")
	s := ratioSLO(99.9, "7d")
	st := EvaluateSLO(s, series(s, now, 10, func(time.Time) float64 { return 0.01 }, func(t time.Time) bool { return t.Hour()%2 == 0 }), now)
	if !near(st.Coverage.Percent, 50) || st.Coverage.GapCount == 0 || len(st.Coverage.Gaps) > MaxGaps {
		t.Fatalf("coverage %+v", st.Coverage)
	}
	// The gaps are neither good nor bad: attainment is that of the data.
	if !near(*st.AttainmentPercent, 99) || st.State != StateExhausted {
		t.Fatalf("attainment %v state %s", *st.AttainmentPercent, st.State)
	}
}

func TestEvaluateSLONoDataAndZeroTraffic(t *testing.T) {
	now := ts("2026-12-15T12:00:00Z")
	s := ratioSLO(99, "28d")
	st := EvaluateSLO(s, SLIData{Kind: SLIRatio, Step: 5 * time.Minute, Start: s.FetchRange(now).From}, now)
	if st.State != StateNoData || st.AttainmentPercent != nil || st.Coverage.Percent != 0 || st.Forecast.State != ForecastUnknown {
		t.Fatalf("no data: %+v", st)
	}
	zero := EvaluateSLO(s, series(s, now, 0, func(time.Time) float64 { return 0 }, nil), now)
	if zero.State != StateNoData || zero.Coverage.Percent != 100 || zero.BurnRates[0].Unavailable != "no traffic" {
		t.Fatalf("zero traffic: %+v", zero)
	}
}

func TestCalendarMonthScalesThresholds(t *testing.T) {
	now := ts("2026-12-20T00:00:00Z")
	s := ratioSLO(99.5, WindowCalendarMonth)
	st := EvaluateSLO(s, series(s, now, 100, func(time.Time) float64 { return 0 }, nil), now)
	if !st.WindowStart.Equal(ts("2026-12-01T00:00:00Z")) {
		t.Fatalf("window start %s", st.WindowStart)
	}
	// December has 31 days: 2% of the budget in 1h is a burn of 14.88.
	if !near(st.Alerts[0].Threshold, 0.02*31*24) || !near(st.Alerts[3].Threshold, 0.1*31*24/72) {
		t.Fatalf("thresholds %v %v", st.Alerts[0].Threshold, st.Alerts[3].Threshold)
	}
}

func TestPartialStepCountsInProportion(t *testing.T) {
	d := SLIData{Kind: SLIRatio, Step: 10 * time.Minute, Start: ts("2026-01-01T00:00:00Z"), Buckets: []Bucket{{Present: true, Good: 90, Total: 100}, {Present: true, Good: 100, Total: 100}}}
	got := d.Tally([]Interval{iv("2026-01-01T00:05:00Z", "2026-01-01T00:20:00Z")})
	if !near(got.Total, 150) || !near(got.Good, 145) || !near(got.Covered, 900) || !near(got.Expected, 900) {
		t.Fatalf("tally %+v", got)
	}
	// Outside the buckets is expected and not covered.
	got = d.Tally([]Interval{iv("2026-01-01T00:15:00Z", "2026-01-01T00:30:00Z")})
	if !near(got.Coverage(), 1.0/3) {
		t.Fatalf("coverage %v", got.Coverage())
	}
}

func TestBurnWindowsTheStepCannotServe(t *testing.T) {
	now := ts("2026-12-15T12:00:00Z")
	s := ratioSLO(99.9, "30d")
	s.SLI.Ratio.Step = "15m"
	st := EvaluateSLO(s, series(s, now, 10, func(time.Time) float64 { return 0 }, nil), now)
	if st.BurnRates[0].BurnRate != nil || !strings.Contains(st.BurnRates[0].Unavailable, "15m") || st.Alerts[0].State != AlertNoData || st.Alerts[1].State != AlertOK {
		t.Fatalf("5m with a 15m step: %+v %+v", st.BurnRates[0], st.Alerts[0])
	}
}

func TestSLOValidation(t *testing.T) {
	ok := ratioSLO(99.9, "28d")
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*SLO){
		"objective":           func(s *SLO) { s.Objective = 100 },
		"must be between":     func(s *SLO) { s.Objective = 20 },
		"window":              func(s *SLO) { s.Window = "4w" },
		"exactly one":         func(s *SLO) { s.SLI.Latency = &LatencySLI{Query: "x[$window]", Threshold: "1s"} },
		"good and bad":        func(s *SLO) { s.SLI.Ratio.Bad = "y[$window]" },
		"must use $window":    func(s *SLO) { s.SLI.Ratio.Total = "sum(rate(all[5m]))" },
		"no $ variable":       func(s *SLO) { s.SLI.Ratio.Total = "sum(rate(all[$window])) / $__rate_interval" },
		"control":             func(s *SLO) { s.SLI.Ratio.Total = "sum(rate(all[$window]))\x1b[2J" },
		"step":                func(s *SLO) { s.SLI.Ratio.Step = "2m" },
		"more than":           func(s *SLO) { s.Window = "90d"; s.SLI.Ratio.Step = "1m" },
		"name":                func(s *SLO) { s.Name = "Bad Name" },
		"secret":              func(s *SLO) { s.Description = "token ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
		"at most 2000":        func(s *SLO) { s.SLI.Ratio.Total = strings.Repeat("x", 2001) + "$window" },
		"threshold":           func(s *SLO) { s.SLI = SLI{Latency: &LatencySLI{Query: "q[$window]", Threshold: "-1s"}} },
		"watchedSince":        func(s *SLO) { s.SLI = SLI{Incidents: &IncidentSLI{Namespace: "shop"}} },
		"namespace, resource": func(s *SLO) { s.SLI = SLI{Incidents: &IncidentSLI{WatchedSince: "2026-01-01T00:00:00Z"}} },
		"Kind/name": func(s *SLO) {
			s.SLI = SLI{Incidents: &IncidentSLI{Resource: "checkout", WatchedSince: "2026-01-01T00:00:00Z"}}
		},
		"minSeverity must": func(s *SLO) {
			s.SLI = SLI{Incidents: &IncidentSLI{Namespace: "a", MinSeverity: "high", WatchedSince: "2026-01-01T00:00:00Z"}}
		},
		"must be a namespace": func(s *SLO) {
			s.SLI = SLI{Incidents: &IncidentSLI{Namespace: "A_B", WatchedSince: "2026-01-01T00:00:00Z"}}
		},
		"start must be detected or": func(s *SLO) {
			s.SLI = SLI{Incidents: &IncidentSLI{Namespace: "a", Start: "first", WatchedSince: "2026-01-01T00:00:00Z"}}
		},
	}
	for want, mutate := range cases {
		s := ratioSLO(99.9, "28d")
		mutate(&s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestDeclarationsParseAndResolve(t *testing.T) {
	file := `apiVersion: k8g.sre/v1alpha1
slos:
  - name: api
    objective: 99.9
    window: 30d
    sli:
      ratio: {good: 'sum(increase(ok[$window]))', total: 'sum(increase(all[$window]))'}
`
	d, err := ParseDeclarations([]byte(file), "f")
	if err != nil || len(d.SLOs) != 1 {
		t.Fatalf("%v %+v", err, d)
	}
	for name, bad := range map[string]string{
		"unknown field": strings.Replace(file, "window: 30d", "window: 30d\n    windw: 1d", 1),
		"duplicate key": strings.Replace(file, "window: 30d", "window: 30d\n    window: 28d", 1),
		"apiVersion":    strings.Replace(file, "k8g.sre/v1alpha1", "v2", 1),
		"string number": strings.Replace(file, "99.9", `"99.9"`, 1),
		"json dup":      `{"apiVersion":"k8g.sre/v1alpha1","slos":[],"slos":[]}`,
		"two docs":      `{"apiVersion":"k8g.sre/v1alpha1"} {"apiVersion":"k8g.sre/v1alpha1"}`,
	} {
		if _, err := ParseDeclarations([]byte(bad), "f"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseDeclarations([]byte(strings.Repeat(" ", MaxDeclarationBytes+1)), "f"); err == nil {
		t.Error("oversized file accepted")
	}
	if _, err := Resolve(&d, "cfg", &d, "file"); err == nil || !strings.Contains(err.Error(), "both cfg and file") {
		t.Errorf("slos in both: %v", err)
	}
	p1, p2 := &PrometheusSource{URL: "https://a:9090"}, &PrometheusSource{URL: "https://b:9090"}
	if _, err := Resolve(&Declarations{Prometheus: p1}, "cfg", &Declarations{Prometheus: p2}, "file"); err == nil {
		t.Error("conflicting prometheus accepted")
	}
	if _, err := Resolve(&Declarations{Prometheus: p1}, "cfg", &Declarations{Prometheus: &PrometheusSource{URL: "https://a:9090"}}, "file"); err != nil {
		t.Errorf("same prometheus refused: %v", err)
	}
	for _, u := range []string{"ftp://x", "https://user:pw@x", "https://x/?q=1", "https://", "http://x y"} {
		if ValidPrometheusURL(u) == nil {
			t.Errorf("url %q accepted", u)
		}
	}
}

func TestIncidentData(t *testing.T) {
	now := ts("2026-12-10T12:00:00Z")
	mk := func(id, cluster, ns, res, sev string, eps ...[2]string) Case {
		c := Case{IncidentID: id, Cluster: cluster, Namespace: ns, Resource: res, Observed: &ObservedState{Severity: sev}}
		for i, e := range eps {
			start := ts(e[0])
			ep := Episode{Number: i + 1, StartedAt: start, DetectedAt: &start}
			if e[1] != "" {
				end := ts(e[1])
				ep.EndedAt = &end
			}
			c.Episodes = append(c.Episodes, ep)
		}
		return c
	}
	cases := []Case{
		mk("a", "c1", "shop", "Deployment/checkout", "critical", [2]string{"2026-12-10T08:00:00Z", "2026-12-10T09:00:00Z"}, [2]string{"2026-12-10T11:30:00Z", ""}),
		mk("b", "c2", "shop", "Deployment/checkout", "warning", [2]string{"2026-12-10T08:30:00Z", "2026-12-10T09:30:00Z"}),
		mk("c", "c1", "shop", "Deployment/other", "critical", [2]string{"2026-12-10T00:00:00Z", "2026-12-10T12:00:00Z"}),
		// Clocks disagreeing: ends before it starts.
		mk("d", "c1", "shop", "Deployment/checkout", "critical", [2]string{"2026-12-10T10:00:00Z", "2026-12-10T09:00:00Z"}),
		mk("e", "c1", "shop", "Deployment/checkout", "", [2]string{"2026-12-10T10:00:00Z", "2026-12-10T10:10:00Z"}),
	}
	sli := IncidentSLI{Namespace: "shop", Resource: "deployment/checkout", WatchedSince: "2026-12-10T06:00:00Z"}
	fetch := iv("2026-12-10T00:00:00Z", "2026-12-10T12:00:00Z")
	d := IncidentData(sli, cases, false, fetch, now)
	// a and b overlap 08:30-09:00: union 08:00-09:30 plus 11:30-12:00 and e's 10 minutes.
	if got := Measure(d.Bad); got != 2*3600+600 || d.Quality.Clusters != 2 || d.Quality.SkippedEpisodes != 1 {
		t.Fatalf("bad %v quality %+v", got, d.Quality)
	}
	tl := d.Tally([]Interval{fetch})
	if tl.Expected != 12*3600 || tl.Covered != 6*3600 || tl.Bad != 2*3600+600 {
		t.Fatalf("tally %+v", tl)
	}
	sli.MinSeverity, sli.Cluster = "critical", "c1"
	d = IncidentData(sli, cases, false, fetch, now)
	if got := Measure(d.Bad); got != 3600+1800 || d.Quality.UnknownSeverity != 1 {
		t.Fatalf("critical c1: %v %+v", got, d.Quality)
	}
}

func TestKeysAreCaseSensitive(t *testing.T) {
	doc := "apiVersion: k8g.sre/v1alpha1\nslos:\n  - name: a\n    objective: 99.9\n    window: 30d\n    Window: 7d\n    sli: {ratio: {good: 'a[$window]', total: 'b[$window]'}}\n"
	if _, err := ParseDeclarations([]byte(doc), "f"); err == nil || !strings.Contains(err.Error(), "case-sensitive") {
		t.Fatalf("a differently cased key overrode another: %v", err)
	}
	if err := CheckKeys([]byte(`{"slas":[{"response":{"targets":{"Sev1":{"Acknowledge":"1m"}}}}]}`)); err == nil {
		t.Fatal("a cased key under a map value was accepted")
	}
	if err := CheckKeys([]byte(`{"slas":[{"response":{"severities":{"critical":"Sev1"},"targets":{"Sev1":{"acknowledge":"1m"}}}}]}`)); err != nil {
		t.Fatalf("map keys are free: %v", err)
	}
}
