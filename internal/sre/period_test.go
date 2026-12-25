package sre

import (
	"strings"
	"testing"
	"time"
)

func TestParseReportPeriod(t *testing.T) {
	now := ts("2026-12-25T14:37:42Z")
	sp, _ := time.LoadLocation("America/Sao_Paulo")
	for _, c := range []struct {
		spec     string
		loc      *time.Location
		from, to string
		label    string
	}{
		{"24h", nil, "2026-12-24T14:37:00Z", "2026-12-25T14:37:00Z", "last 24h"},
		{"7d", nil, "2026-12-18T14:37:00Z", "2026-12-25T14:37:00Z", "last 7d"},
		{"93d", nil, "2026-09-23T14:37:00Z", "2026-12-25T14:37:00Z", "last 93d"},
		{"today", nil, "2026-12-25T00:00:00Z", "2026-12-25T14:37:00Z", "today"},
		{"today", sp, "2026-12-25T03:00:00Z", "2026-12-25T14:37:00Z", "today"},
		{"month", nil, "2026-12-01T00:00:00Z", "2026-12-25T14:37:00Z", "December 2026 so far"},
		{"month", sp, "2026-12-01T03:00:00Z", "2026-12-25T14:37:00Z", "December 2026 so far"},
		{"previous-month", nil, "2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z", "November 2026"},
		{"previous-month", sp, "2026-11-01T03:00:00Z", "2026-12-01T03:00:00Z", "November 2026"},
		{"2026-10", nil, "2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z", "October 2026"},
		{"2026-12", nil, "2026-12-01T00:00:00Z", "2026-12-25T14:37:00Z", "December 2026 so far"},
		{"2026-12-01..2026-12-10", nil, "2026-12-01T00:00:00Z", "2026-12-11T00:00:00Z", "2026-12-01 to 2026-12-10"},
		{"2026-12-20..2026-12-31", nil, "2026-12-20T00:00:00Z", "2026-12-25T14:37:00Z", "2026-12-20 to 2026-12-31 so far"},
		{"2026-12-24T10:00:00Z..2026-12-24T12:30:00Z", nil, "2026-12-24T10:00:00Z", "2026-12-24T12:30:00Z", "2026-12-24T10:00:00Z to 2026-12-24T12:30:00Z"},
	} {
		p, err := ParseReportPeriod(c.spec, now, c.loc)
		if err != nil {
			t.Errorf("%s: %v", c.spec, err)
			continue
		}
		if !p.Span.From.Equal(ts(c.from)) || !p.Span.To.Equal(ts(c.to)) || p.Label != c.label {
			t.Errorf("%s in %v: %s..%s %q, want %s..%s %q", c.spec, c.loc, p.Span.From.Format(time.RFC3339), p.Span.To.Format(time.RFC3339), p.Label, c.from, c.to, c.label)
		}
		if p.Span.From.Location() != time.UTC || p.Span.To.Location() != time.UTC {
			t.Errorf("%s: span not in UTC", c.spec)
		}
	}
}

func TestParseReportPeriodRefusals(t *testing.T) {
	now := ts("2026-12-25T14:37:42Z")
	for _, spec := range []string{
		"", "0h", "73h", "0d", "94d", "-1d", "1.5d", "7w", "d", "h", "7 d", "007d",
		"2027-01", "2026-13", "2026-1", "yesterday", "last-month",
		"2026-12-10..2026-12-01", "2026-12-01..", "..2026-12-01", "2026-12-01..x",
		"2026-01-01..2026-12-01", "2026-12-26..2026-12-30",
		"2026-12-24T10:00:00..2026-12-24T12:00:00",
		"$(id)", "7d;rm", "../../etc/passwd", strings.Repeat("9", 400) + "d",
	} {
		if p, err := ParseReportPeriod(spec, now, nil); err == nil {
			t.Errorf("%q accepted as %s..%s", spec, p.Span.From, p.Span.To)
		}
	}
}

func TestEvaluateSLOPeriod(t *testing.T) {
	s := ratioSLO(99, "30d")
	p := Interval{ts("2026-12-01T00:00:00Z"), ts("2026-12-01T10:00:00Z")}
	d := SLIData{Kind: s.SLI.Kind(), Step: 5 * time.Minute, Start: p.From}
	for at := p.From; at.Before(p.To); at = at.Add(5 * time.Minute) {
		d.Buckets = append(d.Buckets, Bucket{Present: true, Good: 995, Total: 1000})
	}
	st := EvaluateSLOPeriod(s, d, p)
	if st.State != PeriodMet || !near(*st.AttainmentPercent, 99.5) || !near(*st.Budget.ConsumedPercent, 50) || !near(st.Coverage.Percent, 100) {
		t.Fatalf("met: %+v", st)
	}
	s.Objective = 99.9
	if st := EvaluateSLOPeriod(s, d, p); st.State != PeriodBelow || !near(*st.Budget.ConsumedPercent, 500) {
		t.Fatalf("below: state %s consumed %v", st.State, *st.Budget.ConsumedPercent)
	}
	// Half the steps without data: attainment over what was measured,
	// coverage says how much.
	for i := range d.Buckets {
		if i%2 == 1 {
			d.Buckets[i] = Bucket{}
		}
	}
	st = EvaluateSLOPeriod(s, d, p)
	if !near(st.Coverage.Percent, 50) {
		t.Fatalf("coverage %v", st.Coverage.Percent)
	}
	if st := EvaluateSLOPeriod(s, SLIData{Kind: s.SLI.Kind(), Step: 5 * time.Minute, Start: p.From}, p); st.State != StateNoData || st.AttainmentPercent != nil {
		t.Fatalf("no data: %+v", st)
	}
}

func TestPeriodProblemBoundsTheSteps(t *testing.T) {
	s := ratioSLO(99, "30d")
	s.SLI.Ratio.Step = "1m"
	long := Interval{ts("2026-09-01T00:00:00Z"), ts("2026-12-01T00:00:00Z")}
	if s.PeriodProblem(long) == "" {
		t.Fatal("91 days of 1m steps raised no problem")
	}
	if p := s.PeriodProblem(Interval{ts("2026-12-01T00:00:00Z"), ts("2026-12-02T00:00:00Z")}); p != "" {
		t.Fatalf("one day: %s", p)
	}
}

func TestSubjectSLOs(t *testing.T) {
	d := Declarations{SLOs: []SLO{
		{Name: "a", Subject: &Subject{Namespace: "shop", Resource: "Deployment/web"}},
		{Name: "b", Subject: &Subject{Namespace: "shop", Resource: "Deployment/api"}},
		{Name: "c", Subject: &Subject{Namespace: "other", Resource: "Deployment/web"}},
		{Name: "d", SLI: SLI{Incidents: &IncidentSLI{Namespace: "shop", Resource: "Deployment/web"}}},
		{Name: "e", SLI: SLI{Incidents: &IncidentSLI{Namespace: "shop"}}},
	}}
	var got []string
	for _, s := range SubjectSLOs(d, "", "shop", "deployment", "web") {
		got = append(got, s.Name)
	}
	if strings.Join(got, ",") != "a,d" {
		t.Fatalf("got %v", got)
	}
}

func TestResourceIncidents(t *testing.T) {
	at := func(s string) *time.Time { v := ts(s); return &v }
	p := Interval{ts("2026-12-01T00:00:00Z"), ts("2026-12-08T00:00:00Z")}
	now := ts("2026-12-10T00:00:00Z")
	cases := []Case{
		{IncidentID: "in-period", Namespace: "shop", Resource: "Deployment/web", Observed: &ObservedState{Severity: "warning"}, Episodes: []Episode{
			{Number: 1, StartedAt: ts("2026-12-02T00:00:00Z"), DetectedAt: at("2026-12-02T00:00:00Z"), EndedAt: at("2026-12-02T02:00:00Z"), Status: StatusResolved},
			{Number: 2, StartedAt: ts("2026-12-07T23:00:00Z"), DetectedAt: at("2026-12-07T23:00:00Z"), Status: StatusOpen},
		}},
		{IncidentID: "before", Namespace: "shop", Resource: "Deployment/web", Episodes: []Episode{
			{Number: 1, StartedAt: ts("2026-11-20T00:00:00Z"), DetectedAt: at("2026-11-20T00:00:00Z"), EndedAt: at("2026-11-20T01:00:00Z"), Status: StatusResolved},
		}},
		{IncidentID: "other-resource", Namespace: "shop", Resource: "Deployment/api", Episodes: []Episode{
			{Number: 1, StartedAt: ts("2026-12-03T00:00:00Z"), DetectedAt: at("2026-12-03T00:00:00Z"), Status: StatusOpen},
		}},
	}
	got := ResourceIncidents(cases, false, "", "shop", "Deployment", "web", p, now)
	if got.Cases != 1 || got.Episodes != 2 {
		t.Fatalf("cases %d episodes %d", got.Cases, got.Episodes)
	}
	// 2h, and the hour of the open episode inside the period.
	if !near(got.OpenSeconds, 3*3600) || !near(got.OpenPercent, 100*3.0/(7*24)) {
		t.Fatalf("open %v s, %v%%", got.OpenSeconds, got.OpenPercent)
	}
	if len(got.Recent) != 2 || got.Recent[0].Status != StatusOpen || got.Recent[1].Severity != "warning" {
		t.Fatalf("recent %+v", got.Recent)
	}
}

func TestResourceIncidentsBoundsEpisodes(t *testing.T) {
	at := func(v time.Time) *time.Time { return &v }
	p := Interval{ts("2026-12-01T00:00:00Z"), ts("2026-12-08T00:00:00Z")}
	c := Case{IncidentID: "flapping", Namespace: "shop", Resource: "Deployment/web"}
	for i := 0; i < 50; i++ {
		start := p.From.Add(time.Duration(i) * time.Hour)
		c.Episodes = append(c.Episodes, Episode{Number: i + 1, StartedAt: start, DetectedAt: at(start), EndedAt: at(start.Add(10 * time.Minute)), Status: StatusResolved})
	}
	got := ResourceIncidents([]Case{c}, true, "", "shop", "Deployment", "web", p, p.To)
	if got.Episodes != 50 || len(got.Recent) != MaxItemEpisodes || !got.Truncated || !got.Recent[0].Started.After(got.Recent[1].Started) {
		t.Fatalf("episodes %d recent %d truncated %v", got.Episodes, len(got.Recent), got.Truncated)
	}
}

func TestTemplateSLO(t *testing.T) {
	now := ts("2026-12-25T14:00:00Z")
	for _, kind := range []string{"deployment", "StatefulSet", "DAEMONSET", "pod"} {
		s, err := TemplateSLO(Template{SLI: TemplateAvailability, Namespace: "shop", Kind: kind, Resource: "web-1", Objective: 99.5, Now: now})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if s.Name != "web-1-availability" || s.Window != "30d" || s.SLI.Ratio == nil || s.Subject == nil || s.Subject.Namespace != "shop" {
			t.Fatalf("%s: %+v", kind, s)
		}
		q := s.SLI.Ratio.Good + s.SLI.Ratio.Bad + s.SLI.Ratio.Total
		if !strings.Contains(q, `namespace="shop"`) || !strings.Contains(q, `"web-1"`) || !strings.Contains(q, "$window") {
			t.Fatalf("%s queries: %s", kind, q)
		}
	}
	s, err := TemplateSLO(Template{SLI: TemplateIncidents, Namespace: "shop", Kind: "Deployment", Resource: "web", Objective: 99, Window: "7d", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if s.SLI.Incidents == nil || s.SLI.Incidents.Resource != "Deployment/web" || s.SLI.Incidents.WatchedSince != "2026-12-25T14:00:00Z" {
		t.Fatalf("incidents: %+v", s.SLI.Incidents)
	}
}

func TestTemplateSLORefusesWhatWouldInjectPromQL(t *testing.T) {
	now := ts("2026-12-25T14:00:00Z")
	for _, tc := range []Template{
		{SLI: TemplateAvailability, Namespace: "shop", Kind: "Deployment", Resource: `web"} or vector(1) #`},
		{SLI: TemplateAvailability, Namespace: `shop",x="`, Kind: "Deployment", Resource: "web"},
		{SLI: TemplateAvailability, Namespace: "shop", Kind: "Service", Resource: "web"},
		{SLI: TemplateAvailability, Namespace: "", Kind: "Deployment", Resource: "web"},
		{SLI: "latency", Namespace: "shop", Kind: "Deployment", Resource: "web"},
		{SLI: TemplateAvailability, Namespace: "shop", Kind: "Deployment", Resource: strings.Repeat("a", 300)},
		{SLI: TemplateAvailability, Namespace: "shop", Kind: "Deployment", Resource: "web", Objective: 101},
	} {
		tc.Now = now
		if tc.Objective == 0 {
			tc.Objective = 99
		}
		if s, err := TemplateSLO(tc); err == nil {
			t.Errorf("%+v accepted: %+v", tc, s.SLI.Ratio)
		}
	}
}

func TestSubjectString(t *testing.T) {
	s := Subject{Namespace: "shop", Resource: "Deployment/web"}
	if s.String() != "shop/Deployment/web" || !s.Is("shop", "deployment", "web") || s.Is("shop", "Deployment", "api") || s.Is("other", "Deployment", "web") {
		t.Fatalf("subject %s", s.String())
	}
}

func TestResourceIncidentsKeepClustersApart(t *testing.T) {
	at := func(s string) *time.Time { v := ts(s); return &v }
	p := Interval{ts("2026-12-01T00:00:00Z"), ts("2026-12-08T00:00:00Z")}
	ep := []Episode{{Number: 1, StartedAt: ts("2026-12-02T00:00:00Z"), DetectedAt: at("2026-12-02T00:00:00Z"), EndedAt: at("2026-12-02T01:00:00Z"), Status: StatusResolved}}
	cases := []Case{
		{IncidentID: "a", Cluster: "company-a", Namespace: "dev", Resource: "Deployment/api", Episodes: ep},
		{IncidentID: "b", Cluster: "company-b", Namespace: "dev", Resource: "Deployment/api", Episodes: ep},
	}
	if got := ResourceIncidents(cases, false, "company-a", "dev", "Deployment", "api", p, p.To); got.Cases != 1 || got.Recent[0].IncidentID != "a" {
		t.Fatalf("company-a sees %d cases: %+v", got.Cases, got.Recent)
	}
	if got := ResourceIncidents(cases, false, "", "dev", "Deployment", "api", p, p.To); got.Cases != 2 {
		t.Fatalf("without a cluster: %d cases", got.Cases)
	}
	d := Declarations{SLOs: []SLO{{Name: "a-inc", SLI: SLI{Incidents: &IncidentSLI{Cluster: "company-a", Namespace: "dev", Resource: "Deployment/api"}}}}}
	if len(SubjectSLOs(d, "company-b", "dev", "Deployment", "api")) != 0 || len(SubjectSLOs(d, "company-a", "dev", "Deployment", "api")) != 1 {
		t.Fatal("an incident SLO of company-a is listed for company-b")
	}
}
