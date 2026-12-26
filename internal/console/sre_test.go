package console

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// fakeSRE keeps a declarations file in memory and changes it with the
// same ApplyEdit the CLI uses.
type fakeSRE struct {
	mu       sync.Mutex
	statuses int
	file     string
	db       string
	raw      []byte
	edits    []sre.EditResult
	reports  []string
	clusters []string
	inc      *sre.Metrics
	incReads []string
	ov       *SREOverview
	// slaGate, when set, holds the SLAs' evaluation until it is closed.
	slaGate chan struct{}
}

func (f *fakeSRE) SREFiles() (string, string) { return f.file, f.db }

func (f *fakeSRE) SREIncidents(_ context.Context, cluster string, namespaces []string, period string) (sre.Metrics, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.incReads = append(f.incReads, fmt.Sprintf("%s|%s|%s", cluster, strings.Join(namespaces, ","), period))
	if f.inc == nil {
		return sre.Metrics{Metrics: []sre.Summary{}}, nil
	}
	return *f.inc, nil
}

func (f *fakeSRE) SREDeclarations() (sre.Declarations, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.raw) == 0 {
		return sre.Declarations{}, nil
	}
	return sre.ParseDeclarations(f.raw, f.file)
}

func (f *fakeSRE) SREStatus(ctx context.Context, _ string, part SREPart) (SREOverview, error) {
	f.mu.Lock()
	f.statuses++
	gate := f.slaGate
	f.mu.Unlock()
	if part == SRESLAs && gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return SREOverview{}, ctx.Err()
		}
	}
	d, err := f.SREDeclarations()
	if err != nil {
		return SREOverview{}, err
	}
	only := func(ov SREOverview) SREOverview {
		if part == SRESLOs {
			ov.SLAs = nil
		} else {
			ov.SLOs = nil
		}
		return ov
	}
	if f.ov != nil {
		return only(*f.ov), nil
	}
	var ov SREOverview
	att := 99.95
	for _, s := range d.SLOs {
		ov.SLOs = append(ov.SLOs, sre.SLOStatus{Name: s.Name, SLI: s.SLI.Kind(), Objective: s.Objective, Window: s.Window, State: sre.StateOK, AttainmentPercent: &att})
	}
	for _, a := range d.SLAs {
		ov.SLAs = append(ov.SLAs, sre.SLAStatus{Name: a.Name, Party: a.Party, Service: a.Service, Owner: a.Owner, Timezone: a.Timezone, State: sre.SLAMet})
	}
	return only(ov), nil
}

func (f *fakeSRE) SREReport(_ context.Context, names []string, forRef, cluster, period string) (sre.ItemReport, error) {
	f.mu.Lock()
	f.clusters = append(f.clusters, cluster)
	f.mu.Unlock()
	f.mu.Lock()
	f.reports = append(f.reports, forRef+"|"+period)
	f.mu.Unlock()
	p, err := sre.ParseReportPeriod(period, time.Now(), time.UTC)
	if err != nil {
		return sre.ItemReport{}, err
	}
	rep := sre.ItemReport{Period: p, Subject: forRef}
	d, _ := f.SREDeclarations()
	att := 100.0
	for _, s := range d.SLOs {
		if forRef != "" && (s.Subject == nil || !strings.EqualFold(sreRef(s.Subject.String()), forRef)) {
			continue
		}
		rep.SLOs = append(rep.SLOs, sre.SLOPeriodStatus{Name: s.Name, Objective: s.Objective, State: sre.PeriodMet, AttainmentPercent: &att})
	}
	return rep, nil
}

func (f *fakeSRE) apply(e sre.Edit, write bool) ([]byte, sre.EditResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out, d, res, err := sre.ApplyEdit(f.raw, f.file, e)
	if err != nil {
		return nil, res, err
	}
	if _, err := sre.Resolve(nil, "", &d, f.file); err != nil {
		return nil, res, err
	}
	if write && res.Action != sre.EditUnchanged {
		f.raw = out
		f.edits = append(f.edits, res)
	}
	return out, res, nil
}

func (f *fakeSRE) SREEdit(e sre.Edit) (sre.EditResult, error) {
	_, res, err := f.apply(e, true)
	return res, err
}

func (f *fakeSRE) SREPreview(e sre.Edit) ([]byte, sre.EditResult, error) {
	return f.apply(e, false)
}

type sreSource struct {
	*fakeSource
	*fakeSRE
}

const consoleSRE = `apiVersion: k8g.sre/v1alpha1
slos:
  - name: api
    objective: 99.9
    window: 30d
    subject: {namespace: demo, resource: Deployment/checkout}
    sli:
      ratio:
        good: sum(increase(ok[$window]))
        total: sum(increase(all[$window]))
`

func sreFixture(t *testing.T, raw string) *sreSource {
	t.Helper()
	return &sreSource{fixture(t), &fakeSRE{file: "/work/sre.yaml", raw: []byte(raw)}}
}

func keys(t *testing.T, m *model, ks ...string) *model {
	t.Helper()
	for _, k := range ks {
		m = drive(t, m, key(k))
	}
	return m
}

func TestSREScreenListsSLOsAndSLAs(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s")
	v := stripStyle(view(m))
	if st(m).tab != tabSRE || !strings.Contains(v, "api") || !strings.Contains(v, "99.950%") || !strings.Contains(v, "/work/sre.yaml") {
		t.Fatalf("screen:\n%s", v)
	}
	if !strings.Contains(v, "the cluster is only read") {
		t.Fatalf("the screen does not say the cluster is only read:\n%s", v)
	}
}

func TestSREScreenWithoutABackend(t *testing.T) {
	m := keys(t, start(t, fixture(t), caps[0], 120, 40), "s")
	v := stripStyle(view(m))
	if st(m).tab != tabSRE || !strings.Contains(v, "no SRE screen") {
		t.Fatalf("screen:\n%s", v)
	}
	keys(t, m, "n")
	if st(m).sre.draft != nil {
		t.Fatal("a form opened without a file to write")
	}
}

func TestSREEditObjectiveThroughTheForm(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "enter", "w")
	if st(m).sre.draft == nil || st(m).current().title != formTitle {
		t.Fatalf("no form:\n%s", stripStyle(view(m)))
	}
	// objective is the second row: a chooser, 99.95 its fourth option.
	m = keys(t, m, "2", "4")
	if d := st(m).sre.draft; d.slo.Objective != 99.95 || !d.dirty {
		t.Fatalf("draft %+v", d.slo)
	}
	m = keys(t, m, "w")
	if len(src.edits) != 1 || src.edits[0].Action != sre.EditUpdated || strings.Join(src.edits[0].Changed, ",") != "objective" {
		t.Fatalf("edits %+v", src.edits)
	}
	if !strings.Contains(string(src.raw), "objective: 99.95") || st(m).sre.draft != nil {
		t.Fatalf("file:\n%s", src.raw)
	}
	if !strings.Contains(st(m).flash, "recorded in sre-audit.log") {
		t.Fatalf("flash %q", st(m).flash)
	}
}

func TestSREFormTypedValueAndEmptyClears(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "enter", "w", "4")
	if m.mode != "input" {
		t.Fatalf("service is not typed: mode %q", m.mode)
	}
	m = typeText(t, m, "shop")
	m = keys(t, m, "enter")
	if st(m).sre.draft.slo.Service != "shop" {
		t.Fatalf("service %q", st(m).sre.draft.slo.Service)
	}
	m = keys(t, m, "4")
	for range "shop" {
		m = keys(t, m, "backspace")
	}
	m = keys(t, m, "enter")
	if st(m).sre.draft.slo.Service != "" || st(m).sre.draft.dirty {
		t.Fatalf("cleared: %q dirty %v", st(m).sre.draft.slo.Service, st(m).sre.draft.dirty)
	}
}

func TestSREFormEscWarnsOnceThenDrops(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "enter", "w", "2", "1")
	m = keys(t, m, "esc")
	if st(m).current().title != formTitle || st(m).flashRole != tui.Warning {
		t.Fatalf("Esc closed a form with changes at once:\n%s", stripStyle(view(m)))
	}
	m = keys(t, m, "esc")
	if st(m).sre.draft != nil || len(src.edits) != 0 {
		t.Fatalf("draft %v edits %v", st(m).sre.draft, src.edits)
	}
}

func TestSREFormBlocksAScanOverUnsavedChanges(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "enter", "w", "2", "1", "r")
	if st(m).sre.draft == nil || st(m).current().title != formTitle {
		t.Fatal("r dropped a form with unsaved changes")
	}
}

func TestSRENewSLOWithATakenNameIsRefused(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "n", "1", "enter")
	m = typeText(t, m, "api")
	m = keys(t, m, "enter", "w")
	if len(src.edits) != 0 || st(m).flashRole != tui.Critical || !strings.Contains(st(m).flash, "already declared") {
		t.Fatalf("flash %q edits %v", st(m).flash, src.edits)
	}
}

func TestSREInvalidSaveKeepsTheForm(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "n", "1", "enter")
	m = typeText(t, m, "fresh")
	// A ratio SLO without queries.
	m = keys(t, m, "enter", "w")
	if len(src.edits) != 0 || st(m).sre.draft == nil || st(m).flashRole != tui.Critical {
		t.Fatalf("flash %q edits %v", st(m).flash, src.edits)
	}
}

func TestSREPreviewShowsWhatSaveWouldRefuse(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "n", "v")
	v := stripStyle(view(m))
	if st(m).current().title != "Preview" || !strings.Contains(v, "Save would refuse it") {
		t.Fatalf("preview:\n%s", v)
	}
	if len(src.edits) != 0 {
		t.Fatal("a preview wrote")
	}
}

func TestSRERemoveAsksFirst(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "enter", "d")
	if len(src.edits) != 0 || st(m).current().title != "Remove" {
		t.Fatalf("removed without asking: %v", src.edits)
	}
	keys(t, m, "1")
	if len(src.edits) != 1 || src.edits[0].Action != sre.EditRemoved {
		t.Fatalf("edits %v", src.edits)
	}
}

func TestSREResourcePageAndTemplate(t *testing.T) {
	src := sreFixture(t, "")
	m := start(t, src, caps[0], 120, 40)
	m = drive(t, m, key(":"))
	m = typeText(t, m, "sre demo/deployment/checkout")
	m = keys(t, m, "enter")
	if st(m).current().title != itemTitle || !strings.Contains(stripStyle(view(m)), "no SLO is about it yet") {
		t.Fatalf("item page:\n%s", stripStyle(view(m)))
	}
	m = keys(t, m, "n", "1")
	d := st(m).sre.draft
	if d == nil || d.slo.Subject == nil || d.slo.SLI.Ratio == nil || d.slo.Name != "checkout-availability" {
		t.Fatalf("template draft %+v", d)
	}
	m = keys(t, m, "w")
	if len(src.edits) != 1 || src.edits[0].Action != sre.EditAdded {
		t.Fatalf("edits %v, flash %q", src.edits, st(m).flash)
	}
	if v := stripStyle(view(m)); st(m).current().title != itemTitle || !strings.Contains(v, "checkout-availability") {
		t.Fatalf("item page after save:\n%s", v)
	}
}

func TestSRECommandRefusesHostileTargets(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	for _, target := range []string{"demo/deployment/$(id)", "../../etc/passwd", "demo/deployment/a b", "demo/deployment/Web\x1b[31m", "Demo_NS/deployment/web", "demo/deploy-ment!/web"} {
		m := start(t, src, caps[0], 120, 40)
		m = drive(t, m, key(":"))
		m = typeText(t, m, "sre "+target)
		m = keys(t, m, "enter")
		if st(m).current().title == itemTitle {
			t.Errorf("%q opened a resource page", target)
		}
	}
	for _, r := range src.reports {
		if strings.Contains(r, "$(") || strings.Contains(r, "..") {
			t.Fatalf("a hostile target reached the backend: %q", r)
		}
	}
}

func TestSREPeriodChooser(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "y")
	if st(m).current().title == "" {
		t.Fatal("no period chooser")
	}
	m = keys(t, m, "3")
	if st(m).sre.period == "" {
		t.Fatalf("period not set:\n%s", stripStyle(view(m)))
	}
	found := false
	for _, r := range src.reports {
		if strings.HasSuffix(r, "|"+st(m).sre.period) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no report over %q: %v", st(m).sre.period, src.reports)
	}
}

func TestSREPlainMode(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	var out strings.Builder
	in := strings.NewReader("s\n1\nw\n2\n1\nw\nq\n")
	if err := RunPlain(t.Context(), src, caps[1], in, &out, 100); err != nil {
		t.Fatal(err)
	}
	if len(src.edits) != 1 || !strings.Contains(string(src.raw), "objective: 99\n") {
		t.Fatalf("edits %v:\n%s", src.edits, out.String())
	}
	if !strings.Contains(out.String(), "== SRE ==") || !strings.Contains(out.String(), "recorded in sre-audit.log") {
		t.Fatalf("plain:\n%s", out.String())
	}
}

func TestSREBackendErrorsAreShownNotFatal(t *testing.T) {
	src := sreFixture(t, "slos: [")
	m := keys(t, start(t, src, caps[0], 120, 40), "s")
	v := stripStyle(view(m))
	if !strings.Contains(v, "sre.yaml") || st(m).sre.declErr == "" {
		t.Fatalf("screen:\n%s", v)
	}
	keys(t, m, "n")
	if st(m).sre.draft != nil {
		t.Fatal("a form opened over a file that does not read")
	}
}

func TestSRESaveOverAChangeMadeElsewhereIsRefused(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s", "enter", "w", "2", "1")
	// A shell changes the window while the form is open.
	src.raw = []byte(strings.Replace(consoleSRE, "window: 30d", "window: 7d", 1))
	m = keys(t, m, "w")
	if len(src.edits) != 0 || !strings.Contains(st(m).flash, "after this edit started") || st(m).sre.draft == nil {
		t.Fatalf("flash %q edits %v", st(m).flash, src.edits)
	}
	if !strings.Contains(string(src.raw), "window: 7d") {
		t.Fatal("the change made elsewhere was undone")
	}
}

func TestSREResourcePageKeepsToTheObservedCluster(t *testing.T) {
	src := sreFixture(t, "")
	src.fakeSRE.db = "/work/k8g.db"
	m := start(t, src, caps[0], 160, 40)
	cluster := st(m).snap.Report.Cluster
	if cluster == "" {
		t.Fatal("the fixture snapshot names no cluster")
	}
	m = drive(t, m, key(":"))
	m = typeText(t, m, "sre demo/deployment/checkout")
	m = keys(t, m, "enter")
	if n := len(src.clusters); n == 0 || src.clusters[n-1] != cluster {
		t.Fatalf("the resource report was read for clusters %q, want %q", src.clusters, cluster)
	}
	if v := strings.ReplaceAll(strings.Join(strings.Fields(stripStyle(view(m))), " "), " \\", ""); !strings.Contains(v, "--db /work/k8g.db --cluster "+cluster) {
		t.Fatalf("the shell command does not name the cluster:\n%s", v)
	}
	m = keys(t, m, "n", "2")
	if d := st(m).sre.draft; d == nil || d.slo.SLI.Incidents == nil || d.slo.SLI.Incidents.Cluster != cluster {
		t.Fatalf("an incidents template is not scoped to the observed cluster: %+v", d)
	}
}

const consoleSREThree = `apiVersion: k8g.sre/v1alpha1
slos:
  - name: api
    objective: 99.9
    window: 30d
    sli:
      ratio:
        good: sum(increase(ok[$window]))
        total: sum(increase(all[$window]))
  - name: web
    objective: 99.5
    window: 7d
    sli:
      ratio:
        good: sum(increase(ok[$window]))
        total: sum(increase(all[$window]))
  - name: jobs
    objective: 99
    window: 7d
    sli:
      ratio:
        good: sum(increase(ok[$window]))
        total: sum(increase(all[$window]))
slas:
  - name: gold
    party: customer-a
    service: shop
    owner: team
    period: month
    timezone: UTC
    availability: [{slos: [api], target: 99.5}]
`

func TestSREOverviewCountsStatesAndIncidents(t *testing.T) {
	src := sreFixture(t, consoleSREThree)
	src.fakeSRE.db = "/work/k8g.db"
	f64 := func(v float64) *float64 { return &v }
	src.fakeSRE.ov = &SREOverview{
		SLOs: []sre.SLOStatus{
			{Name: "api", Objective: 99.9, Window: "30d", State: sre.StateExhausted, AttainmentPercent: f64(98), BurnRates: []sre.BurnRate{{Window: "5m", BurnRate: f64(30)}, {Window: "1h", BurnRate: f64(14.4)}}},
			{Name: "web", Objective: 99.5, Window: "7d", State: sre.StateOK, AttainmentPercent: f64(99.9), BurnRates: []sre.BurnRate{{Window: "1h", BurnRate: f64(0.25)}}},
			{Name: "jobs", Objective: 99, Window: "7d", State: sre.StateExhausted},
		},
		SLAs: []sre.SLAStatus{{Name: "gold", Party: "customer-a", State: sre.SLABreached}},
	}
	since, until := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	src.fakeSRE.inc = &sre.Metrics{Since: &since, Until: &until, Cases: 2, Episodes: 3, Metrics: []sre.Summary{
		// The strip shows means (MT is mean time), never the medians.
		{Metric: sre.MTTA, MeanSeconds: f64(240), MedianSeconds: f64(60)}, {Metric: sre.MTTR, MeanSeconds: f64(4320), MedianSeconds: f64(600)}, {Metric: sre.MTBF},
	}}
	m := keys(t, start(t, src, caps[0], 170, 60), "s")
	v := stripStyle(view(m))
	for _, want := range []string{"RELIABILITY", "INCIDENTS", "mean times", "OBJECTIVE", "BUDGET LEFT", "BURN 1H", "14.40x", "0.25x", "99.9%", "4m", "1.2h", "IN A TERMINAL", "$ k8g cases metrics"} {
		if !strings.Contains(v, want) {
			t.Fatalf("the screen lacks %q:\n%s", want, v)
		}
	}
	if strings.Index(v, "RELIABILITY") > strings.Index(v, "INCIDENTS") || strings.Index(v, "INCIDENTS") > strings.Index(v, "SLOS") {
		t.Fatalf("the overview is not first:\n%s", v)
	}
	// Each figure sits under its label: the strip's columns line up.
	under := func(row, label, value string) {
		t.Helper()
		lines := strings.Split(v, "\n")
		for i, l := range lines[:len(lines)-1] {
			if !strings.Contains(l, row) {
				continue
			}
			c := strings.Index(l, label)
			if c < 0 || c >= len(lines[i+1]) {
				break
			}
			if got := strings.Fields(lines[i+1][c:])[0]; got != value {
				t.Fatalf("under %q: %q, want %q:\n%s", label, got, value, v)
			}
			return
		}
		t.Fatalf("no %q under the %q labels:\n%s", label, row, v)
	}
	under("SLA breached", "ok", "1/3")
	under("SLA breached", "exhausted", "2/3")
	under("SLA breached", "SLA breached", "1/1")
	under("MTTD", "incidents", "3")
	under("MTTD", "MTTA", "4m")
	under("MTTD", "MTTR", "1.2h")
	under("MTTD", "MTBF", "—")
	cluster := st(m).snap.Report.Cluster
	flat := strings.ReplaceAll(strings.Join(strings.Fields(v), " "), " \\", "")
	// The default period ends now, so the command reads it as --since 30d.
	if !strings.Contains(flat, "$ k8g cases metrics --db /work/k8g.db --since 30d --cluster "+cluster) {
		t.Fatalf("the shell command is not the same read:\n%s", flat)
	}
	// e copies that command, as one line.
	j := st(m).current().buttons
	if b := j[len(j)-1]; b.key != "e" || !strings.HasPrefix(b.act(st(m)).target, "k8g cases metrics --db /work/k8g.db --since 30d --cluster "+cluster) {
		t.Fatalf("copy button %q", b.label)
	}
	if n := len(src.incReads); n == 0 || !strings.HasPrefix(src.incReads[n-1], cluster+"|") {
		t.Fatalf("incidents were read for %q, want cluster %q", src.incReads, cluster)
	}
}

func TestSREOverviewWithoutDB(t *testing.T) {
	src := sreFixture(t, consoleSREThree)
	m := keys(t, start(t, src, caps[0], 170, 60), "s")
	v := stripStyle(view(m))
	if !strings.Contains(v, "start the console with --db") || len(src.incReads) != 0 {
		t.Fatalf("without --db: reads %v\n%s", src.incReads, v)
	}
}

func TestSRENamespacesOfTheScope(t *testing.T) {
	s := &state{}
	if s.sreNamespaces() != nil {
		t.Fatal("no snapshot has namespaces")
	}
	for scope, want := range map[string]string{"": "", "*": "", "shop": "shop", "shop,pay": "shop|pay"} {
		s.snap = &Snapshot{}
		s.snap.Report.Namespace = scope
		if got := strings.Join(s.sreNamespaces(), "|"); got != want {
			t.Errorf("%q: %q, want %q", scope, got, want)
		}
	}
	s.snap.Report.Namespace, s.snap.Report.Cluster = "shop,pay", "c1"
	got := shellText(s.shellCommand("", s.incidentCommand("/db", &sre.Metrics{})...))
	if got != "k8g cases metrics --db /db --since 30d --cluster c1 --namespace shop,pay" {
		t.Fatalf("several namespaces, one command: %q", got)
	}
}

// shellText is a shown command as one line, continuations joined.
func shellText(ls []line) string {
	var b []string
	for _, l := range ls {
		p := strings.TrimSpace(l.plain())
		if strings.Contains(p, "IN A TERMINAL") {
			continue
		}
		p = strings.TrimPrefix(p, "$ ")
		b = append(b, strings.TrimSuffix(p, " \\"))
	}
	return strings.Join(b, " ")
}

func TestShownCommandsPasteAsOne(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for _, w := range []int{0, 40, 60, 80, 120, 200} {
		s := &state{width: w}
		ls := s.shellCommand("", "k8g", "cases", "metrics", "--db", "/srv/my files/k8g.db", "--cluster", digest, "--namespace", "it's")
		if !strings.Contains(ls[0].plain(), "IN A TERMINAL") || !strings.HasPrefix(strings.TrimSpace(ls[1].plain()), "$ k8g cases metrics") {
			t.Fatalf("width %d: not shown as a terminal command: %q / %q", w, ls[0].plain(), ls[1].plain())
		}
		for i, l := range ls[1:] {
			p := strings.TrimRight(l.plain(), " ")
			if i < len(ls)-2 && !strings.HasSuffix(p, " \\") {
				t.Fatalf("width %d: line %d does not continue: %q", w, i, p)
			}
			if strings.Contains(p, digest[:10]) && !strings.Contains(p, digest) {
				t.Fatalf("width %d: the digest is cut: %q", w, p)
			}
		}
		got := shellText(ls)
		if !strings.Contains(got, "--db '/srv/my files/k8g.db'") || !strings.Contains(got, `--namespace 'it'\''s'`) {
			t.Fatalf("width %d: not quoted: %q", w, got)
		}
	}
}

func TestSREPeriodChangeStartsAtTheTop(t *testing.T) {
	s := &state{}
	s.off[tabSRE], s.cursor[tabSRE] = 20, 7
	s.sre.ov, s.sre.inc = &SREOverview{}, &sre.Metrics{Episodes: 3}
	s.setSREPeriod("7d")
	if s.sre.ov != nil || s.sre.inc != nil || s.sreOverview() != nil {
		t.Fatal("the old period's figures stay while the new one loads")
	}
	if s.off[tabSRE] != 0 || s.cursor[tabSRE] != 0 || s.sre.period != "7d" {
		t.Fatalf("after a period change: offset %d, cursor %d, period %q", s.off[tabSRE], s.cursor[tabSRE], s.sre.period)
	}
}

func TestPlainPagingWordsWhenButtonsTakeTheLetters(t *testing.T) {
	if got := pagingHint(page{buttons: []button{{key: "n", label: "New SLO"}}}); got != "next, prev page" {
		t.Fatalf("SRE-like page: %q", got)
	}
	if got := pagingHint(page{}); got != "n next, prev previous" {
		t.Fatalf("plain page: %q", got)
	}
}

func TestShownCommandsAreWholeOrNotShown(t *testing.T) {
	s := &state{width: 120}
	long := "/srv/" + strings.Repeat("d", 300) + "/k8g.db"
	if got := shellText(s.shellCommand("", "k8g", "cases", "metrics", "--db", long)); !strings.Contains(got, long) {
		t.Fatalf("a long path is cut: %q", got)
	}
	for _, bad := range []string{"/srv/a\x1b[31mb.db", "/srv/a\nrm -rf b", "/srv/a\u200bb", "/srv/" + strings.Repeat("x", 2000)} {
		got := shellText(s.shellCommand("", "k8g", "cases", "metrics", "--db", bad))
		if strings.Contains(got, "k8g cases") || !strings.Contains(got, "not shown") {
			t.Fatalf("%q shown as %q", bad, got)
		}
	}
}

func TestStripFitsBesideTheRowNumbers(t *testing.T) {
	for _, w := range []int{60, 64, 72, 80} {
		s := &state{width: w}
		var stats []stat
		for _, l := range []string{"ok", "at-risk", "exhausted", "no data", "SLA breached", "SLA at-risk"} {
			stats = append(stats, stat{l, txt("12/34")})
		}
		for _, it := range s.strip(stats) {
			// The list adds 5 columns of row numbers.
			if n := ansi.StringWidth(it.l.plain()) + 5; n > w {
				t.Fatalf("width %d: %d columns: %q", w, n, it.l.plain())
			}
		}
	}
}

func TestSRENewIncidentSLOKeepsToTheObservedCluster(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 140, 40), "s", "n")
	cluster := st(m).snap.Report.Cluster
	// measures is the seventh row; incidents its third option.
	m = keys(t, m, "7", "3")
	i := st(m).sre.draft.slo.SLI.Incidents
	if i == nil || i.Cluster != cluster || cluster == "" {
		t.Fatalf("incident SLI %+v, observed cluster %q", i, cluster)
	}
	v := stripStyle(view(m))
	if !strings.Contains(v, "cluster") || !strings.Contains(v, "every cluster in --db") {
		t.Fatalf("the form hides the cluster:\n%s", v)
	}
	// cluster is the eighth row: every cluster clears it, this cluster
	// brings it back.
	m = keys(t, m, "8", "2")
	if got := st(m).sre.draft.slo.SLI.Incidents.Cluster; got != "" {
		t.Fatalf("every cluster left %q", got)
	}
	m = keys(t, m, "8", "1")
	if got := st(m).sre.draft.slo.SLI.Incidents.Cluster; got != cluster {
		t.Fatalf("this cluster gave %q", got)
	}
}

// No SRE page binds a button to a key that opens a screen or acts the
// same everywhere.
func TestSREButtonsAvoidGlobalKeys(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	src.fakeSRE.db = "/work/k8g.db"
	for _, path := range [][]string{{"s"}, {"s", "enter"}, {"s", "y"}, {"s", "n"}, {"s", "l"}, {"s", "v"}} {
		m := keys(t, start(t, src, caps[0], 140, 40), path...)
		if k := globalKeyClash(m.s.current().buttons); k != "" {
			t.Errorf("%v: a button uses the global key %q", path, k)
		}
	}
	m := start(t, src, caps[0], 140, 40)
	m = drive(t, m, key(":"))
	m = typeText(t, m, "sre demo/deployment/checkout")
	m = keys(t, m, "enter")
	if k := globalKeyClash(m.s.current().buttons); k != "" || screenName(m) == "SRE" {
		t.Errorf("resource page %s: a button uses the global key %q", screenName(m), k)
	}
}

// r on the SRE screen collects a new snapshot, and the SRE figures are
// read again as soon as it arrives, with no key pressed after it.
func TestSREReadsAgainWhenTheSnapshotArrives(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "s")
	if src.statuses != 1 || !st(m).sre.loaded {
		t.Fatalf("first load: %d statuses, loaded %v", src.statuses, st(m).sre.loaded)
	}
	m = keys(t, m, "r")
	if src.statuses != 2 || !st(m).sre.loaded || st(m).sre.loading {
		t.Fatalf("after r: %d statuses, loaded %v, loading %v\n%s", src.statuses, st(m).sre.loaded, st(m).sre.loading, stripStyle(view(m)))
	}
}

// The copy button puts the shown command on the clipboard as one line,
// and copy refuses text that could carry an escape or a second line.
func TestCopyCommandIsTheShownCommandOnOneLine(t *testing.T) {
	s := &state{width: 60}
	args := []string{"k8g", "cases", "metrics", "--db", "/srv/my files/k8g.db", "--cluster", strings.Repeat("ab", 32), "--namespace", "shop,pay"}
	j := copyCommand(args...).act(s)
	if j == nil || j.kind != "copy" || j.target != shellText(s.shellCommand("", args...)) || strings.Contains(j.target, "\\") {
		t.Fatalf("copy %+v\nshown %q", j, shellText(s.shellCommand("", args...)))
	}
	if copyCommand(args...).key != "e" {
		t.Fatal("the copy button is e")
	}
	for _, bad := range []string{"", "a\nb", "a\x1b]52;c;x\x07", strings.Repeat("x", maxCopy+1)} {
		if _, ok := copyText(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := osc52("k8g x"); got != "\x1b]52;c;azhnIHg=\x07" {
		t.Fatalf("osc52 %q", got)
	}
}

// Help lists text mode and its key like every other key, and the key
// that copies a shown command; no note box above the keys.
func TestHelpListsTextModeLikeTheOtherKeys(t *testing.T) {
	m := keys(t, start(t, fixture(t), caps[0], 160, 60), "h")
	v := stripStyle(view(m))
	if strings.Contains(v, "select and copy with the mouse") || !strings.Contains(v, "text mode: the terminal takes the mouse") || !strings.Contains(v, "copy it as one line") {
		t.Fatalf("help:\n%s", v)
	}
}

// The SRE screen loads in modules: with the SLAs held back, the SLOs and
// the incidents are shown, the SLAs say they still load, and a load that
// a period change replaced is dropped when it ends.
func TestSREModulesLoadOnTheirOwn(t *testing.T) {
	src := sreFixture(t, consoleSREThree)
	src.fakeSRE.db = "/work/k8g.db"
	gate := make(chan struct{})
	src.fakeSRE.slaGate = gate
	m := start(t, src, caps[0], 170, 60)
	msgs := make(chan any, 16)
	pending := 0
	run := func(cs []cmd) {
		for _, c := range cs {
			pending++
			go func(c cmd) { msgs <- c() }(c)
		}
	}
	// settle handles messages until only the held SLAs are left.
	settle := func() {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for !(st(m).sre.seen && pending == 1 && !st(m).sre.mods[modSLOs].loading && !st(m).sre.mods[modIncidents].loading) {
			select {
			case msg := <-msgs:
				pending--
				run(m.update(msg))
			case <-deadline:
				t.Fatalf("still %d jobs:\n%s", pending, stripStyle(view(m)))
			}
		}
	}
	run(m.update(key("s")))
	settle()
	v := stripStyle(view(m))
	for _, want := range []string{"loading: SLAs", "99.950%", "INCIDENTS", "MTTR", "still loading: SLAs", "evaluating the SLAs over their SLOs"} {
		if !strings.Contains(v, want) {
			t.Fatalf("while the SLAs load, the screen lacks %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "SLA breached") || !st(m).sre.mods[modSLAs].loading {
		t.Fatalf("the SLAs are counted before they are read:\n%s", v)
	}
	// A period change replaces the load: the held SLAs of the old one end
	// (cancelled) and are dropped, never shown as this period's.
	old := st(m).sre.gen
	run(m.do(st(m).setSREPeriod("7d")))
	if st(m).sre.gen == old {
		t.Fatal("the period change did not start a new load")
	}
	deadline := time.After(10 * time.Second)
	// Until the new load holds only its own SLAs and the old one's ended.
	for mods := &st(m).sre.mods; mods[modSLOs].loading || mods[modPeriod].loading || mods[modIncidents].loading || !mods[modSLAs].loading || !mods[modPeriod].have || pending > 1; {
		select {
		case msg := <-msgs:
			pending--
			run(m.update(msg))
		case <-deadline:
			t.Fatalf("still %d jobs", pending)
		}
	}
	if e := st(m).sre.mods[modSLAs]; e.err != "" || !e.loading {
		t.Fatalf("the replaced load's SLAs were installed: %+v", e)
	}
	close(gate)
	for pending > 0 {
		pending--
		run(m.update(<-msgs))
	}
	v = stripStyle(view(m))
	if st(m).sre.loading || !strings.Contains(v, "SLA breached") || strings.Contains(v, "still loading") {
		t.Fatalf("after every module:\n%s", v)
	}
}

// Every shown command copies with one click on any of its lines, whole
// and on one line; its IN A TERMINAL heading is no command and copies
// nothing, and the command is no numbered row.
func TestClickOnAShownCommandCopiesIt(t *testing.T) {
	src := sreFixture(t, consoleSREThree)
	src.fakeSRE.db = "/work/k8g.db"
	since, until := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	src.fakeSRE.inc = &sre.Metrics{Since: &since, Until: &until, Cases: 1, Episodes: 1, Metrics: []sre.Summary{}}
	// A narrow screen breaks the command over lines.
	m := keys(t, start(t, src, caps[0], 90, 60), "s")
	click := func(want string) string {
		t.Helper()
		rows := strings.Split(stripStyle(view(m)), "\n")
		for y, r := range rows {
			if strings.Contains(r, want) {
				m.termModes = ""
				m = drive(t, m, mouseMsg{x: 10, y: y, button: mouseLeft, press: true})
				return m.termModes
			}
		}
		t.Fatalf("no row with %q:\n%s", want, strings.Join(rows, "\n"))
		return ""
	}
	cluster := st(m).snap.Report.Cluster
	whole := "k8g cases metrics --db /work/k8g.db --since 30d --cluster " + cluster
	v := stripStyle(view(m))
	if !strings.Contains(v, " \\\n") {
		t.Fatalf("the command is not broken over lines at 90 columns:\n%s", v)
	}
	for _, at := range []string{"$ k8g cases metrics", "--cluster " + cluster[:12]} {
		if got := click(at); !strings.HasPrefix(got, "\x1b]52;c;") || !strings.Contains(got, osc52(whole)[7:20]) {
			t.Fatalf("a click on %q copied %q", at, got)
		}
	}
	if got := click("IN A TERMINAL"); got != "" {
		t.Fatalf("the heading copied %q", got)
	}
	for _, l := range strings.Split(v, "\n") {
		if strings.Contains(l, "$ k8g") && strings.TrimSpace(strings.SplitN(l, "$", 2)[0]) != "" {
			t.Fatalf("the command is a numbered row: %q", l)
		}
	}
	// An SLO's page: the same on a page of text.
	m = keys(t, m, "1")
	if got := click("$ k8g slo status"); got != osc52(commandLine("k8g", "slo", "status", "api", "--sre-file", src.fakeSRE.file, "--db", "/work/k8g.db")) {
		t.Fatalf("the SLO page copied %q:\n%s", got, stripStyle(view(m)))
	}
}

// A file over the limit is refused, said in full, and never shown as an
// empty file (no "0 SLOs", no "none yet").
func TestSREFileOverTheLimitIsRefusedInFull(t *testing.T) {
	var b strings.Builder
	b.WriteString("apiVersion: k8g.sre/v1alpha1\nslos:\n")
	for i := range sre.MaxSLOs + 1 {
		fmt.Fprintf(&b, "  - name: s%d\n    objective: 99\n    window: 1d\n    sli:\n      incidents:\n        namespace: shop\n        watchedSince: \"2026-12-01T00:00:00Z\"\n", i)
	}
	src := sreFixture(t, b.String())
	m := keys(t, start(t, src, caps[0], 80, 60), "s")
	v := stripStyle(view(m))
	flat := strings.Join(strings.Fields(v), " ")
	for _, want := range []string{"501 SLOs, over the limit of 500 per file: remove 1, or split them over several files", "the file was refused", "fix the file in an editor, then press r", "$ k8g slo validate"} {
		if !strings.Contains(flat, want) {
			t.Fatalf("lacks %q:\n%s", want, v)
		}
	}
	for _, bad := range []string{"0 SLOs", "none yet", "SLOS "} {
		if strings.Contains(v, bad) {
			t.Fatalf("shows %q for a refused file:\n%s", bad, v)
		}
	}
}

// Up arrows and the mouse wheel go back to the top of a long SRE screen:
// past the first SLO the strips above it show again, as Home shows them.
func TestUpGoesBackToTheTopOfALongScreen(t *testing.T) {
	var b strings.Builder
	b.WriteString("apiVersion: k8g.sre/v1alpha1\nslos:\n")
	for i := range 60 {
		fmt.Fprintf(&b, "  - name: s%03d\n    objective: 99\n    window: 1d\n    sli:\n      incidents:\n        namespace: shop\n        watchedSince: \"2026-12-01T00:00:00Z\"\n", i)
	}
	src := sreFixture(t, b.String())
	src.fakeSRE.db = "/work/k8g.db"
	m := keys(t, start(t, src, caps[0], 120, 40), "s")
	top := func(how string) {
		t.Helper()
		if v := stripStyle(view(m)); !strings.Contains(v, "RELIABILITY") || !strings.Contains(v, "INCIDENTS") {
			t.Fatalf("%s: the top is not shown:\n%s", how, v)
		}
	}
	for range 40 {
		m = keys(t, m, "down")
	}
	for range 45 {
		m = keys(t, m, "up")
	}
	top("up arrows")
	for range 10 {
		m = drive(t, m, mouseMsg{x: 5, y: 20, button: mouseWheelDown})
	}
	if strings.Contains(stripStyle(view(m)), "RELIABILITY") {
		t.Fatal("the wheel did not scroll down")
	}
	for range 30 {
		m = drive(t, m, mouseMsg{x: 5, y: 20, button: mouseWheelUp})
	}
	top("mouse wheel")
}

// The SRE screen sorts its SLOs as the list screens sort: by a column
// with Shift+left/right or :sort, either way with Shift+up/down, or by a
// click on a heading; a row without a value stays last.
func TestSRESortsLikeTheLists(t *testing.T) {
	src := sreFixture(t, consoleSREThree)
	f64 := func(v float64) *float64 { return &v }
	src.fakeSRE.ov = &SREOverview{
		SLOs: []sre.SLOStatus{
			{Name: "api", Objective: 99.9, Window: "30d", State: sre.StateExhausted, AttainmentPercent: f64(98), Budget: sre.ErrorBudget{RemainingPercent: f64(-50)}},
			{Name: "web", Objective: 99.5, Window: "7d", State: sre.StateOK, AttainmentPercent: f64(99.9), Budget: sre.ErrorBudget{RemainingPercent: f64(80)}},
			{Name: "jobs", Objective: 99, Window: "7d", State: sre.StateAtRisk},
		},
		SLAs: []sre.SLAStatus{{Name: "gold", Party: "customer-a", State: sre.SLABreached}},
	}
	m := keys(t, start(t, src, caps[0], 170, 60), "s")
	order := func() string {
		t.Helper()
		var got []string
		for _, l := range strings.Split(stripStyle(view(m)), "\n") {
			for _, n := range []string{"api", "web", "jobs"} {
				// A row: its number, then its name (the cursor's has a mark).
				f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(l), "›"))
				if len(f) > 1 && f[1] == n {
					if _, err := strconv.Atoi(f[0]); err == nil {
						got = append(got, n)
					}
				}
			}
		}
		return strings.Join(got, ",")
	}
	if got := order(); got != "api,web,jobs" {
		t.Fatalf("file order: %s", got)
	}
	m = keys(t, m, "shift+right", "shift+right")
	if got := order(); got != "api,jobs,web" || !strings.Contains(stripStyle(view(m)), "sorted by state, ascending") {
		t.Fatalf("by state: %s\n%s", got, stripStyle(view(m)))
	}
	m = keys(t, m, "shift+down")
	if got := order(); got != "web,jobs,api" {
		t.Fatalf("by state, descending: %s", got)
	}
	st(m).sortCommand("budget desc")
	// jobs has no budget: last either way.
	if got := order(); got != "web,api,jobs" {
		t.Fatalf("by budget, descending: %s", got)
	}
	st(m).sortCommand("budget")
	if got := order(); got != "api,web,jobs" {
		t.Fatalf("by budget: %s", got)
	}
	// A click on OBJECTIVE sorts by it.
	rows := strings.Split(stripStyle(view(m)), "\n")
	for y, r := range rows {
		if x := strings.Index(r, "OBJECTIVE"); x > 0 {
			m = drive(t, m, mouseMsg{x: x + 1, y: y, button: mouseLeft, press: true})
			break
		}
	}
	if got := order(); got != "jobs,web,api" || !strings.Contains(stripStyle(view(m)), "sorted by objective, ascending") {
		t.Fatalf("by objective (click): %s", got)
	}
	st(m).sortCommand("")
	if got := order(); got != "api,web,jobs" {
		t.Fatalf("back to the file's order: %s", got)
	}
}

// Every key in Help leaves at least two spaces before what it does, even
// one as wide as its column.
func TestHelpKeysNeverTouchTheirText(t *testing.T) {
	if got := keyCol("123456789012345678901234567890", 28); !strings.HasSuffix(got, "0  ") {
		t.Fatalf("keyCol: %q", got)
	}
	if got := keyCol("ab", 6); got != "ab    " {
		t.Fatalf("keyCol: %q", got)
	}
	m := keys(t, start(t, fixture(t), caps[0], 200, 120), "h")
	for _, l := range strings.Split(stripStyle(view(m)), "\n") {
		for _, k := range []string{":select <query>|all|none", ":doctor, :version, ..."} {
			if i := strings.Index(l, k); i >= 0 && !strings.HasPrefix(l[i+len(k):], "  ") {
				t.Fatalf("help line: %q", l)
			}
		}
	}
}
