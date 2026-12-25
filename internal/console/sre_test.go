package console

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// fakeSRE keeps a declarations file in memory and changes it with the
// same ApplyEdit the CLI uses.
type fakeSRE struct {
	mu       sync.Mutex
	file     string
	db       string
	raw      []byte
	edits    []sre.EditResult
	reports  []string
	clusters []string
}

func (f *fakeSRE) SREFiles() (string, string) { return f.file, f.db }

func (f *fakeSRE) SREDeclarations() (sre.Declarations, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.raw) == 0 {
		return sre.Declarations{}, nil
	}
	return sre.ParseDeclarations(f.raw, f.file)
}

func (f *fakeSRE) SREStatus(_ context.Context, _ string) (SREOverview, error) {
	d, err := f.SREDeclarations()
	if err != nil {
		return SREOverview{}, err
	}
	var ov SREOverview
	att := 99.95
	for _, s := range d.SLOs {
		ov.SLOs = append(ov.SLOs, sre.SLOStatus{Name: s.Name, SLI: s.SLI.Kind(), Objective: s.Objective, Window: s.Window, State: sre.StateOK, AttainmentPercent: &att})
	}
	for _, a := range d.SLAs {
		ov.SLAs = append(ov.SLAs, sre.SLAStatus{Name: a.Name, Party: a.Party, Service: a.Service, Owner: a.Owner, Timezone: a.Timezone, State: sre.SLAMet})
	}
	return ov, nil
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e")
	v := stripStyle(view(m))
	if st(m).tab != tabSRE || !strings.Contains(v, "api") || !strings.Contains(v, "99.950%") || !strings.Contains(v, "/work/sre.yaml") {
		t.Fatalf("screen:\n%s", v)
	}
	if !strings.Contains(v, "the cluster is only read") {
		t.Fatalf("the screen does not say the cluster is only read:\n%s", v)
	}
}

func TestSREScreenWithoutABackend(t *testing.T) {
	m := keys(t, start(t, fixture(t), caps[0], 120, 40), "e")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "enter", "w")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "enter", "w", "4")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "enter", "w", "2", "1")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "enter", "w", "2", "1", "r")
	if st(m).sre.draft == nil || st(m).current().title != formTitle {
		t.Fatal("r dropped a form with unsaved changes")
	}
}

func TestSRENewSLOWithATakenNameIsRefused(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "n", "1", "enter")
	m = typeText(t, m, "api")
	m = keys(t, m, "enter", "w")
	if len(src.edits) != 0 || st(m).flashRole != tui.Critical || !strings.Contains(st(m).flash, "already declared") {
		t.Fatalf("flash %q edits %v", st(m).flash, src.edits)
	}
}

func TestSREInvalidSaveKeepsTheForm(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "n", "1", "enter")
	m = typeText(t, m, "fresh")
	// A ratio SLO without queries.
	m = keys(t, m, "enter", "w")
	if len(src.edits) != 0 || st(m).sre.draft == nil || st(m).flashRole != tui.Critical {
		t.Fatalf("flash %q edits %v", st(m).flash, src.edits)
	}
}

func TestSREPreviewShowsWhatSaveWouldRefuse(t *testing.T) {
	src := sreFixture(t, consoleSRE)
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "n", "v")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "enter", "d")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "p")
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
	in := strings.NewReader("e\n1\nw\n2\n1\nw\nq\n")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e")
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
	m := keys(t, start(t, src, caps[0], 120, 40), "e", "enter", "w", "2", "1")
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

func TestSREAttentionCountsWhatNeedsIt(t *testing.T) {
	s := &state{}
	if s.sreAttention() != nil {
		t.Fatal("an empty screen has an attention line")
	}
	s.sre.ov = &SREOverview{
		SLOs: []sre.SLOStatus{{Name: "a", State: sre.StateExhausted}, {Name: "b", State: sre.StateOK}, {Name: "c", State: sre.StateAtRisk}},
		SLAs: []sre.SLAStatus{{Name: "x", State: sre.SLABreached}, {Name: "y", State: sre.SLAMet}},
	}
	got := s.sreAttention().plain()
	for _, want := range []string{"1 SLA breached", "1 SLO budget exhausted", "1 SLO at risk"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q lacks %q", got, want)
		}
	}
	if strings.Index(got, "SLA breached") > strings.Index(got, "SLO budget") {
		t.Fatalf("a broken contract is not first: %q", got)
	}
	s.sre.ov.SLOs, s.sre.ov.SLAs = nil, []sre.SLAStatus{{Name: "y", State: sre.SLAMet}}
	if s.sreAttention() != nil {
		t.Fatal("all met still shows an attention line")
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
	if v := strings.Join(strings.Fields(stripStyle(view(m))), " "); !strings.Contains(v, "--db /work/k8g.db --cluster "+cluster) {
		t.Fatalf("the shell command does not name the cluster:\n%s", v)
	}
	m = keys(t, m, "n", "2")
	if d := st(m).sre.draft; d == nil || d.slo.SLI.Incidents == nil || d.slo.SLI.Incidents.Cluster != cluster {
		t.Fatalf("an incidents template is not scoped to the observed cluster: %+v", d)
	}
}
