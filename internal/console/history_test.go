package console

import (
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// TestIncidentsShowTheirHistoryOnlyWithADB pins the --db history columns:
// shown with History, dashes for an incident --db never recorded (with a
// footnote that this is not proof it is new), absent without --db.
var historyCaps = tui.Caps{Unicode: true}

func TestIncidentsShowTheirHistoryOnlyWithADB(t *testing.T) {
	f := fixture(t)
	m := start(t, f, historyCaps, 200, 60)
	st(m).setTab(tabIncidents)
	if v := m.view(); strings.Contains(v, "FIRST SEEN") {
		t.Fatalf("history columns without --db:\n%s", v)
	}
	f = fixture(t)
	is := domain.SortedIncidents(f.snap.Report.Incidents)
	if len(is) < 2 {
		t.Fatalf("fixture has %d incidents", len(is))
	}
	first := time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)
	f.snap.History = map[string]IncidentSeen{is[0].ID: {FirstSeen: first, LastSeen: first.Add(26 * time.Hour), Occurrences: 8, Lifecycle: "open"}}
	m = start(t, f, historyCaps, 200, 60)
	st(m).setTab(tabIncidents)
	v := m.view()
	for _, want := range []string{"SEEN", "FIRST SEEN", "LAST SEEN", "8x", "2026-12-01 08:30", "2026-12-02 10:30", "not that it is new"} {
		if !strings.Contains(v, want) {
			t.Fatalf("missing %q:\n%s", want, v)
		}
	}
	tb := st(m).incidents()
	if got := tb.key(1, 4); got.n != 0 {
		t.Fatalf("an unrecorded incident sorts as seen %d times", got.n)
	}
	if got := tb.key(0, 4); got.n != 8 {
		t.Fatalf("seen sort key %d, want 8", got.n)
	}
}

// TestAFindingNamesWhatItsEvidenceObserved pins the detail's EVIDENCE: the
// object each reference observed and when, not a bare ID.
func TestAFindingNamesWhatItsEvidenceObserved(t *testing.T) {
	f := fixture(t)
	m := start(t, f, historyCaps, 200, 60)
	fs := domain.SortedFindings(f.snap.Report.Findings)
	p := st(m).findingDetail(fs[0])
	var b strings.Builder
	for _, l := range p.body {
		for _, sg := range l {
			b.WriteString(sg.s)
		}
		b.WriteString("\n")
	}
	text := b.String()
	if !strings.Contains(text, "observ") || !strings.Contains(text, fs[0].Resource.Name) {
		t.Fatalf("evidence without its object:\n%s", text)
	}
}

// TestATimeFromAnotherDayCarriesItsDate pins that the overview and the
// evidence never show a bare time of day for an older snapshot.
func TestATimeFromAnotherDayCarriesItsDate(t *testing.T) {
	now := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	for in, want := range map[time.Time]string{
		time.Date(2026, 12, 28, 0, 30, 5, 0, time.UTC):                        "00:30:05 UTC",
		time.Date(2026, 12, 27, 23, 59, 0, 0, time.UTC):                       "2026-12-27 23:59:00 UTC",
		time.Date(2025, 12, 28, 0, 30, 0, 0, time.UTC):                        "2025-12-28 00:30:00 UTC",
		time.Date(2026, 12, 27, 22, 30, 0, 0, time.FixedZone("BRT", -3*3600)): "01:30:00 UTC",
	} {
		if got := clockStamp(in, now, time.UTC); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}
