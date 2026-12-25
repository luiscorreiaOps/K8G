package console

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// rowNames is the resource name of each finding row, in screen order.
func rowNames(m *model) []string {
	var out []string
	for _, it := range st(m).current().items {
		for _, f := range strings.Fields(stripStyle(it.l.plain())) {
			if strings.HasPrefix(f, "pod-") || strings.Contains(f, "/pod-") {
				out = append(out, f[strings.LastIndex(f, "/")+1:])
				break
			}
		}
	}
	return out
}

func sortFixture(t *testing.T, n int) *fakeSource {
	t.Helper()
	src := fixture(t)
	base := src.snap.Report.Findings
	src.snap.Report.Findings = nil
	for i := range n {
		f := base[i%len(base)]
		f.ID = fmt.Sprint(i)
		// One namespace and kind, so the resource order is the name order.
		f.Resource.Namespace, f.Resource.Kind = "demo", "Pod"
		f.Resource.Name = fmt.Sprintf("pod-%06d", (i*7919)%n)
		f.Severity = []string{"info", "critical", "warning"}[i%3]
		src.snap.Report.Findings = append(src.snap.Report.Findings, f)
	}
	return src
}

func TestSortingByKeysCommandsAndHeadings(t *testing.T) {
	m := start(t, sortFixture(t, 30), caps[0], 160, 60)
	m = drive(t, m, key("f"))
	def := rowNames(m)
	if len(def) != 30 {
		t.Fatalf("rows: %v", def)
	}

	// > moves to the next column: severity, then resource.
	m = drive(t, m, key(">"))
	m = drive(t, m, key(">"))
	if got := st(m).sortLabel(); got != "sorted by resource, ascending" {
		t.Fatal(got)
	}
	names := rowNames(m)
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Fatalf("not ascending at %d: %v", i, names)
		}
	}
	if v := stripStyle(m.view()); !strings.Contains(v, "RESOURCE ▲") {
		t.Fatalf("the sorted column shows no arrow:\n%s", v)
	}

	// Shift+down flips it.
	m = drive(t, m, key("shift+down"))
	names = rowNames(m)
	for i := 1; i < len(names); i++ {
		if names[i-1] < names[i] {
			t.Fatalf("not descending at %d: %v", i, names)
		}
	}
	if v := stripStyle(m.view()); !strings.Contains(v, "RESOURCE ▼") {
		t.Fatalf("descending shows no down arrow:\n%s", v)
	}

	// :sort severity desc puts info first; :sort alone restores K8G's order.
	st(m).sortCommand("sev desc")
	if first := stripStyle(st(m).current().items[0].l.plain()); !strings.Contains(first, "info") {
		t.Fatalf("severity descending starts with %q", first)
	}
	st(m).sortCommand("")
	if got := rowNames(m); strings.Join(got, ",") != strings.Join(def, ",") {
		t.Fatalf("default order not restored:\n%v\n%v", got, def)
	}
	st(m).sortCommand("nonsense")
	if !strings.Contains(st(m).flash, "usage: :sort [severity|resource|rule]") || st(m).flashRole != tui.Critical {
		t.Fatalf("bad column: %q", st(m).flash)
	}

	// A click on a heading sorts by it, a second click flips it.
	m.view()
	var res *zone
	for i, z := range m.lay.zones {
		if z.sort == 2 {
			res = &m.lay.zones[i]
		}
	}
	if res == nil {
		t.Fatal("no clickable RESOURCE heading")
	}
	m = drive(t, m, mouseMsg{x: res.x0, y: res.y, button: mouseLeft, press: true})
	if got := st(m).sortLabel(); got != "sorted by resource, ascending" {
		t.Fatal(got)
	}
	m = drive(t, m, mouseMsg{x: res.x0, y: res.y, button: mouseLeft, press: true})
	if got := st(m).sortLabel(); got != "sorted by resource, descending" {
		t.Fatal(got)
	}

	// The order is per screen, and a screen without columns says so.
	m = drive(t, m, key("o"))
	m = drive(t, m, key(">"))
	if !strings.Contains(st(m).flash, "no columns to sort") {
		t.Fatalf("overview: %q", st(m).flash)
	}
	m = drive(t, m, key("c"))
	m = drive(t, m, key(">"))
	if got := st(m).sortLabel(); got != "sorted by resource, ascending" {
		t.Fatal(got)
	}
	m = drive(t, m, key("i"))
	m = drive(t, m, key(">"))
	if got := st(m).sortLabel(); got != "sorted by severity, ascending" {
		t.Fatal(got)
	}
}

// TestSortingAHundredThousandRowsStaysResponsive checks that a large
// list is built once per snapshot: sorting and filtering pick and permute
// the finished rows, and drawing a frame does no list work at all.
func TestSortingAHundredThousandRowsStaysResponsive(t *testing.T) {
	if testing.Short() {
		t.Skip("large list")
	}
	const n = 100_000
	m := start(t, sortFixture(t, n), caps[0], 160, 50)
	m = drive(t, m, key("f"))
	m.view()
	built := st(m).tables[tabFindings].tb.items
	if len(built) != n {
		t.Fatalf("built %d rows", len(built))
	}
	timed := func(what string, budget time.Duration, do func()) {
		t.Helper()
		start := time.Now()
		do()
		m.view()
		if took := time.Since(start); took > budget {
			t.Errorf("%s took %s with %d rows (budget %s)", what, took, n, budget)
		}
	}
	for _, k := range []string{">", ">", ">", "shift+down", "shift+up", "<", "end", "home"} {
		timed("key "+k, 2*time.Second, func() { m = drive(t, m, key(k)) })
	}
	timed("filter", 2*time.Second, func() { st(m).filter = "pod-0000" })
	got := 0
	for _, it := range st(m).current().items {
		if it.res != nil {
			got++
		}
	}
	if got != 100 {
		t.Fatalf("filter kept %d rows, want 100", got)
	}
	timed("clear filter", 2*time.Second, func() { st(m).filter = "" })
	if &st(m).tables[tabFindings].tb.items[0] != &built[0] {
		t.Fatal("sorting or filtering rebuilt the table")
	}
	var frames time.Duration
	for range 10 {
		start := time.Now()
		m.view()
		frames += time.Since(start)
	}
	if avg := frames / 10; avg > 250*time.Millisecond {
		t.Errorf("a frame takes %s with %d rows", avg, n)
	}
}

func TestCoverageSortsByObjects(t *testing.T) {
	src := fixture(t)
	for i := range src.snap.Report.Coverage {
		src.snap.Report.Coverage[i].Objects = (i * 37) % 11
	}
	m := start(t, src, caps[0], 160, 60)
	m = drive(t, m, key("c"))
	if v := stripStyle(m.view()); !strings.Contains(v, "default order: problems first, then resource") || !strings.Contains(v, "Shift+←/→ column  ·  Shift+↑/↓ direction") {
		t.Fatalf("coverage does not say how it is ordered:\n%s", v)
	}
	st(m).sortCommand("objects desc")
	prev := -1
	for _, it := range st(m).current().items {
		f := strings.Fields(stripStyle(it.l.plain()))
		if len(f) < 3 || f[0] == "note" {
			continue
		}
		var n int
		if _, err := fmt.Sscan(f[2], &n); err != nil {
			t.Fatalf("row %q", f)
		}
		if prev >= 0 && n > prev {
			t.Fatalf("objects not descending: %d after %d", n, prev)
		}
		prev = n
	}
	if v := stripStyle(m.view()); !strings.Contains(v, "OBJECTS ▼") || !strings.Contains(v, "sorted by objects, descending") {
		t.Fatalf("no arrow on OBJECTS:\n%s", v)
	}
}

// TestHeadingsLineUpPastAThousandRows checks that the row numbers widen
// with the list and the headings, and their click zones, move with them.
func TestHeadingsLineUpPastAThousandRows(t *testing.T) {
	m := start(t, sortFixture(t, 1200), caps[0], 160, 40)
	m = drive(t, m, key("f"))
	m = drive(t, m, key("end"))
	lines := strings.Split(stripStyle(m.view()), "\n")
	heading, last := -1, ""
	for i, l := range lines {
		if strings.Contains(l, "SEVERITY") {
			heading = i
		}
		if strings.Contains(l, "1200 ") {
			last = l
		}
	}
	if heading < 0 || last == "" {
		t.Fatalf("no heading or row 1200:\n%s", strings.Join(lines, "\n"))
	}
	col := strings.Index(lines[heading], "SEVERITY")
	// The severity cell starts where its heading does.
	if got := strings.IndexFunc(last[col:], func(r rune) bool { return r != ' ' }); got != 0 {
		t.Fatalf("row 1200 does not line up with its heading:\n%q\n%q", lines[heading], last)
	}
	// The click zone keeps the place it has in a short list relative to
	// its heading.
	short := drive(t, start(t, sortFixture(t, 30), caps[0], 160, 40), key("f"))
	shortCol := -1
	for _, l := range strings.Split(stripStyle(short.view()), "\n") {
		if i := strings.Index(l, "SEVERITY"); i >= 0 {
			shortCol = i
		}
	}
	sp, ssp := st(m).current().sortSpans, st(short).current().sortSpans
	if len(sp) == 0 || len(ssp) == 0 || col-sp[0].x0 != shortCol-ssp[0].x0 || col <= shortCol {
		t.Fatalf("click zones %v under a heading at %d; a short list has %v at %d", sp, col, ssp, shortCol)
	}
}
