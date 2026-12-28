package console

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// sortSpec is a list's order. col 0 keeps K8G's default order (severity,
// then resource); col n sorts by the nth name in sortColumns, ascending
// or, with desc, descending. Sorting is stable, so equal rows keep the
// default order among themselves.
type sortSpec struct {
	col  int
	desc bool
}

// sortColumns names the sortable columns of each list screen, in the
// order the table shows them.
var sortColumns = map[int][]string{
	tabFindings:  {"severity", "resource", "rule"},
	tabIncidents: {"severity", "resource", "findings", "rules"},
	tabCoverage:  {"resource", "status", "objects", "pages"},
	tabSRE:       {"name", "state", "objective", "attained", "budget", "burn", "window"},
}

// sortKey is one row's value in the sort column: a number or a text.
type sortKey struct {
	n int
	s string
}

func findingKey(f domain.Finding, col int) sortKey {
	switch col {
	case 1:
		return sortKey{n: domain.SeverityRank(f.Severity)}
	case 2:
		return sortKey{s: strings.ToLower(ref(f.Resource))}
	}
	return sortKey{s: f.Analyzer}
}

func incidentKey(i domain.Incident, col int) sortKey {
	switch col {
	case 1:
		return sortKey{n: domain.SeverityRank(i.Severity)}
	case 2:
		return sortKey{s: strings.ToLower(ref(i.Resource))}
	case 3:
		return sortKey{n: len(i.FindingRefs)}
	}
	return sortKey{s: strings.Join(i.Rules, ",")}
}

func coverageKey(c domain.Coverage, col int) sortKey {
	switch col {
	case 1:
		return sortKey{s: resourceName(c.Resource)}
	case 2:
		return sortKey{n: domain.CoverageRank(c.Status), s: c.Status}
	case 3:
		return sortKey{n: c.Objects}
	}
	return sortKey{n: c.Pages}
}

// sortable reports whether the screen on top is a sortable list.
func (s *state) sortable() bool {
	_, ok := sortColumns[s.tab]
	return ok && len(s.stack) == 0 && s.snap != nil
}

// setSort changes the current list's order and keeps the cursor on top,
// since the rows it pointed at moved.
func (s *state) setSort(spec sortSpec) {
	s.sort[s.tab] = spec
	s.cursor[s.tab], s.off[s.tab] = 0, 0
	if s.tab == tabSRE {
		s.sreTouched()
	}
	s.say(s.sortLabel())
}

// sortStep moves the sort column by delta, through the default order.
func (s *state) sortStep(delta int) {
	if !s.sortable() {
		s.say("this screen has no columns to sort; Findings, Incidents, Coverage and SRE do")
		return
	}
	n := len(sortColumns[s.tab]) + 1
	spec := s.sort[s.tab]
	spec.col = ((spec.col+delta)%n + n) % n
	s.setSort(spec)
}

// sortDirection sets the current list's direction.
func (s *state) sortDirection(desc bool) {
	if !s.sortable() {
		s.say("this screen has no columns to sort; Findings, Incidents, Coverage and SRE do")
		return
	}
	spec := s.sort[s.tab]
	if spec.col == 0 {
		spec.col = 1
	}
	spec.desc = desc
	s.setSort(spec)
}

// sortHeader toggles a column from a click on its heading: a new column
// sorts ascending, the sorted one flips.
func (s *state) sortHeader(col int) {
	spec := s.sort[s.tab]
	if spec.col == col {
		spec.desc = !spec.desc
	} else {
		spec = sortSpec{col: col}
	}
	s.setSort(spec)
}

// sortCommand runs ":sort [column] [asc|desc]"; ":sort" alone goes back
// to the default order.
func (s *state) sortCommand(arg string) {
	if !s.sortable() {
		s.fail("sort works on Findings, Incidents, Coverage and SRE")
		return
	}
	cols := sortColumns[s.tab]
	words := strings.Fields(strings.ToLower(arg))
	if len(words) == 0 {
		s.setSort(sortSpec{})
		return
	}
	spec := sortSpec{}
	for i, c := range cols {
		if strings.HasPrefix(c, words[0]) {
			spec.col = i + 1
			break
		}
	}
	if spec.col == 0 {
		s.fail("usage: :sort [" + strings.Join(cols, "|") + "] [asc|desc]")
		return
	}
	if len(words) > 1 {
		switch words[1] {
		case "asc", "up":
		case "desc", "down":
			spec.desc = true
		default:
			s.fail("usage: :sort [" + strings.Join(cols, "|") + "] [asc|desc]")
			return
		}
	}
	s.setSort(spec)
}

// sortLabel says how the current list is ordered.
func (s *state) sortLabel() string { return s.sortLabelOf(s.tab) }

// sortLabelOf says how list t is ordered.
func (s *state) sortLabelOf(t int) string {
	spec := s.sort[t]
	if spec.col == 0 {
		if t == tabSRE {
			return "file order"
		}
		if t == tabCoverage {
			return "default order: problems first, then resource"
		}
		return "default order: severity, then resource"
	}
	dir := "ascending"
	if spec.desc {
		dir = "descending"
	}
	return fmt.Sprintf("sorted by %s, %s", sortColumns[t][spec.col-1], dir)
}

// arrows are the sort direction marks.
func (s *state) arrows() (up, down string) {
	if !s.caps.Unicode {
		return "^", "v"
	}
	return "▲", "▼"
}

// headingCells is a list's column titles, the sorted one marked with an
// arrow. With reserve every sortable title carries an arrow, so column
// widths measured from it leave room for whichever column gets sorted.
// colHead is a column heading's role: dimmed, so a heading never reads
// as one of the names or values under it.
const colHead = tui.Meta

func (s *state) headingCells(t int, titles []string, reserve bool) []line {
	spec := s.sort[t]
	up, down := s.arrows()
	n := len(sortColumns[t])
	out := make([]line, len(titles))
	for i, title := range titles {
		switch {
		case reserve && i < n:
			out[i] = txt(colHead, title+" "+up)
		case !reserve && spec.col == i+1:
			arrow := up
			if spec.desc {
				arrow = down
			}
			out[i] = txt(tui.Keyword, title+" "+arrow)
		default:
			out[i] = txt(colHead, title)
		}
	}
	return out
}

// table is a list screen built once per snapshot, in K8G's default
// order: filtering and sorting only pick and permute the finished rows, so
// a keystroke costs a pass over precomputed text and a sort, never a
// rebuild of 100,000 rows.
type table struct {
	p page // the screen without heading and rows
	// head is the screen's head for n rows shown; search is each row's
	// lowercase filter text (nil: the list is never filtered).
	head   func(n int) []line
	keys   [][2]string // what the screen accepts besides sorting
	search []string
	titles []string
	cols   []col
	widths []int
	items  []item
	// key is row i's value in sort column col; extra are rows that never
	// move, such as notes after the table.
	key   func(i, col int) sortKey
	extra []item
}

// newTable aligns rows under titles, reserving room for the sort arrow.
func (s *state) newTable(t int, p page, titles []string, cols []col, rows [][]line, key func(i, col int) sortKey) table {
	tb := table{p: p, titles: titles, cols: cols, key: key}
	if len(rows) == 0 {
		return tb
	}
	aligned, widths := alignWidths(s.caps.G().Ellipsis, "  ", cols, append([][]line{s.headingCells(t, titles, true)}, rows...)...)
	tb.widths = widths
	tb.items = make([]item, len(rows))
	for i, l := range aligned[1:] {
		tb.items[i] = item{l: append(txt(" "), l...)}
	}
	return tb
}

type cachedTable struct {
	snap *Snapshot
	tb   table
}

// listPage is list screen t, filtered and in its current order. The
// table is built once per snapshot, the page once per filter and order.
func (s *state) listPage(t int, build func() table) page {
	return s.cached(t, func() page {
		c, ok := s.tables[t]
		if !ok || c.snap != s.snap {
			if s.tables == nil {
				s.tables = map[int]cachedTable{}
			}
			c = cachedTable{s.snap, build()}
			s.tables[t] = c
		}
		tb := c.tb
		idx := make([]int, 0, len(tb.items))
		q := parseQuery(s.filter)
		for i := range tb.items {
			if q.empty() || tb.search == nil || q.match(tb.search[i]) {
				idx = append(idx, i)
			}
		}
		p := tb.p
		p.match = q
		if !q.empty() && len(idx) == 0 {
			p.empty = "nothing here matches '" + safe(q.raw) + "': Esc clears the filter"
		}
		if tb.head != nil {
			p.head = tb.head(len(idx))
		}
		// Every sortable list says how it is ordered, on its summary line,
		// and what can be pressed, on its keys line, then leaves a gap.
		if len(p.head) > 0 {
			first := append(slices.Clip(p.head[0]), seg{tui.Meta, "   " + s.sortLabelOf(t)})
			p.head = append([]line{first}, p.head[1:]...)
		}
		p.head = append(slices.Clip(p.head), s.keys(append(slices.Clip(tb.keys), s.sortKeys()...)...), nil)
		if len(idx) > 0 {
			// The heading lines up with the rows, which the list draws
			// after a pointer and a number column.
			heading := padRow(s.caps.G().Ellipsis, "  ", tb.cols, tb.widths, s.headingCells(t, tb.titles, false))
			// pointer, space, number column, space
			prefix := 2 + numberWidth(len(idx)+len(tb.extra)) + 1
			p.head = append(slices.Clip(p.head), append(txt(strings.Repeat(" ", prefix)), heading...))
			p.headRow, p.sortSpans = len(p.head), spans(prefix, "  ", tb.widths, len(sortColumns[t]))
		}
		idx = ordered(idx, s.sort[t], tb.key)
		p.items = make([]item, 0, len(idx)+len(tb.extra))
		for _, i := range idx {
			p.items = append(p.items, tb.items[i])
		}
		p.items = append(p.items, tb.extra...)
		p.items = append(p.items, s.alsoResources(q)...)
		return p
	})
}

// alsoResources is the row under a filtered list that leads to every
// resource the filter matches, healthy ones included: a list holds only
// what has findings.
func (s *state) alsoResources(q query) []item {
	if q.empty() || s.snap == nil {
		return nil
	}
	n := len(s.resources().find(q))
	if n == 0 {
		return nil
	}
	raw := q.raw
	return []item{{l: nil}, {
		l:   txt(" ", tui.Keyword, s.caps.G().Arrow+" ", fmt.Sprintf("also %d %s match '%s'", n, plural(n, "resource", "resources"), safe(raw)), tui.Meta, "  open the resource search"),
		act: func(st *state) *job { st.push(st.findPage()); st.setFilter(raw); return nil },
	}}
}

// ordered is the row indexes idx in spec's order. Every row's key is
// computed once, then sorted stably, so equal rows keep K8G's default
// order.
func ordered(idx []int, spec sortSpec, key func(i, col int) sortKey) []int {
	if spec.col == 0 || len(idx) < 2 {
		return idx
	}
	type row struct {
		k sortKey
		i int
	}
	rows := make([]row, len(idx))
	for j, i := range idx {
		rows[j] = row{key(i, spec.col), i}
	}
	slices.SortStableFunc(rows, func(a, b row) int {
		c := cmp.Compare(a.k.n, b.k.n)
		if c == 0 {
			c = strings.Compare(a.k.s, b.k.s)
		}
		if spec.desc {
			return -c
		}
		return c
	})
	out := make([]int, len(rows))
	for j, r := range rows {
		out[j] = r.i
	}
	return out
}

// cachedPage is a built screen and what it was built from.
type cachedPage struct {
	key pageKey
	p   page
}

type pageKey struct {
	snap   *Snapshot
	filter string
	sort   sortSpec
	// textMode dims the Overview's mark, so a page built in one mode is
	// not shown in the other.
	textMode bool
}

// cached returns tab t's page, building it only when the snapshot, the
// filter or the order changed: a list of 100,000 findings is built once,
// not on every frame.
func (s *state) cached(t int, build func() page) page {
	key := pageKey{s.snap, s.filter, s.sort[t], s.textMode}
	if c, ok := s.cache[t]; ok && c.key == key {
		return c.p
	}
	p := build()
	if s.cache == nil {
		s.cache = map[int]cachedPage{}
	}
	s.cache[t] = cachedPage{key, p}
	return p
}
