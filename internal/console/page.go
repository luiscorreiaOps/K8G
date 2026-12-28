package console

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// seg is a run of text with one role.
type seg struct {
	r tui.Role
	s string
}

// line is one row of text made of styled runs.
type line []seg

func (l line) render(c tui.Caps) string {
	var b strings.Builder
	for _, s := range l {
		if s.isBadge() {
			b.WriteString(c.Badge(s.r-badgeRole, strings.TrimSpace(s.s)))
			continue
		}
		if s.s == noteBar && !c.Unicode {
			s.s = asciiNoteBar
		}
		b.WriteString(c.Paint(s.r, s.s))
	}
	return b.String()
}

func (l line) plain() string {
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s.s)
	}
	return b.String()
}

// txt builds a line from alternating role, text pairs.
func txt(parts ...any) line {
	var l line
	r := tui.Plain
	for _, p := range parts {
		switch v := p.(type) {
		case tui.Role:
			r = v
		case string:
			l = append(l, seg{r, v})
			r = tui.Plain
		case []any:
			l = append(l, txt(v...)...)
		}
	}
	return l
}

// safe sanitizes text that came from the cluster or a file: control and
// format characters (escape sequences included) are removed.
func safe(s string) string { return evidence.Safe(s) }

// safeLong is safe for a detail page, where text is read in full: the
// same cleaning, secrets redacted, and a cap of 8 KiB instead of 256
// characters. Lists keep safe, so one long text never widens a table.
func safeLong(s string) string { return evidence.SafeText(s, 8<<10) }

// job is work an action asks the runner to do outside the state.
type job struct {
	kind   string // "investigate", "scan", "ask", "run" or "quit"
	target string
	ai     *aiRequest
	// argv is the validated command line of a "run" job.
	argv []string
	// query and with are a selection job's query and the resource it is
	// correlated with.
	query *SelectQuery
	with  *domain.ResourceRef
}

// action runs on the state when an item or button is chosen.
type action func(s *state) *job

type item struct {
	l   line
	act action
	// ai is the item an AI question about this row is about, if any.
	ai func(s *state) *aiItem
	// id names what the row is (a setting's name).
	id string
	// res is the resource the row is about, which Space marks.
	res *domain.ResourceRef
	// copy is the command a click on the row copies: a shown command's
	// lines, which are not rows to select (no number, no cursor).
	copy string
	// sorts are a heading row's sortable columns, from the line's start,
	// for clicks.
	sorts []span
}

type button struct {
	key   string
	label string
	act   action
}

// page is what a screen shows: fixed head lines, then either selectable
// items (lists) or a scrollable body (details), and action buttons.
type page struct {
	title string
	head  []line
	// foot are the page's notes: what a reader should keep in mind about
	// the whole screen (a partial list proves nothing absent). They sit
	// at the bottom, above the key bar, so the title, its keys and the
	// list read without a caveat in between.
	foot    []line
	items   []item
	body    []line
	buttons []button
	empty   string
	// about names what a page opened over a screen shows ("Pod demo/web"),
	// for the trail under the tabs.
	about string
	// headRow is 1 + the index in head of a sortable column heading, and
	// sortSpans are its columns' x ranges from the line's start, for
	// clicks; 0 means no heading.
	headRow   int
	sortSpans []span
	// ai is what the page is about, for the AI key and auto answers.
	ai *aiItem
	// live, on a page opened over a screen, builds the page for the
	// page's own filter, so / filters it as it is typed (the resource
	// search, a command's output).
	live func(s *state, filter string) page
	// match is the filter the rows answer to, highlighted on screen.
	match query
	// nowrap cuts body lines at the screen's edge instead of wrapping
	// them, so a command's tables stay aligned; Shift+left/right scroll
	// sideways.
	nowrap bool
	// settled keeps the cursor on a row that opens (see settle): lists
	// whose first item is a section heading.
	settled bool
	// bodyCopy and headCopy map a body or head line to the command a
	// click on it copies: every command the console shows copies with a
	// click.
	bodyCopy map[int]string
	headCopy map[int]string
}

// commandLines are the lines of shellCommand that hold the command: all
// but the IN A TERMINAL heading, which is no command.
func commandLines(from, to int) (int, int) { return from + 1, to }

// clickCopies makes a click on body lines from..to-1 copy text.
func (p *page) clickCopies(from, to int, text string) {
	if text == "" {
		return
	}
	if p.bodyCopy == nil {
		p.bodyCopy = map[int]string{}
	}
	for i := from; i < to; i++ {
		p.bodyCopy[i] = text
	}
}

// span is a column heading's x range and its sort column.
type span struct{ x0, x1, col int }

// wrap breaks l into lines of at most width cells, keeping each word's
// role; continuation lines start with indent spaces.
func wrap(l line, width, indent int) []line {
	if width < 8 || ansi.StringWidth(l.plain()) <= width {
		return []line{l}
	}
	type word struct {
		r tui.Role
		s string
	}
	var words []word
	lead := ""
	for i, s := range l {
		if s.isBadge() {
			// A badge is one word: it never splits.
			words = append(words, word(s))
			continue
		}
		text := s.s
		if i == 0 {
			trimmed := strings.TrimLeft(text, " ")
			lead = text[:len(text)-len(trimmed)]
			text = trimmed
		}
		for j, w := range strings.Split(text, " ") {
			if j > 0 && len(words) > 0 {
				words = append(words, word{tui.Plain, " "})
			}
			if w != "" {
				words = append(words, word{s.r, w})
			}
		}
	}
	var out []line
	cur := line{{tui.Plain, lead}}
	curW := ansi.StringWidth(lead)
	pad := strings.Repeat(" ", indent)
	for _, w := range words {
		ww := ansi.StringWidth(w.s)
		if w.s == " " {
			if curW+1 <= width {
				cur = append(cur, seg{tui.Plain, " "})
				curW++
			}
			continue
		}
		// A word that fits a fresh line starts one; a word longer than a
		// whole line (a path, a URL, a digest) starts where it is when
		// there is room, so a short word before it is not left alone.
		if curW+ww > width && curW > indent && (ww <= width-indent || width-curW < minPiece) {
			out = append(out, trimRight(cur))
			cur = line{{tui.Plain, pad}}
			curW = indent
		}
		// A word longer than its line is cut into line-sized pieces,
		// never shortened; a path breaks after a "/" when it can.
		for ww > width-curW {
			head, rest := cutPath(w.s, width-curW)
			if head == "" {
				break
			}
			cur = append(cur, seg{w.r, head})
			out = append(out, trimRight(cur))
			cur = line{{tui.Plain, pad}}
			curW = indent
			w.s, ww = rest, ansi.StringWidth(rest)
		}
		if w.s != "" {
			cur = append(cur, seg(w))
			curW += ww
		}
	}
	return append(out, trimRight(cur))
}

func trimRight(l line) line {
	for len(l) > 0 && strings.TrimSpace(l[len(l)-1].s) == "" {
		l = l[:len(l)-1]
	}
	return l
}

// col is one column of an aligned table: max caps its width (0: no cap)
// and right aligns it (counts).
type col struct {
	max   int
	right bool
	// min widens the column to at least this, so two tables can share
	// a column's width.
	min int
}

// align lays rows of cells out as a table, the way K8G's text reports do:
// every column but the last is as wide as its widest cell, at most its
// max (a longer cell is cut with ell), and columns are joined by sep. The
// last column is left as it is, so it takes the rest of the row. Every
// row has one cell per column.
func align(ell, sep string, cols []col, rows ...[]line) []line {
	out, _ := alignWidths(ell, sep, cols, rows...)
	return out
}

// alignWidths is align that also returns each column's width.
func alignWidths(ell, sep string, cols []col, rows ...[]line) ([]line, []int) {
	widths := make([]int, len(cols))
	for _, r := range rows {
		for i := 0; i < len(cols)-1 && i < len(r); i++ {
			widths[i] = max(widths[i], ansi.StringWidth(r[i].plain()))
		}
	}
	for i, c := range cols {
		widths[i] = max(widths[i], c.min)
		if c.max > 0 {
			widths[i] = min(widths[i], c.max)
		}
	}
	out := make([]line, 0, len(rows))
	for _, r := range rows {
		out = append(out, padRow(ell, sep, cols, widths, r))
	}
	return out, widths
}

// padRow lays one row's cells out in columns of the given widths.
func padRow(ell, sep string, cols []col, widths []int, r []line) line {
	var l line
	for i, cell := range r {
		if i > 0 {
			l = append(l, seg{tui.Plain, sep})
		}
		if i == len(cols)-1 {
			l = append(l, cell...)
			continue
		}
		cell = cell.cut(widths[i], ell)
		pad := seg{tui.Plain, strings.Repeat(" ", max(0, widths[i]-ansi.StringWidth(cell.plain())))}
		if cols[i].right {
			l = append(append(l, pad), cell...)
		} else {
			l = append(append(l, cell...), pad)
		}
	}
	return l
}

// spans turns column widths into click ranges for the first n columns of
// a heading drawn after prefix cells, columns joined by sep.
func spans(prefix int, sep string, widths []int, n int) []span {
	var out []span
	x := prefix
	for i := 0; i < n && i < len(widths); i++ {
		out = append(out, span{x0: x, x1: x + widths[i], col: i + 1})
		x += widths[i] + len(sep)
	}
	return out
}

// cut shortens l to at most width cells, ending in ell when it cut.
func (l line) cut(width int, ell string) line {
	if ansi.StringWidth(l.plain()) <= width {
		return l
	}
	room := max(0, width-ansi.StringWidth(ell))
	var out line
	for _, s := range l {
		w := ansi.StringWidth(s.s)
		if w <= room {
			out = append(out, s)
			room -= w
			continue
		}
		out = append(out, seg{s.r, ansi.Truncate(s.s, room, "") + ell})
		return out
	}
	return out
}

// indent puts prefix before every line.
func indent(prefix string, ls []line) []line {
	out := make([]line, len(ls))
	for i, l := range ls {
		out[i] = append(txt(prefix), l...)
	}
	return out
}

// cutWidth splits s after at most width cells, keeping wide characters
// whole.
// minPiece is the narrowest room a long word starts in at a line's end.
const minPiece = 12

// cutPath is cutWidth, but cuts just after the last "/" or other path
// separator of the head when that keeps at least a third of the line, so
// a wrapped path breaks between its parts.
func cutPath(s string, width int) (head, rest string) {
	head, rest = cutWidth(s, width)
	if rest == "" {
		return head, rest
	}
	if i := strings.LastIndexAny(head, "/\\:;,=&?"); i >= 0 && ansi.StringWidth(head[:i+1]) >= width/3 {
		return s[:i+1], s[i+1:]
	}
	return head, rest
}

func cutWidth(s string, width int) (head, rest string) {
	w := 0
	for i, r := range s {
		rw := ansi.StringWidth(string(r))
		if w+rw > width {
			return s[:i], s[i:]
		}
		w += rw
	}
	return s, ""
}
