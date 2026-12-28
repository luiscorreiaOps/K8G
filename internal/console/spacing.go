package console

import (
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// The console spaces every section title (s.section) the same way on
// every screen: one blank row before it, unless it opens the page, and
// one blank row after it. spaced applies that rule to a finished page,
// so no screen keeps its own spacing.

// isSection reports whether l is a section title: " ▌ TITLE".
func isSection(l line) bool {
	return len(l) >= 4 && l[0].s == " " && l[1].r == tui.Kind && (l[1].s == "▌" || l[1].s == "|") && l[3].r == tui.Strong
}

// isBlank reports whether l shows nothing.
func isBlank(l line) bool {
	for _, sg := range l {
		if strings.TrimSpace(sg.s) != "" {
			return false
		}
	}
	return true
}

// blankItem is an item that only spaces rows: nothing to select, copy or
// sort.
func blankItem(it item) bool {
	return it.act == nil && it.copy == "" && it.sorts == nil && it.res == nil && it.ai == nil && isBlank(it.l)
}

// spaceLines respaces a run of lines. prevBlank says the line above the
// run shows nothing, first that nothing is above it; it returns the
// respaced lines and, for each old index, its new one (nil when nothing
// changed).
func spaceLines(ls []line, prevBlank, first bool) ([]line, []int) {
	if !needsSpacing(len(ls), func(i int) bool { return isSection(ls[i]) }) {
		return ls, nil
	}
	out := make([]line, 0, len(ls)+4)
	index := make([]int, len(ls))
	after := false // the last line kept is a title
	for i, l := range ls {
		blank := isBlank(l)
		switch {
		case blank && (after || len(out) > 0 && isBlank(out[len(out)-1]) || len(out) == 0 && prevBlank && !first):
			// A blank after a title, or a second blank in a row, goes:
			// the rule puts back exactly one.
			index[i] = max(0, len(out)-1)
			continue
		case isSection(l):
			if n := len(out); n > 0 && !isBlank(out[n-1]) || n == 0 && !prevBlank && !first {
				out = append(out, nil)
			}
			index[i] = len(out)
			out = append(out, l)
			out = append(out, nil)
			after = true
			continue
		}
		after = false
		index[i] = len(out)
		out = append(out, l)
	}
	return out, index
}

// needsSpacing reports whether a run of n rows holds a title at all: most
// rows of a 100,000-row list hold none, and are kept as they are.
func needsSpacing(n int, title func(int) bool) bool {
	for i := 0; i < n; i++ {
		if title(i) {
			return true
		}
	}
	return false
}

// spaceItems respaces a list's rows the same way.
func spaceItems(items []item, prevBlank, first bool) []item {
	if !needsSpacing(len(items), func(i int) bool { return isSection(items[i].l) }) {
		return items
	}
	out := make([]item, 0, len(items)+4)
	after := false
	for _, it := range items {
		blank := blankItem(it)
		switch {
		case blank && (after || len(out) > 0 && blankItem(out[len(out)-1]) || len(out) == 0 && prevBlank && !first):
			continue
		case it.act == nil && isSection(it.l):
			if n := len(out); n > 0 && !blankItem(out[n-1]) || n == 0 && !prevBlank && !first {
				out = append(out, item{})
			}
			out = append(out, it, item{})
			after = true
			continue
		}
		after = false
		out = append(out, it)
	}
	return out
}

// spaced applies the spacing rule to a page: its head, then its rows or
// body, which follow the head on screen.
func spaced(p page) page {
	head, index := spaceLines(p.head, true, true)
	if index != nil {
		p.head = head
		p.headCopy = remap(p.headCopy, index)
		if p.headRow > 0 {
			p.headRow = index[p.headRow-1] + 1
		}
	}
	// What the rows follow: the head's last line.
	prevBlank, first := true, len(p.head) == 0
	if n := len(p.head); n > 0 {
		prevBlank = isBlank(p.head[n-1])
		if isSection(p.head[n-1]) {
			// spaceLines ended the head on the blank after its title.
			prevBlank = true
		}
	}
	p.items = spaceItems(p.items, prevBlank, first)
	if body, index := spaceLines(p.body, prevBlank, first); index != nil {
		p.body = body
		p.bodyCopy = remap(p.bodyCopy, index)
	}
	return p
}

// remap moves a line-keyed map to the lines' new indexes.
func remap(m map[int]string, index []int) map[int]string {
	if m == nil {
		return nil
	}
	out := make(map[int]string, len(m))
	for k, v := range m {
		if k >= 0 && k < len(index) {
			out[index[k]] = v
		}
	}
	return out
}
