package console

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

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

// job is work an action asks the runner to do outside the state.
type job struct {
	kind   string // "investigate", "scan" or "quit"
	target string
}

// action runs on the state when an item or button is chosen.
type action func(s *state) *job

type item struct {
	l   line
	act action
}

type button struct {
	key   string
	label string
	act   action
}

// page is what a screen shows: fixed head lines, then either selectable
// items (lists) or a scrollable body (details), and action buttons.
type page struct {
	title   string
	head    []line
	items   []item
	body    []line
	buttons []button
	empty   string
}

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
		if curW+ww > width && curW > indent {
			out = append(out, trimRight(cur))
			cur = line{{tui.Plain, pad}}
			curW = indent
		}
		if ww > width-curW {
			w.s = ansi.Truncate(w.s, width-curW, "")
			ww = ansi.StringWidth(w.s)
		}
		cur = append(cur, seg(w))
		curW += ww
	}
	return append(out, trimRight(cur))
}

func trimRight(l line) line {
	for len(l) > 0 && strings.TrimSpace(l[len(l)-1].s) == "" {
		l = l[:len(l)-1]
	}
	return l
}
