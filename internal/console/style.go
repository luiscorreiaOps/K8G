package console

import (
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// The console says things in the same few shapes on every screen, so a
// reader learns them once:
//
//   - a page that answers an action starts with a badge naming what it is
//     (FINDING, INVESTIGATION, MAP, EXPLAIN), then what it is about;
//   - its parts open with a colored bar and a bold title;
//   - a caveat to keep in mind is a NOTE, apart from the data;
//   - what can be pressed is on its own "keys" line;
//   - a list says how many rows it has first, in bold;
//   - where the console is shows as a "path" line under the tabs.

// badgeRole marks a segment drawn as a solid badge of role r-badgeRole.
const badgeRole tui.Role = 64

// badge is a solid label. Its text is padded so it is as wide with color
// (reverse video) as without ("[text]").
func badge(r tui.Role, text string) seg { return seg{badgeRole + r, " " + text + " "} }

func (s seg) isBadge() bool { return s.r >= badgeRole }

// subTone gives a page opened over a screen its own badge tone: the
// screens' pink badge on its first line becomes lilac (tui.Sub), so a
// sub page reads as part of the screen it came from.
func subTone(p page) page {
	if len(p.head) == 0 {
		return p
	}
	first := p.head[0]
	for i, sg := range first {
		if sg.r == badgeRole+tui.Kind {
			l := append(line(nil), first...)
			l[i].r = badgeRole + tui.Sub
			head := append([]line(nil), p.head...)
			head[0] = l
			p.head = head
			break
		}
	}
	return p
}

// section opens a part of a page.
func (s *state) section(title, note string) line {
	bar := "▌"
	if !s.caps.Unicode {
		bar = "|"
	}
	l := txt(" ", tui.Kind, bar, " ", tui.Strong, title)
	if note != "" {
		l = append(l, txt("  ", tui.Meta, note)...)
	}
	return l
}

// answer is the first line of a page that answers an action.
func answer(kind string, about ...any) line { return answerRole(tui.Kind, kind, about...) }

// titled opens a screen's summary line with its pink badge, as the Map
// screen opens: " INCIDENTS   7 incidents ...".
func titled(kind string, l line) line {
	if len(l) > 0 && strings.TrimSpace(l[0].s) == "" {
		l = l[1:]
	}
	return append(line{{tui.Plain, " "}, badge(tui.Kind, kind), {tui.Plain, "  "}}, l...)
}

// answerRole is answer with the badge in role r: ERROR in red for a
// failure, COLLECTING in the info color while waiting.
func answerRole(r tui.Role, kind string, about ...any) line {
	return append(line{{tui.Plain, " "}, badge(r, kind), {tui.Plain, "  "}}, txt(about...)...)
}

// note is a caveat, apart from the data it is about: muted, behind a
// gray bar and a gray NOTE badge, so it reads as an aside. Every note in
// the console has this shape; a longer one is a callout.
func note(text string) line {
	return line{{tui.Plain, " "}, {tui.Meta, noteBar}, {tui.Plain, " "}, badge(tui.Meta, "NOTE"), {tui.Meta, "  " + text}}
}

// footnote is a page-wide note for page.foot. It has the note's shape,
// NOTE badge included, so a caveat reads the same wherever it sits; only
// its place, under the content, keeps it out of the way.
func footnote(text string) line { return note(text) }

// joinNotes shows one NOTE badge for a run of notes: a note right under
// another keeps its bar and text, with blank space where the badge was,
// so the texts stay aligned. ls is not changed.
func joinNotes(ls []line) []line {
	out := make([]line, len(ls))
	for i, l := range ls {
		out[i] = l
		if i == 0 || !isNote(l) || !isNote(ls[i-1]) {
			continue
		}
		cp := make(line, len(l))
		copy(cp, l)
		for j, s := range cp {
			if s.isBadge() {
				cp[j] = seg{tui.Plain, strings.Repeat(" ", len([]rune(s.s)))}
				break
			}
		}
		out[i] = cp
	}
	return out
}

// isNote reports whether l has the note's shape.
func isNote(l line) bool {
	for _, s := range l {
		if s.isBadge() {
			return s.s == " NOTE "
		}
	}
	return false
}

// noteBar opens every line of a note. A box-drawing bar has an ASCII
// stand-in the page renderer swaps in (see asciiNoteBar).
const (
	noteBar      = "▏"
	asciiNoteBar = "|"
)

// keys lists what can be pressed on this screen.
func (s *state) keys(ks ...[2]string) line {
	sep := "  ·  "
	if !s.caps.Unicode {
		sep = "  -  "
	}
	l := txt(" ", tui.Meta, "keys", "  ")
	for i, k := range ks {
		if i > 0 {
			l = append(l, seg{tui.Meta, sep})
		}
		l = append(l, seg{tui.Keyword, k[0]}, seg{tui.Meta, " " + k[1]})
	}
	return l
}

// sortKeys are the keys every sortable list accepts.
func (s *state) sortKeys() [][2]string {
	col, dir := "Shift+←/→", "Shift+↑/↓"
	if !s.caps.Unicode {
		col, dir = "Shift+left/right", "Shift+up/down"
	}
	return [][2]string{{col, "column"}, {dir, "direction"}, {"click", "a heading sorts by it"}}
}

// summary is a list's count in bold, then what qualifies it.
func summary(count string, more ...string) line {
	l := txt(" ", tui.Strong, count)
	for _, m := range more {
		if m != "" {
			l = append(l, seg{tui.Meta, "   " + m})
		}
	}
	return l
}

// callout is a note with a title and lines, the same shape as note: the
// bar runs down every line and the text lines up after the badge.
func (s *state) callout(title string, lines ...string) []line {
	out := []line{note(strings.TrimSpace(title))}
	for _, t := range lines {
		out = append(out, line{{tui.Plain, " "}, {tui.Meta, noteBar}, {tui.Plain, " "}, {tui.Meta, "        " + t}})
	}
	return out
}
