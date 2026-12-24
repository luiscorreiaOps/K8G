package console

import (
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// The first collection opens on a short intro: the mark, a line typed in
// and a sweeping bar. It shows for at least introMin and for as long as
// the collection takes, and never again in the session: later scans run
// in the header like any other job.
const (
	introText = "Welcome to K8G! More at @luiscorreiaOps"
	introTick = 50 * time.Millisecond  // frame pace while it animates
	introType = 700 * time.Millisecond // time to type the whole line
	introBar  = 28                     // bar width in cells
	introRun  = 7                      // sweeping block width
	introLap  = 1400 * time.Millisecond
)

// introMin is how long the intro stays at least; tests set it to zero.
var introMin = time.Second

// tickPace is how often the screen redraws while ticking.
func (m *model) tickPace() time.Duration {
	if m.intro {
		return introTick
	}
	return tickEvery
}

// introView is the whole screen during the first collection.
func (m *model) introView() string {
	c := m.s.caps
	g := c.G()
	t := m.now().Sub(m.introFrom)

	var block []string
	for _, runs := range c.FoxArt() {
		var b strings.Builder
		for _, r := range runs {
			b.WriteString(c.Paint(r.Role, r.Text))
		}
		block = append(block, b.String())
	}
	block = append(block, "")

	// The line types itself in, a cursor at its end until it is done.
	runes := []rune(introText)
	n := len(runes)
	if t < introType {
		n = int(int64(len(runes)) * int64(t) / int64(introType))
	}
	typed := c.Paint(tui.Meta, string(runes[:n]))
	if n < len(runes) {
		cursor := "_"
		if c.Unicode {
			cursor = "▏"
		}
		typed += c.Paint(tui.Keyword, cursor) + strings.Repeat(" ", len(runes)-n-1)
	}
	block = append(block, typed, "")

	// An indeterminate bar: a block sweeping back and forth.
	span := introBar - introRun
	pos := int(int64(t%introLap) * int64(2*span) / int64(introLap))
	if pos > span {
		pos = 2*span - pos
	}
	fill, track := g.Bar, g.BarEmpty
	bar := c.Paint(tui.Meta, strings.Repeat(track, pos)) + c.Paint(tui.Keyword, strings.Repeat(fill, introRun)) + c.Paint(tui.Meta, strings.Repeat(track, span-pos))
	if !c.Unicode {
		bar = "[" + bar + "]"
	}
	block = append(block, bar)

	// Centered, each line on its own so the mark keeps its shape.
	width := 0
	for _, l := range block {
		width = max(width, ansi.StringWidth(l))
	}
	left := strings.Repeat(" ", max(0, (m.w-width)/2))
	top := max(0, (m.h-len(block))/2)
	rows := make([]string, 0, m.h)
	for range top {
		rows = append(rows, "")
	}
	for _, l := range block {
		pad := strings.Repeat(" ", max(0, (width-ansi.StringWidth(l))/2))
		rows = append(rows, ansi.Truncate(left+pad+l, m.w, g.Ellipsis))
	}
	for len(rows) < m.h {
		rows = append(rows, "")
	}
	return strings.Join(rows[:m.h], "\n")
}
