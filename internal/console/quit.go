package console

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Holding Esc on Overview for escHold asks whether to leave the console.
// A terminal sends no key release, only Esc again and again while the key
// is down (after a first delay of up to about 660ms), so a hold is a run
// of Esc presses with no gap longer than escGap.
const (
	escHold = 5 * time.Second
	escGap  = 800 * time.Millisecond
	// escHint is when the hold starts saying how long is left, so a
	// short press or a key forgotten down for a moment shows nothing.
	escHint = 3 * time.Second
)

// holdEsc counts one Esc on Overview toward the hold and asks to quit
// once it has lasted escHold.
func (m *model) holdEsc() {
	now := m.now()
	if m.escLast.IsZero() || now.Sub(m.escLast) > escGap {
		m.escFrom = now
	}
	m.escLast = now
	held := now.Sub(m.escFrom)
	switch {
	case held >= escHold:
		m.confirmQuit = true
		m.s.flash = ""
	case held >= escHint:
		left := int((escHold - held + time.Second - 1) / time.Second)
		m.s.say(fmt.Sprintf("keep holding Esc %ds to leave the console", left))
	}
}

// confirmKey answers the quit question: y or Enter leaves, n stays. The
// Esc presses of the hold that opened it are ignored; a new Esc, after a
// release, stays.
func (m *model) confirmKey(k keyMsg) {
	now := m.now()
	switch strings.ToLower(k.key) {
	case "y", "enter":
		m.quit = true
		return
	case "esc":
		if now.Sub(m.escLast) <= escGap {
			m.escLast = now
			return
		}
	}
	m.confirmQuit, m.escLast = false, time.Time{}
	m.s.say("staying in the console")
}

// quitBox is the quit question drawn over the middle of the screen.
func (m *model) quitBox(rows []string) []string {
	c := m.s.caps
	tl, tr, bl, br, hz, vt := "╭", "╮", "╰", "╯", "─", "│"
	if !c.Unicode {
		tl, tr, bl, br, hz, vt = "+", "+", "+", "+", "-", "|"
	}
	const inner = 34
	line := func(s string) string {
		pad := max(0, inner-ansi.StringWidth(s))
		return c.Paint(tui.Kind, vt) + s + strings.Repeat(" ", pad) + c.Paint(tui.Kind, vt)
	}
	box := []string{
		c.Paint(tui.Kind, tl+strings.Repeat(hz, inner)+tr),
		line(""),
		line("  " + c.Paint(tui.Strong, "Leave the K8G console?")),
		line(""),
		line("     " + c.Paint(tui.Keyword, "[y]") + " Yes          " + c.Paint(tui.Keyword, "[n]") + " No"),
		line(""),
		c.Paint(tui.Kind, bl+strings.Repeat(hz, inner)+br),
	}
	top := max(0, (len(rows)-len(box))/2)
	left := strings.Repeat(" ", max(0, (m.w-inner-2)/2))
	for i, l := range box {
		if top+i < len(rows) {
			rows[top+i] = ansi.Truncate(left+l, m.w, "")
		}
	}
	return rows
}
