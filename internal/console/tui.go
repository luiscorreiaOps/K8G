package console

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Minimum terminal size the full-screen UI draws in.
const (
	minWidth  = 50
	minHeight = 12
)

type snapshotMsg struct {
	snap *Snapshot
	err  error
}

type investigationMsg struct {
	target string
	report domain.Report
	err    error
}

type tickMsg struct{}

// cmd is work done off the UI loop; its result is the next message.
type cmd func() any

// zone is a clickable span of the screen.
type zone struct {
	y, x0, x1 int
	tab       int
	item      int
	button    int
}

// layout is what the last view drew where, for mouse hits.
type layout struct {
	zones    []zone
	itemsTop int
	visible  int
	position string
}

// model is the full-screen UI around state: input modes, size, the
// spinner frame and the last layout.
type model struct {
	ctx    context.Context
	s      *state
	w, h   int
	mode   string // "", "command" or "filter"
	input  []rune
	numBuf string
	frame  int
	lay    *layout
	quit   bool
	// textMode hands the mouse to the terminal so text can be selected and
	// copied with the terminal's own selection; termModes is an escape
	// sequence the loop writes before the next frame.
	textMode  bool
	termModes string
}

func newModel(ctx context.Context, s *state) *model {
	return &model{ctx: ctx, s: s, w: 80, h: 24, lay: &layout{}}
}

// start begins the first collection.
func (m *model) start() []cmd { return m.do(&job{kind: "scan"}) }

// do runs a job from an action or command.
func (m *model) do(j *job) []cmd {
	if j == nil {
		return nil
	}
	if j.kind == "quit" {
		m.quit = true
		return nil
	}
	if m.s.busy != "" {
		m.s.flash = "busy " + m.s.busy + "; wait for it to finish"
		return nil
	}
	switch j.kind {
	case "scan":
		m.s.busy = "collecting"
		src, ctx := m.s.src, m.ctx
		return []cmd{func() any {
			var snap *Snapshot
			err := guard(func() (err error) {
				snap, err = src.Snapshot(ctx)
				return err
			})
			return snapshotMsg{snap, err}
		}}
	case "investigate":
		if m.s.snap == nil {
			m.s.flash = "no snapshot yet"
			return nil
		}
		m.s.busy = "investigating " + safe(j.target)
		src, ctx, snap, target := m.s.src, m.ctx, m.s.snap, j.target
		return []cmd{func() any {
			var r domain.Report
			err := guard(func() (err error) {
				r, err = src.Investigate(ctx, snap, target)
				return err
			})
			return investigationMsg{target, r, err}
		}}
	}
	return nil
}

// guard runs work and turns a panic into an error, so a bug in a collector
// or analyzer shows as a failed collection or investigation, which can be
// retried, instead of ending the console.
func guard(work func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error: %v", p)
		}
	}()
	return work()
}

// update applies one message.
func (m *model) update(msg any) []cmd {
	switch msg := msg.(type) {
	case sizeMsg:
		m.w, m.h = msg.w, msg.h
	case tickMsg:
		if m.s.busy != "" {
			m.frame++
		}
	case snapshotMsg:
		m.s.busy = ""
		if msg.err != nil {
			m.s.snap, m.s.err = nil, msg.err.Error()
			return nil
		}
		m.s.setSnapshot(msg.snap)
	case crashMsg:
		m.s.busy = ""
		m.s.flash = "background work failed: " + safe(msg.err.Error())
	case investigationMsg:
		m.s.busy = ""
		if msg.err != nil {
			m.s.flash = "investigation failed: " + safe(msg.err.Error())
			return nil
		}
		m.s.push(m.s.investigation(msg.report, msg.target))
	case mouseMsg:
		return m.mouse(msg)
	case keyMsg:
		return m.key(msg)
	}
	return nil
}

func (m *model) key(k keyMsg) []cmd {
	if k.key == "ctrl+c" {
		m.quit = true
		return nil
	}
	if m.mode != "" {
		return m.typing(k)
	}
	if k.paste {
		// A paste outside the command line is ignored, never run as keys.
		return nil
	}
	// Keys typed faster than a read arrive together; handle them one by
	// one so ":cmd" and "fj" work.
	if k.key == "" && len(k.runes) > 0 {
		var cmds []cmd
		for i, r := range k.runes {
			if m.mode != "" {
				return append(cmds, m.typing(keyMsg{runes: k.runes[i:]})...)
			}
			cmds = append(cmds, m.key(keyMsg{key: string(r), runes: []rune{r}})...)
			if m.quit {
				break
			}
		}
		return cmds
	}
	m.s.flash = ""
	key := k.key
	if len(key) == 1 && key >= "0" && key <= "9" {
		return m.digit(key)
	}
	pendingNumber := m.numBuf
	m.numBuf = ""
	switch key {
	case "q":
		if !m.s.back() {
			m.quit = true
		}
	case "esc", "backspace", "left":
		if !m.s.back() && key == "left" {
			m.s.setTab(m.s.tab - 1)
		}
	case "right", "tab":
		m.s.setTab(m.s.tab + 1)
	case "shift+tab":
		m.s.setTab(m.s.tab - 1)
	case "up", "k":
		m.s.move(-1)
	case "down", "j":
		m.s.move(1)
	case "pgup":
		m.s.move(-max(1, m.lay.visible-1))
	case "pgdown", " ":
		m.s.move(max(1, m.lay.visible-1))
	case "home", "g":
		m.s.move(-1 << 20)
	case "end", "G":
		m.s.move(1 << 20)
	case "enter":
		if pendingNumber != "" {
			n, _ := strconv.Atoi(pendingNumber)
			return m.do(m.s.openNumber(n))
		}
		return m.do(m.s.open())
	case "r":
		return m.do(&job{kind: "scan"})
	case ":":
		m.mode, m.input = "command", nil
	case "/":
		m.mode, m.input = "filter", []rune(m.s.filter)
	case "?":
		m.s.setTab(tabHelp)
	case "s":
		m.toggleTextMode()
	case "o", "f", "i", "m", "c", "h":
		return m.do(m.s.run(key))
	}
	return nil
}

// toggleTextMode switches between the console handling the mouse (click,
// wheel) and the terminal handling it, so a drag selects text to copy.
// Keys keep working in both.
func (m *model) toggleTextMode() {
	m.textMode = !m.textMode
	if m.textMode {
		m.termModes = mouseOff
		m.s.flash = "text mode: drag to select and copy with your terminal; press s to give the mouse back to the console"
		return
	}
	m.termModes = mouseOn
	m.s.flash = "mouse back to the console: click and wheel work again"
}

// digit selects by number: it opens at once when no longer number could
// match, otherwise waits for more digits or Enter.
func (m *model) digit(d string) []cmd {
	p := m.s.current()
	if len(p.items) == 0 {
		n, _ := strconv.Atoi(d)
		return m.do(m.s.openNumber(n))
	}
	count := 0
	for _, it := range p.items {
		if it.act != nil {
			count++
		}
	}
	buf := m.numBuf + d
	n, err := strconv.Atoi(buf)
	if err != nil || n == 0 || n > count {
		m.numBuf = ""
		m.s.flash = fmt.Sprintf("no row %s here", buf)
		return nil
	}
	if idx := m.s.selectableIndex(p, n); idx >= 0 {
		m.s.setCursor(idx)
	}
	if n*10 > count {
		m.numBuf = ""
		return m.do(m.s.openNumber(n))
	}
	m.numBuf = buf
	return nil
}

func (m *model) typing(k keyMsg) []cmd {
	switch k.key {
	case "esc":
		if m.mode == "filter" {
			m.s.filter = ""
		}
		m.mode, m.input = "", nil
		return nil
	case "enter":
		text := string(m.input)
		mode := m.mode
		m.mode, m.input = "", nil
		if mode == "filter" {
			return m.do(m.s.run("find " + text))
		}
		return m.do(m.s.run(text))
	case "backspace":
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		} else {
			m.mode = ""
		}
	case "tab":
		if s := suggest(string(m.input)); len(s) > 0 {
			m.input = []rune(s[0] + " ")
		}
	default:
		if len(k.runes) == 0 {
			break
		}
		if !k.paste {
			if i := strings.IndexAny(string(k.runes), "\r\n"); i >= 0 {
				// A typed burst that ends a line submits it; a paste never does.
				m.input = []rune(cleanInput(string(m.input) + string(k.runes)[:i]))
				return m.typing(keyMsg{key: "enter"})
			}
		}
		m.input = []rune(cleanInput(string(m.input) + string(k.runes)))
	}
	if m.mode == "filter" {
		m.s.filter = cleanInput(string(m.input))
		m.s.cursor[tabFindings], m.s.cursor[tabIncidents] = 0, 0
	}
	return nil
}

func (m *model) mouse(e mouseMsg) []cmd {
	switch {
	case e.button == mouseWheelUp:
		m.s.move(-3)
		return nil
	case e.button == mouseWheelDown:
		m.s.move(3)
		return nil
	case e.button != mouseLeft || !e.press:
		return nil
	}
	m.s.flash = ""
	for _, z := range m.lay.zones {
		if e.y != z.y || e.x < z.x0 || e.x >= z.x1 {
			continue
		}
		switch {
		case z.tab >= 0:
			m.s.setTab(z.tab)
		case z.button >= 0:
			p := m.s.current()
			if z.button < len(p.buttons) {
				return m.do(p.buttons[z.button].act(m.s))
			}
			if z.button == len(p.buttons) {
				m.s.back()
			}
		case z.item >= 0:
			if z.item == m.s.cursorPos() {
				return m.do(m.s.open())
			}
			m.s.setCursor(z.item)
		}
		return nil
	}
	return nil
}

// view draws the screen and records clickable zones.
func (m *model) view() string {
	c := m.s.caps
	g := c.G()
	lay := m.lay
	lay.zones = lay.zones[:0]
	lay.position = ""
	if m.w < minWidth || m.h < minHeight {
		return fmt.Sprintf("K8G console needs at least %dx%d; this terminal is %dx%d.\nEnlarge it, or press q to quit.", minWidth, minHeight, m.w, m.h)
	}
	var rows []string
	// Header: brand badge (colored as a status light), source, scope,
	// activity, read-only badge.
	worst := m.s.worst()
	markRole := tui.OK
	if worst != "" {
		markRole = tui.SeverityRole(worst)
	}
	scope := m.s.src.Scope()
	if scope == "*" {
		scope = "all namespaces"
	}
	left := " " + c.Badge(markRole, "K8G") + c.Paint(tui.Meta, "  "+safe(m.s.src.Label())+"  scope ") + safe(scope)
	if m.s.busy != "" {
		left += "  " + c.Paint(tui.Keyword, spinner(c, m.frame)) + " " + c.Paint(tui.Meta, m.s.busy)
	}
	right := c.Paint(tui.OK, "READ-ONLY") + " "
	if m.textMode {
		right = c.Paint(tui.Keyword, "TEXT MODE") + "  " + right
	}
	rows = append(rows, fit(left, right, m.w))
	// Tabs: full names, or on a narrow terminal clickable letters plus the
	// active screen's name.
	full := 1
	for _, name := range tabs {
		full += len(name) + 3
	}
	x := 1
	tabLine := " "
	for t, name := range tabs {
		if full > m.w {
			label := " " + strings.ToLower(name[:1]) + " "
			styled := " " + c.Paint(tui.Keyword, strings.ToLower(name[:1])) + " "
			if t == m.s.tab && len(m.s.stack) == 0 {
				styled = c.Reverse(" " + name + " ")
				if !c.Color {
					styled = "[" + name + "]"
				}
				label = stripStyle(styled)
			}
			w := ansi.StringWidth(label)
			lay.zones = append(lay.zones, zone{y: 1, x0: x, x1: x + w, tab: t, item: -1, button: -1})
			tabLine += styled
			x += w
			continue
		}
		label := " " + name + " "
		w := ansi.StringWidth(label)
		styled := " " + c.Paint(tui.Keyword, name[:1]) + name[1:] + " "
		if t == m.s.tab && len(m.s.stack) == 0 {
			styled = c.Reverse(label)
			if !c.Color {
				styled = "[" + name + "]"
				w = len(styled)
			}
		} else if !c.Color {
			styled = " " + name + " "
		}
		lay.zones = append(lay.zones, zone{y: 1, x0: x, x1: x + w, tab: t, item: -1, button: -1})
		tabLine += styled + " "
		x += w + 1
	}
	rows = append(rows, ansi.Truncate(tabLine, m.w, ""))
	rule := c.Paint(tui.Meta, strings.Repeat(g.Rule, m.w))
	rows = append(rows, rule)
	p := m.s.current()
	footer := 2
	if len(p.buttons) > 0 || len(m.s.stack) > 0 {
		footer++
	}
	// On a short terminal the head gives way so a list keeps at least
	// three visible rows.
	head := p.head
	if len(p.items) > 0 {
		if room := m.h - len(rows) - footer - min(3, len(p.items)); len(head) > room {
			head = head[:max(0, room)]
		}
	}
	for _, l := range head {
		rows = append(rows, ansi.Truncate(l.render(c), m.w, g.Ellipsis))
	}
	space := m.h - len(rows) - footer
	if space < 1 {
		space = 1
	}
	lay.itemsTop = len(rows)
	lay.visible = space
	switch {
	case len(p.items) > 0:
		rows = append(rows, m.items(p, space)...)
	case len(p.body) > 0:
		rows = append(rows, m.body(p, space)...)
	default:
		if p.empty != "" {
			rows = append(rows, ansi.Truncate(c.Paint(tui.Meta, p.empty), m.w, g.Ellipsis))
		}
	}
	for len(rows) < m.h-footer {
		rows = append(rows, "")
	}
	if len(p.buttons) > 0 || len(m.s.stack) > 0 {
		rows = append(rows, m.buttons(p, len(rows)))
	}
	bottom := rule
	if lay.position != "" {
		pos := " " + lay.position + " "
		bottom = c.Paint(tui.Meta, strings.Repeat(g.Rule, max(0, m.w-ansi.StringWidth(pos)-2))+pos+strings.Repeat(g.Rule, 2))
	}
	rows = append(rows, bottom, m.footer())
	return strings.Join(rows[:min(len(rows), m.h)], "\n")
}

func (m *model) items(p page, space int) []string {
	c := m.s.caps
	g := c.G()
	cur := m.s.cursorPos()
	off := *m.s.offset()
	if cur < off {
		off = cur
	}
	if cur >= off+space {
		off = cur - space + 1
	}
	off = max(0, min(off, max(0, len(p.items)-space)))
	*m.s.offset() = off
	var rows []string
	for i := off; i < len(p.items) && len(rows) < space; i++ {
		it := p.items[i]
		num := "    "
		if n := number(p, i); n > 0 {
			num = fmt.Sprintf("%3d ", n)
		}
		pointer := " "
		if i == cur && it.act != nil {
			pointer = g.Pointer
		}
		var text string
		if i == cur && it.act != nil && c.Color {
			plain := pointer + num + it.l.plain()
			plain = ansi.Truncate(plain, m.w, g.Ellipsis)
			text = c.Reverse(plain + strings.Repeat(" ", max(0, m.w-ansi.StringWidth(plain))))
		} else {
			text = ansi.Truncate(c.Paint(tui.Keyword, pointer)+c.Paint(tui.Meta, num)+it.l.render(c), m.w, g.Ellipsis)
		}
		if it.act != nil {
			m.lay.zones = append(m.lay.zones, zone{y: m.lay.itemsTop + len(rows), x0: 0, x1: m.w, tab: -1, item: i, button: -1})
		}
		rows = append(rows, text)
	}
	if len(p.items) > space {
		m.lay.position = fmt.Sprintf("%d-%d of %d", off+1, off+len(rows), len(p.items))
	}
	return rows
}

func (m *model) body(p page, space int) []string {
	c := m.s.caps
	var all []string
	for _, l := range p.body {
		for _, w := range wrap(l, m.w-1, 5) {
			all = append(all, ansi.Truncate(w.render(c), m.w, c.G().Ellipsis))
		}
	}
	off := m.s.offset()
	*off = max(0, min(*off, len(all)-space))
	end := min(len(all), *off+space)
	rows := append([]string(nil), all[*off:end]...)
	if len(all) > space {
		m.lay.position = fmt.Sprintf("lines %d-%d of %d", *off+1, end, len(all))
	}
	return rows
}

func (m *model) buttons(p page, y int) string {
	c := m.s.caps
	x := 1
	line := " "
	all := append([]button(nil), p.buttons...)
	if len(m.s.stack) > 0 {
		all = append(all, button{key: "esc", label: "Back"})
	}
	for i, b := range all {
		label := "[" + b.key + "] " + b.label
		w := ansi.StringWidth(label)
		m.lay.zones = append(m.lay.zones, zone{y: y, x0: x, x1: x + w, tab: -1, item: -1, button: i})
		line += c.Paint(tui.Keyword, "["+b.key+"]") + " " + b.label + "   "
		x += w + 3
	}
	return ansi.Truncate(line, m.w, "")
}

func (m *model) footer() string {
	c := m.s.caps
	switch {
	case m.mode == "command":
		hint := ""
		if s := suggest(string(m.input)); len(s) > 0 {
			hint = c.Paint(tui.Meta, "   tab: "+strings.Join(s, " "))
		}
		return ansi.Truncate(" "+c.Paint(tui.Keyword, ":")+string(m.input)+c.Reverse(" ")+hint, m.w, "")
	case m.mode == "filter":
		return ansi.Truncate(" "+c.Paint(tui.Keyword, "/")+string(m.input)+c.Reverse(" ")+c.Paint(tui.Meta, "   Enter keeps the filter, Esc clears it"), m.w, "")
	case m.numBuf != "":
		return " " + c.Paint(tui.Keyword, "row "+m.numBuf) + c.Paint(tui.Meta, "  type more digits or press Enter")
	case m.s.flash != "":
		return ansi.Truncate(" "+c.Paint(tui.Warning, m.s.flash), m.w, c.G().Ellipsis)
	}
	keys := [][2]string{{"click/num/arrows", "select"}, {"Enter", "open"}, {"Esc", "back"}, {"Tab", "screens"}, {"/", "filter"}, {":", "command"}, {"?", "help"}, {"q", "quit"}}
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(" " + c.Paint(tui.Keyword, k[0]) + " " + c.Paint(tui.Meta, k[1]) + " ")
	}
	return ansi.Truncate(b.String(), m.w, "")
}

// fit places right at the right edge of a width-wide line after left.
func fit(left, right string, width int) string {
	lw, rw := ansi.StringWidth(left), ansi.StringWidth(right)
	if lw+rw+1 > width {
		return ansi.Truncate(left, width, "")
	}
	return left + strings.Repeat(" ", width-lw-rw) + right
}

var unicodeSpinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
var asciiSpinner = []string{"|", "/", "-", "\\"}

func spinner(c tui.Caps, frame int) string {
	if c.Unicode {
		return unicodeSpinner[frame%len(unicodeSpinner)]
	}
	return asciiSpinner[frame%len(asciiSpinner)]
}
