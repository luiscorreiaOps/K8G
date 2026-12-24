package console

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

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
	id   int
	snap *Snapshot
	err  error
}

type investigationMsg struct {
	id     int
	target string
	report domain.Report
	err    error
	// snap is the snapshot the investigation ran on; a newer one makes
	// the result stale.
	snap *Snapshot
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
	// sort is 1 + a list column whose heading was drawn here; 0 is none.
	sort int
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
	ctx  context.Context
	s    *state
	w, h int
	mode string // "", "command", "filter" or "input"
	// inputTarget is what the "input" mode asks for (see inputDone).
	inputTarget string
	input       []rune
	numBuf      string
	frame       int
	lay         *layout
	quit        bool
	// textMode hands the mouse to the terminal so text can be selected and
	// copied with the terminal's own selection; termModes is an escape
	// sequence the loop writes before the next frame.
	textMode bool
	// flashSeen and flashUntil time the footer message (expireFlash).
	flashSeen  string
	flashUntil time.Time
	termModes  string
	// escs counts Esc presses in a row on a top-level screen; the third
	// goes to Overview. blinkFrom is the frame the input cursor was last
	// reset at, so it shows solid right after a key.
	escs      int
	blinkFrom int
	now       func() time.Time
	// intro is on during the first collection, from introFrom.
	intro     bool
	introFrom time.Time
	// escFrom and escLast time a held Esc on Overview; confirmQuit is on
	// while the quit question is open.
	escFrom, escLast time.Time
	confirmQuit      bool
}

func newModel(ctx context.Context, s *state) *model {
	return &model{ctx: ctx, s: s, w: 80, h: 24, lay: &layout{}, now: time.Now}
}

// ticking reports whether the screen changes on its own: a spinner, a
// notice to expire or a blinking input cursor.
func (m *model) ticking() bool {
	return m.intro || len(m.s.running) > 0 || len(m.s.notices) > 0 || m.mode != "" || m.s.flash != ""
}

// held delays a job's result until it has shown as running for minBusy,
// so even a fast job is seen to run. The context ends the wait.
func held(ctx context.Context, started time.Time, least time.Duration, msg any) any {
	if d := least - time.Since(started); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
		}
	}
	return msg
}

// start begins the first collection.
func (m *model) start() []cmd {
	m.intro, m.introFrom = true, m.now()
	if b, ok := m.s.settings(); ok && b.Display().Intro == "off" {
		m.intro = false
	}
	return m.do(&job{kind: "scan"})
}

// do runs a job from an action or command.
func (m *model) do(j *job) []cmd {
	if j == nil {
		return nil
	}
	if j.kind == "quit" {
		m.quit = true
		return nil
	}
	now := m.now()
	switch j.kind {
	case "scan":
		if a, ok := m.s.scanning(); ok {
			m.s.warn(runningLabel(a, now) + " is already running; the header says when it finishes")
			return nil
		}
		scope := m.s.src.Scope()
		if scope == "*" {
			scope = "all namespaces"
		}
		id := m.s.begin("scan", "", "collecting "+safe(scope), now)
		src, ctx := m.s.src, m.ctx
		least := minBusy
		if m.intro {
			least = max(least, introMin)
		}
		return []cmd{func() any {
			started := time.Now()
			var snap *Snapshot
			err := guard(func() (err error) {
				snap, err = src.Snapshot(ctx)
				return err
			})
			return held(ctx, started, least, snapshotMsg{id, snap, err})
		}}
	case "ask":
		return m.askJob(j.ai, now)
	case "test-ai":
		return m.testAIJob(now)
	case "input":
		m.mode, m.inputTarget = "input", j.target
		m.input = []rune(m.s.inputValue(j.target))
		m.blinkFrom = m.frame
		return nil
	case "investigate":
		if m.s.snap == nil {
			m.s.fail("no snapshot yet; wait for the collection to finish")
			return nil
		}
		if n, same := m.s.investigating(j.target); same {
			m.s.warn("already investigating " + targetLabel(j.target) + "; it opens when it finishes")
			return nil
		} else if n >= maxInvestigations {
			m.s.warn(fmt.Sprintf("%d investigations are running; start another when one finishes", n))
			return nil
		}
		id := m.s.begin("investigate", j.target, "investigating "+targetLabel(j.target), now)
		src, ctx, snap, target := m.s.src, m.ctx, m.s.snap, j.target
		return []cmd{func() any {
			started := time.Now()
			var r domain.Report
			err := guard(func() (err error) {
				r, err = src.Investigate(ctx, snap, target)
				return err
			})
			return held(ctx, started, minBusy, investigationMsg{id, target, r, err, snap})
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
		m.frame++
		m.s.expire(m.now())
		m.expireFlash()
	case snapshotMsg:
		// The first collection ends the intro, which already showed it
		// running: no "collected" notice for it.
		first := m.intro
		m.intro = false
		a, _ := m.s.finish(msg.id)
		took := elapsed(m.now().Sub(a.started))
		if msg.err != nil {
			m.s.snap, m.s.err = nil, msg.err.Error()
			m.s.fail("collection failed after " + took + "; r retries")
			return nil
		}
		m.s.setSnapshot(msg.snap)
		if !first {
			m.s.announce(m.s.caps.G().Check+" collected in "+took, tui.OK, m.now())
		}
	case crashMsg:
		// A crash cannot say which job it was: a panic in perform lost
		// the job's id. Every running job is then ended.
		m.s.running = nil
		m.intro = false
		m.s.fail("background work failed: " + safe(msg.err.Error()))
	case investigationMsg:
		a, _ := m.s.finish(msg.id)
		took := elapsed(m.now().Sub(a.started))
		if msg.err != nil {
			m.s.fail("investigation of " + targetLabel(msg.target) + " failed after " + took + ": " + safe(msg.err.Error()))
			return nil
		}
		if msg.snap != m.s.snap {
			// The screen moved to a newer snapshot while it ran; its
			// page would show the old one as current.
			m.s.warn("investigation of " + targetLabel(msg.target) + " finished on an older snapshot; run it again with :investigate")
			return nil
		}
		m.s.push(m.s.investigation(msg.report, msg.target))
		m.s.announce(m.s.caps.G().Check+" investigated "+targetLabel(msg.target)+" in "+took, tui.OK, m.now())
	case aiMsg:
		m.aiDone(msg)
	case testMsg:
		m.testDone(msg)
	case mouseMsg:
		if m.confirmQuit {
			return nil
		}
		return append(m.mouse(msg), m.autoAsk()...)
	case keyMsg:
		return append(m.key(msg), m.autoAsk()...)
	}
	return m.autoAsk()
}

func (m *model) key(k keyMsg) []cmd {
	if k.key == "ctrl+c" {
		m.quit = true
		return nil
	}
	if m.confirmQuit {
		m.confirmKey(k)
		return nil
	}
	if k.key != "esc" {
		m.escLast = time.Time{}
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
	// A letter means the same in either case: Q quits like q, F opens
	// Findings like f. No key is bound to an upper-case letter.
	if r := []rune(key); len(r) == 1 {
		key = strings.ToLower(key)
	}
	if key != "esc" {
		m.escs = 0
	}
	if len(key) == 1 && key >= "0" && key <= "9" {
		return m.digit(key)
	}
	pendingNumber := m.numBuf
	m.numBuf = ""
	switch key {
	case "q":
		// q asks first, like holding Esc; Esc is the key for back. On a
		// terminal too small to show the question it quits, as the
		// screen says.
		if m.w < minWidth || m.h < minHeight {
			m.quit = true
			return nil
		}
		m.confirmQuit = true
		m.s.flash = ""
	case "esc":
		// Esc first leaves text mode. In a sub-page it goes back one
		// step; on a top-level screen other than Overview, the third Esc
		// in a row goes to Overview.
		if m.textMode {
			m.escs = 0
			m.toggleTextMode()
			return nil
		}
		if m.s.back() {
			m.escs = 0
			return nil
		}
		if m.s.tab == tabOverview {
			m.escs = 0
			m.holdEsc()
			return nil
		}
		m.escs++
		if m.escs >= 3 {
			m.escs = 0
			m.s.setTab(tabOverview)
			return nil
		}
		m.s.say(fmt.Sprintf("Esc %d more time(s) goes to Overview", 3-m.escs))
	case "backspace", "left":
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
		m.s.page(-1, m.lay.visible)
	case "pgdown", " ":
		m.s.page(1, m.lay.visible)
	case "home", "g":
		m.s.jump(false, m.lay.visible)
	case "end", "G":
		m.s.jump(true, m.lay.visible)
	case "enter":
		if pendingNumber != "" {
			n, _ := strconv.Atoi(pendingNumber)
			return m.do(m.s.openNumber(n))
		}
		return m.do(m.s.open())
	case "r":
		return m.do(&job{kind: "scan"})
	case "a":
		return m.do(m.s.aiChooser())
	case ",":
		m.s.setTab(tabSettings)
	case "u":
		m.s.unsetSelected()
	case "x":
		if n := m.s.cancelAsks(); n == 0 {
			m.s.say("no AI question is running")
		}
	case ":":
		m.mode, m.input = "command", nil
		m.blinkFrom = m.frame
	case "/":
		m.mode, m.input = "filter", []rune(m.s.filter)
		m.blinkFrom = m.frame
	case "?":
		m.s.setTab(tabHelp)
	case "s":
		// s enters and leaves text mode; Esc also leaves it.
		m.toggleTextMode()
	case "shift+left", "<":
		m.s.sortStep(-1)
	case "shift+right", ">":
		m.s.sortStep(1)
	case "shift+up":
		m.s.sortDirection(false)
	case "shift+down":
		m.s.sortDirection(true)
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
		m.s.flash, m.s.flashRole = "", tui.Plain
		return
	}
	// Erasing the screen before the next frame makes the terminal drop a
	// selection made in text mode: redrawing the same text over it does
	// not, and once the console has the mouse again a click cannot.
	m.termModes = mouseOn + eraseScreen
	m.s.say("mouse back to the console: click and wheel work again")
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
		m.s.fail(fmt.Sprintf("no row %s here", buf))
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
	m.blinkFrom = m.frame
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
		if mode == "input" {
			m.s.inputDone(m.ctx, m.inputTarget, text)
			return nil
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
		case z.sort > 0:
			m.s.sortHeader(z.sort)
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
	if m.intro && !m.confirmQuit {
		return m.introView()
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
	left := " " + c.Badge(markRole, "K8G") + "  " + capital(safe(m.s.src.Label())) + c.Paint(tui.Meta, " · ") + "Scope " + safe(scope)
	now := m.now()
	for _, a := range m.s.running {
		left += "  " + c.Paint(tui.Keyword, spinner(c, m.frame)) + " " + c.Paint(tui.Info, a.label) + c.Paint(tui.Meta, " "+elapsed(now.Sub(a.started)))
	}
	for _, n := range m.s.notices {
		left += "  " + c.Paint(n.role, n.text)
	}
	right := c.Paint(tui.OK, headerMark(c, "◈")+"READ-ONLY") + " "
	if m.textMode {
		right = c.Paint(tui.Info, headerMark(c, "◇")+"TEXT MODE") + "   " + right
	}
	rows = append(rows, fit(left, right, m.w))
	// Tabs: full names, or on a narrow terminal clickable letters plus the
	// active screen's name.
	full := 1
	for t, name := range tabs {
		if t == tabSettings {
			name = gear(c) + " " + name
		}
		full += ansi.StringWidth(name) + 3
	}
	x := 1
	tabLine := " "
	for t, name := range tabs {
		if full > m.w {
			label := " " + tabKey(t) + " "
			styled := " " + c.Paint(tui.Keyword, tabKey(t)) + " "
			if t == m.s.tab {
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
		styled := " " + c.Paint(tui.Keyword, name[:1]) + name[1:] + " "
		if t == tabSettings {
			// Its key is ",", not its first letter: the gear marks it.
			label = " " + gear(c) + " " + name + " "
			styled = " " + c.Paint(tui.Keyword, gear(c)) + " " + name + " "
		}
		w := ansi.StringWidth(label)
		if t == m.s.tab {
			styled = c.Reverse(label)
			if !c.Color {
				styled = "[" + strings.TrimSpace(label) + "]"
				w = ansi.StringWidth(styled)
			}
		} else if !c.Color {
			styled = label
		}
		lay.zones = append(lay.zones, zone{y: 1, x0: x, x1: x + w, tab: t, item: -1, button: -1})
		tabLine += styled + " "
		x += w + 1
	}
	rows = append(rows, ansi.Truncate(tabLine, m.w, ""))
	rule := c.Paint(tui.Meta, strings.Repeat(g.Rule, m.w))
	rows = append(rows, rule)
	// Inside a screen, the path to the page on top; then a gap, so the
	// page does not start against the tabs.
	if path := m.trail(); path != "" {
		rows = append(rows, path)
	}
	if m.h >= 20 {
		rows = append(rows, "")
	}
	p := m.s.current()
	footer := 2
	if len(p.buttons) > 0 || len(m.s.stack) > 0 {
		footer++
	}
	// On a short terminal the head gives way so a list keeps at least
	// three visible rows.
	// It keeps its last lines, the table headings among them.
	head, dropped := p.head, 0
	if len(p.items) > 0 {
		if room := max(0, m.h-len(rows)-footer-min(3, len(p.items))); len(head) > room {
			dropped = len(head) - room
			head = head[dropped:]
		}
	}
	for i, l := range head {
		if p.headRow == dropped+i+1 && len(m.s.stack) == 0 {
			for _, sp := range p.sortSpans {
				if sp.x0 < m.w {
					lay.zones = append(lay.zones, zone{y: len(rows), x0: sp.x0, x1: min(sp.x1, m.w), tab: -1, item: -1, button: -1, sort: sp.col})
				}
			}
		}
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
	rows = rows[:min(len(rows), m.h)]
	if m.confirmQuit {
		rows = m.quitBox(rows)
	}
	return strings.Join(rows, "\n")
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
	numW := numberWidth(len(p.items))
	var rows []string
	for i := off; i < len(p.items) && len(rows) < space; i++ {
		it := p.items[i]
		num := strings.Repeat(" ", numW+1)
		if n := number(p, i); n > 0 {
			num = fmt.Sprintf("%*d ", numW, n)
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
	case m.confirmQuit:
		return ansi.Truncate(" "+c.Badge(tui.Warning, "QUIT?")+"  "+c.Paint(tui.Keyword, "y")+" or Enter leaves, "+c.Paint(tui.Keyword, "n")+" stays", m.w, "")
	case m.mode == "command":
		hint := ""
		if s := suggest(string(m.input)); len(s) > 0 {
			hint = c.Paint(tui.Meta, "   tab: "+strings.Join(s, " "))
		}
		if len(m.input) == 0 && hint == "" {
			hint = c.Paint(tui.Meta, "   type a command (Tab completes, Enter runs, Esc cancels)")
		}
		return ansi.Truncate(" "+c.Paint(tui.Keyword, ":")+string(m.input)+m.cursor()+hint, m.w, "")
	case m.mode == "input":
		return ansi.Truncate(" "+c.Paint(tui.Keyword, inputPrompt(m.inputTarget)+": ")+string(m.input)+m.cursor()+c.Paint(tui.Meta, "   Enter saves, Esc cancels; ~ is your home, nothing else is expanded"), m.w, "")
	case m.mode == "filter":
		return ansi.Truncate(" "+c.Paint(tui.Keyword, "/")+string(m.input)+m.cursor()+c.Paint(tui.Meta, "   Enter keeps the filter, Esc clears it"), m.w, "")
	case m.numBuf != "":
		return " " + c.Paint(tui.Keyword, "row "+m.numBuf) + c.Paint(tui.Meta, "  type more digits or press Enter")
	case m.textMode && m.s.flash == "":
		// A standing message, not a one-off notice: it stays while text
		// mode is on and says how to leave it.
		return ansi.Truncate(" "+c.Badge(tui.Info, "TEXT MODE")+"  drag to select, then copy with your terminal   "+c.Paint(tui.Keyword, "[s]")+" or "+c.Paint(tui.Keyword, "[Esc]")+" back to the console", m.w, c.G().Ellipsis)
	case m.s.flash != "":
		role := m.s.flashRole
		if role == tui.Plain {
			role = tui.Warning
		}
		// Every answer to an action has the same shape: what kind it is,
		// in a badge, then the message.
		label := map[tui.Role]string{tui.Critical: "ERROR", tui.Warning: "WARNING", tui.Info: "INFO", tui.OK: "DONE"}[role]
		return ansi.Truncate(" "+c.Badge(role, label)+"  "+c.Paint(role, flashText(c, role, m.s.flash)), m.w, c.G().Ellipsis)
	}
	keys := [][2]string{{"click/num/arrows", "select"}, {"Enter", "open"}, {"Esc", "back"}, {"Tab", "screens"}, {"/", "filter"}, {":", "command"}, {"?", "help"}, {"q", "quit"}}
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(" " + c.Paint(tui.Keyword, k[0]) + " " + c.Paint(tui.Meta, k[1]) + " ")
	}
	return ansi.Truncate(b.String(), m.w, "")
}

// headerMark is a header badge's symbol, or nothing without Unicode.
func headerMark(c tui.Caps, mark string) string {
	if !c.Unicode {
		return ""
	}
	return mark + " "
}

// cursor is the input cursor: a block that blinks about twice a second,
// solid right after a key, so an open command line catches the eye.
func (m *model) cursor() string {
	c := m.s.caps
	if ((m.frame-m.blinkFrom)/3)%2 == 1 {
		return " "
	}
	if !c.Color {
		return "_"
	}
	return c.Reverse(" ")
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

// trail is the path from the screen to the page on top, on its own line
// under the tabs ("path  Incidents › Investigation: Pod demo/web"), or ""
// on a screen without pages. It reads as a path, not a title: gray steps,
// the last one plain, and Esc goes back along it.
func (m *model) trail() string {
	c := m.s.caps
	var steps []string
	switch {
	case len(m.s.stack) > 0:
		steps = append(steps, tabs[m.s.tab])
		for _, d := range m.s.stack {
			step := d.p.title
			if d.p.about != "" {
				step += ": " + d.p.about
			}
			steps = append(steps, step)
		}
	case m.s.tab == tabMap && m.s.mapRoot != "":
		steps = append(steps, tabs[tabMap], "Tree: "+m.s.mapRootLabel())
	}
	if len(steps) == 0 {
		return ""
	}
	sep := " › "
	if !c.Unicode {
		sep = " > "
	}
	render := func(steps []string) string {
		var b strings.Builder
		b.WriteString(" " + c.Paint(tui.Meta, "path") + "  ")
		for i, st := range steps {
			if i > 0 {
				b.WriteString(c.Paint(tui.Keyword, sep))
			}
			role := tui.Meta
			if i == len(steps)-1 {
				role = tui.Plain
			}
			b.WriteString(c.Paint(role, st))
		}
		return b.String()
	}
	// A long path keeps its screen and its last step; the steps between
	// give way first.
	text := render(steps)
	for ansi.StringWidth(text) > m.w {
		switch {
		case len(steps) > 3 && steps[1] == c.G().Ellipsis:
			steps = append(steps[:2], steps[3:]...)
		case len(steps) > 2 && steps[1] != c.G().Ellipsis:
			steps[1] = c.G().Ellipsis
		default:
			return ansi.Truncate(text, m.w, c.G().Ellipsis)
		}
		text = render(steps)
	}
	return ansi.Truncate(text, m.w, c.G().Ellipsis)
}

// numberWidth is the width of the row number column for n rows: three
// digits, more when the list is longer, so every row and the headings
// above them line up.
func numberWidth(n int) int { return max(3, len(strconv.Itoa(n))) }

// How long a message in the footer stays: an error longest, so it can be
// read; any key also clears it.
const (
	flashError = 8 * time.Second
	flashOther = 5 * time.Second
)

// expireFlash clears the footer message once its time is up. A new
// message starts its own time.
func (m *model) expireFlash() {
	if m.s.flash == "" {
		m.flashSeen = ""
		return
	}
	now := m.now()
	if m.s.flash != m.flashSeen || m.flashUntil.IsZero() {
		m.flashSeen = m.s.flash
		d := flashOther
		if m.s.messageFor > 0 {
			d = m.s.messageFor
		}
		if m.s.flashRole == tui.Critical {
			d = max(flashError, d+3*time.Second)
		}
		m.flashUntil = now.Add(d)
		return
	}
	if now.After(m.flashUntil) {
		m.s.flash, m.s.flashRole = "", tui.Plain
		m.flashSeen, m.flashUntil = "", time.Time{}
	}
}
