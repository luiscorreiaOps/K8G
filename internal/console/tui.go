package console

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/progress"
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
	// sugg is 1 + a suggestion of the command line drawn here.
	sugg int
	// copy is a shown command a click here copies.
	copy string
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
	ctx context.Context
	// inflight counts the background work loop started (commands, runs,
	// AI answers), so leaving the console can wait for it to stop.
	inflight sync.WaitGroup
	// sreCtx is the SRE screen's load running; sreCancel stops its
	// modules when a new load replaces it.
	sreCtx    context.Context
	sreCancel context.CancelFunc
	s         *state
	w, h      int
	mode      string // "", "command", "filter" or "input"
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
	// prog is the real progress of the running collection.
	prog *scanProgress
	// escFrom and escLast time a held Esc on Overview; confirmQuit is on
	// while the quit question is open.
	escFrom, escLast time.Time
	confirmQuit      bool
	// sugBase is the command line the suggestions were made for, and
	// sugSel the picked one (-1: none). findOpened is set when / opened
	// the resource search, so Esc closes it again.
	sugBase    string
	sugSel     int
	findOpened bool
}

func newModel(ctx context.Context, s *state) *model {
	return &model{ctx: ctx, s: s, w: 80, h: 24, lay: &layout{}, now: time.Now, sugSel: -1}
}

// ticking reports whether the screen changes on its own: a spinner, a
// notice to expire or a blinking input cursor.
func (m *model) ticking() bool {
	return m.intro || len(m.s.running) > 0 || len(m.s.notices) > 0 || m.mode != "" || m.s.flash != "" || m.s.justSaved(m.s.saved, m.now())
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
		if m.s.draftOpen() {
			return nil
		}
		if a, ok := m.s.scanning(); ok {
			m.s.warn(runningLabel(a, now) + " is already running; the header says when it finishes")
			return nil
		}
		scope := m.s.src.Scope()
		if scope == "*" {
			scope = "all namespaces"
		}
		id := m.s.begin("scan", "", "collecting "+safe(scope), now)
		m.prog = &scanProgress{id: id, ch: make(chan progress.Step, 1)}
		src, ctx := m.s.src, progress.With(m.ctx, reporter(m.prog.ch))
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
	case "run":
		return m.runJob(j, now)
	case "why":
		return m.whyJob(j, now)
	case "sel":
		return m.selJob(j, now)
	case "select":
		return m.selectJob(j.query, now)
	case "investigate-each":
		ts := m.s.selectionTargets()
		if len(ts) == 0 || len(ts) > maxInvestigations {
			m.s.fail(fmt.Sprintf("investigate each works on 1 to %d marked resources; %d are marked", maxInvestigations, len(ts)))
			return nil
		}
		var cmds []cmd
		for _, t := range ts {
			cmds = append(cmds, m.do(&job{kind: "investigate", target: t})...)
		}
		return cmds
	case "test-ai":
		return m.testAIJob(now)
	case "sre":
		return m.sreJob(j, now)
	case "copy":
		text, ok := copyText(j.target)
		if !ok {
			m.s.fail("nothing to copy: the command holds control characters or is too long")
			return nil
		}
		// The terminal's clipboard first (OSC 52), then the desktop's
		// tool for terminals that ignore it.
		m.termModes += osc52(text)
		ctx, src := m.ctx, m.s.src
		return []cmd{func() any {
			how, err := clipboardTool(ctx, src, text)
			return copyMsg{how: how, err: err}
		}}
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
		m.s.width = msg.w
	case tickMsg:
		m.frame++
		m.prog.drain()
		for i := range m.s.sre.mods {
			if p := m.s.sre.mods[i].prog; p != nil {
				before := p.step
				p.drain()
				if p.step != before {
					m.s.sreTouched()
				}
			}
		}
		m.s.expire(m.now())
		m.expireFlash()
	case snapshotMsg:
		// The first collection ends the intro, which already showed it
		// running: no "collected" notice for it.
		first := m.intro
		m.intro = false
		if m.prog != nil && m.prog.id == msg.id {
			m.prog = nil
		}
		a, _ := m.s.finish(msg.id)
		took := elapsed(m.now().Sub(a.started))
		if msg.err != nil {
			m.s.record("scan", m.s.scopeLabel(), "failed", since(a.started, m.now()), firstLine(msg.err))
			m.s.snap, m.s.err = nil, msg.err.Error()
			m.s.fail("collection failed after " + took + "; r retries")
			return nil
		}
		m.s.record("scan", m.s.scopeLabel(), "ok", since(a.started, m.now()), fmt.Sprintf("%d findings, %d incidents", len(msg.snap.Report.Findings), len(msg.snap.Report.Incidents)))
		m.s.setSnapshot(msg.snap)
		if !first {
			m.s.announce(m.s.caps.G().Check+" collected in "+took, tui.OK, m.now())
		}
		// The SRE screen reads again with the new snapshot at once, not
		// on the next key: its old figures would stand unmarked.
		return append(m.autoAsk(), m.do(m.s.sreWanted())...)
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
			m.s.record("investigate", targetLabel(msg.target), "failed", since(a.started, m.now()), firstLine(msg.err))
			m.s.push(m.s.investigationFailed(msg.target, took, msg.err))
			m.s.fail("investigation of " + targetLabel(msg.target) + " failed after " + took)
			return nil
		}
		m.s.record("investigate", targetLabel(msg.target), "ok", since(a.started, m.now()), investigationDetail(msg.report))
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
	case runMsg:
		m.s.finish(msg.id)
		m.s.runDone(msg.res, m.now())
	case selMsg:
		m.s.selDone(msg, m.now())
	case whyMsg:
		m.s.whyDone(msg, m.now())
	case testMsg:
		m.testDone(msg)
	case sreMsg:
		m.s.finish(msg.id)
		// The declarations start the modules, each a job of its own.
		var out []cmd
		for _, j := range m.s.sreDone(msg, m.now()) {
			out = append(out, m.do(j)...)
		}
		return out
	case copyMsg:
		m.s.copied(msg)
	case mouseMsg:
		if m.confirmQuit {
			return nil
		}
		return append(append(m.mouse(msg), m.autoAsk()...), m.do(m.s.sreWanted())...)
	case keyMsg:
		return append(append(m.key(msg), m.autoAsk()...), m.do(m.s.sreWanted())...)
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
	// A page's own letter buttons ([v] Investigate) come first.
	if b, ok := m.s.letterButton(key); ok {
		return m.do(b.act(m.s))
	}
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
		if f := m.s.filterRef(); f != nil && *f != "" && len(m.s.stack) == 0 {
			// A filtered list clears its filter first.
			m.escs = 0
			m.s.setFilter("")
			m.s.say("filter cleared")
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
	case " ":
		// Space marks the resource of the selected row and moves on;
		// elsewhere it pages down.
		if m.s.toggleMark() {
			m.s.move(1)
			return nil
		}
		m.s.page(1, m.lay.visible)
	case "pgdown":
		m.s.page(1, m.lay.visible)
	case "home", "g":
		m.s.jump(false, m.lay.visible)
	case "end":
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
		m.s.cancelJobs()
	case ":":
		m.mode, m.input = "command", nil
		m.sugBase, m.sugSel = "", -1
		m.blinkFrom = m.frame
	case "/":
		// / filters the list on screen as it is typed; where there is no
		// list, it opens the search of every resource.
		f := m.s.filterRef()
		if f == nil {
			if m.s.snap == nil {
				m.s.fail("no snapshot yet; search works once the collection finishes")
				return nil
			}
			m.s.push(m.s.findPage())
			m.findOpened = true
			f = m.s.filterRef()
		}
		m.mode, m.input = "filter", []rune(*f)
		m.blinkFrom = m.frame
	case "?":
		m.s.setTab(tabHelp)
	case "t":
		// t enters and leaves text mode; Esc also leaves it.
		m.toggleTextMode()
	case "shift+left", "<":
		if !m.hscroll(-8) {
			m.s.sortStep(-1)
		}
	case "shift+right", ">":
		if !m.hscroll(8) {
			m.s.sortStep(1)
		}
	case "shift+up":
		m.s.sortDirection(false)
	case "shift+down":
		m.s.sortDirection(true)
	case "o", "f", "i", "m", "c", "s", "p", "h":
		return m.do(m.s.run(key))
	}
	return nil
}

// toggleTextMode switches between the console handling the mouse (click,
// wheel) and the terminal handling it, so a drag selects text to copy.
// Keys keep working in both.
func (m *model) toggleTextMode() {
	m.textMode = !m.textMode
	m.s.textMode = m.textMode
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
	if m.mode == "command" {
		switch k.key {
		case "up", "down", "tab", "shift+tab":
			m.pick(k.key)
			return nil
		case "enter":
			if list := m.s.suggestions(m.sugBase); m.sugSel >= 0 && m.sugSel < len(list) {
				sg := list[m.sugSel]
				m.sugSel = -1
				switch {
				case sg.act != nil:
					m.mode, m.input = "", nil
					return m.do(sg.act(m.s))
				case sg.fill:
					m.input = []rune(sg.text + " ")
					m.sugBase = string(m.input)
					return nil
				}
				m.mode, m.input = "", nil
				return m.do(m.s.run(sg.text))
			}
		}
	}
	switch k.key {
	case "esc":
		if m.mode == "filter" {
			m.s.setFilter("")
			if m.findOpened {
				m.s.back()
			}
		}
		m.mode, m.input, m.findOpened = "", nil, false
		return nil
	case "enter":
		text := string(m.input)
		mode := m.mode
		m.mode, m.input, m.findOpened = "", nil, false
		if mode == "filter" {
			// The filter already applies; Enter keeps it.
			return nil
		}
		if mode == "input" {
			return m.do(m.s.inputDone(m.ctx, m.inputTarget, text))
		}
		return m.do(m.s.run(text))
	case "backspace":
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		} else {
			if m.mode == "filter" && m.findOpened {
				m.s.back()
			}
			m.mode, m.findOpened = "", false
		}
	case "tab", "up", "down", "shift+tab", "left", "right":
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
	switch m.mode {
	case "filter":
		m.s.setFilter(cleanInput(string(m.input)))
	case "command":
		m.sugBase, m.sugSel = string(m.input), -1
	}
	return nil
}

// pick moves the picked suggestion; Tab also completes the line with it.
func (m *model) pick(key string) {
	list := m.s.suggestions(m.sugBase)
	if len(list) == 0 {
		return
	}
	switch key {
	case "up", "shift+tab":
		m.sugSel--
		if m.sugSel < 0 {
			m.sugSel = len(list) - 1
		}
	default:
		m.sugSel = (m.sugSel + 1) % len(list)
	}
	if key == "tab" && list[m.sugSel].act == nil {
		text := list[m.sugSel].text
		if list[m.sugSel].args {
			text += " "
		}
		m.input = []rune(text)
		if len(list) == 1 {
			// The only candidate is complete: hint its arguments.
			m.sugBase, m.sugSel = text, -1
		}
	}
}

// hscroll scrolls a page that does not wrap sideways; it reports false
// on other pages.
func (m *model) hscroll(delta int) bool {
	n := len(m.s.stack)
	if n == 0 || !m.s.current().nowrap {
		return false
	}
	widest := 0
	for _, l := range m.s.current().body {
		widest = max(widest, ansi.StringWidth(l.plain()))
	}
	d := &m.s.stack[n-1]
	d.hoff = max(0, min(d.hoff+delta, widest-m.w/2))
	return true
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
		case z.sugg > 0:
			m.sugSel = z.sugg - 1
			return m.typing(keyMsg{key: "enter"})
		case z.copy != "":
			return m.do(&job{kind: "copy", target: z.copy})
		case z.item >= 0 && e.shift:
			m.s.markRange(z.item)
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
	markRole := m.s.brandRole()
	scope := m.s.src.Scope()
	if scope == "*" {
		scope = "all namespaces"
	}
	right := c.Paint(tui.OK, headerMark(c, "◈")+"READ-ONLY") + " "
	if m.textMode {
		right = c.Paint(tui.Info, headerMark(c, "◇")+"TEXT MODE") + "   " + right
	}
	brand := " " + c.Badge(markRole, "K8G") + "  "
	rest := c.Paint(tui.Meta, dotSep(c)) + "Scope " + safe(scope)
	now := m.now()
	for _, a := range m.s.running {
		label := a.label
		if p := m.prog; p != nil && p.id == a.id && p.seen {
			// A refresh says how far it is, as the intro's bar does; the
			// console is already up, so its last step is "almost done".
			if t := p.text(); t == doneText {
				label += " almost done"
			} else {
				label += " " + t
			}
		}
		rest += "  " + c.Paint(tui.Keyword, spinner(c, m.frame)) + " " + c.Paint(tui.Info, label) + c.Paint(tui.Meta, " "+elapsed(now.Sub(a.started)))
	}
	for _, n := range m.s.notices {
		rest += "  " + c.Paint(n.role, n.text)
	}
	// A long source (a replay file deep in a tree) gives way first, cut
	// in the middle so its file name stays; the badges on the right
	// always fit.
	label := capital(safe(m.s.src.Label()))
	room := m.w - ansi.StringWidth(right) - 1 - ansi.StringWidth(brand) - ansi.StringWidth(stripStyle(c.Paint(tui.Meta, dotSep(c))+"Scope "+safe(scope)))
	label = shortMiddle(label, max(12, room), g.Ellipsis)
	rows = append(rows, fit(brand+label+rest, right, m.w))
	// Tabs: full names, or on a narrow terminal clickable letters plus the
	// active screen's name.
	full := 1
	for _, name := range tabs {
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
		k := tabKeyAt(t)
		styled := " " + name[:k] + c.Paint(tui.Keyword, name[k:k+1]) + name[k+1:] + " "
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
		if text, ok := p.headCopy[dropped+i]; ok {
			lay.zones = append(lay.zones, zone{y: len(rows), x0: 0, x1: m.w, tab: -1, item: -1, button: -1, copy: text})
		}
		if p.headRow == dropped+i+1 && len(m.s.stack) == 0 {
			for _, sp := range p.sortSpans {
				if sp.x0 < m.w {
					lay.zones = append(lay.zones, zone{y: len(rows), x0: sp.x0, x1: min(sp.x1, m.w), tab: -1, item: -1, button: -1, sort: sp.col})
				}
			}
		}
		rows = append(rows, ansi.Truncate(l.render(c), m.w, g.Ellipsis))
	}
	// The page's notes keep the bottom lines, above the key bar, with a
	// gap before them; on a terminal too short for them they give way.
	foot := joinNotes(p.foot)
	if m.h-len(rows)-footer-len(foot)-1 < 3 {
		foot = nil
	}
	reserved := 0
	if len(foot) > 0 {
		reserved = len(foot) + 1
	}
	space := m.h - len(rows) - footer - reserved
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
			rows = append(rows, ansi.Truncate(note(strings.TrimSpace(p.empty)).render(c), m.w, g.Ellipsis))
		}
	}
	for len(rows) < m.h-footer-len(foot) {
		rows = append(rows, "")
	}
	for _, l := range foot {
		rows = append(rows, ansi.Truncate(l.render(c), m.w, g.Ellipsis))
	}
	if m.mode == "command" {
		if list := m.s.suggestions(m.sugBase); len(list) > 0 {
			// The suggestions sit over the bottom of the page, above the
			// input line; at most what leaves the header and tabs visible.
			list = list[:min(len(list), max(1, m.h-footer-4))]
			sug := m.suggestRows(list, m.sugSel, m.w)
			top := m.h - footer - len(sug)
			kept := lay.zones[:0]
			for _, z := range lay.zones {
				if z.y < top {
					kept = append(kept, z)
				}
			}
			lay.zones = kept
			for i, r := range sug {
				rows[top+i] = r
				if i > 0 {
					lay.zones = append(lay.zones, zone{y: top + i, x0: 0, x1: m.w, tab: -1, item: -1, button: -1, sugg: i})
				}
			}
		}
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
		l := it.l
		if it.res != nil && m.s.sel.has(*it.res) && len(l) > 0 && strings.HasPrefix(l[0].s, " ") {
			// A marked row shows the mark in its first cell.
			l = append(line{{tui.Keyword, g.Check}, {l[0].r, l[0].s[1:]}}, l[1:]...)
		}
		var text string
		if i == cur && it.act != nil && c.Color {
			plain := pointer + num + l.plain()
			if hasBadge(l) && ansi.StringWidth(plain) <= m.w {
				text = selectedRow(c, pointer+num, l, m.w)
			} else {
				plain = ansi.Truncate(plain, m.w, g.Ellipsis)
				text = c.Reverse(plain + strings.Repeat(" ", max(0, m.w-ansi.StringWidth(plain))))
			}
		} else {
			text = ansi.Truncate(c.Paint(tui.Keyword, pointer)+c.Paint(tui.Meta, num)+highlight(l, p.match).render(c), m.w, g.Ellipsis)
		}
		switch {
		case it.act != nil:
			m.lay.zones = append(m.lay.zones, zone{y: m.lay.itemsTop + len(rows), x0: 0, x1: m.w, tab: -1, item: i, button: -1})
		case it.copy != "":
			m.lay.zones = append(m.lay.zones, zone{y: m.lay.itemsTop + len(rows), x0: 0, x1: m.w, tab: -1, item: -1, button: -1, copy: it.copy})
		}
		// A heading row: each sortable title sorts by its column.
		base := ansi.StringWidth(pointer + num)
		for _, sp := range it.sorts {
			if x0 := base + sp.x0; x0 < m.w {
				m.lay.zones = append(m.lay.zones, zone{y: m.lay.itemsTop + len(rows), x0: x0, x1: min(base+sp.x1, m.w), tab: -1, item: -1, button: -1, sort: sp.col})
			}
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
	if p.nowrap {
		return m.flatBody(p, space)
	}
	var all []string
	var from []int // the body line of each drawn row
	for i, l := range p.body {
		for _, w := range wrap(l, m.w-1, 5) {
			all = append(all, ansi.Truncate(w.render(c), m.w, c.G().Ellipsis))
			from = append(from, i)
		}
	}
	off := m.s.offset()
	*off = max(0, min(*off, len(all)-space))
	end := min(len(all), *off+space)
	rows := append([]string(nil), all[*off:end]...)
	m.bodyZones(p, from[*off:end])
	if len(all) > space {
		m.lay.position = fmt.Sprintf("lines %d-%d of %d", *off+1, end, len(all))
	}
	return rows
}

// bodyZones records the drawn body rows a click on copies a command;
// lines[i] is the body line of row i.
func (m *model) bodyZones(p page, lines []int) {
	if len(p.bodyCopy) == 0 || m.lay == nil {
		return
	}
	for i, l := range lines {
		if text, ok := p.bodyCopy[l]; ok {
			m.lay.zones = append(m.lay.zones, zone{y: m.lay.itemsTop + i, x0: 0, x1: m.w, tab: -1, item: -1, button: -1, copy: text})
		}
	}
}

// flatBody draws a body that does not wrap: only the lines on screen are
// drawn, each from the page's sideways offset and cut at the edge, so a
// command's long output costs only what shows.
func (m *model) flatBody(p page, space int) []string {
	c := m.s.caps
	g := c.G()
	off := m.s.offset()
	*off = max(0, min(*off, len(p.body)-space))
	end := min(len(p.body), *off+space)
	hoff := 0
	if n := len(m.s.stack); n > 0 {
		hoff = m.s.stack[n-1].hoff
	}
	rows := make([]string, 0, end-*off)
	lines := make([]int, 0, end-*off)
	for i := *off; i < end; i++ {
		lines = append(lines, i)
	}
	m.bodyZones(p, lines)
	for _, l := range p.body[*off:end] {
		r := highlight(l, p.match).render(c)
		if hoff > 0 {
			r = ansi.Cut(r, hoff, hoff+maxLineRunes+1)
		}
		rows = append(rows, ansi.Truncate(r, m.w, g.Ellipsis))
	}
	if len(p.body) > space || hoff > 0 {
		pos := fmt.Sprintf("lines %d-%d of %d", *off+1, end, len(p.body))
		if hoff > 0 {
			pos += fmt.Sprintf(", from column %d", hoff+1)
		}
		m.lay.position = pos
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
		hint := c.Paint(tui.Meta, "   Enter runs, Esc cancels")
		if len(m.input) == 0 {
			hint = c.Paint(tui.Meta, "   type a command: matching ones show above (doctor, find, select, explain...)")
		}
		return ansi.Truncate(" "+c.Paint(tui.Keyword, ":")+string(m.input)+m.cursor()+hint, m.w, "")
	case m.mode == "input":
		hint := "   Enter saves, Esc cancels; ~ is your home, nothing else is expanded"
		if strings.HasPrefix(m.inputTarget, "sre:") {
			hint = "   Enter sets it (empty clears it), Esc cancels; nothing is written before Save"
		}
		return ansi.Truncate(" "+c.Paint(tui.Keyword, inputPrompt(m.inputTarget)+": ")+string(m.input)+m.cursor()+c.Paint(tui.Meta, hint), m.w, "")
	case m.mode == "filter":
		return ansi.Truncate(" "+c.Paint(tui.Keyword, "/")+string(m.input)+m.cursor()+c.Paint(tui.Meta, "   filters as you type; Enter keeps it, Esc clears it"), m.w, "")
	case m.numBuf != "":
		return " " + c.Paint(tui.Keyword, "row "+m.numBuf) + c.Paint(tui.Meta, "  type more digits or press Enter")
	case m.textMode && m.s.flash == "":
		// A standing message, not a one-off notice: it stays while text
		// mode is on and says how to leave it.
		return ansi.Truncate(" "+c.Badge(tui.Info, "TEXT MODE")+"  drag to select, then copy with your terminal   "+c.Paint(tui.Keyword, "[t]")+" or "+c.Paint(tui.Keyword, "[Esc]")+" back to the console", m.w, c.G().Ellipsis)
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
	if n := m.s.sel.len(); n > 0 {
		// The selection bar: how many are marked and what acts on them.
		return ansi.Truncate(" "+c.Badge(tui.Info, fmt.Sprintf("%d SELECTED", n))+"  "+c.Paint(tui.Keyword, ":selection")+c.Paint(tui.Meta, " summary, compare, correlate  ")+c.Paint(tui.Keyword, "Space")+c.Paint(tui.Meta, " mark  ")+c.Paint(tui.Keyword, ":select none")+c.Paint(tui.Meta, " clears"), m.w, c.G().Ellipsis)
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
		// The left part is cut, never the right one (the READ-ONLY and
		// TEXT MODE badges), while the left keeps some room.
		if width-rw-1 < 12 {
			return ansi.Truncate(left, width, "")
		}
		left = ansi.Truncate(left, width-rw-1, "")
		lw = ansi.StringWidth(left)
	}
	return left + strings.Repeat(" ", width-lw-rw) + right
}

// shortMiddle cuts s to width cells in the middle, keeping its last path
// element whole when it fits ("Replay /very/…/replay.json").
func shortMiddle(s string, width int, ell string) string {
	if ansi.StringWidth(s) <= width {
		return s
	}
	tail := s
	if i := strings.LastIndexAny(s, "/\\"); i >= 0 {
		tail = s[i:]
	}
	ew := ansi.StringWidth(ell)
	tw := ansi.StringWidth(tail)
	if tw+ew+4 > width {
		// Not even the file name fits: keep its end.
		r := []rune(s)
		keep := max(0, width-ew)
		if keep > len(r) {
			keep = len(r)
		}
		return ell + string(r[len(r)-keep:])
	}
	head := ansi.Truncate(s, width-tw-ew, "")
	return head + ell + tail
}

// dotSep is the separator between header parts: a middle dot, or a
// comma without Unicode.
func dotSep(c tui.Caps) string {
	if c.Unicode {
		return " · "
	}
	return ", "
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

// sreJob loads the SRE screen, or one resource's report, in the
// background.
func (m *model) sreJob(j *job, now time.Time) []cmd {
	b, ok := m.s.sreBackend()
	if !ok {
		return nil
	}
	target := j.target
	period, cluster, namespaces := m.s.sre.period, m.s.sreCluster(), m.s.sreNamespaces()
	if ref, ok := strings.CutPrefix(target, "item:"); ok {
		ctx := m.ctx
		id := m.s.begin("sre", target, "measuring "+safe(ref), now)
		return []cmd{func() any {
			started := time.Now()
			var msg sreMsg
			if err := guard(func() error { msg = runSRE(ctx, b, target, cluster, namespaces, period); return nil }); err != nil {
				msg = sreMsg{target: target, period: period, itemErr: err}
			}
			msg.id = id
			return held(ctx, started, minBusy, msg)
		}}
	}
	if target == "overview" {
		// A new load: the modules of the one before stop.
		if m.sreCancel != nil {
			m.sreCancel()
		}
		m.sreCtx, m.sreCancel = context.WithCancel(m.ctx)
		m.s.sreStart()
	}
	ctx := m.sreCtx
	if ctx == nil {
		ctx = m.ctx
	}
	gen := m.s.sre.gen
	label := "loading the SRE file"
	id := 0
	if i := modIndex(strings.TrimPrefix(target, "mod:")); i >= 0 {
		label = "loading the SRE " + modNames[i]
		id = m.s.begin("sre", target, label, now)
		if i == modSLOs || i == modSLAs {
			p := &scanProgress{id: id, ch: make(chan progress.Step, 1)}
			m.s.sre.mods[i].prog = p
			ctx = progress.With(ctx, reporter(p.ch))
		}
	} else {
		id = m.s.begin("sre", target, label, now)
	}
	return []cmd{func() any {
		var msg sreMsg
		if err := guard(func() error { msg = runSRE(ctx, b, target, cluster, namespaces, period); return nil }); err != nil {
			msg = sreMsg{target: target, period: period, declErr: err, ovErr: err, periodErr: err, incErr: err}
		}
		msg.id, msg.gen = id, gen
		return msg
	}}
}

// hasBadge reports whether a row has a solid badge.
func hasBadge(l line) bool {
	for _, s := range l {
		if s.isBadge() {
			return true
		}
	}
	return false
}

// selectedRow draws the selection bar over a row that fits the width,
// keeping each badge in its own colour: a reversed badge on a reversed
// bar would disappear into it.
func selectedRow(c tui.Caps, lead string, l line, width int) string {
	var b strings.Builder
	run, used := lead, ansi.StringWidth(lead)
	for _, s := range l {
		used += ansi.StringWidth(s.s)
		if s.isBadge() {
			if run != "" {
				b.WriteString(c.Reverse(run))
				run = ""
			}
			b.WriteString(c.Badge(s.r-badgeRole, strings.TrimSpace(s.s)))
			continue
		}
		run += s.s
	}
	b.WriteString(c.Reverse(run + strings.Repeat(" ", max(0, width-used))))
	return b.String()
}
