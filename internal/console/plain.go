package console

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// plainPage is how many rows the line mode prints at once.
const plainPage = 20

// RunPlain runs the console as numbered text pages read line by line, for
// terminals without cursor control, screen readers and scripted input.
// Typing a number opens that row or option; n/p page through long lists;
// b goes back; every console command works too.
func RunPlain(ctx context.Context, src Source, caps tui.Caps, in io.Reader, out io.Writer, width int) error {
	if width < 40 {
		width = 100
	}
	s := newState(src, caps)
	s.width = width
	caps = s.caps
	r := bufio.NewReader(io.LimitReader(in, 1<<20))
	var runJob func(j *job) bool
	runJob = func(j *job) bool {
		if j == nil {
			return true
		}
		switch j.kind {
		case "quit":
			return false
		case "scan":
			if s.draftOpen() {
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "collecting evidence from "+safe(src.Label())+" ..."))
			started := time.Now()
			snap, err := src.Snapshot(ctx)
			if err != nil {
				s.snap, s.err = nil, err.Error()
				return true
			}
			s.setSnapshot(snap)
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, fmt.Sprintf("collected in %s", time.Since(started).Round(100*time.Millisecond))))
		case "investigate":
			if s.snap == nil {
				s.fail("no snapshot yet")
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "investigating "+safe(j.target)+" ..."))
			rep, err := src.Investigate(ctx, s.snap, j.target)
			if err != nil {
				s.fail("investigation failed: " + safe(err.Error()))
				return true
			}
			s.push(s.investigation(rep, j.target))
		case "ask":
			a, ok := s.ai()
			if !ok || s.snap == nil || j.ai == nil || a.AIMode() == AIOff || a.AIModel() == "" {
				return true
			}
			if e, done := s.answers[j.ai.key]; done && e.err == "" {
				s.push(s.aiPage(e.answer))
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "asking "+safe(a.AIModel())+": "+safe(j.ai.q.Label)+" ..."))
			ans, err := a.Ask(ctx, s.snap, j.ai.q, j.ai.item.subj, j.ai.item.rep)
			if err != nil {
				s.fail("AI question failed: " + safe(err.Error()))
				return true
			}
			s.remember(j.ai.key, aiEntry{answer: ans})
			s.push(s.aiPage(ans))
		case "test-ai":
			b, ok := s.settings()
			if !ok {
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "testing the AI connection ..."))
			text, err := b.TestAI(ctx)
			if err != nil {
				s.fail("AI connection test failed: " + safe(err.Error()) + "; nothing was changed")
				return true
			}
			s.flash, s.flashRole = safe(text), tui.OK
		case "run":
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "running "+j.target+" ..."))
			rn, ok := s.runner()
			if !ok {
				s.fail("this console cannot run k8g commands")
				return true
			}
			s.runDone(runCLI(ctx, rn, j.target, j.argv, width), time.Now())
		case "select":
			e, ok := s.engine()
			if !ok {
				if why := localRefusal(*j.query); why != "" {
					s.fail(why)
					return true
				}
				refs, total := s.localSelect(*j.query)
				s.applySelect(*j.query, refs, total)
				return true
			}
			refs, total, err := e.Select(ctx, s.snap, *j.query)
			if err != nil {
				s.fail("select failed: " + safe(err.Error()))
				return true
			}
			s.applySelect(*j.query, refs, total)
		case "sel":
			e, ok := s.engine()
			if !ok || s.snap == nil || s.sel.len() == 0 {
				s.say("nothing is marked, or this console lacks the selection engine")
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, j.target+" of "+fmt.Sprint(s.sel.len())+" resources ..."))
			sel := s.sel.members()
			var rep SelectionReport
			var err error
			switch j.target {
			case "summary":
				rep, err = e.Summary(ctx, s.snap, sel)
			case "compare":
				rep, err = e.Compare(ctx, s.snap, sel)
			default:
				rep, err = e.Correlate(ctx, s.snap, sel, *j.with)
			}
			if err != nil {
				s.fail(j.target + " failed: " + safe(err.Error()))
				return true
			}
			s.push(s.reportPage(selMsg{action: j.target, refs: sel, with: j.with, report: rep, snap: s.snap}))
		case "why":
			a, ok := s.asker()
			if !ok || s.snap == nil || j.with == nil {
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "asking K8G about "+refLabel(*j.with)+" ..."))
			ans, err := a.Why(ctx, s.snap, j.target, *j.with)
			if err != nil {
				s.fail("the question failed: " + safe(err.Error()))
				return true
			}
			s.push(s.whyPage(whyMsg{question: j.target, target: *j.with, ans: ans, snap: s.snap}))
		case "investigate-each":
			for _, t := range s.selectionTargets() {
				if !runJob(&job{kind: "investigate", target: t}) {
					return false
				}
			}
		case "input":
			fmt.Fprint(out, caps.Paint(tui.Keyword, inputPrompt(j.target)+": "))
			text, _ := r.ReadString('\n')
			return runJob(s.inputDone(ctx, j.target, cleanInput(text)))
		case "copy":
			text, ok := copyText(j.target)
			if !ok {
				s.fail("nothing to copy: the command holds control characters or is too long")
				return true
			}
			how, err := clipboardTool(ctx, s.src, text)
			s.copied(copyMsg{how: how, err: err, plain: true})
		case "sre":
			b, ok := s.sreBackend()
			if !ok {
				return true
			}
			fmt.Fprintf(out, "%s\n", caps.Paint(tui.Meta, "loading the SRE figures ..."))
			cluster, namespaces := s.sreCluster(), s.sreNamespaces()
			if strings.HasPrefix(j.target, "item:") {
				s.sreDone(runSRE(ctx, b, j.target, cluster, namespaces, s.sre.period), time.Now())
				return true
			}
			// The declarations, then each module in turn.
			gen := s.sreStart()
			msg := runSRE(ctx, b, "overview", cluster, namespaces, s.sre.period)
			msg.gen = gen
			for _, mj := range s.sreDone(msg, time.Now()) {
				m := runSRE(ctx, b, mj.target, cluster, namespaces, s.sre.period)
				m.gen = gen
				s.sreDone(m, time.Now())
			}
		}
		return true
	}
	if !runJob(&job{kind: "scan"}) {
		return nil
	}
	for ctx.Err() == nil {
		if !runJob(s.sreWanted()) {
			return nil
		}
		printPlain(out, s, width)
		fmt.Fprint(out, caps.Paint(tui.Keyword, "k8g> "))
		text, err := r.ReadString('\n')
		if err != nil && text == "" {
			fmt.Fprintln(out)
			return nil
		}
		cmd := strings.TrimSpace(cleanInput(text))
		s.flash = ""
		switch strings.ToLower(cmd) {
		case "":
			continue
		case "b", "back", "esc":
			if !s.back() {
				s.say("already at the top; q quits")
			}
			continue
		case "n", "next":
			if _, ok := s.letterButton(strings.ToLower(cmd)); ok {
				break
			}
			p := s.current()
			if off := s.offset(); *off+plainPage < max(len(p.items), len(p.body)) {
				*off += plainPage
			}
			continue
		case "prev":
			if _, ok := s.letterButton(strings.ToLower(cmd)); ok {
				break
			}
			off := s.offset()
			*off = max(0, *off-plainPage)
			continue
		}
		if !runJob(s.run(cmd)) {
			return nil
		}
	}
	return ctx.Err()
}

func printPlain(out io.Writer, s *state, width int) {
	c := s.caps
	p := s.current()
	scope := s.src.Scope()
	if scope == "*" {
		scope = "all namespaces"
	}
	fmt.Fprintln(out)
	// A long source is cut in the middle, keeping its file name.
	fixed := len("== "+p.title+" ==") + len("    scope "+safe(scope)+"  read-only")
	label := shortMiddle(safe(s.src.Label()), max(12, width-fixed), c.G().Ellipsis)
	fmt.Fprintln(out, ansi.Truncate(c.Paint(tui.Strong, "== "+p.title+" ==")+c.Paint(tui.Meta, "  "+label+"  scope "+safe(scope)+"  read-only"), width, "..."))
	var tabsLine []string
	for t, name := range tabs {
		tabsLine = append(tabsLine, c.Paint(tui.Keyword, tabKey(t))+" "+name)
	}
	fmt.Fprintln(out, c.Paint(tui.Meta, "screens: ")+strings.Join(tabsLine, "  "))
	for _, l := range p.head {
		fmt.Fprintln(out, ansi.Truncate(l.render(c), width, "..."))
	}
	off := *s.offset()
	switch {
	case len(p.items) > 0:
		off = min(off, len(p.items)-1)
		end := min(len(p.items), off+plainPage)
		for i := off; i < end; i++ {
			num := "    "
			if n := number(p, i); n > 0 {
				num = fmt.Sprintf("%3d ", n)
			}
			fmt.Fprintln(out, ansi.Truncate(c.Paint(tui.Keyword, num)+p.items[i].l.render(c), width, "..."))
		}
		if len(p.items) > plainPage {
			fmt.Fprintln(out, c.Paint(tui.Meta, fmt.Sprintf("rows %d-%d of %d; %s", off+1, end, len(p.items), pagingHint(p))))
		}
		fmt.Fprintln(out, c.Paint(tui.Meta, "type a row number to open it"))
	case len(p.body) > 0:
		var all []line
		for _, l := range p.body {
			if p.nowrap {
				// A command's output keeps its lines whole.
				all = append(all, l)
				continue
			}
			all = append(all, wrap(l, width, 5)...)
		}
		off = min(off, max(0, len(all)-1))
		end := min(len(all), off+plainPage*2)
		for _, l := range all[off:end] {
			fmt.Fprintln(out, l.render(c))
		}
		if len(all) > end || off > 0 {
			fmt.Fprintln(out, c.Paint(tui.Meta, fmt.Sprintf("lines %d-%d of %d; %s", off+1, end, len(all), pagingHint(p))))
		}
	case p.empty != "":
		fmt.Fprintln(out, c.Paint(tui.Meta, p.empty))
	}
	for _, l := range joinNotes(p.foot) {
		fmt.Fprintln(out, ansi.Truncate(l.render(c), width, "..."))
	}
	var opts []string
	for _, b := range p.buttons {
		opts = append(opts, c.Paint(tui.Keyword, "["+b.key+"]")+" "+b.label)
	}
	if len(s.stack) > 0 {
		opts = append(opts, c.Paint(tui.Keyword, "[b]")+" Back")
	}
	if len(opts) > 0 {
		fmt.Fprintln(out, strings.Join(opts, "   "))
	}
	if s.flash != "" {
		fmt.Fprintln(out, c.Paint(s.flashRole, flashText(c, s.flashRole, s.flash)))
	}
	fmt.Fprintln(out, c.Paint(tui.Meta, "commands: number, b back, :help, q quit"))
}

// Width returns the COLUMNS environment value, or 0.
func Width(columns string) int {
	n, _ := strconv.Atoi(columns)
	return n
}

// pagingHint names the paging words: n or next, and prev (p opens
// Preferences); next alone when the page's own n button comes first.
func pagingHint(p page) string {
	for _, b := range p.buttons {
		if b.key == "n" {
			return "next, prev page"
		}
	}
	return "n next, prev previous"
}
