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
	caps = s.caps
	r := bufio.NewReader(io.LimitReader(in, 1<<20))
	runJob := func(j *job) bool {
		if j == nil {
			return true
		}
		switch j.kind {
		case "quit":
			return false
		case "scan":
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
		case "input":
			fmt.Fprint(out, caps.Paint(tui.Keyword, inputPrompt(j.target)+": "))
			text, _ := r.ReadString('\n')
			s.inputDone(ctx, j.target, cleanInput(text))
		}
		return true
	}
	if !runJob(&job{kind: "scan"}) {
		return nil
	}
	for ctx.Err() == nil {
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
			p := s.current()
			if off := s.offset(); *off+plainPage < max(len(p.items), len(p.body)) {
				*off += plainPage
			}
			continue
		case "p", "prev":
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
	fmt.Fprintln(out, ansi.Truncate(c.Paint(tui.Strong, "== "+p.title+" ==")+c.Paint(tui.Meta, "  "+safe(s.src.Label())+"  scope "+safe(scope)+"  read-only"), width, "..."))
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
			fmt.Fprintln(out, c.Paint(tui.Meta, fmt.Sprintf("rows %d-%d of %d; n next, p previous", off+1, end, len(p.items))))
		}
		fmt.Fprintln(out, c.Paint(tui.Meta, "type a row number to open it"))
	case len(p.body) > 0:
		var all []line
		for _, l := range p.body {
			all = append(all, wrap(l, width, 5)...)
		}
		off = min(off, max(0, len(all)-1))
		end := min(len(all), off+plainPage*2)
		for _, l := range all[off:end] {
			fmt.Fprintln(out, l.render(c))
		}
		if len(all) > end || off > 0 {
			fmt.Fprintln(out, c.Paint(tui.Meta, fmt.Sprintf("lines %d-%d of %d; n next, p previous", off+1, end, len(all))))
		}
	case p.empty != "":
		fmt.Fprintln(out, c.Paint(tui.Meta, p.empty))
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
