package console

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// AI is implemented by a Source that can ask the focused AI questions
// (internal/sre/ask): a fixed question about one selected item, never an
// open chat. The console only shows answers; an answer never triggers an
// action or changes anything.
type AI interface {
	// AIMode is "on-demand" (a key asks), "auto" (opening a finding or an
	// investigation asks its first question) or "off" (nothing is sent).
	AIMode() string
	// AIModel names the configured model, or "" when there is none.
	AIModel() string
	// AIExternal reports whether questions leave this machine.
	AIExternal() bool
	// AIHint says how to configure a model.
	AIHint() string
	// Ask answers q about s, an item of snap; r is the report the item
	// comes from (an investigation's own report for an investigation).
	Ask(ctx context.Context, snap *Snapshot, q ask.Question, s ask.Subject, r domain.Report) (ask.Answer, error)
}

// AI modes.
const (
	AIOnDemand = "on-demand"
	AIAuto     = "auto"
	AIOff      = "off"
)

// maxAsks bounds AI questions running at once; maxAnswers bounds the
// answers kept for one snapshot.
const (
	maxAsks    = 2
	maxAnswers = 256
)

// aiItem is an item a question can be about.
type aiItem struct {
	subj ask.Subject
	rep  domain.Report
	// ref is the resource the item is about, and failing is set when it
	// has a warning or critical finding: "Why is this down?" then comes
	// first.
	ref     *domain.ResourceRef
	failing bool
}

// aiRequest is one question about one item.
type aiRequest struct {
	item *aiItem
	q    ask.Question
	key  string
	// open shows the answer as a page when it arrives; otherwise (auto)
	// it shows as a section of the item's page.
	open bool
}

// aiEntry is a finished question of the current snapshot.
type aiEntry struct {
	answer ask.Answer
	err    string
}

type aiMsg struct {
	id     int
	req    *aiRequest
	answer ask.Answer
	err    error
	// seq is the snapshot the question was about (state.snapSeq).
	seq int
}

// ai returns the source's AI, when it has one.
func (s *state) ai() (AI, bool) {
	a, ok := s.src.(AI)
	return a, ok
}

// aiKey identifies q about item in the current snapshot.
func (s *state) aiKey(q ask.Question, item *aiItem) string {
	return ask.CacheKey(fmt.Sprint(s.snapSeq), q, item.subj)
}

// aiTarget is the item the AI key is about: the page on top when it has
// one, otherwise the selected row of Findings, Incidents or Overview, or
// the Coverage screen as a whole.
func (s *state) aiTarget() *aiItem {
	if s.snap == nil {
		return nil
	}
	p := s.current()
	if len(s.stack) > 0 {
		return p.ai
	}
	if s.tab == tabCoverage {
		return &aiItem{subj: ask.FromCoverage(s.snap.Report, s.snap.Notes), rep: s.snap.Report}
	}
	if i := s.cursorPos(); i < len(p.items) && p.items[i].ai != nil {
		return p.items[i].ai(s)
	}
	return nil
}

// aiChooser opens the chooser of the target's questions, or says why
// nothing can be asked. Nothing is sent from here.
func (s *state) aiChooser() *job {
	a, ok := s.ai()
	if !ok || a.AIModel() == "" || a.AIMode() == AIOff {
		// Without a model, a failing item still has K8G's own answer.
		if first := s.whyFirst(s.aiTarget()); len(first) > 0 {
			it := s.aiTarget()
			s.push(page{title: "AI questions", about: safe(it.subj.Target), head: []line{
				answer("ASK K8G", safe(it.subj.Target)),
				note("no model is used: K8G answers from this snapshot's evidence"),
				s.keys([2]string{"Enter", "ask"}, [2]string{"Esc", "back"}), nil,
			}, items: first})
			return nil
		}
	}
	switch {
	case !ok || a.AIModel() == "":
		hint := "configure one in Preferences or with the model flags"
		if ok && a.AIHint() != "" {
			hint = a.AIHint()
		}
		s.say("no AI model is configured, so nothing is sent: " + hint)
		return nil
	case a.AIMode() == AIOff:
		s.say("AI answers are off (--ai-answers off or ai.answers in --config): nothing is sent")
		return nil
	}
	item := s.aiTarget()
	if item == nil {
		s.say("select a finding or an incident, or open a finding, an investigation or Coverage, then press a")
		return nil
	}
	qs := ask.For(item.subj.Kind)
	g := s.caps.G()
	where := "on this machine"
	if a.AIExternal() {
		where = "outside this machine, names pseudonymized"
	}
	p := page{title: "AI questions", about: safe(item.subj.Target), items: s.whyFirst(item), head: []line{
		answer("AI", safe(item.subj.Target)),
		txt(tui.Meta, "            model "+safe(a.AIModel())+", "+where),
		nil,
		note("fixed questions only; just this item's data is sent, and the answer is unverified"),
		s.keys([2]string{"number", "ask"}, [2]string{"Enter", "ask the selected question"}, [2]string{"Esc", "back"}),
		nil,
	}}
	for _, q := range qs {
		q := q
		mark := ""
		if e, ok := s.answers[s.aiKey(q, item)]; ok && e.err == "" {
			mark = "  " + g.Check + " answered"
		}
		p.items = append(p.items, item0(txt(" ", tui.Strong, q.Label, tui.Meta, "  "+q.Name()+mark), func(st *state) *job {
			return &job{kind: "ask", ai: &aiRequest{item: item, q: q, key: st.aiKey(q, item), open: true}}
		}))
	}
	s.push(p)
	return nil
}

func item0(l line, act action) item { return item{l: l, act: act} }

// aiPage shows one answer.
func (s *state) aiPage(a ask.Answer) page {
	body := []line{answer("AI", safe(a.Label)), txt(tui.Meta, "            "+safe(a.Target)+"   model "+safe(a.Model)+"   "+safe(a.Question)), nil}
	text, copies := s.aiBody(a)
	at := map[int]string{}
	for i, c := range copies {
		at[len(body)+i] = c
	}
	body = append(body, text...)
	body = append(body, nil, note("unverified AI answer: K8G's rules decide, and nothing here was run"))
	if len(a.Pointers) == 0 || a.Status == ask.StatusRefused {
		return page{title: "AI answer", about: safe(a.Question), body: body, bodyCopy: at}
	}
	// The resources the answer points to are rows that open: the text
	// becomes rows too, wrapped to the screen.
	p := page{title: "AI answer", about: safe(a.Question), head: append(body[:3:3], s.keys([2]string{"Enter", "open what it points to"}, [2]string{"Esc", "back"}), nil)}
	width := max(40, s.width-8)
	for i, l := range body[3:] {
		if l == nil {
			p.items = append(p.items, item{})
			continue
		}
		for _, wl := range wrap(l, width, 5) {
			p.items = append(p.items, item{l: wl, copy: at[3+i]})
		}
	}
	p.items = append(p.items, s.pointerItems(a.Pointers, true)...)
	return p
}

// aiBody is an answer's text, citations and commands, or why it was
// refused.
// aiBody is an answer's text; copies maps a line to the command a click
// on it copies: a read-only one only, so a click never puts a command
// that changes the cluster on the clipboard.
func (s *state) aiBody(a ask.Answer) (body []line, copies map[int]string) {
	g := s.caps.G()
	if a.Status == ask.StatusRefused {
		return []line{txt("   ", tui.Warning, "refused", tui.Meta, "  "+safe(a.Reason)), txt(tui.Meta, "   the answer failed K8G's checks and is not shown")}, nil
	}
	copies = map[int]string{}
	for _, l := range a.Lines {
		body = append(body, txt("   ", safeLong(l)))
	}
	if a.Truncated {
		body = append(body, txt(tui.Meta, "   (cut to its bounds)"))
	}
	if len(a.Cited) > 0 {
		body = append(body, nil, s.section("CITED EVIDENCE", "sent with the question"))
		for _, c := range a.Cited {
			body = append(body, txt("   ", tui.Keyword, c.Label, "  ", tui.Meta, citedText(c)))
		}
	}
	if len(a.UnknownCitations) > 0 {
		body = append(body, txt("   ", tui.Warning, "removed citations of evidence that was not sent: "+safe(strings.Join(a.UnknownCitations, ", "))))
	}
	tools, toolCopies := s.toolLines(a)
	for i, c := range toolCopies {
		copies[len(body)+i] = c
	}
	body = append(body, tools...)
	if len(a.Commands) > 0 {
		body = append(body, nil, s.section("RUN IT YOURSELF", "commands the AI suggests; K8G never runs them, a click copies one"))
		for _, c := range a.Commands {
			role, mark := tui.OK, g.Check
			if !c.ReadOnly {
				role, mark = tui.Warning, g.Cross
			}
			if c.ReadOnly {
				copies[len(body)] = c.Text
			}
			body = append(body, txt("   ", role, mark+" ", tui.Command, safeLong(c.Text)), txt("     ", tui.Meta, safe(c.Note)))
		}
	}
	return body, copies
}

// citedText is what a cited item is: its summary, and for a tool result
// ([T1]) the tool that produced it.
func citedText(c ask.Citation) string {
	switch {
	case c.Tool != "" && strings.HasPrefix(c.Summary, c.Tool):
		return safe("K8G's tool " + c.Summary)
	case c.Tool != "":
		return safe("from K8G's tool " + c.Tool + ": " + c.Summary)
	}
	return safe(c.Summary)
}

// toolLines are what K8G ran for the AI while it answered: every call
// the model chose (its label, tool, arguments, outcome, reason, whether
// it was cached, time, size and the k8g command that shows the same
// data), or why it ran none. Empty when tools were off.
// toolLines are what K8G ran for the AI; copies maps a line to the
// read-only k8g command a click on it copies.
func (s *state) toolLines(a ask.Answer) (out []line, copies map[int]string) {
	g := s.caps.G()
	switch {
	case a.Tools == ask.ToolsUnavailable:
		return []line{nil, s.section("K8G RAN FOR THE AI", "nothing: tools not available"), txt("   ", tui.Meta, safeLong(a.ToolsReason)+"; asked once, without tools")}, nil
	case a.Tools != ask.ToolsOffered:
		return nil, nil
	case len(a.ToolCalls) == 0:
		return []line{nil, s.section("K8G RAN FOR THE AI", "tools offered; the model ran none")}, nil
	}
	copies = map[int]string{}
	out = []line{nil, s.section("K8G RAN FOR THE AI", fmt.Sprintf("%d %s, read-only, logged", len(a.ToolCalls), plural(len(a.ToolCalls), "call", "calls")))}
	for _, c := range a.ToolCalls {
		label := c.Label
		if label == "" {
			label = "--"
		}
		args := c.Args
		if args == "" {
			args = "{}"
		}
		role, mark := tui.OK, g.Check
		if c.Outcome != ask.OutcomeOK {
			role, mark = tui.Warning, g.Cross
		}
		detail := c.Outcome
		if c.Cached {
			detail += " (cached)"
		}
		if c.Reason != "" {
			detail += ": " + c.Reason
		}
		detail += fmt.Sprintf("; %dms, %d bytes", c.DurationMS, c.Bytes)
		out = append(out, txt("   ", tui.Keyword, safe(label), "  ", tui.Strong, safe(c.Tool), " ", tui.Meta, safeLong(args)),
			txt("     ", role, mark+" "+safeLong(detail)))
		if c.Command != "" {
			copies[len(out)] = c.Command
			out = append(out, txt("     ", tui.Meta, "same data: ", tui.Command, safeLong(c.Command)))
		}
	}
	return out, copies
}

// withAI adds the AI section to a page whose item was asked about in
// auto mode: the answer once ready, or that it is being asked.
func (s *state) withAI(p page) page {
	a, ok := s.ai()
	if p.ai == nil || !ok || a.AIMode() != AIAuto || a.AIModel() == "" {
		return p
	}
	q, ok := ask.Default(p.ai.subj.Kind)
	if !ok {
		return p
	}
	key := s.aiKey(q, p.ai)
	var extra []line
	var copies map[int]string // by line of extra
	switch e, done := s.answers[key]; {
	case done && e.err != "":
		extra = []line{s.section("AI", "unverified"), txt(tui.Meta, "   the model did not answer: "+safe(e.err)+"; press a to ask again")}
	case done:
		text, c := s.aiBody(e.answer)
		copies = map[int]string{}
		for i, cmd := range c {
			copies[1+i] = cmd
		}
		extra = append([]line{s.section("AI", safe(q.Label)+"  model "+safe(e.answer.Model))}, text...)
		extra = append(extra, note("unverified AI answer: K8G's rules decide"))
	case s.asking(key):
		extra = []line{s.section("AI", "unverified"), txt(tui.Meta, "   asking "+safe(a.AIModel())+": "+safe(q.Label))}
	default:
		return p
	}
	from := len(p.body) + 1
	p.body = append(append(append([]line(nil), p.body...), nil), extra...)
	for i, cmd := range copies {
		p.clickCopies(from+i, from+i+1, cmd)
	}
	return p
}

// asking reports whether the question key is running.
func (s *state) asking(key string) bool {
	for _, a := range s.running {
		if a.kind == "ask" && a.target == key {
			return true
		}
	}
	return false
}

// cancelJobs cancels the AI questions, the k8g command and the
// selection actions running, and says what it cancelled.
func (s *state) cancelJobs() {
	n := 0
	for _, a := range s.running {
		if (a.kind == "ask" || a.kind == "run" || a.kind == "sel" || a.kind == "select" || a.kind == "why") && a.cancel != nil {
			a.cancel()
			n++
		}
	}
	if n == 0 {
		s.say("nothing to cancel: no AI question, command or selection action is running")
	}
}

// askJob starts one question in the background, or serves it from the
// answers of this snapshot.
func (m *model) askJob(r *aiRequest, now time.Time) []cmd {
	s := m.s
	a, ok := s.ai()
	if s.snap == nil || r == nil || r.item == nil {
		return nil
	}
	if !ok || a.AIModel() == "" || a.AIMode() == AIOff {
		// Settings may have changed since the chooser opened.
		s.say("AI answers are not available now: nothing is sent")
		return nil
	}
	if e, done := s.answers[r.key]; done && e.err == "" {
		if r.open {
			s.push(s.aiPage(e.answer))
		}
		return nil
	}
	if s.asking(r.key) {
		if r.open {
			s.warn("already asking " + safe(r.q.Label) + "; it opens when it finishes")
		}
		return nil
	}
	n := 0
	for _, act := range s.running {
		if act.kind == "ask" {
			n++
		}
	}
	if n >= maxAsks {
		if r.open {
			s.warn(fmt.Sprintf("%d AI questions are running; ask again when one finishes, or x cancels them", n))
		}
		return nil
	}
	ctx, cancel := context.WithCancel(m.ctx)
	id := s.begin("ask", r.key, "asking AI: "+safe(r.q.Label), now)
	s.running[len(s.running)-1].cancel = cancel
	snap, seq := s.snap, s.snapSeq
	return []cmd{func() any {
		defer cancel()
		started := time.Now()
		var ans ask.Answer
		err := guard(func() (err error) {
			ans, err = a.Ask(ctx, snap, r.q, r.item.subj, r.item.rep)
			return err
		})
		return held(ctx, started, minBusy, aiMsg{id: id, req: r, answer: ans, err: err, seq: seq})
	}}
}

// aiDone handles a finished question.
func (m *model) aiDone(msg aiMsg) {
	s := m.s
	act, _ := s.finish(msg.id)
	took := elapsed(m.now().Sub(act.started))
	if msg.err != nil {
		if errors.Is(msg.err, context.Canceled) {
			s.record("ask", msg.req.q.Label, "cancelled", since(act.started, m.now()), "")
			s.say("AI question cancelled: " + safe(msg.req.q.Label))
			return
		}
		s.record("ask", msg.req.q.Label, "failed", since(act.started, m.now()), firstLine(msg.err))
		if msg.seq == s.snapSeq {
			s.remember(msg.req.key, aiEntry{err: safe(msg.err.Error())})
		}
		s.fail("AI question failed after " + took + ": " + safe(msg.err.Error()))
		return
	}
	if msg.seq != s.snapSeq {
		s.warn("the AI answer is about an older snapshot and was dropped; press a to ask again")
		return
	}
	s.record("ask", msg.req.q.Label, "ok", since(act.started, m.now()), "answered")
	s.remember(msg.req.key, aiEntry{answer: msg.answer})
	if msg.req.open {
		s.push(s.aiPage(msg.answer))
	}
	s.announce(s.caps.G().Check+" AI answered in "+took, tui.OK, m.now())
}

// remember keeps an entry for this snapshot, within maxAnswers.
func (s *state) remember(key string, e aiEntry) {
	if s.answers == nil {
		s.answers = map[string]aiEntry{}
	}
	if len(s.answers) >= maxAnswers {
		for k := range s.answers {
			delete(s.answers, k)
			break
		}
	}
	s.answers[key] = e
}

// autoAsk asks the default question of the page on top, in auto mode,
// once per item and snapshot; a redraw never asks again.
func (m *model) autoAsk() []cmd {
	s := m.s
	a, ok := s.ai()
	if !ok || a.AIMode() != AIAuto || a.AIModel() == "" || len(s.stack) == 0 {
		return nil
	}
	item := s.stack[len(s.stack)-1].p.ai
	if item == nil {
		return nil
	}
	q, ok := ask.Default(item.subj.Kind)
	if !ok {
		return nil
	}
	key := s.aiKey(q, item)
	if _, done := s.answers[key]; done || s.asking(key) {
		return nil
	}
	return m.askJob(&aiRequest{item: item, q: q, key: key}, m.now())
}
