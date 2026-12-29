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

// "Ask K8G": the user types a question in their own words ("meu app
// caiu, me fale por que") on the command line. A local router reads it
// (internal/sre/ask's Route): it names a fixed question and one resource
// of the snapshot, or the candidates to pick from; it never guesses. The
// console shows what it understood, and only then asks: the model when
// one is configured, else K8G's own deterministic answer. The typed text
// stays in this process: it never reaches the model, a log or a file.

// Asker is the seam to the question router and the why-down question.
// A Source that implements it enables "Ask K8G".
type Asker interface {
	// Route reads text locally and says which question and resource it
	// names. The text is not kept, sent or logged.
	Route(snap *Snapshot, text string) Routed
	// Why answers question about target: through the model when one is
	// configured, else with K8G's deterministic answer.
	Why(ctx context.Context, snap *Snapshot, question string, target domain.ResourceRef) (WhyAnswer, error)
	// AskCLI is the k8g command that repeats the question: about target,
	// or, with text, from the same words.
	AskCLI(question string, target *domain.ResourceRef, text string) string
}

// Routed is what the router understood.
type Routed struct {
	// Question is the question's name (workload/why-down), "" when the
	// text names none; Label says it for people.
	Question, Label string
	// Target is the resource, nil when the text names none or several;
	// Candidates are the resources it may mean.
	Target     *domain.ResourceRef
	Candidates []domain.ResourceRef
	// Reason says why the router decided as it did.
	Reason string
	// NoTarget is set for a question about the whole snapshot (its
	// coverage), which names no resource.
	NoTarget bool
}

// WhyAnswer is an answer that points to resources.
type WhyAnswer struct {
	// Answer carries the model, the status, cited evidence and commands,
	// as every AI answer does.
	Answer ask.Answer
	// Cause, Alternatives and Checks are the answer's parts, in the
	// order the page shows them.
	Cause, Alternatives, Checks []string
	// Pointers are the resources the answer points to.
	Pointers []domain.ResourceRef
	// Deterministic is K8G's own answer, made without a model.
	Deterministic bool
}

// QuestionWhyDown is the question a failing workload or incident offers
// first.
const QuestionWhyDown = "workload/why-down"

// maxAskText bounds the typed question.
const maxAskText = maxCommand

func (s *state) asker() (Asker, bool) {
	a, ok := s.src.(Asker)
	return a, ok
}

// askText routes typed words: what was understood, then a pick list or a
// confirmation; nothing is asked yet.
func (s *state) askText(text string) *job {
	a, ok := s.asker()
	if !ok {
		s.fail("this console cannot route questions; ask about a selected row with a")
		return nil
	}
	if s.snap == nil {
		s.fail("no snapshot yet; ask once the collection finishes")
		return nil
	}
	text = strings.TrimSpace(cleanInput(text))
	if text == "" {
		s.fail("type the question after :ask, such as :ask why is shop web down")
		return nil
	}
	if len([]rune(text)) > maxAskText {
		text = string([]rune(text)[:maxAskText])
	}
	r := a.Route(s.snap, text)
	switch {
	case r.NoTarget && r.Question != "":
		s.push(s.confirmPage(r, nil, text))
		return nil
	case r.Question == "":
		why := "name the app and what you want to know, such as: why is web down"
		if r.Reason != "" {
			why = safe(r.Reason) + "; " + why
		}
		s.warn("K8G did not understand the question: " + why)
		return nil
	case r.Target == nil && len(r.Candidates) == 0:
		s.warn("no resource of this snapshot matches the question; name it as it appears on Find (/)")
		return nil
	case r.Target == nil:
		s.push(s.candidatePage(r, text))
		return nil
	}
	s.push(s.confirmPage(r, r.Target, text))
	return nil
}

// candidatePage lists the resources the question may mean; the user
// picks one.
func (s *state) candidatePage(r Routed, text string) page {
	p := page{title: "Ask K8G", about: "which resource?", head: []line{
		answer("ASK K8G", tui.Meta, "which resource do you mean?"),
		summary("Question: "+safe(r.Label), fmt.Sprintf("%d candidates", len(r.Candidates))),
		s.keys([2]string{"Enter", "pick"}, [2]string{"number", "pick row n"}, [2]string{"Esc", "cancel"}),
		nil,
	}}
	ix := s.resources()
	for _, c := range r.Candidates {
		c := c
		res, _ := ix.lookup(c)
		p.items = append(p.items, item{l: append(txt(" ", refSegs(c, 48), "  "), statusSegs(s, res)...), res: &c, act: func(st *state) *job {
			st.back()
			st.push(st.confirmPage(r, &c, text))
			return nil
		}})
	}
	return p
}

// confirmPage says what was understood before anything is asked. tgt is
// nil for a question about the whole snapshot.
func (s *state) confirmPage(r Routed, tgt *domain.ResourceRef, text string) page {
	a, _ := s.asker()
	sep := " · "
	if !s.caps.Unicode {
		sep = ", "
	}
	who := "K8G's own answer from this snapshot, no model"
	if ai, ok := s.ai(); ok && ai.AIModel() != "" && ai.AIMode() != AIOff {
		who = "model " + safe(ai.AIModel()) + "; K8G's rules check the answer"
	} else if r.Question != QuestionWhyDown {
		who = "needs an AI model (Preferences); only why-down is answered without one"
	}
	var t domain.ResourceRef
	about, tname := "the whole snapshot", "the whole snapshot"
	if tgt != nil {
		t = *tgt
		about, tname = refLabel(t), target(t)
	}
	head := []line{
		answer("ASK K8G", tui.Meta, "this is what K8G understood"),
		summary("Question: "+safe(r.Label)+sep+"Target: "+tname, who),
	}
	if a != nil {
		head = append(head, cliLine(a.AskCLI(r.Question, &t, "")))
		if text != "" {
			head = append(head, cliLine(a.AskCLI("", nil, text)))
		}
	}
	head = append(head, s.keys([2]string{"Enter", "ask"}, [2]string{"Esc", "cancel"}), nil)
	q := r.Question
	p := page{title: "Ask K8G", about: safe(r.Label), head: head, foot: []line{footnote("only the question and this resource's data are used; your words stay on this machine")}}
	p.items = []item{{l: txt(" ", tui.Keyword, s.caps.G().Arrow+" ", "Ask: "+safe(r.Label), tui.Meta, "  about "+about), act: func(st *state) *job {
		t := t
		return &job{kind: "why", target: q, with: &t}
	}}}
	return p
}

// whyMsg is a finished why question.
type whyMsg struct {
	id       int
	question string
	target   domain.ResourceRef
	ans      WhyAnswer
	err      error
	snap     *Snapshot
}

// whyJob asks in the background.
func (m *model) whyJob(j *job, now time.Time) []cmd {
	s := m.s
	a, ok := s.asker()
	if !ok || s.snap == nil || j.with == nil {
		s.fail("nothing to ask")
		return nil
	}
	for _, act := range s.running {
		if act.kind == "why" {
			s.warn(runningLabel(act, now) + " is still running; x cancels it")
			return nil
		}
	}
	ctx, cancel := context.WithCancel(m.ctx)
	about := "the snapshot"
	if j.with.Name != "" {
		about = refLabel(*j.with)
	}
	id := s.begin("why", j.target, "asking K8G about "+about, now)
	s.running[len(s.running)-1].cancel = cancel
	snap, q, t := s.snap, j.target, *j.with
	return []cmd{func() any {
		defer cancel()
		started := time.Now()
		var ans WhyAnswer
		err := guard(func() (err error) {
			ans, err = a.Why(ctx, snap, q, t)
			if err == nil && ctx.Err() != nil {
				err = ctx.Err()
			}
			return err
		})
		return held(ctx, started, minBusy, whyMsg{id: id, question: q, target: t, ans: ans, err: err, snap: snap})
	}}
}

// whyDone shows a finished answer.
func (s *state) whyDone(msg whyMsg, now time.Time) {
	a, _ := s.finish(msg.id)
	took := elapsed(now.Sub(a.started))
	switch {
	case errors.Is(msg.err, context.Canceled):
		s.say("question cancelled")
		return
	case msg.err != nil:
		s.fail("the question failed after " + took + ": " + safe(msg.err.Error()))
		return
	case msg.snap != s.snap:
		s.warn("the answer is about an older snapshot and was dropped; ask again")
		return
	}
	s.push(s.whyPage(msg))
	s.announce(s.caps.G().Check+" answered in "+took, tui.OK, now)
}

// whyPage is the answer: the cause first, then what else could explain
// it, then the check, then the resources it points to, which open.
func (s *state) whyPage(msg whyMsg) page {
	return page{title: "Answer", about: whyAbout(msg.target), live: func(st *state, filter string) page { return st.whyResult(msg, filter) }}
}

func whyAbout(t domain.ResourceRef) string {
	if t.Name == "" {
		return "the whole snapshot"
	}
	return refLabel(t)
}

func (s *state) whyResult(msg whyMsg, filter string) page {
	w := msg.ans
	g := s.caps.G()
	label := safe(w.Answer.Label)
	if label == "" {
		label = "Why is this down?"
	}
	var head []line
	if w.Deterministic {
		head = append(head, answerRole(tui.Info, "K8G", label, tui.Meta, "  "+whyAbout(msg.target)), txt("            ", tui.Meta, "K8G's own answer from this snapshot's evidence; no model, not AI"))
	} else {
		head = append(head, answer("AI", label, tui.Meta, "  "+whyAbout(msg.target)), txt("            ", tui.Warning, "UNVERIFIED", tui.Meta, "  model "+safe(w.Answer.Model)+"; K8G's rules decide, and nothing here was run"))
	}
	if a, ok := s.asker(); ok {
		t := msg.target
		head = append(head, cliLine(a.AskCLI(msg.question, &t, "")))
	}
	head = append(head, s.keys([2]string{"Enter", "open what it points to"}, [2]string{"number", "row n"}, [2]string{"Esc", "back"}), nil)
	q := parseQuery(filter)
	p := page{title: "Answer", about: whyAbout(msg.target), head: head, match: q}
	width := max(40, s.width-8)
	// text adds a line, wrapped; copy is the command a click on it copies.
	text := func(l line, copy ...string) {
		for _, wl := range wrap(l, width, 5) {
			if q.empty() || q.match(fold(wl.plain())) {
				p.items = append(p.items, item{l: wl, copy: strings.Join(copy, "")})
			}
		}
	}
	sect := func(title, note string, lines []string, mark string, role tui.Role) {
		if len(lines) == 0 {
			return
		}
		if len(p.items) > 0 {
			p.items = append(p.items, item{})
		}
		p.items = append(p.items, item{l: s.section(title, note)})
		for _, l := range lines {
			text(txt("   ", role, mark, safeLong(l)))
		}
	}
	if w.Answer.Status == ask.StatusRefused {
		sect("REFUSED", "the answer failed K8G's checks and is not shown", []string{w.Answer.Reason}, "", tui.Warning)
	} else {
		cause := w.Cause
		if len(cause) == 0 && len(w.Alternatives) == 0 && len(w.Checks) == 0 {
			cause = w.Answer.Lines
		}
		sect("CAUSE", "the most likely, from the evidence", cause, "", tui.Plain)
		sect("WHAT ELSE COULD EXPLAIN IT", "not ruled out", w.Alternatives, g.Pointer+" ", tui.Meta)
		sect("CHECK", "read-only; K8G runs none", w.Checks, g.Arrow+" ", tui.Keyword)
		var cited []string
		for _, c := range w.Answer.Cited {
			cited = append(cited, c.Label+"  "+citedText(c))
		}
		sect("CITED EVIDENCE", "what the answer rests on", cited, "", tui.Plain)
		tools, toolCopies := s.toolLines(w.Answer)
		for i, l := range tools {
			if l == nil {
				p.items = append(p.items, item{})
				continue
			}
			text(l, toolCopies[i])
		}
		if len(w.Answer.Commands) > 0 {
			if len(p.items) > 0 {
				p.items = append(p.items, item{})
			}
			p.items = append(p.items, item{l: s.section("RUN IT YOURSELF", "commands the AI suggests; K8G never runs them, a click copies one")})
			for _, c := range w.Answer.Commands {
				mark, copy := g.Check+" ", c.Text
				if !c.ReadOnly {
					mark, copy = g.Cross+" ", ""
				}
				text(txt("   ", tui.Plain, mark, tui.Command, safeLong(c.Text)), copy)
			}
		}
	}
	p.items = append(p.items, s.pointerItems(w.Pointers, len(p.items) > 0)...)
	if !w.Deterministic {
		p.items = append(p.items, item{}, item{l: note("unverified AI answer: K8G's rules decide, and nothing here was run")})
	}
	return p
}

// pointerItems are the resources an answer points to, each a row that
// opens it (its findings, or its map); gap adds a blank row first.
func (s *state) pointerItems(ptrs []domain.ResourceRef, gap bool) []item {
	if len(ptrs) == 0 {
		return nil
	}
	var out []item
	if gap {
		out = append(out, item{})
	}
	out = append(out, item{l: s.section("POINTS TO", "Enter opens its findings, or its map; [v] there investigates")})
	ix := s.resources()
	for _, ptr := range ptrs {
		ptr := ptr
		res, found := ix.lookup(ptr)
		out = append(out, item{l: append(txt("   ", refSegs(ptr, 48), "  "), statusSegs(s, res)...), res: &ptr, act: func(st *state) *job {
			if !found {
				st.say(refLabel(ptr) + " is not in this snapshot")
				return nil
			}
			return st.openResource(res)
		}})
	}
	return out
}

// lookup finds r in the index by kind, namespace and name; a resource
// the snapshot does not hold comes back with ok false and r alone.
func (ix *resIndex) lookup(r domain.ResourceRef) (resource, bool) {
	if ix.byKey == nil {
		ix.byKey = make(map[string]int, len(ix.all))
		for i := range ix.all {
			ix.byKey[resKey(ix.all[i].ref)] = i
		}
	}
	if i, ok := ix.byKey[resKey(r)]; ok {
		return ix.all[i], true
	}
	return resource{ref: r}, false
}

// statusSegs is a resource's worst finding, or that it has none.
func statusSegs(s *state, r resource) line {
	g := s.caps.G()
	if r.worst == "" {
		return txt(tui.OK, g.Empty+" no finding")
	}
	return txt(tui.SeverityRole(r.worst), g.Dot+" "+r.worst, tui.Meta, fmt.Sprintf("  %d %s", len(r.findings), plural(len(r.findings), "finding", "findings")))
}

// whyFirst is the "Why is this down?" row the AI chooser offers first
// for a failing workload or incident, when the router is there.
func (s *state) whyFirst(it *aiItem) []item {
	if _, ok := s.asker(); !ok || it == nil || it.ref == nil || !it.failing {
		return nil
	}
	t := *it.ref
	return []item{{l: txt(" ", tui.Strong, "Why is this down?", tui.Meta, "  "+QuestionWhyDown+", points to the cause"), act: func(st *state) *job {
		return &job{kind: "why", target: QuestionWhyDown, with: &t}
	}}}
}
