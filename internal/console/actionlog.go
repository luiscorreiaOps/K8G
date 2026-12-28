package console

import (
	"fmt"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// HistoryBackend keeps the console's action log: what the console did
// for its user, newest last, bounded, and the user's to clear. It is not
// the audit log, which records changes and is never cleared here.
type HistoryBackend interface {
	// HistoryPath is the action log file.
	HistoryPath() string
	// RecordAction appends one action; the log keeps the newest.
	RecordAction(a consolecfg.Action) error
	// Actions are the kept actions, oldest first, and how many damaged
	// lines were skipped.
	Actions() ([]consolecfg.Action, int, error)
	// ClearActions empties the log; the clearing itself is audited.
	ClearActions() error
}

// history returns the source's action log, when it has one.
func (s *state) history() (HistoryBackend, bool) {
	b, ok := s.src.(HistoryBackend)
	return b, ok
}

// record adds one action to the log. A failure to write never stops the
// console: it is kept to show on the log's page.
func (s *state) record(kind, what, status string, took time.Duration, detail string) {
	b, ok := s.history()
	if !ok {
		return
	}
	err := b.RecordAction(consolecfg.Action{Time: time.Now(), Kind: kind, What: what, Status: status, TookMS: took.Milliseconds(), Detail: detail})
	s.historyErr = ""
	if err != nil {
		s.historyErr = safe(err.Error())
	}
	s.rebuildTop()
}

// rebuildTop makes a live page on top build again on the next frame: the
// action log changed under it.
func (s *state) rebuildTop() {
	if n := len(s.stack); n > 0 {
		s.stack[n-1].built = nil
	}
}

// scopeLabel names what a collection read: the context and the scope.
func (s *state) scopeLabel() string {
	scope := s.src.Scope()
	if scope == "*" || scope == "" {
		scope = "all namespaces"
	}
	return strings.TrimPrefix(s.src.Label(), "context ") + " · " + scope
}

// since is how long ago start was, or zero for a job not found.
func since(start, now time.Time) time.Duration {
	if start.IsZero() {
		return 0
	}
	return now.Sub(start)
}

// investigationDetail is an investigation's outcome for the log.
func investigationDetail(r domain.Report) string {
	h := 0
	if r.Investigation != nil {
		h = len(r.Investigation.Hypotheses)
	}
	return fmt.Sprintf("%d %s, %d %s", h, plural(h, "hypothesis", "hypotheses"), len(r.Findings), plural(len(r.Findings), "finding", "findings"))
}

// firstLine is the first line of an error, for the log.
func firstLine(err error) string {
	if err == nil {
		return ""
	}
	l, _, _ := strings.Cut(err.Error(), "\n")
	return l
}

// clearConfirmFor is how long a first c waits for the second.
const clearConfirmFor = 5 * time.Second

// actionLog is the log's page: a stream of timestamped lines grouped by
// day, newest first, unlike the console's lists so it reads as a log.
func (s *state) actionLog() page {
	return page{title: "Action log", live: func(st *state, filter string) page { return st.actionLogPage(filter) }}
}

func (s *state) actionLogPage(filter string) page {
	g := s.caps.G()
	p := page{title: "Action log", buttons: []button{{"c", "Clear", func(st *state) *job { st.clearActionLog(time.Now()); return nil }}}}
	b, ok := s.history()
	if !ok {
		p.head = []line{answer("ACTION LOG"), nil, note("this console keeps no action log: it has no settings file")}
		p.buttons = nil
		return p
	}
	acts, skipped, err := b.Actions()
	p.head = []line{answer("ACTION LOG", tui.Meta, safe(b.HistoryPath()))}
	sum := fmt.Sprintf("%d %s kept, newest first", len(acts), plural(len(acts), "action", "actions"))
	p.head = append(p.head, summary(sum, fmt.Sprintf("at most %d; past that the oldest go", consolecfg.HistoryMax)))
	p.head = append(p.head, s.keys([2]string{"c", "clear (asks first)"}, [2]string{"/", "filter"}, [2]string{"Esc", "back"}), nil)
	if err != nil {
		p.body = []line{txt(" ", tui.Critical, "the action log cannot be read: "+safe(err.Error()))}
		return p
	}
	if skipped > 0 {
		p.foot = append(p.foot, footnote(fmt.Sprintf("%d damaged %s in the file %s skipped", skipped, plural(skipped, "line", "lines"), plural(skipped, "was", "were"))))
	}
	if s.historyErr != "" {
		p.foot = append(p.foot, footnote("the last action was not logged: "+s.historyErr))
	}
	p.foot = append(p.foot, footnote("what the console did for you, kept on this machine; changes are in console-audit.log, which this never clears"))
	q := parseQuery(filter)
	day := ""
	shown := 0
	gutter := "│"
	if !s.caps.Unicode {
		gutter = "|"
	}
	for i := len(acts) - 1; i >= 0; i-- {
		a := acts[i]
		t := a.Time.Local()
		mark, role := g.Check, tui.OK
		switch a.Status {
		case "failed", "timeout":
			mark, role = g.Cross, tui.Critical
		case "refused":
			mark, role = g.Cross, tui.Warning
		case "cancelled":
			mark, role = "-", tui.Meta
		}
		text := strings.Join([]string{a.Kind, a.What, a.Status, a.Detail}, " ")
		if !q.empty() && !q.match(fold(text)) {
			continue
		}
		if d := t.Format("Mon 02 Jan 2006"); d != day {
			day = d
			if shown > 0 {
				p.body = append(p.body, nil)
			}
			p.body = append(p.body, txt(" ", tui.Strong, d))
		}
		detail := a.Detail
		if a.Status != "ok" {
			detail = strings.TrimSuffix(a.Status+": "+detail, ": ")
		}
		// A log line is cut at the screen's edge, never wrapped.
		detail = trimTo(safe(detail), max(20, s.width-80), g.Ellipsis)
		p.body = append(p.body, txt(" ", tui.Meta, gutter+" "+t.Format("15:04:05")+"  ", role, mark+" ", tui.Keyword, fmt.Sprintf("%-11s", a.Kind),
			tui.Plain, fmt.Sprintf("%-40s", trimTo(safe(a.What), 40, g.Ellipsis)), tui.Meta, fmt.Sprintf("  %7s  ", elapsed(a.Took())), role, safe(detail)))
		shown++
	}
	switch {
	case len(acts) == 0:
		p.empty = "nothing logged yet: scans, investigations, commands and AI questions show here as they run"
	case shown == 0:
		p.empty = "no action matches '" + safe(q.raw) + "': Esc clears the filter"
	}
	return p
}

// trimTo cuts s to n columns with an ellipsis.
func trimTo(s string, n int, ell string) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-len([]rune(ell))]) + ell
}

// clearActionLog asks first: a second c within clearConfirmFor clears.
func (s *state) clearActionLog(now time.Time) {
	b, ok := s.history()
	if !ok {
		return
	}
	if s.clearAsked.IsZero() || now.Sub(s.clearAsked) > clearConfirmFor {
		s.clearAsked = now
		acts, _, _ := b.Actions()
		s.warn(fmt.Sprintf("press c again to clear all %d logged %s; this cannot be undone", len(acts), plural(len(acts), "action", "actions")))
		return
	}
	s.clearAsked = time.Time{}
	if err := b.ClearActions(); err != nil {
		s.fail("the action log was not cleared: " + safe(err.Error()))
		return
	}
	s.rebuildTop()
	s.say("action log cleared")
}
