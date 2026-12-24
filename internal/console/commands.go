package console

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// maxCommand bounds a typed command, in runes.
const maxCommand = 200

// commandNames are the accepted commands, for completion hints.
var commandNames = []string{"overview", "findings", "incidents", "map", "coverage", "help", "investigate", "inv", "explain", "ns", "find", "sort", "open", "scan", "ask", "cancel", "quit"}

// suggest returns the commands that start with the typed word.
func suggest(input string) []string {
	word, _, _ := strings.Cut(strings.TrimSpace(input), " ")
	if word == "" || strings.Contains(input, " ") {
		return nil
	}
	var out []string
	for _, c := range commandNames {
		if strings.HasPrefix(c, strings.ToLower(word)) {
			out = append(out, c)
		}
	}
	return out
}

// cleanInput keeps printable runes only, bounded to maxCommand.
func cleanInput(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if !unicode.IsPrint(r) || n == maxCommand {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// run executes one typed command. Only the fixed commands exist; nothing
// is passed to a shell. It returns a job for work outside the state.
func (s *state) run(input string) *job {
	input = strings.TrimSpace(cleanInput(input))
	input = strings.TrimPrefix(input, ":")
	word, arg, _ := strings.Cut(input, " ")
	word, arg = strings.ToLower(word), strings.TrimSpace(arg)
	if n, err := strconv.Atoi(word); err == nil && arg == "" {
		return s.openNumber(n)
	}
	for t, name := range tabs {
		if arg == "" && (word == strings.ToLower(name) || (len(word) == 1 && word == tabKey(t))) {
			s.setTab(t)
			return nil
		}
	}
	switch word {
	case "":
		return nil
	case "q", "quit", "exit":
		return &job{kind: "quit"}
	case "r", "scan", "rescan", "refresh":
		return &job{kind: "scan"}
	case "inv", "investigate":
		if arg == "" {
			if t := s.selectedTarget(); t != "" {
				arg = t
			} else {
				s.fail("usage: :investigate [namespace/]kind/name, or select a row first")
				return nil
			}
		}
		ns, kind, name, err := domain.ParseTarget(arg)
		if err != nil {
			s.fail("invalid target: " + safe(err.Error()))
			return nil
		}
		return &job{kind: "investigate", target: s.canonicalTarget(ns, kind, name)}
	case "map": // without a target, the tab loop above handled it
		key, err := s.resolve(arg)
		if err != "" {
			s.fail(err)
			return nil
		}
		s.openMap(key)
		return nil
	case "explain":
		// Rule names are lower case.
		arg = strings.ToLower(arg)
		e, ok := knowledge.Lookup(arg)
		if !ok {
			s.fail("unknown rule " + safe(arg) + " (see the Findings screen for rule names)")
			return nil
		}
		s.push(s.explain(e))
		return nil
	case "ns", "namespace":
		if arg == "" {
			s.say("scope: " + safe(s.src.Scope()))
			return nil
		}
		if a, ok := s.scanning(); ok {
			// The new scope would show over data taken with the old one.
			s.warn(runningLabel(a, time.Now()) + " is still running; change the scope when it finishes (the header says when)")
			return nil
		}
		// Namespaces are DNS labels, lower case only; so is "all".
		if err := s.src.SetScope(strings.ToLower(arg)); err != nil {
			s.fail(safe(err.Error()))
			return nil
		}
		s.filter = ""
		return &job{kind: "scan"}
	case "find", "filter":
		s.filter = arg
		for t := range s.cursor {
			s.cursor[t] = 0
		}
		// Show the filtered list: Incidents when on it, Findings otherwise,
		// closing any detail page over it.
		if s.tab == tabIncidents {
			s.setTab(tabIncidents)
		} else {
			s.setTab(tabFindings)
		}
		return nil
	case "sort":
		s.sortCommand(arg)
		return nil
	case "ask", "ai":
		return s.aiChooser()
	case "cancel":
		if n := s.cancelAsks(); n == 0 {
			s.say("no AI question is running")
		}
		return nil
	case "open":
		n, err := strconv.Atoi(arg)
		if err != nil {
			s.fail("usage: :open <number>")
			return nil
		}
		return s.openNumber(n)
	}
	s.fail("unknown command " + safe(word) + "; type :help")
	return nil
}

// openNumber opens the nth (1-based) item, or the button with that key
// on a page without items.
func (s *state) openNumber(n int) *job {
	p := s.current()
	if len(p.items) == 0 {
		for _, b := range p.buttons {
			if b.key == strconv.Itoa(n) {
				return b.act(s)
			}
		}
		s.fail(fmt.Sprintf("no option %d here", n))
		return nil
	}
	idx := s.selectableIndex(p, n)
	if idx < 0 {
		s.fail(fmt.Sprintf("no row %d here", n))
		return nil
	}
	s.setCursor(idx)
	return p.items[idx].act(s)
}

// selectableIndex maps a 1-based row number to the index of the nth
// selectable item.
func (s *state) selectableIndex(p page, n int) int {
	for i, it := range p.items {
		if it.act == nil {
			continue
		}
		n--
		if n == 0 {
			return i
		}
	}
	return -1
}

// number is the 1-based row number of item i, or 0 if it is not
// selectable.
func number(p page, i int) int {
	if i >= len(p.items) || p.items[i].act == nil {
		return 0
	}
	n := 0
	for j := 0; j <= i; j++ {
		if p.items[j].act != nil {
			n++
		}
	}
	return n
}

// cursorPos is the selected item index of the current page.
func (s *state) cursorPos() int {
	if n := len(s.stack); n > 0 {
		return s.stack[n-1].cur
	}
	return s.cursor[s.tab]
}

func (s *state) setCursor(i int) {
	if n := len(s.stack); n > 0 {
		s.stack[n-1].cur = i
		return
	}
	s.cursor[s.tab] = i
}

// page scrolls by whole pages of space rows: the next page starts right
// after the last row shown, and the cursor keeps its place on screen, on
// the nearest row that can be opened. Lists with nothing to open, and
// text, simply scroll.
func (s *state) page(delta, space int) {
	space = max(1, space)
	p := s.current()
	off := s.offset()
	if len(p.items) == 0 {
		*off = max(0, *off+delta*space)
		return
	}
	last := max(0, len(p.items)-space)
	rel := s.cursorPos() - *off
	*off = max(0, min(*off+delta*space, last))
	s.landCursor(*off+max(0, min(rel, space-1)), space)
}

// jump goes to the first (end false) or last page.
func (s *state) jump(end bool, space int) {
	p := s.current()
	off := s.offset()
	if !end {
		*off = 0
	} else if len(p.items) == 0 {
		*off = 1 << 30
	} else {
		*off = max(0, len(p.items)-max(1, space))
	}
	if len(p.items) == 0 {
		return
	}
	target := 0
	if end {
		target = len(p.items) - 1
	}
	s.landCursor(target, space)
}

// landCursor puts the cursor on row i, or the nearest row that can be
// opened on the same page; on a page with none it stays on i, which the
// list then shows without opening anything.
func (s *state) landCursor(i, space int) {
	p := s.current()
	if space <= 0 {
		// Nothing drawn yet: the whole list counts as visible.
		space = len(p.items)
	}
	i = max(0, min(i, len(p.items)-1))
	off := *s.offset()
	if p.items[i].act == nil {
		for d := 1; d < len(p.items); d++ {
			if j := i + d; j < len(p.items) && j < off+space && p.items[j].act != nil {
				i = j
				break
			}
			if j := i - d; j >= 0 && j >= off && p.items[j].act != nil {
				i = j
				break
			}
			if i+d >= off+space && i-d < off {
				break
			}
		}
	}
	s.setCursor(i)
}

// move moves the cursor by delta selectable items, clamped.
func (s *state) move(delta int) {
	p := s.current()
	if len(p.items) == 0 {
		off := s.offset()
		*off = max(0, *off+delta)
		return
	}
	i := s.cursorPos()
	step := 1
	if delta < 0 {
		step, delta = -1, -delta
	}
	for ; delta > 0; delta-- {
		j := i + step
		for j >= 0 && j < len(p.items) && p.items[j].act == nil {
			j += step
		}
		if j < 0 || j >= len(p.items) {
			break
		}
		i = j
	}
	s.setCursor(i)
}

// open runs the selected item's action.
func (s *state) open() *job {
	p := s.current()
	i := s.cursorPos()
	if i < len(p.items) && p.items[i].act != nil {
		return p.items[i].act(s)
	}
	return nil
}

// selectedTarget is the resource of the selected row on the findings or
// incidents screens, for a bare ":investigate".
func (s *state) selectedTarget() string {
	if s.snap == nil || len(s.stack) > 0 {
		return ""
	}
	switch s.tab {
	case tabFindings:
		if fs := s.sortedFindings(); s.cursor[tabFindings] < len(fs) {
			return target(fs[s.cursor[tabFindings]].Resource)
		}
	case tabIncidents, tabOverview:
		if is := s.sortedIncidents(); s.cursor[s.tab] < len(is) {
			return target(is[s.cursor[s.tab]].Resource)
		}
	}
	return ""
}

// resolve finds the observed resource a target names.
func (s *state) resolve(t string) (string, string) {
	if s.snap == nil {
		return "", "no snapshot yet"
	}
	ns, kind, name, err := domain.ParseTarget(t)
	if err != nil {
		return "", "invalid target: " + safe(err.Error())
	}
	found := ""
	for _, n := range s.snap.Report.Topology.Nodes {
		if sameResource(n.Resource, ns, kind, name) {
			if found != "" {
				return "", "ambiguous target; name it as namespace/kind/name"
			}
			found = n.ID
		}
	}
	if found == "" {
		return "", "not in this snapshot: " + safe(t)
	}
	return found, ""
}

func (s *state) explain(e knowledge.Entry) page {
	g := s.caps.G()
	body := []line{answer("EXPLAIN", tui.Rule, safe(e.Rule), tui.Meta, "  built-in knowledge pack, no model"), nil, s.section("MEANING", ""), txt("   ", e.Meaning), nil, s.section("LIKELY CAUSES", "")}
	for _, c := range e.Causes {
		body = append(body, txt("   ", tui.Meta, g.Pointer+" ", c))
	}
	body = append(body, nil, s.section("EVIDENCE", "what tells the causes apart"), txt("   ", e.Evidence), nil, s.section("CHECKS", "read-only"))
	for _, c := range e.Checks {
		body = append(body, txt("   ", tui.Meta, g.Pointer+" ", c))
	}
	return page{title: "Explain", about: safe(e.Rule), body: body}
}

// sameResource reports whether r is the resource a typed target names,
// whatever the case it was typed in: Kubernetes names and namespaces are
// lower case, so "Demo/POD/Web" and "demo/pod/web" name the same thing.
func sameResource(r domain.ResourceRef, ns, kind, name string) bool {
	return strings.EqualFold(r.Kind, kind) && strings.EqualFold(r.Name, name) && (ns == "" || strings.EqualFold(r.Namespace, ns))
}

// canonicalTarget spells a typed target as the snapshot does when it holds
// that resource, and otherwise with the namespace and name in lower case,
// as Kubernetes requires them.
func (s *state) canonicalTarget(ns, kind, name string) string {
	if s.snap != nil {
		for _, n := range s.snap.Report.Topology.Nodes {
			if n.Observed && sameResource(n.Resource, ns, kind, name) {
				ns, kind, name = n.Resource.Namespace, n.Resource.Kind, n.Resource.Name
				break
			}
		}
	}
	t := kind + "/" + strings.ToLower(name)
	if ns != "" {
		t = strings.ToLower(ns) + "/" + t
	}
	return t
}
