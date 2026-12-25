package console

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Selection: the user marks resources in any resource list (Space, a
// Shift+click range, :select), then acts on them together: a summary,
// how they compare with the rest, how they relate to one other resource,
// or investigations of a few. The analysis itself belongs to the
// selection engine (internal/sre/correlate), which the console reaches
// through SelectionEngine only; the console marks, shows and runs it in
// the background. Each page shows the k8g command that repeats it.

// SelectionEngine is the seam to the selection engine. A Source that
// implements it enables the selection actions; without it the console
// still marks, and says the actions need it.
type SelectionEngine interface {
	// Select returns the resources of snap that q names, at most
	// q.Limit, with how many matched in all.
	Select(ctx context.Context, snap *Snapshot, q SelectQuery) (members []domain.ResourceRef, total int, err error)
	// Summary, Compare and Correlate analyze the selection sel of snap;
	// Correlate relates it to with.
	Summary(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef) (SelectionReport, error)
	Compare(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef) (SelectionReport, error)
	Correlate(ctx context.Context, snap *Snapshot, sel []domain.ResourceRef, with domain.ResourceRef) (SelectionReport, error)
	// SelectCLI is the k8g command that repeats action ("select", "summary",
	// "compare" or "correlate") on the same selection: by q when the
	// selection came from one query, else by its members.
	SelectCLI(action string, q *SelectQuery, sel []domain.ResourceRef, with *domain.ResourceRef) string
	// AISubject is the AI question subject about the selection
	// correlated with with (selection/correlation); ok is false when
	// there is none, such as for a summary, and a then says so.
	AISubject(snap *Snapshot, sel []domain.ResourceRef, with *domain.ResourceRef) (s ask.Subject, r domain.Report, ok bool)
	// Suggest lists what the selection is worth correlating with, and
	// why, for the "Correlate with" picker.
	Suggest(snap *Snapshot, sel []domain.ResourceRef) []Suggestion
}

// Suggestion is a resource worth correlating a selection with.
type Suggestion struct {
	Ref domain.ResourceRef
	Why string
}

// SelectQuery is a :select query, the fields of correlate.Query.
type SelectQuery struct {
	Namespace string
	Kinds     []string
	Labels    string
	Owner     string
	Node      string
	Name      string
	Status    string
	Limit     int
}

// SelectionReport is a result as the console shows it: titled sections
// of text lines. Every string is sanitized before display.
type SelectionReport struct {
	Title    string
	Sections []ReportSection
	Notes    []string
}

// ReportSection is one part of a SelectionReport.
type ReportSection struct {
	Title, Note string
	Lines       []string
}

// maxMarks bounds the selection.
const maxMarks = 5000

// selection is the marked resources, in the order they were marked.
type selection struct {
	refs  map[string]domain.ResourceRef
	order []string
	// query is the :select query that made the selection, for the CLI
	// line; a mark by hand clears it.
	query *SelectQuery
}

func (sl *selection) len() int { return len(sl.order) }

func (sl *selection) has(r domain.ResourceRef) bool {
	_, ok := sl.refs[resKey(r)]
	return ok
}

// members are the marked resources in marking order.
func (sl *selection) members() []domain.ResourceRef {
	out := make([]domain.ResourceRef, 0, len(sl.order))
	for _, k := range sl.order {
		out = append(out, sl.refs[k])
	}
	return out
}

// add marks r; it reports false when the cap is reached.
func (sl *selection) add(r domain.ResourceRef) bool {
	k := resKey(r)
	if _, ok := sl.refs[k]; ok {
		return true
	}
	if len(sl.order) >= maxMarks {
		return false
	}
	if sl.refs == nil {
		sl.refs = map[string]domain.ResourceRef{}
	}
	sl.refs[k] = r
	sl.order = append(sl.order, k)
	return true
}

func (sl *selection) remove(r domain.ResourceRef) {
	k := resKey(r)
	if _, ok := sl.refs[k]; !ok {
		return
	}
	delete(sl.refs, k)
	for i, o := range sl.order {
		if o == k {
			sl.order = append(sl.order[:i], sl.order[i+1:]...)
			break
		}
	}
}

func (sl *selection) clear() { *sl = selection{} }

// marked changes the selection and invalidates what shows it.
func (s *state) marked() {
	s.markSeq++
	s.cache = nil
}

// toggleMark marks or unmarks the resource of the selected row.
func (s *state) toggleMark() bool {
	p := s.current()
	i := s.cursorPos()
	if i >= len(p.items) || p.items[i].res == nil {
		return false
	}
	r := *p.items[i].res
	if s.sel.has(r) {
		s.sel.remove(r)
	} else if !s.sel.add(r) {
		s.warn(fmt.Sprintf("the selection holds at most %d resources; :select none clears it", maxMarks))
		return true
	}
	s.sel.query = nil
	s.marked()
	return true
}

// markRange marks every resource row from the cursor to row i.
func (s *state) markRange(i int) {
	p := s.current()
	a, b := min(s.cursorPos(), i), max(s.cursorPos(), i)
	full := false
	for k := a; k <= b && k < len(p.items); k++ {
		if r := p.items[k].res; r != nil && !s.sel.add(*r) {
			full = true
			break
		}
	}
	s.sel.query = nil
	s.marked()
	s.setCursor(i)
	if full {
		s.warn(fmt.Sprintf("the selection holds at most %d resources; the rest of the range was not marked", maxMarks))
		return
	}
	s.say(fmt.Sprintf("%d selected", s.sel.len()))
}

// selectCommand runs :select <query>, :select all and :select none.
func (s *state) selectCommand(arg string) *job {
	words := strings.Fields(arg)
	switch {
	case len(words) == 0:
		s.fail("usage: :select <words> [kind:pod] [ns:shop] [label:app=web] [owner:deploy/web] [node:ip-1] [status:failing,pending], :select all or :select none")
		return nil
	case len(words) == 1 && strings.EqualFold(words[0], "none"):
		n := s.sel.len()
		s.sel.clear()
		s.marked()
		s.say(fmt.Sprintf("selection cleared (%d unmarked)", n))
		return nil
	case len(words) == 1 && strings.EqualFold(words[0], "all"):
		p := s.current()
		n, full := 0, false
		for _, it := range p.items {
			if it.res == nil {
				continue
			}
			if !s.sel.add(*it.res) {
				full = true
				break
			}
			n++
		}
		s.sel.query = nil
		s.marked()
		switch {
		case n == 0:
			s.say("nothing to mark here: mark rows of Findings, Incidents, Map or the resource search (/)")
		case full:
			s.warn(fmt.Sprintf("the selection holds at most %d resources; %d selected", maxMarks, s.sel.len()))
		default:
			s.say(fmt.Sprintf("%d selected", s.sel.len()))
		}
		return nil
	}
	if s.snap == nil {
		s.fail("no snapshot yet; select once the collection finishes")
		return nil
	}
	q, err := parseSelect(words)
	if err != "" {
		s.fail(err)
		return nil
	}
	return &job{kind: "select", query: &q}
}

// parseSelect reads the words of :select: key:value filters, and plain
// words that search names as / does.
func parseSelect(words []string) (SelectQuery, string) {
	q := SelectQuery{Limit: maxMarks}
	var name []string
	for _, w := range words {
		if len(w) > maxCLIArgLen {
			return q, "a :select word is at most 128 characters"
		}
		k, v, ok := strings.Cut(w, ":")
		if !ok || v == "" && !knownFilter(k) {
			name = append(name, w)
			continue
		}
		if strings.EqualFold(k, "kind") {
			for _, kv := range strings.Split(v, ",") {
				if !cliArgOK(kv) {
					return q, "refused " + quoteArg(w) + ": kind:pod or kind:pod,deploy"
				}
				q.Kinds = append(q.Kinds, kv)
			}
			continue
		}
		if !cliArgOK(v) && !(strings.EqualFold(k, "owner") && ownerOK(v)) {
			return q, "refused " + quoteArg(w) + ": letters, digits and . _ : @ + = - only"
		}
		switch strings.ToLower(k) {
		case "ns", "namespace":
			q.Namespace = strings.ToLower(v)
		case "label", "labels":
			for _, part := range strings.Split(v, ",") {
				if k, _, _ := strings.Cut(part, "="); k == "" {
					return q, "refused " + quoteArg(w) + ": label:app=web or label:app"
				}
			}
			if q.Labels != "" {
				q.Labels += ","
			}
			q.Labels += v
		case "owner":
			q.Owner = v
		case "node":
			q.Node = v
		case "status":
			q.Status = strings.ToLower(v)
			switch q.Status {
			case "any", "problem", "ok", "critical", "warning", "info":
			default:
				if _, err := correlate.ParseStatus(q.Status); err != nil {
					return q, "status: is " + strings.Join(correlate.Statuses, ", ") + " (comma: any of), or any"
				}
			}
		case "name":
			name = append(name, v)
		default:
			return q, "unknown :select filter " + quoteArg(k) + ": kind:, ns:, label:, owner:, node:, status: or name:"
		}
	}
	q.Name = strings.Join(name, " ")
	return q, ""
}

// knownFilter reports whether k names a :select filter, so "kind:"
// with no value is refused rather than searched as a word.
func knownFilter(k string) bool {
	switch strings.ToLower(k) {
	case "kind", "ns", "namespace", "label", "labels", "owner", "node", "status", "name":
		return true
	}
	return false
}

// ownerOK checks an owner:kind/name value: one '/', the rest as other
// arguments.
func ownerOK(v string) bool {
	kind, name, ok := strings.Cut(v, "/")
	return ok && cliArgOK(kind) && cliArgOK(name)
}

// engine returns the source's selection engine, when it has one.
func (s *state) engine() (SelectionEngine, bool) {
	e, ok := s.src.(SelectionEngine)
	return e, ok
}

// localSelect is :select without an engine: the same words over the
// resource index (name, kind, namespace, status). total counts every
// match, past the limit.
func (s *state) localSelect(q SelectQuery) ([]domain.ResourceRef, int) {
	ix := s.resources()
	var out []domain.ResourceRef
	total := 0
	for _, i := range ix.find(parseQuery(q.Name)) {
		r := ix.all[i]
		if q.Namespace != "" && !strings.EqualFold(r.ref.Namespace, q.Namespace) {
			continue
		}
		if len(q.Kinds) > 0 && !kindIn(r.ref.Kind, q.Kinds) {
			continue
		}
		if !localStatus(r.worst, q.Status) || !labelsMatch(r.labels, q.Labels) {
			continue
		}
		total++
		if q.Limit <= 0 || len(out) < q.Limit {
			out = append(out, r.ref)
		}
	}
	return out, total
}

// localStatuses are the status: values the console evaluates without the
// selection engine, from the findings alone; the others (pending,
// not-ready, restarting) need the engine.
var localStatuses = map[string]bool{"": true, "any": true, "failing": true, "problem": true, "with-findings": true, "healthy": true, "ok": true, "critical": true, "warning": true, "info": true}

// localRefusal says why the console cannot evaluate q without the
// selection engine ("" when it can).
func localRefusal(q SelectQuery) string {
	if q.Owner != "" || q.Node != "" {
		return "owner: and node: need the selection engine, which this console lacks"
	}
	for _, st := range strings.Split(q.Status, ",") {
		if !localStatuses[st] {
			return "status:" + st + " needs the selection engine, which this console lacks; without it status: is failing, with-findings, healthy, critical, warning or info"
		}
	}
	return ""
}

// localStatus reports whether a resource whose worst finding is worst
// has one of the comma-separated statuses (any of them).
func localStatus(worst, statuses string) bool {
	for _, st := range strings.Split(statuses, ",") {
		switch st {
		case "", "any":
			return true
		case "failing", "problem", "with-findings":
			if worst != "" {
				return true
			}
		case "healthy", "ok":
			if worst == "" {
				return true
			}
		default:
			if worst == st {
				return true
			}
		}
	}
	return false
}

// labelsMatch reports whether labels has every comma-separated
// requirement of selector: key=value exactly, or a bare key present.
func labelsMatch(labels map[string]string, selector string) bool {
	if selector == "" {
		return true
	}
	for _, part := range strings.Split(selector, ",") {
		k, v, eq := strings.Cut(part, "=")
		got, ok := labels[k]
		if !ok || eq && got != v {
			return false
		}
	}
	return true
}

// kindAliases are the short kind names :select accepts.
var kindAliases = map[string]string{"po": "pod", "deploy": "deployment", "sts": "statefulset", "ds": "daemonset", "rs": "replicaset", "svc": "service", "pvc": "persistentvolumeclaim", "pv": "persistentvolume", "no": "node", "cj": "cronjob"}

func kindIn(kind string, kinds []string) bool {
	k := strings.ToLower(kind)
	for _, want := range kinds {
		w := strings.ToLower(want)
		if a, ok := kindAliases[w]; ok {
			w = a
		}
		if k == w || k == strings.TrimSuffix(w, "s") {
			return true
		}
	}
	return false
}

// selectJob runs a :select query in the background.
func (m *model) selectJob(q *SelectQuery, now time.Time) []cmd {
	s := m.s
	e, ok := s.engine()
	if !ok {
		if why := localRefusal(*q); why != "" {
			s.fail(why)
			return nil
		}
		refs, total := s.localSelect(*q)
		s.applySelect(*q, refs, total)
		return nil
	}
	ctx, cancel := context.WithCancel(m.ctx)
	id := s.begin("select", "", "selecting", now)
	s.running[len(s.running)-1].cancel = cancel
	snap, query := s.snap, *q
	return []cmd{func() any {
		defer cancel()
		started := time.Now()
		var refs []domain.ResourceRef
		total := 0
		err := guard(func() (err error) {
			refs, total, err = e.Select(ctx, snap, query)
			return err
		})
		return held(ctx, started, minBusy, selMsg{id: id, action: "select", query: &query, refs: refs, total: total, err: err, snap: snap})
	}}
}

// applySelect marks the resources a query returned.
func (s *state) applySelect(q SelectQuery, refs []domain.ResourceRef, total int) {
	before := s.sel.len()
	full := false
	for _, r := range refs {
		if !s.sel.add(r) {
			full = true
			break
		}
	}
	// The query stands for the selection only when it made all of it.
	if before == 0 && !full {
		s.sel.query = &q
	} else {
		s.sel.query = nil
	}
	s.marked()
	added := s.sel.len() - before
	switch {
	case len(refs) == 0:
		s.say("nothing matches that selection")
	case full:
		s.warn(fmt.Sprintf("the selection holds at most %d resources: %d marked", maxMarks, s.sel.len()))
	case total > len(refs):
		s.warn(fmt.Sprintf("%d of %d matches marked (the limit); %d selected", added, total, s.sel.len()))
	default:
		s.say(fmt.Sprintf("%d marked, %d selected; :selection acts on them", added, s.sel.len()))
	}
}

// keepSelection keeps the marks a new snapshot still holds and says how
// many went.
func (s *state) keepSelection() {
	if s.sel.len() == 0 {
		return
	}
	have := map[string]domain.ResourceRef{}
	for _, r := range s.resources().all {
		have[resKey(r.ref)] = r.ref
	}
	gone := 0
	for _, r := range s.sel.members() {
		if nr, ok := have[resKey(r)]; ok {
			s.sel.refs[resKey(r)] = nr
			continue
		}
		s.sel.remove(r)
		gone++
	}
	s.marked()
	if gone > 0 {
		s.warn(fmt.Sprintf("%d marked %s not in the new snapshot and %s unmarked; %d selected", gone, plural(gone, "resource is", "resources are"), plural(gone, "was", "were"), s.sel.len()))
	}
}

// selMsg is a finished selection action.
type selMsg struct {
	id     int
	action string
	query  *SelectQuery
	refs   []domain.ResourceRef
	total  int
	with   *domain.ResourceRef
	report SelectionReport
	err    error
	snap   *Snapshot
}

// selectionPage shows the selection and what can be done with it.
func (s *state) selectionPage() page {
	return page{title: "Selection", live: func(st *state, filter string) page { return st.selectionResults(filter) }}
}

func (s *state) selectionResults(filter string) page {
	members := s.sel.members()
	q := parseQuery(filter)
	p := page{title: "Selection", about: fmt.Sprintf("%d resources", len(members)), match: q}
	head := []line{answer("SELECTION", fmt.Sprintf("%d %s marked", len(members), plural(len(members), "resource", "resources")))}
	if e, ok := s.engine(); ok {
		if len(members) > 0 {
			head = append(head, cliLine(e.SelectCLI("select", s.sel.query, members, nil)))
		}
	} else {
		head = append(head, note("the summary, compare and correlate actions need the selection engine; this console marks only"))
	}
	head = append(head, s.keys([2]string{"Space", "unmark"}, [2]string{"click", "a button below"}, [2]string{":select none", "clear"}), nil)
	if len(members) == 0 {
		p.empty = "nothing is marked: Space marks the selected row of a resource list, :select marks by query"
	}
	ix := s.resources()
	byKey := map[string]resource{}
	for _, r := range ix.all {
		byKey[resKey(r.ref)] = r
	}
	g := s.caps.G()
	shown := 0
	for _, m := range members {
		r, ok := byKey[resKey(m)]
		if !ok {
			r = resource{ref: m}
		}
		if !q.empty() && !q.match(fold(ref(m))) {
			continue
		}
		shown++
		status := txt(tui.OK, g.Empty+" no finding")
		if r.worst != "" {
			status = txt(tui.SeverityRole(r.worst), g.Dot+" "+r.worst)
		}
		m := m
		p.items = append(p.items, item{l: append(txt(" ", refSegs(m, 48), "  "), status...), res: &m, act: func(st *state) *job { return st.openResource(r) }})
	}
	if !q.empty() {
		head = append(head[:len(head)-1], countLine(shown, len(members), "marked resource", "marked resources", q), nil)
	}
	p.head = head
	if len(members) > 0 {
		p.buttons = []button{
			{"y", "Summary", func(st *state) *job { return &job{kind: "sel", target: "summary"} }},
			{"d", "Compare with the rest", func(st *state) *job { return &job{kind: "sel", target: "compare"} }},
			{"w", "Correlate with...", func(st *state) *job { st.pickCorrelate(); return nil }},
		}
		if len(members) <= maxInvestigations {
			p.buttons = append(p.buttons, button{"v", "Investigate each", func(st *state) *job { return &job{kind: "investigate-each"} }})
		}
	}
	return p
}

// cliLine shows the k8g command that repeats a page.
func cliLine(cmd string) line {
	if cmd == "" {
		return nil
	}
	return txt(" ", tui.Meta, "CLI  ", tui.Keyword, safeLong(cmd))
}

// pickCorrelate opens the resource search to pick the resource the
// selection is correlated with.
func (s *state) pickCorrelate() {
	if s.sel.len() == 0 {
		s.fail("nothing is marked: mark resources first (Space, :select)")
		return
	}
	p := s.findPage()
	p.title = "Correlate with"
	// What the engine suggests is computed once, when the picker opens.
	var sugg []Suggestion
	if e, ok := s.engine(); ok && s.snap != nil {
		sugg = e.Suggest(s.snap, s.sel.members())
	}
	p.live = func(st *state, filter string) page {
		r := st.findResults(filter)
		r.title, r.about = "Correlate with", "pick a resource"
		r.head[0] = answer("CORRELATE", tui.Meta, fmt.Sprintf("pick the resource to relate the %d marked to; Enter picks it", st.sel.len()))
		if len(r.head) > 2 {
			r.head[2] = st.keys([2]string{"Enter", "correlate with it"}, [2]string{"/", "type to search"}, [2]string{"Esc", "back"})
		}
		for i := range r.items {
			if res := r.items[i].res; res != nil {
				with := *res
				r.items[i].act = func(st *state) *job { return &job{kind: "sel", target: "correlate", with: &with} }
			}
		}
		if filter == "" && len(sugg) > 0 {
			// The suggestions come first, as rows that pick at once, so
			// the cursor starts on the best one.
			r.head[0] = answer("CORRELATE", tui.Meta, fmt.Sprintf("pick the resource to relate the %d marked to; the first %d rows are what they share or depend on", st.sel.len(), len(sugg)))
			top := make([]item, 0, len(sugg)+len(r.items))
			for _, sg := range sugg {
				with := sg.Ref
				top = append(top, item{l: append(txt(" ", refSegs(with, 48), "  "), txt(tui.Keyword, "suggested: ", tui.Meta, safe(sg.Why))...), res: &with,
					act: func(st *state) *job { return &job{kind: "sel", target: "correlate", with: &with} }})
			}
			r.items = append(top, r.items...)
		}
		return r
	}
	s.push(p)
}

// correlateCommand runs :correlate [namespace/]kind/name.
func (s *state) correlateCommand(arg string) *job {
	if s.sel.len() == 0 {
		s.fail("nothing is marked: mark resources first (Space, :select), then :correlate <target>")
		return nil
	}
	if arg == "" {
		s.pickCorrelate()
		return nil
	}
	var found []domain.ResourceRef
	if !strings.Contains(arg, "/") {
		// A bare name: the resource of any kind with that name.
		for _, r := range s.resources().all {
			if strings.EqualFold(r.ref.Name, arg) {
				found = append(found, r.ref)
			}
		}
	} else {
		ns, kind, name, err := domain.ParseTarget(arg)
		if err != nil {
			s.fail("invalid target: " + safe(err.Error()))
			return nil
		}
		for _, r := range s.resources().all {
			if sameResource(r.ref, ns, kind, name) || ns == "" && strings.EqualFold(r.ref.Name, name) && kindIn(r.ref.Kind, []string{kind}) {
				found = append(found, r.ref)
			}
		}
	}
	switch len(found) {
	case 0:
		s.fail("not in this snapshot: " + safe(arg))
		return nil
	case 1:
		return &job{kind: "sel", target: "correlate", with: &found[0]}
	}
	s.fail("ambiguous target; name it as namespace/kind/name")
	return nil
}

// selJob runs a selection action in the background.
func (m *model) selJob(j *job, now time.Time) []cmd {
	s := m.s
	e, ok := s.engine()
	if !ok {
		s.say("the selection actions need the selection engine, which this console lacks; :select none clears the marks")
		return nil
	}
	if s.snap == nil || s.sel.len() == 0 {
		s.fail("nothing is marked")
		return nil
	}
	for _, a := range s.running {
		if a.kind == "sel" {
			s.warn(runningLabel(a, now) + " is still running; x cancels it")
			return nil
		}
	}
	ctx, cancel := context.WithCancel(m.ctx)
	label := j.target + " of " + fmt.Sprint(s.sel.len()) + " resources"
	id := s.begin("sel", j.target, label, now)
	s.running[len(s.running)-1].cancel = cancel
	snap, sel, action, with := s.snap, s.sel.members(), j.target, j.with
	return []cmd{func() any {
		defer cancel()
		started := time.Now()
		var rep SelectionReport
		err := guard(func() (err error) {
			switch action {
			case "summary":
				rep, err = e.Summary(ctx, snap, sel)
			case "compare":
				rep, err = e.Compare(ctx, snap, sel)
			default:
				rep, err = e.Correlate(ctx, snap, sel, *with)
			}
			if err == nil && ctx.Err() != nil {
				err = ctx.Err()
			}
			return err
		})
		return held(ctx, started, minBusy, selMsg{id: id, action: action, refs: sel, with: with, report: rep, err: err, snap: snap})
	}}
}

// selDone handles a finished selection action.
func (s *state) selDone(msg selMsg, now time.Time) {
	a, _ := s.finish(msg.id)
	took := elapsed(now.Sub(a.started))
	switch {
	case errors.Is(msg.err, context.Canceled):
		s.say(msg.action + " cancelled")
		return
	case msg.err != nil:
		s.fail(msg.action + " failed after " + took + ": " + safe(msg.err.Error()))
		return
	case msg.snap != s.snap:
		s.warn("the " + msg.action + " finished on an older snapshot and was dropped; run it again")
		return
	}
	if msg.action == "select" {
		s.applySelect(*msg.query, msg.refs, msg.total)
		return
	}
	s.push(s.reportPage(msg))
	s.announce(s.caps.G().Check+" "+msg.action+" in "+took, tui.OK, now)
}

// reportPage shows a selection action's result in the console's shapes.
func (s *state) reportPage(msg selMsg) page {
	r := msg.report
	kind := strings.ToUpper(msg.action)
	about := fmt.Sprintf("%d marked %s", len(msg.refs), plural(len(msg.refs), "resource", "resources"))
	if msg.with != nil {
		about += " with " + refLabel(*msg.with)
	}
	title := capital(safe(r.Title))
	if title == "" {
		title = capital(msg.action)
	}
	head := []line{answer(kind, about)}
	if e, ok := s.engine(); ok {
		var q *SelectQuery
		if s.sel.query != nil {
			q = s.sel.query
		}
		head = append(head, cliLine(e.SelectCLI(msg.action, q, msg.refs, msg.with)))
	}
	head = append(head, nil)
	var body []line
	for i, sec := range r.Sections {
		if i > 0 {
			body = append(body, nil)
		}
		body = append(body, s.section(strings.ToUpper(safe(sec.Title)), safe(sec.Note)))
		for _, l := range sec.Lines {
			body = append(body, txt("   ", safeLong(l)))
		}
	}
	for _, n := range r.Notes {
		body = append(body, nil, note(safe(n)))
	}
	if len(body) == 0 {
		body = []line{txt(tui.Meta, "   the engine returned nothing to show")}
	}
	p := page{title: title, about: about, head: head, body: body}
	with := msg.with
	refs := msg.refs
	p.buttons = []button{{"a", "Ask AI", func(st *state) *job { return st.selectionAsk(refs, with) }}}
	return p
}

// selectionAsk is a on a selection page: the AI questions about the
// selection, through the existing ask path, once the engine offers a
// subject for it.
func (s *state) selectionAsk(refs []domain.ResourceRef, with *domain.ResourceRef) *job {
	e, ok := s.engine()
	if !ok || s.snap == nil {
		s.say("the selection actions need the selection engine")
		return nil
	}
	subj, rep, ok := e.AISubject(s.snap, refs, with)
	if !ok {
		s.say("the AI question about a selection is about its correlation: correlate it with a resource first ([w] on :selection), or ask about one marked resource from its row")
		return nil
	}
	top := len(s.stack) - 1
	if top >= 0 {
		s.stack[top].p.ai = &aiItem{subj: subj, rep: rep}
		s.stack[top].built = nil
	}
	return s.aiChooser()
}

// selectionTargets are the marked resources as investigate targets, in
// order.
func (s *state) selectionTargets() []string {
	var out []string
	for _, r := range s.sel.members() {
		out = append(out, target(r))
	}
	sort.Strings(out)
	return out
}
