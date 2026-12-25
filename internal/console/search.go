package console

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Search is one rule everywhere: case does not matter, and a space, '-',
// '_', '.', '/' and ':' are the same separator, so "exemple pod",
// "exemple_pod" and "Exemple-Pod" all find "exemple-pod". A query of
// several words needs every word (AND). Text is folded once, when a list
// or the resource index is built; a keystroke only folds the query and
// scans the folded text.

// isSeparator reports whether r separates words for search.
func isSeparator(r rune) bool {
	switch r {
	case ' ', '-', '_', '.', '/', ':', '\t':
		return true
	}
	return false
}

// fold is s as search compares it: lower case, every separator a space.
// It maps rune for rune, so a match's rune offsets are the same in s.
func fold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isSeparator(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// maxQueryWords bounds the words of a query; more are ignored.
const maxQueryWords = 8

// query is a parsed search: its folded words.
type query struct {
	raw   string
	words []string
	// joined is the words joined by one space, for exact and prefix
	// ranking.
	joined string
}

// parseQuery splits q on spaces into words, every one of which must
// match (AND); inside a word the other separators fold to a space, so
// "exemple_pod" is the phrase "exemple pod" and finds "exemple-pod".
func parseQuery(q string) query {
	var words []string
	for _, w := range strings.Fields(q) {
		if f := strings.Join(strings.Fields(fold(w)), " "); f != "" {
			words = append(words, f)
		}
	}
	if len(words) > maxQueryWords {
		words = words[:maxQueryWords]
	}
	return query{raw: q, words: words, joined: strings.Join(words, " ")}
}

func (q query) empty() bool { return len(q.words) == 0 }

// match reports whether folded text holds every word of q.
func (q query) match(folded string) bool {
	for _, w := range q.words {
		if !strings.Contains(folded, w) {
			return false
		}
	}
	return true
}

// highlight marks the parts of l that q matched with the Match role.
// Only the rows on screen are highlighted, so it never runs over a whole
// list. Badges are left as they are.
func highlight(l line, q query) line {
	if q.empty() || len(l) == 0 {
		return l
	}
	plain := []rune(l.plain())
	folded := []rune(fold(string(plain)))
	if len(folded) != len(plain) {
		return l
	}
	mark := make([]bool, len(plain))
	any := false
	text := string(folded)
	for _, w := range q.words {
		from := 0
		for {
			i := strings.Index(text[from:], w)
			if i < 0 {
				break
			}
			start := len([]rune(text[:from+i]))
			n := len([]rune(w))
			for k := start; k < start+n && k < len(mark); k++ {
				mark[k] = true
				any = true
			}
			from += i + len(w)
		}
	}
	if !any {
		return l
	}
	var out line
	pos := 0
	for _, sg := range l {
		rs := []rune(sg.s)
		if sg.isBadge() {
			out = append(out, sg)
			pos += len(rs)
			continue
		}
		start := 0
		for k := 1; k <= len(rs); k++ {
			if k == len(rs) || mark[pos+k] != mark[pos+start] {
				role := sg.r
				if mark[pos+start] && strings.TrimSpace(string(rs[start:k])) != "" {
					role = tui.Match
				}
				out = append(out, seg{role, string(rs[start:k])})
				start = k
			}
		}
		pos += len(rs)
	}
	return out
}

// countLine is the summary of a filtered list: "12 of 1000 findings
// match 'exemple'", or the plain count without a filter.
func countLine(shown, total int, one, many string, q query, more ...string) line {
	if q.empty() {
		return summary(fmt.Sprintf("%d %s", total, plural(total, one, many)), more...)
	}
	return summary(fmt.Sprintf("%d of %d %s match '%s'", shown, total, plural(total, one, many), safe(q.raw)), more...)
}

// resource is one observed resource of the snapshot, for search.
type resource struct {
	ref domain.ResourceRef
	// id is its topology node ID ("" when the topology does not hold it).
	id string
	// name and text are folded: the name alone, and kind, namespace,
	// name and labels together.
	name, text string
	// findings are the indexes of its findings in the snapshot's report.
	findings []int
	worst    string
	// labels are its observed labels (the snapshot's own map, not a
	// copy), for :select label: without the selection engine.
	labels map[string]string
}

// resIndex is every observed resource of one snapshot, folded once.
type resIndex struct {
	snap *Snapshot
	all  []resource
	// last caches the last query's result, so a redraw costs nothing.
	lastQ   string
	lastIdx []int
	// byKey finds a resource by resKey; built on first use.
	byKey map[string]int
}

// maxIndexLabels bounds the labels of one resource that search reads.
const maxIndexLabels = 32

// resources is the snapshot's resource index, built once per snapshot.
func (s *state) resources() *resIndex {
	if s.snap == nil {
		return &resIndex{}
	}
	if s.index != nil && s.index.snap == s.snap {
		return s.index
	}
	s.index = buildIndex(s.snap)
	return s.index
}

func buildIndex(snap *Snapshot) *resIndex {
	ix := &resIndex{snap: snap}
	// Findings are grouped by index: a report of 100,000 findings is
	// not copied.
	byRes := map[string][]int{}
	for i := range snap.Report.Findings {
		k := resKey(snap.Report.Findings[i].Resource)
		byRes[k] = append(byRes[k], i)
	}
	seen := map[string]int{}
	labels := map[string]map[string]string{}
	add := func(r domain.ResourceRef, id string) {
		if r.Kind == "" || r.Name == "" || r.Kind == "Event" {
			return
		}
		k := resKey(r)
		if i, ok := seen[k]; ok {
			if ix.all[i].id == "" {
				ix.all[i].id = id
			}
			return
		}
		seen[k] = len(ix.all)
		ix.all = append(ix.all, resource{ref: r, id: id})
	}
	for _, n := range snap.Report.Topology.Nodes {
		if n.Observed {
			add(n.Resource, n.ID)
		}
	}
	// Evidence holds what the topology may not draw.
	for _, e := range snap.Bundle.Evidence {
		r := e.Observation.Ref
		add(r, "")
		if len(e.Observation.Labels) > 0 {
			labels[resKey(r)] = e.Observation.Labels
		}
	}
	for i := range ix.all {
		r := &ix.all[i]
		r.findings = byRes[resKey(r.ref)]
		for _, fi := range r.findings {
			sev := snap.Report.Findings[fi].Severity
			if r.worst == "" || severityOrder[sev] < severityOrder[r.worst] {
				r.worst = sev
			}
		}
		r.name = fold(safe(r.ref.Name))
		var b strings.Builder
		b.WriteString(fold(safe(r.ref.Kind + " " + r.ref.Namespace + "/" + r.ref.Name)))
		if ls := labels[resKey(r.ref)]; len(ls) > 0 {
			r.labels = ls
			keys := make([]string, 0, len(ls))
			for k := range ls {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys[:min(len(keys), maxIndexLabels)] {
				b.WriteString(" " + fold(safe(k+"="+ls[k])))
			}
		}
		r.text = b.String()
	}
	// The default order: problems first, then by reference. The keys are
	// built once, not in every comparison.
	keys := make([]string, len(ix.all))
	order := make([]int, len(ix.all))
	for i := range ix.all {
		keys[i] = ref(ix.all[i].ref)
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if ra, rb := worstRank(ix.all[a].worst), worstRank(ix.all[b].worst); ra != rb {
			return ra < rb
		}
		return keys[a] < keys[b]
	})
	sorted := make([]resource, len(ix.all))
	for i, o := range order {
		sorted[i] = ix.all[o]
	}
	ix.all = sorted
	return ix
}

// resKey identifies a resource by kind, namespace and name, whatever its
// UID or API version.
func resKey(r domain.ResourceRef) string { return r.Kind + "\x00" + r.Namespace + "\x00" + r.Name }

func worstRank(sev string) int {
	if sev == "" {
		return 3
	}
	return severityOrder[sev]
}

// find returns the indexes of the resources matching q, best first: the
// name equal to the query, then names starting with it, then names
// holding it, then any other match (namespace, kind, labels); each group
// in the default order.
func (ix *resIndex) find(q query) []int {
	if ix.lastIdx != nil && ix.lastQ == q.joined {
		return ix.lastIdx
	}
	if q.empty() {
		out := make([]int, len(ix.all))
		for i := range out {
			out[i] = i
		}
		ix.lastQ, ix.lastIdx = q.joined, out
		return out
	}
	var groups [4][]int
	for i := range ix.all {
		r := &ix.all[i]
		if !q.match(r.text) {
			continue
		}
		switch {
		case r.name == q.joined:
			groups[0] = append(groups[0], i)
		case strings.HasPrefix(r.name, q.joined):
			groups[1] = append(groups[1], i)
		case strings.Contains(r.name, q.joined):
			groups[2] = append(groups[2], i)
		default:
			groups[3] = append(groups[3], i)
		}
	}
	out := slices.Concat(groups[0], groups[1], groups[2], groups[3])
	if out == nil {
		out = []int{}
	}
	ix.lastQ, ix.lastIdx = q.joined, out
	return out
}

// findPage is the resource search: every observed resource matching the
// filter, best first. It is live: the rows follow the filter as it is
// typed.
func (s *state) findPage() page {
	return page{title: "Find", about: "resources", live: func(st *state, filter string) page { return st.findResults(filter) }}
}

// maxFindRows bounds the rows the search lists; the count says how many
// matched.
const maxFindRows = 2000

var findCols = []col{{}, {max: 24}, {max: 60}, {}}

func (s *state) findResults(filter string) page {
	q := parseQuery(filter)
	ix := s.resources()
	idx := ix.find(q)
	p := page{title: "Find", about: "resources", match: q}
	head := []line{answer("FIND", tui.Meta, "every resource of this snapshot, by name, namespace, kind or label"),
		countLine(len(idx), len(ix.all), "resource", "resources", q),
		s.keys([2]string{"/", "type to search"}, [2]string{"Enter", "its findings, or its map"}, [2]string{":inv", "investigate the selected"}, [2]string{"Esc", "back"}),
	}
	if len(idx) > maxFindRows {
		head = append(head, note(fmt.Sprintf("showing the best %d; type more to narrow", maxFindRows)))
		idx = idx[:maxFindRows]
	}
	head = append(head, nil)
	if len(idx) == 0 {
		if q.empty() {
			p.empty = "no resources in this snapshot"
		} else {
			p.empty = "nothing matches '" + safe(q.raw) + "': fewer or shorter words find more; Esc goes back"
		}
	}
	rows := make([][]line, 0, len(idx))
	g := s.caps.G()
	for _, i := range idx {
		r := ix.all[i]
		status := txt(tui.OK, g.Empty+" no finding")
		if r.worst != "" {
			n := len(r.findings)
			status = txt(tui.SeverityRole(r.worst), g.Dot+" "+r.worst, tui.Meta, fmt.Sprintf("  %d %s", n, plural(n, "finding", "findings")))
		}
		ns := r.ref.Namespace
		if ns == "" {
			ns = "(cluster)"
		}
		rows = append(rows, []line{txt(tui.Kind, safe(r.ref.Kind)), txt(tui.Meta, safe(ns)), txt(safe(r.ref.Name)), status})
	}
	if len(rows) > 0 {
		heading := []line{txt(tui.Strong, "KIND"), txt(tui.Strong, "NAMESPACE"), txt(tui.Strong, "NAME"), txt(tui.Strong, "STATUS")}
		aligned := align(g.Ellipsis, "  ", findCols, append([][]line{heading}, rows...)...)
		prefix := 2 + numberWidth(len(rows)) + 1
		head = append(head, append(txt(strings.Repeat(" ", prefix)), aligned[0]...))
		for k, l := range aligned[1:] {
			r := ix.all[idx[k]]
			ref := r.ref
			p.items = append(p.items, item{l: append(txt(" "), l...), act: func(st *state) *job { return st.openResource(r) }, id: target(r.ref), res: &ref})
		}
	}
	p.head = head
	return p
}

// openResource opens what makes sense for r: its findings, with
// investigate and map buttons, when it has any; otherwise its map.
func (s *state) openResource(r resource) *job {
	// A row may come from a page drawn over an older snapshot: its
	// findings are read from the current one.
	if cur, ok := s.resources().lookup(r.ref); ok {
		r = cur
	}
	if len(r.findings) > 0 {
		fs := make([]domain.Finding, 0, len(r.findings))
		for _, fi := range r.findings {
			if s.snap != nil && fi < len(s.snap.Report.Findings) {
				fs = append(fs, s.snap.Report.Findings[fi])
			}
		}
		p := s.findingList(ref(r.ref), fs)
		t := target(r.ref)
		p.title, p.about = "Resource", refLabel(r.ref)
		p.head = []line{answer("RESOURCE", refSegs(r.ref, 0)), countLine(len(r.findings), len(r.findings), "finding", "findings", query{}), s.keys([2]string{"Enter", "open a finding"}, [2]string{"click", "a button below"}), nil}
		p.buttons = []button{{"v", "Investigate", func(st *state) *job { return &job{kind: "investigate", target: t} }}}
		if r.id != "" {
			id := r.id
			p.buttons = append(p.buttons, button{"l", "Map (locate it)", func(st *state) *job { st.openMap(id); return nil }})
		}
		s.push(p)
		return nil
	}
	if r.id == "" {
		s.say(refLabel(r.ref) + " has no finding and no map; :investigate " + target(r.ref) + " looks at it")
		return nil
	}
	s.openMap(r.id)
	s.say(refLabel(r.ref) + " has no finding: its map is open; :inv investigates it")
	return nil
}

// resourceSuggestions are the best matches of text as targets, for the
// command line's hints.
func (s *state) resourceSuggestions(text string, limit int) []resource {
	if s.snap == nil {
		return nil
	}
	ix := s.resources()
	q := parseQuery(text)
	var out []resource
	for _, i := range ix.find(q) {
		out = append(out, ix.all[i])
		if len(out) == limit {
			break
		}
	}
	return out
}
