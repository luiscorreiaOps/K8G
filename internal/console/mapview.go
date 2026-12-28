package console

import (
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// downward relations draw the tree below a resource; the others are
// listed as links into it.
var downward = map[string]bool{"owns": true, "mounts": true, "binds": true, "schedules_on": true}

// mapMaxRows bounds the tree so a Node or Namespace root with thousands of
// descendants stays responsive.
const mapMaxRows = 400

// workloadKinds are offered as roots when nothing is selected.
var workloadKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "CronJob": true, "Job": true, "Service": true}

func (s *state) mapPage() page {
	g := s.snap.Report.Topology
	nodes := map[string]domain.Node{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	root := s.mapRoot
	if _, ok := nodes[root]; !ok {
		root = ""
	}
	if root == "" {
		return s.mapChooser(nodes)
	}
	out := map[string][]domain.Edge{}
	in := map[string][]domain.Edge{}
	for _, e := range g.Edges {
		out[e.From] = append(out[e.From], e)
		in[e.To] = append(in[e.To], e)
	}
	byRes := map[string][]domain.Finding{}
	for _, f := range s.snap.Report.Findings {
		byRes[f.Resource.Key()] = append(byRes[f.Resource.Key()], f)
	}
	gl := s.caps.G()
	p := page{title: tabs[tabMap]}
	p.head = []line{
		answer("MAP", refSegs(nodes[root].Resource, 0)),
		s.keys([2]string{"Enter", "focus a resource"}, [2]string{"Enter on the root", "list its findings"}),
		txt(tui.Meta, " legend  ", tui.Critical, gl.Dot, tui.Meta, " critical  ", tui.Warning, gl.Dot, tui.Meta, " warning  ", tui.Info, gl.Dot, tui.Meta, " info  ", tui.OK, gl.Empty, tui.Meta, " no finding  ", tui.Meta, "(unobserved) declared only"),
		nil,
	}
	inTree := map[string]bool{}
	var walk func(id, prefix, branch string, depth int)
	walk = func(id, prefix, branch string, depth int) {
		if inTree[id] || len(p.items) >= mapMaxRows {
			return
		}
		inTree[id] = true
		n := nodes[id]
		relation := ""
		p.items = append(p.items, s.mapItem(n, byRes[id], prefix+branch, relation, id == root))
		var kids []domain.Edge
		for _, e := range out[id] {
			if downward[e.Relation] && !inTree[e.To] {
				kids = append(kids, e)
			}
		}
		sort.Slice(kids, func(i, j int) bool {
			a, b := nodes[kids[i].To].Resource, nodes[kids[j].To].Resource
			if a.Kind != b.Kind {
				return kindRank(a.Kind) < kindRank(b.Kind)
			}
			return a.Name < b.Name
		})
		if depth >= 5 {
			if len(kids) > 0 {
				p.items = append(p.items, item{l: txt(tui.Meta, prefix+childPad(branch, gl)+gl.Ellipsis+fmt.Sprintf(" %d more below", len(kids)))})
			}
			return
		}
		next := prefix + childPad(branch, gl)
		for i, e := range kids {
			b := gl.Tee
			if i == len(kids)-1 {
				b = gl.Elbow
			}
			walk(e.To, next, b, depth+1)
		}
	}
	walk(root, "", "", 0)
	if len(p.items) >= mapMaxRows {
		p.items = append(p.items, item{l: txt(tui.Meta, fmt.Sprintf(" %s map limited to %d rows; focus a resource below to see more", gl.Ellipsis, mapMaxRows))})
	}
	// Links: resources outside the tree that select, scale, route to or
	// own something in it.
	type link struct{ from, relation string }
	targets := map[link][]string{}
	for id := range inTree {
		for _, e := range in[id] {
			if !inTree[e.From] {
				l := link{e.From, e.Relation}
				targets[l] = append(targets[l], id)
			}
		}
	}
	links := make([]link, 0, len(targets))
	for l := range targets {
		links = append(links, l)
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].relation != links[j].relation {
			return links[i].relation < links[j].relation
		}
		return links[i].from < links[j].from
	})
	q := parseQuery(s.filter)
	p.match = q
	if !q.empty() {
		kept := links[:0]
		for _, l := range links {
			if q.match(fold(ref(nodes[l.from].Resource) + " " + l.relation)) {
				kept = append(kept, l)
			}
		}
		p.head = append(p.head[:len(p.head)-1], countLine(len(kept), len(targets), "linked resource", "linked resources", q), nil)
		links = kept
	}
	if len(links) > 0 {
		p.items = append(p.items, item{l: nil}, item{l: txt(tui.Strong, " LINKED")})
		for _, l := range links {
			l := l
			n := nodes[l.from]
			what := fmt.Sprintf("%d resources", len(targets[l]))
			if len(targets[l]) == 1 {
				r := nodes[targets[l][0]].Resource
				what = safe(r.Kind + " " + strings.TrimPrefix(r.Namespace+"/", "/") + r.Name)
			}
			mark, role := s.mark(byRes[l.from], n.Observed)
			r := n.Resource
			p.items = append(p.items, item{
				res: &r,
				l:   txt(" ", role, mark, " ", refSegs(n.Resource, 0), tui.Meta, " "+strings.ReplaceAll(l.relation, "_", " ")+" "+gl.Arrow+" ", what),
				act: func(st *state) *job { st.mapRoot = l.from; st.cursor[tabMap] = 0; return nil },
			})
		}
	}
	return p
}

func childPad(branch string, gl tui.Glyphs) string {
	switch branch {
	case "":
		return ""
	case gl.Elbow:
		return strings.Repeat(" ", len([]rune(gl.Elbow)))
	}
	return gl.Pipe
}

var kindOrder = []string{"Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job", "ReplicaSet", "Pod", "PersistentVolumeClaim", "PersistentVolume", "Node"}

func kindRank(kind string) int {
	for i, k := range kindOrder {
		if k == kind {
			return i
		}
	}
	return len(kindOrder)
}

// mark is a resource's status glyph: its worst finding's dot, or an empty
// circle with no finding.
func (s *state) mark(fs []domain.Finding, observed bool) (string, tui.Role) {
	gl := s.caps.G()
	worst := ""
	for _, f := range fs {
		if worst == "" || severityOrder[f.Severity] < severityOrder[worst] {
			worst = f.Severity
		}
	}
	if worst != "" {
		return gl.Dot, tui.SeverityRole(worst)
	}
	if !observed {
		return gl.Empty, tui.Meta
	}
	return gl.Empty, tui.OK
}

func (s *state) mapItem(n domain.Node, fs []domain.Finding, prefix, _ string, isRoot bool) item {
	mark, role := s.mark(fs, n.Observed)
	l := txt(" ", tui.Meta, prefix, role, mark, " ", tui.Kind, safe(n.Resource.Kind)+" ", safe(n.Resource.Name))
	if isRoot {
		l = txt(" ", tui.Meta, prefix, role, mark, " ", tui.Kind, safe(n.Resource.Kind)+" ", tui.Strong, safe(n.Resource.Name))
	}
	if n.Resource.Kind == "Node" {
		l = append(l, seg{tui.Meta, "  node"})
	}
	if !n.Observed {
		l = append(l, seg{tui.Meta, "  (unobserved)"})
	}
	var rules []string
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.Analyzer] {
			seen[f.Analyzer] = true
			rules = append(rules, f.Analyzer)
		}
	}
	if len(rules) > 0 {
		l = append(l, seg{tui.Plain, "  "}, seg{tui.Rule, safe(strings.Join(rules, ", "))})
	}
	id := n.ID
	fsCopy := fs
	r := n.Resource
	var res *domain.ResourceRef
	if n.Observed {
		res = &r
	}
	return item{l: l, res: res, act: func(st *state) *job {
		if id != st.mapRoot {
			st.mapRoot = id
			st.cursor[tabMap] = 0
			return nil
		}
		if len(fsCopy) == 0 {
			st.say("no findings on " + ref(n.Resource))
			return nil
		}
		st.push(st.findingList(ref(n.Resource), fsCopy))
		return nil
	}}
}

// findingList is a page of the given findings.
func (s *state) findingList(title string, fs []domain.Finding) page {
	p := page{title: "Findings", about: title, head: []line{answer("FINDINGS", title), nil}}
	var rows [][]line
	for _, f := range fs {
		rows = append(rows, []line{txt(tui.SeverityRole(f.Severity), s.caps.G().Dot+" "+f.Severity), txt(tui.Rule, safe(f.Analyzer)), txt(tui.Meta, safe(f.Explanation))})
	}
	for i, l := range align(s.caps.G().Ellipsis, "  ", []col{{}, {max: 34}, {}}, rows...) {
		f := fs[i]
		p.items = append(p.items, item{
			l:   append(txt(" "), l...),
			act: func(st *state) *job { st.push(st.findingDetail(f)); return nil },
		})
	}
	return p
}

// mapChooser lists the workloads (and Services) to draw a map from, those
// with findings first.
func (s *state) mapChooser(nodes map[string]domain.Node) page {
	byRes := map[string][]domain.Finding{}
	for _, f := range s.snap.Report.Findings {
		byRes[f.Resource.Key()] = append(byRes[f.Resource.Key()], f)
	}
	var ids []string
	total := 0
	q := parseQuery(s.filter)
	for id, n := range nodes {
		if n.Observed && workloadKinds[n.Resource.Kind] {
			total++
			if q.match(fold(ref(n.Resource))) {
				ids = append(ids, id)
			}
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := len(byRes[ids[i]]) > 0, len(byRes[ids[j]]) > 0
		if a != b {
			return a
		}
		return ref(nodes[ids[i]].Resource) < ref(nodes[ids[j]].Resource)
	})
	p := page{title: tabs[tabMap], head: []line{answer("MAP", tui.Meta, "choose a workload or Service to draw its topology"), s.keys([2]string{"Enter", "draw its map"}, [2]string{"/", "filter"}, [2]string{":map <target>", "map any resource"}), nil}, empty: "No workloads or Services in this snapshot.", match: q}
	if !q.empty() {
		p.head = append(p.head[:2], countLine(len(ids), total, "workload or Service", "workloads and Services", q), nil)
		p.empty = "no workload or Service matches '" + safe(q.raw) + "': Esc clears the filter"
	}
	// Kinds and names padded to columns, so the counts line up.
	kw, nw := 0, 0
	for _, id := range ids {
		r := nodes[id].Resource
		kw = max(kw, kindWidth(r))
		segs := refSegs(r, 0)
		nw = max(nw, ansi.StringWidth(segs[3].(string)+segs[4].(string)))
	}
	for _, id := range ids {
		id := id
		n := nodes[id]
		mark, role := s.mark(byRes[id], true)
		r := n.Resource
		cell := refCell(n.Resource, kw)
		name := cell[3].(string) + cell[4].(string)
		cell[4] = cell[4].(string) + strings.Repeat(" ", max(0, nw-ansi.StringWidth(name)))
		p.items = append(p.items, item{
			res: &r,
			l:   txt(" ", role, mark, " ", cell, tui.Meta, fmt.Sprintf("  %d %s", len(byRes[id]), plural(len(byRes[id]), "finding", "findings"))),
			act: func(st *state) *job { st.mapRoot, st.filter = id, ""; st.cursor[tabMap] = 0; return nil },
		})
	}
	if extra := s.alsoResources(q); len(extra) > 0 {
		p.items = append(p.items, extra...)
	}
	if len(ids) > 0 {
		// Column headings over the rows, which the list draws after a
		// pointer and a number column, then the mark and a space.
		prefix := 2 + numberWidth(len(p.items)) + 1 + 3
		resource := "RESOURCE" + strings.Repeat(" ", max(0, kw+1+nw-len("RESOURCE")))
		p.head = append(p.head, txt(strings.Repeat(" ", prefix), tui.Strong, resource+"  FINDINGS"))
	}
	return p
}

// mapRootLabel names the map's root resource ("Pod demo/web").
func (s *state) mapRootLabel() string {
	if s.snap != nil {
		for _, n := range s.snap.Report.Topology.Nodes {
			if n.ID == s.mapRoot {
				return refLabel(n.Resource)
			}
		}
	}
	return safe(s.mapRoot)
}
