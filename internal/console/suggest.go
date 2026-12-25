package console

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// The command line suggests as it is typed: a few matching commands, or
// the arguments of the command typed so far, above the input line. It
// never lists every command at once.

// maxSuggestions bounds the suggestions shown at once.
const maxSuggestions = 7

// suggestion is one line of the suggestions.
type suggestion struct {
	// text is the command line it stands for, without ':'.
	text string
	desc string
	// args: the command takes arguments, so completing it adds a space;
	// fill: it needs one, so picking it fills the line instead of running.
	args, fill bool
	// act, when set, is what picking it does (a resource the search
	// found opens).
	act action
}

// consoleCatalog are the console's own commands, for suggestions.
var consoleCatalog = []suggestion{
	{text: "investigate", desc: "investigate a resource; alone, the selected row", args: true},
	{text: "map", desc: "the topology map around a resource; alone, the Map screen", args: true},
	{text: "explain", desc: "what a rule means; alone, every rule (k8g explain)", args: true},
	{text: "find", desc: "filter the list, or search every resource", args: true},
	{text: "select", desc: "mark resources: words, kind: ns: label: owner: node: status:, all, none", args: true},
	{text: "selection", desc: "what is marked: summary, compare, correlate, investigate"},
	{text: "correlate", desc: "correlate the marked resources with one other resource", args: true, fill: true},
	{text: "ns", desc: "show the namespace scope, or change it and collect again", args: true},
	{text: "sort", desc: "sort the list by a column, asc or desc", args: true},
	{text: "open", desc: "open row n", args: true, fill: true},
	{text: "scan", desc: "collect a new snapshot"},
	{text: "ask", desc: "the AI questions about the selected item or the marked resources"},
	{text: "settings", desc: "the console's settings"},
	{text: "cancel", desc: "cancel the AI questions and the command running"},
	{text: "overview", desc: "go to the Overview screen"},
	{text: "findings", desc: "go to the Findings screen"},
	{text: "incidents", desc: "go to the Incidents screen"},
	{text: "coverage", desc: "go to the Coverage screen"},
	{text: "help", desc: "keys and commands"},
	{text: "quit", desc: "leave the console"},
}

// catalog is every command the line suggests: the console's own, then
// the k8g commands it runs.
var catalog = func() []suggestion {
	out := append([]suggestion(nil), consoleCatalog...)
	for _, c := range cliCommands {
		if len(c.path) == 1 && c.path[0] == "explain" {
			// :explain is the console's own command; alone it runs this.
			continue
		}
		if c.optional {
			continue
		}
		sg := suggestion{text: strings.Join(c.path, " "), desc: c.desc + "  (k8g)", args: c.positional > 0 || len(c.flags) > 0}
		if c.viaK8G {
			sg.text = "k8g " + sg.text
		}
		if len(c.required) > 0 {
			sg.text += " --" + c.required[0]
			sg.fill = true
		}
		out = append(out, sg)
	}
	return out
}()

// suggestions are the lines shown for the command line's input.
func (s *state) suggestions(input string) []suggestion {
	in := strings.ToLower(strings.TrimLeft(input, " :"))
	if strings.TrimSpace(in) == "" {
		return nil
	}
	var prefix, inner []suggestion
	for _, c := range catalog {
		switch {
		case strings.HasPrefix(c.text, in):
			prefix = append(prefix, c)
		case !strings.Contains(in, " ") && strings.Contains(c.text, in):
			inner = append(inner, c)
		}
	}
	out := append(prefix, inner...)
	if len(out) == 0 {
		if hints := s.argHints(input); len(hints) > 0 {
			return hints
		}
		if sg, ok := s.askSuggestion(input); ok {
			return []suggestion{sg}
		}
	}
	return out[:min(len(out), maxSuggestions)]
}

// askSuggestion offers words that are no command as a question to K8G.
func (s *state) askSuggestion(input string) (suggestion, bool) {
	text := strings.TrimSpace(strings.TrimLeft(input, " :"))
	if _, ok := s.asker(); !ok || s.snap == nil || len(strings.Fields(text)) < 2 {
		return suggestion{}, false
	}
	if word, _, _ := strings.Cut(strings.ToLower(text), " "); word == "ask" || word == "ai" {
		text = strings.TrimSpace(text[len(word):])
	}
	return suggestion{text: "ask " + text, desc: "Ask K8G: " + text, act: func(st *state) *job { return st.askText(text) }}, true
}

// argHints suggest the argument of the command typed so far: rules after
// explain, resources after investigate, map, correlate and find,
// namespaces after ns, columns after sort, flags after a k8g command.
func (s *state) argHints(input string) []suggestion {
	in := strings.TrimLeft(input, " :")
	word, rest, ok := strings.Cut(in, " ")
	if !ok {
		return nil
	}
	word = strings.ToLower(word)
	rest = strings.TrimLeft(rest, " ")
	var out []suggestion
	add := func(sg suggestion) bool {
		out = append(out, sg)
		return len(out) < maxSuggestions
	}
	switch word {
	case "explain":
		for _, r := range ruleNames(s) {
			if strings.HasPrefix(r, strings.ToLower(rest)) && !add(suggestion{text: "explain " + r, desc: ruleMeaning(r)}) {
				break
			}
		}
	case "investigate", "inv", "map", "correlate":
		for _, r := range s.resourceSuggestions(rest, maxSuggestions) {
			add(suggestion{text: word + " " + target(r.ref), desc: resourceDesc(r)})
		}
	case "find", "filter":
		for _, r := range s.resourceSuggestions(rest, maxSuggestions) {
			r := r
			add(suggestion{text: "find " + safe(r.ref.Name), desc: resourceDesc(r), act: func(st *state) *job { return st.openResource(r) }})
		}
	case "ns", "namespace":
		for _, n := range append([]string{"all"}, s.namespaces()...) {
			if strings.HasPrefix(n, strings.ToLower(rest)) && !add(suggestion{text: "ns " + n, desc: "collect again with this scope"}) {
				break
			}
		}
	case "select":
		for _, h := range selectHints {
			if strings.HasPrefix(h[0], strings.ToLower(rest)) && !add(suggestion{text: "select " + h[0], desc: h[1], args: strings.HasSuffix(h[0], ":")}) {
				break
			}
		}
	case "sort":
		for _, c := range append(append([]string(nil), sortColumns[s.tab]...), "asc", "desc") {
			if strings.HasPrefix(c, strings.ToLower(rest)) && !add(suggestion{text: "sort " + c, desc: "sort this list"}) {
				break
			}
		}
	default:
		words := strings.Fields(in)
		partial := ""
		if !strings.HasSuffix(in, " ") {
			partial, words = words[len(words)-1], words[:len(words)-1]
		}
		lookup := words
		if len(lookup) > 0 && strings.EqualFold(lookup[0], "k8g") {
			lookup = lookup[1:]
		}
		spec, typed, ok := lookupCLI(lookup)
		if !ok {
			return nil
		}
		base := strings.Join(words, " ")
		// After a flag that takes a value, its values.
		if n := len(typed); n > 0 && strings.HasPrefix(typed[n-1], "--") && !strings.Contains(typed[n-1], "=") {
			if f, ok := specFlag(spec, strings.TrimPrefix(typed[n-1], "--")); ok && !f.bool {
				for _, v := range f.values {
					if strings.HasPrefix(v, strings.ToLower(partial)) {
						add(suggestion{text: base + " " + v, desc: f.help})
					}
				}
				return out
			}
		}
		for _, f := range spec.flags {
			if strings.Contains(" "+base+" ", " --"+f.name+" ") || strings.Contains(base, "--"+f.name+"=") || !strings.HasPrefix("--"+f.name, partial) {
				continue
			}
			add(suggestion{text: base + " --" + f.name, desc: f.help, args: true, fill: true})
		}
	}
	return out
}

// selectHints are the words :select knows.
var selectHints = [][2]string{
	{"all", "mark every row of the list on screen, after its filter"},
	{"none", "clear the marks"},
	{"kind:", "kind:pod marks resources of a kind"},
	{"ns:", "ns:shop marks resources of a namespace"},
	{"label:", "label:app=web marks resources with a label"},
	{"owner:", "owner:deploy/web marks what a workload owns"},
	{"node:", "node:ip-1 marks what runs on a node"},
	{"status:", "status:failing marks failing resources; also pending, not-ready, restarting, healthy, with-findings"},
}

// resourceDesc says what a resource is, for a suggestion.
func resourceDesc(r resource) string {
	if r.worst == "" {
		return safe(r.ref.Kind) + ", no finding"
	}
	return fmt.Sprintf("%s, %s, %d %s", safe(r.ref.Kind), r.worst, len(r.findings), plural(len(r.findings), "finding", "findings"))
}

// ruleNames are the rules of this snapshot's findings, then every rule of
// the knowledge pack.
func ruleNames(s *state) []string {
	seen := map[string]bool{}
	var out []string
	if s.snap != nil {
		var mine []string
		for _, f := range s.snap.Report.Findings {
			if !seen[f.Analyzer] && f.Analyzer != "" {
				seen[f.Analyzer] = true
				mine = append(mine, safe(f.Analyzer))
			}
		}
		sort.Strings(mine)
		out = append(out, mine...)
	}
	if p, err := knowledge.Default(); err == nil {
		var pack []string
		for _, e := range p.Entries {
			if !seen[e.Rule] && !strings.HasSuffix(e.Rule, "*") {
				seen[e.Rule] = true
				pack = append(pack, e.Rule)
			}
		}
		sort.Strings(pack)
		out = append(out, pack...)
	}
	return out
}

func ruleMeaning(rule string) string {
	if e, ok := knowledge.Lookup(rule); ok {
		return e.Meaning
	}
	return ""
}

// namespaces are the namespaces of the snapshot's resources, sorted.
func (s *state) namespaces() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range s.resources().all {
		if ns := r.ref.Namespace; ns != "" && !seen[ns] {
			seen[ns] = true
			out = append(out, safe(ns))
		}
	}
	sort.Strings(out)
	return out
}

// suggestRows draws the suggestions: a thin heading, then one line each,
// the picked one marked, every line cut at the width.
func (m *model) suggestRows(list []suggestion, sel, width int) []string {
	c := m.s.caps
	g := c.G()
	head := " commands "
	if len(list) > 0 && strings.Contains(list[0].text, " ") && !strings.HasPrefix(m.sugBase, list[0].text) {
		head = " suggestions "
	}
	hint := " up/down or Tab picks, Enter runs, Esc closes "
	rule := g.Rule + head + strings.Repeat(g.Rule, max(0, width-ansi.StringWidth(head+hint)-3)) + hint + g.Rule
	rows := []string{ansi.Truncate(c.Paint(tui.Meta, rule), width, "")}
	textW := 0
	for _, sg := range list {
		textW = max(textW, ansi.StringWidth(sg.text)+1)
	}
	textW = min(textW, max(12, width/2))
	for i, sg := range list {
		pointer := " "
		if i == sel {
			pointer = g.Pointer
		}
		text := ":" + safe(sg.text)
		cell := ansi.Truncate(text, textW, g.Ellipsis)
		cell += strings.Repeat(" ", max(0, textW-ansi.StringWidth(cell)))
		plain := " " + pointer + " " + cell + "  " + safe(sg.desc)
		if i == sel && c.Color {
			plain = ansi.Truncate(plain, width, g.Ellipsis)
			rows = append(rows, c.Reverse(plain+strings.Repeat(" ", max(0, width-ansi.StringWidth(plain)))))
			continue
		}
		rows = append(rows, ansi.Truncate(" "+c.Paint(tui.Keyword, pointer)+" "+c.Paint(tui.Keyword, cell)+"  "+c.Paint(tui.Meta, safe(sg.desc)), width, g.Ellipsis))
	}
	return rows
}
