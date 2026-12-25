package aitools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// The built-in tools, in the order the model and 'k8g ask tools' see
// them. Each reads the question's snapshot, the knowledge pack, or the
// --db file; none writes or reaches the cluster.
func init() {
	for _, d := range []Definition{
		findingsTool(), investigateTool(), explainRuleTool(), topologyTool(), coverageTool(),
		incidentsTool(), casesTool(), caseMetricsTool(), doctorTool(), knowledgeTool(),
	} {
		MustRegister(d)
	}
}

func refText(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return r.Kind + " " + r.Name
	}
	return r.Kind + " " + r.Namespace + "/" + r.Name
}

// sameTarget matches a resource to a parsed target.
func sameTarget(ref domain.ResourceRef, ns, kind, name string) bool {
	return strings.EqualFold(ref.Kind, kind) && strings.EqualFold(ref.Name, name) && (ns == "" || strings.EqualFold(ref.Namespace, ns))
}

// evidenceCite is a subject's "[E3]" citation inside a tool result,
// written as "(evidence 3)" so only the result's own label is cited.
var evidenceCite = regexp.MustCompile(`\[E(\d{1,3})\]`)

func relabel(s string) string { return evidenceCite.ReplaceAllString(s, "(evidence $1)") }

// fromSubject is a question subject (internal/sre/ask) as a tool result:
// the same bounded, cleaned data the question about that item sends.
func fromSubject(s askq.Subject) Result {
	r := Result{Refs: s.Refs}
	for k, v := range s.Facts {
		r.fact(k, relabel(v))
	}
	for _, e := range s.Evidence {
		r.item("evidence " + strings.TrimPrefix(e.Label, "E") + ": " + e.Summary)
	}
	for _, list := range []struct {
		name  string
		lines []string
	}{{"hypothesis", s.Hypotheses}, {"timeline", s.Timeline}, {"finding", s.Findings}, {"list", s.Lists}, {"knowledge", s.Knowledge}} {
		for _, l := range list.lines {
			r.item(list.name + ": " + relabel(l))
		}
	}
	return r
}

func targetOf(a Args) (string, string, string) {
	t := a.Str("target")
	if t == "" {
		return "", "", ""
	}
	ns, kind, name, _ := domain.ParseTarget(t)
	return ns, kind, name
}

func nsFlag(ns string) string {
	if ns == "" {
		return "-A"
	}
	return "-n " + ns
}

func findingsTool() Definition {
	return Definition{
		Name:        "k8g_findings",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "List the findings of the question's snapshot, newest analysis, sorted by severity: rule, severity, resource and what was observed. Filter by target resource, rule, severity or namespace; with a target, each finding's evidence excerpts are included.",
		Params: []Param{targetParam(false, "Only findings on this resource,"), ruleParam(false),
			{Name: "severity", Kind: String, Enum: []string{"critical", "warning", "info"}, Description: "Only this severity"}, namespaceParam(), limitParam(20, 40)},
		Command: "k8g scan -n NAMESPACE -o json (or k8g replay --file SNAPSHOT -o json): .findings",
		CommandFor: func(a Args) string {
			ns, _, _ := targetOf(a)
			if ns == "" {
				ns = a.Str("namespace")
			}
			return "k8g scan " + nsFlag(ns) + " -o json"
		},
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			ns, kind, name := targetOf(a)
			rule, sev, only := a.Str("rule"), a.Str("severity"), a.Str("namespace")
			var match []domain.Finding
			for _, f := range domain.SortedFindings(rc.Env.Report.Findings) {
				if (a.Str("target") != "" && !sameTarget(f.Resource, ns, kind, name)) || (rule != "" && !strings.EqualFold(f.Analyzer, rule)) ||
					(sev != "" && f.Severity != sev) || (only != "" && f.Resource.Namespace != only) {
					continue
				}
				if rc.skip(f.Resource.Namespace) {
					continue
				}
				match = append(match, f)
			}
			r := Result{}
			r.fact("snapshot status", rc.Env.Report.Status)
			r.fact("findings in snapshot", fmt.Sprint(len(rc.Env.Report.Findings)))
			r.fact("matching", fmt.Sprint(len(match)))
			detail := a.Str("target") != "" && len(match) <= 3
			for i, f := range match {
				if i == a.Int("limit") {
					r.Truncated = true
					r.Note = fmt.Sprintf("%d more finding(s); narrow by target, rule, severity or namespace", len(match)-i)
					break
				}
				r.Refs = append(r.Refs, f.Resource)
				r.item(fmt.Sprintf("%s %s on %s (confidence %s): %s", f.Severity, f.Analyzer, refText(f.Resource), f.Confidence, f.Explanation))
				if detail {
					s := askq.FromFinding(f, rc.Env.Bundle)
					r.Refs = append(r.Refs, s.Refs...)
					for _, e := range s.Evidence {
						r.item("  evidence of " + f.Analyzer + ": " + e.Summary)
					}
					if len(f.NextSteps) > 0 {
						r.item("  next steps: " + strings.Join(f.NextSteps, "; "))
					}
				}
			}
			if len(match) == 0 {
				r.Note = "no finding matches; the snapshot may still have problems K8G has no rule for"
			}
			return r, nil
		},
	}
}

func investigateTool() Definition {
	return Definition{
		Name:        "k8g_investigate",
		Description: "Run K8G's deterministic, bounded investigation of one target on the question's snapshot: its steps, ranked hypotheses with supporting and contradicting evidence, recent changes and the findings in scope. Nothing is sent anywhere and no model is asked.",
		Params:      []Param{targetParam(true, "The workload or resource to investigate,")},
		Command:     "k8g investigate TARGET -n NAMESPACE (or --file SNAPSHOT)",
		Needs:       "a snapshot",
		Available:   func(env *Env) bool { return env.Snapshot && env.Investigate != nil },
		CommandFor: func(a Args) string {
			ns, kind, name := targetOf(a)
			return "k8g investigate " + strings.ToLower(kind) + "/" + name + " " + nsFlag(ns)
		},
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			rep, err := rc.Env.Investigate(ctx, a.Str("target"))
			if err != nil {
				return Result{}, err
			}
			return fromSubject(askq.FromInvestigation(rep, a.Str("target"), rc.Env.Bundle)), nil
		},
	}
}

func explainRuleTool() Definition {
	return Definition{
		Name:        "k8g_explain_rule",
		Description: "Explain a finding rule from K8G's versioned knowledge pack: what it means, likely causes, the evidence that tells them apart, safe read-only checks, what not to do, and the typed runbook K8G's planner runs for it. No cluster data.",
		Params:      []Param{ruleParam(true)},
		Command:     "k8g explain RULE",
		CommandFor:  func(a Args) string { return "k8g explain " + a.Str("rule") },
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			// The MCP server's describe_rule: the same handler, so the
			// AI and every MCP client get the same answer.
			raw, _ := json.Marshal(map[string]string{"rule": a.Str("rule")})
			res := mcp.CallTool(ctx, mcp.Options{}, "describe_rule", raw)
			text := ""
			if len(res.Content) > 0 {
				text = res.Content[0].Text
			}
			if res.IsError {
				return Result{}, errors.New(text)
			}
			var d mcp.RuleDescription
			if err := json.Unmarshal([]byte(text), &d); err != nil {
				return Result{}, errors.New("the knowledge pack answer could not be read")
			}
			r := Result{}
			r.fact("rule", d.Rule)
			r.fact("pack entry", d.Entry)
			r.fact("meaning", d.Meaning)
			r.fact("evidence that tells causes apart", d.Evidence)
			r.fact("knowledge pack", d.Pack.Version)
			for _, c := range d.Causes {
				r.item("likely cause: " + c)
			}
			for _, c := range d.SafeChecks {
				r.item("safe read-only check: " + c)
			}
			for _, c := range d.DoNot {
				r.item("do not: " + c)
			}
			if d.TypedRunbook != nil {
				r.fact("typed runbook", d.TypedRunbook.ID+" v"+d.TypedRunbook.Version)
				for _, s := range d.TypedRunbook.Steps {
					r.item("runbook step: " + s)
				}
			}
			return r, nil
		},
	}
}

func topologyTool() Definition {
	return Definition{
		Name:        "k8g_topology",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "List the topology neighbors of one resource in the question's snapshot: who owns it, what it selects, mounts, runs on or routes to, up to depth hops away, with each relation's confidence. Relations are observed associations, not proven causes.",
		Params: []Param{targetParam(true, "The resource,"),
			{Name: "depth", Kind: Integer, Min: 1, Max: 2, Default: 1, Description: "Hops away from the resource (1 or 2, default 1)"}},
		Command: "k8g topology -n NAMESPACE -o json",
		CommandFor: func(a Args) string {
			ns, _, _ := targetOf(a)
			return "k8g topology " + nsFlag(ns) + " -o json"
		},
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			ns, kind, name := targetOf(a)
			g := rc.Env.Report.Topology
			byID := map[string]domain.Node{}
			var start []string
			for _, n := range g.Nodes {
				byID[n.ID] = n
				if sameTarget(n.Resource, ns, kind, name) {
					start = append(start, n.ID)
				}
			}
			r := Result{}
			if len(start) == 0 {
				r.Note = "the resource is not in the snapshot's topology"
				return r, nil
			}
			seen := map[string]bool{}
			for _, id := range start {
				seen[id] = true
				r.Refs = append(r.Refs, byID[id].Resource)
			}
			frontier := start
			edges := 0
			for hop := 1; hop <= a.Int("depth") && len(frontier) > 0; hop++ {
				var next []string
				at := map[string]bool{}
				for _, id := range frontier {
					at[id] = true
				}
				for _, e := range g.Edges {
					var other string
					switch {
					case at[e.From]:
						other = e.To
					case at[e.To]:
						other = e.From
					default:
						continue
					}
					from, to := byID[e.From], byID[e.To]
					if rc.skip(from.Resource.Namespace) || rc.skip(to.Resource.Namespace) {
						continue
					}
					edges++
					r.Refs = append(r.Refs, from.Resource, to.Resource)
					r.item(fmt.Sprintf("hop %d: %s -[%s]-> %s (confidence %s)", hop, refText(from.Resource), e.Relation, refText(to.Resource), e.Confidence))
					if !seen[other] {
						seen[other] = true
						next = append(next, other)
					}
				}
				frontier = next
			}
			r.fact("relations", fmt.Sprint(edges))
			return r, nil
		},
	}
}

func coverageTool() Definition {
	return Definition{
		Name:        "k8g_coverage",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "Say what the question's snapshot could and could not read: every list that is partial, failed or forbidden, with its reason, and the collection's notes. A finding K8G did not make may hide in a list it could not read.",
		Command:     "k8g scan -n NAMESPACE -o json: .coverage (k8g doctor checks the same)",
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			return fromSubject(askq.FromCoverage(rc.Env.Report, rc.Env.Notes)), nil
		},
	}
}

func incidentsTool() Definition {
	return Definition{
		Name:        "k8g_incidents",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "List the incidents of the question's snapshot (findings grouped by owning workload): severity, status, rules and how many findings each groups. With a target workload, its timeline and evidence are included.",
		Params:      []Param{targetParam(false, "Only the incident of this workload,"), limitParam(10, 20)},
		Command:     "k8g incidents -n NAMESPACE -o json",
		CommandFor: func(a Args) string {
			ns, _, _ := targetOf(a)
			return "k8g incidents " + nsFlag(ns) + " -o json"
		},
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			ns, kind, name := targetOf(a)
			r := Result{}
			n := 0
			for _, inc := range rc.Env.Report.Incidents {
				if a.Str("target") != "" && !sameTarget(inc.Resource, ns, kind, name) {
					continue
				}
				if rc.skip(inc.Resource.Namespace) {
					continue
				}
				if n == a.Int("limit") {
					r.Truncated = true
					break
				}
				n++
				r.Refs = append(r.Refs, inc.Resource)
				r.item(fmt.Sprintf("%s %s: status %s, rules %s, %d finding(s), correlation %s", inc.Severity, refText(inc.Resource), inc.Status, strings.Join(inc.Rules, ", "), len(inc.FindingRefs), inc.Correlation))
				if a.Str("target") != "" {
					s := askq.FromIncident(inc, rc.Env.Report, rc.Env.Bundle)
					sub := fromSubject(s)
					r.Refs = append(r.Refs, sub.Refs...)
					for _, it := range sub.Items {
						r.item("  " + it)
					}
				}
			}
			r.fact("incidents in snapshot", fmt.Sprint(len(rc.Env.Report.Incidents)))
			if n == 0 {
				r.Note = "no incident matches"
			}
			return r, nil
		},
	}
}

// caseLine is one case without any person: status, episodes, whether K8G
// still observes it and the current episode's response times.
func caseLine(c sre.Case) string {
	owner := "unassigned"
	if c.Owner != "" {
		owner = "assigned"
	}
	line := fmt.Sprintf("case %s %s %s: status %s, %s, %d episode(s)", shortID(c.IncidentID), c.Namespace, c.Resource, c.Status, owner, len(c.Episodes))
	if c.Observed != nil {
		line += ", K8G observes it: " + c.Observed.Lifecycle
	}
	if ep, ok := c.Current(); ok {
		for _, t := range []struct {
			name string
			v    *float64
		}{{"detect", ep.Times.DetectSeconds}, {"acknowledge", ep.Times.AcknowledgeSeconds}, {"mitigate", ep.Times.MitigateSeconds}, {"resolve", ep.Times.ResolveSeconds}, {"recover", ep.Times.RecoverSeconds}} {
			if t.v != nil {
				line += fmt.Sprintf(", time to %s %s", t.name, seconds(*t.v))
			}
		}
	}
	return line
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func seconds(s float64) string {
	return (time.Duration(s) * time.Second).Round(time.Second).String()
}

// caseRefs are the resources a case names, for the deny check and
// pseudonymization: "Kind/name" in its namespace.
func caseRefs(c sre.Case) []domain.ResourceRef {
	kind, name, _ := strings.Cut(c.Resource, "/")
	return []domain.ResourceRef{{Kind: kind, Namespace: c.Namespace, Name: name}}
}

func casesTool() Definition {
	return Definition{
		Name:        "k8g_cases",
		Description: "List the SRE cases of the --db file (incidents people respond to): status, whether someone owns it (never who), episodes, whether K8G still observes it and the current episode's response times. Filter by workload, incident ID or status. Never notes or people.",
		Params: []Param{targetParam(false, "Only cases of this workload,"),
			{Name: "id", Kind: String, MaxLen: 128, pattern: idShape, check: sre.ValidIncidentID, Description: "Only the case of this incident ID"},
			{Name: "status", Kind: String, Enum: sre.Statuses, Description: "Only cases in this status"}, limitParam(10, 20)},
		Command:   "k8g cases list --db DB (k8g cases show --db DB --id ID)",
		Needs:     "--db",
		Available: func(env *Env) bool { return env.Cases != nil },
		CommandFor: func(a Args) string {
			if a.Str("id") != "" {
				return "k8g cases show --db DB --id " + a.Str("id")
			}
			cmd := "k8g cases list --db DB"
			if ns, _, _ := targetOf(a); ns != "" {
				cmd += " --namespace " + ns
			}
			if s := a.Str("status"); s != "" {
				cmd += " --status " + s
			}
			return cmd
		},
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			ns, kind, name := targetOf(a)
			cases, truncated, err := rc.Env.Cases.ListCases(ctx, incidentstore.CaseFilter{Namespace: ns})
			if err != nil {
				return Result{}, errors.New("cannot read the cases of --db")
			}
			r := Result{Truncated: truncated}
			n := 0
			for _, c := range cases {
				kindName := kind + "/" + name
				if (a.Str("target") != "" && !strings.EqualFold(c.Resource, kindName)) || (a.Str("id") != "" && c.IncidentID != a.Str("id")) || (a.Str("status") != "" && c.Status != a.Str("status")) {
					continue
				}
				if rc.skip(c.Namespace) {
					continue
				}
				if n == a.Int("limit") {
					r.Truncated = true
					break
				}
				n++
				r.Refs = append(r.Refs, caseRefs(c)...)
				r.item(caseLine(c))
			}
			r.fact("matching", fmt.Sprint(n))
			if n == 0 {
				r.Note = "no case matches"
			}
			return r, nil
		},
	}
}

func caseMetricsTool() Definition {
	windows := map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour}
	return Definition{
		Name:        "k8g_case_metrics",
		Description: "Response times of the --db file's cases over a window: count, mean, median and 90th percentile of time to detect, acknowledge, mitigate, resolve and recover, and the time between failures, with their limits.",
		Params: []Param{namespaceParam(),
			{Name: "since", Kind: String, Enum: []string{"24h", "7d", "30d", "90d"}, Default: "30d", Description: "The window (default 30d)"}},
		Command:   "k8g cases metrics --db DB --since 30d",
		Needs:     "--db",
		Available: func(env *Env) bool { return env.Cases != nil },
		CommandFor: func(a Args) string {
			cmd := "k8g cases metrics --db DB --since " + a.Str("since")
			if ns := a.Str("namespace"); ns != "" {
				cmd += " --namespace " + ns
			}
			return cmd
		},
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			now := rc.Env.Now().UTC()
			from := now.Add(-windows[a.Str("since")])
			cases, truncated, err := rc.Env.Cases.CasesActive(ctx, incidentstore.CaseFilter{Namespace: a.Str("namespace"), Since: from, Until: now})
			if err != nil {
				return Result{}, errors.New("cannot read the cases of --db")
			}
			var kept []sre.Case
			for _, c := range cases {
				if !rc.skip(c.Namespace) {
					kept = append(kept, c)
				}
			}
			m := sre.Compute(kept, from, now)
			r := Result{Truncated: truncated}
			r.fact("window", a.Str("since"))
			r.fact("cases", fmt.Sprint(m.Cases))
			r.fact("episodes", fmt.Sprint(m.Episodes))
			for _, s := range m.Metrics {
				line := fmt.Sprintf("%s (%s): n=%d, missing %d", s.Metric, s.Label, s.N, s.Missing)
				for _, v := range []struct {
					name string
					v    *float64
				}{{"mean", s.MeanSeconds}, {"median", s.MedianSeconds}, {"p90", s.P90Seconds}} {
					if v.v != nil {
						line += ", " + v.name + " " + seconds(*v.v)
					}
				}
				r.item(line)
			}
			for _, l := range m.Limits {
				r.item("limit: " + l)
			}
			return r, nil
		},
	}
}

func doctorTool() Definition {
	return Definition{
		Name:        "k8g_doctor",
		Description: "K8G's own checks that need no cluster access: the K8G version, whether the snapshot's lists were complete, the model egress posture (pseudonymization, DLP, audit; no paths or keys) and the --db file's health.",
		Command:     "k8g doctor (its offline checks)",
		Available:   func(env *Env) bool { return env.Doctor != nil },
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			r := Result{}
			for _, c := range rc.Env.Doctor(ctx) {
				r.item(c.Name + ": " + c.Status + " - " + c.Detail)
			}
			return r, nil
		},
	}
}

func knowledgeTool() Definition {
	return Definition{
		Name:        "k8g_knowledge",
		Description: "Search K8G's knowledge pack by words (a symptom, a reason such as OOMKilled, a resource kind): the rules whose meaning, causes or keywords match, with their meaning, causes and safe checks. No cluster data.",
		Params:      []Param{{Name: "query", Kind: String, Required: true, MaxLen: 64, pattern: wordsShape, Description: "Words to look up, e.g. OOMKilled memory limit"}, limitParam(5, 8)},
		Command:     "k8g explain (every rule with its meaning), then k8g explain RULE",
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			pack, err := knowledge.Default()
			if err != nil {
				return Result{}, errors.New("knowledge pack unavailable")
			}
			words := strings.Fields(strings.ToLower(a.Str("query")))
			type scored struct {
				e knowledge.Entry
				n int
			}
			var hits []scored
			for _, e := range pack.Entries {
				text := strings.ToLower(e.Rule + " " + e.Meaning + " " + strings.Join(e.Causes, " ") + " " + strings.Join(e.Keywords, " ") + " " + e.Evidence)
				n := 0
				for _, w := range words {
					if len(w) > 1 && strings.Contains(text, w) {
						n++
					}
				}
				if n > 0 {
					hits = append(hits, scored{e, n})
				}
			}
			sort.SliceStable(hits, func(i, j int) bool { return hits[i].n > hits[j].n })
			r := Result{}
			r.fact("knowledge pack", pack.Version)
			r.fact("matching rules", fmt.Sprint(len(hits)))
			for i, h := range hits {
				if i == a.Int("limit") {
					r.Truncated = true
					break
				}
				r.item(h.e.Rule + ": " + h.e.Meaning)
				if len(h.e.Causes) > 0 {
					r.item("  causes: " + strings.Join(h.e.Causes, "; "))
				}
				if len(h.e.Checks) > 0 {
					r.item("  safe checks: " + strings.Join(h.e.Checks, "; "))
				}
			}
			if len(hits) == 0 {
				r.Note = "no rule matches these words"
			}
			return r, nil
		},
	}
}
