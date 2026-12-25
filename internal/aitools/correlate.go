package aitools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

// The selection tools: 'k8g select', 'k8g correlate' and workload/why-down's
// data, over the question's snapshot only. SLO and SLA status and
// rightsizing are not tools: they query Prometheus, which a tool never
// reaches (k8g_slo_status and k8g_rightsize stay reserved in Planned).
func init() {
	for _, d := range []Definition{selectTool(), correlateTool(), whyDownTool()} {
		MustRegister(d)
	}
}

// selectionKinds are the kinds a selection tool may name (the kinds 'k8g
// select' knows, without Secret and Event).
var selectionKinds = []string{"pod", "deployment", "replicaset", "statefulset", "daemonset", "job", "cronjob", "service", "endpointslice", "configmap", "persistentvolumeclaim", "persistentvolume", "node", "networkpolicy", "ingress", "horizontalpodautoscaler", "poddisruptionbudget"}

// selectionParams are the selection flags of 'k8g select', bounded.
func selectionParams() []Param {
	return []Param{
		namespaceParam(),
		{Name: "kind", Kind: String, Enum: selectionKinds, Description: "Kind of the members (default pod)"},
		{Name: "status", Kind: String, Enum: correlate.Statuses, Description: "Only members in this state"},
		{Name: "owner", Kind: String, MaxLen: 320, pattern: targetShape, Description: "Members owned by this workload, as [namespace/]kind/name, e.g. my-namespace/deployment/my-app",
			check: func(v string) error {
				_, _, _, err := domain.ParseTarget(v)
				return err
			},
			namespaceOf: func(v string) string {
				ns, _, _, _ := domain.ParseTarget(v)
				return ns
			}},
		{Name: "name", Kind: String, MaxLen: 64, pattern: wordsShape, Description: "Search words in the member names"},
		limitParam(20, 40),
	}
}

// selection runs the selection a's arguments describe.
func selection(rc *RunContext, a Args) (correlate.Selection, error) {
	q := correlate.Query{Namespace: a.Str("namespace"), Status: a.Str("status"), Name: a.Str("name"), Limit: a.Int("limit")}
	if k := a.Str("kind"); k != "" {
		q.Kinds = []string{k}
	}
	if o := a.Str("owner"); o != "" {
		ns, kind, name, _ := domain.ParseTarget(o)
		q.Owner = kind + "/" + name
		if ns != "" {
			q.Owner = ns + "/" + q.Owner
		}
	}
	sel, err := correlate.Select(rc.Env.Bundle, rc.Env.Report, q)
	if errors.Is(err, correlate.ErrInvalid) {
		return sel, fmt.Errorf("the selection is not valid: %s", err.Error())
	}
	return sel, err
}

// selectCommand is the 'k8g select' command of a's arguments.
func selectCommand(verb string, a Args) string {
	parts := []string{"k8g", verb}
	if ns := a.Str("namespace"); ns != "" {
		parts = append(parts, "-n", ns)
	}
	for _, f := range []string{"kind", "status", "owner", "name"} {
		if v := a.Str(f); v != "" {
			parts = append(parts, "--"+f, v)
		}
	}
	return strings.Join(parts, " ")
}

func counts(cs []correlate.Count) string {
	var out []string
	for _, c := range cs {
		out = append(out, fmt.Sprintf("%s %d", c.Value, c.Members))
	}
	return strings.Join(out, ", ")
}

// summaryLines are sum as text: kinds, names and counts only, never a
// UID or resource version.
func summaryLines(sum correlate.Summary) []string {
	var out []string
	add := func(name, text string) {
		if text != "" {
			out = append(out, name+": "+text)
		}
	}
	add("states", counts(sum.Statuses))
	add("kinds", counts(sum.Kinds))
	add("namespaces", counts(sum.Namespaces))
	add("phases", counts(sum.Phases))
	add("nodes", counts(sum.Nodes))
	add("zones", counts(sum.Zones))
	if sum.Restarts.Members > 0 {
		var top []string
		for _, m := range sum.Restarts.Top {
			top = append(top, fmt.Sprintf("%s %d", refText(m.Ref), m.Count))
		}
		add("restarts", fmt.Sprintf("%d in all over %d members, most %d; top %s", sum.Restarts.Sum, sum.Restarts.Members, sum.Restarts.Max, strings.Join(top, ", ")))
	}
	for _, f := range sum.Findings {
		add("finding", fmt.Sprintf("%s %s on %d members", f.Severity, f.Rule, f.Members))
	}
	for _, e := range sum.Events {
		add("event", fmt.Sprintf("%s (%s) about %d members, %d times, %s to %s", e.Reason, e.Category, e.Members, e.Occurrences, e.First, e.Last))
	}
	for _, v := range sum.Versions {
		add("version", fmt.Sprintf("%s: %d members", v.Name, v.Members))
	}
	for _, c := range sum.Concentrations {
		add("concentration", fmt.Sprintf("%d of %d %s members share %s %s", c.Members, c.Of, c.Status, c.Dimension, c.Value))
	}
	for _, o := range sum.Outliers {
		add("outlier", refText(o.Ref)+": "+o.Reason)
	}
	for _, n := range sum.Notes {
		add("note", n)
	}
	return out
}

func selectTool() Definition {
	return Definition{
		Name:        "k8g_select",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "Select resources of the question's snapshot as 'k8g select' does (by namespace, kind, state, owning workload or name words) and summarize them: counts by state, phase, node and zone, restarts, findings by rule, common events, versions, concentrations of failing members and outliers, then the members.",
		Params:      selectionParams(),
		Command:     "k8g select -n NAMESPACE [--kind K] [--status S] [--owner W] [--name WORDS] -o json",
		CommandFor:  func(a Args) string { return selectCommand("select", a) + " -o json" },
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			sel, err := selection(rc, a)
			if err != nil {
				return Result{}, err
			}
			sum := correlate.Summarize(rc.Env.Bundle, rc.Env.Report, sel)
			r := Result{Refs: sel.Members, Truncated: sel.Truncated}
			r.fact("matching", fmt.Sprint(sel.Total))
			r.fact("listed", fmt.Sprint(len(sel.Members)))
			for _, l := range summaryLines(sum) {
				r.item(l)
			}
			for _, m := range sel.Members {
				r.item("member: " + refText(m))
			}
			return r, nil
		},
	}
}

func correlateTool() Definition {
	params := append(selectionParams(), Param{Name: "with", Kind: String, Required: true, MaxLen: 320, pattern: targetShape,
		Description: "The other resource, as [namespace/]kind/name, e.g. my-namespace/node/node-3 or my-namespace/configmap/my-config",
		check: func(v string) error {
			_, _, _, err := domain.ParseTarget(v)
			return err
		},
		namespaceOf: func(v string) string {
			ns, _, _, _ := domain.ParseTarget(v)
			return ns
		}})
	return Definition{
		Name:        "k8g_correlate",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "Relate a selection of the question's snapshot (as k8g_select) to one other resource, as 'k8g correlate --with' does: what the members share with it (node, ConfigMap, Secret by name, PVC, Service), changes to it before their failures, and how many members each relation covers. Relations and timing, not proof of cause.",
		Params:      params,
		Command:     "k8g correlate -n NAMESPACE [selection flags] --with KIND/NAME -o json",
		CommandFor:  func(a Args) string { return selectCommand("correlate", a) + " --with " + a.Str("with") + " -o json" },
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			sel, err := selection(rc, a)
			if err != nil {
				return Result{}, err
			}
			ns, kind, name, _ := domain.ParseTarget(a.Str("with"))
			with, err := correlate.ParseRef(kind+"/"+name, ns)
			if err != nil {
				return Result{}, fmt.Errorf("with is not valid: %s", err.Error())
			}
			b, rep := rc.Env.Bundle, rc.Env.Report
			c, err := correlate.Correlate(b, rep, sel, with)
			if err != nil {
				return Result{}, err
			}
			r := fromSubject(askq.FromSelection(sel, correlate.Summarize(b, rep, sel), c, b))
			r.Refs = append(r.Refs, sel.Members...)
			r.Truncated = r.Truncated || sel.Truncated
			return r, nil
		},
	}
}

func whyDownTool() Definition {
	return Definition{
		Name:        "k8g_why_down",
		Available:   func(env *Env) bool { return env.Snapshot },
		Description: "Gather what K8G knows about why a workload (or one of its Pods) is down, as workload/why-down does without a model: its Pods by state, the investigation's ranked hypotheses, the change timeline, how the failing Pods differ from the rest and how they relate to Nodes, ConfigMaps, Secrets (by name), PVCs and Services.",
		Params:      []Param{targetParam(true, "The workload or Pod,")},
		Command:     "k8g ask workload/why-down TARGET (answered by K8G's rules without a model)",
		CommandFor:  func(a Args) string { return "k8g ask workload/why-down " + a.Str("target") },
		Run: func(ctx context.Context, rc *RunContext, a Args) (Result, error) {
			ns, kind, name := targetOf(a)
			ref := domain.ResourceRef{Kind: kind, Namespace: ns, Name: name}
			if k, ok := correlate.CanonicalKind(kind); ok {
				ref.Kind = k
			}
			if ref.Namespace == "" && ref.Kind != "Node" && rc.Env.Bundle.Namespace != "*" && !strings.Contains(rc.Env.Bundle.Namespace, ",") {
				ref.Namespace = rc.Env.Bundle.Namespace
			}
			b, rep := rc.Env.Bundle, rc.Env.Report
			workload, ok := correlate.Workload(b, ref)
			if !ok {
				return Result{Note: "no such workload or Pod in the snapshot"}, nil
			}
			var inv *domain.Investigation
			if rc.Env.Investigate != nil {
				target := workload.Kind + "/" + workload.Name
				if workload.Namespace != "" {
					target = workload.Namespace + "/" + target
				}
				if ir, err := rc.Env.Investigate(ctx, target); err == nil && ir.Investigation != nil {
					inv = ir.Investigation
				}
			}
			w, err := askq.NewWhyDown(b, rep, ref, inv)
			if err != nil {
				return Result{}, err
			}
			return fromSubject(askq.FromWhyDown(w, b)), nil
		},
	}
}
