package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// selectionFlags are the flags select, correlate and the ask selection
// question share.
type selectionFlags struct {
	selector, owner, node, name, status, refsFile, file string
	kinds, refs                                         []string
	limit                                               int
}

func (f *selectionFlags) register(cmd *cobra.Command, withFile bool) {
	fl := cmd.Flags()
	fl.StringVarP(&f.selector, "selector", "l", "", "Label selector, e.g. app=web or 'tier in (a,b)'")
	fl.StringVar(&f.owner, "owner", "", "Members owned by this workload: Kind/name or namespace/Kind/name")
	fl.StringVar(&f.node, "node", "", "Members running on this Node")
	fl.StringVar(&f.name, "name", "", "Search words in the name; space - _ . / are the same")
	fl.StringVar(&f.status, "status", "", "failing, pending, not-ready, restarting, healthy or with-findings (comma: any of)")
	fl.StringSliceVar(&f.kinds, "kind", nil, "Kinds to select (default Pod; * for every kind)")
	fl.StringArrayVar(&f.refs, "ref", nil, "An explicit member, Kind/name or namespace/Kind/name (repeatable)")
	fl.StringVar(&f.refsFile, "refs-file", "", "A file with one member per line, Kind/name or namespace/Kind/name")
	fl.IntVar(&f.limit, "limit", 0, fmt.Sprintf("Most members kept (default %d, at most %d)", correlate.DefaultLimit, correlate.MaxLimit))
	if withFile {
		fl.StringVar(&f.file, "file", "", "Read a saved evidence file (from scan --export) instead of the cluster")
	}
}

// selectionNamespace is the namespace the selection is limited to: -n when
// given, every namespace of the snapshot otherwise (a live collection
// already reads only -n).
func selectionNamespace(cmd *cobra.Command, cfg *config.Config, all bool) string {
	if all {
		return ""
	}
	if f := cmd.Flag("namespace"); f != nil && f.Changed {
		return cfg.Namespace
	}
	return ""
}

// refNamespace is the namespace a short ref takes: the one -n names (or,
// collecting live, the one collected), else none, which matches the name
// in any namespace.
func refNamespace(cmd *cobra.Command, cfg *config.Config, all bool, file string) string {
	changed := cmd.Flag("namespace") != nil && cmd.Flag("namespace").Changed
	if all || (file != "" && !changed) {
		return ""
	}
	if ns := domain.SplitNamespaces(cfg.Namespace); len(ns) == 1 {
		return ns[0]
	}
	return ""
}

func (f *selectionFlags) query(cmd *cobra.Command, cfg *config.Config, all bool) (correlate.Query, error) {
	q := correlate.Query{Namespace: selectionNamespace(cmd, cfg, all), Kinds: f.kinds, Labels: f.selector, Owner: f.owner, Node: f.node, Name: f.name, Status: f.status, Limit: f.limit}
	if f.owner != "" && strings.Count(f.owner, "/") == 1 && q.Namespace != "" && len(domain.SplitNamespaces(q.Namespace)) == 1 {
		q.Owner = q.Namespace + "/" + f.owner
	}
	defNS := refNamespace(cmd, cfg, all, f.file)
	for _, raw := range f.refs {
		r, err := correlate.ParseRef(raw, defNS)
		if err != nil {
			return q, fail(2, err.Error())
		}
		q.Refs = append(q.Refs, r)
	}
	if f.refsFile != "" {
		content, err := readRefsFile(f.refsFile)
		if err != nil {
			return q, fail(2, "--refs-file: "+err.Error())
		}
		refs, err := correlate.ParseRefs(content, defNS)
		if err != nil {
			return q, fail(2, "--refs-file: "+err.Error())
		}
		q.Refs = append(q.Refs, refs...)
	}
	if len(q.Refs) > correlate.MaxRefs {
		return q, fail(2, fmt.Sprintf("at most %d refs", correlate.MaxRefs))
	}
	return q, nil
}

// readRefsFile reads a regular file (not a link, device or pipe) of at
// most correlate.MaxRefsFileBytes. It is opened without following a link
// and without blocking, and what was opened is checked again (a regular
// file, the same one as checked, within the size cap), so a file swapped
// between the check and the open is refused. Its content is only parsed
// as refs.
func readRefsFile(path string) ([]byte, error) {
	notRegular := errors.New("not a regular file (links, devices and pipes are refused)")
	st, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("cannot read the file")
	}
	if !st.Mode().IsRegular() {
		return nil, notRegular
	}
	fh, err := os.OpenFile(path, os.O_RDONLY|refsFileOpenFlags, 0) // #nosec G304 -- a path the user named, checked before and after the open
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, notRegular
		}
		return nil, errors.New("cannot read the file")
	}
	defer fh.Close()
	opened, err := fh.Stat()
	if err != nil {
		return nil, errors.New("cannot read the file")
	}
	if !opened.Mode().IsRegular() || !os.SameFile(st, opened) {
		return nil, notRegular
	}
	if opened.Size() > correlate.MaxRefsFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", correlate.MaxRefsFileBytes)
	}
	content, err := io.ReadAll(io.LimitReader(fh, correlate.MaxRefsFileBytes+1))
	if err != nil {
		return nil, errors.New("cannot read the file")
	}
	if len(content) > correlate.MaxRefsFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", correlate.MaxRefsFileBytes)
	}
	return content, nil
}

// loadSnapshot reads --file or collects, and analyzes the snapshot as
// scan does.
func loadSnapshot(ctx context.Context, file string, collect func(context.Context) (domain.Bundle, error)) (*console.Snapshot, error) {
	if file != "" {
		b, err := evidence.Load(file)
		if err != nil {
			return nil, fail(bundleExit(err), "cannot read evidence bundle: "+err.Error())
		}
		return console.Analyze(b, 0, nil), nil
	}
	b, err := collect(ctx)
	if err != nil {
		return nil, err
	}
	return console.Analyze(b, 0, nil), nil
}

func selectError(err error) error {
	if errors.Is(err, correlate.ErrInvalid) {
		return fail(2, err.Error())
	}
	if errors.Is(err, correlate.ErrEmpty) {
		return fail(3, "nothing matches the selection")
	}
	return err
}

// selectOutput is select's -o json|yaml document
// (schemas/selection.v1alpha1.json).
type selectOutput struct {
	SchemaVersion string                `json:"schemaVersion"`
	Kind          string                `json:"kind"`
	Cluster       string                `json:"cluster"`
	Namespace     string                `json:"namespace"`
	Selection     correlate.Selection   `json:"selection"`
	Rows          []correlate.Row       `json:"rows"`
	Summary       correlate.Summary     `json:"summary"`
	Comparison    *correlate.Comparison `json:"comparison,omitempty"`
}

// correlateOutput is correlate's -o json|yaml document
// (schemas/correlation.v1alpha1.json).
type correlateOutput struct {
	SchemaVersion string                `json:"schemaVersion"`
	Kind          string                `json:"kind"`
	Cluster       string                `json:"cluster"`
	Namespace     string                `json:"namespace"`
	Selection     correlate.Selection   `json:"selection"`
	Correlation   correlate.Correlation `json:"correlation"`
}

func selectCommand(out io.Writer, output *string, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	f := &selectionFlags{}
	var compare bool
	var rows, page int
	cmd := &cobra.Command{
		Use:   "select",
		Short: "Select a set of resources and summarize it: statuses, nodes, restarts, findings, versions",
		Long: `Selects a set of resources from one snapshot and tells you what they
have in common: statuses, phases, restarts, Nodes and zones, findings by
rule, Events, ages, versions and images, where the failing ones
concentrate and which members stand out. With --compare it sets them
against the rest of the same workload (or namespace) and shows what
differs, with counts on both sides.

Select with any mix of: a label selector (-l), an owning workload
(--owner), a Node (--node), name search words (--name, where space, -,
_, . and / are the same), a status (--status failing, pending,
not-ready, restarting, healthy, with-findings; several with commas),
kinds (--kind, default Pod) and explicit members (--ref, --refs-file,
one Kind/name or namespace/Kind/name per line). Every flag given must
hold.

Members print as a table, a page at a time (--rows, --page; -o json
has them all). Labels are collected hashed, so numeric selector
operators (gt, lt) are refused. Nothing is changed in the cluster.
Exit code 3 means nothing matched; 2 a bad flag. See
docs/correlate.md.`,
		Example: `# The 50 failing Pods of checkout, and what they share
k8g select -n shop -l app=checkout --status failing
# How do they differ from the other 450?
k8g select -n shop --owner deployment/checkout --status failing --compare
# Find one Pod among a thousand by name words
k8g select -n shop --name "exemple pod"
# An explicit list, from a saved snapshot, as JSON
k8g select --file snapshot.json --refs-file chosen.txt -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if rows < 0 || page < 1 {
				return fail(2, "--rows must be 0 or more and --page 1 or more")
			}
			q, err := f.query(cmd, cfg, *all)
			if err != nil {
				return err
			}
			snap, err := loadSnapshot(cmd.Context(), f.file, collect)
			if err != nil {
				return err
			}
			b, r := snap.Bundle, snap.Report
			sel, err := correlate.Select(b, r, q)
			if err != nil {
				return selectError(err)
			}
			doc := selectOutput{SchemaVersion: domain.Version, Kind: "Selection", Cluster: evidence.Safe(b.Cluster), Namespace: evidence.Safe(b.Namespace), Selection: sel, Summary: correlate.Summarize(b, r, sel)}
			if compare && sel.Total > 0 {
				c := correlate.Compare(b, r, sel)
				doc.Comparison = &c
			}
			switch *output {
			case "json", "yaml":
				doc.Rows = correlate.Rows(b, r, sel, 0, len(sel.Members))
				if err := writeStructured(out, *output, doc); err != nil {
					return err
				}
			default:
				offset, n := 0, len(sel.Members)
				if rows > 0 {
					offset, n = (page-1)*rows, rows
				}
				doc.Rows = correlate.Rows(b, r, sel, offset, n)
				if err := renderSelection(out, doc, offset, rows, page); err != nil {
					return err
				}
			}
			if sel.Total == 0 {
				return fail(3, "nothing matches the selection")
			}
			return nil
		},
	}
	f.register(cmd, true)
	cmd.Flags().BoolVar(&compare, "compare", false, "Also compare the selection with the rest of its workload or namespace")
	cmd.Flags().IntVar(&rows, "rows", 50, "Members per page in the table (0: all)")
	cmd.Flags().IntVar(&page, "page", 1, "Which page of members to print")
	return cmd
}

func correlateCommand(out io.Writer, output *string, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	f := &selectionFlags{}
	var with string
	var window time.Duration
	cmd := &cobra.Command{
		Use:   "correlate --with KIND/NAME",
		Short: "Relate a selected set of resources to one other resource: shared Node, mounts, policy, image, timing",
		Long: `Selects a set of resources (the same flags as 'k8g select') and
relates it to one other resource named with --with: a Node, a Service,
a ConfigMap, a Secret (by name only), a PVC, a NetworkPolicy, a
database Deployment or any workload or Pod.

Structural relations: the members run on that Node, or on Nodes where
its Pods run; the Service or NetworkPolicy selects them; they mount the
ConfigMap, Secret or PVC; it owns them; NetworkPolicy allows or denies
traffic to it and back (from 'k8g reach'); they run its image or
version. Timing: its changes (rollouts, scaling, Node conditions,
evictions, creation) and Events within --window before the members'
failures, stated as "N minutes before", and when it failed itself.

Each relation says how many members it holds for ("31 of 50 members")
and the evidence behind it. These are relations and timing, never a
cause. When nothing relates, the output says what was checked and what
the snapshot cannot show. Exit code 3 means nothing matched the
selection; 2 a bad flag. See docs/correlate.md.`,
		Example: `# Do the failing checkout Pods share the db Deployment's Nodes, or its policy?
k8g correlate -n shop -l app=checkout --status failing --with deployment/db
# Did the ConfigMap change right before they failed?
k8g correlate -n shop --owner deployment/checkout --status failing --with configmap/checkout-config
# The members against one Node, from a saved snapshot
k8g correlate --file snapshot.json --node node-3 --with node/node-3 -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if with == "" {
				return fail(2, "--with names the other resource: Kind/name or namespace/Kind/name")
			}
			if err := changes.ValidateWindow(window); err != nil {
				return fail(2, "--window: "+err.Error())
			}
			// A short --with without -n takes the members' namespace.
			ns := ""
			if cmd.Flag("namespace") != nil && cmd.Flag("namespace").Changed {
				ns = refNamespace(cmd, cfg, *all, f.file)
			}
			ref, err := correlate.ParseRef(with, ns)
			if err != nil {
				return fail(2, "--with: "+err.Error())
			}
			q, err := f.query(cmd, cfg, *all)
			if err != nil {
				return err
			}
			snap, err := loadSnapshot(cmd.Context(), f.file, collect)
			if err != nil {
				return err
			}
			b, r := snap.Bundle, snap.Report
			sel, err := correlate.Select(b, r, q)
			if err != nil {
				return selectError(err)
			}
			c, err := correlate.CorrelateWithin(b, r, sel, ref, window)
			if err != nil {
				return selectError(err)
			}
			doc := correlateOutput{SchemaVersion: domain.Version, Kind: "Correlation", Cluster: evidence.Safe(b.Cluster), Namespace: evidence.Safe(b.Namespace), Selection: sel, Correlation: c}
			switch *output {
			case "json", "yaml":
				return writeStructured(out, *output, doc)
			}
			return renderCorrelation(out, doc)
		},
	}
	f.register(cmd, true)
	cmd.Flags().StringVar(&with, "with", "", "The other resource: Kind/name or namespace/Kind/name (required)")
	cmd.Flags().DurationVar(&window, "window", correlate.DefaultWindow, "How far before the members' failures a change counts (1m to 24h)")
	return cmd
}

// statusRole colors a status word.
func statusRole(s string) tui.Role {
	switch s {
	case correlate.StatusFailing:
		return tui.Critical
	case correlate.StatusPending, correlate.StatusNotReady, correlate.StatusRestarting, correlate.StatusWithFindings:
		return tui.Warning
	case correlate.StatusHealthy:
		return tui.OK
	}
	return tui.Meta
}

func renderSelection(out io.Writer, doc selectOutput, offset, rows, page int) error {
	v := newReportView(out)
	sel, sum := doc.Selection, doc.Summary
	facts := []string{fmt.Sprintf("%d %s", sel.Total, pluralWord(sel.Total, "member", "members")), "read-only"}
	if sel.Truncated {
		facts = append(facts, fmt.Sprintf("first %d kept (--limit)", len(sel.Members)))
	}
	v.title("select", scopeLabel(doc.Namespace), facts...)
	g := v.caps.G()
	for _, u := range sel.Unresolved {
		v.wrapped(3, 2, tui.Warning, "! not in this snapshot: "+correlate.FormatRef(u))
	}
	if sel.Total == 0 {
		v.heading("Members")
		v.wrapped(3, 0, tui.Meta, "Nothing matches the selection. Check the namespace (-n, -A), the label selector and the status.")
		return v.flush(out)
	}
	v.heading(fmt.Sprintf("Members (%d)", len(sel.Members)))
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "KIND\tNAMESPACE\tNAME\tNODE\tSTATUS\tRESTARTS")
		for _, r := range doc.Rows {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", evidence.Safe(r.Ref.Kind), orDash(evidence.Safe(r.Ref.Namespace)), evidence.Safe(r.Ref.Name), orDash(evidence.Safe(r.Node)), strings.Join(r.Statuses, ","), r.Restarts)
		}
	})
	if rows > 0 && len(sel.Members) > rows {
		last := min(offset+rows, len(sel.Members))
		hint := fmt.Sprintf("rows %d-%d of %d", offset+1, last, len(sel.Members))
		if offset >= len(sel.Members) {
			hint = fmt.Sprintf("page %d is past the last row (%d members)", page, len(sel.Members))
		} else if last < len(sel.Members) {
			hint += fmt.Sprintf("; next: --page %d (or --rows 0 for all, -o json)", page+1)
		}
		v.wrapped(3, 0, tui.Meta, hint)
	}
	v.heading("Summary")
	var st []string
	for _, c := range sum.Statuses {
		if c.Members > 0 {
			st = append(st, v.caps.Paint(statusRole(c.Value), fmt.Sprintf("%s %d", c.Value, c.Members)))
		}
	}
	v.field(3, 10, "status", strings.Join(st, v.sep()))
	v.field(3, 10, "phase", countsText(sum.Phases, 6))
	v.field(3, 10, "nodes", countsText(sum.Nodes, 8))
	if len(sum.Zones) > 0 {
		v.field(3, 10, "zones", countsText(sum.Zones, 6))
	}
	restarts := fmt.Sprintf("%d in all, %d members restarted, most %d", sum.Restarts.Sum, sum.Restarts.Members, sum.Restarts.Max)
	if len(sum.Restarts.Top) > 0 {
		restarts += " (" + evidence.Safe(sum.Restarts.Top[0].Ref.Name) + ")"
	}
	v.field(3, 10, "restarts", restarts)
	if sum.Age.Known > 0 {
		v.field(3, 10, "created", fmt.Sprintf("%s to %s, median %s", sum.Age.Oldest, sum.Age.Newest, sum.Age.Median))
	}
	for _, ver := range sum.Versions {
		text := fmt.Sprintf("%s: %d members", ver.Name, ver.Members)
		if len(ver.Images) > 0 {
			text += ", " + strings.Join(ver.Images, " ")
		}
		v.field(3, 10, "version", evidence.Safe(text))
	}
	if len(sum.Findings) > 0 {
		v.heading("Findings on the members")
		for _, fc := range sum.Findings {
			mark, role := v.severityMark(fc.Severity)
			v.line("   " + v.caps.Paint(role, mark+" "+fc.Severity) + strings.Repeat(" ", max(0, len("critical")-len(fc.Severity))) + "  " + v.caps.Paint(tui.Rule, fc.Rule) + v.caps.Paint(tui.Meta, fmt.Sprintf("  %d %s", fc.Members, pluralWord(fc.Members, "member", "members"))))
		}
	}
	if len(sum.Events) > 0 {
		v.heading("Events about the members")
		for _, e := range sum.Events {
			text := fmt.Sprintf("%s (%s): %d members, %d occurrences", e.Reason, orDash(e.Category), e.Members, e.Occurrences)
			if e.First != "" {
				text += fmt.Sprintf(", %s to %s", e.First, e.Last)
			}
			v.wrapped(3, 2, tui.Plain, evidence.Safe(text))
		}
	}
	if len(sum.Concentrations) > 0 || len(sum.Outliers) > 0 {
		v.heading("Stands out")
		for _, c := range sum.Concentrations {
			v.wrapped(3, 2, tui.Warning, fmt.Sprintf("%s %d of %d %s members share %s %s", g.Dot, c.Members, c.Of, c.Status, c.Dimension, evidence.Safe(c.Value)))
		}
		for _, o := range sum.Outliers {
			v.wrapped(3, 2, tui.Plain, g.Dot+" "+correlate.FormatRef(o.Ref)+": "+evidence.Safe(o.Reason))
		}
	}
	if c := doc.Comparison; c != nil {
		heading := fmt.Sprintf("Compared with the rest (%d selected, %d rest)", c.Selected, c.Rest)
		if c.Excluded > 0 {
			heading = fmt.Sprintf("Compared with the rest (%d selected, %d rest, %d matching left out by --limit)", c.Selected, c.Rest, c.Excluded)
		}
		v.heading(heading)
		v.wrapped(3, 0, tui.Meta, "Within "+strings.Join(c.Scope, ", ")+fmt.Sprintf("; restarts per member %.2f selected, %.2f rest. Differences, not causes.", c.SelectedRestarts.Mean, c.RestRestarts.Mean))
		shown := 0
		v.block(func(w io.Writer) {
			fmt.Fprintln(w, "DIMENSION\tVALUE\tSELECTED\tREST\t")
			for _, d := range c.Differences {
				if !d.Notable && shown >= 10 {
					break
				}
				shown++
				mark := ""
				if d.Notable {
					mark = "notable"
				}
				fmt.Fprintf(w, "%s\t%s\t%d (%.0f%%)\t%d (%.0f%%)\t%s\n", d.Dimension, evidence.Safe(d.Value), d.Selected, d.SelectedShare*100, d.Rest, d.RestShare*100, mark)
			}
		})
		for _, n := range c.Notes {
			v.wrapped(3, 2, tui.Meta, n)
		}
	}
	for _, n := range sum.Notes {
		v.wrapped(3, 2, tui.Meta, "note: "+n)
	}
	v.line("")
	return v.flush(out)
}

func countsText(cs []correlate.Count, max int) string {
	var parts []string
	for i, c := range cs {
		if i == max {
			parts = append(parts, fmt.Sprintf("+%d more", len(cs)-max))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", evidence.Safe(c.Value), c.Members))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func renderCorrelation(out io.Writer, doc correlateOutput) error {
	v := newReportView(out)
	c := doc.Correlation
	g := v.caps.G()
	facts := []string{fmt.Sprintf("%d %s", c.Members, pluralWord(c.Members, "member", "members")), "window " + c.Window, "relations and timing, not causes"}
	v.title("correlate", v.resource(c.With), facts...)
	if !c.WithObserved {
		v.wrapped(3, 2, tui.Meta, "not in the snapshot; relations are read from the members' side")
	}
	for _, s := range c.WithState {
		v.wrapped(3, 2, tui.Meta, evidence.Safe(s))
	}
	for _, f := range c.WithFindings {
		mark, role := v.severityMark(f.Severity)
		v.line("   " + v.caps.Paint(role, mark+" "+f.Severity) + "  " + v.caps.Paint(tui.Rule, f.Rule) + v.caps.Paint(tui.Meta, "  on "+correlate.FormatRef(f.Sample[0])))
	}
	if c.FailingMembers > 0 {
		v.wrapped(3, 2, tui.Meta, fmt.Sprintf("%d of %d members have a dated failure signal, from %s to %s.", c.FailingMembers, c.Members, c.FirstFailureAt, c.LastFailureAt))
	}
	v.heading(fmt.Sprintf("Relations (%d)", len(c.Relations)))
	if c.NoRelation {
		v.line("   " + v.caps.Paint(tui.Meta, g.Dot) + " No relation found between the members and " + v.resource(c.With) + ".")
	}
	for _, r := range c.Relations {
		role := tui.Info
		if r.Type == correlate.TypeTiming {
			role = tui.Warning
		}
		if r.Verdict == "denied" {
			role = tui.Critical
		}
		v.line("")
		v.line("   " + v.caps.Paint(role, g.Dot) + " " + v.caps.Paint(tui.Keyword, r.Kind) + v.caps.Paint(tui.Meta, "  "+r.Coverage+v.sep()+r.Type))
		v.wrapped(5, 2, tui.Plain, evidence.Safe(r.Summary))
		if len(r.Sample) > 0 {
			var names []string
			for _, s := range r.Sample[:min(5, len(r.Sample))] {
				names = append(names, evidence.Safe(s.Name))
			}
			more := ""
			if r.Holds > len(names) {
				more = fmt.Sprintf(" and %d more", r.Holds-len(names))
			}
			v.wrapped(5, 2, tui.Meta, "e.g. "+strings.Join(names, ", ")+more)
		}
		v.wrapped(5, 2, tui.Meta, fmt.Sprintf("%d %s behind it (-o json lists them)", len(r.EvidenceRefs), pluralWord(len(r.EvidenceRefs), "evidence record", "evidence records")))
	}
	v.heading("Checked")
	for _, s := range c.Checked {
		v.wrapped(3, 2, tui.Plain, g.Check+" "+evidence.Safe(s))
	}
	if len(c.NotObservable) > 0 {
		v.heading("Not observable")
		for _, s := range c.NotObservable {
			v.wrapped(3, 2, tui.Meta, "! "+evidence.Safe(s))
		}
	}
	v.line("")
	return v.flush(out)
}
