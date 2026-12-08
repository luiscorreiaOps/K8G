package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/history"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

func compareCommand(out io.Writer, output *string, requireComplete *bool, failOn *string) *cobra.Command {
	var before, after string
	cmd := &cobra.Command{Use: "compare", Short: "Compare two local evidence snapshots without inferring recovery", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if before == "" || after == "" {
			return fail(2, "compare requires --before and --after")
		}
		b, err := evidence.Load(before)
		if err != nil {
			return fail(1, "cannot read before snapshot: "+err.Error())
		}
		a, err := evidence.Load(after)
		if err != nil {
			return fail(1, "cannot read after snapshot: "+err.Error())
		}
		result, err := history.Compare(b, a)
		if err != nil {
			return fail(2, err.Error())
		}
		if err := renderComparison(out, result, *output); err != nil {
			return fail(1, "cannot write comparison")
		}
		if *requireComplete && (result.BeforeStatus != "complete" || result.AfterStatus != "complete") {
			return fail(3, "comparison includes partial collection")
		}
		for _, c := range result.Changes {
			if c.After != nil && (*failOn == "warning" || *failOn == "critical" && c.After.Severity == "critical") {
				return fail(6, "finding threshold triggered")
			}
		}
		return nil
	}}
	cmd.Flags().StringVar(&before, "before", "", "Earlier evidence bundle")
	cmd.Flags().StringVar(&after, "after", "", "Later evidence bundle (same cluster and namespace scope)")
	return cmd
}

func renderComparison(out io.Writer, r history.Comparison, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "yaml" {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "K8G snapshot comparison | before=%s | after=%s\n", r.BeforeStatus, r.AfterStatus)
	fmt.Fprintln(w, "RESOURCE\tSTATE\tRULES BEFORE\tRULES AFTER")
	for _, c := range r.Changes {
		i := c.After
		if i == nil {
			i = c.Before
		}
		var before, after []string
		if c.Before != nil {
			before = c.Before.Rules
		}
		if c.After != nil {
			after = c.After.Rules
		}
		fmt.Fprintf(w, "%s/%s/%s\t%s\t%v\t%v\n", evidence.Safe(i.Resource.Kind), evidence.Safe(i.Resource.Namespace), evidence.Safe(i.Resource.Name), c.State, before, after)
	}
	fmt.Fprintln(w, "Not observed does not mean resolved; partial coverage leaves state unknown.")
	return w.Flush()
}
