package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// investigationsCommand shows the investigation history that 'investigate
// --db' and 'watch --db --investigate' append to: every recorded hypothesis
// and plan for one incident ID.
func investigationsCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "investigations", Short: "Inspect persisted investigation history, by incident ID"}

	var db, incidentID string
	var limit int
	history := &cobra.Command{Use: "history", Short: "List past investigations recorded for one incident ID, most recent first", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if db == "" || incidentID == "" {
			return fail(2, "investigations history requires --db and --incident-id")
		}
		store, err := incidentstore.Open(db)
		if err != nil {
			return fail(1, "cannot open incidents database: "+storageError(err))
		}
		defer store.Close()
		records, err := store.InvestigationHistory(cmd.Context(), incidentID, limit)
		if err != nil {
			return fail(1, "cannot list investigation history: "+err.Error())
		}
		return renderInvestigationRecords(out, records, *output)
	}}
	history.Flags().StringVar(&db, "db", "", "SQLite file written by 'investigate --db' or 'watch --db --investigate'")
	history.Flags().StringVar(&incidentID, "incident-id", "", "Incident ID to look up (see 'k8g incidents list')")
	history.Flags().IntVar(&limit, "limit", 100, "Maximum rows, most recently started first (capped at 1000)")
	root.AddCommand(history)
	return root
}

func renderInvestigationRecords(out io.Writer, records []incidentstore.InvestigationRecord, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(records)
	}
	if format == "yaml" {
		raw, err := json.Marshal(records)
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
	w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tINCIDENT ID\tRESOURCE\tSTARTED\tHYPOTHESES\tSTOP REASON")
	for _, r := range investigationRows(records) {
		fmt.Fprintf(w, "%s\t%s\t%s/%s\t%s\t%d\t%s\n", r.ID, r.IncidentID, r.ResourceKind, r.ResourceName, r.StartedAt.Format("2006-01-02T15:04:05Z"), len(r.Investigation.Hypotheses), r.Investigation.StopReason)
	}
	return w.Flush()
}

// investigationRows orders investigation history newest first, then by ID.
func investigationRows(records []incidentstore.InvestigationRecord) []incidentstore.InvestigationRecord {
	return sortedRows(records, func(a, b incidentstore.InvestigationRecord) int {
		return cmp.Or(b.StartedAt.Compare(a.StartedAt), cmp.Compare(a.ID, b.ID))
	})
}
