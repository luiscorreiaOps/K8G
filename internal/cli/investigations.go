package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
)

// investigationsCommand shows the investigation history that 'investigate
// --db' and 'watch --db --investigate' append to: every recorded hypothesis
// and plan for one incident ID.
func investigationsCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "investigations", Short: "Inspect persisted investigation history, by incident ID",
		Long: `Read the investigation history saved in an incidents database: the
hypotheses, plans and stop reason of every investigation of an incident.
Runs of 'k8g investigate --db' and 'k8g watch --db --investigate' add to
it, and nothing is ever overwritten. These commands only read the file and
never contact the cluster.`,
		Example: `# Find an incident ID, then list its investigations
k8g incidents list --db ~/k8g/incidents.db
k8g investigations history --db ~/k8g/incidents.db --incident-id <id>`}

	var db, incidentID string
	var limit int
	history := &cobra.Command{Use: "history", Short: "List the past investigations of one incident",
		Long: `List every saved investigation of one incident, newest first: when it
started, the resource, how many hypotheses it produced and why it
stopped. Use -o json or -o yaml to see the hypotheses and plans
themselves.`,
		Example: `# List the investigations of one incident
k8g investigations history --db ~/k8g/incidents.db --incident-id <id>

# Full hypotheses and plans as JSON
k8g investigations history --db ~/k8g/incidents.db --incident-id <id> -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	history.Flags().StringVar(&db, "db", "", "Incidents database written by 'investigate --db' or 'watch --db' (required)")
	history.Flags().StringVar(&incidentID, "incident-id", "", "Incident ID, from 'k8g incidents list' (required)")
	history.Flags().IntVar(&limit, "limit", 100, "Maximum investigations to show, newest first (at most 1000)")
	root.AddCommand(history)
	return root
}

func renderInvestigationRecords(out io.Writer, records []incidentstore.InvestigationRecord, format string) error {
	if format == "json" {
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(records)
	}
	if format == "yaml" {
		raw, err := json.Marshal(records)
		if err != nil {
			return err
		}
		raw, err = safeYAML(raw)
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
