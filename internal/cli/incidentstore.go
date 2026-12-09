package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// incidentsListCommand and incidentsShowCommand are FALTA.md section 14's
// "incidentes com list/show" CLI items, backed by internal/incidentstore's
// persisted lifecycle history -- distinct from the parent "incidents"
// command's own one-shot snapshot grouping, which never requires a
// database.
func incidentsListCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, cluster, namespace, lifecycle string
	var limit int
	cmd := &cobra.Command{Use: "list", Short: "List persisted incidents from a --db file written by 'incidents --db'", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dbPath == "" {
			return fail(2, "incidents list requires --db")
		}
		store, err := incidentstore.Open(dbPath)
		if err != nil {
			return fail(1, "cannot open incidents database: "+err.Error())
		}
		defer store.Close()
		records, err := store.List(cmd.Context(), incidentstore.ListFilter{Cluster: cluster, Namespace: namespace, Lifecycle: lifecycle, Limit: limit})
		if err != nil {
			return fail(1, "cannot list incidents: "+err.Error())
		}
		return renderIncidentRecords(out, records, *output)
	}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'incidents --db'")
	cmd.Flags().StringVar(&cluster, "cluster", "", "Filter by cluster identity")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Filter by namespace scope (empty matches the all-namespaces \"*\" scope exactly, not every namespace)")
	cmd.Flags().StringVar(&lifecycle, "lifecycle", "", "Filter by lifecycle: open or resolved (empty matches both)")
	cmd.Flags().IntVar(&limit, "limit", 100, "Maximum rows, most recently seen first (capped at 1000)")
	return cmd
}

func incidentsShowCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, id string
	cmd := &cobra.Command{Use: "show", Short: "Show one persisted incident's full record by ID", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dbPath == "" || id == "" {
			return fail(2, "incidents show requires --db and --id")
		}
		store, err := incidentstore.Open(dbPath)
		if err != nil {
			return fail(1, "cannot open incidents database: "+err.Error())
		}
		defer store.Close()
		record, err := store.Get(cmd.Context(), id)
		if err != nil {
			return fail(3, "incident not found: "+err.Error())
		}
		return renderIncidentRecords(out, []incidentstore.Record{record}, *output)
	}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'incidents --db'")
	cmd.Flags().StringVar(&id, "id", "", "Incident ID (from 'incidents list' or an 'incidents --db' run's own output)")
	return cmd
}

func renderIncidentRecords(out io.Writer, records []incidentstore.Record, format string) error {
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
	fmt.Fprintln(w, "ID\tLIFECYCLE\tSEVERITY\tRESOURCE\tOCCURRENCES\tFIRST SEEN\tLAST SEEN")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s/%s\t%d\t%s\t%s\n", r.ID, r.Lifecycle, r.Severity, r.ResourceKind, r.ResourceName, r.Occurrences, r.FirstSeen.Format("2006-01-02T15:04:05Z"), r.LastSeen.Format("2006-01-02T15:04:05Z"))
	}
	return w.Flush()
}
