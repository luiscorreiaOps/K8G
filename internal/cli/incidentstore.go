package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// incidentsListCommand and incidentsShowCommand provide list/show access
// to internal/incidentstore's persisted lifecycle history -- distinct from
// the parent "incidents" command's own one-shot snapshot grouping, which
// never requires a database.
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

// incidentsExportCommand reads back the Evidence Vault bundle that
// produced an incident's latest observation -- the path recorded as
// Record.SnapshotPath by 'incidents --db --export' or 'watch --db
// --store-dir' (see incidentstore.Store.Upsert) -- and writes the full
// domain.Bundle it names. Nothing here re-derives or filters evidence:
// this is exactly the same bundle 'replay'/'incidents --file' would read,
// just located by incident ID instead of a path the operator already
// has to hand.
func incidentsExportCommand(out io.Writer) *cobra.Command {
	var dbPath, id, vaultKeyFile, expectCluster, outFile string
	cmd := &cobra.Command{Use: "export", Short: "Export the Evidence Vault bundle recorded for one persisted incident's latest observation", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dbPath == "" || id == "" {
			return fail(2, "incidents export requires --db and --id")
		}
		db, err := incidentstore.Open(dbPath)
		if err != nil {
			return fail(1, "cannot open incidents database: "+err.Error())
		}
		defer db.Close()
		record, err := db.Get(cmd.Context(), id)
		if err != nil {
			return fail(3, "incident not found: "+err.Error())
		}
		if record.SnapshotPath == "" {
			return fail(3, "no evidence snapshot was ever recorded for this incident; re-run its collection with 'incidents --db --export' or 'watch --db --store-dir'")
		}
		var b domain.Bundle
		if vaultKeyFile != "" {
			key, kerr := store.LoadVaultKey(vaultKeyFile)
			if kerr != nil {
				return fail(2, "cannot load vault key: "+kerr.Error())
			}
			b, err = store.OpenVault(record.SnapshotPath, key, expectCluster)
		} else {
			b, err = evidence.Load(record.SnapshotPath)
		}
		if err != nil {
			return fail(1, "cannot read evidence snapshot "+record.SnapshotPath+": "+err.Error())
		}
		raw, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			return fail(1, "cannot encode evidence bundle")
		}
		raw = append(raw, '\n')
		if outFile == "" {
			_, err = out.Write(raw)
			return err
		}
		return os.WriteFile(outFile, raw, 0600)
	}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'incidents --db'/'watch --db'")
	cmd.Flags().StringVar(&id, "id", "", "Incident ID (from 'incidents list' or an 'incidents --db' run's own output)")
	cmd.Flags().StringVar(&vaultKeyFile, "vault-key-file", "", "Evidence Vault AES-256 key file -- required when the recorded snapshot is an encrypted *.json.enc bundle")
	cmd.Flags().StringVar(&expectCluster, "expect-cluster", "", "Reject a decrypted snapshot whose own Cluster does not match this; empty skips this extra scope check")
	cmd.Flags().StringVar(&outFile, "out", "", "Write the bundle to this file instead of stdout")
	return cmd
}

// remediationsListCommand and remediationsShowCommand read back the
// plans/results history internal/cli/remediate.go's --db flag persists.
func remediationsListCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, namespace, name, status, incidentID string
	var limit int
	cmd := &cobra.Command{Use: "list", Short: "List persisted remediation attempts from a --db file written by 'lab-remediate preflight|execute --db'", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dbPath == "" {
			return fail(2, "remediations list requires --db")
		}
		store, err := incidentstore.Open(dbPath)
		if err != nil {
			return fail(1, "cannot open remediation database: "+err.Error())
		}
		defer store.Close()
		records, err := store.ListRemediations(cmd.Context(), incidentstore.RemediationFilter{ResourceNamespace: namespace, ResourceName: name, Status: status, IncidentID: incidentID, Limit: limit})
		if err != nil {
			return fail(1, "cannot list remediations: "+err.Error())
		}
		return renderRemediationRecords(out, records, *output)
	}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'lab-remediate preflight|execute --db'")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Filter by target resource namespace")
	cmd.Flags().StringVar(&name, "name", "", "Filter by target resource name")
	cmd.Flags().StringVar(&status, "status", "", "Filter by Result.Status (e.g. denied, applied, verification-failed)")
	cmd.Flags().StringVar(&incidentID, "incident-id", "", "Filter by the incident ID the remediation plan was drafted against (advisory bookkeeping, set via 'plan ... --incident-id')")
	cmd.Flags().IntVar(&limit, "limit", 100, "Maximum rows, most recently started first (capped at 1000)")
	return cmd
}

func remediationsShowCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, planID string
	cmd := &cobra.Command{Use: "show", Short: "Show one persisted remediation's full plan and result by plan ID", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if dbPath == "" || planID == "" {
			return fail(2, "remediations show requires --db and --plan-id")
		}
		store, err := incidentstore.Open(dbPath)
		if err != nil {
			return fail(1, "cannot open remediation database: "+err.Error())
		}
		defer store.Close()
		record, err := store.GetRemediation(cmd.Context(), planID)
		if err != nil {
			return fail(3, "remediation not found: "+err.Error())
		}
		return renderRemediationRecords(out, []incidentstore.RemediationRecord{record}, *output)
	}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'lab-remediate preflight|execute --db'")
	cmd.Flags().StringVar(&planID, "plan-id", "", "Plan ID (from 'remediations list' or the plan's own 'id' field)")
	return cmd
}

func renderRemediationRecords(out io.Writer, records []incidentstore.RemediationRecord, format string) error {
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
	fmt.Fprintln(w, "PLAN ID\tOPERATION\tRESOURCE\tSTATUS\tSTAGE\tSTARTED\tINCIDENT ID")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n", r.PlanID, r.Operation, r.ResourceKind, r.ResourceName, r.Status, r.Stage, r.StartedAt.Format("2006-01-02T15:04:05Z"), r.IncidentID)
	}
	return w.Flush()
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
	fmt.Fprintln(w, "ID\tLIFECYCLE\tSEVERITY\tRESOURCE\tOCCURRENCES\tFIRST SEEN\tLAST SEEN\tSNAPSHOT")
	for _, r := range records {
		snapshot := r.SnapshotPath
		if snapshot == "" {
			snapshot = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s/%s\t%d\t%s\t%s\t%s\n", r.ID, r.Lifecycle, r.Severity, r.ResourceKind, r.ResourceName, r.Occurrences, r.FirstSeen.Format("2006-01-02T15:04:05Z"), r.LastSeen.Format("2006-01-02T15:04:05Z"), snapshot)
	}
	return w.Flush()
}
