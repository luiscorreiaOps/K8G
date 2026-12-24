package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
)

// incidentsListCommand and incidentsShowCommand read internal/incidentstore's
// persisted lifecycle history; the parent "incidents" command needs no
// database.
func incidentsListCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, cluster, namespace, lifecycle, since, until string
	var limit int
	cmd := &cobra.Command{Use: "list", Short: "List incidents saved in an incidents database",
		Long: `List incidents saved by 'k8g incidents --db', 'k8g watch --db' or a webhook
receiver, most recently seen first, with their lifecycle (open or
resolved), severity and how often they were seen. Filter by cluster, scan
scope, lifecycle and time. The command only reads the database.

The namespace filter matches the scope a scan ran with exactly: a
namespace, a comma-separated list, or * for an all-namespaces (-A) scan.`,
		Example: `# Every saved incident, newest first
k8g incidents list --db ~/k8g/incidents.db

# Open incidents of the last 24 hours in one namespace
k8g incidents list --db ~/k8g/incidents.db --lifecycle open \
  --namespace shop --since 24h

# Incidents from all-namespaces scans, as JSON
k8g incidents list --db ~/k8g/incidents.db --namespace '*' -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dbPath == "" {
				return fail(2, "incidents list requires --db")
			}
			from, to, err := timeWindow(since, until, time.Now())
			if err != nil {
				return fail(2, err.Error())
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			records, err := store.List(cmd.Context(), incidentstore.ListFilter{Cluster: cluster, Namespace: namespace, Lifecycle: lifecycle, Since: from, Until: to, Limit: limit})
			if err != nil {
				return fail(1, "cannot list incidents: "+err.Error())
			}
			return renderIncidentRecords(out, records, *output)
		}}
	cmd.Flags().StringVar(&dbPath, "db", "", "Incidents database written by --db (required)")
	cmd.Flags().StringVar(&cluster, "cluster", "", "Show only incidents from this cluster identity hash (the \"cluster\" value in -o json)")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Show only incidents from scans of this exact scope, e.g. shop or * for -A")
	cmd.Flags().StringVar(&lifecycle, "lifecycle", "", "Show only open or only resolved incidents")
	cmd.Flags().IntVar(&limit, "limit", 100, "Maximum rows, most recently seen first (at most 1000)")
	cmd.Flags().StringVar(&since, "since", "", "Only incidents seen since this time (RFC 3339) or duration ago, e.g. 36h or 7d")
	cmd.Flags().StringVar(&until, "until", "", "Only incidents first seen before this time (RFC 3339) or duration ago")
	return cmd
}

func incidentsShowCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, id string
	cmd := &cobra.Command{Use: "show", Short: "Show one saved incident in full",
		Long: `Print the stored record of one incident: its resource, severity,
lifecycle, when it was first and last seen, how often, and its snapshot.
Use -o json or -o yaml for every field, including the findings it groups.
The command only reads the database; exit code 3 means the ID was not
found.`,
		Example: `# Show one incident
k8g incidents show --db ~/k8g/incidents.db --id <id>

# Every field as YAML
k8g incidents show --db ~/k8g/incidents.db --id <id> -o yaml`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dbPath == "" || id == "" {
				return fail(2, "incidents show requires --db and --id")
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			record, err := store.Get(cmd.Context(), id)
			if err != nil {
				return fail(3, "incident not found: "+err.Error())
			}
			return renderIncidentRecords(out, []incidentstore.Record{record}, *output)
		}}
	cmd.Flags().StringVar(&dbPath, "db", "", "Incidents database written by --db (required)")
	cmd.Flags().StringVar(&id, "id", "", usageIncidentID)
	return cmd
}

// usageIncidentID describes the --id flag of 'incidents show|export'.
const usageIncidentID = "Incident ID, from 'k8g incidents list' or an 'incidents --db' run (required)"

// incidentsExportCommand writes the Evidence Vault bundle recorded as
// Record.SnapshotPath for an incident's latest observation (by 'incidents
// --db --export' or 'watch --db --store-dir'), unfiltered: the same bundle
// 'replay' would read, located by incident ID.
func incidentsExportCommand(out io.Writer) *cobra.Command {
	var dbPath, id, vaultKeyFile, expectCluster, outFile string
	cmd := &cobra.Command{Use: "export", Short: "Write the evidence snapshot saved for an incident",
		Long: `Write the evidence snapshot recorded at an incident's latest observation:
the same bundle 'k8g replay' reads, so you can analyze it offline or hand
it to someone. A snapshot exists only when the scan ran with
'k8g incidents --db --export' or 'k8g watch --db --store-dir'.

Encrypted snapshots (*.json.enc) need the vault key in --vault-key-file.
The bundle goes to standard output, or to the new private (0600) file
named by --out; an existing file or link there is never replaced.`,
		Example: `# Save an incident's snapshot and replay it offline
k8g incidents export --db ~/k8g/incidents.db --id <id> --out incident.json
k8g replay --file incident.json

# Decrypt a vault snapshot, refusing one from another cluster
k8g incidents export --db ~/k8g/incidents.db --id <id> \
  --vault-key-file ~/.config/k8g-keys/vault.key \
  --expect-cluster <cluster-identity> \
  --out incident.json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dbPath == "" || id == "" {
				return fail(2, "incidents export requires --db and --id")
			}
			db, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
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
			if outFile != "" {
				// A new private file only: never follow a planted link or
				// truncate an existing file, which could keep a mode that
				// lets other accounts read a decrypted snapshot.
				if err := evidence.Save(outFile, b); err != nil {
					return fail(1, "cannot write evidence bundle: "+err.Error())
				}
				return nil
			}
			raw, err := json.MarshalIndent(b, "", "  ")
			if err != nil {
				return fail(1, "cannot encode evidence bundle")
			}
			_, err = out.Write(append(evidence.EscapeJSON(raw), '\n'))
			return err
		}}
	cmd.Flags().StringVar(&dbPath, "db", "", "Incidents database written by --db (required)")
	cmd.Flags().StringVar(&id, "id", "", usageIncidentID)
	cmd.Flags().StringVar(&vaultKeyFile, "vault-key-file", "", "Evidence Vault key; required when the snapshot is encrypted (*.json.enc)")
	cmd.Flags().StringVar(&expectCluster, "expect-cluster", "", "Refuse a decrypted snapshot from any other cluster; takes the cluster identity hash")
	cmd.Flags().StringVar(&outFile, "out", "", "Write the bundle to this new private (0600) file instead of standard output; never replaces an existing file")
	return cmd
}

// usageRemediationDB describes the --db flag of 'lab-remediate list|show'.
const usageRemediationDB = "Database written by 'lab-remediate preflight|execute --db' (required)"

// remediationsListCommand and remediationsShowCommand read the plan/result
// history persisted by remediate's --db flag.
func remediationsListCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, namespace, name, status, incidentID string
	var limit int
	cmd := &cobra.Command{Use: "list", Short: "List saved remediation attempts",
		Long: `List remediation attempts saved by 'k8g lab-remediate preflight --db' or
'lab-remediate execute --db', most recently started first, with their
target and result status. Filter by target, status or the incident the
plan was drafted for. The command only reads the database.`,
		Example: `# Every saved attempt, newest first
k8g lab-remediate list --db ~/k8g/incidents.db

# Attempts that were denied, in one namespace
k8g lab-remediate list --db ~/k8g/incidents.db --status denied \
  --namespace shop

# Attempts made for one incident
k8g lab-remediate list --db ~/k8g/incidents.db --incident-id <incident-id>`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	cmd.Flags().StringVar(&dbPath, "db", "", usageRemediationDB)
	cmd.Flags().StringVar(&namespace, "namespace", "", "Show only targets in this namespace")
	cmd.Flags().StringVar(&name, "name", "", "Show only targets with this name")
	cmd.Flags().StringVar(&status, "status", "", "Show only this result status, e.g. denied, applied or verification-failed")
	cmd.Flags().StringVar(&incidentID, "incident-id", "", "Show only plans linked to this incident ID with 'k8g plan --incident-id'")
	cmd.Flags().IntVar(&limit, "limit", 100, "Maximum rows, most recently started first (at most 1000)")
	return cmd
}

func remediationsShowCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, planID string
	cmd := &cobra.Command{Use: "show", Short: "Show one saved remediation's plan and result",
		Long: `Print one saved remediation attempt: its operation, target, status and
stage. Use -o json or -o yaml for the full plan, including the exact
patch, and the full result. The command only reads the database; exit
code 3 means the plan ID was not found.`,
		Example: `# Show one attempt
k8g lab-remediate show --db ~/k8g/incidents.db --plan-id <plan-id>

# Every field as JSON
k8g lab-remediate show --db ~/k8g/incidents.db --plan-id <plan-id> -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	cmd.Flags().StringVar(&dbPath, "db", "", usageRemediationDB)
	cmd.Flags().StringVar(&planID, "plan-id", "", "Plan ID, from 'k8g lab-remediate list' or the plan's id field (required)")
	return cmd
}

func renderRemediationRecords(out io.Writer, records []incidentstore.RemediationRecord, format string) error {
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
	fmt.Fprintln(w, "PLAN ID\tOPERATION\tRESOURCE\tSTATUS\tSTAGE\tSTARTED\tINCIDENT ID")
	for _, r := range remediationRows(records) {
		fmt.Fprintf(w, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n", r.PlanID, r.Operation, r.ResourceKind, r.ResourceName, r.Status, r.Stage, r.StartedAt.Format("2006-01-02T15:04:05Z"), r.IncidentID)
	}
	return w.Flush()
}

func renderIncidentRecords(out io.Writer, records []incidentstore.Record, format string) error {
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
	// One database can hold several clusters and namespaces, so each
	// incident names its resource's namespace and, when more than one
	// cluster is listed, a short prefix of the cluster identity.
	clusters := map[string]bool{}
	for _, r := range records {
		clusters[r.Cluster] = true
	}
	v := newReportView(out)
	v.title("incidents list", "", fmt.Sprintf("%d %s", len(records), pluralWord(len(records), "incident", "incidents")))
	if len(records) == 0 {
		v.line("\n   " + v.caps.Paint(tui.Meta, "No incidents saved in this database yet."))
		return v.flush(out)
	}
	g := v.caps.G()
	for _, r := range incidentRows(records) {
		ref := r.Incident.Resource
		ref.Kind, ref.Name = r.ResourceKind, r.ResourceName
		_, role := v.severityMark(r.Severity)
		facts := []string{evidence.Safe(r.Lifecycle), evidence.Safe(r.Severity), fmt.Sprintf("%d %s", r.Occurrences, pluralWord(r.Occurrences, "occurrence", "occurrences"))}
		if len(clusters) > 1 {
			c := evidence.Safe(r.Cluster)
			if len(c) > 12 {
				c = c[:12]
			}
			facts = append(facts, "cluster "+c)
		}
		v.line("")
		v.line("   " + v.caps.Paint(role, g.Dot) + " " + v.resource(ref) + v.caps.Paint(tui.Meta, "  "+strings.Join(facts, v.sep())))
		v.line("     " + v.caps.Paint(tui.Meta, r.ID))
		seen := "first seen " + r.FirstSeen.Format("2006-01-02T15:04:05Z") + v.sep() + "last seen " + r.LastSeen.Format("2006-01-02T15:04:05Z")
		if r.SnapshotPath != "" {
			seen += v.sep() + "snapshot " + evidence.Safe(r.SnapshotPath)
		}
		v.line("     " + v.caps.Paint(tui.Meta, seen))
	}
	v.line("\n   " + v.caps.Paint(tui.Meta, "Details of one: ") + v.caps.Paint(tui.Keyword, "k8g incidents show ID --db FILE"))
	return v.flush(out)
}

// remediationRows orders remediation history newest first, then by plan ID.
func remediationRows(records []incidentstore.RemediationRecord) []incidentstore.RemediationRecord {
	return sortedRows(records, func(a, b incidentstore.RemediationRecord) int {
		return cmp.Or(b.StartedAt.Compare(a.StartedAt), cmp.Compare(a.PlanID, b.PlanID))
	})
}

// incidentRows orders incidents most recently seen first; incidents seen at
// the same time list open before resolved, critical first, then by
// namespace, name and kind as scan lists resources, then by ID.
func incidentRows(records []incidentstore.Record) []incidentstore.Record {
	return sortedRows(records, func(a, b incidentstore.Record) int {
		return cmp.Or(
			b.LastSeen.Compare(a.LastSeen),
			cmp.Compare(rankOf(a.Lifecycle, incidentstore.StatusOpen, incidentstore.StatusResolved), rankOf(b.Lifecycle, incidentstore.StatusOpen, incidentstore.StatusResolved)),
			cmp.Compare(domain.SeverityRank(a.Severity), domain.SeverityRank(b.Severity)),
			cmp.Compare(a.Incident.Resource.Namespace, b.Incident.Resource.Namespace),
			cmp.Compare(a.ResourceName, b.ResourceName),
			cmp.Compare(a.ResourceKind, b.ResourceKind),
			cmp.Compare(a.ID, b.ID),
		)
	})
}
