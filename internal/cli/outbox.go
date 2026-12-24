package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/spf13/cobra"
)

// outboxCommand inspects and recovers the durable notification outbox
// written by 'watch --db'.
func outboxCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "outbox", Short: "Inspect and manually recover the durable notification outbox written by 'watch --db'",
		Long: `Inspect the notification outbox that 'k8g watch --db' keeps in its
database. Every notification is written there before it is sent, so none
is lost when a destination is down or watch restarts. watch delivers in
the background, within one --interval, so a slow destination never
delays a sample: destinations go at the same time, each in order, and
one that fails or hangs waits for a later sample (longer after each
failure, at most 5 minutes). A delivery that keeps failing is marked
dead and waits for you.

'outbox list' shows pending, sent and dead deliveries with their last
error; 'outbox retry' puts one dead delivery back in the queue for the
next watch run. Both only touch the database file.`,
		Example: `# Show deliveries that gave up
k8g outbox list --db ~/k8g/incidents.db --status dead

# Queue one of them again after fixing the destination
k8g outbox retry --db ~/k8g/incidents.db --id <row-id>`}

	var listDB, listStatus string
	var listLimit int
	list := &cobra.Command{Use: "list", Short: "List pending, sent and dead deliveries",
		Long: `List the most recently updated outbox rows: dead deliveries first, since
they need you, then pending and sent ones. Each row shows the destination,
the event, how many attempts were made and the last error. The command
only reads the database.`,
		Example: `# List recent deliveries
k8g outbox list --db ~/k8g/incidents.db

# Only deliveries that gave up
k8g outbox list --db ~/k8g/incidents.db --status dead

# Every field as JSON
k8g outbox list --db ~/k8g/incidents.db -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if listDB == "" {
				return fail(2, "outbox list requires --db")
			}
			store, err := incidentstore.Open(listDB)
			if err != nil {
				return fail(1, "cannot open outbox database: "+storageError(err))
			}
			defer store.Close()
			rows, err := store.ListOutbox(cmd.Context(), incidentstore.OutboxFilter{Status: listStatus, Limit: listLimit})
			if err != nil {
				return fail(1, "cannot list outbox: "+err.Error())
			}
			return renderOutboxRecords(out, rows, *output)
		}}
	list.Flags().StringVar(&listDB, "db", "", "Database written by 'k8g watch --db' (required)")
	list.Flags().StringVar(&listStatus, "status", "", "Show only this status: pending, sent or dead")
	list.Flags().IntVar(&listLimit, "limit", 100, "Maximum rows, most recently updated first (at most 1000)")
	root.AddCommand(list)

	var retryDB, retryID string
	retry := &cobra.Command{Use: "retry", Short: "Queue one dead delivery for another try",
		Long: `Move one dead outbox row back to pending with a fresh set of attempts. The
next 'k8g watch --db' run on the same database delivers it; this command
sends nothing itself. Fix the destination first, or it will fail again.

Exit code 3 means the row does not exist or is not dead.`,
		Example: `# Find the dead row, then retry it
k8g outbox list --db ~/k8g/incidents.db --status dead
k8g outbox retry --db ~/k8g/incidents.db --id <row-id>`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if retryDB == "" || retryID == "" {
				return fail(2, "outbox retry requires --db and --id")
			}
			store, err := incidentstore.Open(retryDB)
			if err != nil {
				return fail(1, "cannot open outbox database: "+storageError(err))
			}
			defer store.Close()
			if err := store.RetryDeadLetter(cmd.Context(), retryID, time.Now().UTC()); err != nil {
				return fail(3, err.Error())
			}
			logx.From(cmd.Context()).Named("outbox").Infof("outbox row %q reset to pending by %s", retryID, remediation.LocalRequester())
			_, err = fmt.Fprintf(out, "Reset outbox row %q to pending; it will be retried on the next 'watch --db' drain\n", retryID)
			return err
		}}
	retry.Flags().StringVar(&retryDB, "db", "", "Database written by 'k8g watch --db' (required)")
	retry.Flags().StringVar(&retryID, "id", "", "Row ID, from 'k8g outbox list --status dead' (required)")
	root.AddCommand(retry)
	return root
}

func renderOutboxRecords(out io.Writer, records []incidentstore.OutboxRecord, format string) error {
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
	fmt.Fprintln(w, "ID\tDESTINATION\tEVENT\tFINGERPRINT\tSTATUS\tATTEMPTS\tUPDATED\tLAST ERROR")
	for _, r := range outboxRows(records) {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.ID, r.Destination, r.Event, r.Fingerprint, r.Status, r.Attempts, r.UpdatedAt.Format("2006-01-02T15:04:05Z"), r.LastError)
	}
	return w.Flush()
}

// outboxRows lists sent rows first, as doctor lists working checks, then
// dead ones (they need an operator) and pending ones; within a status the
// most recently updated first, then by ID.
func outboxRows(records []incidentstore.OutboxRecord) []incidentstore.OutboxRecord {
	order := []string{incidentstore.OutboxSent, incidentstore.OutboxDead, incidentstore.OutboxPending}
	return sortedRows(records, func(a, b incidentstore.OutboxRecord) int {
		return cmp.Or(
			cmp.Compare(rankOf(a.Status, order...), rankOf(b.Status, order...)),
			b.UpdatedAt.Compare(a.UpdatedAt),
			cmp.Compare(a.ID, b.ID),
		)
	})
}
