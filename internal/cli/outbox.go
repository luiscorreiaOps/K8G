package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// outboxCommand inspects and recovers the durable notification outbox
// written by 'watch --db'.
func outboxCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "outbox", Short: "Inspect and manually recover the durable notification outbox written by 'watch --db'"}

	var listDB, listStatus string
	var listLimit int
	list := &cobra.Command{Use: "list", Short: "List outbox rows (pending, sent or dead) from a --db file written by 'watch --db'", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	list.Flags().StringVar(&listDB, "db", "", "SQLite file written by 'watch --db'")
	list.Flags().StringVar(&listStatus, "status", "", "Filter by status: pending, sent or dead (empty matches all)")
	list.Flags().IntVar(&listLimit, "limit", 100, "Maximum rows, the most recently updated (capped at 1000); the table lists dead rows first, then pending, then sent")
	root.AddCommand(list)

	var retryDB, retryID string
	retry := &cobra.Command{Use: "retry", Short: "Reset one dead-lettered outbox row back to pending with a fresh attempt budget", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		_, err = fmt.Fprintf(out, "Reset outbox row %q to pending; it will be retried on the next 'watch --db' drain\n", retryID)
		return err
	}}
	retry.Flags().StringVar(&retryDB, "db", "", "SQLite file written by 'watch --db'")
	retry.Flags().StringVar(&retryID, "id", "", "Outbox row ID (from 'outbox list --status dead')")
	root.AddCommand(retry)
	return root
}

func renderOutboxRecords(out io.Writer, records []incidentstore.OutboxRecord, format string) error {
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
	fmt.Fprintln(w, "ID\tDESTINATION\tEVENT\tFINGERPRINT\tSTATUS\tATTEMPTS\tUPDATED\tLAST ERROR")
	for _, r := range outboxRows(records) {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.ID, r.Destination, r.Event, r.Fingerprint, r.Status, r.Attempts, r.UpdatedAt.Format("2006-01-02T15:04:05Z"), r.LastError)
	}
	return w.Flush()
}

// outboxRows lists dead rows first, as they need an operator, then pending
// and sent ones; within a status the most recently updated first, then by
// ID.
func outboxRows(records []incidentstore.OutboxRecord) []incidentstore.OutboxRecord {
	order := []string{incidentstore.OutboxDead, incidentstore.OutboxPending, incidentstore.OutboxSent}
	return sortedRows(records, func(a, b incidentstore.OutboxRecord) int {
		return cmp.Or(
			cmp.Compare(rankOf(a.Status, order...), rankOf(b.Status, order...)),
			b.UpdatedAt.Compare(a.UpdatedAt),
			cmp.Compare(a.ID, b.ID),
		)
	})
}
