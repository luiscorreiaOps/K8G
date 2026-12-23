package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// dbCommand manages the local SQLite file that --db commands write:
// size, retention, backup and restore, and a full reset.
func dbCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "db", Short: "Manage a --db file: show its size, trim old history, export, import or reset it"}
	open := func(path string) (*incidentstore.Store, error) {
		if path == "" {
			return nil, fail(2, "requires --db")
		}
		if _, err := os.Stat(path); err != nil {
			return nil, fail(2, "--db "+path+" does not exist")
		}
		s, err := incidentstore.Open(path)
		if err != nil {
			return nil, fail(1, "cannot open incidents database: "+storageError(err))
		}
		return s, nil
	}

	var sizeDB string
	size := &cobra.Command{Use: "size", Short: "Show how much space the database's live data takes", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		s, err := open(sizeDB)
		if err != nil {
			return err
		}
		defer s.Close()
		used, err := s.UsedBytes(cmd.Context())
		if err != nil {
			return fail(1, "cannot measure database: "+storageError(err))
		}
		_, err = fmt.Fprintf(out, "%s: %s in use\n", sizeDB, humanBytes(used))
		return err
	}}
	size.Flags().StringVar(&sizeDB, "db", "", "SQLite file written by --db")
	root.AddCommand(size)

	var trimDB string
	var trimFraction float64
	trim := &cobra.Command{Use: "trim", Short: "Delete the oldest history (resolved incidents, investigations, sent notifications, graph and ranking history); open incidents, pending notifications and remediation records are kept", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if trimFraction <= 0 || trimFraction > 1 {
			return fail(2, "--fraction must be greater than 0 and at most 1")
		}
		s, err := open(trimDB)
		if err != nil {
			return err
		}
		defer s.Close()
		t, err := s.Trim(cmd.Context(), trimFraction)
		if err != nil {
			return fail(1, "cannot trim database: "+storageError(err))
		}
		_, err = fmt.Fprintf(out, "Removed %s\n", t)
		return err
	}}
	trim.Flags().StringVar(&trimDB, "db", "", "SQLite file written by --db")
	trim.Flags().Float64Var(&trimFraction, "fraction", 0.25, "Share (0-1] of each history table to delete, oldest first")
	root.AddCommand(trim)

	var exportDB, exportTo string
	export := &cobra.Command{Use: "export", Short: "Write a consistent copy of the database to a new file (safe while 'watch --db' runs)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if exportTo == "" {
			return fail(2, "db export requires --to")
		}
		s, err := open(exportDB)
		if err != nil {
			return err
		}
		defer s.Close()
		if err := s.Export(cmd.Context(), exportTo); err != nil {
			return fail(1, "cannot export database: "+storageError(err))
		}
		_, err = fmt.Fprintf(out, "Exported %s to %s\n", exportDB, exportTo)
		return err
	}}
	export.Flags().StringVar(&exportDB, "db", "", "SQLite file written by --db")
	export.Flags().StringVar(&exportTo, "to", "", "New file to write (never overwritten)")
	root.AddCommand(export)

	var importFrom, importDB string
	imp := &cobra.Command{Use: "import", Short: "Restore an exported database into a new --db file, after checking its integrity and schema", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if importFrom == "" || importDB == "" {
			return fail(2, "db import requires --from and --db")
		}
		if err := incidentstore.Import(cmd.Context(), importFrom, importDB); err != nil {
			return fail(1, "cannot import database: "+storageError(err))
		}
		_, err := fmt.Fprintf(out, "Imported %s into %s\n", importFrom, importDB)
		return err
	}}
	imp.Flags().StringVar(&importFrom, "from", "", "Database file written by 'db export'")
	imp.Flags().StringVar(&importDB, "db", "", "New --db file to create (an existing file is never overwritten)")
	root.AddCommand(imp)

	var resetDB string
	var resetYes bool
	reset := &cobra.Command{Use: "reset", Short: "Delete everything stored in the database (incidents, history, outbox, remediation records, indexes); keeps the file and its schema. Offers a backup first and asks for confirmation", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		s, err := open(resetDB)
		if err != nil {
			return err
		}
		defer s.Close()
		if !resetYes {
			in := cmd.InOrStdin()
			if !interactive(in) {
				return fail(2, "db reset deletes everything in --db and needs confirmation: run it in a terminal, or pass --yes (back it up first with 'k8g db export --db "+resetDB+" --to <new file>')")
			}
			reader := bufio.NewReader(in)
			used, _ := s.UsedBytes(cmd.Context())
			fmt.Fprintf(out, "This deletes everything stored in %s (%s): incidents, investigation history, notification outbox, remediation records and runbook indexes. It cannot be undone.\n", resetDB, humanBytes(used))
			backup := resetDB + "." + time.Now().UTC().Format("20060102T150405Z") + ".bak"
			if ask(out, reader, fmt.Sprintf("Export a backup to %s first? [Y/n] ", backup), true) {
				if err := s.Export(cmd.Context(), backup); err != nil {
					return fail(1, "backup failed, nothing was deleted: "+storageError(err))
				}
				fmt.Fprintf(out, "Backup written to %s (restore with 'k8g db import --from %s --db <new file>')\n", backup, backup)
			}
			if !ask(out, reader, fmt.Sprintf("Delete everything in %s now? [y/N] ", resetDB), false) {
				_, err := fmt.Fprintln(out, "Nothing was deleted.")
				return err
			}
		}
		n, err := s.Reset(cmd.Context())
		if err != nil {
			return fail(1, "cannot reset database: "+storageError(err))
		}
		_, err = fmt.Fprintf(out, "Deleted %d row(s) from %s\n", n, resetDB)
		return err
	}}
	reset.Flags().StringVar(&resetDB, "db", "", "SQLite file written by --db")
	reset.Flags().BoolVar(&resetYes, "yes", false, "Delete without asking (for scripts); no backup is offered")
	root.AddCommand(reset)
	return root
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// interactive reports whether in is a terminal a person can answer from.
func interactive(in io.Reader) bool {
	f, ok := in.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// ask prints question and reads a yes/no answer; an empty answer (or end
// of input) takes def. Anything else that is not yes is no.
func ask(out io.Writer, in *bufio.Reader, question string, def bool) bool {
	fmt.Fprint(out, question)
	if f, ok := out.(interface{ Flush() error }); ok {
		_ = f.Flush()
	}
	line, err := in.ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer == "" {
		if err != nil {
			fmt.Fprintln(out)
		}
		return def
	}
	return answer == "y" || answer == "yes" || answer == "s" || answer == "sim"
}
