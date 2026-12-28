package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// usageExistingDB describes the --db flag of the db subcommands.
const usageExistingDB = "Database file to work on (required); it must exist"

// dbCommand manages the local SQLite file that --db commands write:
// size, retention, backup and restore, and a full reset.
func dbCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "db", Short: "Manage a --db file: show its size, trim old history, export, import or reset it",
		Long: `Look after the SQLite file that the --db flags of 'incidents', 'watch',
'investigate' and 'lab-remediate' write. It holds incidents, investigation
history, the notification outbox, remediation records and runbook indexes.

'db size' shows how much space it uses, 'db trim' removes the oldest
history, 'db export' and 'db import' back it up and restore it, and
'db reset' empties it. Open incidents, pending notifications and
remediation records always survive a trim. These commands work on the file
only and never contact the cluster.`,
		Example: `# How big is the database?
k8g db size --db ~/k8g/incidents.db

# Back it up while watch keeps running
k8g db export --db ~/k8g/incidents.db --to ~/k8g/backup.db

# Remove the oldest quarter of history
k8g db trim --db ~/k8g/incidents.db`}
	open := func(path string) (*incidentstore.Store, error) {
		if path == "" {
			return nil, fail(2, "requires --db")
		}
		if _, err := os.Stat(path); err != nil {
			return nil, fail(2, "--db "+path+" does not exist yet: the database is optional and is created by 'k8g incidents --db "+path+"' or 'k8g watch --db "+path+"'; 'k8g db' only manages an existing one")
		}
		s, err := incidentstore.Open(path)
		if err != nil {
			return nil, fail(1, "cannot open incidents database: "+storageError(err))
		}
		return s, nil
	}

	var sizeDB string
	size := &cobra.Command{Use: "size", Short: "Show how much space the database uses",
		Long: `Print how much space the data in --db takes, including its write-ahead
log. Use it to choose a 'watch --db-max-bytes' budget or to decide when to
trim.`,
		Example: `# Show the size of a database
k8g db size --db ~/k8g/incidents.db

# Trim when it grows too large, then check again
k8g db trim --db ~/k8g/incidents.db
k8g db size --db ~/k8g/incidents.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	size.Flags().StringVar(&sizeDB, "db", "", usageExistingDB)
	root.AddCommand(size)

	var trimDB string
	var trimFraction float64
	trim := &cobra.Command{Use: "trim", Short: "Delete the oldest history to free space",
		Long: `Delete the oldest part of each history table in --db: resolved incidents
with their notifications, investigations, sent notifications, and graph
and ranking history. --fraction sets how much of each table goes; the
default removes the oldest quarter. Open incidents, pending notifications
and remediation records are always kept.

There is no prompt, so export first if you may need the data. A resolved
incident that was removed is notified again if it comes back. The flag
'watch --db-max-bytes' trims the same way on its own as the file grows;
the case log is never trimmed and is not counted in that budget.`,
		Example: `# Remove the oldest quarter of history
k8g db trim --db ~/k8g/incidents.db

# Back up, then remove the oldest half
k8g db export --db ~/k8g/incidents.db --to ~/k8g/backup.db
k8g db trim --db ~/k8g/incidents.db --fraction 0.5`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	trim.Flags().StringVar(&trimDB, "db", "", usageExistingDB)
	trim.Flags().Float64Var(&trimFraction, "fraction", 0.25, "Share of each history table to delete, oldest first: above 0, at most 1")
	root.AddCommand(trim)

	var exportDB, exportTo string
	export := &cobra.Command{Use: "export", Short: "Copy the database to a new backup file",
		Long: `Write a consistent, compacted copy of --db to a new private file (mode
0600). It is safe while 'k8g watch --db' or other commands are writing to
the database. The target is never overwritten. Restore the copy with
'k8g db import'.`,
		Example: `# Back up the database
k8g db export --db ~/k8g/incidents.db --to ~/k8g/backup.db

# Date-stamped backup, for a cron job
k8g db export --db ~/k8g/incidents.db --to ~/k8g/backup-$(date +%F).db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	export.Flags().StringVar(&exportDB, "db", "", usageExistingDB)
	export.Flags().StringVar(&exportTo, "to", "", "Backup file to create (required); must not exist")
	root.AddCommand(export)

	var importFrom, importDB string
	imp := &cobra.Command{Use: "import", Short: "Restore a backup into a new database file",
		Long: `Check a file written by 'k8g db export' and copy it to a new --db file,
upgraded to this version's schema. The check covers file integrity, a
schema this version can read, and anything K8G does not create itself,
such as triggers or views, which are refused.

The --db file must not exist yet. To replace a database, stop the
processes that use it and move it aside first. On any error nothing is
created.`,
		Example: `# Restore a backup into a new file
k8g db import --from ~/k8g/backup.db --db ~/k8g/restored.db

# Replace the live database (stop 'k8g watch' first)
mv ~/k8g/incidents.db ~/k8g/incidents.old.db
k8g db import --from ~/k8g/backup.db --db ~/k8g/incidents.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if importFrom == "" || importDB == "" {
				return fail(2, "db import requires --from and --db")
			}
			if err := incidentstore.Import(cmd.Context(), importFrom, importDB); err != nil {
				return fail(1, "cannot import database: "+storageError(err))
			}
			_, err := fmt.Fprintf(out, "Imported %s into %s\n", importFrom, importDB)
			return err
		}}
	imp.Flags().StringVar(&importFrom, "from", "", "Backup written by 'k8g db export' (required)")
	imp.Flags().StringVar(&importDB, "db", "", "Database file to create (required); must not exist")
	root.AddCommand(imp)

	var resetDB string
	var resetYes bool
	reset := &cobra.Command{Use: "reset", Short: "Delete everything in the database, keeping the file",
		Long: `Delete every row in --db: incidents, investigation history, the
notification outbox, remediation records and runbook indexes. The file and
its schema stay, so processes that have it open keep working. This cannot
be undone.

In a terminal it shows the size, offers to export a backup first and asks
for confirmation. Without a terminal it refuses unless --yes is given, and
then it neither offers a backup nor asks.`,
		Example: `# Empty the database, with a backup offer and a confirmation prompt
k8g db reset --db ~/k8g/incidents.db

# In a script: back up first, then reset without asking
k8g db export --db ~/k8g/incidents.db --to ~/k8g/backup.db
k8g db reset --db ~/k8g/incidents.db --yes`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	reset.Flags().StringVar(&resetDB, "db", "", usageExistingDB)
	reset.Flags().BoolVar(&resetYes, "yes", false, "Delete without asking and without offering a backup (for scripts)")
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

// openExistingStore opens the incidents database at path for a command
// that only reads it (named in messages), refusing a path that does not
// exist instead of creating an empty database there: a mistyped --db
// would otherwise answer "nothing found". It opens the file read-only
// (incidentstore.OpenReadOnly): a command that only reads the database
// never migrates it, changes its mode or writes it, so the console, which
// runs these commands on its --db, never writes it either.
func openExistingStore(path, command string) (*incidentstore.Store, error) {
	if err := requireExistingDB(path, command); err != nil {
		return nil, err
	}
	store, err := incidentstore.OpenReadOnly(path)
	if err != nil {
		return nil, fail(1, "cannot open incidents database: "+storageError(err))
	}
	return store, nil
}

// openExistingStoreToWrite is openExistingStore for a command that
// records in the database (a case action): it opens it normally, which
// upgrades an older schema in place.
func openExistingStoreToWrite(path, command string) (*incidentstore.Store, error) {
	if err := requireExistingDB(path, command); err != nil {
		return nil, err
	}
	store, err := incidentstore.Open(path)
	if err != nil {
		return nil, fail(1, "cannot open incidents database: "+storageError(err))
	}
	return store, nil
}

func requireExistingDB(path, command string) error {
	if path == "" {
		return fail(2, command+" requires --db")
	}
	if _, err := os.Stat(path); err != nil {
		return fail(2, "--db "+evidence.Safe(path)+" does not exist: the database is created by 'k8g incidents --db' or 'k8g watch --db'; "+command+" only works on an existing one")
	}
	return nil
}
