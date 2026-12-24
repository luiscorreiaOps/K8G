package incidentstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"modernc.org/sqlite"
)

// UsedBytes is the space the database's live pages take: pages in use (the
// file minus its free list) plus the write-ahead log. Pages freed by a
// trim are reused before the file grows, so keeping this under a budget
// keeps the file near that budget.
func (s *Store) UsedBytes(ctx context.Context) (int64, error) {
	used, err := s.liveBytes(ctx)
	if err != nil {
		return 0, err
	}
	if s.path != "" {
		if fi, err := os.Stat(s.path + "-wal"); err == nil {
			used += fi.Size()
		}
	}
	return used, nil
}

// liveBytes is the space the pages in use take, the file minus its free
// list, as this connection sees it. A delete lowers it as soon as it
// commits, whether or not the write-ahead log can be checkpointed.
func (s *Store) liveBytes(ctx context.Context) (int64, error) {
	var pages, free, size int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, err
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
		return 0, err
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&size); err != nil {
		return 0, err
	}
	return (pages - free) * size, nil
}

// outboxIncidentID is the incident ID an outbox row's fingerprint belongs
// to (see IncidentNotificationFingerprint): the fingerprint itself, or
// what precedes "#reopen-" in the fingerprint of a later open period.
const outboxIncidentID = `CASE WHEN instr(outbox.fingerprint, '#reopen-') > 0
	THEN substr(outbox.fingerprint, 1, instr(outbox.fingerprint, '#reopen-') - 1)
	ELSE outbox.fingerprint END`

// outboxOfOpenPeriod matches an outbox row that is the notification of an
// incident's current open period. EnqueueNotificationOnce finds that row
// to know the period was notified, so trimming it would page again.
const outboxOfOpenPeriod = `EXISTS (SELECT 1 FROM incidents i
	LEFT JOIN incident_reopens r ON r.incident_id = i.id
	WHERE i.id = ` + outboxIncidentID + ` AND i.lifecycle <> 'resolved'
	AND outbox.fingerprint = CASE WHEN COALESCE(r.reopen_count, 0) = 0
		THEN i.id ELSE i.id || '#reopen-' || r.reopen_count END)`

// trimTargets are the history tables a trim may shorten, oldest rows
// first. Open incidents, pending notifications, the notification of an
// open incident's current period, remediation records (an audit trail),
// runbook indexes and ranking models are never trimmed.
var trimTargets = []struct{ table, where, order string }{
	{"knowledge_edges", "", "observed_at"},
	{"investigation_history", "", "started_at"},
	{"ranking_feature_history", "", "scored_at"},
	{"outbox", "status IN ('sent', 'dead') AND NOT " + outboxOfOpenPeriod, "updated_at"},
	{"incidents", "lifecycle = 'resolved'", "COALESCE(resolved_at, last_seen)"},
}

// Trimmed counts the rows one Trim removed, by table.
type Trimmed map[string]int64

func (t Trimmed) Total() int64 {
	var n int64
	for _, v := range t {
		n += v
	}
	return n
}

func (t Trimmed) String() string {
	var parts []string
	for _, target := range trimTargets {
		if t[target.table] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", t[target.table], strings.ReplaceAll(target.table, "_", " ")))
		}
	}
	if t["knowledge_nodes"] > 0 {
		parts = append(parts, fmt.Sprintf("%d knowledge nodes", t["knowledge_nodes"]))
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// Trim removes the oldest fraction (0 < fraction <= 1) of the rows of each
// history table, then graph nodes no edge refers to any more, and
// checkpoints the write-ahead log. Each table is trimmed in its own small
// transaction, so a trim can still make progress on a nearly full disk.
//
// A resolved incident is removed together with its delivered and
// dead-lettered notifications, so the same incident coming back is
// notified again rather than matched to a notification of a period whose
// incident row is gone.
func (s *Store) Trim(ctx context.Context, fraction float64) (Trimmed, error) {
	return s.trim(ctx, fraction, "TRUNCATE")
}

// trim is Trim with the checkpoint mode to run before and after it:
// TRUNCATE waits (up to busy_timeout) for readers so it can empty the
// log; PASSIVE never waits.
func (s *Store) trim(ctx context.Context, fraction float64, checkpoint string) (Trimmed, error) {
	if fraction <= 0 || fraction > 1 {
		return nil, errors.New("incidentstore: trim fraction must be in (0, 1]")
	}
	trimmed := Trimmed{}
	var firstErr error
	// Copy the write-ahead log into the database first (and, with
	// TRUNCATE, empty it): a write that just failed for lack of room may
	// have left it at its limit, and every delete below appends to it.
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(`+checkpoint+`)`)
	for _, target := range trimTargets {
		where := ""
		if target.where != "" {
			where = " WHERE " + target.where
		}
		// rowid breaks ties, so the same statement picks the same rows
		// twice in one transaction (see trimIncidents).
		// #nosec G201 -- table, filter and order come from the fixed
		// trimTargets list above; the only input, fraction, is a parameter.
		victims := fmt.Sprintf(`SELECT rowid FROM %[1]s%[2]s ORDER BY %[3]s ASC, rowid ASC LIMIT (SELECT CAST(MAX(1, COUNT(*) * ?) AS INTEGER) FROM %[1]s%[2]s)`, target.table, where, target.order)
		var n, notifications int64
		var err error
		if target.table == "incidents" {
			n, notifications, err = s.trimIncidents(ctx, victims, fraction)
		} else {
			var res sql.Result
			// #nosec G202 -- victims is built from trimTargets above.
			if res, err = s.db.ExecContext(ctx, `DELETE FROM `+target.table+` WHERE rowid IN (`+victims+`)`, fraction); err == nil {
				n, _ = res.RowsAffected()
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("incidentstore: trim %s: %w", target.table, err)
			}
			continue
		}
		trimmed[target.table] += n
		if notifications > 0 {
			trimmed["outbox"] += notifications
		}
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM knowledge_nodes WHERE NOT EXISTS (
	SELECT 1 FROM knowledge_edges e WHERE e.cluster=knowledge_nodes.cluster
	AND (e.from_id=knowledge_nodes.node_id OR e.to_id=knowledge_nodes.node_id))`)
	if err == nil {
		trimmed["knowledge_nodes"], _ = res.RowsAffected()
	} else if firstErr == nil {
		firstErr = fmt.Errorf("incidentstore: trim knowledge_nodes: %w", err)
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(`+checkpoint+`)`)
	if trimmed.Total() > 0 {
		return trimmed, nil
	}
	return trimmed, firstErr
}

// trimIncidents deletes the resolved incidents victims selects and, in the
// same transaction, their Sent and Dead outbox rows, of every open period.
// Left behind, such a row would answer EnqueueNotificationOnce for the
// incident when it comes back as a new row, and the page would be lost.
// Pending rows are kept: they are still to be delivered.
func (s *Store) trimIncidents(ctx context.Context, victims string, fraction float64) (incidents, notifications int64, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	// #nosec G202 -- victims is built from trimTargets.
	res, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE status IN ('sent', 'dead') AND `+outboxIncidentID+` IN (SELECT id FROM incidents WHERE rowid IN (`+victims+`))`, fraction)
	if err != nil {
		return 0, 0, err
	}
	notifications, _ = res.RowsAffected()
	// #nosec G202 -- victims is built from trimTargets.
	if res, err = tx.ExecContext(ctx, `DELETE FROM incidents WHERE rowid IN (`+victims+`)`, fraction); err != nil {
		return 0, 0, err
	}
	incidents, _ = res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return incidents, notifications, nil
}

// ErrCaseLogOverBudget is returned by FitBudget when the case log alone
// takes more than the budget: the log is never shortened, so trimming
// other history could not bring the file within it.
var ErrCaseLogOverBudget = errors.New("the case log alone is larger than the budget")

// FitBudget trims until the live pages (the file minus its free list),
// not counting the case log, take at most three quarters of maxBytes or
// nothing more can be trimmed. It does nothing while they are within 90%
// of maxBytes.
//
// The case log (incident_case_events and its indexes) is never shortened,
// so it is left out of the comparison: counting it would delete the
// incidents, notifications and investigations it grew past, freeing almost
// nothing. The file can therefore grow beyond maxBytes by the size of the
// case log. When the case log alone is larger than maxBytes, FitBudget
// trims nothing and returns ErrCaseLogOverBudget with both sizes.
//
// The write-ahead log is not counted either: LimitWAL bounds it, and while
// another process holds a read snapshot SQLite can neither checkpoint nor
// reset it, so counting it would delete history to make room no delete
// can make. For the same reason the checkpoints here are passive and never
// wait for readers.
func (s *Store) FitBudget(ctx context.Context, maxBytes int64) (Trimmed, error) {
	total := Trimmed{}
	used, err := s.liveBytes(ctx)
	if err != nil || used <= maxBytes*9/10 {
		return total, err
	}
	caseLog, err := s.caseLogBytes(ctx)
	if err != nil {
		return total, err
	}
	if caseLog > maxBytes {
		return total, fmt.Errorf("%w: it takes %d bytes, the budget is %d", ErrCaseLogOverBudget, caseLog, maxBytes)
	}
	if used-caseLog <= maxBytes*9/10 {
		return total, nil
	}
	for range 8 {
		t, err := s.trim(ctx, 0.25, "PASSIVE")
		for k, v := range t {
			total[k] += v
		}
		if err != nil || t.Total() == 0 {
			return total, err
		}
		// Trim never touches the case log, so its size still holds.
		if used, err = s.liveBytes(ctx); err != nil || used-caseLog <= maxBytes*3/4 {
			break
		}
	}
	if err == nil {
		s.truncateWALIfIdle(ctx)
	}
	return total, err
}

// caseLogBytes is the space the pages of the case log and its indexes
// take, read from SQLite's dbstat table.
func (s *Store) caseLogBytes(ctx context.Context) (int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE tbl_name = 'incident_case_events' AND type IN ('table', 'index')`)
	if err != nil {
		return 0, err
	}
	var names []string
	if err := eachRow(rows, func() error {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names = append(names, name)
		return nil
	}); err != nil {
		return 0, err
	}
	var total int64
	for _, name := range names {
		var n int64
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name = ? AND aggregate = TRUE`, name).Scan(&n); err != nil {
			return 0, fmt.Errorf("incidentstore: cannot measure the case log: %w", err)
		}
		total += n
	}
	return total, nil
}

// truncateWALIfIdle empties the write-ahead log file when a passive
// checkpoint copied all of it, so no reader holds part of it and a
// TRUNCATE checkpoint has nothing to wait for. Otherwise the log is left
// for SQLite to reset once its readers finish.
func (s *Store) truncateWALIfIdle(ctx context.Context) {
	var busy, frames, copied int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &frames, &copied); err != nil {
		return
	}
	if busy == 0 && frames > 0 && frames == copied {
		_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	}
}

// sqliteFull is SQLite's primary result code SQLITE_FULL.
const sqliteFull = 13

// IsFull reports whether err is a write that failed for lack of room:
// SQLITE_FULL (a full disk, or the database's page limit) or ENOSPC from
// the operating system. Other I/O errors, transient or not, are not a
// reason to delete history, so a quota or file size limit, which SQLite
// reports as a generic "disk I/O error", is not matched either.
func IsFull(err error) bool {
	if err == nil {
		return false
	}
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == sqliteFull {
		return true
	}
	if errors.Is(err, syscall.ENOSPC) {
		return true
	}
	m := strings.ToLower(err.Error())
	for _, needle := range []string{"database or disk is full", "sqlite_full", "no space left on device"} {
		if strings.Contains(m, needle) {
			return true
		}
	}
	return false
}

// Export writes a consistent, compacted copy of the database to path, a
// new file it creates with mode 0600; it never overwrites. It is safe while
// other processes write the database.
func (s *Store) Export(ctx context.Context, path string) error {
	if path == "" || strings.Contains(path, "?") {
		return errors.New("incidentstore: export path must be a plain file name")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("incidentstore: %s already exists; choose a new file", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, abs); err != nil {
		_ = os.Remove(abs)
		return err
	}
	return os.Chmod(abs, 0o600)
}

// Import validates the database file at from (integrity, a schema this
// binary can read or upgrade, and no schema object K8G does not create
// itself, such as a trigger or a view) and writes a consistent copy of it
// to the new file to, then upgrades that copy to this binary's schema. to
// must not exist; to replace a database, move it aside first. On any
// error nothing is left at to.
func Import(ctx context.Context, from, to string) (err error) {
	if from == "" || to == "" || strings.Contains(from, "?") || strings.Contains(to, "?") {
		return errors.New("incidentstore: import paths must be plain file names")
	}
	if _, err := os.Stat(from); err != nil {
		return fmt.Errorf("incidentstore: cannot read %s: %w", from, err)
	}
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("incidentstore: %s already exists; move it aside or choose a new file", to)
	}
	fromAbs, err := filepath.Abs(from)
	if err != nil {
		return err
	}
	src, err := sql.Open("sqlite", readOnlyURI(fromAbs))
	if err != nil {
		return err
	}
	defer src.Close()
	var check string
	if err := src.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil {
		return fmt.Errorf("incidentstore: %s is not a readable database: %w", from, err)
	}
	if check != "ok" {
		return fmt.Errorf("incidentstore: %s failed its integrity check", from)
	}
	var version, incidentsTable int
	if err := src.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if err := src.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'incidents'`).Scan(&incidentsTable); err != nil {
		return err
	}
	if version < 1 || incidentsTable != 1 {
		return fmt.Errorf("incidentstore: %s is not an incident database", from)
	}
	if version > schemaVersion {
		return fmt.Errorf("incidentstore: %s has schema version %d, newer than this binary supports (%d)", from, version, schemaVersion)
	}
	known, err := knownSchemaObjects(ctx)
	if err != nil {
		return err
	}
	if err := checkSchemaObjects(ctx, src, from, known); err != nil {
		return err
	}
	abs, err := filepath.Abs(to)
	if err != nil {
		return err
	}
	// Create the file first, exclusively: VACUUM INTO accepts an empty
	// file, and a file this call created is the only one it may remove.
	f, err := os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("incidentstore: cannot create %s: %w", to, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(abs)
		return err
	}
	defer func() {
		if err != nil {
			removeDatabaseFiles(abs)
		}
	}()
	if _, err := src.ExecContext(ctx, `VACUUM INTO ?`, abs); err != nil {
		return err
	}
	if err := os.Chmod(abs, 0o600); err != nil {
		return err
	}
	// Check the copy as well: it is what will be used, and the source may
	// have changed since it was checked.
	dst, err := sql.Open("sqlite", readOnlyURI(abs))
	if err != nil {
		return err
	}
	err = checkSchemaObjects(ctx, dst, to, known)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	s, err := Open(abs)
	if err != nil {
		return err
	}
	return s.Close()
}

// readOnlyURI is a SQLite URI that opens the file at the absolute path abs
// read-only. The path is percent-escaped, so a '#' or '%' in a file name
// stays part of it rather than ending the path or being decoded.
func readOnlyURI(abs string) string {
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // a Windows drive letter: file:///C:/...
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	return u.String()
}

// removeDatabaseFiles removes a database file and the companions SQLite
// may have created next to it.
func removeDatabaseFiles(path string) {
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		_ = os.Remove(p)
	}
}

// knownSchemaObjects returns the "type name" of every schema object this
// binary's migrations create, read from a scratch in-memory database.
// Older schemas create a subset of them.
func knownSchemaObjects(ctx context.Context) (map[string]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // one connection, so one in-memory database
	if err := (&Store{db: db}).migrate(); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT type, name, COALESCE(sql, '') FROM sqlite_master`)
	if err != nil {
		return nil, err
	}
	known := map[string]string{
		// Statistics ANALYZE writes only guide the query planner.
		"table sqlite_stat1": "",
		"table sqlite_stat4": "",
	}
	err = eachRow(rows, func() error {
		var typ, name, ddl string
		if err := rows.Scan(&typ, &name, &ddl); err != nil {
			return err
		}
		known[typ+" "+name] = ""
		if typ == "trigger" {
			known[typ+" "+name] = normalizeDDL(ddl)
		}
		return nil
	})
	return known, err
}

// normalizeDDL collapses whitespace, so a trigger's stored text compares
// with the text this binary creates.
func normalizeDDL(ddl string) string { return strings.Join(strings.Fields(ddl), " ") }

// checkSchemaObjects refuses a database holding a schema object K8G does
// not create: a trigger would run inside K8G's own writes, a view inside
// reads, and Reset keeps both; an unknown or virtual table or an unknown
// index has no business in an incident database either.
func checkSchemaObjects(ctx context.Context, db *sql.DB, name string, known map[string]string) error {
	rows, err := db.QueryContext(ctx, `SELECT type, name, COALESCE(sql, '') FROM sqlite_master`)
	if err != nil {
		return fmt.Errorf("incidentstore: %s: cannot read its schema: %w", name, err)
	}
	return eachRow(rows, func() error {
		var typ, object, ddl string
		if err := rows.Scan(&typ, &object, &ddl); err != nil {
			return err
		}
		virtual := strings.HasPrefix(strings.ToUpper(strings.Join(strings.Fields(ddl), " ")), "CREATE VIRTUAL TABLE")
		want, ok := known[typ+" "+object]
		// A trigger runs inside K8G's own writes: its body must be the
		// one K8G creates, not only its name.
		if typ == "trigger" && ok && normalizeDDL(ddl) != want {
			return fmt.Errorf("incidentstore: %s holds a trigger %q whose body K8G does not create; refusing to import it", name, object)
		}
		if !ok || virtual {
			if virtual {
				typ = "virtual table"
			}
			return fmt.Errorf("incidentstore: %s holds a %s %q that K8G does not create; refusing to import it", name, typ, object)
		}
		return nil
	})
}

// Reset deletes every row of every table in one transaction, keeping the
// schema, so processes that have the database open keep working, then
// compacts the file when there is room to. It returns the rows removed.
func (s *Store) Reset(ctx context.Context) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return 0, err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return 0, err
		}
		// An imported file may hold tables of any name; only plain
		// identifiers are ever put into a statement.
		if !plainIdentifier(name) {
			_ = rows.Close()
			return 0, fmt.Errorf("incidentstore: table %q has an unexpected name; not resetting", name)
		}
		tables = append(tables, name)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	// The case log refuses deletes; a reset is the one deliberate,
	// explicit exception, so its triggers are lifted and restored inside
	// the same transaction.
	if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS incident_case_events_no_update; DROP TRIGGER IF EXISTS incident_case_events_no_delete`); err != nil {
		return 0, err
	}
	var total int64
	for _, table := range tables {
		// #nosec G202 -- table is a plain identifier (checked above), quoted.
		res, err := tx.ExecContext(ctx, `DELETE FROM "`+table+`"`)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	if slices.Contains(tables, "incident_case_events") {
		if _, err := tx.ExecContext(ctx, caseEventsTriggers); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	_, _ = s.db.ExecContext(ctx, `VACUUM`)
	return total, nil
}

// LimitWAL keeps the write-ahead log small relative to maxBytes: SQLite
// checkpoints it once it holds about an eighth of the budget and truncates
// it back to that size afterwards, so the log cannot outgrow the budget
// between trims.
func (s *Store) LimitWAL(ctx context.Context, maxBytes int64) error {
	var size int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&size); err != nil {
		return err
	}
	pages := max(maxBytes/8/size, 16)
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`PRAGMA wal_autocheckpoint = %d`, pages)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, fmt.Sprintf(`PRAGMA journal_size_limit = %d`, maxBytes/8))
	return err
}

// plainIdentifier reports whether name is a lowercase SQL identifier made
// of letters, digits and underscores, as every table K8G creates is.
func plainIdentifier(name string) bool {
	if name == "" || len(name) > 64 || (name[0] >= '0' && name[0] <= '9') {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
