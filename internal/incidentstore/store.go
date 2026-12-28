// Package incidentstore persists domain.Incident records across runs in an
// optional local SQLite file, tracking lifecycle, recurring fingerprints,
// dedup and retention.
//
// An Incident's ID (see internal/incidents.Group) is a stable fingerprint
// derived from the root resource UID, so the same resource maps to the same
// row until it is recreated with a new UID.
//
// domain.Incident.Status describes report completeness ("complete" or
// "partial"), not the open/resolved lifecycle tracked here.
package incidentstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	_ "modernc.org/sqlite"
)

const (
	StatusOpen     = "open"
	StatusResolved = "resolved"
)

// Record is one persisted incident row: the latest observed Incident
// payload plus this package's own lifecycle bookkeeping around it.
type Record struct {
	ID           string          `json:"id"`
	Cluster      string          `json:"cluster"`
	Namespace    string          `json:"namespace"`
	ResourceKind string          `json:"resourceKind"`
	ResourceName string          `json:"resourceName"`
	Severity     string          `json:"severity"`
	Lifecycle    string          `json:"lifecycle"`
	FirstSeen    time.Time       `json:"firstSeen"`
	LastSeen     time.Time       `json:"lastSeen"`
	ResolvedAt   *time.Time      `json:"resolvedAt,omitempty"`
	Occurrences  int             `json:"occurrences"`
	Incident     domain.Incident `json:"incident"`
	// SnapshotPath is the latest non-empty Evidence Vault bundle path
	// passed to Upsert for this incident; empty if none was ever saved.
	SnapshotPath string `json:"snapshotPath,omitempty"`
}

// Store wraps one SQLite database file. A single Store is safe for
// concurrent use (database/sql pools its own connections); SQLite itself
// serializes concurrent writers at the file level.
type Store struct {
	db   *sql.DB
	path string
	// rankingKey authenticates the ranking event log; nil when no key was
	// declared (see SetRankingEventKey).
	rankingKey []byte
}

// connParams apply to every connection database/sql opens, so a
// connection reopened after an error keeps them:
//
//   - busy_timeout waits up to 5s for another process's lock (for example
//     `k8g watch --db` while a CLI command writes the same file) instead of
//     failing at once with SQLITE_BUSY;
//   - WAL lets readers and the single writer proceed together. The mode is
//     stored in the file, which gains -wal and -shm companions with the
//     database's own permissions; keep the file on a local filesystem.
//   - _txlock=immediate takes the write lock when a transaction begins. A
//     deferred transaction that reads and then writes cannot wait for the
//     lock (SQLite would deadlock), so it fails with SQLITE_BUSY even with
//     busy_timeout set.
//   - journal_size_limit truncates the write-ahead log back to 64 MiB after
//     a checkpoint, so a burst of writes, or a reader that held up
//     checkpoints for a while, does not leave a large -wal file behind in
//     a process that sets no budget (LimitWAL sets a smaller one).
const connParams = "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=journal_size_limit(67108864)&_txlock=immediate"

// Open creates (if needed) and migrates the SQLite file at path. An empty
// path is rejected; callers that do not want persistence should not call
// Open.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("incidentstore: path must not be empty")
	}
	if strings.Contains(path, "?") {
		// The driver would read everything after '?' as connection
		// parameters rather than as part of the file name.
		return nil, errors.New("incidentstore: path must not contain '?'")
	}
	if strings.HasPrefix(path, "file:") {
		// The driver would open it as a SQLite URI, naming another file
		// than the one prepareFile checked and made private.
		return nil, errors.New("incidentstore: path must not start with 'file:'; use ./file:... for a file of that name")
	}
	created, err := prepareFile(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?"+connParams)
	if err != nil {
		removeCreated(path, created)
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer per process; other processes wait on busy_timeout
	s := &Store{db: db, path: path}
	// Switching a new file to WAL takes an exclusive lock that SQLite does
	// not wait for with busy_timeout, so a second process opening the same
	// new file at that moment gets SQLITE_BUSY at once. Retry for as long
	// as busy_timeout would have waited.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = s.migrate()
		if err == nil || !isBusy(err) || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		_ = db.Close()
		// A busy file is another process's database now: keep it.
		removeCreated(path, created && !isBusy(err))
		return nil, explainCantOpen(path, err)
	}
	return s, nil
}

// explainCantOpen replaces SQLite's bare "unable to open database file"
// with the file it could not open and why, such as a database or its -wal
// written by another account.
func explainCantOpen(path string, err error) error {
	if !strings.Contains(err.Error(), "unable to open database file") {
		return err
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		f, oerr := os.OpenFile(path+suffix, os.O_RDWR, 0)
		if oerr == nil {
			_ = f.Close()
			continue
		}
		if suffix != "" && errors.Is(oerr, os.ErrNotExist) {
			continue
		}
		if errors.Is(oerr, os.ErrPermission) {
			return fmt.Errorf("%w (K8G needs to read and write it: it may belong to another user, as when another account or a container created it)", oerr)
		}
		return oerr
	}
	return err
}

// prepareFile makes sure the database file at path is private before
// SQLite opens it. A missing file is created empty with mode 0600 (SQLite
// treats an empty file as a new database and gives its -wal and -shm
// companions the database file's mode), whatever the umask; created
// reports that. An existing file must be a regular file; one open to the
// group or others is made private (0600 and its companions alike), since
// incidents, notes and the outbox drive what K8G reports and sends.
func prepareFile(path string) (created bool, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		if err = f.Close(); err != nil {
			_ = os.Remove(path)
			return false, err
		}
		return true, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return false, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("incidentstore: %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		// A database an older release or a looser umask left readable or
		// writable by others is made private; only its owner (or root) can
		// do that, so a file someone else owns is refused.
		for _, suffix := range []string{"", "-wal", "-shm"} {
			cst, err := os.Lstat(path + suffix)
			if err != nil {
				if suffix != "" && errors.Is(err, os.ErrNotExist) {
					continue
				}
				return false, err
			}
			if !cst.Mode().IsRegular() {
				return false, fmt.Errorf("incidentstore: %s is not a regular file", path+suffix)
			}
			if err := os.Chmod(path+suffix, cst.Mode().Perm()&0o700); err != nil {
				return false, fmt.Errorf("incidentstore: %s is open to group or others (mode %04o) and cannot be made private: %w", path+suffix, cst.Mode().Perm(), err)
			}
		}
	}
	return false, nil
}

// removeCreated deletes the database file Open created, and the journal
// files SQLite may have left beside it, after Open failed (a full disk,
// for example), so no empty stub is left to confuse the next run.
func removeCreated(path string, created bool) {
	if !created {
		return
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal", ""} {
		_ = os.Remove(path + suffix)
	}
}

// isBusy reports SQLITE_BUSY / "database is locked" from the driver.
func isBusy(err error) bool {
	m := err.Error()
	return strings.Contains(m, "SQLITE_BUSY") || strings.Contains(m, "database is locked")
}

func (s *Store) Close() error { return s.db.Close() }

// OpenReadOnly opens the existing database at path for reading only: the
// file is never created, migrated or made private, and SQLite refuses any
// write (mode=ro, query_only). SQLite may add the -wal and -shm files a
// reader of a WAL database needs, with the database file's mode, as any
// reader would. Its schema must be the one this binary writes, so every
// query matches the tables; an older file is upgraded by any command that
// opens it with Open.
func OpenReadOnly(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("incidentstore: path must not be empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("incidentstore: %s is not a regular file", path)
	}
	// A file: URI is the only form the driver opens with mode=ro; the
	// path is escaped so '?' or '#' in a name stay part of it.
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"}
	if runtime.GOOS == "windows" {
		u.Path = "/" + u.Path
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		_ = db.Close()
		return nil, explainCantOpen(abs, err)
	}
	if version > schemaVersion {
		_ = db.Close()
		return nil, fmt.Errorf("incidentstore: the database was written by a newer k8g (schema %d, this binary reads %d): read it with that version", version, schemaVersion)
	}
	if version != schemaVersion {
		_ = db.Close()
		return nil, fmt.Errorf("incidentstore: run 'k8g db size --db FILE' once to upgrade the database: it was written by an older k8g (schema %d, this binary reads %d) and a read never upgrades it", version, schemaVersion)
	}
	return &Store{db: db, path: abs}, nil
}

// migrations[i] upgrades the schema from version i-1 to i (index 0 is
// unused). They are applied incrementally from the current PRAGMA
// user_version, so older databases upgrade in place.
var migrations = []string{
	1: `
CREATE TABLE IF NOT EXISTS incidents (
	id            TEXT PRIMARY KEY,
	cluster       TEXT NOT NULL,
	namespace     TEXT NOT NULL,
	resource_kind TEXT NOT NULL,
	resource_name TEXT NOT NULL,
	severity      TEXT NOT NULL,
	lifecycle     TEXT NOT NULL,
	first_seen    TEXT NOT NULL,
	last_seen     TEXT NOT NULL,
	resolved_at   TEXT,
	occurrences   INTEGER NOT NULL,
	data          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_scope ON incidents(cluster, namespace, lifecycle);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen);
`,
	2: `
CREATE TABLE IF NOT EXISTS remediations (
	plan_id        TEXT PRIMARY KEY,
	operation      TEXT NOT NULL,
	resource_kind  TEXT NOT NULL,
	resource_namespace TEXT NOT NULL,
	resource_name  TEXT NOT NULL,
	status         TEXT NOT NULL,
	stage          TEXT NOT NULL,
	started_at     TEXT NOT NULL,
	finished_at    TEXT,
	plan_data      TEXT NOT NULL,
	result_data    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remediations_resource ON remediations(resource_kind, resource_namespace, resource_name);
CREATE INDEX IF NOT EXISTS idx_remediations_started_at ON remediations(started_at);
`,
	3: `
CREATE TABLE IF NOT EXISTS outbox (
	id            TEXT PRIMARY KEY,
	destination   TEXT NOT NULL,
	fingerprint   TEXT NOT NULL,
	event         TEXT NOT NULL,
	payload       TEXT NOT NULL,
	status        TEXT NOT NULL,
	attempts      INTEGER NOT NULL,
	last_error    TEXT,
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_status ON outbox(status);
CREATE INDEX IF NOT EXISTS idx_outbox_dest_fingerprint ON outbox(destination, fingerprint);
`,
	4: `
ALTER TABLE remediations ADD COLUMN incident_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_remediations_incident_id ON remediations(incident_id);
`,
	5: `
CREATE TABLE IF NOT EXISTS pending_investigations (
	id          TEXT PRIMARY KEY,
	accepted_at TEXT NOT NULL
);
`,
	6: `
ALTER TABLE remediations ADD COLUMN identity TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_remediations_identity ON remediations(identity, incident_id);
`,
	7: `
CREATE TABLE IF NOT EXISTS investigation_history (
	id            TEXT PRIMARY KEY,
	incident_id   TEXT NOT NULL,
	cluster       TEXT NOT NULL,
	namespace     TEXT NOT NULL,
	resource_kind TEXT NOT NULL,
	resource_name TEXT NOT NULL,
	started_at    TEXT NOT NULL,
	stop_reason   TEXT NOT NULL,
	data          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_investigation_history_incident_id ON investigation_history(incident_id, started_at);
`,
	8: `
ALTER TABLE incidents ADD COLUMN snapshot_path TEXT NOT NULL DEFAULT '';
`,
	// Store only normalized ResourceRefs and edge provenance. Evidence payloads
	// are intentionally excluded so adding historical graph context does not
	// widen this database's sensitive-data footprint.
	9: `
CREATE TABLE IF NOT EXISTS knowledge_nodes (
	cluster       TEXT NOT NULL,
	node_id       TEXT NOT NULL,
	schema_version TEXT NOT NULL,
	resource_data TEXT NOT NULL,
	observed      INTEGER NOT NULL,
	first_seen    TEXT NOT NULL,
	last_seen     TEXT NOT NULL,
	PRIMARY KEY (cluster, node_id)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_scope ON knowledge_nodes(cluster, last_seen);
CREATE TABLE IF NOT EXISTS knowledge_edges (
	cluster       TEXT NOT NULL,
	namespace     TEXT NOT NULL,
	from_id       TEXT NOT NULL,
	to_id         TEXT NOT NULL,
	relation      TEXT NOT NULL,
	schema_version TEXT NOT NULL,
	observed_at   TEXT NOT NULL,
	confidence    TEXT NOT NULL,
	evidence_refs TEXT NOT NULL,
	PRIMARY KEY (cluster, namespace, from_id, to_id, relation, observed_at)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_edges_scope_time ON knowledge_edges(cluster, namespace, observed_at);
CREATE INDEX IF NOT EXISTS idx_knowledge_edges_from ON knowledge_edges(cluster, namespace, from_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_knowledge_edges_to ON knowledge_edges(cluster, namespace, to_id, observed_at);
`,
	// Old rows have no separately indexed namespace. Mark them unknown until
	// a fresh graph observation supplies that scope; treating them as
	// cluster-scoped would risk exposing one namespace through another.
	10: `
CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_cluster_namespace ON knowledge_nodes(cluster, resource_namespace, last_seen);
`,
	11: `
CREATE TABLE IF NOT EXISTS runbook_documents (
	collection_id TEXT NOT NULL,
	document_id TEXT NOT NULL,
	relative_path TEXT NOT NULL,
	title TEXT NOT NULL,
	content_hash TEXT NOT NULL,
	content TEXT NOT NULL,
	indexed_at TEXT NOT NULL,
	PRIMARY KEY(collection_id, document_id)
);
CREATE INDEX IF NOT EXISTS idx_runbook_documents_collection ON runbook_documents(collection_id, relative_path);
`,
	12: `
CREATE INDEX IF NOT EXISTS idx_runbook_documents_entity_links ON runbook_documents(collection_id, entity_links);
`,
	// Retrieval chunks of indexed runbook documents and their embeddings.
	// An embedding row is reused while its chunk's content_hash is
	// unchanged; vectors are little-endian float32. Past incidents are not
	// copied here: their retrieval records are rebuilt from the incident
	// tables at query time, so this adds no sensitive data.
	13: `
CREATE TABLE IF NOT EXISTS rag_chunks (
	collection_id TEXT NOT NULL,
	document_id   TEXT NOT NULL,
	ordinal       INTEGER NOT NULL,
	chunk_id      TEXT NOT NULL,
	heading_path  TEXT NOT NULL,
	content       TEXT NOT NULL,
	content_hash  TEXT NOT NULL,
	PRIMARY KEY (collection_id, document_id, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_chunk ON rag_chunks(collection_id, chunk_id);
CREATE TABLE IF NOT EXISTS rag_embeddings (
	collection_id TEXT NOT NULL,
	chunk_id      TEXT NOT NULL,
	model         TEXT NOT NULL,
	content_hash  TEXT NOT NULL,
	dimensions    INTEGER NOT NULL,
	vector        BLOB NOT NULL,
	embedded_at   TEXT NOT NULL,
	PRIMARY KEY (collection_id, chunk_id, model)
);
CREATE INDEX IF NOT EXISTS idx_rag_embeddings_model ON rag_embeddings(collection_id, model);
`,
	// Learned ranking (internal/ranking): reopen counts, the feature vector
	// last scored per incident, labels and model versions. Every statement
	// is idempotent, so a database whose user_version was rolled back can
	// re-apply it.
	14: `
CREATE TABLE IF NOT EXISTS incident_reopens (
	incident_id  TEXT PRIMARY KEY,
	reopen_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ranking_feature_snapshots (
	incident_id   TEXT PRIMARY KEY,
	cluster       TEXT NOT NULL,
	namespace     TEXT NOT NULL,
	feature_set   TEXT NOT NULL,
	features      TEXT NOT NULL,
	model_version INTEGER NOT NULL,
	score         REAL NOT NULL,
	scored_at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ranking_feedback (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	incident_id     TEXT NOT NULL,
	label           TEXT NOT NULL CHECK (label IN ('actionable', 'noise')),
	source          TEXT NOT NULL,
	weight          REAL NOT NULL,
	actor           TEXT NOT NULL,
	note            TEXT NOT NULL,
	feature_set     TEXT NOT NULL,
	features        TEXT NOT NULL,
	features_origin TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	UNIQUE (incident_id, source, actor)
);
CREATE INDEX IF NOT EXISTS idx_ranking_feedback_created ON ranking_feedback(created_at, id);
CREATE TABLE IF NOT EXISTS ranking_models (
	version     INTEGER PRIMARY KEY AUTOINCREMENT,
	status      TEXT NOT NULL CHECK (status IN ('candidate', 'active', 'retired', 'rejected')),
	feature_set TEXT NOT NULL,
	weights     TEXT NOT NULL,
	metrics     TEXT NOT NULL,
	labels      INTEGER NOT NULL,
	reason      TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	promoted_at TEXT,
	retired_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_ranking_models_status ON ranking_models(status, version);
`,
	// A thinned history of each incident's ranking feature snapshots, so an
	// implicit label is built from the vector the incident had before the
	// event that produced it (a remediation, a resolution) rather than from
	// whatever it was scored with last. Only feature vectors are stored, no
	// evidence. Timestamps are fixed-width RFC 3339 (see rankingTime).
	15: `
CREATE TABLE IF NOT EXISTS ranking_feature_history (
	incident_id   TEXT NOT NULL,
	scored_at     TEXT NOT NULL,
	feature_set   TEXT NOT NULL,
	features      TEXT NOT NULL,
	model_version INTEGER NOT NULL,
	score         REAL NOT NULL,
	PRIMARY KEY (incident_id, scored_at)
);
`,
	// The append-only, hash-chained ranking event log (rankingevents.go).
	// The migration also records the existing models and labels as its
	// genesis event, so an older database is verified from then on.
	16: `
CREATE TABLE IF NOT EXISTS ranking_events (
	seq            INTEGER PRIMARY KEY,
	kind           TEXT NOT NULL,
	model_version  INTEGER NOT NULL,
	target_version INTEGER NOT NULL,
	model_hash     TEXT NOT NULL,
	feedback_id    INTEGER NOT NULL,
	label_hash     TEXT NOT NULL,
	actor          TEXT NOT NULL,
	principal      TEXT NOT NULL,
	reason         TEXT NOT NULL,
	detail         TEXT NOT NULL,
	at             TEXT NOT NULL,
	prev_hash      TEXT NOT NULL,
	hash           TEXT NOT NULL,
	mac            TEXT NOT NULL
);
`,
	// Outbox claims (outbox_drain.go): the drain that is sending a row and
	// until when (Unix nanoseconds), so two processes draining one --db
	// never send the same row. The columns are added by ensureColumn.
	17: `
CREATE INDEX IF NOT EXISTS idx_outbox_claim_owner ON outbox(claim_owner);
`,
	// The append-only, hash-chained incident case log (caseevents.go).
	18: caseEventsMigration,
	// Outbox drain pages (outbox_drain.go): one destination's Pending rows
	// in queue order, read a page at a time, without scanning the rows of
	// a destination that is down. It replaces idx_outbox_status, whose
	// queries it serves by its first column.
	19: `
CREATE INDEX IF NOT EXISTS idx_outbox_status_destination ON outbox(status, destination);
DROP INDEX IF EXISTS idx_outbox_status;
`,
}

var schemaVersion = len(migrations) - 1

// migrate runs in one write transaction (_txlock=immediate), so two
// processes opening a new or older database at the same time do not both
// apply the same steps: the second waits on busy_timeout, then reads the
// version the first committed.
func (s *Store) migrate() (err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	var version int
	if err = tx.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version < 0 {
		return fmt.Errorf("incidentstore: database schema version %d is invalid", version)
	}
	if version > schemaVersion {
		return fmt.Errorf("incidentstore: database schema version %d is newer than this binary supports (%d)", version, schemaVersion)
	}
	for v := version + 1; v <= schemaVersion; v++ {
		if v == 10 {
			if err = ensureColumn(tx, "knowledge_nodes", "resource_namespace", `ALTER TABLE knowledge_nodes ADD COLUMN resource_namespace TEXT NOT NULL DEFAULT '__unknown__'`); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
		}
		if v == 12 {
			if err = ensureColumn(tx, "runbook_documents", "entity_links", `ALTER TABLE runbook_documents ADD COLUMN entity_links TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
		}
		if v == 17 {
			if err = ensureColumn(tx, "outbox", "claim_owner", `ALTER TABLE outbox ADD COLUMN claim_owner TEXT`); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
			if err = ensureColumn(tx, "outbox", "claim_until", `ALTER TABLE outbox ADD COLUMN claim_until INTEGER`); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
		}
		if _, err = tx.Exec(migrations[v]); err != nil {
			return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
		}
		if v == 16 {
			if err = writeRankingGenesis(context.Background(), tx, time.Now()); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
		}
		if _, err = tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ensureColumn makes migrations 10, 12 and 17 safe for databases whose schema
// already contains the column while user_version still reports an older
// version (for example, after an interrupted or manual migration).
func ensureColumn(tx *sql.Tx, table, column, alter string) error {
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	_, err := tx.Exec(alter)
	return err
}

// Upsert records one run's grouped incidents for a cluster/namespace scope
// (namespace "" means all namespaces). Each incident is inserted as open or
// refreshed, reopening it if it was resolved. Open rows in the same scope
// that are absent from current are marked resolved at observedAt; this is
// the only transition to resolved.
//
// complete must be false when the snapshot is partial (for example missing
// permissions or a failed collector). A partial run still upserts what it
// saw but never resolves rows it could not see.
//
// A non-empty snapshotPath is stored on every row in current; "" leaves an
// existing SnapshotPath unchanged.
//
// In the same transaction it appends the observed case events
// (caseevents.go): detected for a new incident, reopened for a resolved
// one seen again, recovered for one this call resolves.
func (s *Store) Upsert(ctx context.Context, cluster, namespace string, current []domain.Incident, observedAt time.Time, complete bool, snapshotPath string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	seen := make(map[string]bool, len(current))
	// observed are the case events of this sample (internal/sre decides
	// which); an incident that stays open writes none, so a steady watch
	// adds no rows.
	var observed []sre.Event
	for _, inc := range current {
		seen[inc.ID] = true
		raw, err := json.Marshal(inc)
		if err != nil {
			return err
		}
		var lifecycle string
		var resolvedAt sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT lifecycle, resolved_at FROM incidents WHERE id = ?`, inc.ID).Scan(&lifecycle, &resolvedAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		exists := err == nil
		kind := sre.SeenKind(exists, lifecycle == StatusResolved)
		if kind != "" {
			var after time.Time
			if resolvedAt.Valid {
				after, _ = time.Parse(time.RFC3339Nano, resolvedAt.String)
			}
			observed = append(observed, observedEvent(kind, inc.ID, cluster, inc.Resource, observedAt, sre.Onset(inc.Timeline, after, observedAt)))
		}
		if exists {
			if kind == sre.KindReopened {
				if _, err := tx.ExecContext(ctx, `INSERT INTO incident_reopens (incident_id, reopen_count) VALUES (?, 1) ON CONFLICT(incident_id) DO UPDATE SET reopen_count = reopen_count + 1`, inc.ID); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE incidents SET severity=?, lifecycle=?, last_seen=?, resolved_at=NULL, occurrences=occurrences+1, data=?, snapshot_path=CASE WHEN ?<>'' THEN ? ELSE snapshot_path END WHERE id=?`,
				inc.Severity, StatusOpen, observedAt.UTC().Format(time.RFC3339Nano), string(raw), snapshotPath, snapshotPath, inc.ID); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO incidents (id, cluster, namespace, resource_kind, resource_name, severity, lifecycle, first_seen, last_seen, resolved_at, occurrences, data, snapshot_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?)`,
			inc.ID, cluster, namespace, inc.Resource.Kind, inc.Resource.Name, inc.Severity, StatusOpen, observedAt.UTC().Format(time.RFC3339Nano), observedAt.UTC().Format(time.RFC3339Nano), string(raw), snapshotPath); err != nil {
			return err
		}
	}
	if complete {
		rows, err := tx.QueryContext(ctx, `SELECT id, resource_kind, resource_name, COALESCE(json_extract(data, '$.resource.namespace'), '') FROM incidents WHERE cluster = ? AND namespace = ? AND lifecycle = ?`, cluster, namespace, StatusOpen)
		if err != nil {
			return err
		}
		var stale []string
		staleRefs := map[string]domain.ResourceRef{}
		if err := eachRow(rows, func() error {
			var id string
			var ref domain.ResourceRef
			if err := rows.Scan(&id, &ref.Kind, &ref.Name, &ref.Namespace); err != nil {
				return err
			}
			if !seen[id] {
				stale = append(stale, id)
				staleRefs[id] = ref
			}
			return nil
		}); err != nil {
			return err
		}
		for _, id := range stale {
			if _, err := tx.ExecContext(ctx, `UPDATE incidents SET lifecycle=?, resolved_at=? WHERE id=?`, StatusResolved, observedAt.UTC().Format(time.RFC3339Nano), id); err != nil {
				return err
			}
			observed = append(observed, observedEvent(sre.KindRecovered, id, cluster, staleRefs[id], observedAt, nil))
		}
	}
	if _, err := appendCaseEvents(ctx, tx, observed); err != nil {
		return err
	}
	return tx.Commit()
}

// ListFilter narrows List; zero-value fields mean "any". Since and Until
// select incidents active in that window: last seen at or after Since and
// first seen at or before Until.
type ListFilter struct {
	Cluster, Namespace, Lifecycle string
	Since, Until                  time.Time
	Limit                         int
}

// List returns matching rows, most recently seen first. Limit <= 0 defaults
// to 100 and is capped at 1000.
func (s *Store) List(ctx context.Context, f ListFilter) ([]Record, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	query := `SELECT id, cluster, namespace, resource_kind, resource_name, severity, lifecycle, first_seen, last_seen, resolved_at, occurrences, data, snapshot_path FROM incidents WHERE 1=1`
	var args []any
	if f.Cluster != "" {
		query += ` AND cluster = ?`
		args = append(args, f.Cluster)
	}
	if f.Namespace != "" {
		query += ` AND namespace = ?`
		args = append(args, f.Namespace)
	}
	if f.Lifecycle != "" {
		query += ` AND lifecycle = ?`
		args = append(args, f.Lifecycle)
	}
	// julianday() compares the variable-width RFC3339Nano text as time.
	if !f.Since.IsZero() {
		query += ` AND julianday(last_seen) >= julianday(?)`
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	if !f.Until.IsZero() {
		query += ` AND julianday(first_seen) <= julianday(?)`
		args = append(args, f.Until.UTC().Format(time.RFC3339Nano))
	}
	query += ` ORDER BY last_seen DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Get returns one record by its incident ID.
func (s *Store) Get(ctx context.Context, id string) (Record, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, cluster, namespace, resource_kind, resource_name, severity, lifecycle, first_seen, last_seen, resolved_at, occurrences, data, snapshot_path FROM incidents WHERE id = ?`, id)
	return scanRecord(row)
}

// PriorKnowledge returns the persisted incident with the same fingerprint,
// with its latest operator note (LatestOperatorNote), or nil, nil if there
// is none. Stale is set when LastSeen is older than
// maxAge, because the resource's state may have changed without its UID
// changing.
func (s *Store) PriorKnowledge(ctx context.Context, incidentID string, now time.Time, maxAge time.Duration) (*domain.PriorIncidentKnowledge, error) {
	r, err := s.Get(ctx, incidentID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	note, err := s.LatestOperatorNote(ctx, r.ID)
	if err != nil {
		return nil, err
	}
	return &domain.PriorIncidentKnowledge{
		IncidentID:   r.ID,
		FirstSeen:    r.FirstSeen,
		LastSeen:     r.LastSeen,
		Occurrences:  r.Occurrences,
		Severity:     r.Severity,
		Lifecycle:    r.Lifecycle,
		Stale:        now.Sub(r.LastSeen) > maxAge,
		OperatorNote: note,
	}, nil
}

// ConcurrentIncidents finds other incidents in the same cluster and
// namespace whose [FirstSeen, LastSeen] overlaps window. This catches
// shared causes the topology graph cannot relate (a Node problem, a shared
// dependency), but it is temporal co-occurrence only, not causation.
// excludeID is omitted; results are ordered by FirstSeen, newest first.
func (s *Store) ConcurrentIncidents(ctx context.Context, cluster, namespace, excludeID string, window [2]time.Time, limit int) ([]Record, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, cluster, namespace, resource_kind, resource_name, severity, lifecycle, first_seen, last_seen, resolved_at, occurrences, data, snapshot_path FROM incidents WHERE cluster = ? AND namespace = ? AND id != ? AND first_seen <= ? AND last_seen >= ? ORDER BY first_seen DESC LIMIT ?`,
		cluster, namespace, excludeID, window[1].UTC().Format(time.RFC3339Nano), window[0].UTC().Format(time.RFC3339Nano), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (Record, error) {
	var r Record
	var firstSeen, lastSeen, data string
	var resolvedAt sql.NullString
	if err := row.Scan(&r.ID, &r.Cluster, &r.Namespace, &r.ResourceKind, &r.ResourceName, &r.Severity, &r.Lifecycle, &firstSeen, &lastSeen, &resolvedAt, &r.Occurrences, &data, &r.SnapshotPath); err != nil {
		return Record{}, err
	}
	var err error
	if r.FirstSeen, err = time.Parse(time.RFC3339Nano, firstSeen); err != nil {
		return Record{}, err
	}
	if r.LastSeen, err = time.Parse(time.RFC3339Nano, lastSeen); err != nil {
		return Record{}, err
	}
	if resolvedAt.Valid {
		t, err := time.Parse(time.RFC3339Nano, resolvedAt.String)
		if err != nil {
			return Record{}, err
		}
		r.ResolvedAt = &t
	}
	if err := json.Unmarshal([]byte(data), &r.Incident); err != nil {
		return Record{}, err
	}
	return r, nil
}

// Prune deletes resolved rows whose resolved_at is before
// now.Add(-olderThan) and returns how many were removed. Open rows are
// never pruned.
func (s *Store) Prune(ctx context.Context, olderThan time.Duration, now time.Time) (int64, error) {
	cutoff := now.Add(-olderThan).UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `DELETE FROM incidents WHERE lifecycle = ? AND resolved_at IS NOT NULL AND resolved_at < ?`, StatusResolved, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RemediationRecord is one persisted remediation attempt. Plan and Result
// are opaque JSON so the schema is not coupled to the actionplan and
// remediation Go types.
type RemediationRecord struct {
	PlanID            string          `json:"planID"`
	Operation         string          `json:"operation"`
	ResourceKind      string          `json:"resourceKind"`
	ResourceNamespace string          `json:"resourceNamespace"`
	ResourceName      string          `json:"resourceName"`
	Status            string          `json:"status"`
	Stage             string          `json:"stage"`
	StartedAt         time.Time       `json:"startedAt"`
	FinishedAt        *time.Time      `json:"finishedAt,omitempty"`
	Plan              json.RawMessage `json:"plan"`
	Result            json.RawMessage `json:"result"`
	// IncidentID is the plan's advisory incident ID, if any. Whether that
	// incident resolved is determined by its lifecycle in the incidents
	// table, never by this record's Status.
	IncidentID string `json:"incidentID,omitempty"`
	// Identity is the authenticated caller ("" for the shared static
	// token). IdentityNoProgress uses it to detect one identity retrying
	// the same incident without progress.
	Identity string `json:"identity,omitempty"`
}

// UpsertRemediation records one remediation attempt. Plan IDs are
// single-use, so this is normally an insert; a later write of the same
// plan ID replaces the record, except that a denied attempt never replaces
// an existing one: a replayed approval is refused at its nonce, and that
// refusal must not hide the record of the attempt that ran.
func (s *Store) UpsertRemediation(ctx context.Context, r RemediationRecord) error {
	finishedAt := sql.NullString{}
	if r.FinishedAt != nil {
		finishedAt = sql.NullString{String: r.FinishedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if r.Status == RemediationDenied {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM remediations WHERE plan_id = ? LIMIT 1`, r.PlanID).Scan(&exists)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `REPLACE INTO remediations (plan_id, operation, resource_kind, resource_namespace, resource_name, status, stage, started_at, finished_at, plan_data, result_data, incident_id, identity) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.PlanID, r.Operation, r.ResourceKind, r.ResourceNamespace, r.ResourceName, r.Status, r.Stage, r.StartedAt.UTC().Format(time.RFC3339Nano), finishedAt, string(r.Plan), string(r.Result), r.IncidentID, r.Identity); err != nil {
		return err
	}
	return tx.Commit()
}

// RemediationDenied is the status of an attempt a gate refused before it
// changed anything.
const RemediationDenied = "denied"

// RemediationFilter narrows ListRemediations; zero-value fields mean "any".
type RemediationFilter struct {
	ResourceNamespace, ResourceName, Status, IncidentID, Identity string
	Limit                                                         int
}

// ListRemediations returns matching rows, most recently started first.
func (s *Store) ListRemediations(ctx context.Context, f RemediationFilter) ([]RemediationRecord, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	query := `SELECT plan_id, operation, resource_kind, resource_namespace, resource_name, status, stage, started_at, finished_at, plan_data, result_data, incident_id, identity FROM remediations WHERE 1=1`
	var args []any
	if f.ResourceNamespace != "" {
		query += ` AND resource_namespace = ?`
		args = append(args, f.ResourceNamespace)
	}
	if f.ResourceName != "" {
		query += ` AND resource_name = ?`
		args = append(args, f.ResourceName)
	}
	if f.Status != "" {
		query += ` AND status = ?`
		args = append(args, f.Status)
	}
	if f.IncidentID != "" {
		query += ` AND incident_id = ?`
		args = append(args, f.IncidentID)
	}
	if f.Identity != "" {
		query += ` AND identity = ?`
		args = append(args, f.Identity)
	}
	query += ` ORDER BY started_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RemediationRecord
	for rows.Next() {
		r, err := scanRemediationRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRemediation returns one record by its plan ID.
func (s *Store) GetRemediation(ctx context.Context, planID string) (RemediationRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT plan_id, operation, resource_kind, resource_namespace, resource_name, status, stage, started_at, finished_at, plan_data, result_data, incident_id, identity FROM remediations WHERE plan_id = ?`, planID)
	return scanRemediationRecord(row)
}

// IdentityNoProgress reports whether identity attempted remediation on
// incidentID at least minAttempts times since since while the incident,
// as re-observed by Upsert, is not resolved. execgateway uses a true
// result to suspend that identity.
func (s *Store) IdentityNoProgress(ctx context.Context, incidentID, identity string, since time.Time, minAttempts int) (bool, error) {
	if incidentID == "" || minAttempts < 1 {
		return false, nil
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediations WHERE incident_id = ? AND identity = ? AND started_at >= ?`, incidentID, identity, since.UTC().Format(time.RFC3339Nano)).Scan(&count); err != nil {
		return false, err
	}
	if count < minAttempts {
		return false, nil
	}
	inc, err := s.Get(ctx, incidentID)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	return inc.Lifecycle != StatusResolved, nil
}

// pendingInvestigationID keys the single "investigation owed" marker used
// by internal/alertwebhook. Pending work is one fresh pass over the
// process's configured scope, not per-alert, so one row set before the
// pass and cleared after it lets a killed process resume on restart.
const pendingInvestigationID = "webhook"

// SetPendingInvestigation records that an investigation is owed. It is
// idempotent; a repeat call only refreshes accepted_at.
func (s *Store) SetPendingInvestigation(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO pending_investigations (id, accepted_at) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET accepted_at = excluded.accepted_at`, pendingInvestigationID, now.UTC().Format(time.RFC3339Nano))
	return err
}

// ClearPendingInvestigation removes the marker once the investigation has
// returned, whatever its outcome.
func (s *Store) ClearPendingInvestigation(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM pending_investigations WHERE id = ?`, pendingInvestigationID)
	return err
}

// HasPendingInvestigation reports whether an investigation was left owed
// by a previous process run that never cleared it (e.g. killed between
// accepting a webhook and the investigation returning).
func (s *Store) HasPendingInvestigation(ctx context.Context) (bool, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM pending_investigations WHERE id = ?`, pendingInvestigationID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// InvestigationRecord is one persisted domain.Investigation run, kept
// associated with the incidentID it was performed for.
type InvestigationRecord struct {
	ID            string
	IncidentID    string
	Cluster       string
	Namespace     string
	ResourceKind  string
	ResourceName  string
	StartedAt     time.Time
	Investigation domain.Investigation
}

// SaveInvestigation inserts a new history row for incidentID; unlike
// Upsert it keeps every run. The row ID is incidentID plus startedAt at
// nanosecond precision, since an investigation has no ID of its own.
func (s *Store) SaveInvestigation(ctx context.Context, incidentID, cluster, namespace, resourceKind, resourceName string, startedAt time.Time, inv domain.Investigation) error {
	data, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	id := incidentID + "@" + startedAt.UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `INSERT INTO investigation_history (id, incident_id, cluster, namespace, resource_kind, resource_name, started_at, stop_reason, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, incidentID, cluster, namespace, resourceKind, resourceName, startedAt.UTC().Format(time.RFC3339Nano), inv.StopReason, string(data))
	return err
}

// InvestigationHistory returns up to limit past investigations recorded
// for incidentID, most recently started first.
func (s *Store) InvestigationHistory(ctx context.Context, incidentID string, limit int) ([]InvestigationRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident_id, cluster, namespace, resource_kind, resource_name, started_at, data FROM investigation_history WHERE incident_id = ? ORDER BY started_at DESC LIMIT ?`, incidentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InvestigationRecord
	for rows.Next() {
		var r InvestigationRecord
		var startedAt, data string
		if err := rows.Scan(&r.ID, &r.IncidentID, &r.Cluster, &r.Namespace, &r.ResourceKind, &r.ResourceName, &startedAt, &data); err != nil {
			return nil, err
		}
		if r.StartedAt, err = time.Parse(time.RFC3339Nano, startedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &r.Investigation); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecentInvestigations returns up to limit investigation history rows
// across all incidents, most recently started first, for offline uses such
// as dataset export. Rows whose stored investigation cannot be decoded are
// skipped and counted rather than failing the whole read.
func (s *Store) RecentInvestigations(ctx context.Context, limit int) (records []InvestigationRecord, undecodable int, err error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 10000 {
		limit = 10000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident_id, cluster, namespace, resource_kind, resource_name, started_at, data FROM investigation_history ORDER BY started_at DESC, id LIMIT ?`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var r InvestigationRecord
		var startedAt, data string
		if err := rows.Scan(&r.ID, &r.IncidentID, &r.Cluster, &r.Namespace, &r.ResourceKind, &r.ResourceName, &startedAt, &data); err != nil {
			return nil, 0, err
		}
		var perr, jerr error
		r.StartedAt, perr = time.Parse(time.RFC3339Nano, startedAt)
		jerr = json.Unmarshal([]byte(data), &r.Investigation)
		if perr != nil || jerr != nil {
			undecodable++
			continue
		}
		records = append(records, r)
	}
	return records, undecodable, rows.Err()
}

func scanRemediationRecord(row rowScanner) (RemediationRecord, error) {
	var r RemediationRecord
	var startedAt, planData, resultData string
	var finishedAt sql.NullString
	if err := row.Scan(&r.PlanID, &r.Operation, &r.ResourceKind, &r.ResourceNamespace, &r.ResourceName, &r.Status, &r.Stage, &startedAt, &finishedAt, &planData, &resultData, &r.IncidentID, &r.Identity); err != nil {
		return RemediationRecord{}, err
	}
	var err error
	if r.StartedAt, err = time.Parse(time.RFC3339Nano, startedAt); err != nil {
		return RemediationRecord{}, err
	}
	if finishedAt.Valid {
		t, err := time.Parse(time.RFC3339Nano, finishedAt.String)
		if err != nil {
			return RemediationRecord{}, err
		}
		r.FinishedAt = &t
	}
	r.Plan = json.RawMessage(planData)
	r.Result = json.RawMessage(resultData)
	return r, nil
}
