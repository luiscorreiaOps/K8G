// Package incidentstore persists domain.Incident records across process
// runs in a local embedded SQLite file, tracking lifecycle, recurring
// fingerprints, persistent dedup and retention/TTL. It is entirely
// optional: nothing in this project requires a Store to exist, and
// every CLI command that can write to one works identically without it.
//
// An Incident's ID (see internal/incidents.Group) already is a stable
// fingerprint -- hash("ownership-v1", root-resource-key-by-UID) -- so the
// same underlying resource produces the same row across runs until it is
// actually deleted and recreated (a new UID), which is exactly the
// recurring-fingerprint identity this package persists against.
//
// domain.Incident.Status is NOT a lifecycle field here -- it already means
// the analysis Report's completeness ("complete"/"partial") at Group time,
// unrelated to this package's own open/resolved lifecycle tracking, which
// is this package's own concern.
package incidentstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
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
	// SnapshotPath is the most recent non-empty path a caller passed to
	// Upsert for this incident ID -- typically a store.Store.Save result,
	// i.e. the Evidence Vault bundle (plain or *.json.enc) that produced
	// this row's latest observation. Empty when no caller ever saved one
	// (e.g. 'incidents --db' without '--store-dir', or a webhook path
	// that never persists bundles at all).
	SnapshotPath string `json:"snapshotPath,omitempty"`
}

// Store wraps one SQLite database file. A single Store is safe for
// concurrent use (database/sql pools its own connections); SQLite itself
// serializes concurrent writers at the file level.
type Store struct {
	db *sql.DB
}

// Open creates (if needed) and migrates the SQLite file at path. An empty
// path is rejected -- callers deciding whether persistence is wanted at all
// should simply not call Open, not pass "" expecting an in-memory no-op.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("incidentstore: path must not be empty")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: avoid concurrent-writer busy errors from this process's own pool
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// migrations[i] upgrades the database from schema version i to i+1
// (index 0 is unused -- "migrations[1]" takes version 0 -> 1). Applied
// incrementally from whatever PRAGMA user_version already is, not just
// run-once-from-zero, so a database created by an earlier version of this
// package upgrades in place rather than needing a fresh file.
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
}

var schemaVersion = len(migrations) - 1

func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > schemaVersion {
		return fmt.Errorf("incidentstore: database schema version %d is newer than this binary supports (%d)", version, schemaVersion)
	}
	for v := version + 1; v <= schemaVersion; v++ {
		if v == 10 {
			if err := s.ensureKnowledgeNodeNamespaceColumn(); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
		}
		if v == 12 {
			if err := s.ensureRunbookDocumentsEntityLinksColumn(); err != nil {
				return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
			}
		}
		if _, err := s.db.Exec(migrations[v]); err != nil {
			return fmt.Errorf("incidentstore: migration to version %d failed: %w", v, err)
		}
		if _, err := s.db.Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
			return err
		}
	}
	return nil
}

// ensureKnowledgeNodeNamespaceColumn makes migration 10 safe for databases
// whose schema already contains the column while user_version still reports
// an older version (for example, after an interrupted/manual migration).
func (s *Store) ensureKnowledgeNodeNamespaceColumn() error {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('knowledge_nodes') WHERE name = ?`, "resource_namespace").Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	_, err := s.db.Exec(`ALTER TABLE knowledge_nodes ADD COLUMN resource_namespace TEXT NOT NULL DEFAULT '__unknown__'`)
	return err
}

// ensureRunbookDocumentsEntityLinksColumn makes migration 12 safe for
// databases whose schema already contains the column, mirroring
// ensureKnowledgeNodeNamespaceColumn's own reasoning.
func (s *Store) ensureRunbookDocumentsEntityLinksColumn() error {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('runbook_documents') WHERE name = ?`, "entity_links").Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	_, err := s.db.Exec(`ALTER TABLE runbook_documents ADD COLUMN entity_links TEXT NOT NULL DEFAULT ''`)
	return err
}

// Upsert records one run's full set of grouped incidents for the given
// cluster/namespace scope (namespace "" meaning all-namespaces, matching
// this project's own --all-namespaces convention). Every incident in
// current either inserts a new row (lifecycle=open, occurrences=1) or
// updates an existing one (last_seen/occurrences/severity/data refreshed,
// lifecycle reopened to "open" if it had been resolved). Any PREVIOUSLY
// open row in this exact scope whose ID is absent from current is marked
// resolved with resolvedAt=observedAt -- this is the only place lifecycle
// transitions to resolved, and it only ever happens for the same
// cluster/namespace scope a caller actually re-observed, never globally.
//
// complete must be false whenever the snapshot that produced current is
// known partial (missing permissions, a failed collector, etc) -- e.g.
// analyzers.Report.Status == "partial". A partial snapshot upserts/reopens
// every incident it did observe exactly as a complete one would, but never
// resolves a previously open row just because that run's collection could
// not see it.
//
// snapshotPath, when non-empty, is recorded on every row in current as its
// SnapshotPath (see Record) -- the Evidence Vault bundle path that produced
// this exact observation, if a caller saved one for this run. Passing ""
// leaves any existing SnapshotPath on an already-present row untouched,
// since "" only ever means "this caller did not save a bundle this time",
// never "clear the previously known one".
func (s *Store) Upsert(ctx context.Context, cluster, namespace string, current []domain.Incident, observedAt time.Time, complete bool, snapshotPath string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	seen := make(map[string]bool, len(current))
	for _, inc := range current {
		seen[inc.ID] = true
		raw, err := json.Marshal(inc)
		if err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM incidents WHERE id = ?`, inc.ID).Scan(&exists); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		} else if err == nil {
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
		rows, err := tx.QueryContext(ctx, `SELECT id FROM incidents WHERE cluster = ? AND namespace = ? AND lifecycle = ?`, cluster, namespace, StatusOpen)
		if err != nil {
			return err
		}
		var stale []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			if !seen[id] {
				stale = append(stale, id)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, id := range stale {
			if _, err := tx.ExecContext(ctx, `UPDATE incidents SET lifecycle=?, resolved_at=? WHERE id=?`, StatusResolved, observedAt.UTC().Format(time.RFC3339Nano), id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ListFilter narrows List; zero-value fields mean "any".
type ListFilter struct {
	Cluster, Namespace, Lifecycle string
	Limit                         int
}

// List returns matching rows, most recently seen first. Limit <= 0 defaults
// to 100 and is always capped at 1000, so an unbounded filter can never
// return an unbounded result.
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

// PriorKnowledge looks up a past, persisted Incident sharing incidentID
// (the SAME fingerprint -- same root resource UID, per
// internal/incidents.Group) and reports it with real invalidation
// bookkeeping: nil, nil when nothing is on record (not an error -- "no
// prior knowledge" is the common, expected case for a resource seen for
// the first time); otherwise Stale is set whenever the record's own
// LastSeen is older than maxAge, since the underlying root resource/state
// could easily have changed since without its UID (and thus this exact
// fingerprint) ever changing.
func (s *Store) PriorKnowledge(ctx context.Context, incidentID string, now time.Time, maxAge time.Duration) (*domain.PriorIncidentKnowledge, error) {
	r, err := s.Get(ctx, incidentID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &domain.PriorIncidentKnowledge{
		IncidentID:  r.ID,
		FirstSeen:   r.FirstSeen,
		LastSeen:    r.LastSeen,
		Occurrences: r.Occurrences,
		Severity:    r.Severity,
		Lifecycle:   r.Lifecycle,
		Stale:       now.Sub(r.LastSeen) > maxAge,
	}, nil
}

// ConcurrentIncidents finds OTHER incidents in the same cluster and
// namespace whose own [FirstSeen,LastSeen] window overlaps window --
// cross-service/cross-dependency correlation BEYOND ownership (this
// project's existing topology graph only ever relates resources that are
// actually owned by/selected by/routed to one another). Two resources
// with no ownership relation at all can still genuinely share an
// external cause (a Node problem, a shared dependency neither owns the
// other) -- having no owner edge between them is not evidence that they
// are unrelated, only that this project cannot establish a causal link.
// Deliberately named "Concurrent", not "Correlated" or "Caused-by": this
// is temporal co-occurrence only, exactly as uncertain as any other
// correlation-not-causation signal elsewhere in this project. excludeID
// is always omitted from the result (never correlate an incident with
// itself); results are ordered by FirstSeen, most recent overlap first.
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

// Prune permanently deletes resolved rows whose resolved_at is older than
// now.Add(-olderThan) (retention/TTL); it never touches open
// rows regardless of age. Returns how many rows were removed.
func (s *Store) Prune(ctx context.Context, olderThan time.Duration, now time.Time) (int64, error) {
	cutoff := now.Add(-olderThan).UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `DELETE FROM incidents WHERE lifecycle = ? AND resolved_at IS NOT NULL AND resolved_at < ?`, StatusResolved, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RemediationRecord is one persisted remediation attempt: the full draft
// Plan and the Execute Result, both kept as opaque JSON -- this package
// deliberately does not import internal/actionplan or internal/remediation
// to avoid coupling the database schema to those packages' exact Go types;
// a caller marshals its own Plan/Result and this package only persists and
// returns bytes, decoded by the caller.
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
	// IncidentID optionally carries the actionplan.Plan.IncidentID this
	// attempt's own plan was drafted with ("" when the plan was not
	// associated with one) -- pure bookkeeping, exactly as advisory here as
	// it is on the plan itself. Whether the named incident actually
	// resolved is answered ONLY by looking up its current lifecycle via
	// Get/List on the incidents table (populated by Upsert's own
	// independent re-observation), never by this record's own Status.
	IncidentID string `json:"incidentID,omitempty"`
	// Identity is the authenticated caller this attempt's own request was
	// attributed to -- "" for the shared static-token sentinel (see
	// internal/execgateway's own TokenReviewer-based authenticate), a
	// stable per-credential subject string otherwise. Purely advisory
	// bookkeeping like IncidentID, but it is what IdentityNoProgress reads
	// to decide whether ONE identity has kept retrying the SAME incident
	// without it ever reaching StatusResolved.
	Identity string `json:"identity,omitempty"`
}

// UpsertRemediation records one remediation attempt -- its plan and
// result, persisted alongside incident history. A plan ID is a one-shot,
// single-use identity per this project's own approval model
// (internal/remediation's nonce/TTL/consumed-approval design), so this is
// always a fresh insert in practice; REPLACE is used only so re-persisting
// the exact same plan ID (e.g. a retried CLI invocation after a transient
// database error) overwrites rather than erroring, never silently
// duplicating.
func (s *Store) UpsertRemediation(ctx context.Context, r RemediationRecord) error {
	finishedAt := sql.NullString{}
	if r.FinishedAt != nil {
		finishedAt = sql.NullString{String: r.FinishedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `REPLACE INTO remediations (plan_id, operation, resource_kind, resource_namespace, resource_name, status, stage, started_at, finished_at, plan_data, result_data, incident_id, identity) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.PlanID, r.Operation, r.ResourceKind, r.ResourceNamespace, r.ResourceName, r.Status, r.Stage, r.StartedAt.UTC().Format(time.RFC3339Nano), finishedAt, string(r.Plan), string(r.Result), r.IncidentID, r.Identity)
	return err
}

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

// IdentityNoProgress reports whether identity has attempted remediation
// on incidentID at least minAttempts times at or after since, while that
// incident's own lifecycle (populated independently by Upsert's own
// re-observation on every fresh collection pass, never by a
// RemediationRecord's own reported Status) has never reached
// StatusResolved. This is the "repeated remediation without progress"
// signal: callers (execgateway) use a true result to trip that
// identity's kill switch (State.Suspend) automatically. It is
// deliberately silent on WHY progress stalled -- that diagnosis is for a
// human, this is only the trigger.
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

// pendingInvestigationID is the fixed row key for the single durable
// "an investigation is owed" marker this package tracks for
// internal/alertwebhook. There is exactly one logical unit of pending work
// at a time (a fresh collect-analyze-persist pass over this process's own
// configured cluster/namespace scope, not per-alert evidence), so a single
// fixed-id row -- set before the work starts, cleared once it returns,
// regardless of success or failure -- is enough to let a process that was
// killed mid-investigation (or between accepting a webhook and starting
// one) resume that one outstanding pass on its next startup, matching the
// in-memory inFlight guard's own one-at-a-time semantics.
const pendingInvestigationID = "webhook"

// SetPendingInvestigation durably records that a fresh investigation is
// owed, before the caller starts running one. Idempotent: calling it again
// while already pending is a harmless no-op (the accepted_at timestamp is
// refreshed, nothing else changes).
func (s *Store) SetPendingInvestigation(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO pending_investigations (id, accepted_at) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET accepted_at = excluded.accepted_at`, pendingInvestigationID, now.UTC().Format(time.RFC3339Nano))
	return err
}

// ClearPendingInvestigation removes the durable marker once the
// investigation it recorded has returned (regardless of outcome -- an
// error there already surfaces through the caller's own Notify hook, and
// retrying automatically is not this method's concern, only restart
// durability is).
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

// SaveInvestigation records one investigation run against incidentID.
// Unlike Upsert on incidents (which overwrites the latest snapshot of a
// recurring fingerprint), this always INSERTs a new row: the whole point
// of this table is answering "every hypothesis/plan this incident has
// ever been investigated with", not just the latest one, mirroring how
// ListRemediations already preserves one row per attempt rather than
// collapsing them. id is derived from incidentID and startedAt (at
// nanosecond precision) rather than a caller-supplied identity, since a
// planner.Result carries no identity of its own.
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
