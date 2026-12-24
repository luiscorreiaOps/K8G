package incidentstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// The incident case log (migration 18) is persistence only: which event an
// observation or a person produces, and what the events mean, is decided
// by internal/sre. Rows are append-only (SQL triggers abort UPDATE and
// DELETE) and hash-chained in global order: each row's hash covers its
// fields and the previous row's hash.
//
// The chain has no key. It detects a row edited or removed in the middle
// of the log, rows reordered, and accidents; someone who can rewrite the
// whole file can also drop the triggers and recompute every hash, and a
// removed tail is indistinguishable from a shorter log.

// caseEventFormat tags the hashed encoding of an event.
const caseEventFormat = "k8g.case-event/v1"

// caseTime is a fixed-width UTC time, so stored times compare as text.
const caseTime = "2006-01-02T15:04:05.000000000Z"

// Bounds on what one read loads.
const (
	// MaxCaseEvents is the most events read for one case (the newest).
	MaxCaseEvents = 5000
	// MaxCases is the most cases one list or metrics read folds, and
	// maxCaseScanEvents the most events it loads for them.
	MaxCases          = 2000
	maxCaseScanEvents = 100000
)

const caseEventsTriggers = `
CREATE TRIGGER IF NOT EXISTS incident_case_events_no_update BEFORE UPDATE ON incident_case_events
BEGIN SELECT RAISE(ABORT, 'incident_case_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS incident_case_events_no_delete BEFORE DELETE ON incident_case_events
BEGIN SELECT RAISE(ABORT, 'incident_case_events is append-only'); END;
`

// caseEventsMigration creates the case log. It is self-contained so it can
// be renumbered when migrations from other branches are merged.
const caseEventsMigration = `
CREATE TABLE IF NOT EXISTS incident_case_events (
	seq            INTEGER PRIMARY KEY AUTOINCREMENT,
	incident_id    TEXT NOT NULL,
	at             TEXT NOT NULL,
	kind           TEXT NOT NULL,
	origin         TEXT NOT NULL,
	actor          TEXT NOT NULL,
	recorded_by    TEXT NOT NULL,
	owner          TEXT NOT NULL,
	note           TEXT NOT NULL,
	still_observed INTEGER NOT NULL,
	onset          TEXT NOT NULL,
	cluster        TEXT NOT NULL,
	namespace      TEXT NOT NULL,
	resource       TEXT NOT NULL,
	prev_hash      BLOB NOT NULL,
	hash           BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_case_events_incident ON incident_case_events(incident_id, seq);
` + caseEventsTriggers

// caseRow is an event as stored: every column, text unmodified.
type caseRow struct {
	seq                                             int64
	incidentID, at, kind, origin, actor, recordedBy string
	owner, note                                     string
	stillObserved                                   bool
	onset, cluster, namespace, resource             string
	// prevHash and hash are raw SHA-256 sums (32 bytes; prevHash is empty
	// for the first row), stored as blobs to keep the log small.
	prevHash, hash []byte
}

const caseColumns = `seq, incident_id, at, kind, origin, actor, recorded_by, owner, note, still_observed, onset, cluster, namespace, resource, prev_hash, hash`

func scanCaseRow(row rowScanner) (caseRow, error) {
	var r caseRow
	var still int64
	err := row.Scan(&r.seq, &r.incidentID, &r.at, &r.kind, &r.origin, &r.actor, &r.recordedBy, &r.owner, &r.note, &still, &r.onset, &r.cluster, &r.namespace, &r.resource, &r.prevHash, &r.hash)
	r.stillObserved = still != 0
	return r, err
}

// computeHash is the SHA-256 of every field but the hash, tagged with the
// format. encoding/json writes struct fields in declaration order, so the
// encoding is deterministic.
func (r caseRow) computeHash() []byte {
	raw, _ := json.Marshal(struct {
		Format        string `json:"format"`
		Seq           int64  `json:"seq"`
		IncidentID    string `json:"incidentID"`
		At            string `json:"at"`
		Kind          string `json:"kind"`
		Origin        string `json:"origin"`
		Actor         string `json:"actor"`
		RecordedBy    string `json:"recordedBy"`
		Owner         string `json:"owner"`
		Note          string `json:"note"`
		StillObserved bool   `json:"stillObserved"`
		Onset         string `json:"onset"`
		Cluster       string `json:"cluster"`
		Namespace     string `json:"namespace"`
		Resource      string `json:"resource"`
		PrevHash      string `json:"prevHash"`
	}{caseEventFormat, r.seq, r.incidentID, r.at, r.kind, r.origin, r.actor, r.recordedBy, r.owner, r.note, r.stillObserved, r.onset, r.cluster, r.namespace, r.resource, hex.EncodeToString(r.prevHash)})
	sum := sha256.Sum256(raw)
	return sum[:]
}

// event is the row as read: every text cleaned again, whatever the row
// holds.
func (r caseRow) event() sre.Event {
	e := sre.Event{
		Seq: r.seq, IncidentID: shownID(r.incidentID), Kind: sre.CleanIdentity(r.kind), Origin: sre.CleanIdentity(r.origin),
		Actor: sre.CleanIdentity(r.actor), RecordedBy: sre.CleanIdentity(r.recordedBy), Owner: sre.CleanIdentity(r.owner),
		Note: sre.CleanNote(r.note), StillObserved: r.stillObserved, Cluster: sre.CleanIdentity(r.cluster),
		Namespace: sre.CleanIdentity(r.namespace), Resource: sre.CleanIdentity(r.resource),
	}
	if t, err := time.Parse(time.RFC3339Nano, r.at); err == nil {
		e.At = t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, r.onset); err == nil {
		u := t.UTC()
		e.Onset = &u
	}
	return e
}

// shownID is a stored incident ID as shown: unchanged when it has the
// accepted shape, cleaned otherwise.
func shownID(id string) string {
	if sre.ValidIncidentID(id) == nil {
		return id
	}
	return sre.CleanIdentity(id)
}

func newCaseRow(e sre.Event) caseRow {
	r := caseRow{
		incidentID: e.IncidentID, at: e.At.UTC().Format(caseTime), kind: e.Kind, origin: e.Origin,
		actor: sre.CleanIdentity(e.Actor), recordedBy: sre.CleanIdentity(e.RecordedBy), owner: sre.CleanIdentity(e.Owner),
		note: sre.CleanNote(e.Note), stillObserved: e.StillObserved, cluster: sre.CleanIdentity(e.Cluster),
		namespace: sre.CleanIdentity(e.Namespace), resource: sre.CleanIdentity(e.Resource),
	}
	if e.Onset != nil {
		r.onset = e.Onset.UTC().Format(caseTime)
	}
	return r
}

// appendCaseEvents chains events onto the log inside tx, which must hold
// the write lock (every transaction of this package is immediate).
func appendCaseEvents(ctx context.Context, tx *sql.Tx, events []sre.Event) ([]sre.Event, error) {
	if len(events) == 0 {
		return nil, nil
	}
	var seq int64
	prev := []byte{} // the first row links to nothing
	err := tx.QueryRowContext(ctx, `SELECT seq, hash FROM incident_case_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	out := make([]sre.Event, 0, len(events))
	for _, e := range events {
		r := newCaseRow(e)
		seq++
		r.seq, r.prevHash = seq, prev
		r.hash = r.computeHash()
		res, err := tx.ExecContext(ctx, `INSERT INTO incident_case_events (`+caseColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.seq, r.incidentID, r.at, r.kind, r.origin, r.actor, r.recordedBy, r.owner, r.note, r.stillObserved, r.onset, r.cluster, r.namespace, r.resource, r.prevHash, r.hash)
		if err != nil {
			return nil, err
		}
		// A trigger added outside K8G can drop the row (RAISE(IGNORE))
		// and still report success; an event that was not stored is an
		// error, never a silent no-op.
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return nil, fmt.Errorf("%w: event %d was not stored (%d rows written); run 'k8g cases verify'", ErrCaseLogTampered, r.seq, n)
		}
		prev = r.hash
		out = append(out, r.event())
	}
	return out, nil
}

// observedEvent is the event a detection sample records for inc.
func observedEvent(kind, id, cluster string, ref domain.ResourceRef, at time.Time, onset *time.Time) sre.Event {
	return sre.Event{IncidentID: id, At: at, Kind: kind, Origin: sre.OriginObserved, Actor: sre.ActorK8G, RecordedBy: recorder(),
		Onset: onset, Cluster: cluster, Namespace: ref.Namespace, Resource: ref.Kind + "/" + ref.Name}
}

// CaseEvents returns the incident's events in log order: the newest
// MaxCaseEvents when there are more (truncated). It implements
// sre.CaseReader.
func (s *Store) CaseEvents(ctx context.Context, incidentID string) ([]sre.Event, bool, error) {
	return caseEvents(ctx, s.db, incidentID)
}

func caseEvents(ctx context.Context, q querier, incidentID string) ([]sre.Event, bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+caseColumns+` FROM incident_case_events WHERE incident_id = ? ORDER BY seq DESC LIMIT ?`, incidentID, MaxCaseEvents+1)
	if err != nil {
		return nil, false, err
	}
	var out []sre.Event
	err = eachRow(rows, func() error {
		r, err := scanCaseRow(rows)
		if err != nil {
			return err
		}
		out = append(out, r.event())
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	truncated := len(out) > MaxCaseEvents
	if truncated {
		out = out[:MaxCaseEvents]
	}
	slices.Reverse(out)
	return out, truncated, nil
}

// ObservedState returns the incident row's detection lifecycle, or nil
// when there is no row. It implements sre.CaseReader.
func (s *Store) ObservedState(ctx context.Context, incidentID string) (*sre.ObservedState, error) {
	return observedState(ctx, s.db, incidentID)
}

func observedState(ctx context.Context, q querier, incidentID string) (*sre.ObservedState, error) {
	var lifecycle, first, last, severity string
	var resolved sql.NullString
	err := q.QueryRowContext(ctx, `SELECT lifecycle, first_seen, last_seen, resolved_at, severity FROM incidents WHERE id = ?`, incidentID).Scan(&lifecycle, &first, &last, &resolved, &severity)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseObserved(lifecycle, first, last, resolved, severity), nil
}

func parseObserved(lifecycle, first, last string, resolved sql.NullString, severity string) *sre.ObservedState {
	o := &sre.ObservedState{Lifecycle: sre.CleanIdentity(lifecycle)}
	switch severity {
	case "critical", "warning", "info":
		o.Severity = severity
	}
	if t, err := time.Parse(time.RFC3339Nano, first); err == nil {
		o.FirstSeen = t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, last); err == nil {
		o.LastSeen = t.UTC()
	}
	if resolved.Valid {
		if t, err := time.Parse(time.RFC3339Nano, resolved.String); err == nil {
			u := t.UTC()
			o.ResolvedAt = &u
		}
	}
	return o
}

// CaseChange is what one human action did.
type CaseChange struct {
	Event sre.Event `json:"event"`
	From  string    `json:"from"`
	To    string    `json:"to"`
	Case  sre.Case  `json:"case"`
}

// ErrNoCase is returned when an incident has neither a row nor a case
// event.
var ErrNoCase = sre.ErrNoCase

// RecordCaseAction applies a person's action to an incident's case in one
// write transaction: it reads the incident and its events, lets
// sre.Decide accept or refuse the action, and appends the event with the
// recorder of this process. Two people acting at once are serialized; the
// second sees the first's change.
func (s *Store) RecordCaseAction(ctx context.Context, incidentID string, a sre.Action) (CaseChange, error) {
	if err := sre.ValidIncidentID(incidentID); err != nil {
		return CaseChange{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CaseChange{}, err
	}
	defer func() { _ = tx.Rollback() }()
	obs, err := observedState(ctx, tx, incidentID)
	if err != nil {
		return CaseChange{}, err
	}
	events, truncated, err := caseEvents(ctx, tx, incidentID)
	if err != nil {
		return CaseChange{}, err
	}
	if obs == nil && len(events) == 0 {
		return CaseChange{}, ErrNoCase
	}
	if err := checkCaseLog(ctx, tx, incidentID); err != nil {
		return CaseChange{}, err
	}
	before := sre.Fold(incidentID, events)
	e, err := sre.Decide(before, obs != nil && obs.Lifecycle == StatusOpen, a)
	if err != nil {
		return CaseChange{}, err
	}
	e.Origin, e.RecordedBy = sre.OriginHuman, recorder()
	e.Cluster, e.Namespace, e.Resource = before.Cluster, before.Namespace, before.Resource
	if obs != nil {
		var cluster, kind, name, data string
		if err := tx.QueryRowContext(ctx, `SELECT cluster, resource_kind, resource_name, data FROM incidents WHERE id = ?`, incidentID).Scan(&cluster, &kind, &name, &data); err != nil {
			return CaseChange{}, err
		}
		var inc domain.Incident
		_ = json.Unmarshal([]byte(data), &inc)
		e.Cluster, e.Namespace, e.Resource = cluster, inc.Resource.Namespace, kind+"/"+name
	}
	written, err := appendCaseEvents(ctx, tx, []sre.Event{e})
	if err != nil {
		return CaseChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return CaseChange{}, err
	}
	after := sre.Fold(incidentID, append(events, written...))
	after.Observed, after.Truncated = obs, truncated
	return CaseChange{Event: written[0], From: before.Status, To: after.Status, Case: after}, nil
}

// CaseFilter narrows the cases ListCases and CasesActive read; empty
// fields mean any.
type CaseFilter struct {
	Cluster, Namespace string
	// Since and Until select cases with an event in that window
	// (CasesActive only).
	Since, Until time.Time
}

// ListCases folds the MaxCases most recently active cases matching f,
// most recently active first. truncated says more cases (or more events
// than the scan bound) exist.
func (s *Store) ListCases(ctx context.Context, f CaseFilter) ([]sre.Case, bool, error) {
	return s.foldCases(ctx, f, false)
}

// CasesActive folds the cases with an event between f.Since and f.Until
// (whole cases, so an episode's earlier events are there), for metrics.
func (s *Store) CasesActive(ctx context.Context, f CaseFilter) ([]sre.Case, bool, error) {
	return s.foldCases(ctx, f, true)
}

func (s *Store) foldCases(ctx context.Context, f CaseFilter, window bool) ([]sre.Case, bool, error) {
	tx, err := s.readTx(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	query := `SELECT incident_id FROM incident_case_events WHERE 1=1`
	var args []any
	if f.Cluster != "" {
		query += ` AND cluster = ?`
		args = append(args, f.Cluster)
	}
	if f.Namespace != "" {
		query += ` AND namespace = ?`
		args = append(args, f.Namespace)
	}
	if window && !f.Since.IsZero() {
		query += ` AND at >= ?`
		args = append(args, f.Since.UTC().Format(caseTime))
	}
	if window && !f.Until.IsZero() {
		query += ` AND at <= ?`
		args = append(args, f.Until.UTC().Format(caseTime))
	}
	query += ` GROUP BY incident_id ORDER BY MAX(seq) DESC LIMIT ?`
	args = append(args, MaxCases+1)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	var ids []string
	if err := eachRow(rows, func() error {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	}); err != nil {
		return nil, false, err
	}
	truncated := len(ids) > MaxCases
	if truncated {
		ids = ids[:MaxCases]
	}
	if len(ids) == 0 {
		return []sre.Case{}, false, nil
	}
	list, err := idList(ids)
	if err != nil {
		return nil, false, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT `+caseColumns+` FROM incident_case_events WHERE incident_id IN (SELECT value FROM json_each(?)) ORDER BY seq DESC LIMIT ?`, list, maxCaseScanEvents+1)
	if err != nil {
		return nil, false, err
	}
	byID := map[string][]sre.Event{}
	n := 0
	if err := eachRow(rows, func() error {
		r, err := scanCaseRow(rows)
		if err != nil {
			return err
		}
		if n++; n > maxCaseScanEvents {
			truncated = true
			return nil
		}
		byID[r.incidentID] = append(byID[r.incidentID], r.event())
		return nil
	}); err != nil {
		return nil, false, err
	}
	observed := map[string]*sre.ObservedState{}
	rows, err = tx.QueryContext(ctx, `SELECT id, lifecycle, first_seen, last_seen, resolved_at, severity FROM incidents WHERE id IN (SELECT value FROM json_each(?))`, list)
	if err != nil {
		return nil, false, err
	}
	if err := eachRow(rows, func() error {
		var id, lifecycle, first, last, severity string
		var resolved sql.NullString
		if err := rows.Scan(&id, &lifecycle, &first, &last, &resolved, &severity); err != nil {
			return err
		}
		observed[id] = parseObserved(lifecycle, first, last, resolved, severity)
		return nil
	}); err != nil {
		return nil, false, err
	}
	out := make([]sre.Case, 0, len(ids))
	for _, id := range ids {
		events := byID[id]
		slices.Reverse(events)
		c := sre.Fold(shownID(id), events)
		c.Observed = observed[id]
		out = append(out, c)
	}
	return out, truncated, nil
}

// CaseChainReport is the result of VerifyCaseChain.
type CaseChainReport struct {
	Verified bool  `json:"verified"`
	Events   int64 `json:"events"`
	// FirstBrokenSeq is the first row (by seq) whose link or hash does not
	// verify, 0 when none.
	FirstBrokenSeq int64  `json:"firstBrokenSeq,omitempty"`
	Problem        string `json:"problem,omitempty"`
	Head           string `json:"head,omitempty"`
	// AppendOnly says the triggers on the log are exactly the ones K8G
	// creates (the two that refuse UPDATE and DELETE, with their bodies)
	// and no other.
	AppendOnly bool `json:"appendOnly"`
	// Triggers names what differs when AppendOnly is false.
	Triggers string `json:"triggers,omitempty"`
	// Limit states what the chain cannot detect.
	Limit string `json:"limit"`
}

// CaseChainLimit is stated with every verification.
const CaseChainLimit = "The chain has no key: it detects rows edited, removed or reordered inside the log and accidents, but someone who can rewrite the whole file can recompute every hash, and a removed tail looks like a shorter log."

// VerifyCaseChain reads the whole log in seq order and checks each row's
// seq, link to the previous hash and own hash.
func (s *Store) VerifyCaseChain(ctx context.Context) (CaseChainReport, error) {
	rep := CaseChainReport{Verified: true, Limit: CaseChainLimit}
	tx, err := s.readTx(ctx)
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback() }()
	problem, err := caseLogTriggerProblem(ctx, tx)
	if err != nil {
		return rep, err
	}
	rep.AppendOnly, rep.Triggers = problem == "", problem
	rows, err := tx.QueryContext(ctx, `SELECT `+caseColumns+` FROM incident_case_events ORDER BY seq`)
	if err != nil {
		return rep, err
	}
	var prevSeq int64
	var prev []byte
	err = eachRow(rows, func() error {
		r, err := scanCaseRow(rows)
		if err != nil {
			return err
		}
		rep.Events++
		if rep.Verified {
			problem := ""
			switch {
			case r.seq != prevSeq+1:
				problem = fmt.Sprintf("expected seq %d, found %d: rows are missing", prevSeq+1, r.seq)
			case !bytes.Equal(r.prevHash, prev):
				problem = "its previous-hash link does not match the row before it"
			case !bytes.Equal(r.computeHash(), r.hash):
				problem = "its content does not match its hash: the row was edited"
			}
			if problem != "" {
				rep.Verified, rep.FirstBrokenSeq, rep.Problem = false, r.seq, problem
			}
		}
		prevSeq, prev = r.seq, r.hash
		return nil
	})
	if err != nil {
		return rep, err
	}
	if len(prev) > 0 {
		rep.Head = hex.EncodeToString(prev)
	}
	return rep, nil
}

// ErrCaseLogTampered refuses a human action on a case log that no longer
// verifies; 'k8g cases verify' says where.
var ErrCaseLogTampered = errors.New("the case log does not verify")

// checkCaseLog is the cheap check a human action makes before it appends:
// the triggers on the log are exactly K8G's append-only ones, every row of this incident
// matches its hash, and the last two rows of the whole log match their
// hashes and link. A full check of every row is 'k8g cases verify'.
// Detection (Upsert) does not make this check: it keeps recording what it
// observes, and verify still reports the damage.
func checkCaseLog(ctx context.Context, tx *sql.Tx, incidentID string) error {
	problem, err := caseLogTriggerProblem(ctx, tx)
	if err != nil {
		return err
	}
	if problem != "" {
		return fmt.Errorf("%w: %s, so the file was changed outside k8g; run 'k8g cases verify'", ErrCaseLogTampered, problem)
	}
	check := func(query string, args ...any) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		var tail []caseRow
		if err := eachRow(rows, func() error {
			r, err := scanCaseRow(rows)
			if err != nil {
				return err
			}
			if !bytes.Equal(r.computeHash(), r.hash) {
				return fmt.Errorf("%w: event %d does not match its hash; run 'k8g cases verify'", ErrCaseLogTampered, r.seq)
			}
			tail = append(tail, r)
			return nil
		}); err != nil {
			return err
		}
		if len(tail) == 2 && tail[0].seq == tail[1].seq+1 && !bytes.Equal(tail[0].prevHash, tail[1].hash) {
			return fmt.Errorf("%w: event %d does not link to the event before it; run 'k8g cases verify'", ErrCaseLogTampered, tail[0].seq)
		}
		return nil
	}
	if err := check(`SELECT `+caseColumns+` FROM incident_case_events WHERE incident_id = ? ORDER BY seq LIMIT ?`, incidentID, maxCaseCheckRows); err != nil {
		return err
	}
	return check(`SELECT ` + caseColumns + ` FROM incident_case_events ORDER BY seq DESC LIMIT 2`)
}

// maxCaseCheckRows bounds the rows of one incident checkCaseLog reads.
const maxCaseCheckRows = 10000

// caseLogTriggers is the normalized DDL, by name, of the triggers this
// binary's migrations create on incident_case_events, read once from a
// scratch in-memory database (as import's knownSchemaObjects does).
var caseLogTriggers = sync.OnceValues(func() (map[string]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // one connection, so one in-memory database
	if err := (&Store{db: db}).migrate(); err != nil {
		return nil, err
	}
	return readCaseLogTriggers(context.Background(), db)
})

// readCaseLogTriggers returns the normalized DDL, by name, of every
// trigger on incident_case_events in q.
func readCaseLogTriggers(ctx context.Context, q querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'incident_case_events'`)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	err = eachRow(rows, func() error {
		var name, ddl string
		if err := rows.Scan(&name, &ddl); err != nil {
			return err
		}
		out[name] = normalizeDDL(ddl)
		return nil
	})
	return out, err
}

// caseLogTriggerProblem compares the triggers on incident_case_events in q
// with the ones K8G creates: a missing one, one whose body differs (a
// no-op under the same name) and any extra one (which could drop or alter
// appended rows) are each named. It returns "" when they match exactly.
func caseLogTriggerProblem(ctx context.Context, q querier) (string, error) {
	want, err := caseLogTriggers()
	if err != nil {
		return "", err
	}
	have, err := readCaseLogTriggers(ctx, q)
	if err != nil {
		return "", err
	}
	var problems []string
	for name, ddl := range have {
		w, ok := want[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("it has a trigger %q that K8G does not create", name))
		case ddl != w:
			problems = append(problems, fmt.Sprintf("its trigger %q has a body K8G does not create", name))
		}
	}
	for name := range want {
		if _, ok := have[name]; !ok {
			problems = append(problems, fmt.Sprintf("its append-only trigger %q is missing", name))
		}
	}
	sort.Strings(problems)
	return strings.Join(problems, "; "), nil
}
