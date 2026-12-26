package incidentstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

func randomOutboxID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// Outbox statuses. A row starts Pending and moves to Sent on delivery or to
// Dead after exhausting its attempts. Only RetryDeadLetter reverses Dead.
const (
	OutboxPending = "pending"
	OutboxSent    = "sent"
	OutboxDead    = "dead"
)

// OutboxRecord is a durable notification delivery. A Pending row survives
// restarts and is retried by DrainOutbox; a Dead row stays visible through
// ListOutbox until an operator acts on it.
type OutboxRecord struct {
	ID          string    `json:"id"`
	Destination string    `json:"destination"`
	Fingerprint string    `json:"fingerprint"`
	Event       string    `json:"event"`
	Payload     []byte    `json:"payload"`
	Status      string    `json:"status"`
	Attempts    int       `json:"attempts"`
	LastError   string    `json:"lastError,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// EnqueueNotification records a pending notification for (destination,
// fingerprint) unless one is already Pending. A fingerprint whose earlier
// row is Sent or Dead gets a new row, so a reopened incident notifies again.
// The check and the insert are one write transaction, so two processes
// sharing the --db file (two 'k8g watch --db' runs) enqueue a fingerprint
// once between them.
func (s *Store) EnqueueNotification(ctx context.Context, destination, fingerprint, event string, payload []byte, now time.Time) error {
	_, err := s.enqueue(ctx, destination, fingerprint, event, payload, now, OutboxPending)
	return err
}

// EnqueueNotificationOnce is EnqueueNotification for a notification that
// must be delivered once per fingerprint: it records nothing when the
// destination already has a Pending or Sent row for fingerprint, and
// reports whether it enqueued. A Dead row does not count, so a delivery
// that exhausted its attempts is tried again.
func (s *Store) EnqueueNotificationOnce(ctx context.Context, destination, fingerprint, event string, payload []byte, now time.Time) (bool, error) {
	return s.enqueue(ctx, destination, fingerprint, event, payload, now, OutboxPending, OutboxSent)
}

// enqueue inserts a Pending row unless the destination has a row for
// fingerprint in one of the blocking statuses, and reports whether it
// inserted. The transaction takes the write lock when it begins
// (_txlock=immediate), so the check and the insert are atomic across
// processes.
func (s *Store) enqueue(ctx context.Context, destination, fingerprint, event string, payload []byte, now time.Time, blocking ...string) (bool, error) {
	id, err := randomOutboxID()
	if err != nil {
		return false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	query := `SELECT 1 FROM outbox WHERE destination = ? AND fingerprint = ? AND status IN (?` + strings.Repeat(", ?", len(blocking)-1) + `) LIMIT 1` // #nosec G202 -- only ? placeholders are joined; values are bound
	args := []any{destination, fingerprint}
	for _, b := range blocking {
		args = append(args, b)
	}
	var exists int
	err = tx.QueryRowContext(ctx, query, args...).Scan(&exists)
	if err == nil {
		return false, nil // already queued (or sent) for this destination
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	if _, err = tx.ExecContext(ctx, `INSERT INTO outbox (id, destination, fingerprint, event, payload, status, attempts, last_error, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
		id, destination, fingerprint, event, string(payload), OutboxPending, ts, ts); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// IncidentNotificationFingerprint returns the outbox fingerprint of the
// incident's current open period: the incident ID until it is first
// reopened, then "<id>#reopen-<n>" after the nth reopen (as counted by
// Upsert). An incident that stays open across samples keeps one
// fingerprint, so EnqueueNotificationOnce notifies it once; one that
// resolved and came back gets a new fingerprint and is notified again.
func (s *Store) IncidentNotificationFingerprint(ctx context.Context, incidentID string) (string, error) {
	var reopens int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(reopen_count), 0) FROM incident_reopens WHERE incident_id = ?`, incidentID).Scan(&reopens); err != nil {
		return "", err
	}
	if reopens == 0 {
		return incidentID, nil
	}
	return incidentID + "#reopen-" + strconv.Itoa(reopens), nil
}

// DrainOutbox drains every Pending row once, with no time budget and no
// backoff carried between calls: see OutboxDrainer for how a long-running
// caller drains. send gets the destination, event and payload of each row.
func (s *Store) DrainOutbox(ctx context.Context, maxAttempts int, now time.Time, send func(destination, event string, payload []byte) error) (sent, dead int, err error) {
	d := &OutboxDrainer{Store: s, MaxAttempts: maxAttempts}
	res, err := d.Drain(ctx, now, func(_ context.Context, destination, event string, payload []byte) error {
		return send(destination, event, payload)
	})
	return res.Sent, res.Dead, err
}

// OutboxFilter narrows ListOutbox; zero-value fields mean "any."
type OutboxFilter struct {
	Status string
	Limit  int
}

// CountOutbox returns how many rows have status.
func (s *Store) CountOutbox(ctx context.Context, status string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE status = ?`, status).Scan(&n)
	return n, err
}

// ListOutbox returns matching rows, most recently updated first.
func (s *Store) ListOutbox(ctx context.Context, f OutboxFilter) ([]OutboxRecord, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	query := `SELECT id, destination, fingerprint, event, payload, status, attempts, last_error, created_at, updated_at FROM outbox WHERE 1=1`
	var args []any
	if f.Status != "" {
		query += ` AND status = ?`
		args = append(args, f.Status)
	}
	query += ` ORDER BY updated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxRecord
	for rows.Next() {
		r, err := scanOutboxRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RetryDeadLetter resets a Dead row to Pending with its attempt count
// cleared, giving it a full attempt budget on the next DrainOutbox.
func (s *Store) RetryDeadLetter(ctx context.Context, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE outbox SET status = ?, attempts = 0, last_error = NULL, updated_at = ? WHERE id = ? AND status = ?`,
		OutboxPending, now.UTC().Format(time.RFC3339Nano), id, OutboxDead)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("no dead-lettered outbox row with that ID")
	}
	return nil
}

func scanOutboxRecord(row rowScanner) (OutboxRecord, error) {
	var r OutboxRecord
	var payload, createdAt, updatedAt string
	var lastError sql.NullString
	if err := row.Scan(&r.ID, &r.Destination, &r.Fingerprint, &r.Event, &payload, &r.Status, &r.Attempts, &lastError, &createdAt, &updatedAt); err != nil {
		return OutboxRecord{}, err
	}
	r.Payload = []byte(payload)
	if lastError.Valid {
		r.LastError = lastError.String
	}
	var err error
	if r.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt); err != nil {
		return OutboxRecord{}, err
	}
	if r.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt); err != nil {
		return OutboxRecord{}, err
	}
	return r, nil
}
