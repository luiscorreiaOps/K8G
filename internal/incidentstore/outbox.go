package incidentstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

func randomOutboxID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// Outbox statuses. A row starts Pending, moves to Sent on a successful
// delivery, or to Dead once it has exhausted its delivery attempts --
// Dead is a terminal state only an explicit RetryDeadLetter call reverses.
const (
	OutboxPending = "pending"
	OutboxSent    = "sent"
	OutboxDead    = "dead"
)

// OutboxRecord is one notification delivery attempt tracked durably
// across process restarts -- unlike notify.Dedup (purely in-memory, reset
// on every restart), a Pending row here survives a crash or restart and
// is retried by the next DrainOutbox call, and a Dead row stays visible
// (via ListOutbox/"k8g outbox list") until an operator decides what to
// do with it, rather than silently vanishing the moment the in-process
// retry budget was exhausted.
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

// EnqueueNotification durably records one pending notification for
// (destination, fingerprint) unless a row for that exact pair is
// already Pending -- a fingerprint whose PRIOR delivery already reached
// a terminal state (Sent or Dead) always gets a fresh row, which is
// exactly what lets a recurring incident (resolved, then reopened under
// the same fingerprint) notify again instead of being suppressed
// forever by a long-since-delivered row for the same ID.
func (s *Store) EnqueueNotification(ctx context.Context, destination, fingerprint, event string, payload []byte, now time.Time) error {
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM outbox WHERE destination = ? AND fingerprint = ? AND status = ?`, destination, fingerprint, OutboxPending).Scan(&exists)
	if err == nil {
		return nil // already pending for this destination; nothing new to enqueue
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	id, err := randomOutboxID()
	if err != nil {
		return err
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `INSERT INTO outbox (id, destination, fingerprint, event, payload, status, attempts, last_error, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
		id, destination, fingerprint, event, string(payload), OutboxPending, ts, ts)
	return err
}

// DrainOutbox attempts delivery of every Pending row via send(destination,
// event, payload). A successful call marks the row Sent; a failed one
// increments its attempt count and records the error, moving it to Dead
// once attempts reaches maxAttempts. Rows are processed oldest first, so
// an incident's notifications are delivered in the order they occurred.
func (s *Store) DrainOutbox(ctx context.Context, maxAttempts int, now time.Time, send func(destination, event string, payload []byte) error) (sent, dead int, err error) {
	if maxAttempts < 1 {
		maxAttempts = 5
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, destination, event, payload, attempts FROM outbox WHERE status = ? ORDER BY created_at ASC`, OutboxPending)
	if err != nil {
		return 0, 0, err
	}
	type pending struct {
		id, destination, event, payload string
		attempts                        int
	}
	var batch []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.destination, &p.event, &p.payload, &p.attempts); err != nil {
			rows.Close()
			return sent, dead, err
		}
		batch = append(batch, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return sent, dead, err
	}
	rows.Close()
	ts := now.UTC().Format(time.RFC3339Nano)
	for _, p := range batch {
		sendErr := send(p.destination, p.event, []byte(p.payload))
		if sendErr == nil {
			if _, err := s.db.ExecContext(ctx, `UPDATE outbox SET status = ?, updated_at = ? WHERE id = ?`, OutboxSent, ts, p.id); err != nil {
				return sent, dead, err
			}
			sent++
			continue
		}
		attempts := p.attempts + 1
		status := OutboxPending
		if attempts >= maxAttempts {
			status = OutboxDead
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE outbox SET status = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ?`, status, attempts, sendErr.Error(), ts, p.id); err != nil {
			return sent, dead, err
		}
		if status == OutboxDead {
			dead++
		}
	}
	return sent, dead, nil
}

// OutboxFilter narrows ListOutbox; zero-value fields mean "any."
type OutboxFilter struct {
	Status string
	Limit  int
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

// RetryDeadLetter resets one Dead row back to Pending with its attempt
// count cleared, so the next DrainOutbox call gives it a fresh full
// budget of attempts -- the only way a Dead row (a terminal state) ever
// moves again, always an explicit operator decision.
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
