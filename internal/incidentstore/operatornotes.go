package incidentstore

import (
	"context"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Operator note bounds when read back. Notes are already bounded when
// written (internal/ranking.MaxNoteRunes); these bound what any reader
// shows, whatever the row holds.
const (
	MaxOperatorNoteRunes  = 280
	maxOperatorActorRunes = 128
	maxOperatorNoteIDs    = 1000
)

// LatestOperatorNotes returns, per incident ID of ids, the newest non-empty
// note recorded with an operator "actionable" label (internal/ranking's
// SourceOperator and LabelActionable), unless an operator labelled the
// incident "noise" after it. Incidents without such a note are absent.
// The text is sanitized again on the way out (whitespace collapsed,
// secret shapes redacted, control characters removed, at most
// MaxOperatorNoteRunes) and marked unverified.
func (s *Store) LatestOperatorNotes(ctx context.Context, ids []string) (map[string]domain.OperatorNote, error) {
	out := map[string]domain.OperatorNote{}
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > maxOperatorNoteIDs {
		ids = ids[:maxOperatorNoteIDs]
	}
	list, err := idList(ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT incident_id, actor, note, created_at FROM (
	SELECT f.incident_id, f.actor, f.note, f.created_at, ROW_NUMBER() OVER (PARTITION BY f.incident_id ORDER BY julianday(f.created_at) DESC, f.created_at DESC, f.id DESC) AS n
	FROM ranking_feedback f
	WHERE f.incident_id IN (SELECT value FROM json_each(?)) AND f.source = 'operator' AND f.label = 'actionable' AND f.note <> ''
	AND NOT EXISTS (SELECT 1 FROM ranking_feedback x WHERE x.incident_id = f.incident_id AND x.source = 'operator' AND x.label = 'noise' AND julianday(x.created_at) > julianday(f.created_at))
) WHERE n = 1`, list)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var id, actor, note, created string
		if err := rows.Scan(&id, &actor, &note, &created); err != nil {
			return err
		}
		n := domain.OperatorNote{Text: sanitizeOperatorText(note, MaxOperatorNoteRunes, true), Actor: sanitizeOperatorText(actor, maxOperatorActorRunes, false), Unverified: true}
		if n.Text == "" {
			return nil
		}
		if t, err := time.Parse(time.RFC3339Nano, created); err == nil {
			n.RecordedAt = t.UTC()
		}
		out[id] = n
		return nil
	})
	return out, err
}

// LatestOperatorNote is LatestOperatorNotes for one incident.
func (s *Store) LatestOperatorNote(ctx context.Context, id string) (*domain.OperatorNote, error) {
	notes, err := s.LatestOperatorNotes(ctx, []string{id})
	if err != nil {
		return nil, err
	}
	if n, ok := notes[id]; ok {
		return &n, nil
	}
	return nil, nil
}

// sanitizeOperatorText collapses whitespace, optionally redacts secret
// shapes, strips control and format characters and caps the length.
func sanitizeOperatorText(s string, maxRunes int, redact bool) string {
	s = strings.Join(strings.Fields(s), " ")
	if redact {
		s = evidence.RedactLine(s)
	}
	s = evidence.Safe(s)
	if r := []rune(s); len(r) > maxRunes {
		s = string(r[:maxRunes])
	}
	return strings.TrimSpace(s)
}
