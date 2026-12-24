package incidentstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Ranking model statuses. A candidate passed the promotion gates but was
// not promoted; a rejected model failed them or was rolled back.
const (
	ModelCandidate = "candidate"
	ModelActive    = "active"
	ModelRetired   = "retired"
	ModelRejected  = "rejected"
)

// maxRankingModels bounds stored model versions. The active model and the
// newest maxRollbackTargets retired versions are kept beyond it.
const maxRankingModels = 50

// maxRollbackTargets is how many previously promoted, retired versions are
// never pruned, so that as many successive rollbacks each find the version
// they reactivate.
const maxRollbackTargets = 10

// Feature-snapshot history (ranking_feature_history): at most one row per
// incident every snapshotHistoryInterval, and the newest
// maxSnapshotHistory rows per incident.
const (
	snapshotHistoryInterval = 5 * time.Minute
	maxSnapshotHistory      = 48
)

// rankingTimeLayout is RFC 3339 in UTC with exactly nine fractional digits.
// Unlike time.RFC3339Nano it is fixed width, so values written with it sort
// chronologically as text. Ranking rows written before it was introduced
// are variable width ("...05Z" sorts after "...05.5Z"), so queries over
// tables that may hold them order by julianday(), then the text, then the
// row ID.
const rankingTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func rankingTime(t time.Time) string { return t.UTC().Format(rankingTimeLayout) }

// executedRemediationStatuses are remediation results that reached the
// cluster; denied and dry-run-only attempts say nothing about whether a fix
// worked.
const executedRemediationStatuses = `'verified', 'verification-failed', 'rolled-back', 'apply-outcome-unknown', 'slo-not-met', 'dependency-unhealthy'`

// RankingHistory is what the store knows about an incident and its resource
// that learned ranking uses as features.
type RankingHistory struct {
	Found       bool
	Occurrences int
	Reopens     int
	FirstSeen   time.Time
	// RemediationAttempts counts executed remediations for the incident or
	// its resource; RemediationVerified counts those with status verified.
	RemediationAttempts int
	RemediationVerified int
}

// RankingHistory looks up recurrence and remediation history for incidentID
// and its root resource. A missing incident returns Found false and no
// error.
func (s *Store) RankingHistory(ctx context.Context, incidentID string, resource domain.ResourceRef) (RankingHistory, error) {
	return s.RankingHistoryBefore(ctx, incidentID, resource, time.Time{})
}

// RankingHistoryBefore is RankingHistory counting only remediations started
// strictly before before; a zero before counts every remediation.
// Occurrences and reopens are counters without a timeline, so they are the
// current values either way.
func (s *Store) RankingHistoryBefore(ctx context.Context, incidentID string, resource domain.ResourceRef, before time.Time) (RankingHistory, error) {
	var h RankingHistory
	var firstSeen string
	err := s.db.QueryRowContext(ctx, `SELECT occurrences, first_seen FROM incidents WHERE id = ?`, incidentID).Scan(&h.Occurrences, &firstSeen)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return h, err
	default:
		h.Found = true
		if h.FirstSeen, err = time.Parse(time.RFC3339Nano, firstSeen); err != nil {
			return h, err
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(reopen_count), 0) FROM incident_reopens WHERE incident_id = ?`, incidentID).Scan(&h.Reopens); err != nil {
			return h, err
		}
	}
	var verified sql.NullInt64
	query := `SELECT COUNT(*), SUM(CASE WHEN status = 'verified' THEN 1 ELSE 0 END) FROM remediations WHERE status IN (` + executedRemediationStatuses + `) AND ((incident_id <> '' AND incident_id = ?) OR (resource_kind = ? AND resource_namespace = ? AND resource_name = ?))`
	args := []any{incidentID, resource.Kind, resource.Namespace, resource.Name}
	if !before.IsZero() {
		query += ` AND julianday(started_at) < julianday(?)`
		args = append(args, rankingTime(before))
	}
	err = s.db.QueryRowContext(ctx, query, args...).Scan(&h.RemediationAttempts, &verified)
	if err != nil {
		return h, err
	}
	h.RemediationVerified = int(verified.Int64)
	return h, nil
}

// FeatureSnapshot is the feature vector an incident was last scored with.
// Labels copy it so retraining sees what the model saw at decision time.
type FeatureSnapshot struct {
	IncidentID   string          `json:"incidentID"`
	Cluster      string          `json:"cluster"`
	Namespace    string          `json:"namespace"`
	FeatureSet   string          `json:"featureSet"`
	Features     json.RawMessage `json:"features"`
	ModelVersion int             `json:"modelVersion"`
	Score        float64         `json:"score"`
	ScoredAt     time.Time       `json:"scoredAt"`
}

// SaveFeatureSnapshots replaces the stored snapshot of each incident and
// appends it to the incident's snapshot history when the newest history row
// is at least snapshotHistoryInterval older, keeping maxSnapshotHistory rows
// per incident.
func (s *Store) SaveFeatureSnapshots(ctx context.Context, snapshots []FeatureSnapshot) error {
	if len(snapshots) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, f := range snapshots {
		at := rankingTime(f.ScoredAt)
		if _, err := tx.ExecContext(ctx, `REPLACE INTO ranking_feature_snapshots (incident_id, cluster, namespace, feature_set, features, model_version, score, scored_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			f.IncidentID, f.Cluster, f.Namespace, f.FeatureSet, string(f.Features), f.ModelVersion, f.Score, at); err != nil {
			return err
		}
		var last string
		err := tx.QueryRowContext(ctx, `SELECT scored_at FROM ranking_feature_history WHERE incident_id = ? ORDER BY scored_at DESC LIMIT 1`, f.IncidentID).Scan(&last)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			prev, err := time.Parse(time.RFC3339Nano, last)
			if err != nil {
				return err
			}
			if f.ScoredAt.Sub(prev) < snapshotHistoryInterval {
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, `REPLACE INTO ranking_feature_history (incident_id, scored_at, feature_set, features, model_version, score) VALUES (?, ?, ?, ?, ?, ?)`,
			f.IncidentID, at, f.FeatureSet, string(f.Features), f.ModelVersion, f.Score); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ranking_feature_history WHERE incident_id = ? AND scored_at NOT IN (SELECT scored_at FROM ranking_feature_history WHERE incident_id = ? ORDER BY scored_at DESC LIMIT ?)`,
			f.IncidentID, f.IncidentID, maxSnapshotHistory); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetFeatureSnapshot returns the stored snapshot for incidentID, if any.
func (s *Store) GetFeatureSnapshot(ctx context.Context, incidentID string) (FeatureSnapshot, bool, error) {
	var f FeatureSnapshot
	var features, scoredAt string
	err := s.db.QueryRowContext(ctx, `SELECT incident_id, cluster, namespace, feature_set, features, model_version, score, scored_at FROM ranking_feature_snapshots WHERE incident_id = ?`, incidentID).
		Scan(&f.IncidentID, &f.Cluster, &f.Namespace, &f.FeatureSet, &features, &f.ModelVersion, &f.Score, &scoredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return f, false, nil
	}
	if err != nil {
		return f, false, err
	}
	f.Features = json.RawMessage(features)
	if f.ScoredAt, err = time.Parse(time.RFC3339Nano, scoredAt); err != nil {
		return f, false, err
	}
	return f, true, nil
}

// FeatureSnapshotBefore returns the newest snapshot of incidentID scored
// strictly before before: the current snapshot if it is old enough,
// otherwise the newest such row of the snapshot history.
func (s *Store) FeatureSnapshotBefore(ctx context.Context, incidentID string, before time.Time) (FeatureSnapshot, bool, error) {
	current, ok, err := s.GetFeatureSnapshot(ctx, incidentID)
	if err != nil {
		return current, false, err
	}
	if ok && current.ScoredAt.Before(before) {
		return current, true, nil
	}
	f := FeatureSnapshot{IncidentID: incidentID}
	var features, scoredAt string
	err = s.db.QueryRowContext(ctx, `SELECT feature_set, features, model_version, score, scored_at FROM ranking_feature_history WHERE incident_id = ? AND scored_at < ? ORDER BY scored_at DESC LIMIT 1`, incidentID, rankingTime(before)).
		Scan(&f.FeatureSet, &features, &f.ModelVersion, &f.Score, &scoredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return f, false, nil
	}
	if err != nil {
		return f, false, err
	}
	f.Features = json.RawMessage(features)
	if f.ScoredAt, err = time.Parse(time.RFC3339Nano, scoredAt); err != nil {
		return f, false, err
	}
	if ok {
		f.Cluster, f.Namespace = current.Cluster, current.Namespace
	}
	return f, true, nil
}

// PruneFeatureSnapshots deletes snapshots and snapshot history whose
// incident row no longer exists (see Prune), so both tables stay bounded by
// the incidents table.
func (s *Store) PruneFeatureSnapshots(ctx context.Context) (int64, error) {
	var total int64
	for _, query := range []string{
		`DELETE FROM ranking_feature_snapshots WHERE incident_id NOT IN (SELECT id FROM incidents)`,
		`DELETE FROM ranking_feature_history WHERE incident_id NOT IN (SELECT id FROM incidents)`,
	} {
		res, err := s.db.ExecContext(ctx, query)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// FeedbackRecord is one ranking label for an incident.
type FeedbackRecord struct {
	ID         int64   `json:"id"`
	IncidentID string  `json:"incidentID"`
	Label      string  `json:"label"`
	Source     string  `json:"source"`
	Weight     float64 `json:"weight"`
	Actor      string  `json:"actor"`
	Note       string  `json:"note,omitempty"`
	FeatureSet string  `json:"featureSet"`
	// Features is the feature vector at decision time; FeaturesOrigin says
	// whether it came from a stored snapshot or was rebuilt from the
	// incident record.
	Features       json.RawMessage `json:"features"`
	FeaturesOrigin string          `json:"featuresOrigin"`
	CreatedAt      time.Time       `json:"createdAt"`
	// rowHash is the hash of the row as stored, compared with the hash its
	// event recorded.
	rowHash string
}

// RecordFeedback stores r, replacing any earlier label for the same
// incident, source and actor, and returns its new ID. The replacement gets a
// new ID so online learners that read by ID see the change. The label is
// recorded in the ranking event log in the same transaction.
func (s *Store) RecordFeedback(ctx context.Context, r FeedbackRecord) (int64, error) {
	if r.Label != "actionable" && r.Label != "noise" {
		return 0, fmt.Errorf("incidentstore: invalid ranking label %q", r.Label)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	at := rankingTime(r.CreatedAt)
	if err := s.ensureRankingLog(ctx, tx, at); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ranking_feedback WHERE incident_id = ? AND source = ? AND actor = ?`, r.IncidentID, r.Source, r.Actor); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO ranking_feedback (incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.IncidentID, r.Label, r.Source, r.Weight, r.Actor, r.Note, r.FeatureSet, string(r.Features), r.FeaturesOrigin, at)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	hash := labelRowHash(id, r.IncidentID, r.Label, r.Source, r.Weight, r.Actor, r.Note, r.FeatureSet, string(r.Features), r.FeaturesOrigin, at)
	if err := s.appendRankingEvent(ctx, tx, RankingEvent{Kind: EventLabel, FeedbackID: id, LabelHash: hash, Actor: r.Actor, Reason: r.Label + " from " + r.Source, At: at}); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

const feedbackColumns = `id, incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at`

// FeedbackAfter returns up to limit labels with an ID greater than afterID,
// in ID order.
func (s *Store) FeedbackAfter(ctx context.Context, afterID int64, limit int) ([]FeedbackRecord, error) {
	limit = clampLimit(limit, 100, 5000)
	rows, err := s.db.QueryContext(ctx, `SELECT `+feedbackColumns+` FROM ranking_feedback WHERE id > ? ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	return scanFeedback(rows)
}

// feedbackOrder orders labels chronologically whatever the width of their
// stored timestamps (see rankingTimeLayout).
const feedbackOrder = `julianday(created_at), created_at, id`

// RecentFeedback returns the newest limit labels in chronological order
// (created_at, then ID), the order training replays them in.
func (s *Store) RecentFeedback(ctx context.Context, limit int) ([]FeedbackRecord, error) {
	limit = clampLimit(limit, 5000, 5000)
	rows, err := s.db.QueryContext(ctx, `SELECT `+feedbackColumns+` FROM (SELECT * FROM ranking_feedback ORDER BY julianday(created_at) DESC, created_at DESC, id DESC LIMIT ?) ORDER BY `+feedbackOrder, limit)
	if err != nil {
		return nil, err
	}
	return scanFeedback(rows)
}

// IncidentFeedback returns every label recorded for incidentID.
func (s *Store) IncidentFeedback(ctx context.Context, incidentID string) ([]FeedbackRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+feedbackColumns+` FROM ranking_feedback WHERE incident_id = ? ORDER BY `+feedbackOrder+` LIMIT 1000`, incidentID)
	if err != nil {
		return nil, err
	}
	return scanFeedback(rows)
}

// MaxFeedbackID returns the highest label ID, or 0 when there is none.
func (s *Store) MaxFeedbackID(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM ranking_feedback`).Scan(&id)
	return id, err
}

// FeedbackCount is the number of labels per source and label.
type FeedbackCount struct {
	Source string `json:"source"`
	Label  string `json:"label"`
	Count  int    `json:"count"`
}

// FeedbackCounts summarizes stored labels by source and label.
func (s *Store) FeedbackCounts(ctx context.Context) ([]FeedbackCount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, label, COUNT(*) FROM ranking_feedback GROUP BY source, label ORDER BY source, label`)
	if err != nil {
		return nil, err
	}
	var out []FeedbackCount
	err = eachRow(rows, func() error {
		var c FeedbackCount
		if err := rows.Scan(&c.Source, &c.Label, &c.Count); err != nil {
			return err
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

func scanFeedback(rows *sql.Rows) ([]FeedbackRecord, error) {
	var out []FeedbackRecord
	err := eachRow(rows, func() error {
		var r FeedbackRecord
		var features, createdAt string
		if err := rows.Scan(&r.ID, &r.IncidentID, &r.Label, &r.Source, &r.Weight, &r.Actor, &r.Note, &r.FeatureSet, &features, &r.FeaturesOrigin, &createdAt); err != nil {
			return err
		}
		r.Features = json.RawMessage(features)
		r.rowHash = labelRowHash(r.ID, r.IncidentID, r.Label, r.Source, r.Weight, r.Actor, r.Note, r.FeatureSet, features, r.FeaturesOrigin, createdAt)
		var err error
		if r.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt); err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

// VerifiedRemediationIncidents returns up to limit stored incidents with a
// verified remediation and no label from source yet, with the earliest
// verified attempt's start time.
func (s *Store) VerifiedRemediationIncidents(ctx context.Context, source string, limit int) ([]IncidentEvent, error) {
	limit = clampLimit(limit, 200, 1000)
	rows, err := s.db.QueryContext(ctx, `SELECT incident_id, started_at FROM (
	SELECT incident_id, started_at, ROW_NUMBER() OVER (PARTITION BY incident_id ORDER BY julianday(started_at), started_at, plan_id) AS n FROM remediations
	WHERE status = 'verified' AND incident_id IN (SELECT id FROM incidents) AND incident_id NOT IN (SELECT incident_id FROM ranking_feedback WHERE source = ?)
) WHERE n = 1 ORDER BY julianday(started_at), incident_id LIMIT ?`, source, limit)
	if err != nil {
		return nil, err
	}
	return scanIncidentEvents(rows)
}

// IncidentEvent pairs an incident ID with the time of the event that made it
// a label candidate.
type IncidentEvent struct {
	IncidentID string
	At         time.Time
}

// QuietlyResolvedIncidents returns up to limit resolved incidents seen at
// most maxOccurrences times and resolved within window of first being seen
// that have no label of any source and no remediation, oldest resolution
// first. The window is applied in the query, so incidents that took longer
// to resolve never use up the limit.
func (s *Store) QuietlyResolvedIncidents(ctx context.Context, maxOccurrences int, window time.Duration, limit int) ([]Record, error) {
	limit = clampLimit(limit, 200, 1000)
	rows, err := s.db.QueryContext(ctx, `SELECT id, cluster, namespace, resource_kind, resource_name, severity, lifecycle, first_seen, last_seen, resolved_at, occurrences, data, snapshot_path FROM incidents
WHERE lifecycle = ? AND resolved_at IS NOT NULL AND occurrences <= ?
AND CAST(ROUND((julianday(resolved_at) - julianday(first_seen)) * 86400000) AS INTEGER) <= ?
AND id NOT IN (SELECT incident_id FROM ranking_feedback)
AND id NOT IN (SELECT incident_id FROM remediations WHERE incident_id <> '')
ORDER BY julianday(resolved_at), id LIMIT ?`, StatusResolved, maxOccurrences, window.Milliseconds(), limit)
	if err != nil {
		return nil, err
	}
	var out []Record
	err = eachRow(rows, func() error {
		r, err := scanRecord(rows)
		if err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

func scanIncidentEvents(rows *sql.Rows) ([]IncidentEvent, error) {
	var out []IncidentEvent
	err := eachRow(rows, func() error {
		var e IncidentEvent
		var at string
		if err := rows.Scan(&e.IncidentID, &at); err != nil {
			return err
		}
		var err error
		if e.At, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// RankingModelRecord is one stored model version.
type RankingModelRecord struct {
	Version    int             `json:"version"`
	Status     string          `json:"status"`
	FeatureSet string          `json:"featureSet"`
	Weights    json.RawMessage `json:"weights"`
	Metrics    json.RawMessage `json:"metrics"`
	Labels     int             `json:"labels"`
	Reason     string          `json:"reason"`
	CreatedAt  time.Time       `json:"createdAt"`
	PromotedAt *time.Time      `json:"promotedAt,omitempty"`
	RetiredAt  *time.Time      `json:"retiredAt,omitempty"`
}

// SaveRankingModel stores a new model version with status candidate or
// rejected, records it in the ranking event log for actor and returns its
// version. Versions beyond the newest maxRankingModels are deleted, except
// the active one and the maxRollbackTargets most recently promoted retired
// ones that rollback would reactivate.
func (s *Store) SaveRankingModel(ctx context.Context, r RankingModelRecord, actor string) (int, error) {
	if r.Status != ModelCandidate && r.Status != ModelRejected {
		return 0, fmt.Errorf("incidentstore: a new ranking model must be %s or %s", ModelCandidate, ModelRejected)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	createdAt := rankingTime(r.CreatedAt)
	if err := s.ensureRankingLog(ctx, tx, createdAt); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO ranking_models (status, feature_set, weights, metrics, labels, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.Status, r.FeatureSet, string(r.Weights), string(r.Metrics), r.Labels, r.Reason, createdAt)
	if err != nil {
		return 0, err
	}
	version, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	kind := EventCandidate
	if r.Status == ModelRejected {
		kind = EventReject
	}
	hash := modelRowHash(int(version), r.FeatureSet, string(r.Weights), string(r.Metrics), r.Labels, createdAt)
	if err := s.appendRankingEvent(ctx, tx, RankingEvent{Kind: kind, ModelVersion: int(version), ModelHash: hash, Actor: actor, Reason: r.Reason, At: createdAt}); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ranking_models WHERE status <> ?
AND version NOT IN (SELECT version FROM ranking_models ORDER BY version DESC LIMIT ?)
AND version NOT IN (SELECT version FROM ranking_models WHERE status = ? AND promoted_at IS NOT NULL ORDER BY `+rollbackOrder+` LIMIT ?)`,
		ModelActive, maxRankingModels, ModelRetired, maxRollbackTargets); err != nil {
		return 0, err
	}
	return int(version), tx.Commit()
}

const rankingModelColumns = `version, status, feature_set, weights, metrics, labels, reason, created_at, promoted_at, retired_at`

// rollbackOrder puts the retired version a rollback reactivates first: the
// most recently promoted, whatever the width of its stored timestamp.
const rollbackOrder = `julianday(promoted_at) DESC, promoted_at DESC, version DESC`

// ActiveRankingModel verifies the ranking event log and the model rows and
// returns the active model, if any. A state that does not verify (an edited
// or inserted row, a second active row, a broken chain, a missing or
// invalid MAC) returns a *RankingVerifyError wrapping ErrRankingTampered.
func (s *Store) ActiveRankingModel(ctx context.Context) (RankingModelRecord, bool, error) {
	tx, err := s.readTx(ctx)
	if err != nil {
		return RankingModelRecord{}, false, err
	}
	defer tx.Rollback()
	l, _, err := s.verifyRanking(ctx, tx)
	if err != nil {
		return RankingModelRecord{}, false, err
	}
	if err := l.err(); err != nil {
		return RankingModelRecord{}, false, err
	}
	if l.active == 0 {
		return RankingModelRecord{}, false, nil
	}
	r, err := scanRankingModel(tx.QueryRowContext(ctx, `SELECT `+rankingModelColumns+` FROM ranking_models WHERE version = ?`, l.active))
	return r, err == nil, err
}

// GetRankingModel returns one model version.
func (s *Store) GetRankingModel(ctx context.Context, version int) (RankingModelRecord, error) {
	return scanRankingModel(s.db.QueryRowContext(ctx, `SELECT `+rankingModelColumns+` FROM ranking_models WHERE version = ?`, version))
}

// ListRankingModels returns up to limit model versions, newest first.
func (s *Store) ListRankingModels(ctx context.Context, limit int) ([]RankingModelRecord, error) {
	limit = clampLimit(limit, 20, maxRankingModels)
	rows, err := s.db.QueryContext(ctx, `SELECT `+rankingModelColumns+` FROM ranking_models ORDER BY version DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var out []RankingModelRecord
	err = eachRow(rows, func() error {
		r, err := scanRankingModel(rows)
		if err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

// RankingChange is an operator or gate action on the model lifecycle.
type RankingChange struct {
	// Version is the version to promote (unused by rollback).
	Version int
	// Force allows promoting a rejected version; it is recorded as a
	// force-promote event.
	Force  bool
	Actor  string
	Reason string
	At     time.Time
}

// ErrRankingVersionRejected is returned when promoting a rejected version
// without Force.
var ErrRankingVersionRejected = errors.New("ranking model version was rejected")

// PromoteRankingModel makes c.Version the active model and retires the
// previous one, atomically, after verifying the ranking state, and records
// the promotion in the event log. The model row's reason (why it was
// trained) is kept; the promotion's reason and actor go to its event.
// Promoting the active model is an error, and so is promoting a rejected
// one without c.Force.
func (s *Store) PromoteRankingModel(ctx context.Context, c RankingChange) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	l, models, err := s.verifyRanking(ctx, tx)
	if err != nil {
		return err
	}
	if err := l.err(); err != nil {
		return err
	}
	var row *storedModel
	for i := range models {
		if models[i].version == c.Version {
			row = &models[i]
		}
	}
	if row == nil {
		return fmt.Errorf("incidentstore: ranking model version %d not found", c.Version)
	}
	kind := EventPromote
	switch row.status {
	case ModelActive:
		return fmt.Errorf("incidentstore: ranking model version %d is already active", c.Version)
	case ModelRejected:
		if !c.Force {
			return fmt.Errorf("%w: version %d", ErrRankingVersionRejected, c.Version)
		}
		kind = EventForcePromote
	}
	at := rankingTime(c.At)
	if _, err := tx.ExecContext(ctx, `UPDATE ranking_models SET status = ?, retired_at = ? WHERE status = ?`, ModelRetired, at, ModelActive); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ranking_models SET status = ?, promoted_at = ?, retired_at = NULL WHERE version = ?`, ModelActive, at, c.Version); err != nil {
		return err
	}
	if err := s.appendRankingEvent(ctx, tx, RankingEvent{Kind: kind, ModelVersion: c.Version, ModelHash: row.hash, Actor: c.Actor, Reason: c.Reason, At: at}); err != nil {
		return err
	}
	return tx.Commit()
}

// RollbackRankingModel rejects the active model and reactivates the most
// recently promoted retired version that is still stored, as the verified
// event log orders promotions (not the editable promoted_at column). It
// returns the rejected version and the reactivated one; to is 0 when no
// earlier version exists, which leaves the built-in prior in effect.
func (s *Store) RollbackRankingModel(ctx context.Context, c RankingChange) (from, to int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	l, models, err := s.verifyRanking(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	if err := l.err(); err != nil {
		return 0, 0, err
	}
	if l.active == 0 {
		return 0, 0, errors.New("incidentstore: no active ranking model to roll back")
	}
	from = l.active
	var best int64
	for _, m := range models {
		v := l.versions[m.version]
		if m.status == ModelRetired && v != nil && v.promotedSeq != 0 && (to == 0 || v.promotedSeq > best) {
			to, best = m.version, v.promotedSeq
		}
	}
	at := rankingTime(c.At)
	if _, err := tx.ExecContext(ctx, `UPDATE ranking_models SET status = ?, retired_at = ? WHERE version = ?`, ModelRejected, at, from); err != nil {
		return 0, 0, err
	}
	if to != 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE ranking_models SET status = ?, promoted_at = ?, retired_at = NULL WHERE version = ?`, ModelActive, at, to); err != nil {
			return 0, 0, err
		}
	}
	if err := s.appendRankingEvent(ctx, tx, RankingEvent{Kind: EventRollback, ModelVersion: from, TargetVersion: to, ModelHash: l.versions[from].hash, Actor: c.Actor, Reason: c.Reason, At: at}); err != nil {
		return 0, 0, err
	}
	return from, to, tx.Commit()
}

func scanRankingModel(row rowScanner) (RankingModelRecord, error) {
	var r RankingModelRecord
	var weights, metrics, createdAt string
	var promotedAt, retiredAt sql.NullString
	if err := row.Scan(&r.Version, &r.Status, &r.FeatureSet, &weights, &metrics, &r.Labels, &r.Reason, &createdAt, &promotedAt, &retiredAt); err != nil {
		return r, err
	}
	r.Weights = json.RawMessage(weights)
	r.Metrics = json.RawMessage(metrics)
	var err error
	if r.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt); err != nil {
		return r, err
	}
	for _, p := range []struct {
		raw sql.NullString
		dst **time.Time
	}{{promotedAt, &r.PromotedAt}, {retiredAt, &r.RetiredAt}} {
		if !p.raw.Valid {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, p.raw.String)
		if err != nil {
			return r, err
		}
		*p.dst = &t
	}
	return r, nil
}

func clampLimit(limit, def, max int) int {
	if limit <= 0 {
		return def
	}
	if limit > max {
		return max
	}
	return limit
}
