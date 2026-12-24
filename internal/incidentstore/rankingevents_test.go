package incidentstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

var eventTestKey = []byte("0123456789abcdef0123456789abcdef")

func saveModel(t *testing.T, s *Store, status string) int {
	t.Helper()
	v, err := s.SaveRankingModel(context.Background(), RankingModelRecord{Status: status, FeatureSet: "fs", Weights: json.RawMessage(`{"w":1}`), Metrics: json.RawMessage(`{}`), Labels: 30, Reason: "trained", CreatedAt: time.Now().UTC()}, "system:test")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func recordLabel(t *testing.T, s *Store, incident, actor string) int64 {
	t.Helper()
	id, err := s.RecordFeedback(context.Background(), FeedbackRecord{IncidentID: incident, Label: "noise", Source: "operator", Weight: 1, Actor: actor, FeatureSet: "fs", Features: json.RawMessage(`{"bias":1}`), FeaturesOrigin: "snapshot", CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustVerify(t *testing.T, s *Store) RankingLedgerReport {
	t.Helper()
	l, err := s.RankingLedger(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !l.Verified {
		t.Fatalf("ranking state does not verify: %v", l.Problems)
	}
	return l
}

// A database from before the event log keeps its models and labels: the
// migration records them as the genesis event, the active model stays
// active and verifies, and rollback still finds the version promoted
// before it.
func TestMigrationRecordsExistingRankingStateAsGenesis(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE ranking_events; PRAGMA user_version = 15`); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO ranking_models (version, status, feature_set, weights, metrics, labels, reason, created_at, promoted_at, retired_at) VALUES (1, 'retired', 'fs', '{}', '{}', 30, 'first', '2026-03-01T00:00:00Z', '2026-03-01T00:00:00Z', '2026-03-02T00:00:00Z')`,
		`INSERT INTO ranking_models (version, status, feature_set, weights, metrics, labels, reason, created_at, promoted_at) VALUES (2, 'active', 'fs', '{}', '{}', 40, 'second', '2026-03-02T00:00:00Z', '2026-03-02T00:00:00Z')`,
		`INSERT INTO ranking_feedback (incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at) VALUES ('i1', 'noise', 'operator', 1, 'alice', '', 'fs', '{"bias":1}', 'snapshot', '2026-03-01T00:00:00Z')`,
	} {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	l := mustVerify(t, s)
	if l.ActiveVersion != 2 || l.Events != 1 || l.History[0].Kind != EventGenesis || l.UnrecordedLabels != 0 {
		t.Fatalf("genesis did not record the existing state: %+v", l)
	}
	rec, ok, err := s.ActiveRankingModel(ctx)
	if err != nil || !ok || rec.Version != 2 {
		t.Fatalf("active model %+v %v %v", rec, ok, err)
	}
	from, to, err := s.RollbackRankingModel(ctx, RankingChange{Actor: "alice", Reason: "bad", At: time.Now()})
	if err != nil || from != 2 || to != 1 {
		t.Fatalf("rollback %d -> %d (%v)", from, to, err)
	}
	mustVerify(t, s)
}

// Every lifecycle change is a new event with its actor and reason; none
// overwrites an earlier one, and the model row keeps why it was trained.
func TestRankingEventLogKeepsEveryLifecycleChange(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	recordLabel(t, s, "i1", "alice")
	v1 := saveModel(t, s, ModelCandidate)
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: v1, Actor: "system:k8g", Reason: "gates", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	v2 := saveModel(t, s, ModelRejected)
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: v2, Actor: "alice", Reason: "first try"}); err == nil || !errors.Is(err, ErrRankingVersionRejected) {
		t.Fatalf("promoting a rejected version without force: %v", err)
	}
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: v2, Force: true, Actor: "bob", Reason: "override", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RollbackRankingModel(ctx, RankingChange{Actor: "carol", Reason: "worse", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	l := mustVerify(t, s)
	var got []string
	for _, e := range l.History {
		got = append(got, fmt.Sprintf("%s %d->%d %s %s", e.Kind, e.ModelVersion, e.TargetVersion, e.Actor, e.Reason))
		if e.Principal == "" || e.Hash == "" {
			t.Fatalf("event without principal or hash: %+v", e)
		}
	}
	want := []string{
		"genesis 0->0 system:migration ranking state when the event log was introduced",
		fmt.Sprintf("candidate %d->0 system:test trained", v1),
		fmt.Sprintf("promote %d->0 system:k8g gates", v1),
		fmt.Sprintf("reject %d->0 system:test trained", v2),
		fmt.Sprintf("force-promote %d->0 bob override", v2),
		fmt.Sprintf("rollback %d->%d carol worse", v2, v1),
	}
	if fmt.Sprint(got) != fmt.Sprint(want) || l.LabelEvents != 1 {
		t.Fatalf("history\n got %q\nwant %q (label events %d)", got, want, l.LabelEvents)
	}
	rec, err := s.GetRankingModel(ctx, v2)
	if err != nil || rec.Reason != "trained" || rec.Status != ModelRejected {
		t.Fatalf("model row %+v %v", rec, err)
	}
}

// After 'k8g db reset' the log is empty along with every model and label;
// the next write starts a new log.
func TestResetDatabaseStartsANewRankingEventLog(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	recordLabel(t, s, "i1", "alice")
	saveModel(t, s, ModelCandidate)
	if _, err := s.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	mustVerify(t, s)
	recordLabel(t, s, "i2", "alice")
	l := mustVerify(t, s)
	if l.Events != 2 || l.History[0].Kind != EventGenesis {
		t.Fatalf("new log %+v", l)
	}
}

// A database used with the key from the start is authenticated without a
// seal; an existing one is sealed once, after which a command without the
// key cannot append, so it cannot break the chain either.
func TestSealedEventLogNeedsTheKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "incidents.db")
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.SetRankingEventKey(eventTestKey); err != nil {
		t.Fatal(err)
	}
	recordLabel(t, fresh, "i1", "alice")
	if l := mustVerify(t, fresh); !l.Authenticated {
		t.Fatalf("a log written with the key from the start must authenticate: %+v", l)
	}
	fresh.Close()

	s := openRankingStore(t)
	recordLabel(t, s, "i1", "alice")
	if err := s.SetRankingEventKey(eventTestKey); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.RankingLedger(ctx); l.Verified {
		t.Fatal("an unsealed log with events must not verify under a key")
	}
	if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: "i2", Label: "noise", Source: "operator", Weight: 1, Actor: "alice", FeatureSet: "fs", Features: json.RawMessage(`{}`), CreatedAt: time.Now()}); err == nil {
		t.Fatal("appending with a key to an unsealed log must ask for a seal")
	}
	if _, err := s.SealRankingEvents(ctx, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	recordLabel(t, s, "i2", "alice")
	if l := mustVerify(t, s); !l.Authenticated {
		t.Fatalf("sealed log %+v", l)
	}
	if err := s.SetRankingEventKey(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: "i3", Label: "noise", Source: "operator", Weight: 1, Actor: "alice", FeatureSet: "fs", Features: json.RawMessage(`{}`), CreatedAt: time.Now()}); err == nil {
		t.Fatal("a sealed log must refuse an event written without the key")
	}
	if l := mustVerify(t, s); !l.MACsUnchecked {
		t.Fatalf("without a key the MACs are reported as unchecked: %+v", l)
	}
	if err := s.SetRankingEventKey([]byte("short")); err == nil {
		t.Fatal("a short key must be refused")
	}
}
