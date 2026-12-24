package incidentstore

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Attacks by someone who can write the database file but does not run
// K8G: every one must fail verification (or, for labels, be left out of
// training) instead of changing which model ranks incidents.

func activeStore(t *testing.T) (*Store, int) {
	t.Helper()
	s := openRankingStore(t)
	recordLabel(t, s, "i1", "alice")
	v := saveModel(t, s, ModelCandidate)
	if err := s.PromoteRankingModel(context.Background(), RankingChange{Version: v, Actor: "system:k8g", Reason: "gates", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	mustVerify(t, s)
	return s, v
}

func expectTampered(t *testing.T, s *Store, want string) {
	t.Helper()
	_, _, err := s.ActiveRankingModel(context.Background())
	var verr *RankingVerifyError
	if !errors.As(err, &verr) || !errors.Is(err, ErrRankingTampered) {
		t.Fatalf("expected a verification failure, got %v", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("verification error %q does not mention %q", err, want)
	}
	if err := s.PromoteRankingModel(context.Background(), RankingChange{Version: 1, Force: true, Actor: "mallory"}); !errors.Is(err, ErrRankingTampered) {
		t.Fatalf("promotion on a tampered state must be refused, got %v", err)
	}
	if _, _, err := s.RollbackRankingModel(context.Background(), RankingChange{Actor: "mallory"}); !errors.Is(err, ErrRankingTampered) {
		t.Fatalf("rollback on a tampered state must be refused, got %v", err)
	}
}

func TestEditedActiveModelWeightsFailVerification(t *testing.T) {
	s, v := activeStore(t)
	if _, err := s.db.Exec(`UPDATE ranking_models SET weights = '{"w":-8}' WHERE version = ?`, v); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, s, "differs from what was recorded")
}

func TestSecondActiveModelFailsVerification(t *testing.T) {
	s, _ := activeStore(t)
	if _, err := s.db.Exec(`INSERT INTO ranking_models (status, feature_set, weights, metrics, labels, reason, created_at) VALUES ('active', 'fs', '{}', '{}', 30, 'x', '2026-03-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, s, "2 model versions have status active")
}

func TestModelStatusEditFailsVerification(t *testing.T) {
	s, _ := activeStore(t)
	v := saveModel(t, s, ModelRejected)
	if _, err := s.db.Exec(`UPDATE ranking_models SET status = 'candidate' WHERE version = ?`, v); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, s, "the event log says rejected")
}

func TestEditedEventBreaksTheChain(t *testing.T) {
	s, v := activeStore(t)
	if _, err := s.db.Exec(`UPDATE ranking_events SET actor = 'alice' WHERE kind = 'promote' AND model_version = ?`, v); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, s, "does not match its hash")
}

func TestDeletedEventBreaksTheChain(t *testing.T) {
	s, _ := activeStore(t)
	if _, err := s.db.Exec(`DELETE FROM ranking_events WHERE kind = 'label'`); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, s, "an event was removed or inserted")
}

func TestEmptiedEventLogWithStoredModelsFailsVerification(t *testing.T) {
	s, _ := activeStore(t)
	if _, err := s.db.Exec(`DELETE FROM ranking_events`); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, s, "not in the event log")
	if _, err := s.RecordFeedback(context.Background(), FeedbackRecord{IncidentID: "i9", Label: "noise", Source: "operator", Weight: 1, Actor: "mallory", FeatureSet: "fs", Features: json.RawMessage(`{}`), CreatedAt: time.Now()}); !errors.Is(err, ErrRankingTampered) {
		t.Fatalf("a new log must not adopt rows stored without one: %v", err)
	}
}

func TestLabelsWrittenOrEditedOutsideK8GAreLeftOut(t *testing.T) {
	ctx := context.Background()
	s, _ := activeStore(t)
	recordLabel(t, s, "i2", "alice")
	if _, err := s.db.Exec(`INSERT INTO ranking_feedback (incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at) VALUES ('i3', 'actionable', 'operator', 1, 'mallory', '', 'fs', '{"bias":1}', 'snapshot', '2026-03-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE ranking_feedback SET label = 'actionable' WHERE incident_id = 'i2'`); err != nil {
		t.Fatal(err)
	}
	records, err := s.RecentFeedback(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	kept, unrecorded, altered, err := s.FilterRecordedFeedback(ctx, records)
	if err != nil || len(kept) != 1 || kept[0].IncidentID != "i1" || unrecorded != 1 || altered != 1 {
		t.Fatalf("kept %d unrecorded %d altered %d (%v)", len(kept), unrecorded, altered, err)
	}
	if l := mustVerify(t, s); l.UnrecordedLabels != 1 || l.AlteredLabels != 1 {
		t.Fatalf("status must report the left-out labels: %+v", l)
	}
}

// Without a key, someone who rewrites the whole log consistently (here:
// a forged promote event with a recomputed hash) is not detected: the
// documented limit. With a key, the forged event has no valid MAC.
func TestRewrittenEventLogIsDetectedOnlyWithAKey(t *testing.T) {
	ctx := context.Background()
	forge := func(s *Store) {
		t.Helper()
		v := saveModel(t, s, ModelRejected)
		var models []storedModel
		models, err := loadStoredModels(ctx, s.db)
		if err != nil {
			t.Fatal(err)
		}
		hash := ""
		for _, m := range models {
			if m.version == v {
				hash = m.hash
			}
		}
		head, err := lastRankingEvent(ctx, s.db)
		if err != nil {
			t.Fatal(err)
		}
		e := RankingEvent{Seq: head.Seq + 1, Kind: EventForcePromote, ModelVersion: v, ModelHash: hash, Actor: "alice", Principal: "os:alice", Reason: "looks legitimate", At: rankingTime(time.Now()), PrevHash: head.Hash}
		e.Hash = e.computeHash()
		e.MAC = strings.Repeat("0", 64)
		if _, err := s.db.Exec(`UPDATE ranking_models SET status = 'retired' WHERE status = 'active'; UPDATE ranking_models SET status = 'active' WHERE version = ?`, v); err != nil {
			t.Fatal(err)
		}
		if err := insertRankingEvent(ctx, s.db, e); err != nil {
			t.Fatal(err)
		}
	}

	plain, _ := activeStore(t)
	forge(plain)
	if _, _, err := plain.ActiveRankingModel(ctx); err != nil {
		t.Fatalf("without a key a consistent rewrite verifies (documented limit), got %v", err)
	}

	keyed := openRankingStore(t)
	if err := keyed.SetRankingEventKey(eventTestKey); err != nil {
		t.Fatal(err)
	}
	recordLabel(t, keyed, "i1", "alice")
	v := saveModel(t, keyed, ModelCandidate)
	if err := keyed.PromoteRankingModel(ctx, RankingChange{Version: v, Actor: "system:k8g", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := keyed.SetRankingEventKey(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := keyed.SealRankingEvents(ctx, "mallory", time.Now()); err == nil {
		t.Fatal("sealing needs the key")
	}
	if _, err := keyed.db.Exec(`UPDATE ranking_events SET mac = ''`); err != nil {
		t.Fatal(err)
	}
	forge(keyed)
	if err := keyed.SetRankingEventKey(eventTestKey); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, keyed, "does not verify with the declared key")
}

func TestForgedMACIsRejected(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	if err := s.SetRankingEventKey(eventTestKey); err != nil {
		t.Fatal(err)
	}
	recordLabel(t, s, "i1", "alice")
	if err := s.SetRankingEventKey([]byte("another key that is long enough!!")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ActiveRankingModel(ctx); !errors.Is(err, ErrRankingTampered) || !strings.Contains(err.Error(), "does not verify with the declared key") {
		t.Fatalf("a different key must not verify: %v", err)
	}
}

// Recovery is the explicit way out of a failed verification: every model
// is rejected, unrecorded labels go, recorded ones stay, and the result
// verifies.
func TestRecoverAcceptsTheCurrentStateWithoutAnyModel(t *testing.T) {
	ctx := context.Background()
	s, v := activeStore(t)
	if _, err := s.db.Exec(`UPDATE ranking_models SET weights = '{"w":-8}' WHERE version = ?`, v); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO ranking_feedback (incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at) VALUES ('i3', 'actionable', 'operator', 1, 'mallory', '', 'fs', '{"bias":1}', 'snapshot', '2026-03-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	res, err := s.RecoverRanking(ctx, "alice", "restored", time.Now())
	if err != nil || res.Rejected != 1 || res.LabelsKept != 1 || res.LabelsRemoved != 1 {
		t.Fatalf("recover %+v %v", res, err)
	}
	l := mustVerify(t, s)
	if l.ActiveVersion != 0 || l.History[len(l.History)-1].Kind != EventRecover {
		t.Fatalf("after recovery %+v", l)
	}
	if _, ok, err := s.ActiveRankingModel(ctx); ok || err != nil {
		t.Fatalf("no model may be active after recovery (%v %v)", ok, err)
	}
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: v, Actor: "mallory"}); !errors.Is(err, ErrRankingVersionRejected) {
		t.Fatalf("an edited model stays rejected after recovery: %v", err)
	}
}
