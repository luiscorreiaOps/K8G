package incidentstore

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func openRankingStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRankingMigrationUpgradesAndReapplies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("user_version %d, want %d (%v)", version, schemaVersion, err)
	}
	// A database from before the ranking migration upgrades in place, and
	// re-applying the migration over existing tables is harmless.
	rankingVersion := 0
	for v, sql := range migrations {
		if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS ranking_models") {
			rankingVersion = v
		}
	}
	if rankingVersion == 0 {
		t.Fatal("no migration creates ranking_models")
	}
	if _, err := s.db.Exec(fmt.Sprintf(`DROP TABLE ranking_models; PRAGMA user_version = %d`, rankingVersion-1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	for _, table := range []string{"incident_reopens", "ranking_feature_snapshots", "ranking_feedback", "ranking_models"} {
		var n int
		if err := s2.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s missing after migration (%v)", table, err)
		}
	}
}

func TestUpsertCountsReopens(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	inc := domain.Incident{ID: "i1", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: "api"}, Severity: "warning"}
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	steps := [][]domain.Incident{{inc}, {inc}, nil, {inc}, nil, {inc}}
	for i, current := range steps {
		if err := s.Upsert(ctx, "c", "demo", current, t0.Add(time.Duration(i)*time.Minute), true, ""); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.RankingHistory(ctx, "i1", inc.Resource)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Found || h.Reopens != 2 || h.Occurrences != 4 || !h.FirstSeen.Equal(t0) {
		t.Fatalf("history %+v", h)
	}
	if h, err := s.RankingHistory(ctx, "unknown", domain.ResourceRef{}); err != nil || h.Found {
		t.Fatalf("unknown incident: %+v %v", h, err)
	}
}

func TestRankingHistoryCountsExecutedRemediations(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	ref := domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: "api"}
	for i, status := range []string{"verified", "verification-failed", "denied", "dry-run-passed", "verified"} {
		r := RemediationRecord{PlanID: string(rune('a' + i)), Operation: "restart", ResourceKind: ref.Kind, ResourceNamespace: ref.Namespace, ResourceName: ref.Name, Status: status, Stage: "x", StartedAt: time.Now().UTC(), Plan: []byte("{}"), Result: []byte("{}")}
		if i == 4 {
			r.ResourceName, r.IncidentID = "renamed", "i1"
		}
		if err := s.UpsertRemediation(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.RankingHistory(ctx, "i1", ref)
	if err != nil {
		t.Fatal(err)
	}
	if h.RemediationAttempts != 3 || h.RemediationVerified != 2 {
		t.Fatalf("want 3 executed attempts (2 verified), got %+v", h)
	}
}

func TestFeedbackReplaceAndOrder(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	add := func(incident, label, actor string, at time.Time) int64 {
		id, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: incident, Label: label, Source: "operator", Weight: 1, Actor: actor, FeatureSet: "fs", Features: json.RawMessage(`{"bias":1}`), FeaturesOrigin: "snapshot", CreatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := add("a", "noise", "alice", t0)
	add("b", "noise", "alice", t0.Add(time.Minute))
	replaced := add("a", "actionable", "alice", t0.Add(2*time.Minute))
	add("a", "noise", "bob", t0.Add(3*time.Minute))
	if replaced <= first {
		t.Fatal("a replacement label must get a new ID")
	}
	recent, err := s.RecentFeedback(ctx, 0)
	if err != nil || len(recent) != 3 || recent[0].IncidentID != "b" || recent[1].Label != "actionable" || recent[2].Actor != "bob" {
		t.Fatalf("recent %+v %v", recent, err)
	}
	if limited, _ := s.RecentFeedback(ctx, 2); len(limited) != 2 || limited[0].Label != "actionable" {
		t.Fatalf("limit must keep the newest labels in chronological order: %+v", limited)
	}
	after, err := s.FeedbackAfter(ctx, first, 10)
	if err != nil || len(after) != 3 {
		t.Fatalf("after %+v %v", after, err)
	}
	if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: "a", Label: "maybe"}); err == nil {
		t.Fatal("invalid label accepted")
	}
	counts, err := s.FeedbackCounts(ctx)
	if err != nil || len(counts) != 2 {
		t.Fatalf("counts %+v %v", counts, err)
	}
}

func TestRankingModelLifecycleAndPruning(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	save := func(status string) int {
		v, err := s.SaveRankingModel(ctx, RankingModelRecord{Status: status, FeatureSet: "fs", Weights: json.RawMessage(`{}`), Metrics: json.RawMessage(`{}`), Labels: 30, Reason: "r", CreatedAt: time.Now().UTC()}, "test")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, err := s.SaveRankingModel(ctx, RankingModelRecord{Status: ModelActive}, "test"); err == nil {
		t.Fatal("a new model must not be stored as active directly")
	}
	v1 := save(ModelCandidate)
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: v1, Reason: "gates", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: v1, Reason: "again", At: time.Now()}); err == nil {
		t.Fatal("promoting the active model must fail")
	}
	if err := s.PromoteRankingModel(ctx, RankingChange{Version: 999, Reason: "x", At: time.Now()}); err == nil {
		t.Fatal("promoting a missing model must fail")
	}
	for i := 0; i < maxRankingModels+5; i++ {
		save(ModelRejected)
	}
	models, err := s.ListRankingModels(ctx, 1000)
	if err != nil || len(models) != maxRankingModels {
		t.Fatalf("models %d %v", len(models), err)
	}
	active, ok, err := s.ActiveRankingModel(ctx)
	if err != nil || !ok || active.Version != v1 || active.PromotedAt == nil {
		t.Fatalf("the active model must survive pruning: %+v %v %v", active, ok, err)
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ranking_models`).Scan(&total); err != nil || total != maxRankingModels+1 {
		t.Fatalf("stored models %d (%v)", total, err)
	}
	if _, _, err := s.RollbackRankingModel(ctx, RankingChange{Reason: "bad", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RollbackRankingModel(ctx, RankingChange{Reason: "bad", At: time.Now()}); err == nil {
		t.Fatal("rollback without an active model must fail")
	}
}

func TestFeatureSnapshotsReplaceAndPrune(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	inc := domain.Incident{ID: "kept", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "p"}, Severity: "info"}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, time.Now().UTC(), true, ""); err != nil {
		t.Fatal(err)
	}
	snap := func(id string, score float64) FeatureSnapshot {
		return FeatureSnapshot{IncidentID: id, Cluster: "c", Namespace: "demo", FeatureSet: "fs", Features: json.RawMessage(`{"bias":1}`), Score: score, ScoredAt: time.Now().UTC()}
	}
	if err := s.SaveFeatureSnapshots(ctx, []FeatureSnapshot{snap("kept", 0.1), snap("orphan", 0.2)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFeatureSnapshots(ctx, []FeatureSnapshot{snap("kept", 0.3)}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.GetFeatureSnapshot(ctx, "kept")
	if err != nil || !ok || got.Score != 0.3 {
		t.Fatalf("snapshot %+v %v %v", got, ok, err)
	}
	// The orphan's snapshot and its history row.
	if n, err := s.PruneFeatureSnapshots(ctx); err != nil || n != 2 {
		t.Fatalf("pruned %d (%v)", n, err)
	}
	if _, ok, _ := s.GetFeatureSnapshot(ctx, "orphan"); ok {
		t.Fatal("orphan snapshot survived")
	}
}

// openAtVersion creates a database at path the way a binary whose newest
// migration is version would, then restores this binary's schema version.
func openAtVersion(t *testing.T, path string, version int) {
	t.Helper()
	saved := schemaVersion
	schemaVersion = version
	defer func() { schemaVersion = saved }()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// Version 12 is the newest schema on main; version 14 is the first release
// of learned ranking. Both upgrade to the snapshot-history migration, and
// labels written by version 14 in variable-width RFC3339Nano still replay
// in chronological order next to new fixed-width ones.
func TestFeatureHistoryMigrationUpgradesMainAndRankingDatabases(t *testing.T) {
	ctx := context.Background()
	for _, from := range []int{12, 14} {
		path := filepath.Join(t.TempDir(), "incidents.db")
		openAtVersion(t, path, from)
		if from == 14 {
			raw, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			// Written by the version-14 code: 00.5Z sorts before 00Z as text.
			if _, err := raw.db.Exec(`INSERT INTO ranking_feedback (incident_id, label, source, weight, actor, note, feature_set, features, features_origin, created_at) VALUES
('later', 'noise', 'operator', 1, 'a', '', 'fs', '{}', 'snapshot', '2026-03-01T00:00:00.5Z'),
('earlier', 'noise', 'operator', 1, 'b', '', 'fs', '{}', 'snapshot', '2026-03-01T00:00:00Z')`); err != nil {
				t.Fatal(err)
			}
			raw.Close()
		}
		s, err := Open(path)
		if err != nil {
			t.Fatalf("upgrade from %d: %v", from, err)
		}
		var version int
		if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
			t.Fatalf("upgrade from %d: user_version %d, want %d (%v)", from, version, schemaVersion, err)
		}
		for _, table := range []string{"rag_chunks", "rag_embeddings", "incident_reopens", "ranking_feature_snapshots", "ranking_feedback", "ranking_models", "ranking_feature_history"} {
			var n int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
				t.Fatalf("upgrade from %d: table %s missing (%v)", from, table, err)
			}
		}
		if from == 14 {
			if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: "newest", Label: "actionable", Source: "operator", Weight: 1, Actor: "c", FeatureSet: "fs", Features: json.RawMessage(`{}`), FeaturesOrigin: "snapshot", CreatedAt: time.Date(2026, 3, 1, 0, 0, 0, 700_000_000, time.UTC)}); err != nil {
				t.Fatal(err)
			}
			recent, err := s.RecentFeedback(ctx, 0)
			if err != nil || len(recent) != 3 || recent[0].IncidentID != "earlier" || recent[1].IncidentID != "later" || recent[2].IncidentID != "newest" {
				t.Fatalf("labels out of chronological order: %+v %v", recent, err)
			}
		}
		s.Close()
	}
}

func TestRankingTimestampsAreFixedWidth(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for i, at := range []time.Time{t0, t0.Add(500 * time.Millisecond), t0.Add(120 * time.Microsecond)} {
		if _, err := s.RecordFeedback(ctx, FeedbackRecord{IncidentID: fmt.Sprint(i), Label: "noise", Source: "operator", Weight: 1, Actor: "a", FeatureSet: "fs", Features: json.RawMessage(`{}`), FeaturesOrigin: "snapshot", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.db.Query(`SELECT created_at FROM ranking_feedback ORDER BY created_at`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := eachRow(rows, func() error {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		got = append(got, v)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"2026-03-01T00:00:00.000000000Z", "2026-03-01T00:00:00.000120000Z", "2026-03-01T00:00:00.500000000Z"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("stored %v, want fixed-width %v", got, want)
	}
	recent, err := s.RecentFeedback(ctx, 0)
	if err != nil || len(recent) != 3 || recent[0].IncidentID != "0" || recent[1].IncidentID != "2" || recent[2].IncidentID != "1" || !recent[2].CreatedAt.Equal(t0.Add(500*time.Millisecond)) {
		t.Fatalf("recent %+v %v", recent, err)
	}
}

// Rollback reactivates the version promoted last according to the event
// log. The promoted_at column is editable and not authoritative: rewriting
// it to make an older version look more recent changes nothing.
func TestRollbackFollowsTheEventLogNotPromotedAt(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	var versions []int
	for i := 0; i < 3; i++ {
		v, err := s.SaveRankingModel(ctx, RankingModelRecord{Status: ModelCandidate, FeatureSet: "fs", Weights: json.RawMessage(`{}`), Metrics: json.RawMessage(`{}`), Labels: 30, Reason: "r", CreatedAt: time.Now().UTC()}, "test")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.PromoteRankingModel(ctx, RankingChange{Version: v, Reason: "gates", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		versions = append(versions, v)
	}
	if _, err := s.db.Exec(`UPDATE ranking_models SET promoted_at = CASE version WHEN ? THEN '2026-03-01T00:00:00Z' WHEN ? THEN '2027-03-01T00:00:00.5Z' END WHERE version IN (?, ?)`, versions[1], versions[0], versions[0], versions[1]); err != nil {
		t.Fatal(err)
	}
	from, to, err := s.RollbackRankingModel(ctx, RankingChange{Reason: "bad", At: time.Now()})
	if err != nil || from != versions[2] || to != versions[1] {
		t.Fatalf("rollback %d -> %d (%v), want %d -> %d", from, to, err, versions[2], versions[1])
	}
}

// Pruning keeps the versions rollback would reactivate even when many
// rejected versions were stored after them.
func TestPruningKeepsRollbackTargets(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	save := func(status string) int {
		v, err := s.SaveRankingModel(ctx, RankingModelRecord{Status: status, FeatureSet: "fs", Weights: json.RawMessage(`{}`), Metrics: json.RawMessage(`{}`), Labels: 30, Reason: "r", CreatedAt: time.Now().UTC()}, "test")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	var promoted []int
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < maxRollbackTargets+3; i++ {
		v := save(ModelCandidate)
		if err := s.PromoteRankingModel(ctx, RankingChange{Version: v, Reason: "gates", At: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		promoted = append(promoted, v)
	}
	for i := 0; i < maxRankingModels+5; i++ {
		save(ModelRejected)
	}
	for i, v := range promoted {
		_, err := s.GetRankingModel(ctx, v)
		// The active version and the maxRollbackTargets retired ones before
		// it survive; older retired versions may go.
		if keep := i >= len(promoted)-1-maxRollbackTargets; keep && err != nil {
			t.Fatalf("version %d (promotion %d) was pruned: %v", v, i, err)
		} else if !keep && err == nil {
			t.Fatalf("version %d (promotion %d) beyond the rollback window was kept", v, i)
		}
	}
	for i := len(promoted) - 1; i > len(promoted)-1-maxRollbackTargets; i-- {
		from, to, err := s.RollbackRankingModel(ctx, RankingChange{Reason: "bad", At: t0.Add(time.Hour)})
		if err != nil || from != promoted[i] || to != promoted[i-1] {
			t.Fatalf("rollback %d -> %d (%v), want %d -> %d", from, to, err, promoted[i], promoted[i-1])
		}
	}
}

func TestFeatureSnapshotHistory(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	save := func(at time.Time, score float64) {
		t.Helper()
		if err := s.SaveFeatureSnapshots(ctx, []FeatureSnapshot{{IncidentID: "i", Cluster: "c", Namespace: "demo", FeatureSet: "fs", Features: json.RawMessage(`{"bias":1}`), Score: score, ScoredAt: at}}); err != nil {
			t.Fatal(err)
		}
	}
	// One sample a minute: history keeps one every snapshotHistoryInterval.
	for i := 0; i <= 12; i++ {
		save(t0.Add(time.Duration(i)*time.Minute), float64(i))
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ranking_feature_history WHERE incident_id = 'i'`).Scan(&rows); err != nil || rows != 3 {
		t.Fatalf("history rows %d (%v), want 3 (minutes 0, 5, 10)", rows, err)
	}
	for _, tc := range []struct {
		before time.Time
		ok     bool
		score  float64
	}{
		{t0, false, 0},
		{t0.Add(time.Second), true, 0},
		{t0.Add(7 * time.Minute), true, 5},
		{t0.Add(12 * time.Minute), true, 10},
		{t0.Add(13 * time.Minute), true, 12}, // the current snapshot
	} {
		got, ok, err := s.FeatureSnapshotBefore(ctx, "i", tc.before)
		if err != nil || ok != tc.ok || (ok && got.Score != tc.score) || (ok && !got.ScoredAt.Before(tc.before)) {
			t.Fatalf("before %s: %+v %v %v", tc.before, got, ok, err)
		}
	}
	for i := 0; i < maxSnapshotHistory+10; i++ {
		save(t0.Add(time.Hour+time.Duration(i)*snapshotHistoryInterval), 0)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ranking_feature_history WHERE incident_id = 'i'`).Scan(&rows); err != nil || rows != maxSnapshotHistory {
		t.Fatalf("history rows %d (%v), want %d", rows, err, maxSnapshotHistory)
	}
}

func TestRankingHistoryBeforeCountsEarlierRemediations(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	ref := domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: "api"}
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for i, status := range []string{"verification-failed", "verified", "verified"} {
		r := RemediationRecord{PlanID: fmt.Sprint(i), Operation: "restart", ResourceKind: ref.Kind, ResourceNamespace: ref.Namespace, ResourceName: ref.Name, Status: status, Stage: "x", StartedAt: t0.Add(time.Duration(i) * time.Minute), IncidentID: "i1", Plan: []byte("{}"), Result: []byte("{}")}
		if err := s.UpsertRemediation(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.RankingHistoryBefore(ctx, "i1", ref, t0.Add(time.Minute))
	if err != nil || h.RemediationAttempts != 1 || h.RemediationVerified != 0 {
		t.Fatalf("history before the first verified attempt %+v %v", h, err)
	}
	if h, err := s.RankingHistory(ctx, "i1", ref); err != nil || h.RemediationAttempts != 3 || h.RemediationVerified != 2 {
		t.Fatalf("full history %+v %v", h, err)
	}
}

// Quick resolutions newer than a full batch of slow ones are still found:
// the duration window is part of the query, not a filter after LIMIT.
func TestQuietlyResolvedAppliesWindowBeforeLimit(t *testing.T) {
	ctx := context.Background()
	s := openRankingStore(t)
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	slow := make([]domain.Incident, 210)
	for i := range slow {
		slow[i] = domain.Incident{ID: fmt.Sprintf("slow-%03d", i), Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: fmt.Sprint(i)}, Severity: "info"}
	}
	if err := s.Upsert(ctx, "c", "demo", slow, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c", "demo", nil, t0.Add(time.Hour), true, ""); err != nil {
		t.Fatal(err)
	}
	quick := domain.Incident{ID: "quick", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "q"}, Severity: "info"}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{quick}, t0.Add(2*time.Hour), true, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c", "demo", nil, t0.Add(2*time.Hour+15*time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuietlyResolvedIncidents(ctx, 2, 15*time.Minute, 200)
	if err != nil || len(got) != 1 || got[0].ID != "quick" {
		t.Fatalf("want only the incident resolved within the window (inclusive), got %d %v", len(got), err)
	}
	if got, err := s.QuietlyResolvedIncidents(ctx, 2, 14*time.Minute, 200); err != nil || len(got) != 0 {
		t.Fatalf("a shorter window must exclude it: %d %v", len(got), err)
	}
}
