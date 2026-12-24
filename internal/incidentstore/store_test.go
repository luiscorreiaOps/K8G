package incidentstore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestUpsertLifecycleTransitions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	incA := domain.Incident{ID: "inc-a", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	incB := domain.Incident{ID: "inc-b", Resource: domain.ResourceRef{Kind: "Pod", Name: "crash"}, Severity: "critical"}

	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	recs, err := s.List(ctx, ListFilter{Cluster: "c1", Namespace: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records after run1, got %d", len(recs))
	}
	for _, r := range recs {
		if r.Lifecycle != StatusOpen || r.Occurrences != 1 {
			t.Fatalf("expected a fresh open record with occurrences=1, got %+v", r)
		}
	}

	t1 := t0.Add(5 * time.Minute)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA}, t1, true, ""); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "inc-a")
	if err != nil {
		t.Fatal(err)
	}
	if got.Lifecycle != StatusOpen || got.Occurrences != 2 {
		t.Fatalf("expected inc-a reobserved (occurrences=2, still open), got %+v", got)
	}
	gotB, err := s.Get(ctx, "inc-b")
	if err != nil {
		t.Fatal(err)
	}
	if gotB.Lifecycle != StatusResolved || gotB.ResolvedAt == nil || !gotB.ResolvedAt.Equal(t1) {
		t.Fatalf("expected inc-b resolved at t1 after disappearing from the batch, got %+v", gotB)
	}
	if gotB.Occurrences != 1 {
		t.Fatalf("resolving must not bump occurrences, got %d", gotB.Occurrences)
	}

	openOnly, err := s.List(ctx, ListFilter{Cluster: "c1", Namespace: "demo", Lifecycle: StatusOpen})
	if err != nil {
		t.Fatal(err)
	}
	if len(openOnly) != 1 || openOnly[0].ID != "inc-a" {
		t.Fatalf("expected exactly inc-a to remain open, got %+v", openOnly)
	}

	t2 := t1.Add(5 * time.Minute)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t2, true, ""); err != nil {
		t.Fatal(err)
	}
	reopened, err := s.Get(ctx, "inc-b")
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Lifecycle != StatusOpen || reopened.ResolvedAt != nil {
		t.Fatalf("expected inc-b to reopen with resolvedAt cleared, got %+v", reopened)
	}

	// A different cluster/namespace scope must never resolve rows outside it.
	if err := s.Upsert(ctx, "c2", "other", []domain.Incident{}, t2, true, ""); err != nil {
		t.Fatal(err)
	}
	stillOpen, err := s.Get(ctx, "inc-a")
	if err != nil {
		t.Fatal(err)
	}
	if stillOpen.Lifecycle != StatusOpen {
		t.Fatalf("an unrelated scope's empty Upsert must not resolve this scope's rows: %+v", stillOpen)
	}
}

func TestUpsertSnapshotPathIsPreservedUnlessExplicitlyOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	inc := domain.Incident{ID: "inc-a", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}

	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{inc}, t0, true, "/evidence/run1.json"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "inc-a")
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapshotPath != "/evidence/run1.json" {
		t.Fatalf("expected snapshot path set on insert, got %q", got.SnapshotPath)
	}

	// An empty path must preserve the recorded snapshot: most callers
	// (webhooks, non-exporting CLI runs) never save a bundle.
	t1 := t0.Add(5 * time.Minute)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{inc}, t1, true, ""); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(ctx, "inc-a")
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapshotPath != "/evidence/run1.json" {
		t.Fatalf("expected snapshot path preserved across an empty-path Upsert, got %q", got.SnapshotPath)
	}

	// A later re-observation with a non-empty path must overwrite it.
	t2 := t1.Add(5 * time.Minute)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{inc}, t2, true, "/evidence/run2.json"); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(ctx, "inc-a")
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapshotPath != "/evidence/run2.json" {
		t.Fatalf("expected snapshot path overwritten by a later non-empty Upsert, got %q", got.SnapshotPath)
	}

	listed, err := s.List(ctx, ListFilter{Cluster: "c1", Namespace: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].SnapshotPath != "/evidence/run2.json" {
		t.Fatalf("expected List to surface the snapshot path too, got %+v", listed)
	}
}

func TestUpsertPartialSnapshotDoesNotResolveMissingIncidents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	incA := domain.Incident{ID: "inc-a", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	incB := domain.Incident{ID: "inc-b", Resource: domain.ResourceRef{Kind: "Pod", Name: "crash"}, Severity: "critical"}

	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t0, true, ""); err != nil {
		t.Fatal(err)
	}

	// A partial collection (missing permissions, a failed collector) must
	// not resolve inc-b just because it could not see it.
	t1 := t0.Add(5 * time.Minute)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA}, t1, false, ""); err != nil {
		t.Fatal(err)
	}
	gotA, err := s.Get(ctx, "inc-a")
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Lifecycle != StatusOpen || gotA.Occurrences != 2 {
		t.Fatalf("expected inc-a reobserved even on a partial run, got %+v", gotA)
	}
	gotB, err := s.Get(ctx, "inc-b")
	if err != nil {
		t.Fatal(err)
	}
	if gotB.Lifecycle != StatusOpen || gotB.ResolvedAt != nil {
		t.Fatalf("a partial snapshot must never resolve an incident absent only because collection was incomplete, got %+v", gotB)
	}

	// A subsequent complete run that still doesn't see inc-b must resolve it.
	t2 := t1.Add(5 * time.Minute)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA}, t2, true, ""); err != nil {
		t.Fatal(err)
	}
	resolvedB, err := s.Get(ctx, "inc-b")
	if err != nil {
		t.Fatal(err)
	}
	if resolvedB.Lifecycle != StatusResolved || resolvedB.ResolvedAt == nil || !resolvedB.ResolvedAt.Equal(t2) {
		t.Fatalf("expected inc-b resolved once a complete run no longer observes it, got %+v", resolvedB)
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("expected an empty path to be rejected")
	}
}

func TestListLimitIsBoundedAndDefaulted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	var batch []domain.Incident
	for i := 0; i < 5; i++ {
		batch = append(batch, domain.Incident{ID: string(rune('a' + i)), Resource: domain.ResourceRef{Kind: "Pod", Name: string(rune('a' + i))}, Severity: "warning"})
	}
	if err := s.Upsert(ctx, "c1", "demo", batch, time.Now().UTC(), true, ""); err != nil {
		t.Fatal(err)
	}
	recs, err := s.List(ctx, ListFilter{Cluster: "c1", Namespace: "demo", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected Limit to be honored, got %d", len(recs))
	}
	recsDefault, err := s.List(ctx, ListFilter{Cluster: "c1", Namespace: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recsDefault) != 5 {
		t.Fatalf("expected default limit to comfortably cover 5 rows, got %d", len(recsDefault))
	}
}

func TestPruneOnlyRemovesOldResolvedRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	incA := domain.Incident{ID: "inc-a", Resource: domain.ResourceRef{Kind: "Pod", Name: "a"}, Severity: "warning"}
	incB := domain.Incident{ID: "inc-b", Resource: domain.ResourceRef{Kind: "Pod", Name: "b"}, Severity: "warning"}
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	// Resolve both, but at different times.
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incB}, t0.Add(time.Hour), true, ""); err != nil {
		t.Fatal(err) // resolves incA at t0+1h
	}
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{}, t0.Add(48*time.Hour), true, ""); err != nil {
		t.Fatal(err) // resolves incB at t0+48h
	}
	// Prune anything resolved more than 24h before "now" = t0+49h: only incA (resolved at t0+1h) qualifies.
	n, err := s.Prune(ctx, 24*time.Hour, t0.Add(49*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 row pruned, got %d", n)
	}
	if _, err := s.Get(ctx, "inc-a"); err == nil {
		t.Fatal("expected inc-a to have been pruned")
	}
	if _, err := s.Get(ctx, "inc-b"); err != nil {
		t.Fatalf("inc-b must survive (resolved too recently): %v", err)
	}
}

func TestUpsertAndGetRemediation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	started := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	rec := RemediationRecord{
		PlanID: "plan-abc", Operation: "deployment.scale-up",
		ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "checkout",
		Status: "denied", Stage: "approval", StartedAt: started,
		Plan:   []byte(`{"id":"plan-abc"}`),
		Result: []byte(`{"status":"denied"}`),
	}
	if err := s.UpsertRemediation(ctx, rec); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRemediation(ctx, "plan-abc")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "denied" || got.FinishedAt != nil || string(got.Plan) != `{"id":"plan-abc"}` {
		t.Fatalf("unexpected record: %+v", got)
	}

	finished := started.Add(5 * time.Second)
	rec.Status = "applied"
	rec.FinishedAt = &finished
	rec.Result = []byte(`{"status":"applied"}`)
	if err := s.UpsertRemediation(ctx, rec); err != nil {
		t.Fatal(err)
	}
	got2, err := s.GetRemediation(ctx, "plan-abc")
	if err != nil {
		t.Fatal(err)
	}
	if got2.Status != "applied" || got2.FinishedAt == nil || !got2.FinishedAt.Equal(finished) {
		t.Fatalf("expected re-upsert to overwrite in place, got %+v", got2)
	}

	recs, err := s.ListRemediations(ctx, RemediationFilter{ResourceNamespace: "demo", ResourceName: "checkout"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].PlanID != "plan-abc" {
		t.Fatalf("unexpected list result: %+v", recs)
	}
	if _, err := s.ListRemediations(ctx, RemediationFilter{ResourceName: "nonexistent"}); err != nil {
		t.Fatal(err)
	}
}

func TestRemediationIncidentIDRoundTripsAndFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	started := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	withIncident := RemediationRecord{
		PlanID: "plan-with-incident", Operation: "deployment.scale-up",
		ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "checkout",
		Status: "denied", Stage: "approval", StartedAt: started,
		Plan: []byte(`{}`), Result: []byte(`{}`),
		IncidentID: "abc123",
	}
	withoutIncident := RemediationRecord{
		PlanID: "plan-without-incident", Operation: "deployment.scale-up",
		ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "checkout",
		Status: "denied", Stage: "approval", StartedAt: started,
		Plan: []byte(`{}`), Result: []byte(`{}`),
	}
	if err := s.UpsertRemediation(ctx, withIncident); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRemediation(ctx, withoutIncident); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRemediation(ctx, "plan-with-incident")
	if err != nil {
		t.Fatal(err)
	}
	if got.IncidentID != "abc123" {
		t.Fatalf("expected IncidentID to round-trip, got %q", got.IncidentID)
	}
	gotNone, err := s.GetRemediation(ctx, "plan-without-incident")
	if err != nil {
		t.Fatal(err)
	}
	if gotNone.IncidentID != "" {
		t.Fatalf("expected empty IncidentID, got %q", gotNone.IncidentID)
	}
	filtered, err := s.ListRemediations(ctx, RemediationFilter{IncidentID: "abc123"})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].PlanID != "plan-with-incident" {
		t.Fatalf("unexpected filtered result: %+v", filtered)
	}
}

func TestIdentityNoProgressTrueOnlyWhileIncidentStaysOpenAndAttemptsMeetTheThreshold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	inc := domain.Incident{ID: "inc-loop", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{inc}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	since := t0.Add(-time.Hour)
	// Below the threshold: only 1 attempt on record.
	if err := s.UpsertRemediation(ctx, RemediationRecord{PlanID: "p1", Operation: "x", ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "checkout", Status: "succeeded", Stage: "verify", StartedAt: t0, Plan: []byte("{}"), Result: []byte("{}"), IncidentID: "inc-loop", Identity: "agent-a"}); err != nil {
		t.Fatal(err)
	}
	if noProgress, err := s.IdentityNoProgress(ctx, "inc-loop", "agent-a", since, 3); err != nil || noProgress {
		t.Fatalf("expected false below the attempt threshold, got %v %v", noProgress, err)
	}
	for i := 0; i < 2; i++ {
		if err := s.UpsertRemediation(ctx, RemediationRecord{PlanID: "p" + strconv.Itoa(i+2), Operation: "x", ResourceKind: "Deployment", ResourceNamespace: "demo", ResourceName: "checkout", Status: "succeeded", Stage: "verify", StartedAt: t0.Add(time.Duration(i+1) * time.Minute), Plan: []byte("{}"), Result: []byte("{}"), IncidentID: "inc-loop", Identity: "agent-a"}); err != nil {
			t.Fatal(err)
		}
	}
	// Threshold met (3 attempts) and the incident is still open.
	noProgress, err := s.IdentityNoProgress(ctx, "inc-loop", "agent-a", since, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !noProgress {
		t.Fatal("expected true once the attempt threshold is met while the incident stays open")
	}
	// Another identity's attempts on the same incident must not count.
	if noProgress, err := s.IdentityNoProgress(ctx, "inc-loop", "agent-b", since, 3); err != nil || noProgress {
		t.Fatalf("expected a different identity's own check to be unaffected, got %v %v", noProgress, err)
	}
	// Once the incident resolves, no-progress must report false even though
	// the attempt history remains.
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{}, t0.Add(10*time.Minute), true, ""); err != nil {
		t.Fatal(err)
	}
	if noProgress, err := s.IdentityNoProgress(ctx, "inc-loop", "agent-a", since, 3); err != nil || noProgress {
		t.Fatalf("expected false once the incident is resolved, got %v %v", noProgress, err)
	}
}

func TestMigratesIncrementallyFromPriorSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	// Simulate a schema version 1 database (no remediations table) by
	// rolling back PRAGMA user_version, then check that Open upgrades it in
	// place.
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP TABLE remediations; ALTER TABLE incidents DROP COLUMN snapshot_path; PRAGMA user_version = 1"); err != nil {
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
	if err := s2.UpsertRemediation(context.Background(), RemediationRecord{PlanID: "p1", Operation: "x", ResourceKind: "Pod", ResourceNamespace: "demo", ResourceName: "a", Status: "denied", Stage: "approval", StartedAt: time.Now().UTC(), Plan: []byte("{}"), Result: []byte("{}")}); err != nil {
		t.Fatalf("expected the remediations table to exist after incremental migration: %v", err)
	}
}

func TestMigration10AddsMissingKnowledgeNodeNamespaceColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP INDEX idx_knowledge_nodes_cluster_namespace; ALTER TABLE knowledge_nodes DROP COLUMN resource_namespace; PRAGMA user_version = 9`); err != nil {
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
	var count int
	if err := s2.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('knowledge_nodes') WHERE name = ?`, "resource_namespace").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected migration 10 to add resource_namespace, found %d columns", count)
	}
}

func TestMigratesIncidentIDColumnIntoExistingRemediationsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	// Simulate schema version 3 (remediations rows without incident_id) and
	// check that Open adds the column without losing data.
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRemediation(context.Background(), RemediationRecord{PlanID: "pre-migration", Operation: "x", ResourceKind: "Pod", ResourceNamespace: "demo", ResourceName: "a", Status: "denied", Stage: "approval", StartedAt: time.Now().UTC(), Plan: []byte("{}"), Result: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("ALTER TABLE remediations RENAME TO remediations_v3; CREATE TABLE remediations AS SELECT plan_id, operation, resource_kind, resource_namespace, resource_name, status, stage, started_at, finished_at, plan_data, result_data FROM remediations_v3; DROP TABLE remediations_v3; ALTER TABLE incidents DROP COLUMN snapshot_path; PRAGMA user_version = 3"); err != nil {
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
	got, err := s2.GetRemediation(context.Background(), "pre-migration")
	if err != nil {
		t.Fatalf("expected the pre-existing row to survive the migration: %v", err)
	}
	if got.IncidentID != "" {
		t.Fatalf("expected a backfilled empty IncidentID, got %q", got.IncidentID)
	}
	if err := s2.UpsertRemediation(context.Background(), RemediationRecord{PlanID: "post-migration", Operation: "x", ResourceKind: "Pod", ResourceNamespace: "demo", ResourceName: "a", Status: "denied", Stage: "approval", StartedAt: time.Now().UTC(), Plan: []byte("{}"), Result: []byte("{}"), IncidentID: "abc123"}); err != nil {
		t.Fatalf("expected the incident_id column to be usable after migration: %v", err)
	}
}

func TestPendingInvestigationRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	pending, err := s.HasPendingInvestigation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatal("expected no pending investigation on a fresh database")
	}

	if err := s.SetPendingInvestigation(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	pending, err = s.HasPendingInvestigation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Fatal("expected a pending investigation after SetPendingInvestigation")
	}

	// Setting it again while already pending must stay a harmless no-op,
	// not fail with a duplicate-key error.
	if err := s.SetPendingInvestigation(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := s.ClearPendingInvestigation(ctx); err != nil {
		t.Fatal(err)
	}
	pending, err = s.HasPendingInvestigation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatal("expected no pending investigation after ClearPendingInvestigation")
	}

	// Clearing an already-clear marker must also stay a harmless no-op.
	if err := s.ClearPendingInvestigation(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMigratesPendingInvestigationsTableIntoExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate schema version 4 (no pending_investigations table) and check
	// that Open creates it without disturbing existing data.
	if err := s.UpsertRemediation(context.Background(), RemediationRecord{PlanID: "pre-migration", Operation: "x", ResourceKind: "Pod", ResourceNamespace: "demo", ResourceName: "a", Status: "denied", Stage: "approval", StartedAt: time.Now().UTC(), Plan: []byte("{}"), Result: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	// Also drop the column migration 6 adds, so the schema matches
	// user_version=4.
	if _, err := s.db.Exec("DROP TABLE pending_investigations; DROP INDEX idx_remediations_identity; ALTER TABLE remediations DROP COLUMN identity; ALTER TABLE incidents DROP COLUMN snapshot_path; PRAGMA user_version = 4"); err != nil {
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
	if _, err := s2.GetRemediation(context.Background(), "pre-migration"); err != nil {
		t.Fatalf("expected the pre-existing row to survive the migration: %v", err)
	}
	if err := s2.SetPendingInvestigation(context.Background(), time.Now()); err != nil {
		t.Fatalf("expected the pending_investigations table to be usable after migration: %v", err)
	}
}

func TestPriorKnowledgeNilForUnseenFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pk, err := s.PriorKnowledge(context.Background(), "never-seen", time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if pk != nil {
		t.Fatalf("expected nil, nil for an unseen fingerprint (not an error -- this is the common case), got %+v", pk)
	}
}

func TestPriorKnowledgeReportsFreshAndStale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	inc := domain.Incident{ID: "inc-fp", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{inc}, t0, true, ""); err != nil {
		t.Fatal(err)
	}

	pk, err := s.PriorKnowledge(ctx, "inc-fp", t0.Add(time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if pk == nil || pk.Stale || pk.Occurrences != 1 || pk.Lifecycle != StatusOpen || pk.Severity != "warning" {
		t.Fatalf("expected a fresh, open prior-knowledge record, got %+v", pk)
	}

	// Seen again later: occurrences increments, still the same fingerprint.
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{inc}, t0.Add(2*time.Hour), true, ""); err != nil {
		t.Fatal(err)
	}
	pk, err = s.PriorKnowledge(ctx, "inc-fp", t0.Add(3*time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if pk == nil || pk.Occurrences != 2 {
		t.Fatalf("expected occurrences to accumulate across separate sightings, got %+v", pk)
	}

	// Now far enough in the future that maxAge is exceeded: same record,
	// but reported stale.
	pk, err = s.PriorKnowledge(ctx, "inc-fp", t0.Add(48*time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if pk == nil || !pk.Stale {
		t.Fatalf("expected a prior-knowledge record older than maxAge to be reported stale, got %+v", pk)
	}

	// Resolved (no longer seen in a subsequent Upsert run): lifecycle flips.
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{}, t0.Add(4*time.Hour), true, ""); err != nil {
		t.Fatal(err)
	}
	pk, err = s.PriorKnowledge(ctx, "inc-fp", t0.Add(4*time.Hour+time.Minute), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if pk == nil || pk.Lifecycle != StatusResolved {
		t.Fatalf("expected a resolved lifecycle once the incident stops being seen, got %+v", pk)
	}
}

func TestConcurrentIncidentsFindsOverlappingWindowExcludesSelfAndOtherScopes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	target := domain.Incident{ID: "inc-target", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	overlapping := domain.Incident{ID: "inc-overlap", Resource: domain.ResourceRef{Kind: "Node", Name: "node-1"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{target, overlapping}, t0, true, ""); err != nil {
		t.Fatal(err)
	}

	// Different namespace: never returned.
	otherNamespace := domain.Incident{ID: "inc-other-ns", Resource: domain.ResourceRef{Kind: "Pod", Name: "x"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c1", "other-ns", []domain.Incident{otherNamespace}, t0, true, ""); err != nil {
		t.Fatal(err)
	}
	// Different cluster: never returned.
	otherCluster := domain.Incident{ID: "inc-other-cluster", Resource: domain.ResourceRef{Kind: "Pod", Name: "y"}, Severity: "critical"}
	if err := s.Upsert(ctx, "c2", "demo", []domain.Incident{otherCluster}, t0, true, ""); err != nil {
		t.Fatal(err)
	}

	got, err := s.ConcurrentIncidents(ctx, "c1", "demo", "inc-target", [2]time.Time{t0.Add(-time.Hour), t0.Add(time.Hour)}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "inc-overlap" {
		t.Fatalf("expected exactly the one overlapping same-cluster/namespace incident (excluding the target itself), got %+v", got)
	}

	// A window entirely before anything was ever seen: no overlap.
	none, err := s.ConcurrentIncidents(ctx, "c1", "demo", "inc-target", [2]time.Time{t0.Add(-48 * time.Hour), t0.Add(-24 * time.Hour)}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("expected no overlap for a window entirely in the past, got %+v", none)
	}
}

func TestSaveInvestigationAppendsRatherThanOverwritesAndHistoryOrdersMostRecentFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	first := domain.Investigation{Hypotheses: []domain.Hypothesis{{ID: "h1", Explanation: "OOMKilled"}}, StopReason: "exhausted"}
	if err := s.SaveInvestigation(ctx, "inc-1", "c1", "demo", "Deployment", "checkout", t0, first); err != nil {
		t.Fatal(err)
	}
	second := domain.Investigation{Hypotheses: []domain.Hypothesis{{ID: "h2", Explanation: "CrashLoopBackOff"}}, StopReason: "confident"}
	if err := s.SaveInvestigation(ctx, "inc-1", "c1", "demo", "Deployment", "checkout", t0.Add(time.Minute), second); err != nil {
		t.Fatal(err)
	}
	// A different incident's own history must never leak into inc-1's.
	if err := s.SaveInvestigation(ctx, "inc-2", "c1", "demo", "Deployment", "other", t0, domain.Investigation{StopReason: "exhausted"}); err != nil {
		t.Fatal(err)
	}

	history, err := s.InvestigationHistory(ctx, "inc-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("expected both past runs preserved (append-only, never overwritten), got %d: %+v", len(history), history)
	}
	if history[0].StartedAt.Equal(history[1].StartedAt) || !history[0].StartedAt.After(history[1].StartedAt) {
		t.Fatalf("expected most-recent-first ordering, got %+v", history)
	}
	if history[0].Investigation.StopReason != "confident" || history[1].Investigation.StopReason != "exhausted" {
		t.Fatalf("unexpected investigation payloads in history: %+v", history)
	}
	if history[0].Investigation.Hypotheses[0].ID != "h2" {
		t.Fatalf("expected hypotheses to round-trip through JSON, got %+v", history[0].Investigation.Hypotheses)
	}
	if history[0].ResourceKind != "Deployment" || history[0].ResourceName != "checkout" {
		t.Fatalf("unexpected resource identity in history row: %+v", history[0])
	}
}

func TestInvestigationHistoryEmptyForUnknownIncident(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	history, err := s.InvestigationHistory(context.Background(), "never-seen", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 0 {
		t.Fatalf("expected no rows for an incident ID with no saved investigation, got %+v", history)
	}
}

// TestConcurrentOpenMigratesOnce: two processes (here, two Stores with
// their own connections) opening the same new database at once must both
// succeed; the schema is migrated once.
func TestConcurrentOpenMigratesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			s, err := Open(path)
			if err == nil {
				err = s.Close()
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// TestTrimKeepsCurrentStateAndFitsBudget: trimming removes the oldest
// resolved history but never open incidents, and FitBudget brings the
// live size down once it passes the budget.
func TestTrimKeepsCurrentStateAndFitsBudget(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "trim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	pad := strings.Repeat("x", 2000)
	for i := range 400 {
		inc := domain.Incident{ID: fmt.Sprintf("%064d", i), Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: fmt.Sprintf("p%d-%s", i, pad)}, Severity: "warning", Status: "complete"}
		at := start.Add(time.Duration(i) * time.Minute)
		if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, at, false, ""); err != nil {
			t.Fatal(err)
		}
	}
	// Resolve all but the newest 50 with one complete sample naming only them.
	var open []domain.Incident
	for i := 350; i < 400; i++ {
		open = append(open, domain.Incident{ID: fmt.Sprintf("%064d", i), Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: fmt.Sprintf("p%d-%s", i, pad)}, Severity: "warning", Status: "complete"})
	}
	if err := s.Upsert(ctx, "c", "demo", open, start.Add(time.Hour*10), true, ""); err != nil {
		t.Fatal(err)
	}
	before, err := s.liveBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	trimmed, err := s.FitBudget(ctx, before/2)
	if err != nil || trimmed["incidents"] == 0 {
		t.Fatalf("FitBudget %v %v", trimmed, err)
	}
	// The case log is never shortened and is not counted in the budget.
	after, _ := s.liveBytes(ctx)
	caseLog, err := s.caseLogBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after-caseLog > before/2*3/4+64<<10 {
		t.Fatalf("used %d -> %d (case log %d), budget %d", before, after, caseLog, before/2)
	}
	recs, err := s.List(ctx, ListFilter{Lifecycle: StatusOpen, Limit: 1000})
	if err != nil || len(recs) != 50 {
		t.Fatalf("open incidents must all survive, got %d %v", len(recs), err)
	}
}

func TestExportImportReset(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inc := domain.Incident{ID: strings.Repeat("a", 64), Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "p"}, Severity: "warning", Status: "complete"}
	if err := s.Upsert(ctx, "c", "demo", []domain.Incident{inc}, time.Now().UTC(), true, ""); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup.db")
	if err := s.Export(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := s.Export(ctx, backup); err == nil {
		t.Fatal("export must never overwrite")
	}
	if fi, _ := os.Stat(backup); fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v", fi.Mode())
	}
	if n, err := s.Reset(ctx); err != nil || n == 0 {
		t.Fatalf("reset %d %v", n, err)
	}
	if recs, _ := s.List(ctx, ListFilter{Limit: 10}); len(recs) != 0 {
		t.Fatal("reset left rows")
	}
	s.Close()
	restored := filepath.Join(dir, "restored.db")
	if err := Import(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	if err := Import(ctx, backup, restored); err == nil {
		t.Fatal("import must never overwrite")
	}
	r, err := Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if recs, _ := r.List(ctx, ListFilter{Limit: 10}); len(recs) != 1 {
		t.Fatalf("restored %d incidents", len(recs))
	}
	junk := filepath.Join(dir, "junk.db")
	_ = os.WriteFile(junk, []byte("not a database"), 0o600)
	if err := Import(ctx, junk, filepath.Join(dir, "x.db")); err == nil {
		t.Fatal("a non-database must be refused")
	}
}

// TestResetRefusesHostileTableNames: an imported file can carry tables of
// any name; reset never splices such a name into a statement.
func TestResetRefusesHostileTableNames(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE "x""; DROP TABLE incidents; --" (a)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reset(ctx); err == nil || !strings.Contains(err.Error(), "unexpected name") {
		t.Fatalf("reset with a hostile table name: %v", err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'incidents'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("incidents table gone: %d %v", n, err)
	}
	for _, name := range []string{"incidents", "knowledge_edges", "a1"} {
		if !plainIdentifier(name) {
			t.Fatalf("%s refused", name)
		}
	}
	for _, name := range []string{"", "1a", "A", `a"`, "a b", "a;", strings.Repeat("a", 65)} {
		if plainIdentifier(name) {
			t.Fatalf("%q accepted", name)
		}
	}
}
