package incidentstore

import (
	"context"
	"path/filepath"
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

	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t0); err != nil {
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
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA}, t1); err != nil {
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
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t2); err != nil {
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
	if err := s.Upsert(ctx, "c2", "other", []domain.Incident{}, t2); err != nil {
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
	if err := s.Upsert(ctx, "c1", "demo", batch, time.Now().UTC()); err != nil {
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
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incA, incB}, t0); err != nil {
		t.Fatal(err)
	}
	// Resolve both, but at different times.
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{incB}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err) // resolves incA at t0+1h
	}
	if err := s.Upsert(ctx, "c1", "demo", []domain.Incident{}, t0.Add(48*time.Hour)); err != nil {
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
