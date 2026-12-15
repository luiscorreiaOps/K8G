package incidentstore

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunbookDocumentsReplaceAtomicallyAndSearchBoundedResults(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	collectionID := strings.Repeat("a", 64)
	first := RunbookDocument{ID: strings.Repeat("b", 64), Path: "a.md", Title: "Restart worker", ContentHash: strings.Repeat("c", 64), Content: "Restart worker after the queue is drained."}
	second := RunbookDocument{ID: strings.Repeat("d", 64), Path: "b.md", Title: "Worker recovery", ContentHash: strings.Repeat("e", 64), Content: "Recovery steps for a worker outage."}
	if err := s.ReplaceRunbookDocuments(ctx, collectionID, []RunbookDocument{first, second}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRunbookDocuments(ctx, collectionID, []RunbookDocument{first, first}); err == nil {
		t.Fatal("expected duplicate document IDs to be rejected")
	}

	got, err := s.SearchRunbookDocuments(ctx, collectionID, "worker recovery", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "b.md" || got[0].Score <= 0 || len(got[0].Snippet) > 400 {
		t.Fatalf("unexpected bounded search result: %+v", got)
	}
	all, err := s.SearchRunbookDocuments(ctx, collectionID, "worker", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("failed replacement must preserve both original documents, got %d", len(all))
	}
}

func TestSearchRunbookDocumentsRejectsExcessiveQuery(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	query := strings.Repeat("term ", 33)
	if _, err := s.SearchRunbookDocuments(context.Background(), strings.Repeat("a", 64), query, 1); err == nil {
		t.Fatal("expected more than 32 query terms to be rejected")
	}
}
