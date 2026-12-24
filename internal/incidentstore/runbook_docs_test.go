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

func TestFindRunbookDocumentsByEntityMatchesQualifiedAndBareLinks(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	collectionID := strings.Repeat("a", 64)
	qualified := RunbookDocument{
		ID: strings.Repeat("b", 64), Path: "a.md", Title: "Checkout runbook", ContentHash: strings.Repeat("c", 64),
		Content: "Restart Deployment/payments/checkout if it OOMs.", EntityLinks: []string{"Deployment/payments/checkout"},
	}
	bare := RunbookDocument{
		ID: strings.Repeat("d", 64), Path: "b.md", Title: "Generic checkout notes", ContentHash: strings.Repeat("e", 64),
		Content: "See Deployment/checkout for context.", EntityLinks: []string{"Deployment//checkout"},
	}
	unrelated := RunbookDocument{
		ID: strings.Repeat("f", 64), Path: "c.md", Title: "Unrelated", ContentHash: strings.Repeat("1", 64),
		Content: "Nothing to see here.",
	}
	if err := s.ReplaceRunbookDocuments(ctx, collectionID, []RunbookDocument{qualified, bare, unrelated}); err != nil {
		t.Fatal(err)
	}

	got, err := s.FindRunbookDocumentsByEntity(ctx, collectionID, "Deployment", "payments", "checkout", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected both the namespace-qualified and bare links to match, got %d: %+v", len(got), got)
	}
	if got[0].Path != "a.md" {
		t.Fatalf("expected the namespace-qualified match ranked first, got %+v", got)
	}

	gotNoNamespace, err := s.FindRunbookDocumentsByEntity(ctx, collectionID, "Deployment", "", "checkout", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotNoNamespace) != 1 || gotNoNamespace[0].Path != "b.md" {
		t.Fatalf("expected only the bare link to match an empty namespace query, got %+v", gotNoNamespace)
	}
}

func TestFindRunbookDocumentsByEntityRejectsMissingArguments(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.FindRunbookDocumentsByEntity(context.Background(), strings.Repeat("a", 64), "", "", "checkout", 1); err == nil {
		t.Fatal("expected a missing Kind to be rejected")
	}
}

func TestReplaceRunbookDocumentsRejectsInvalidEntityLinks(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	doc := RunbookDocument{
		ID: strings.Repeat("b", 64), Path: "a.md", Title: "Bad", ContentHash: strings.Repeat("c", 64),
		Content: "x", EntityLinks: []string{"has\nnewline"},
	}
	if err := s.ReplaceRunbookDocuments(context.Background(), strings.Repeat("a", 64), []RunbookDocument{doc}); err == nil {
		t.Fatal("expected an entity link token containing a newline to be rejected")
	}
}

// LIKE wildcards in a resource name or namespace match only themselves.
func TestFindRunbookDocumentsByEntityTreatsWildcardsLiterally(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	collectionID := strings.Repeat("a", 64)
	doc := RunbookDocument{
		ID: strings.Repeat("b", 64), Path: "a.md", Title: "Checkout runbook", ContentHash: strings.Repeat("c", 64),
		Content: "Restart Deployment/payments/checkout if it OOMs.", EntityLinks: []string{"Deployment/payments/checkout"},
	}
	if err := s.ReplaceRunbookDocuments(ctx, collectionID, []RunbookDocument{doc}); err != nil {
		t.Fatal(err)
	}
	for _, q := range [][2]string{{"payments", "%"}, {"payments", "check_ut"}, {"%", "checkout"}, {"pay%", "%"}, {"payments", `checkout\`}} {
		got, err := s.FindRunbookDocumentsByEntity(ctx, collectionID, "Deployment", q[0], q[1], 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("namespace %q name %q: expected no match, got %+v", q[0], q[1], got)
		}
	}
	got, err := s.FindRunbookDocumentsByEntity(ctx, collectionID, "deployment", "payments", "checkout", 20)
	if err != nil || len(got) != 1 {
		t.Fatalf("expected the exact link to match regardless of kind case, got %+v (%v)", got, err)
	}
}
