package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// TestConsoleIncidentHistoryReadsWhatTheDBRecorded pins the console's
// --db history: first and last seen and occurrences by incident ID,
// nothing for an ID never recorded, and no file created for a missing db.
func TestConsoleIncidentHistoryReadsWhatTheDBRecorded(t *testing.T) {
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "incidents.db")
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	inc := domain.Incident{ID: "web-incident", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "web"}, Severity: "warning"}
	first := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := store.Upsert(ctx, "c1", "shop", []domain.Incident{inc}, first.Add(time.Duration(i)*time.Hour), false, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	h, err := incidentHistory(ctx, db, []domain.Incident{inc, {ID: "never-recorded"}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := h["web-incident"]
	if !ok || got.Occurrences != 3 || !got.FirstSeen.Equal(first) || !got.LastSeen.Equal(first.Add(2*time.Hour)) {
		t.Fatalf("history %+v", h)
	}
	if _, ok := h["never-recorded"]; ok || len(h) != 1 {
		t.Fatalf("an unrecorded incident has history: %+v", h)
	}
	missing := filepath.Join(t.TempDir(), "missing.db")
	if _, err := incidentHistory(ctx, missing, []domain.Incident{inc}); err == nil {
		t.Fatal("a missing --db read as empty history")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("reading history created %s", missing)
	}
}
