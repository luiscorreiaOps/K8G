package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/store"
)

func testBundle(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIncidentsExportRoundTripsPlainSnapshot(t *testing.T) {
	dir := t.TempDir()
	b := testBundle(t)

	snapshotPath := filepath.Join(dir, "snapshot.json")
	if err := evidence.Save(snapshotPath, b); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dir, "incidents.db")
	db, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	inc := domain.Incident{ID: "inc-export", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	if err := db.Upsert(context.Background(), b.Cluster, b.Namespace, []domain.Incident{inc}, time.Now().UTC(), true, snapshotPath); err != nil {
		t.Fatal(err)
	}
	db.Close()

	outPath := filepath.Join(dir, "out.json")
	cmd := incidentsExportCommand(&bytes.Buffer{})
	cmd.SetArgs([]string{"--db", dbPath, "--id", "inc-export", "--out", outPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("export command failed: %v", err)
	}

	got, err := evidence.Load(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cluster != b.Cluster || got.Namespace != b.Namespace || len(got.Evidence) != len(b.Evidence) {
		t.Fatalf("expected the exported bundle to round-trip the original, got %+v", got)
	}
}

func TestIncidentsExportRoundTripsEncryptedSnapshot(t *testing.T) {
	dir := t.TempDir()
	b := testBundle(t)

	keyFile := filepath.Join(dir, "vault.key")
	if err := store.NewVaultKey(keyFile); err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(dir, "vault")
	vs, err := store.NewEncrypted(vaultDir, 1<<20, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	snapshotPath, err := vs.Save(b)
	if err != nil {
		t.Fatal(err)
	}
	vs.Close()

	dbPath := filepath.Join(dir, "incidents.db")
	db, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	inc := domain.Incident{ID: "inc-export-enc", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	if err := db.Upsert(context.Background(), b.Cluster, b.Namespace, []domain.Incident{inc}, time.Now().UTC(), true, snapshotPath); err != nil {
		t.Fatal(err)
	}
	db.Close()

	var out bytes.Buffer
	cmd := incidentsExportCommand(&out)
	cmd.SetArgs([]string{"--db", dbPath, "--id", "inc-export-enc", "--vault-key-file", keyFile})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("export command failed: %v", err)
	}

	var got domain.Bundle
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Cluster != b.Cluster || got.Namespace != b.Namespace || len(got.Evidence) != len(b.Evidence) {
		t.Fatalf("expected the exported bundle to round-trip the original, got %+v", got)
	}

	// Without the key, the same encrypted snapshot must not be readable.
	cmd2 := incidentsExportCommand(&bytes.Buffer{})
	cmd2.SetArgs([]string{"--db", dbPath, "--id", "inc-export-enc", "--out", filepath.Join(dir, "unused.json")})
	if err := cmd2.Execute(); err == nil {
		t.Fatal("expected export without --vault-key-file to fail against an encrypted snapshot")
	}
}

func TestIncidentsExportRejectsMissingSnapshot(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "incidents.db")
	db, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	inc := domain.Incident{ID: "inc-no-snapshot", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	if err := db.Upsert(context.Background(), "c1", "demo", []domain.Incident{inc}, time.Now().UTC(), true, ""); err != nil {
		t.Fatal(err)
	}
	db.Close()

	cmd := incidentsExportCommand(&bytes.Buffer{})
	cmd.SetArgs([]string{"--db", dbPath, "--id", "inc-no-snapshot"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected export to fail when no snapshot was ever recorded for this incident")
	}
}

// 'remediations list' prints the newest first; 'incidents list' the most
// recently seen first, open and critical first among equal times.
func TestIncidentAndRemediationRowsOrder(t *testing.T) {
	now := time.Now()
	rem := []incidentstore.RemediationRecord{{PlanID: "old", StartedAt: now.Add(-time.Hour)}, {PlanID: "b", StartedAt: now}, {PlanID: "a", StartedAt: now}}
	wantOrder(t, "remediations", rowKeys(remediationRows(rem), func(r incidentstore.RemediationRecord) string { return r.PlanID }), []string{"a", "b", "old"})
	inc := []incidentstore.Record{
		{ID: "old", Lifecycle: incidentstore.StatusOpen, Severity: "critical", LastSeen: now.Add(-time.Hour)},
		{ID: "resolved", Lifecycle: incidentstore.StatusResolved, Severity: "critical", LastSeen: now},
		{ID: "warn", Lifecycle: incidentstore.StatusOpen, Severity: "warning", LastSeen: now},
		{ID: "crit-b", Lifecycle: incidentstore.StatusOpen, Severity: "critical", LastSeen: now},
		{ID: "crit-a", Lifecycle: incidentstore.StatusOpen, Severity: "critical", LastSeen: now},
	}
	wantOrder(t, "incidents", rowKeys(incidentRows(inc), func(r incidentstore.Record) string { return r.ID }), []string{"crit-a", "crit-b", "warn", "resolved", "old"})
}
