package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// exportFixture records one incident with a plain snapshot and returns the
// database path and incident ID.
func exportFixture(t *testing.T, dir string) (string, string) {
	t.Helper()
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
	defer db.Close()
	inc := domain.Incident{ID: "inc-export-sec", Resource: domain.ResourceRef{Kind: "Deployment", Name: "checkout"}, Severity: "warning"}
	if err := db.Upsert(context.Background(), b.Cluster, b.Namespace, []domain.Incident{inc}, time.Now().UTC(), true, snapshotPath); err != nil {
		t.Fatal(err)
	}
	return dbPath, inc.ID
}

// A link planted at the --out path (for example in a shared directory) must
// not redirect the write onto another file, and an existing file must not
// be truncated and keep a mode others can read.
func TestIncidentsExportNeverReplacesExistingPath(t *testing.T) {
	dir := t.TempDir()
	dbPath, id := exportFixture(t, dir)

	victim := filepath.Join(dir, "victim")
	const original = "original content\n"
	if err := os.WriteFile(victim, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "planted.json")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("cannot create a symlink: %v", err)
	}

	for _, target := range []string{link, victim} {
		cmd := incidentsExportCommand(&bytes.Buffer{})
		cmd.SetArgs([]string{"--db", dbPath, "--id", id, "--out", target})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("export to existing path %s succeeded", target)
		}
		got, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != original {
			t.Fatalf("export through %s changed the existing file", target)
		}
	}
}

func TestIncidentsExportCreatesPrivateFile(t *testing.T) {
	dir := t.TempDir()
	dbPath, id := exportFixture(t, dir)
	outPath := filepath.Join(dir, "out.json")
	cmd := incidentsExportCommand(&bytes.Buffer{})
	cmd.SetArgs([]string{"--db", dbPath, "--id", id, "--out", outPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("export failed: %v", err)
	}
	st, err := os.Lstat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		t.Fatalf("export file mode %v, want a regular 0600 file", st.Mode())
	}
	if _, err := evidence.Load(outPath); err != nil {
		t.Fatalf("exported bundle does not load: %v", err)
	}
}
