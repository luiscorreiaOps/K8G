package incidentstore

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// TestOpenReadOnlyNeverWrites pins OpenReadOnly: it reads what Open wrote,
// refuses every write, leaves the file's bytes and mode as they were, and
// never creates a missing file or one with a name that needs escaping.
func TestOpenReadOnlyNeverWrites(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "inc #1?.db")
	w, err := Open(filepath.Join(dir, "plain.db"))
	if err != nil {
		t.Fatal(err)
	}
	inc := domain.Incident{ID: "i1", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "web"}}
	if err := w.Upsert(ctx, "c", "shop", []domain.Incident{inc}, time.Now().UTC(), false, ""); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Checkpointed, so the bytes compared below hold the row.
	raw, err := os.ReadFile(filepath.Join(dir, "plain.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Get(ctx, "i1"); err != nil || got.ResourceName != "web" {
		t.Fatalf("read %+v, %v", got, err)
	}
	if err := r.Upsert(ctx, "c", "shop", []domain.Incident{{ID: "i2", Resource: inc.Resource}}, time.Now().UTC(), false, ""); err == nil {
		t.Fatal("a read-only store accepted a write")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(raw) {
		t.Fatal("OpenReadOnly changed the file")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed to %o", st.Mode().Perm())
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := OpenReadOnly(missing); err == nil {
		t.Fatal("opened a missing file")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("OpenReadOnly created a file")
	}
}
