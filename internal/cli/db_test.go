package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// TestDBResetNeedsConfirmation: without a terminal to answer from and
// without --yes, db reset deletes nothing and says how to back up first;
// with --yes it empties the database.
func TestDBResetNeedsConfirmation(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k.db")
	s, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.EnqueueNotification(ctx, "test-destination", "fp-1", "opened", []byte(`{}`), time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	pending := func() int {
		t.Helper()
		s, err := incidentstore.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		recs, err := s.ListOutbox(ctx, incidentstore.OutboxFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return len(recs)
	}

	// go test's stdin is not a terminal.
	code, out, errOut := run(t, "db", "reset", "--db", db)
	if code != 2 || !strings.Contains(errOut, "needs confirmation") || !strings.Contains(errOut, "k8g db export --db "+db) {
		t.Fatalf("reset without a terminal or --yes: code %d out %q err %q", code, out, errOut)
	}
	if pending() != 1 {
		t.Fatal("reset without confirmation deleted data")
	}

	code, out, errOut = run(t, "db", "reset", "--db", db, "--yes")
	if code != 0 || !strings.Contains(out, "Deleted ") {
		t.Fatalf("reset --yes: code %d out %q err %q", code, out, errOut)
	}
	if n := pending(); n != 0 {
		t.Fatalf("reset --yes left %d outbox rows", n)
	}
}
