package incidentstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Two processes (for example `k8g watch --db` and a CLI command) open the
// same file; each Store stands in for one of them. Without a busy timeout
// SQLite answers SQLITE_BUSY to whichever writer finds the file locked.
func TestTwoStoresOnOneFileWriteConcurrentlyWithoutBusyErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	stores := make([]*Store, 2)
	for i := range stores {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores[i] = s
	}
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	const rounds = 40
	var wg sync.WaitGroup
	errs := make(chan error, 2*rounds)
	for w, s := range stores {
		wg.Add(1)
		go func(w int, s *Store) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				inc := domain.Incident{ID: fmt.Sprintf("inc-%d-%d", w, i), Resource: domain.ResourceRef{Kind: "Pod", Name: "p"}, Severity: "warning"}
				if err := s.Upsert(ctx, fmt.Sprintf("c%d", w), "demo", []domain.Incident{inc}, t0.Add(time.Duration(i)*time.Second), false, ""); err != nil {
					errs <- err
					return
				}
				if _, err := s.List(ctx, ListFilter{Cluster: fmt.Sprintf("c%d", 1-w)}); err != nil {
					errs <- err
					return
				}
			}
		}(w, s)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent writer failed: %v", err)
	}
	for w := range stores {
		recs, err := stores[1-w].List(ctx, ListFilter{Cluster: fmt.Sprintf("c%d", w), Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		if len(recs) != rounds {
			t.Fatalf("expected %d records written through store %d, got %d", rounds, w, len(recs))
		}
	}
}

func TestOpenUsesWALAndABusyTimeoutAndRejectsQueryInPath(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mode string
	var timeout int
	if err := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("expected journal_mode wal, got %q (%v)", mode, err)
	}
	if err := s.db.QueryRow("PRAGMA busy_timeout").Scan(&timeout); err != nil || timeout != 5000 {
		t.Fatalf("expected busy_timeout 5000, got %d (%v)", timeout, err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "x.db?_pragma=journal_mode(OFF)")); err == nil {
		t.Fatal("expected a path containing '?' to be rejected")
	}
}

// A "file:" path would reach SQLite as a URI naming another file than the
// one Open checked and made private, so it is refused before any file is
// created.
func TestOpenRejectsAFileURIPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if _, err := Open("file:x.db"); err == nil {
		t.Fatal("expected a path starting with 'file:' to be rejected")
	}
	for _, name := range []string{"x.db", "file:x.db"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no %s to be created, got %v", name, err)
		}
	}
	s, err := Open("./file:x.db")
	if err != nil {
		t.Fatalf("expected ./file:x.db to open as a plain file name: %v", err)
	}
	_ = s.Close()
}

// A negative user_version (a damaged or hand-edited file) is refused with an
// error instead of indexing the migrations with it.
func TestOpenRefusesANegativeSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`PRAGMA user_version = -5`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "schema version -5 is invalid") {
		t.Fatalf("expected the negative schema version to be refused, got %v", err)
	}
}
