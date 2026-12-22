package store

import (
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateReplayAndNoOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, err := New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Save(b)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Save(b)
	if err != nil || first == second {
		t.Fatal(second, err)
	}
	loaded, err := evidence.Load(first)
	if err != nil || len(loaded.Evidence) != len(b.Evidence) {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0700, first: 0600, second: 0600} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != want {
			t.Fatal(path, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal(entries, err)
	}
	if _, err := New(dir, 1<<20); err == nil {
		t.Fatal("existing directory reused")
	}
}
func TestInvalidBudgetAndSymlink(t *testing.T) {
	parent := t.TempDir()
	for _, budget := range []int64{0, (1 << 30) + 1} {
		if _, err := New(filepath.Join(parent, "invalid"), budget); err == nil {
			t.Fatal("invalid budget")
		}
	}
	if _, err := os.Stat(filepath.Join(parent, "invalid")); !os.IsNotExist(err) {
		t.Fatal("created directory despite invalid budget")
	}
	target := t.TempDir()
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := New(link, 1<<20); err == nil {
		t.Fatal("symlink accepted")
	}
	entries, _ := os.ReadDir(target)
	if len(entries) != 0 {
		t.Fatal("wrote outside requested directory")
	}
}
func TestBudgetAndInvalidEvidenceLeaveNoPartialFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, err := New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	s.remaining = 1
	if _, err := s.Save(b); err == nil {
		t.Fatal("exceeded budget")
	}
	s.remaining = 1 << 20
	b.SchemaVersion = "tampered"
	if _, err := s.Save(b); err == nil {
		t.Fatal("invalid bundle saved")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}
func TestOpenedRootSurvivesPathReplacement(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "run")
	moved := filepath.Join(parent, "moved")
	s, err := New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	b, _ := evidence.Load("../../testdata/replay.json")
	if _, err := s.Save(b); err == nil {
		t.Fatal("replacement path accepted")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatal("root escape")
	}
	entries, _ = os.ReadDir(moved)
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}

func snapshotFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestKeepNewestRetainsOnlyTheNewestBundles(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "run")
		var s *Store
		var err error
		if encrypted {
			keyPath := filepath.Join(t.TempDir(), "vault.key")
			if err := NewVaultKey(keyPath); err != nil {
				t.Fatal(err)
			}
			s, err = NewEncrypted(dir, 1<<20, keyPath)
		} else {
			s, err = New(dir, 1<<20)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := s.KeepNewest(2); err != nil {
			t.Fatal(err)
		}
		b := testBundle(t)
		var paths []string
		for i := 0; i < 5; i++ {
			p, err := s.Save(b)
			if err != nil {
				t.Fatalf("save %d: %v", i, err)
			}
			paths = append(paths, filepath.Base(p))
		}
		got := snapshotFiles(t, dir)
		if len(got) != 2 {
			t.Fatalf("encrypted=%v: want the 2 newest bundles, got %v", encrypted, got)
		}
		for _, newest := range paths[3:] {
			if _, err := os.Stat(filepath.Join(dir, newest)); err != nil {
				t.Fatalf("encrypted=%v: newest bundle %s missing", encrypted, newest)
			}
		}
		s.Close()
	}
}

func TestKeepNewestEvictsToStayWithinTheByteBudget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, err := New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := testBundle(t)
	first, err := s.Save(b)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	// Room for exactly one more bundle; without retention the third save fails.
	s.remaining = info.Size()
	if _, err := s.Save(b); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(b); err == nil {
		t.Fatal("without KeepNewest the budget must still stop the run")
	}
	if err := s.KeepNewest(10); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := s.Save(b); err != nil {
			t.Fatalf("with KeepNewest the oldest bundle should make room: %v", err)
		}
	}
	if got := snapshotFiles(t, dir); len(got) != 2 {
		t.Fatalf("the budget fits two bundles, got %v", got)
	}
	if s.remaining < 0 {
		t.Fatalf("budget went negative: %d", s.remaining)
	}
}

func TestKeepNewestRejectsInvalidCounts(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "run"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, n := range []int{-1, MaxKeep + 1} {
		if err := s.KeepNewest(n); err == nil {
			t.Fatalf("KeepNewest(%d) should fail", n)
		}
	}
}
