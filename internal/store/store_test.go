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
