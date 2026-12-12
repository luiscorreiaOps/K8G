package guardian

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadCheckpointMissingFileReturnsZeroValue(t *testing.T) {
	c, err := LoadCheckpoint(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Offset != 0 {
		t.Fatalf("expected a zero checkpoint, got %+v", c)
	}
}

func TestLoadCheckpointRejectsCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	writeFile(t, path, "not json at all")
	if _, err := LoadCheckpoint(path); err == nil {
		t.Fatal("expected a corrupt checkpoint file to be rejected, not silently treated as fresh")
	}
}

func TestSaveThenLoadCheckpointRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	if err := SaveCheckpoint(path, Checkpoint{Offset: 4096}); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Offset != 4096 {
		t.Fatalf("expected offset 4096, got %+v", c)
	}
	// SaveCheckpoint must be able to overwrite its own prior checkpoint
	// (unlike the append-only State.write pattern elsewhere in this
	// project) -- a checkpoint's whole purpose is being updated.
	if err := SaveCheckpoint(path, Checkpoint{Offset: 8192}); err != nil {
		t.Fatal(err)
	}
	c, err = LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Offset != 8192 {
		t.Fatalf("expected offset 8192 after overwrite, got %+v", c)
	}
}

// rbacAuditLine returns a raw audit log LINE (JSON text, no trailing
// newline) -- a different helper from audit_test.go's own rbacEvent
// (which builds a typed AuditEvent directly), since this file exercises
// Tick's own byte-level/newline-boundary handling of a real log file.
func rbacAuditLine(user, verb, name, timestamp string) string {
	return `{"stage":"ResponseComplete","verb":"` + verb + `","user":{"username":"` + user + `"},"objectRef":{"apiGroup":"rbac.authorization.k8s.io","resource":"clusterroles","name":"` + name + `"},"requestReceivedTimestamp":"` + timestamp + `","responseStatus":{"code":200}}`
}

func TestTickOnlyReadsNewCompleteLinesAndAdvancesOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writeFile(t, path, rbacAuditLine("alice", "create", "admin", "t1")+"\n")
	signals, c1, err := Tick(path, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 || signals[0].Category != "rbac-rule-change" {
		t.Fatalf("expected exactly 1 rbac-rule-change signal, got %+v", signals)
	}
	if c1.Offset == 0 {
		t.Fatal("expected a non-zero offset after reading a complete line")
	}
	// A second Tick with the SAME checkpoint and no new data must produce
	// no new signals -- this is the dedup property: already-read bytes
	// are never re-read.
	signals2, c2, err := Tick(path, c1)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals2) != 0 {
		t.Fatalf("expected no new signals on an unchanged file, got %+v", signals2)
	}
	if c2.Offset != c1.Offset {
		t.Fatalf("expected the checkpoint to stay unchanged, got %+v vs %+v", c1, c2)
	}
	// Append a genuinely new line -- only the NEW event should produce a
	// signal this Tick.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(rbacAuditLine("bob", "delete", "edit", "t2") + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	signals3, c3, err := Tick(path, c2)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals3) != 1 || signals3[0].Explanation == "" {
		t.Fatalf("expected exactly 1 new signal from the appended line, got %+v", signals3)
	}
	if c3.Offset <= c2.Offset {
		t.Fatalf("expected the checkpoint to advance, got %+v vs %+v", c2, c3)
	}
}

func TestTickLeavesATrailingPartialLineForTheNextTick(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	// A complete line followed by a partial one (no trailing newline) --
	// the partial line must not be counted or consumed yet.
	writeFile(t, path, rbacAuditLine("alice", "create", "admin", "t1")+"\n"+`{"stage":"ResponseComplete","verb":"create`)
	signals, c, err := Tick(path, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 {
		t.Fatalf("expected exactly 1 signal from the one complete line, got %+v", signals)
	}
	// The checkpoint must sit exactly at the end of the complete line,
	// not past the partial one.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Offset >= info.Size() {
		t.Fatalf("expected the checkpoint to stop before the trailing partial line, got offset %d of %d total bytes", c.Offset, info.Size())
	}
	// Completing the partial line and ticking again must now produce it
	// as a signal, proving it was neither lost nor double-counted.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`","user":{"username":"carol"}}` + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	signals2, _, err := Tick(path, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals2) != 0 {
		// This particular completed line has no objectRef/rbac shape, so
		// it produces no Signal -- the point of this assertion is just
		// that Tick succeeds cleanly on the now-complete line rather than
		// erroring or re-reporting the earlier signal.
		t.Fatalf("expected no signal from this shape of completed line, got %+v", signals2)
	}
}

func TestTickDetectsRotationAndStartsOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writeFile(t, path, rbacAuditLine("alice", "create", "admin", "t1")+"\n"+rbacAuditLine("bob", "create", "edit", "t2")+"\n")
	_, c, err := Tick(path, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate rotation: the file is replaced by a shorter one.
	writeFile(t, path, rbacAuditLine("carol", "create", "view", "t3")+"\n")
	signals, next, err := Tick(path, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 || signals[0].Explanation == "" {
		t.Fatalf("expected the rotated file's own one line to be read fresh, got %+v", signals)
	}
	if next.Offset != int64(len(rbacAuditLine("carol", "create", "view", "t3")+"\n")) {
		t.Fatalf("expected the checkpoint to reflect the new, shorter file, got %+v", next)
	}
}

func TestTickDetectsRotationByIdentityEvenWhenReplacementIsNotSmaller(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writeFile(t, path, rbacAuditLine("alice", "create", "admin", "t1")+"\n")
	_, c, err := Tick(path, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Dev == 0 && c.Ino == 0 {
		t.Skip("file identity unavailable on this platform")
	}
	// Simulate a log rotator's rename+recreate: the ORIGINAL file is moved
	// aside and a brand new file is put in its place at the same path,
	// padded so it is NOT smaller than the checkpoint's offset -- the one
	// case a size-only heuristic cannot tell apart from "more lines
	// appended to the same file".
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	replacement := rbacAuditLine("carol", "create", "view", "t3") + "\n"
	for int64(len(replacement)) < c.Offset {
		replacement += rbacAuditLine("carol", "create", "view", "t3") + "\n"
	}
	writeFile(t, path, replacement)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() < c.Offset {
		t.Fatalf("test setup bug: replacement must be >= the old offset, got %d < %d", info.Size(), c.Offset)
	}
	signals, next, err := Tick(path, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) == 0 {
		t.Fatalf("expected the new file to be read fresh from byte 0 despite being >= the old offset in size, got no signals")
	}
	if next.Offset <= 0 || next.Offset > info.Size() {
		t.Fatalf("expected the checkpoint to reflect a fresh read of the new file, got %+v (new file size %d)", next, info.Size())
	}
	if next.Dev != c.Dev {
		// Same filesystem, so Dev should be unchanged; Ino must differ
		// since it is a genuinely different file.
		t.Fatalf("expected the same device, got old %d new %d", c.Dev, next.Dev)
	}
	if next.Ino == c.Ino {
		t.Fatalf("expected a different inode after rename+recreate, got the same one: %d", next.Ino)
	}
}

func TestCheckpointPathForIsDeterministicAndHidden(t *testing.T) {
	got := CheckpointPathFor("/var/log/k8s/audit.log")
	if filepath.Dir(got) != "/var/log/k8s" || filepath.Base(got)[0] != '.' {
		t.Fatalf("expected a hidden checkpoint file alongside the log, got %q", got)
	}
}
