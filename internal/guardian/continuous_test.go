package guardian

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	// SaveCheckpoint must overwrite the previous checkpoint.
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

// rbacAuditLine returns one raw audit log line without a trailing
// newline, for tests of Tick's byte-level handling.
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
	// Already-read bytes are never re-read.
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
	// Only the appended event produces a signal.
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
	// A complete line followed by a partial one without a newline; the
	// partial line must not be consumed yet.
	writeFile(t, path, rbacAuditLine("alice", "create", "admin", "t1")+"\n"+`{"stage":"ResponseComplete","verb":"create`)
	signals, c, err := Tick(path, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 {
		t.Fatalf("expected exactly 1 signal from the one complete line, got %+v", signals)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Offset >= info.Size() {
		t.Fatalf("expected the checkpoint to stop before the trailing partial line, got offset %d of %d total bytes", c.Offset, info.Size())
	}
	// Completing the partial line makes it readable, neither lost nor
	// double-counted.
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
		// The completed line matches no category; Tick must succeed without
		// re-reporting the earlier signal.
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
	// Rename and recreate, padding the new file so it is not smaller than
	// the offset: only the inode check can detect this rotation.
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
		t.Fatalf("expected the same device, got old %d new %d", c.Dev, next.Dev)
	}
	if next.Ino == c.Ino {
		t.Fatalf("expected a different inode after rename+recreate, got the same one: %d", next.Ino)
	}
}

func TestLegacyCheckpointPathForIsHiddenBesideTheLog(t *testing.T) {
	got := LegacyCheckpointPathFor("/var/log/k8s/audit.log")
	if filepath.Dir(got) != "/var/log/k8s" || filepath.Base(got)[0] != '.' {
		t.Fatalf("expected the legacy hidden checkpoint file alongside the log, got %q", got)
	}
}

func TestDefaultCheckpointPathIsPrivateAndOutsideTheLogDirectory(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	t.Setenv("K8G_STATE_DIR", state)
	logDir := t.TempDir()
	a, err := DefaultCheckpointPath(filepath.Join(logDir, "falco.log"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := DefaultCheckpointPath(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := DefaultCheckpointPath(filepath.Join(logDir, "falco.log"))
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a != again {
		t.Fatalf("expected one deterministic checkpoint per log, got %q %q %q", a, b, again)
	}
	if filepath.Dir(a) != filepath.Join(state, "guardian-checkpoints") {
		t.Fatalf("expected the checkpoint under K8G_STATE_DIR, got %q", a)
	}
	info, err := os.Stat(filepath.Dir(a))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("expected a 0700 checkpoint directory, got %v", info.Mode().Perm())
	}
}

func TestDefaultCheckpointPathRefusesALooseExistingDirectory(t *testing.T) {
	state := t.TempDir()
	t.Setenv("K8G_STATE_DIR", state)
	dir := filepath.Join(state, "guardian-checkpoints")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultCheckpointPath(filepath.Join(t.TempDir(), "audit.log")); !errors.Is(err, ErrUnsafeCheckpointDir) {
		t.Fatalf("expected ErrUnsafeCheckpointDir, got %v", err)
	}
}

// TestSaveCheckpointDoesNotWriteThroughAPlantedSymlink reproduces the
// attack where someone who can write to the checkpoint's directory plants
// the predictable "<checkpoint>.tmp" (or the checkpoint itself) as a
// symlink to a victim file: the old SaveCheckpoint truncated and
// overwrote the victim.
func TestSaveCheckpointDoesNotWriteThroughAPlantedSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim.txt")
	writeFile(t, victim, "precious\n")
	path := filepath.Join(dir, ".falco.log.k8g-checkpoint")
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := SaveCheckpoint(path, Checkpoint{Offset: 42}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "precious\n" {
		t.Fatalf("victim file was modified through the planted .tmp symlink: %q", raw)
	}
	// A symlink at the checkpoint path itself is replaced, not followed.
	_ = os.Remove(path)
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	if err := SaveCheckpoint(path, Checkpoint{Offset: 43}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "precious\n" {
		t.Fatalf("victim file was modified through a symlinked checkpoint: %q", raw)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected the symlink to be replaced by a regular checkpoint, got %v %v", info, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") && e.Name() != ".falco.log.k8g-checkpoint.tmp" {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestLoadCheckpointRefusesASymlinkedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	writeFile(t, real, `{"offset":10}`)
	path := filepath.Join(dir, "checkpoint")
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCheckpoint(path)
	if !errors.Is(err, ErrUntrustedCheckpoint) || c != (Checkpoint{}) {
		t.Fatalf("expected ErrUntrustedCheckpoint and a zero checkpoint, got %+v %v", c, err)
	}
}

func TestLoadCheckpointRefusesAGroupWritableCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint")
	writeFile(t, path, `{"offset":10}`)
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrUntrustedCheckpoint) {
		t.Fatalf("expected ErrUntrustedCheckpoint, got %v", err)
	}
}

func TestLoadCheckpointRefusesAFIFOWithoutBlocking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs")
	}
	path := filepath.Join(t.TempDir(), "checkpoint")
	if err := mkfifo(path); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrUntrustedCheckpoint) {
		t.Fatalf("expected ErrUntrustedCheckpoint, got %v", err)
	}
}

func TestLoadCheckpointRefusesADirectoryOthersCanWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "checkpoint")
	writeFile(t, path, `{"offset":10}`)
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrUnsafeCheckpointDir) {
		t.Fatalf("expected ErrUnsafeCheckpointDir for a group-writable directory, got %v", err)
	}
	// The sticky bit keeps others from renaming or removing this user's
	// files, so a sticky shared directory is accepted.
	if err := os.Chmod(dir, 0o775|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadCheckpoint(path); err != nil || c.Offset != 10 {
		t.Fatalf("expected a sticky directory to be accepted, got %+v %v", c, err)
	}
}

// TestPlantedCheckpointNoLongerHidesAnAlert reproduces the attack where a
// checkpoint planted with offset = current size and the log's own
// (device, inode) made the next tick skip a real alert. Such a file is
// not owned by this user, or sits where others can write; here it is
// group-writable, which LoadCheckpoint refuses, so the tick starts from
// the beginning and still reports the alert.
func TestPlantedCheckpointNoLongerHidesAnAlert(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	writeFile(t, logPath, rbacAuditLine("mallory", "create", "give-me-admin", "t1")+"\n")
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, _ := fileIdentity(info)
	planted, err := json.Marshal(Checkpoint{Offset: info.Size(), Dev: dev, Ino: ino})
	if err != nil {
		t.Fatal(err)
	}
	ckpt := filepath.Join(dir, "checkpoint")
	writeFile(t, ckpt, string(planted))
	if err := os.Chmod(ckpt, 0o666); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCheckpoint(ckpt)
	if !errors.Is(err, ErrUntrustedCheckpoint) {
		t.Fatalf("expected the planted checkpoint to be refused, got %+v %v", c, err)
	}
	signals, _, err := Tick(logPath, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(signals) != 1 {
		t.Fatalf("expected the real alert to be reported despite the planted checkpoint, got %d signals", len(signals))
	}
}

func TestLoadCheckpointRefusesAFileOwnedByAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown a file to another user")
	}
	path := filepath.Join(t.TempDir(), "checkpoint")
	writeFile(t, path, `{"offset":10}`)
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Skip("chown unavailable:", err)
	}
	if _, err := LoadCheckpoint(path); !errors.Is(err, ErrUntrustedCheckpoint) {
		t.Fatalf("expected ErrUntrustedCheckpoint, got %v", err)
	}
}

// TestUnknownOwnerSkipsPermissionBitChecks covers non-unix platforms,
// where fileOwner reports !ok and permission bits are meaningless
// (Windows reports 0666 files and 0777 directories): a watch with an
// explicit or default checkpoint must still start there.
func TestUnknownOwnerSkipsPermissionBitChecks(t *testing.T) {
	unknown := func(fs.FileInfo) (uint32, bool) { return 0, false }
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "checkpoint")
	writeFile(t, path, `{"offset":1}`)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	dinfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	finfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCheckpointDirWith(dir, dinfo, unknown); err != nil {
		t.Fatalf("expected the directory to be accepted when the owner is unknown, got %v", err)
	}
	if err := checkTrustedCheckpointWith(finfo, unknown); err != nil {
		t.Fatalf("expected the file to be accepted when the owner is unknown, got %v", err)
	}
	// The real helper still enforces the bits where ownership is known.
	if _, ok := fileOwner(finfo); ok {
		if err := checkTrustedCheckpointWith(finfo, fileOwner); !errors.Is(err, ErrUntrustedCheckpoint) {
			t.Fatalf("expected the unix check to refuse a 0666 file, got %v", err)
		}
	}
	// Symlinks are refused regardless of platform.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err == nil {
		linfo, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkTrustedCheckpointWith(linfo, unknown); !errors.Is(err, ErrUntrustedCheckpoint) {
			t.Fatalf("expected a symlink to be refused even with unknown owner, got %v", err)
		}
	}
}

func TestFileOwnerIsKnownOnUnix(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, ok := fileOwner(info)
	if want := runtime.GOOS != "windows" && runtime.GOOS != "plan9"; ok != want {
		t.Fatalf("fileOwner ok=%v on %s, want %v", ok, runtime.GOOS, want)
	}
}

func TestDefaultCheckpointPathReportsAnUnusableStateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write into a read-only directory")
	}
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Setenv("K8G_STATE_DIR", filepath.Join(ro, "state"))
	_, err := DefaultCheckpointPath(filepath.Join(t.TempDir(), "audit.log"))
	if !errors.Is(err, ErrNoStateDir) || !strings.Contains(err.Error(), "K8G_STATE_DIR") {
		t.Fatalf("expected ErrNoStateDir naming K8G_STATE_DIR, got %v", err)
	}
}
