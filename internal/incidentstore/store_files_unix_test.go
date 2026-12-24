//go:build unix

package incidentstore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A new database and its WAL companions are private whatever the umask.
func TestOpenCreatesPrivateFilesUnderAPermissiveUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %04o, want 0600", p, st.Mode().Perm())
		}
	}
}

// A database left open to others by an older release or a loose umask is
// made private, companions included.
func TestOpenMakesALooseDatabasePrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666, 0o644, 0o640} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path)
		if err != nil {
			t.Fatalf("mode %04o: %v", mode, err)
		}
		for _, p := range []string{path, path + "-wal", path + "-shm"} {
			if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o077 != 0 {
				t.Fatalf("mode %04o: %s left at %04o", mode, p, st.Mode().Perm())
			}
		}
		s.Close()
	}
}

// On a full disk (simulated with a file size limit in a child process,
// where writes fail with EFBIG), a database Open created must not be left
// behind as a stub with -wal and -shm files.
func TestOpenOnAFullDiskLeavesNoFiles(t *testing.T) {
	if path := os.Getenv("K8G_INCIDENTSTORE_FULL_DISK_CHILD"); path != "" {
		lim := syscall.Rlimit{Cur: 512, Max: 512}
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
			t.Skip("cannot set a file size limit:", err)
		}
		if s, err := Open(path); err == nil {
			s.Close()
			t.Fatal("Open succeeded despite the file size limit")
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "incidents.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenOnAFullDiskLeavesNoFiles$", "-test.count=1")
	cmd.Env = append(os.Environ(), "K8G_INCIDENTSTORE_FULL_DISK_CHILD="+path)
	if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "SKIP") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left files behind: %v", entries)
	}
	// The retry, with space, works.
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}
