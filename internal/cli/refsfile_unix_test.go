//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

func TestReadRefsFileOpensOnlyARegularFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "refs.txt")
	if err := os.WriteFile(good, []byte("pod/web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readRefsFile(good); err != nil || string(got) != "pod/web\n" {
		t.Fatalf("regular file: %q %v", got, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	fifoLink := filepath.Join(dir, "fifo-link")
	if err := os.Symlink(fifo, fifoLink); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", correlate.MaxRefsFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want string }{
		{fifo, "not a regular file"},
		{link, "not a regular file"},
		{fifoLink, "not a regular file"},
		{dir, "not a regular file"},
		{big, "larger than 1048576 bytes"},
		{filepath.Join(dir, "missing"), "cannot read the file"},
	} {
		done := make(chan error, 1)
		go func() { _, err := readRefsFile(tc.path); done <- err }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v, want %q", filepath.Base(tc.path), err, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the read blocked", filepath.Base(tc.path))
		}
	}
}
