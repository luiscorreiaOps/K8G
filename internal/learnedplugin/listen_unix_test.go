//go:build unix

package learnedplugin

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The socket is 0660 whatever the umask, and Listen leaves the
// process-wide umask alone.
func TestListenSocketModeIgnoresUmask(t *testing.T) {
	dir, err := os.MkdirTemp("", "lp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "learned", "s.sock")
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	ln, err := Listen("unix://" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if now := syscall.Umask(0); now != 0 {
		t.Fatalf("umask changed to %o", now)
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket %v %v", st.Mode(), err)
	}
}
