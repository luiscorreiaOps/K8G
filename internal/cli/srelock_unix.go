//go:build unix

package cli

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openSRELock opens the file an SRE edit locks, without following a link.
func openSRELock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|unix.O_NOFOLLOW, 0o600) // #nosec G304 -- the sre-audit.log next to --sre-file
}

func trySRELock(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) // #nosec G115 -- a file descriptor fits in int
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func sreUnlock(f *os.File) { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) } // #nosec G115 -- a file descriptor fits in int
