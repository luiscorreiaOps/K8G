//go:build unix

package local

import (
	"os"
	"syscall"
)

// openNoFollow opens path for reading, refusing a symbolic link in its
// last component and never blocking on a FIFO.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) // #nosec G304 -- the answer file in the run's own work directory
}
