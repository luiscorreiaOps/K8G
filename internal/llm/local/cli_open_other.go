//go:build !unix

package local

import (
	"errors"
	"os"
)

// openNoFollow opens path for reading after checking it is not a symbolic
// link; the caller checks the opened file is a regular one.
func openNoFollow(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("a symbolic link")
	}
	return os.Open(path) // #nosec G304 -- the answer file in the run's own work directory
}
