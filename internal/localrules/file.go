package localrules

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Load reads and parses a rules file. The file is trusted configuration:
// it must be a regular file (not a symlink), not writable by group or
// others, and at most MaxFileBytes.
func Load(path string, now time.Time) (*Set, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("local rules file must be a regular file, not a symlink")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("local rules file must not be writable by group or others")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("local rules file changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxFileBytes {
		return nil, fmt.Errorf("local rules file is larger than %d bytes", MaxFileBytes)
	}
	return Parse(raw, now)
}
