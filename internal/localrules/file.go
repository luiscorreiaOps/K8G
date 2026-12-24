package localrules

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Load reads and parses a rules file (see ReadFile).
func Load(path string, now time.Time) (*Set, error) {
	raw, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw, now)
}

// ReadFile reads a rules file without parsing it. The file is trusted
// configuration: it must be a regular file (not a symlink), owned by the
// current user or root, not writable by group or others, and at most
// MaxFileBytes. Callers that must gate and
// then store a rules file read it once with ReadFile and Parse those same
// bytes, so the file cannot change between the gate and the write.
func ReadFile(path string) ([]byte, error) {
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
	if err := ownedByUserOrRoot(st); err != nil {
		return nil, err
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
	return raw, nil
}
