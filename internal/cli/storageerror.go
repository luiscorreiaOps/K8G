package cli

import (
	"errors"
	"io/fs"
	"strings"
)

// storageError renders an error from a local SQLite file (--db and the
// other local databases) and, when SQLite reports that the file could not
// be written, adds the usual cause: SQLite says "disk I/O error" both for a
// full disk and for a file size limit (ulimit -f, a quota).
func storageError(err error) string {
	msg := err.Error()
	lower := strings.ToLower(msg)
	for _, needle := range []string{"disk i/o error", "database or disk is full", "sqlite_full", "no space left", "file too large", "disk quota"} {
		if strings.Contains(lower, needle) {
			return msg + " (the database file could not be written: check free disk space, quotas and file size limits for its directory)"
		}
	}
	if strings.Contains(lower, "sqlite_busy") || strings.Contains(lower, "database is locked") {
		return msg + " (another process held the database lock for longer than the 5s busy timeout, for example a running 'k8g watch --db' or a 'db' maintenance command on the same file: retry when it finishes)"
	}
	if errors.Is(err, fs.ErrNotExist) {
		return msg + " (K8G creates the database file but not its directory: create the directory first)"
	}
	return msg
}
