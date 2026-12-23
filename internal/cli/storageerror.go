package cli

import "strings"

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
	return msg
}
