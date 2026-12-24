package cli

import (
	"runtime/debug"
	"sync"
	"time"
)

// buildCommit is the commit this binary was built from: Commit when a
// release build set it, otherwise what the Go toolchain recorded from the
// checkout (short revision, "+changes" when the tree had uncommitted
// changes). Empty when neither is known, so nothing made up is shown.
var buildCommit = sync.OnceValue(func() string {
	if Commit != "" && Commit != "unknown" {
		return Commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if rev != "" && dirty {
		rev += "+changes"
	}
	return rev
})

// buildTime is when the commit was made, as the toolchain recorded it.
func buildTime() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.time" {
			if t, err := time.Parse(time.RFC3339, s.Value); err == nil {
				return t.UTC().Format("2006-01-02 15:04 UTC")
			}
		}
	}
	return ""
}

// versionLabel is the version with its commit when known, for logs and
// doctor: "0.1.0-dev (commit 2e07e17)".
func versionLabel() string {
	if c := buildCommit(); c != "" {
		return Version + " (commit " + c + ")"
	}
	return Version
}
