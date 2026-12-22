// Package welcome prints a one-time welcome message on the first run.
package welcome

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// RepoURL is the project's home for documentation, issues and contact.
const RepoURL = "https://github.com/luiscorreiaOps/K8G"

const markerName = "welcome-shown"

// StateDir returns where the first-run marker is kept: K8G_STATE_DIR when
// set (the Helm chart points it at a Pod volume), otherwise the user's
// configuration directory. It returns "" when neither is available.
func StateDir() string {
	if dir := os.Getenv("K8G_STATE_DIR"); dir != "" {
		return dir
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "k8g")
	}
	return ""
}

// Message returns the boxed welcome text.
func Message(component string) string {
	lines := []string{
		"",
		"Welcome to K8G" + component,
		"Read-only Kubernetes diagnostics backed by evidence.",
		"",
		"Check your setup:  k8g doctor",
		"Docs and contact:  " + RepoURL,
		"",
		"This message is shown only on the first run.",
		"",
	}
	width := 0
	for _, l := range lines {
		if len(l) > width {
			width = len(l)
		}
	}
	border := "+" + strings.Repeat("-", width+6) + "+"
	var b strings.Builder
	b.WriteString(border + "\n")
	for _, l := range lines {
		b.WriteString("|   " + l + strings.Repeat(" ", width-len(l)) + "   |\n")
	}
	b.WriteString(border + "\n")
	return b.String()
}

// ShowOnce writes the welcome message to w the first time it runs with
// stateDir and records that in a marker file. It writes nothing when
// K8G_NO_WELCOME is set, when the marker exists, or when the marker cannot
// be created: without a place to remember it, the message would repeat on
// every start.
func ShowOnce(w io.Writer, stateDir, component string) bool {
	if os.Getenv("K8G_NO_WELCOME") != "" || stateDir == "" {
		return false
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return false
	}
	f, err := os.OpenFile(filepath.Join(stateDir, markerName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Already shown (the marker exists) or the directory is not writable.
		return false
	}
	_, _ = fmt.Fprintln(f, "K8G welcome message shown; delete this file to show it again.")
	_ = f.Close()
	_, _ = io.WriteString(w, Message(component))
	return true
}
