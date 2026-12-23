package welcome

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const RepoURL = "https://github.com/luiscorreiaOps/K8G"

const markerName = "welcome-shown"

func StateDir() string {
	if dir := os.Getenv("K8G_STATE_DIR"); dir != "" {
		return dir
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "k8g")
	}
	return ""
}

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

func ShowOnce(w io.Writer, stateDir, component string) bool {
	if os.Getenv("K8G_NO_WELCOME") != "" || stateDir == "" {
		return false
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return false
	}
	f, err := os.OpenFile(filepath.Join(stateDir, markerName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	_, _ = fmt.Fprintln(f, "K8G welcome message shown; delete this file to show it again.")
	_ = f.Close()
	_, _ = io.WriteString(w, Message(component))
	return true
}
