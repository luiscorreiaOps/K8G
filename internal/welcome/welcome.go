package welcome

import (
	"io"
	"os"
	"strings"
)

const RepoURL = "https://github.com/luiscorreiaOps/K8G"

func Message(component string) string {
	lines := []string{
		"",
		"Welcome to KubeGuardrail (K8G)" + component,
		"",
		"Kubernetes operational intelligence and evidence-based diagnostics.",
		"",
		"Check your setup: k8g doctor",
		"Documentation:    " + RepoURL,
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

// Show writes the message to w unless K8G_NO_WELCOME is set. It keeps no
// state on disk: the CLI shows it only when run without arguments, the
// operator once at start.
func Show(w io.Writer, component string) bool {
	if os.Getenv("K8G_NO_WELCOME") != "" {
		return false
	}
	_, _ = io.WriteString(w, Message(component))
	return true
}
