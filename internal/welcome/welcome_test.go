package welcome

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShowWritesTheMessageAndNothingOnDisk(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	var out bytes.Buffer
	if !Show(&out, "") {
		t.Fatal("message not shown")
	}
	text := out.String()
	for _, want := range []string{"Welcome to KubeGuardrail (K8G)", "Kubernetes operational intelligence and evidence-based diagnostics.", "Check your setup: k8g doctor", "Documentation:    " + RepoURL} {
		if !strings.Contains(text, want) {
			t.Fatalf("message lacks %q:\n%s", want, text)
		}
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for _, l := range lines {
		if len(l) != len(lines[0]) {
			t.Fatalf("box is not aligned:\n%s", text)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("showing the message wrote to the home directory: %v %v", entries, err)
	}
}

func TestShowRespectsOptOut(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	var out bytes.Buffer
	if Show(&out, "") || out.Len() != 0 {
		t.Fatal("K8G_NO_WELCOME ignored")
	}
}
