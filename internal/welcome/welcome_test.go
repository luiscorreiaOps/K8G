package welcome

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShowOnceOnlyOnFirstRun(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "")
	dir := filepath.Join(t.TempDir(), "state")
	var out bytes.Buffer
	if !ShowOnce(&out, dir, "") {
		t.Fatal("first run did not show the message")
	}
	text := out.String()
	for _, want := range []string{"Welcome to KubeGuardrail (K8G)", "Kubernetes operational intelligence and evidence-based diagnostics.", "Check your setup: k8g doctor", "Documentation:    " + RepoURL} {
		if !strings.Contains(text, want) {
			t.Fatalf("message lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "first run") {
		t.Fatalf("message still mentions the first run:\n%s", text)
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for _, l := range lines {
		if len(l) != len(lines[0]) {
			t.Fatalf("box is not aligned:\n%s", text)
		}
	}
	out.Reset()
	if ShowOnce(&out, dir, "") || out.Len() != 0 {
		t.Fatal("second run showed the message again")
	}
	if st, err := os.Stat(filepath.Join(dir, markerName)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("marker: %v %v", st, err)
	}
}

func TestShowOnceRespectsOptOutAndUnwritableState(t *testing.T) {
	var out bytes.Buffer
	t.Setenv("K8G_NO_WELCOME", "1")
	if ShowOnce(&out, t.TempDir(), "") {
		t.Fatal("K8G_NO_WELCOME ignored")
	}
	t.Setenv("K8G_NO_WELCOME", "")
	if ShowOnce(&out, "", "") {
		t.Fatal("shown without a state directory")
	}
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ShowOnce(&out, filepath.Join(blocker, "sub"), "") || out.Len() != 0 {
		t.Fatal("shown although the marker cannot be written")
	}
}

func TestStateDirPrefersEnv(t *testing.T) {
	t.Setenv("K8G_STATE_DIR", "/var/lib/k8g")
	if got := StateDir(); got != "/var/lib/k8g" {
		t.Fatal(got)
	}
}
