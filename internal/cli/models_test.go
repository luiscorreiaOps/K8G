package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestModelsListDescribesTheOneProvider(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"models", "list"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "loopback-only") {
		t.Fatalf("expected the output to describe the loopback-only scope, got %q", out.String())
	}
}

func TestModelsTestRequiresEndpointAndModel(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"models", "test"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: %s", code, errOut.String())
	}
}

func TestModelsTestSucceedsAgainstARealLocalEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "A"}}}})
	}))
	defer srv.Close()
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"models", "test", "--model-endpoint", srv.URL, "--model", "test-model"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "OK") {
		t.Fatalf("expected OK in output, got %q", out.String())
	}
}

func TestModelsTestFailsAgainstAnUnreachableEndpoint(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"models", "test", "--model-endpoint", "http://127.0.0.1:1", "--model", "x"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d: %s", code, errOut.String())
	}
}

func TestModelsTestWithProfilesReportsAPerProfileHealthTable(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "A"}}}})
	}))
	defer healthy.Close()

	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"models", "test",
		"--model-profile", "name=small,endpoint=" + healthy.URL + ",model=small-model",
		"--model-profile", "name=big,endpoint=http://127.0.0.1:1,model=big-model",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 (one of two profiles unreachable), got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "small") || !strings.Contains(out.String(), "OK") {
		t.Fatalf("expected the healthy profile to report OK, got %q", out.String())
	}
	if !strings.Contains(out.String(), "big") || !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("expected the unreachable profile to report FAIL, got %q", out.String())
	}
}

// 'models list' names the local default first, then the presets by name;
// a profiles file lists its default profile first, then by name.
func TestModelsListOrder(t *testing.T) {
	out, stderr, code := runCLI(t, "models", "list")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// Each provider starts a line at the item indent.
	var got []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, "Providers ("):
			in = true
		case strings.Contains(line, "Every provider"):
			in = false
		case in && strings.HasPrefix(line, "   ") && len(line) > 3 && line[3] != ' ':
			got = append(got, strings.Fields(line)[0])
		}
	}
	want := []string{"(default)"}
	for _, p := range sortedRows(providerPresets, func(a, b providerPreset) int { return strings.Compare(a.name, b.name) }) {
		want = append(want, p.name)
	}
	wantOrder(t, "providers", got, want)

	cfg := &modelsConfig{DefaultProfile: "main", Profiles: []modelProfile{{Name: "zeta"}, {Name: "main"}, {Name: "alpha"}}}
	wantOrder(t, "profiles", rowKeys(profileRows(cfg), func(p modelProfile) string { return p.Name }), []string{"main", "alpha", "zeta"})
}
