package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestInvestigateRejectsActiveContextWithoutLLMChoice(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--active-context",
		"-o", "json",
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "--active-context requires --llm choice") {
		t.Fatalf("expected the --active-context flag-gating error, got %s", errOut.String())
	}
}

// TestInvestigateActiveContextReachesTheAdvisorPrompt proves --active-context
// is genuinely wired end-to-end through the CLI: the current investigation's
// own topology neighborhood and Observation snapshot must reach the model
// request body, with no --db/--runbooks-path configured at all.
func TestInvestigateActiveContextReachesTheAdvisorPrompt(t *testing.T) {
	var mu sync.Mutex
	var capturedPrompt string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &decoded); err == nil {
			mu.Lock()
			for _, m := range decoded.Messages {
				if m.Role == "user" {
					capturedPrompt = m.Content
				}
			}
			mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "A"}}}})
	}))
	defer model.Close()

	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--adaptive",
		"--llm", "choice",
		"--active-context",
		"--model-endpoint", model.URL, "--model", "test-model",
		"-o", "json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}

	mu.Lock()
	prompt := capturedPrompt
	mu.Unlock()
	if prompt == "" {
		t.Fatal("expected the model request to carry a non-empty prompt")
	}
	for _, want := range []string{"Active investigation's own current topology and status", "untrusted JSON reference data", "checkout"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("advisor prompt sent to the model omitted %q: %s", want, prompt)
		}
	}
}
