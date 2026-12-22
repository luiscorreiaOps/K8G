package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// seedAnomalyBaseline writes a Baseline whose "Pod/demo/crash" series is
// past warmup with a tight mean and deviation near zero, so the replay
// fixture's crash Pod (3 restarts) is a z-score anomaly on the first
// investigate run.
func seedAnomalyBaseline(t *testing.T, cluster string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.json")
	raw := `{
		"schemaVersion": "k8g.monitor.baseline/v1",
		"cluster": "` + cluster + `",
		"resources": {
			"Pod/demo/crash": {
				"uid": "crash-uid",
				"state": {
					"alpha": 0.3,
					"warmup": 5,
					"mean": 0,
					"deviation": 0.1,
					"referenceMean": 0,
					"referenceDeviation": 0.1,
					"referenceSet": true,
					"count": 10,
					"initialized": true
				}
			}
		}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInvestigateBaselineFileProducesAnAnomalyFinding(t *testing.T) {
	baseline := seedAnomalyBaseline(t, "fixture-cluster")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--baseline-file", baseline,
		"-o", "json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	var report struct {
		Findings []struct {
			Analyzer string `json:"analyzer"`
			Resource struct {
				Kind, Namespace, Name string
			} `json:"resource"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range report.Findings {
		if f.Analyzer == "behavior.restart-count-anomalous" && f.Resource.Name == "crash" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a behavior.restart-count-anomalous Finding for Pod demo/crash, got: %s", out.String())
	}
	// The baseline must be rewritten so later runs keep learning from it.
	updated, err := os.ReadFile(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "k8g.monitor.baseline/v1") {
		t.Fatalf("expected a valid rewritten baseline file, got: %s", updated)
	}
}

func TestInvestigateBaselineFileRejectsAMismatchedClusterIdentity(t *testing.T) {
	baseline := seedAnomalyBaseline(t, "a-completely-different-cluster")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--baseline-file", baseline,
		"-o", "json",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected a non-zero exit for a mismatched cluster identity, got 0: %s", out.String())
	}
	if !strings.Contains(errOut.String(), "refusing to reuse its learned history") {
		t.Fatalf("expected the cluster-mismatch rejection, got: %s", errOut.String())
	}
}

func TestInvestigateAnomalyAIExplainRequiresLLMChoiceAndBaselineFile(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--anomaly-ai-explain",
		"-o", "json",
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "--anomaly-ai-explain requires --llm choice") {
		t.Fatalf("expected the --llm choice gating error, got %s", errOut.String())
	}

	baseline := seedAnomalyBaseline(t, "fixture-cluster")
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "A"}}}})
	}))
	defer model.Close()
	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--llm", "choice",
		"--model-endpoint", model.URL, "--model", "test-model",
		"--anomaly-ai-explain",
		"-o", "json",
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 without --baseline-file, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "--anomaly-ai-explain requires --baseline-file") {
		t.Fatalf("expected the --baseline-file gating error, got %s", errOut.String())
	}
	_ = baseline
}

// TestInvestigateAnomalyAIExplainAttachesASanitizedNote: the fake model's
// response is sanitized (control characters stripped) and attached to the
// anomaly Finding's aiExplanation without changing its deterministic
// severity, explanation or confidence.
func TestInvestigateAnomalyAIExplainAttachesASanitizedNote(t *testing.T) {
	baseline := seedAnomalyBaseline(t, "fixture-cluster")
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "Check recent deploys\nand node events."}}}})
	}))
	defer model.Close()
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--baseline-file", baseline,
		"--llm", "choice",
		"--model-endpoint", model.URL, "--model", "test-model",
		"--anomaly-ai-explain",
		"-o", "json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	var report struct {
		Findings []struct {
			Analyzer      string `json:"analyzer"`
			Severity      string `json:"severity"`
			Confidence    string `json:"confidence"`
			AIExplanation *struct {
				Text  string `json:"text"`
				Model string `json:"model"`
			} `json:"aiExplanation"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	var anomaly *struct {
		Analyzer      string `json:"analyzer"`
		Severity      string `json:"severity"`
		Confidence    string `json:"confidence"`
		AIExplanation *struct {
			Text  string `json:"text"`
			Model string `json:"model"`
		} `json:"aiExplanation"`
	}
	for i := range report.Findings {
		if report.Findings[i].Analyzer == "behavior.restart-count-anomalous" {
			anomaly = &report.Findings[i]
		}
	}
	if anomaly == nil {
		t.Fatalf("expected a behavior.restart-count-anomalous Finding, got: %s", out.String())
	}
	if anomaly.Severity != "warning" || anomaly.Confidence != "medium" {
		t.Fatalf("expected the AI note to never change deterministic severity/confidence, got %+v", anomaly)
	}
	if anomaly.AIExplanation == nil || anomaly.AIExplanation.Text == "" {
		t.Fatal("expected a non-empty AIExplanation attached by --anomaly-ai-explain")
	}
	if strings.Contains(anomaly.AIExplanation.Text, "\n") {
		t.Fatalf("expected the AI note sanitized (no raw newline), got %q", anomaly.AIExplanation.Text)
	}
	if anomaly.AIExplanation.Model != "test-model" {
		t.Fatalf("expected the configured --model name recorded, got %q", anomaly.AIExplanation.Model)
	}
}

func TestInvestigateAnomalyExcludeRejectsAMalformedEntry(t *testing.T) {
	baseline := seedAnomalyBaseline(t, "fixture-cluster")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--baseline-file", baseline,
		"--anomaly-exclude", "not-a-valid-entry",
		"-o", "json",
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), `--anomaly-exclude must be "Kind/namespace/name=reason"`) {
		t.Fatalf("expected the --anomaly-exclude format error, got %s", errOut.String())
	}
}
