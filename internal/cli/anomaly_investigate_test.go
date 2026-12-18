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

// seedAnomalyBaseline writes a monitor.Baseline file whose "Pod/demo/crash"
// series already has enough learned history (count well past warmup, a
// tight mean/deviation around zero) that --file testdata/replay.json's own
// crash Pod (3 real restarts) classifies as a real z-score anomaly on the
// very first Observe() a single investigate run ever makes against it --
// exactly the one-sample-at-a-time use a single investigate invocation
// can realistically exercise, without needing dozens of real prior runs
// to build up a baseline from scratch first.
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
	// The baseline file must have been rewritten (SaveBaseline), not left
	// untouched -- a subsequent investigate/watch invocation against the
	// same path should keep learning from this one.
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

// TestInvestigateAnomalyAIExplainAttachesASanitizedNote proves
// --anomaly-ai-explain is wired genuinely end-to-end: a real (fake, local)
// model server's response ends up sanitized (control characters stripped)
// and attached to the matching anomaly Finding's aiExplanation field,
// never altering its deterministic severity/explanation/confidence.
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
