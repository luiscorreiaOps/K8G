package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/aidataset"
	"github.com/luiscorreiaOps/K8G/internal/aieval"
)

// answering is a loopback OpenAI-compatible model that answers from a
// prompt-to-answer table, falling back to "A" and to a note without any
// rule keyword.
func answering(t *testing.T, answers map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Role, Content string }
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		answer, ok := answers[req.Messages[1].Content]
		if !ok {
			answer = "A"
			if strings.Contains(req.Messages[0].Content, "anomaly") {
				answer = "Look around."
			}
		}
		content, _ := json.Marshal(answer)
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%s}}]}`, content)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAIDatasetExportAndEvalGate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dataset")
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"ai", "dataset", "export", "--out", dir, "--scenarios", "../../testdata/scenarios.json", "--validation-ratio", "0.2", "-o", "json"}, &out, &errOut); code != 0 {
		t.Fatalf("export exit %d: %s", code, errOut.String())
	}
	var m aidataset.Manifest
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m.Counts.Validation == 0 || m.Counts.ByTaskSource["choose/replay"] == 0 || !strings.HasPrefix(m.Generator, "k8g ") {
		t.Fatalf("manifest %+v %v", m, err)
	}
	validation := filepath.Join(dir, aidataset.ValidationFile)
	f, err := os.Open(validation)
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var ex aidataset.Example
		if err := json.Unmarshal(sc.Bytes(), &ex); err != nil {
			t.Fatal(err)
		}
		answers[ex.Messages[1].Content] = ex.Metadata.Expected
	}
	f.Close()
	tuned, base := answering(t, answers), answering(t, nil)

	out.Reset()
	errOut.Reset()
	args := []string{"ai", "eval", "--dataset", validation, "--model-endpoint", tuned.URL, "--model", "k8g-lora", "--baseline-endpoint", base.URL, "--baseline-model", "base", "--max-examples", "200", "-o", "json"}
	if code := Execute(context.Background(), args, &out, &errOut); code != 0 {
		t.Fatalf("a better candidate must pass the gate, exit %d: %s %s", code, out.String(), errOut.String())
	}
	var rep aieval.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Gate == nil || !rep.Gate.Passed || rep.Candidate.Model != "k8g-lora" {
		t.Fatalf("report %+v %v", rep, err)
	}

	out.Reset()
	errOut.Reset()
	swapped := []string{"ai", "eval", "--dataset", validation, "--model-endpoint", base.URL, "--model", "base", "--baseline-endpoint", tuned.URL, "--baseline-model", "k8g-lora", "--max-examples", "200"}
	if code := Execute(context.Background(), swapped, &out, &errOut); code != exitPromotionGateFailed {
		t.Fatalf("a worse candidate must exit %d, got %d: %s", exitPromotionGateFailed, code, errOut.String())
	}
	if !strings.Contains(out.String(), "GATE") || !strings.Contains(out.String(), "FAIL") || !strings.Contains(errOut.String(), "do not deploy") {
		t.Fatalf("table output %q, stderr %q", out.String(), errOut.String())
	}

	out.Reset()
	if code := Execute(context.Background(), []string{"ai", "eval", "--dataset", validation, "--model-endpoint", tuned.URL, "--model", "k8g-lora"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "k8g-lora") || strings.Contains(out.String(), "GATE") {
		t.Fatalf("an evaluation without baseline has no gate, exit %d: %s", code, out.String())
	}
}

func TestAICommandsRejectInvalidUse(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"export without out":       {"ai", "dataset", "export"},
		"eval without dataset":     {"ai", "eval", "--model-endpoint", "http://127.0.0.1:1", "--model", "m"},
		"eval non-loopback":        {"ai", "eval", "--dataset", "x.jsonl", "--model-endpoint", "http://example.com", "--model", "m"},
		"eval same baseline":       {"ai", "eval", "--dataset", "x.jsonl", "--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--baseline-model", "m"},
		"eval bad baseline origin": {"ai", "eval", "--dataset", "x.jsonl", "--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--baseline-endpoint", "http://10.0.0.1:80"},
		"eval missing dataset":     {"ai", "eval", "--dataset", filepath.Join(dir, "none.jsonl"), "--model-endpoint", "http://127.0.0.1:1", "--model", "m"},
	} {
		var out, errOut bytes.Buffer
		if code := Execute(context.Background(), args, &out, &errOut); code != 2 {
			t.Errorf("%s: exit %d (%s)", name, code, errOut.String())
		}
	}
}

// The dataset summary lists the largest count first, then by name.
func TestJoinCountsLargestFirst(t *testing.T) {
	if got := joinCounts(map[string]int{"b": 1, "a": 1, "c": 5}); got != "c=5 a=1 b=1" {
		t.Fatalf("joinCounts %q", got)
	}
}
