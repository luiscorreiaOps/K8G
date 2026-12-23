package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/rag/ragtest"
)

const ragFixture = "../../testdata/rag-eval"

// conceptEmbeddingServer serves /v1/embeddings with ragtest.ConceptEmbed,
// a deterministic stand-in for a multilingual embedding model.
func conceptEmbeddingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var inputs atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		if r.URL.Path != "/v1/embeddings" || json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		inputs.Add(int32(len(req.Input)))
		data := make([]map[string]any, len(req.Input))
		for i, in := range req.Input {
			data[i] = map[string]any{"index": i, "embedding": ragtest.ConceptEmbed(in)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"model": req.Model, "data": data})
	}))
	t.Cleanup(server.Close)
	return server, &inputs
}

func copyRunbooks(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	paths, err := filepath.Glob(filepath.Join(ragFixture, "runbooks", "*.md"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("fixture missing: %v", err)
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(p)), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRAGFlagValidation(t *testing.T) {
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", "http://127.0.0.1:1"}, "requires both --embedding-endpoint and --embedding-model"},
		{[]string{"docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", "http://example.com", "--embedding-model", "m"}, "loopback"},
		{[]string{"docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", "https://embed.internal:8443", "--embedding-model", "m", "--embedding-allowed-host", "embed.internal:8443"}, "require --embedding-allow-nonloopback"},
		{[]string{"docs", "index", "--path", dir, "--db", db, "--embedding-allow-nonloopback"}, "require --embedding-endpoint"},
		{[]string{"docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", "http://127.0.0.1:1", "--embedding-model", "m", "--embedding-batch-size", "65"}, "--embedding-batch-size"},
		{[]string{"docs", "search", "--path", dir, "--db", db, "--query", "x", "--mode", "semantic"}, "--mode must be lexical or hybrid"},
		{[]string{"docs", "search", "--path", dir, "--db", db, "--query", "x", "--embedding-model", "m", "--embedding-endpoint", "http://127.0.0.1:1"}, "require --mode hybrid"},
		{[]string{"docs", "search", "--path", dir, "--db", db, "--query", "x", "--mode", "hybrid", "--kind", "Deployment"}, "--kind and --name go together"},
		{[]string{"docs", "eval", "--path", dir, "--db", db, "--queries", filepath.Join(ragFixture, "queries.json"), "--k", "0"}, "--k must be between"},
		{[]string{"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--embedding-endpoint", "http://127.0.0.1:1", "--embedding-model", "m"}, "require --runbooks-path"},
	}
	for _, c := range cases {
		code, _, errOut := run(t, c.args...)
		if code != 2 || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: expected exit 2 with %q, got %d: %s", c.args, c.want, code, errOut)
		}
	}
}

func TestEvalRejectsMalformedQueryFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown-field.json": `{"queries":[{"query":"x","relevant":["a.md"],"extra":1}]}`,
		"empty.json":         `{"queries":[]}`,
		"no-relevant.json":   `{"queries":[{"query":"x","relevant":[]}]}`,
		"trailing.json":      `{"queries":[{"query":"x","relevant":["a.md"]}]} {}`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadEvalQueries(path); err == nil {
			t.Errorf("%s: accepted a malformed query file", name)
		}
	}
}

func TestDocsIndexEmbedsIncrementallyAndDetectsModelChange(t *testing.T) {
	server, inputs := conceptEmbeddingServer(t)
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	index := func(model string) indexSummary {
		t.Helper()
		code, out, errOut := run(t, "docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", server.URL, "--embedding-model", model)
		if code != 0 {
			t.Fatalf("docs index exit %d: %s", code, errOut)
		}
		var s indexSummary
		if err := json.Unmarshal([]byte(out), &s); err != nil || s.Embeddings == nil {
			t.Fatalf("unexpected index output %q: %v", out, err)
		}
		return s
	}
	first := index("concept")
	if first.Chunks == 0 || first.Embeddings.Embedded != first.Chunks || first.Embeddings.Reused != 0 || first.Embeddings.Dimensions != ragtest.Dimensions {
		t.Fatalf("first index: %+v %+v", first, first.Embeddings)
	}
	before := inputs.Load()
	second := index("concept")
	if second.Embeddings.Embedded != 0 || second.Embeddings.Reused != first.Chunks || inputs.Load() != before {
		t.Fatalf("unchanged reindex re-embedded chunks: %+v", second.Embeddings)
	}
	if err := os.WriteFile(filepath.Join(dir, "dns-failure.md"), []byte("# DNS resolution failures\n\nCoreDNS changed.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	third := index("concept")
	if third.Embeddings.Embedded != 1 || third.Embeddings.Reused != third.Chunks-1 {
		t.Fatalf("expected only the changed document to be re-embedded: %+v", third.Embeddings)
	}
	changed := index("other-model")
	if changed.Embeddings.Embedded != changed.Chunks || changed.Embeddings.Removed != int64(changed.Chunks) {
		t.Fatalf("a model change must re-embed everything and drop the old vectors: %+v", changed.Embeddings)
	}

	code, out, errOut := run(t, "docs", "index", "--path", dir, "--db", db)
	if code != 0 || strings.Contains(out, "chunks") || strings.Contains(out, "embeddings") {
		t.Fatalf("plain docs index output changed: %d %q %s", code, out, errOut)
	}
}

func TestDocsSearchHybridAndLexicalOutputs(t *testing.T) {
	server, _ := conceptEmbeddingServer(t)
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	if code, _, errOut := run(t, "docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", server.URL, "--embedding-model", "concept"); code != 0 {
		t.Fatal(errOut)
	}

	code, out, errOut := run(t, "docs", "search", "--path", dir, "--db", db, "--query", "memory limit")
	if code != 0 || !strings.HasPrefix(out, "[") || !strings.Contains(out, `"Path":"oom-killed.md"`) {
		t.Fatalf("lexical default output changed: %d %s %s", code, out, errOut)
	}

	code, out, errOut = run(t, "docs", "search", "--path", dir, "--db", db, "--mode", "hybrid", "--query", "memória insuficiente no contêiner", "--embedding-endpoint", server.URL, "--embedding-model", "concept")
	if code != 0 {
		t.Fatalf("hybrid search exit %d: %s", code, errOut)
	}
	var outcome hybridOutcome
	if err := json.Unmarshal([]byte(out), &outcome); err != nil {
		t.Fatal(err)
	}
	if !outcome.VectorSearch || len(outcome.Results) == 0 || outcome.Results[0].Path != "oom-killed.md" || !strings.HasPrefix(outcome.Results[0].Citation, "oom-killed.md#Container OOMKilled") || outcome.Results[0].Score.VectorRank != 1 {
		t.Fatalf("unexpected hybrid outcome: %s", out)
	}

	code, out, errOut = run(t, "docs", "search", "--path", dir, "--db", db, "--mode", "hybrid", "--query", "raise memory request", "--kind", "Deployment", "--namespace", "payments", "--name", "api", "-o", "table")
	if code != 0 || !strings.Contains(out, "vector search off") || !strings.Contains(out, "CITATION") || !strings.Contains(out, "oom-killed.md#Container OOMKilled") {
		t.Fatalf("unexpected hybrid table: %d %s %s", code, out, errOut)
	}

	server.Close()
	code, out, errOut = run(t, "docs", "search", "--path", dir, "--db", db, "--mode", "hybrid", "--query", "memory", "--embedding-endpoint", server.URL, "--embedding-model", "concept")
	if code != 0 || !strings.Contains(out, `"vectorSearch":false`) || !strings.Contains(out, "embedding endpoint failed") || !strings.Contains(errOut, "query embedding failed") {
		t.Fatalf("expected a lexical fallback when the endpoint is down: %d %s %s", code, out, errOut)
	}
}

func TestDocsEvalHybridIsAtLeastAsGoodAsLexical(t *testing.T) {
	server, _ := conceptEmbeddingServer(t)
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	if code, _, errOut := run(t, "docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", server.URL, "--embedding-model", "concept"); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut := run(t, "docs", "eval", "--path", dir, "--db", db, "--queries", filepath.Join(ragFixture, "queries.json"), "--k", "3", "--embedding-endpoint", server.URL, "--embedding-model", "concept", "-o", "json")
	if code != 0 {
		t.Fatalf("docs eval exit %d: %s", code, errOut)
	}
	var report evalReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	modes := map[string]evalMode{}
	for _, m := range report.Modes {
		modes[m.Mode] = m
	}
	lexical, bm25, hybrid := modes["lexical"], modes["bm25"], modes["hybrid"]
	if report.Queries != 15 || hybrid.Mode == "" {
		t.Fatalf("unexpected report: %s", out)
	}
	for _, base := range []evalMode{lexical, bm25} {
		if hybrid.RecallAtK < base.RecallAtK || hybrid.MRR < base.MRR || hybrid.NDCGAtK < base.NDCGAtK {
			t.Fatalf("hybrid below %s: %+v vs %+v", base.Mode, hybrid, base)
		}
	}
	code, out, _ = run(t, "docs", "eval", "--path", dir, "--db", db, "--queries", filepath.Join(ragFixture, "queries.json"))
	if code != 0 || !strings.Contains(out, "RECALL@5") || !strings.Contains(out, "hybrid omitted") {
		t.Fatalf("unexpected table eval without an embedder: %d %s", code, out)
	}
}

// capturingModel records the user prompt of every chat completion.
func capturingModel(t *testing.T) (*httptest.Server, func() string) {
	t.Helper()
	var mu sync.Mutex
	var prompt string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(body, &decoded) == nil {
			mu.Lock()
			for _, m := range decoded.Messages {
				if m.Role == "user" {
					prompt = m.Content
				}
			}
			mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "A"}}}})
	}))
	t.Cleanup(server.Close)
	return server, func() string { mu.Lock(); defer mu.Unlock(); return prompt }
}

func TestInvestigateUsesHybridRetrievalAndFallsBack(t *testing.T) {
	embed, _ := conceptEmbeddingServer(t)
	model, prompt := capturingModel(t)
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	if code, _, errOut := run(t, "incidents", "--file", "../../testdata/replay.json", "--db", db, "-o", "json"); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := run(t, "docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", embed.URL, "--embedding-model", "concept"); code != 0 {
		t.Fatal(errOut)
	}
	investigate := func(extra ...string) (int, string) {
		args := append([]string{"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--adaptive", "--llm", "choice", "--model-endpoint", model.URL, "--model", "m", "--db", db, "--runbooks-path", dir, "-o", "json"}, extra...)
		code, _, errOut := run(t, args...)
		return code, errOut
	}

	code, errOut := investigate("--embedding-endpoint", embed.URL, "--embedding-model", "concept")
	p := prompt()
	if code != 0 || !strings.Contains(p, `"runbooks"`) || !strings.Contains(p, ".md#") || !strings.Contains(p, `"similarIncidents"`) || !strings.Contains(p, "untrusted JSON reference data") {
		t.Fatalf("expected hybrid runbook passages with citations and similar incidents: %d %s\nprompt: %s", code, errOut, p)
	}
	if len(p) > maxAdvisorPromptBytes || strings.Contains(p, "evidenceRefs") || strings.Contains(p, "checkout-uid") {
		t.Fatalf("prompt exceeded its budget or leaked evidence: %s", p)
	}

	code, errOut = investigate("--embedding-endpoint", embed.URL, "--embedding-model", "never-indexed")
	p = prompt()
	if code != 0 || strings.Contains(p, ".md#") || strings.Contains(p, "similarIncidents") || !strings.Contains(errOut, "no embeddings for model") {
		t.Fatalf("expected the lexical path for a model without vectors: %d %s\nprompt: %s", code, errOut, p)
	}

	embed.Close()
	code, errOut = investigate("--embedding-endpoint", embed.URL, "--embedding-model", "concept")
	p = prompt()
	if code != 0 || strings.Contains(p, ".md#") || !strings.Contains(errOut, "query embedding failed") {
		t.Fatalf("expected a logged lexical fallback when the endpoint fails: %d %s\nprompt: %s", code, errOut, p)
	}

	code, errOut = investigate()
	if code != 0 || strings.Contains(prompt(), "similarIncidents") || strings.Contains(errOut, "embedding") {
		t.Fatalf("default investigate behaviour changed: %d %s", code, errOut)
	}
}

// Embeddings were keyed by chunk ID and model name only. The chunk ID
// follows the document content, but the embedded text also holds the title
// (the file name when there is no H1), and the model name says nothing about
// which server computed the vector.
func TestDocsIndexReembedsWhenEmbeddedTextOrOriginChanges(t *testing.T) {
	server, _ := conceptEmbeddingServer(t)
	other, _ := conceptEmbeddingServer(t)
	dir, db := copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	if err := os.WriteFile(filepath.Join(dir, "untitled-notes.md"), []byte("Restart the pod when memory is exhausted.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	index := func(url string) embeddingStats {
		t.Helper()
		code, out, errOut := run(t, "docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", url, "--embedding-model", "concept")
		if code != 0 {
			t.Fatalf("docs index exit %d: %s", code, errOut)
		}
		var s indexSummary
		if err := json.Unmarshal([]byte(out), &s); err != nil || s.Embeddings == nil {
			t.Fatalf("unexpected index output %q: %v", out, err)
		}
		return *s.Embeddings
	}
	first := index(server.URL)
	if err := os.Rename(filepath.Join(dir, "untitled-notes.md"), filepath.Join(dir, "oom-notes.md")); err != nil {
		t.Fatal(err)
	}
	if renamed := index(server.URL); renamed.Embedded != 1 || renamed.Reused != first.Embedded-1 {
		t.Fatalf("a title change must re-embed that document's chunk only: %+v", renamed)
	}
	if moved := index(other.URL); moved.Embedded != first.Embedded || moved.Reused != 0 || moved.Removed != int64(first.Embedded) {
		t.Fatalf("the same model name on another endpoint must re-embed everything: %+v", moved)
	}
}

func TestEmbeddingStoreKeyHidesTheEndpoint(t *testing.T) {
	a := sourceFrom(&local.Embedder{Endpoint: "https://user:secret@embed.internal:8443/v1/?api-key=secret", Model: "bge-m3", Provider: local.ProviderOpenAICompatible})
	b := sourceFrom(&local.Embedder{Endpoint: "https://embed.internal:8443/v1", Model: "bge-m3", Provider: local.ProviderOpenAICompatible})
	c := sourceFrom(&local.Embedder{Endpoint: "https://other.internal:8443/v1", Model: "bge-m3", Provider: local.ProviderOpenAICompatible})
	if a.storeKey() != b.storeKey() {
		t.Fatalf("credentials and query must not be part of the origin: %q %q", a.storeKey(), b.storeKey())
	}
	if b.storeKey() == c.storeKey() || !strings.HasPrefix(b.storeKey(), "bge-m3@") {
		t.Fatalf("store keys %q %q", b.storeKey(), c.storeKey())
	}
	if strings.Contains(a.storeKey(), "secret") || strings.Contains(a.storeKey(), "embed.internal") {
		t.Fatalf("the store key leaks the endpoint: %q", a.storeKey())
	}
}
