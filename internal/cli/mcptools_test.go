package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

// buildToolOptions parses args as the mcp command's flags and builds the
// server options exactly as 'k8g mcp' does. stderr receives egress
// previews.
func buildToolOptions(t *testing.T, stderr *bytes.Buffer, args ...string) (mcp.Options, error) {
	t.Helper()
	cmd := &cobra.Command{Use: "mcp-test"}
	cmd.SetErr(stderr)
	cmd.SetContext(context.Background())
	f := &mcpOptionsFlags{}
	f.register(cmd)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("flags %v: %v", args, err)
	}
	collect := func(context.Context) (domain.Bundle, error) {
		b, err := evidence.Load("../../testdata/replay.json")
		if err != nil {
			return b, err
		}
		b.CollectedAt = time.Now().UTC()
		return b, nil
	}
	opts, closeFn, err := f.build(context.Background(), nil, mcp.Options{Version: "test", Timeout: 10 * time.Second, Collect: collect})
	if err == nil {
		t.Cleanup(closeFn)
	}
	return opts, err
}

func searchTool(t *testing.T, o mcp.Options, args string) mcp.RunbookSearchResult {
	t.Helper()
	result := mcp.CallTool(context.Background(), o, "search_runbooks", json.RawMessage(args))
	if result.IsError {
		t.Fatalf("search_runbooks %s failed: %+v", args, result)
	}
	var out mcp.RunbookSearchResult
	if err := json.Unmarshal([]byte(result.Content[0].Text), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// indexedCollection persists the replay incidents and indexes the fixture
// runbooks with the concept embedding server under model.
func indexedCollection(t *testing.T, embedURL, model string) (dir, db string) {
	t.Helper()
	dir, db = copyRunbooks(t), filepath.Join(t.TempDir(), "i.db")
	if code, _, errOut := run(t, "incidents", "--file", "../../testdata/replay.json", "--db", db, "-o", "json"); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := run(t, "docs", "index", "--path", dir, "--db", db, "--embedding-endpoint", embedURL, "--embedding-model", model); code != 0 {
		t.Fatal(errOut)
	}
	return dir, db
}

func TestSearchRunbooksToolHybridLexicalAndFallback(t *testing.T) {
	embed, _ := conceptEmbeddingServer(t)
	dir, db := indexedCollection(t, embed.URL, "concept")
	var stderr bytes.Buffer

	o, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", dir, "--embedding-endpoint", embed.URL, "--embedding-model", "concept")
	if err != nil {
		t.Fatal(err)
	}
	out := searchTool(t, o, `{"query":"memória insuficiente no contêiner","k":10,"target":"Deployment/demo/checkout"}`)
	if out.Mode != "hybrid" || out.EmbeddingModel != "concept" || out.Fallback != "" || len(out.Passages) == 0 || out.Passages[0].Path != "oom-killed.md" || !strings.HasPrefix(out.Passages[0].Heading, "Container OOMKilled") {
		t.Fatalf("unexpected hybrid result: %+v", out)
	}
	if len(out.Passages) > 10 || len(out.SimilarIncidents) == 0 || len(out.SimilarIncidents) > 3 || !strings.Contains(out.SimilarIncidents[0].Resource, "/demo/") {
		t.Fatalf("expected bounded passages and similar incidents from the replay history: %+v", out)
	}
	vector := false
	for _, p := range out.Passages {
		if len([]rune(p.Snippet)) > mcp.MaxPassageRunes {
			t.Fatalf("passage snippet exceeds %d runes: %q", mcp.MaxPassageRunes, p.Snippet)
		}
		for _, s := range p.Signals {
			vector = vector || s == "vector"
		}
	}
	if !vector {
		t.Fatalf("hybrid mode must report vector matches: %+v", out.Passages)
	}
	raw, _ := json.Marshal(out)
	if len(raw) > 8<<10 {
		t.Fatalf("a k=10 response must stay small for small models, got %d bytes", len(raw))
	}

	lexical, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", dir)
	if err != nil {
		t.Fatal(err)
	}
	out = searchTool(t, lexical, `{"query":"OOMKilled memory limit"}`)
	if out.Mode != "lexical" || !strings.Contains(out.Fallback, "no embedding model configured") || len(out.Passages) == 0 || out.Passages[0].Path != "oom-killed.md" {
		t.Fatalf("expected a labelled lexical fallback: %+v", out)
	}

	unindexed, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", dir, "--embedding-endpoint", embed.URL, "--embedding-model", "never-indexed")
	if err != nil {
		t.Fatal(err)
	}
	if out = searchTool(t, unindexed, `{"query":"memory"}`); out.Mode != "lexical" || !strings.Contains(out.Fallback, "no embeddings for this model") {
		t.Fatalf("expected lexical retrieval for a model without vectors: %+v", out)
	}

	embed.Close()
	if out = searchTool(t, o, `{"query":"memory"}`); out.Mode != "lexical" || !strings.Contains(out.Fallback, "embedding endpoint failed") || len(out.Passages) == 0 {
		t.Fatalf("expected a lexical fallback when the endpoint is down: %+v", out)
	}

	empty, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if result := mcp.CallTool(context.Background(), empty, "search_runbooks", json.RawMessage(`{"query":"memory"}`)); !result.IsError || !strings.Contains(result.Content[0].Text, "not indexed") {
		t.Fatalf("expected a not-indexed error: %+v", result)
	}
}

// TestSearchRunbooksToolUsesTheEgressGuardForHostedEmbeddings: a hosted
// embedding endpoint needs the same consent as the CLI, its requests go
// through the egress guard (here a dry run that pseudonymizes names), and a
// denied namespace never reaches it.
func TestSearchRunbooksToolUsesTheEgressGuardForHostedEmbeddings(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	embed, _ := conceptEmbeddingServer(t)
	dir, db := indexedCollection(t, embed.URL, "text-embedding-test")
	hosted := []string{"--incidents-db", db, "--runbooks-path", dir, "--embedding-provider", "openai", "--embedding-model", "text-embedding-test", "--embedding-api-key-env", "K8G_TEST_MODEL_KEY"}

	var stderr bytes.Buffer
	if _, err := buildToolOptions(t, &stderr, hosted...); err == nil || !strings.Contains(err.Error(), "--embedding-allow-external") {
		t.Fatalf("a hosted embedder without consent must be refused: %v", err)
	}

	// Vectors are keyed by model and origin, so the ones indexed through the
	// loopback test server are copied under the hosted origin: the query
	// embedding then has to go through the hosted embedder and its guard.
	copyEmbeddingsToOrigin(t, dir, db, "text-embedding-test", local.Embedder{Provider: local.ProviderOpenAICompatible, Endpoint: "https://api.openai.com/v1", Model: "text-embedding-test"})
	o, err := buildToolOptions(t, &stderr, append(hosted, "--embedding-allow-external", "--model-egress-dry-run")...)
	if err != nil {
		t.Fatal(err)
	}
	out := searchTool(t, o, `{"query":"checkout keeps restarting","target":"Deployment/demo/checkout"}`)
	preview := stderr.String()
	if out.Mode != "lexical" || !strings.Contains(preview, "NOT SENT") || strings.Contains(preview, "checkout") || strings.Contains(preview, cliTestKey) {
		t.Fatalf("expected a pseudonymized dry-run preview and a lexical answer: %+v\n%s", out, preview)
	}

	isolatePolicy(t, `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true,"deniedNamespaces":["demo"]}`)
	stderr.Reset()
	o, err = buildToolOptions(t, &stderr, append(hosted, "--embedding-allow-external", "--model-egress-dry-run")...)
	if err != nil {
		t.Fatal(err)
	}
	out = searchTool(t, o, `{"query":"restarting","target":"Deployment/demo/checkout"}`)
	if out.Mode != "lexical" || !strings.Contains(out.Fallback, "egress policy denies") || strings.Contains(stderr.String(), "NOT SENT") {
		t.Fatalf("a denied namespace must not reach a hosted embedder: %+v\n%s", out, stderr.String())
	}
}

func TestMCPAIFlagValidation(t *testing.T) {
	db := filepath.Join(t.TempDir(), "i.db")
	var stderr bytes.Buffer
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--runbooks-path", t.TempDir()}, "--runbooks-path requires --incidents-db"},
		{[]string{"--embedding-endpoint", "http://127.0.0.1:1", "--embedding-model", "m"}, "require --runbooks-path"},
		{[]string{"--embedding-allow-nonloopback"}, "require --runbooks-path"},
		{[]string{"--ranking"}, "--ranking requires --incidents-db"},
		{[]string{"--ranking-scope", "global"}, "--ranking-scope requires --ranking"},
		{[]string{"--ranking", "--ranking-scope", "everything", "--incidents-db", db}, "within-severity or global"},
		{[]string{"--incidents-db", db, "--runbooks-path", "/nonexistent-dir/runbooks"}, "invalid --runbooks-path"},
		{[]string{"--incidents-db", db, "--runbooks-path", t.TempDir(), "--embedding-endpoint", "https://embeddings.example.com", "--embedding-model", "m"}, ""},
	} {
		_, err := buildToolOptions(t, &stderr, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("args %v: expected an error containing %q, got %v", tc.args, tc.want, err)
		}
	}
	o, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--ranking", "--ranking-scope", "global")
	if err != nil || !o.Ranking || o.RankingScope != "global" || o.RunbookSearch != nil {
		t.Fatalf("expected ranking without runbook search: %+v %v", o, err)
	}
	o, err = buildToolOptions(t, &stderr)
	if err != nil || o.Ranking || o.RunbookSearch != nil {
		t.Fatalf("defaults must leave every AI tool option off: %+v %v", o, err)
	}
}

// TestMCPServeHTTPAcceptsTheModelProfileFlags: serve-http registers its own
// copy of the shared model flags.
func TestMCPServeHTTPAcceptsTheModelProfileFlags(t *testing.T) {
	code, _, errOut := run(t, "mcp", "serve-http", "--model-config", "/nonexistent/models.json", "--runbooks-path", t.TempDir())
	if code != 2 || strings.Contains(errOut, "unknown flag") {
		t.Fatalf("expected a validation error, not an unknown flag: %d %s", code, errOut)
	}
}

// copyEmbeddingsToOrigin stores every vector of model in db's runbook
// collection again under the store key embedder would use.
func copyEmbeddingsToOrigin(t *testing.T, dir, db, model string, embedder local.Embedder) {
	t.Helper()
	ctx := context.Background()
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, err := runbookdocs.CollectionID(dir)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := store.RunbookEmbeddingModels(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	copied := 0
	for _, stat := range stats {
		if !strings.HasPrefix(stat.Model, model+"@") {
			continue
		}
		vectors, err := store.RunbookEmbeddings(ctx, id, stat.Model)
		if err != nil {
			t.Fatal(err)
		}
		rows := make([]incidentstore.RunbookEmbedding, 0, len(vectors))
		for _, v := range vectors {
			rows = append(rows, v)
		}
		if err := store.UpsertRunbookEmbeddings(ctx, id, sourceFrom(&embedder).storeKey(), rows); err != nil {
			t.Fatal(err)
		}
		copied += len(rows)
	}
	if copied == 0 {
		t.Fatalf("no %s vectors to copy", model)
	}
}
