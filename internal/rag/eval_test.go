package rag_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/rag/ragtest"
)

const fixture = "../../testdata/rag-eval"

type labeled struct {
	Query    string   `json:"query"`
	Relevant []string `json:"relevant"`
}

func loadFixture(t *testing.T) ([]rag.Chunk, []labeled) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(fixture, "runbooks", "*.md"))
	if err != nil || len(paths) < 10 {
		t.Fatalf("fixture runbooks missing: %v %v", paths, err)
	}
	sort.Strings(paths)
	var chunks []rag.Chunk
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		rel := filepath.Base(p)
		chunks = append(chunks, rag.ChunkDocument(rag.SourceDocument{ID: rel, Path: rel, Title: rel, ContentHash: hex.EncodeToString(sum[:]), Content: string(raw)})...)
	}
	raw, err := os.ReadFile(filepath.Join(fixture, "queries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Queries []labeled `json:"queries"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Queries) < 15 {
		t.Fatalf("expected at least 15 labeled queries, got %d", len(file.Queries))
	}
	return chunks, file.Queries
}

// TestHybridIsAtLeastAsGoodAsLexicalOnFixture runs the labeled fixture with
// a deterministic concept embedder. The Portuguese and paraphrased queries
// share no terms with the English runbooks, so only fusion with vector
// similarity can find them; the English keyword queries must not regress.
func TestHybridIsAtLeastAsGoodAsLexicalOnFixture(t *testing.T) {
	chunks, queries := loadFixture(t)
	items := make([]rag.Item, len(chunks))
	for i, c := range chunks {
		items[i] = rag.Item{ID: c.ID, Group: c.Path, Text: c.SearchText(), Vector: ragtest.ConceptEmbed(c.SearchText())}
	}
	ix, err := rag.NewIndex(items)
	if err != nil {
		t.Fatal(err)
	}
	const k = 3
	var lexical, hybrid [][]string
	relevant := make([]map[string]bool, len(queries))
	for i, q := range queries {
		relevant[i] = map[string]bool{}
		for _, r := range q.Relevant {
			relevant[i][r] = true
		}
		lexical = append(lexical, rag.Groups(ix.Search(rag.Query{Text: q.Query, Limit: 10, MaxPerGroup: 1})))
		hybrid = append(hybrid, rag.Groups(ix.Search(rag.Query{Text: q.Query, Vector: ragtest.ConceptEmbed(q.Query), Limit: 10, MaxPerGroup: 1})))
		if rag.ReciprocalRank(hybrid[i], relevant[i]) < rag.ReciprocalRank(lexical[i], relevant[i]) {
			t.Errorf("hybrid ranks %q worse than lexical: %v vs %v", q.Query, hybrid[i], lexical[i])
		}
	}
	lm := rag.Evaluate(lexical, relevant, k)
	hm := rag.Evaluate(hybrid, relevant, k)
	t.Logf("lexical: %+v", lm)
	t.Logf("hybrid:  %+v", hm)
	if hm.RecallAtK < lm.RecallAtK || hm.MRR < lm.MRR || hm.NDCGAtK < lm.NDCGAtK {
		t.Fatalf("hybrid regressed: lexical %+v, hybrid %+v", lm, hm)
	}
	if hm.MRR <= lm.MRR {
		t.Fatalf("expected hybrid to improve MRR on the multilingual queries: lexical %+v, hybrid %+v", lm, hm)
	}
	if hm.RecallAtK < 0.9 {
		t.Fatalf("hybrid recall@%d unexpectedly low: %+v", k, hm)
	}
}
