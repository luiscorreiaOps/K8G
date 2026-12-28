package rag

import (
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestTokenizeKeepsKubernetesIdentifiersWholeAndSplit(t *testing.T) {
	got := Tokenize("Pod pod.oom-killed in kube-system: CrashLoopBackOff on Deployment/payments/api")
	for _, want := range []string{"pod.oom-killed", "pod", "oom", "killed", "kube-system", "kube", "system", "crashloopbackoff", "crash", "loop", "back", "off", "deployment", "payment", "api"} {
		if !slices.Contains(got, want) {
			t.Errorf("Tokenize omitted %q: %v", want, got)
		}
	}
	for _, unwanted := range []string{"in", "on", "deployment/payments/api", ":"} {
		if slices.Contains(got, unwanted) {
			t.Errorf("Tokenize kept %q: %v", unwanted, got)
		}
	}
}

func TestTokenizeFoldsPortugueseAndDropsStopwords(t *testing.T) {
	got := Tokenize("A memória do contêiner está insuficiente e os reinícios")
	want := []string{"memoria", "conteiner", "insuficiente", "reinicio"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Tokenize = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(Tokenize("MEMÓRIA"), Tokenize("memoria")) {
		t.Fatal("folding must make accented and unaccented forms equal")
	}
}

// Decomposed (NFD) accents are a letter followed by a combining mark. The
// mark used to end the word, so "memo\u0301ria" became "memo" and "ria".
func TestTokenizeFoldsDecomposedAccents(t *testing.T) {
	composed := Tokenize("A memória do contêiner está insuficiente e os reinícios")
	decomposed := Tokenize("A memo\u0301ria do conte\u0302iner esta\u0301 insuficiente e os reini\u0301cios")
	if !reflect.DeepEqual(decomposed, composed) {
		t.Fatalf("decomposed text tokenized as %v, precomposed as %v", decomposed, composed)
	}
	if got := Tokenize("MEMO\u0301RIA"); !reflect.DeepEqual(got, []string{"memoria"}) {
		t.Fatalf("Tokenize(upper-case NFD) = %v", got)
	}
	if got := Fold("c\u0327a\u0303o"); got != "cao" {
		t.Fatalf("Fold must drop combining marks: %q", got)
	}
}

// The embedded text includes the title, so a chunk whose body is unchanged
// but whose title changed (a renamed document without an H1) must not reuse
// its vector.
func TestChunkContentHashCoversSearchText(t *testing.T) {
	doc := SourceDocument{ID: "d", Path: "a.md", Title: "a.md", ContentHash: strings.Repeat("a", 64), Content: "Restart the pod.\n"}
	before := ChunkDocument(doc)
	doc.Path, doc.Title = "b.md", "b.md"
	after := ChunkDocument(doc)
	if len(before) != 1 || len(after) != 1 || before[0].ID != after[0].ID {
		t.Fatalf("fixture: one chunk with a stable ID expected: %+v %+v", before, after)
	}
	if before[0].ContentHash == after[0].ContentHash {
		t.Fatal("a title change must change the content hash of the embedded text")
	}
}

func TestTokenizeTrimsTrailingPunctuationAndBoundsOutput(t *testing.T) {
	if got := Tokenize("restarts. kube-system- v1.2"); !slices.Contains(got, "restart") || !slices.Contains(got, "kube-system") || !slices.Contains(got, "v1.2") {
		t.Fatalf("unexpected tokens %v", got)
	}
	if got := Tokenize(strings.Repeat("word ", MaxTokensPerText+10)); len(got) != MaxTokensPerText {
		t.Fatalf("expected %d tokens, got %d", MaxTokensPerText, len(got))
	}
}

func TestChunkDocumentFollowsHeadingsAndCitations(t *testing.T) {
	content := "Intro line before headings.\n\n# Runbook\n\nTop text.\n\n## Checks\n\nCheck one.\n\n### Deep\n\nDeep text.\n\n## Fix\n\nFix text.\n"
	chunks := ChunkDocument(SourceDocument{ID: "doc", Path: "ops/r.md", Title: "Runbook", ContentHash: strings.Repeat("a", 64), Content: content})
	var citations []string
	for _, c := range chunks {
		citations = append(citations, c.Citation())
	}
	want := []string{"ops/r.md", "ops/r.md#Runbook", "ops/r.md#Runbook > Checks", "ops/r.md#Runbook > Checks > Deep", "ops/r.md#Runbook > Fix"}
	if !reflect.DeepEqual(citations, want) {
		t.Fatalf("citations = %v, want %v", citations, want)
	}
	for i, c := range chunks {
		if c.Ordinal != i || len(c.ID) != 64 || len(c.ContentHash) != 64 {
			t.Fatalf("chunk %d has unexpected identity: %+v", i, c)
		}
	}
	again := ChunkDocument(SourceDocument{ID: "doc", Path: "ops/r.md", Title: "Runbook", ContentHash: strings.Repeat("a", 64), Content: content})
	if !reflect.DeepEqual(chunks, again) {
		t.Fatal("chunking must be deterministic")
	}
	other := ChunkDocument(SourceDocument{ID: "doc", Path: "ops/r.md", Title: "Runbook", ContentHash: strings.Repeat("b", 64), Content: content})
	if other[0].ID == chunks[0].ID {
		t.Fatal("chunk IDs must change with the document content hash")
	}
}

func TestChunkDocumentIgnoresHeadingsInsideFencesAndKeepsFencesWhole(t *testing.T) {
	fence := "```sh\n# not a heading\n" + strings.Repeat("echo line\n", 60) + "```"
	content := "# Doc\n\n" + strings.Repeat("Prose sentence here. ", 40) + "\n\n" + fence + "\n\nAfter the fence.\n"
	chunks := ChunkDocument(SourceDocument{ID: "d", Path: "d.md", Title: "Doc", ContentHash: strings.Repeat("c", 64), Content: content})
	foundFence := false
	for _, c := range chunks {
		if len(c.HeadingPath) != 1 || c.HeadingPath[0] != "Doc" {
			t.Fatalf("fenced comment was treated as a heading: %v", c.HeadingPath)
		}
		if strings.Contains(c.Text, "```sh") {
			foundFence = true
			if !strings.Contains(c.Text, "# not a heading") || strings.Count(c.Text, "echo line") != 60 || !strings.Contains(c.Text, "echo line\n```") {
				t.Fatalf("fenced block was split: %q", c.Text)
			}
		}
	}
	if !foundFence || len(chunks) < 2 {
		t.Fatalf("expected the fence in its own chunk among several, got %d chunks", len(chunks))
	}
}

func TestChunkDocumentSizesAndOverlap(t *testing.T) {
	var paragraphs []string
	for i := range 30 {
		paragraphs = append(paragraphs, "Paragraph "+strconv.Itoa(i)+" "+strings.Repeat("alpha beta gamma ", 12))
	}
	content := "# Long\n\n" + strings.Join(paragraphs, "\n\n")
	chunks := ChunkDocument(SourceDocument{ID: "d", Path: "d.md", Title: "Long", ContentHash: strings.Repeat("d", 64), Content: content})
	if len(chunks) < 4 {
		t.Fatalf("expected several chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if len(c.Text) > MaxChunkBytes {
			t.Fatalf("chunk %d has %d bytes, above %d", i, len(c.Text), MaxChunkBytes)
		}
		if i > 0 && !strings.HasPrefix(c.Text, "... ") {
			t.Fatalf("chunk %d does not start with overlap: %q", i, c.Text[:40])
		}
		if i < len(chunks)-1 && len(c.Text) < TargetChunkBytes/2 {
			t.Fatalf("chunk %d is unexpectedly small: %d bytes", i, len(c.Text))
		}
	}
}

func TestChunkDocumentSplitsOversizedParagraphs(t *testing.T) {
	content := "# P\n\n" + strings.Repeat("word ", 1000)
	chunks := ChunkDocument(SourceDocument{ID: "d", Path: "d.md", Title: "P", ContentHash: strings.Repeat("e", 64), Content: content})
	for _, c := range chunks {
		if len(c.Text) > MaxChunkBytes {
			t.Fatalf("oversized chunk of %d bytes", len(c.Text))
		}
	}
	if len(chunks) < 4 {
		t.Fatalf("expected the paragraph to be split, got %d chunks", len(chunks))
	}
}

func TestBM25MatchesReferenceFormula(t *testing.T) {
	docs := [][]string{{"oom", "memory", "memory"}, {"dns", "coredns"}, {"memory", "limit", "request", "node"}}
	idx := NewBM25(docs)
	scores := idx.Scores([]string{"memory", "memory", "absent"})
	avg := 9.0 / 3.0
	idf := math.Log(1 + (3-2+0.5)/(2+0.5))
	want0 := idf * 2 * (BM25K1 + 1) / (2 + BM25K1*(1-BM25B+BM25B*3/avg))
	want2 := idf * 1 * (BM25K1 + 1) / (1 + BM25K1*(1-BM25B+BM25B*4/avg))
	if math.Abs(scores[0]-want0) > 1e-12 || scores[1] != 0 || math.Abs(scores[2]-want2) > 1e-12 {
		t.Fatalf("scores = %v, want [%v 0 %v]", scores, want0, want2)
	}
	if NewBM25(nil).Scores([]string{"x"}) == nil {
		t.Fatal("empty index must return an empty, non-nil score slice")
	}
}

func TestVectorNormalizeEncodeDecode(t *testing.T) {
	v, err := Normalize([]float32{3, 4})
	if err != nil || math.Abs(float64(v[0])-0.6) > 1e-6 || math.Abs(Dot(v, v)-1) > 1e-6 {
		t.Fatalf("Normalize = %v, %v", v, err)
	}
	for _, bad := range [][]float32{nil, {0, 0}, {float32(math.NaN())}, {float32(math.Inf(1))}, make([]float32, MaxDimensions+1)} {
		if _, err := Normalize(bad); err == nil {
			t.Fatalf("Normalize accepted %v", bad)
		}
	}
	decoded, err := DecodeVector(EncodeVector(v), 2)
	if err != nil || !reflect.DeepEqual(decoded, v) {
		t.Fatalf("round trip = %v, %v", decoded, err)
	}
	if _, err := DecodeVector(EncodeVector(v), 3); err == nil {
		t.Fatal("DecodeVector accepted a dimension mismatch")
	}
	if _, err := DecodeVector(EncodeVector([]float32{float32(math.NaN())}), 1); err == nil {
		t.Fatal("DecodeVector accepted NaN")
	}
}

func TestSearchFusesWithReciprocalRankFusion(t *testing.T) {
	items := []Item{
		{ID: "a", Group: "doc1", Text: "memory limit oom", Vector: []float32{1, 0}},
		{ID: "b", Group: "doc2", Text: "dns coredns", Vector: []float32{0, 1}},
		{ID: "c", Group: "doc3", Text: "unrelated text", Vector: []float32{0.6, 0.8}},
	}
	ix, err := NewIndex(items)
	if err != nil {
		t.Fatal(err)
	}
	results := ix.Search(Query{Text: "memory", Vector: []float32{0, 1}, Limit: 3})
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %+v", results)
	}
	byID := map[string]Result{}
	for _, r := range results {
		byID[r.Item.ID] = r
	}
	a, b, c := byID["a"], byID["b"], byID["c"]
	if a.BM25Rank != 1 || a.VectorRank != 3 || b.BM25Rank != 0 || b.VectorRank != 1 || c.VectorRank != 2 {
		t.Fatalf("unexpected rank breakdown: %+v", results)
	}
	wantA := 1.0/(RRFK+1) + 1.0/(RRFK+3)
	if math.Abs(a.Score-wantA) > 1e-12 {
		t.Fatalf("fused score of a = %v, want %v", a.Score, wantA)
	}
	if results[0].Item.ID != "a" {
		t.Fatalf("expected the item in both lists first, got %+v", results[0])
	}
}

func TestSearchEntityBoostAndDiversity(t *testing.T) {
	items := []Item{
		{ID: "1", Group: "doc1", Text: "restart restart restart"},
		{ID: "2", Group: "doc1", Text: "restart restart"},
		{ID: "3", Group: "doc1", Text: "restart"},
		{ID: "4", Group: "doc2", Text: "restart policy"},
		{ID: "5", Group: "doc3", Text: "linked runbook without the term"},
	}
	ix, err := NewIndex(items)
	if err != nil {
		t.Fatal(err)
	}
	results := ix.Search(Query{Text: "restart", Limit: 10, MaxPerGroup: 2})
	perGroup := map[string]int{}
	for _, r := range results {
		perGroup[r.Item.Group]++
	}
	if perGroup["doc1"] != 2 || perGroup["doc3"] != 0 {
		t.Fatalf("diversity cap not applied: %v", perGroup)
	}
	boosted := ix.Search(Query{Text: "restart", BoostGroups: []string{"doc3"}, Limit: 10, MaxPerGroup: 1})
	found := false
	for _, r := range boosted {
		if r.Item.Group == "doc3" {
			found = r.BoostRank == 1 && r.BM25Rank == 0
		}
	}
	if !found {
		t.Fatalf("entity-linked document missing from boosted results: %+v", boosted)
	}
	if _, err := NewIndex([]Item{{Vector: []float32{1}}, {Vector: []float32{1, 0}}}); err == nil {
		t.Fatal("NewIndex accepted mixed vector dimensions")
	}
}

func TestSearchWithoutVectorIsLexicalOnly(t *testing.T) {
	ix, err := NewIndex([]Item{{ID: "a", Group: "a", Text: "oom memory", Vector: []float32{1, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range [][]float32{nil, {1, 0, 0}} {
		r := ix.Search(Query{Text: "memory", Vector: v})
		if len(r) != 1 || r[0].VectorRank != 0 || r[0].BM25Rank != 1 {
			t.Fatalf("expected a lexical-only hit, got %+v", r)
		}
	}
}

func TestMetrics(t *testing.T) {
	relevant := map[string]bool{"a": true, "c": true}
	ranked := []string{"b", "a", "d", "c"}
	if got := RecallAtK(ranked, relevant, 2); got != 0.5 {
		t.Fatalf("recall@2 = %v", got)
	}
	if got := RecallAtK(ranked, relevant, 4); got != 1 {
		t.Fatalf("recall@4 = %v", got)
	}
	if got := ReciprocalRank(ranked, relevant); got != 0.5 {
		t.Fatalf("RR = %v", got)
	}
	wantNDCG := (1/math.Log2(3) + 1/math.Log2(5)) / (1 + 1/math.Log2(3))
	if got := NDCGAtK(ranked, relevant, 4); math.Abs(got-wantNDCG) > 1e-12 {
		t.Fatalf("nDCG@4 = %v, want %v", got, wantNDCG)
	}
	if got := NDCGAtK([]string{"a", "c"}, relevant, 2); math.Abs(got-1) > 1e-12 {
		t.Fatalf("ideal nDCG = %v", got)
	}
	m := Evaluate([][]string{ranked, {"x"}}, []map[string]bool{relevant, {"y": true}}, 4)
	if m.Queries != 2 || m.RecallAtK != 0.5 || m.MRR != 0.25 {
		t.Fatalf("Evaluate = %+v", m)
	}
}

func TestSnippetStripsControlsRedactsAndCaps(t *testing.T) {
	got := Snippet("line one\nline\x1b[31m two\u200b AKIA"+"ABCDEFGHIJKLMNOP "+strings.Repeat("x", 500), 100)
	if strings.ContainsAny(got, "\n\x1b\u200b") || strings.Contains(got, "AKIA") || len([]rune(got)) > 100 {
		t.Fatalf("unsafe snippet %q", got)
	}
	if !strings.HasPrefix(got, "line one line[31m two [redacted:aws-access-key]") {
		t.Fatalf("unexpected snippet %q", got)
	}
}
