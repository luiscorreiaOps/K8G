package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

const (
	maxEvalFileBytes = 1 << 20
	maxEvalQueries   = 500
	maxEvalRelevant  = 50
	evalDepth        = 20
)

// evalQuery is one labeled query: the relevant documents are relative
// paths inside the collection, as 'docs search' reports them.
type evalQuery struct {
	Query    string   `json:"query"`
	Relevant []string `json:"relevant"`
}

type evalFile struct {
	Queries []evalQuery `json:"queries"`
}

type evalMode struct {
	Mode string `json:"mode"`
	rag.Metrics
}

type evalQueryResult struct {
	Query    string         `json:"query"`
	Relevant []string       `json:"relevant"`
	Rank     map[string]int `json:"firstRelevantRank"`
}

type evalReport struct {
	K        int               `json:"k"`
	Queries  int               `json:"queries"`
	Modes    []evalMode        `json:"modes"`
	Notes    []string          `json:"notes,omitempty"`
	PerQuery []evalQueryResult `json:"perQuery"`
}

func loadEvalQueries(path string) ([]evalQuery, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxEvalFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEvalFileBytes {
		return nil, fmt.Errorf("query file exceeds %d bytes", maxEvalFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var file evalFile
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("invalid query file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid query file: trailing data")
	}
	if len(file.Queries) == 0 || len(file.Queries) > maxEvalQueries {
		return nil, fmt.Errorf("query file must hold 1 to %d queries", maxEvalQueries)
	}
	for i, q := range file.Queries {
		if strings.TrimSpace(q.Query) == "" || len(q.Query) > 512 || len(strings.Fields(q.Query)) > 32 {
			return nil, fmt.Errorf("query %d must be 1 to 512 bytes and at most 32 terms", i+1)
		}
		if len(q.Relevant) == 0 || len(q.Relevant) > maxEvalRelevant {
			return nil, fmt.Errorf("query %d must list 1 to %d relevant document paths", i+1, maxEvalRelevant)
		}
	}
	return file.Queries, nil
}

// evaluateCollection ranks documents for every query in three ways and
// scores each ranking against the labels: "lexical" is the legacy
// whole-document term-frequency search, "bm25" is the hybrid pipeline
// without vectors and "hybrid" adds embedding similarity when available.
func evaluateCollection(ctx context.Context, store *incidentstore.Store, collectionID string, queries []evalQuery, source *embeddingSource, k int, log *logx.Logger) (evalReport, error) {
	report := evalReport{K: k, Queries: len(queries)}
	model := ""
	if source.enabled() {
		model = source.model
	}
	ri, err := loadRunbookIndex(ctx, store, collectionID, source, log)
	if err != nil {
		return report, err
	}
	var queryVectors [][]float32
	switch {
	case !source.enabled():
		report.Notes = append(report.Notes, "hybrid omitted: no embedding endpoint configured")
	case !ri.index.HasVectors():
		report.Notes = append(report.Notes, "hybrid omitted: the collection has no embeddings for "+model)
	default:
		inputs := make([]string, len(queries))
		for i, q := range queries {
			inputs[i] = embeddingInput(ctx, q.Query)
		}
		vectors, err := source.embedder.Embed(ctx, inputs)
		if err != nil {
			return report, fmt.Errorf("cannot embed evaluation queries: %w", err)
		}
		if len(vectors) != len(queries) || len(vectors[0]) != ri.index.Dimensions() {
			return report, errors.New("query embedding dimensions differ from the indexed vectors; reindex the collection")
		}
		queryVectors = vectors
	}
	modes := []string{"lexical", "bm25"}
	if queryVectors != nil {
		modes = append(modes, "hybrid")
	}
	rankings := make(map[string][][]string, len(modes))
	relevant := make([]map[string]bool, len(queries))
	for i, q := range queries {
		relevant[i] = make(map[string]bool, len(q.Relevant))
		for _, p := range q.Relevant {
			relevant[i][p] = true
		}
		result := evalQueryResult{Query: q.Query, Relevant: q.Relevant, Rank: make(map[string]int, len(modes))}
		for _, mode := range modes {
			var paths []string
			switch mode {
			case "lexical":
				docs, err := store.SearchRunbookDocuments(ctx, collectionID, q.Query, evalDepth)
				if err != nil {
					return report, err
				}
				for _, d := range docs {
					paths = append(paths, d.Path)
				}
			default:
				var vector []float32
				if mode == "hybrid" {
					vector = queryVectors[i]
				}
				hits, err := ri.search(ctx, store, collectionID, hybridRequest{query: q.Query, vector: vector, limit: evalDepth, maxPerGroup: 1})
				if err != nil {
					return report, err
				}
				for _, h := range hits {
					paths = append(paths, h.Path)
				}
			}
			rankings[mode] = append(rankings[mode], paths)
			result.Rank[mode] = 0
			for rank, p := range paths {
				if relevant[i][p] {
					result.Rank[mode] = rank + 1
					break
				}
			}
		}
		report.PerQuery = append(report.PerQuery, result)
	}
	for _, mode := range modes {
		report.Modes = append(report.Modes, evalMode{Mode: mode, Metrics: rag.Evaluate(rankings[mode], relevant, k)})
	}
	return report, nil
}

func runbookDocsEvalCommand(out io.Writer, output *string) *cobra.Command {
	var root, dbPath, queriesPath string
	var k int
	ef := &embeddingFlags{}
	cmd := &cobra.Command{
		Use:   "eval",
		Short: "Measure how well search finds the right runbooks",
		Long: `Run every query of a labeled query file against an indexed runbook
directory and report, for each search mode, how often the runbooks you
marked as relevant come back near the top: recall@k, MRR and nDCG@k.

Use it to check a new runbook layout, an embedding model or a change to
your runbooks before relying on them during incidents. Three rankings are
compared: lexical (whole documents by keyword), bm25 (hybrid search
without embeddings) and hybrid (with embeddings, when an embedding model
is given and the directory was indexed with it).

The query file looks like:
  {"queries":[{"query":"pod keeps restarting","relevant":["crash-loop.md"]}]}

Output is a table, or JSON with -o json.

See docs/ai/rag.md.`,
		Example: `# Compare lexical and BM25 ranking
k8g docs eval --path ./runbooks --db incidents.db --queries queries.json

# Include hybrid ranking with a local embedding model, top 3
k8g docs eval --path ./runbooks --db incidents.db --queries queries.json \
  --k 3 --embedding-endpoint http://127.0.0.1:11434 \
  --embedding-model bge-m3`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if root == "" || dbPath == "" || queriesPath == "" {
				return fail(2, "docs eval requires --path, --db and --queries")
			}
			if k < 1 || k > evalDepth {
				return fail(2, fmt.Sprintf("--k must be between 1 and %d", evalDepth))
			}
			if *output == "yaml" {
				return fail(2, "docs eval supports -o table or -o json")
			}
			defer ef.setup.close()
			embedder, err := ef.build(indexEmbeddingTimeout)
			if err != nil {
				return fail(2, err.Error())
			}
			queries, err := loadEvalQueries(queriesPath)
			if err != nil {
				return fail(2, err.Error())
			}
			collectionID, err := runbookdocs.CollectionID(root)
			if err != nil {
				return fail(2, "invalid Markdown collection path: "+err.Error())
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			report, err := evaluateCollection(cmd.Context(), store, collectionID, queries, sourceFrom(embedder), k, logFor(cmd, "docs-eval"))
			if err != nil {
				return fail(1, "cannot evaluate retrieval: "+err.Error())
			}
			if *output == "json" {
				return json.NewEncoder(evidence.JSONWriter(out)).Encode(report)
			}
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintf(w, "MODE\tQUERIES\tRECALL@%d\tMRR\tNDCG@%d\n", k, k)
			for _, m := range report.Modes {
				fmt.Fprintf(w, "%s\t%d\t%.3f\t%.3f\t%.3f\n", m.Mode, m.Queries, m.RecallAtK, m.MRR, m.NDCGAtK)
			}
			for _, n := range report.Notes {
				fmt.Fprintf(w, "Note: %s\n", n)
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Runbook directory, exactly as given to 'docs index'")
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite incidents database the runbooks were indexed into")
	cmd.Flags().StringVar(&queriesPath, "queries", "", "JSON file of queries, each with the runbook paths that should match (see above)")
	cmd.Flags().IntVar(&k, "k", 5, "How many top results recall@k and nDCG@k look at")
	ef.register(cmd, "optional: adds the hybrid ranking")
	return cmd
}
