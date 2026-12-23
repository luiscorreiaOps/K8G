package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/genericwebhook"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

func runbookDocsCommand(out, errOut io.Writer, output *string) *cobra.Command {
	cmd := &cobra.Command{Use: "docs", Short: "Index and search explicitly selected local Markdown runbooks"}
	cmd.AddCommand(runbookDocsIndexCommand(out), runbookDocsSearchCommand(out, output), runbookDocsEvalCommand(out, output), runbookDocsFindEntityCommand(out), runbookDocsReindexWebhookSecretCommand(out), runbookDocsReindexWebhookServeCommand(out, errOut))
	return cmd
}

// reindexRunbookDocs loads root and atomically replaces its collection and
// retrieval chunks in dbPath. It is shared by "docs index" and "docs
// reindex-webhook-serve" so both apply the same bounds and entity-link
// extraction. Embeddings of unchanged chunks are kept; changed chunks stay
// without a vector until the next "docs index --embedding-model".
func reindexRunbookDocs(ctx context.Context, root, dbPath string) (collectionID string, documents int, err error) {
	summary, err := indexRunbookCollection(ctx, root, dbPath, nil, logx.From(ctx))
	if err != nil {
		return "", 0, err
	}
	return summary.CollectionID, summary.Documents, nil
}

func runbookDocsIndexCommand(out io.Writer) *cobra.Command {
	var root, dbPath string
	ef := &embeddingFlags{}
	cmd := &cobra.Command{
		Use:   "index",
		Short: "Replace one local Markdown runbook collection in the incidents database",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if root == "" || dbPath == "" {
				return fail(2, "docs index requires --path and --db")
			}
			defer ef.setup.close()
			embedder, err := ef.build(indexEmbeddingTimeout)
			if err != nil {
				return fail(2, err.Error())
			}
			summary, err := indexRunbookCollection(cmd.Context(), root, dbPath, sourceFrom(embedder), logFor(cmd, "docs-index"))
			if err != nil {
				return fail(1, "cannot index Markdown collection: "+err.Error())
			}
			return json.NewEncoder(out).Encode(summary)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Local directory containing trusted-to-index Markdown reference files")
	cmd.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database; indexed Markdown content is stored here")
	ef.register(cmd, "optional: embed changed chunks for hybrid retrieval")
	return cmd
}

func runbookDocsFindEntityCommand(out io.Writer) *cobra.Command {
	var root, dbPath, kind, namespace, name string
	var limit int
	cmd := &cobra.Command{
		Use:   "find-entity",
		Short: "Find indexed runbooks that reference a specific Kubernetes resource (Kind/name)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if root == "" || dbPath == "" || kind == "" || name == "" {
				return fail(2, "docs find-entity requires --path, --db, --kind and --name")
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
			results, err := store.FindRunbookDocumentsByEntity(cmd.Context(), collectionID, kind, namespace, name, limit)
			if err != nil {
				return fail(1, "cannot find indexed runbooks: "+err.Error())
			}
			return json.NewEncoder(out).Encode(results)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Same local collection directory passed to 'docs index'")
	cmd.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database")
	cmd.Flags().StringVar(&kind, "kind", "", "Kubernetes Kind to search for, e.g. Deployment")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Optional namespace; matches namespace-less links too")
	cmd.Flags().StringVar(&name, "name", "", "Resource name to search for")
	cmd.Flags().IntVar(&limit, "limit", 5, "Maximum ranked documents to return (capped at 20)")
	return cmd
}

func runbookDocsReindexWebhookSecretCommand(out io.Writer) *cobra.Command {
	var secretPath string
	cmd := &cobra.Command{Use: "reindex-webhook-secret", Short: "Create a new private docs-reindex-webhook HMAC secret file without printing it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if secretPath == "" {
			return fail(2, "reindex-webhook-secret requires --file")
		}
		if err := localapi.GenerateToken(secretPath); err != nil {
			return fail(1, "cannot create secret file: "+err.Error())
		}
		_, err := fmt.Fprintf(out, "Created private docs-reindex-webhook secret file %q\n", secretPath)
		return err
	}}
	cmd.Flags().StringVar(&secretPath, "file", "", "New secret JSON file (0600), never overwritten")
	return cmd
}

// runbookDocsReindexWebhookServeCommand reuses internal/genericwebhook
// (signature, replay protection, rate limiting) so an external change
// signal, such as a GitOps post-sync hook or a CI job, can trigger a
// reindex. --path and --db are fixed by the operator, never by the caller,
// so a compromised sender can at most re-trigger this one collection.
func runbookDocsReindexWebhookServeCommand(out, errOut io.Writer) *cobra.Command {
	var credential, address, root, dbPath string
	var allowNonLoopback bool
	var rateLimit int
	var rateLimitWindow, timeout time.Duration
	serve := &cobra.Command{Use: "reindex-webhook-serve", Short: "Receive a signed, replay-protected, rate-limited change signal and reindex one local Markdown collection", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if credential == "" {
			return fail(2, "reindex-webhook-serve requires explicit --secret-file")
		}
		if root == "" || dbPath == "" {
			return fail(2, "reindex-webhook-serve requires --path and --db")
		}
		tok, err := localapi.LoadToken(credential)
		if err != nil {
			return fail(2, err.Error())
		}
		secret, err := hex.DecodeString(tok)
		if err != nil {
			return fail(2, "secret file does not contain a valid hex secret: "+err.Error())
		}
		log := logFor(cmd, "docs-reindex")
		handle := func(ctx context.Context, event string, data json.RawMessage) error {
			collectionID, documents, err := reindexRunbookDocs(ctx, root, dbPath)
			if err != nil {
				log.Errorf("event %q accepted, reindex failed: %s", event, err)
				return err
			}
			log.Infof("event %q accepted, reindexed collection %s (%d documents)", event, collectionID, documents)
			return nil
		}
		handler, err := genericwebhook.New(genericwebhook.Options{Secret: secret, Handle: handle, Timeout: timeout, RateLimit: rateLimit, RateLimitWindow: rateLimitWindow, Logger: log})
		if err != nil {
			return fail(2, err.Error())
		}
		return runLogged(cmd, log, "docs reindex-webhook-serve", []logx.Field{logx.F("listen", address), logx.F("collection", root), logx.F("db", dbPath), logx.F("timeout", timeout), logx.F("rate limit", fmt.Sprintf("%d per %s per source", rateLimit, rateLimitWindow))}, func() error {
			if err := genericwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, func(a string) { log.Infof("Authenticated docs-reindex webhook receiver listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Private docs-reindex-webhook HMAC secret file (see 'k8g docs reindex-webhook-secret')")
	serve.Flags().StringVar(&root, "path", "", "Local directory containing trusted-to-index Markdown reference files; fixed for this server's lifetime, never caller-supplied")
	serve.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database to reindex into")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8100", "Literal IP and port (loopback unless --allow-nonloopback-bind)")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; signature verification, replay protection and rate limiting still apply, but reachability itself is no longer restricted to loopback -- use with a service mesh sidecar, your own NetworkPolicy, or an explicitly routable listenAddress")
	serve.Flags().IntVar(&rateLimit, "rate-limit", genericwebhook.DefaultRateLimit, "Maximum accepted requests per remote address per --rate-limit-window")
	serve.Flags().DurationVar(&rateLimitWindow, "rate-limit-window", genericwebhook.DefaultRateLimitWindow, "Rolling window --rate-limit is measured over")
	serve.Flags().DurationVar(&timeout, "reindex-timeout", 30*time.Second, "Maximum time a single reindex may take")
	return serve
}

func runbookDocsSearchCommand(out io.Writer, output *string) *cobra.Command {
	var root, dbPath, query, mode, kind, namespace, name string
	var limit, maxPerDocument int
	ef := &embeddingFlags{}
	cmd := &cobra.Command{
		Use:   "search",
		Short: "Search one previously indexed local Markdown collection",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if root == "" || dbPath == "" || query == "" {
				return fail(2, "docs search requires --path, --db and --query")
			}
			if mode != "lexical" && mode != "hybrid" {
				return fail(2, "--mode must be lexical or hybrid")
			}
			if mode == "lexical" && (ef.configured() || kind != "" || name != "" || cmd.Flags().Changed("max-per-document")) {
				return fail(2, "--embedding-*, --kind, --name and --max-per-document require --mode hybrid")
			}
			if (kind == "") != (name == "") || (namespace != "" && kind == "") {
				return fail(2, "--kind and --name go together; --namespace requires them")
			}
			if maxPerDocument < 1 || maxPerDocument > 20 {
				return fail(2, "--max-per-document must be between 1 and 20")
			}
			if len(query) > 512 {
				return fail(2, "--query exceeds 512 bytes")
			}
			defer ef.setup.close()
			embedder, err := ef.build(queryEmbeddingTimeout)
			if err != nil {
				return fail(2, err.Error())
			}
			table := cmd.Flags().Changed("output") && *output == "table"
			if cmd.Flags().Changed("output") && *output == "yaml" {
				return fail(2, "docs search supports -o json or -o table")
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
			if mode == "lexical" {
				results, err := store.SearchRunbookDocuments(cmd.Context(), collectionID, query, limit)
				if err != nil {
					return fail(1, "cannot search indexed runbooks: "+err.Error())
				}
				if table {
					return writeLexicalTable(out, results)
				}
				return json.NewEncoder(out).Encode(results)
			}
			var entity *entityRef
			if kind != "" {
				entity = &entityRef{kind: kind, namespace: namespace, name: name}
			}
			outcome, err := hybridRunbookSearch(cmd.Context(), store, collectionID, query, sourceFrom(embedder), entity, limit, maxPerDocument, logFor(cmd, "docs-search"))
			if err != nil {
				return fail(1, "cannot search indexed runbooks: "+err.Error())
			}
			if table {
				return writeHybridTable(out, outcome)
			}
			return json.NewEncoder(out).Encode(outcome)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Same local collection directory passed to 'docs index'")
	cmd.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database")
	cmd.Flags().StringVar(&query, "query", "", "Terms to search for in indexed Markdown")
	cmd.Flags().IntVar(&limit, "limit", 5, "Maximum ranked documents (lexical) or passages (hybrid) to return (capped at 20)")
	cmd.Flags().StringVar(&mode, "mode", "lexical", "lexical: whole-document term frequency (default); hybrid: BM25 over heading-aware chunks fused by Reciprocal Rank Fusion with embedding similarity when --embedding-endpoint is set, with citations and a score breakdown")
	cmd.Flags().IntVar(&maxPerDocument, "max-per-document", 2, "Hybrid mode: maximum passages from one document")
	cmd.Flags().StringVar(&kind, "kind", "", "Hybrid mode: boost documents that link this Kubernetes Kind/name (with --name)")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Hybrid mode: namespace for --kind/--name; matches namespace-less links too")
	cmd.Flags().StringVar(&name, "name", "", "Hybrid mode: resource name for --kind")
	ef.register(cmd, "hybrid mode: embeds the query")
	return cmd
}

func writeLexicalTable(out io.Writer, results []incidentstore.RunbookSearchResult) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "RANK\tSCORE\tPATH\tTITLE")
	for i, r := range results {
		fmt.Fprintf(w, "%d\t%d\t%s\t%s\n", i+1, r.Score, rag.Snippet(r.Path, 200), rag.Snippet(r.Title, 120))
	}
	return w.Flush()
}

func writeHybridTable(out io.Writer, o hybridOutcome) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	vector := "off"
	if o.VectorSearch {
		vector = "on (" + rag.Snippet(o.EmbeddingModel, 128) + ")"
	}
	fmt.Fprintf(w, "Hybrid retrieval: vector search %s, %d of %d chunks embedded\n", vector, o.EmbeddedChunks, o.Chunks)
	if o.Fallback != "" {
		fmt.Fprintf(w, "Note: %s\n", o.Fallback)
	}
	fmt.Fprintln(w, "RANK\tFUSED\tBM25\tVECTOR\tENTITY\tCITATION")
	for i, h := range o.Results {
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", i+1, formatScore(h.Score.Score), formatRank(h.Score.BM25Rank), formatRank(h.Score.VectorRank), formatRank(h.Score.BoostRank), h.Citation)
		fmt.Fprintf(w, "\t\t\t\t\t  %s\n", rag.Snippet(h.Snippet, 160))
	}
	return w.Flush()
}
