package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/genericwebhook"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

func runbookDocsCommand(out, errOut io.Writer, output *string, cfg *config.Config) *cobra.Command {
	cmd := &cobra.Command{Use: "docs", Short: "Index and search explicitly selected local Markdown runbooks",
		Long: `Index a directory of your own Markdown runbooks into an incidents
database and search it. Once indexed, 'k8g investigate', 'k8g mcp' and
'k8g a2a-serve' can cite the passages that match a finding.

Start with 'docs index', then try 'docs search'. Search is lexical by
default; '--mode hybrid' adds heading-aware passages, resource links (a
runbook that mentions Deployment/checkout) and, with an embedding model,
semantic similarity. 'docs eval' measures how well each mode finds the
right runbook, and 'docs reindex-webhook-serve' lets a CI job or GitOps
hook trigger a reindex.

Only the directory you name is read, and only Markdown files in it. No
cluster access is needed. Embedding requests go only to the endpoint you
name: loopback by default, anything else needs explicit flags and passes
the egress guard.

See docs/ai/rag.md.`,
		Example: `# Index a runbook directory into the incidents database
k8g docs index --path ./runbooks --db incidents.db

# Search it
k8g docs search --path ./runbooks --db incidents.db --query "OOMKilled"

# Hybrid search with a local embedding model (index with it first)
k8g docs index --path ./runbooks --db incidents.db \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3
k8g docs search --path ./runbooks --db incidents.db --mode hybrid \
  --query "container out of memory" -o table \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3`}
	cmd.AddCommand(runbookDocsIndexCommand(out), runbookDocsSearchCommand(out, output), runbookDocsEvalCommand(out, output), runbookDocsFindEntityCommand(out), runbookDocsReindexWebhookSecretCommand(out), runbookDocsReindexWebhookServeCommand(out, errOut, cfg))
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
		Short: "Index a Markdown runbook directory into a database",
		Long: `Read every Markdown file under --path and store it in the incidents
database --db, replacing whatever was indexed before for that directory.
Run it again whenever the runbooks change.

With an embedding model (--embedding-endpoint and --embedding-model, or
a --model-config profile), passages that changed are also embedded so that
'docs search --mode hybrid' and 'k8g investigate' can match by meaning.
Unchanged passages keep their stored vectors. Use the same embedding model
for indexing and searching.

Only files under --path are read; the summary is printed as JSON.

Runbook text reaches model prompts and MCP/A2A clients, so the directory
is trusted like a local rules file: --path must not be a symbolic link,
and it, its subdirectories and its Markdown files must be owned by you or
root and not writable by group or others (fix with chmod go-w). Every
command that takes the directory checks this again. Symbolic links inside
are not followed.

See docs/ai/rag.md.`,
		Example: `# Index runbooks for lexical search
k8g docs index --path ./runbooks --db incidents.db

# Also embed passages with a local Ollama model
k8g docs index --path ./runbooks --db incidents.db \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3`,
		Args: cobra.NoArgs,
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
			return json.NewEncoder(evidence.JSONWriter(out)).Encode(summary)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Directory of Markdown runbooks to index; it and its files must be yours or root's and not writable by others")
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite incidents database the runbooks are stored in")
	ef.register(cmd, "optional: embeds changed passages for hybrid search")
	return cmd
}

func runbookDocsFindEntityCommand(out io.Writer) *cobra.Command {
	var root, dbPath, kind, namespace, name string
	var limit int
	cmd := &cobra.Command{
		Use:   "find-entity",
		Short: "Find runbooks that mention a Kubernetes resource",
		Long: `List the indexed runbooks that mention one resource, written in the
runbook as Kind/name or Kind/namespace/name (for example
Deployment/shop/checkout). Use it to see which runbooks apply to a
workload before an incident, or to check that a new runbook is linked to
the right resource.

The directory must have been indexed with 'docs index'. Results are JSON.`,
		Example: `# Runbooks that mention the checkout Deployment
k8g docs find-entity --path ./runbooks --db incidents.db \
  --kind Deployment --name checkout

# Only links in namespace shop (and links without a namespace)
k8g docs find-entity --path ./runbooks --db incidents.db \
  --kind Deployment --namespace shop --name checkout --limit 10`,
		Args: cobra.NoArgs,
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
			return json.NewEncoder(evidence.JSONWriter(out)).Encode(results)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Runbook directory, exactly as given to 'docs index'")
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite incidents database the runbooks were indexed into")
	cmd.Flags().StringVar(&kind, "kind", "", "Kind of the resource, e.g. Deployment")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Namespace of the resource; links without a namespace match too")
	cmd.Flags().StringVar(&name, "name", "", "Name of the resource")
	cmd.Flags().IntVar(&limit, "limit", 5, "Most runbooks to return (at most 20)")
	return cmd
}

func runbookDocsReindexWebhookSecretCommand(out io.Writer) *cobra.Command {
	var secretPath string
	cmd := &cobra.Command{Use: "reindex-webhook-secret", Short: "Create the reindex webhook's signing secret file",
		Long: `Create a new random secret in a private file (0600) for
'docs reindex-webhook-serve'. The sender signs each request with the same
secret. The secret is never printed and an existing file is never
overwritten; give the sender its own copy through your secret manager.`,
		Example: `# Create the secret file
k8g docs reindex-webhook-secret --file ~/.config/k8g/docs-reindex.secret`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if secretPath == "" {
				return fail(2, "reindex-webhook-secret requires --file")
			}
			if err := localapi.GenerateToken(secretPath); err != nil {
				return fail(1, "cannot create secret file: "+err.Error())
			}
			_, err := fmt.Fprintf(out, "Created private docs-reindex-webhook secret file %q\n", secretPath)
			return err
		}}
	cmd.Flags().StringVar(&secretPath, "file", "", "Path of the new secret file; created 0600 and never overwritten")
	return cmd
}

// runbookDocsReindexWebhookServeCommand reuses internal/genericwebhook
// (signature, replay protection, rate limiting) so an external change
// signal, such as a GitOps post-sync hook or a CI job, can trigger a
// reindex. --path and --db are fixed by the operator, never by the caller,
// so a compromised sender can at most re-trigger this one collection.
func runbookDocsReindexWebhookServeCommand(out, errOut io.Writer, cfg *config.Config) *cobra.Command {
	var credential, address, root, dbPath string
	var allowNonLoopback bool
	var plain plaintextListen
	var rateLimit int
	var rateLimitWindow, timeout time.Duration
	serve := &cobra.Command{Use: "reindex-webhook-serve", Short: "Reindex runbooks when a signed webhook arrives",
		Long: `Listen for a signed HTTP POST and reindex one runbook directory when it
arrives, so a CI job or a GitOps post-sync hook can refresh the index
after the runbooks change. The body is a JSON object with an event name, such
as {"event":"runbooks-changed"}; the name is only logged. Each request
does the same work as 'docs index' without embeddings, so changed
passages stay without a vector until the next 'docs index' with an
embedding model.

Every request must carry an X-K8G-Timestamp header and an X-K8G-Signature
HMAC-SHA256 over "<timestamp>.<body>" made with the secret from
'docs reindex-webhook-secret'. Stale or replayed requests are refused and
each source address is rate limited.

The directory and database are fixed when the server starts, so a caller
can only re-trigger this one reindex. The server binds a loopback address
unless you pass --allow-nonloopback-bind; plain HTTP on another address
also needs --allow-plaintext-listen (a mesh or proxy encrypts the traffic).

See docs/ai/rag.md.`,
		Example: `# Serve on the default loopback address
k8g docs reindex-webhook-serve --path ./runbooks --db incidents.db \
  --secret-file ~/.config/k8g/docs-reindex.secret

# Allow at most 2 reindexes per minute per sender
k8g docs reindex-webhook-serve --path ./runbooks --db incidents.db \
  --secret-file ~/.config/k8g/docs-reindex.secret \
  --rate-limit 2 --rate-limit-window 1m`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
			if err := plain.check(cmd, cfg, log, address, allowNonLoopback); err != nil {
				return err
			}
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
			return runLogged(cmd, log, "docs reindex-webhook-serve", []logx.Field{logx.F("listen", address), plain.tlsField(), logx.F("collection", root), logx.F("db", dbPath), logx.F("timeout", timeout), logx.F("rate limit", fmt.Sprintf("%d per %s per source", rateLimit, rateLimitWindow))}, func() error {
				if err := genericwebhook.Serve(cmd.Context(), address, handler, allowNonLoopback, plain.tlsConfig(), func(a string) { log.Infof("Authenticated docs-reindex webhook receiver listening on %s", a) }); err != nil {
					return fail(1, err.Error())
				}
				return nil
			})
		}}
	serve.Flags().StringVar(&credential, "secret-file", "", "Private signing secret file from 'k8g docs reindex-webhook-secret'")
	serve.Flags().StringVar(&root, "path", "", "Directory of Markdown runbooks to reindex; fixed at startup, never chosen by a caller")
	serve.Flags().StringVar(&dbPath, "db", "", "SQLite incidents database to reindex into")
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:8100", "IP and port to listen on; must be loopback unless --allow-nonloopback-bind is set")
	serve.Flags().BoolVar(&allowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen address; then only signatures and rate limits protect it")
	plain.register(serve)
	serve.Flags().IntVar(&rateLimit, "rate-limit", genericwebhook.DefaultRateLimit, "Most requests accepted per sender address in each --rate-limit-window")
	serve.Flags().DurationVar(&rateLimitWindow, "rate-limit-window", genericwebhook.DefaultRateLimitWindow, "Time window --rate-limit counts over")
	serve.Flags().DurationVar(&timeout, "reindex-timeout", 30*time.Second, "Longest time one reindex may take")
	return serve
}

func runbookDocsSearchCommand(out io.Writer, output *string) *cobra.Command {
	var root, dbPath, query, mode, kind, namespace, name string
	var limit, maxPerDocument int
	ef := &embeddingFlags{}
	cmd := &cobra.Command{
		Use:   "search",
		Short: "Search an indexed runbook directory",
		Long: `Search the runbooks indexed by 'docs index' and list the best matches.

The default lexical mode ranks whole documents by how often your terms
appear. Hybrid mode ranks heading-aware passages instead, combining
keyword ranking (BM25), resource links (--kind and --name) and, with an
embedding model, similarity of meaning, and prints a citation and score
breakdown for each passage. This is the same search 'k8g investigate'
uses to attach runbooks to a finding.

Output is JSON unless you ask for -o table. Hybrid mode with an embedding
model sends the query to that endpoint only, under the usual egress rules.

See docs/ai/rag.md.`,
		Example: `# Keyword search
k8g docs search --path ./runbooks --db incidents.db --query "OOMKilled"

# Hybrid search, boosting runbooks linked to the checkout Deployment
k8g docs search --path ./runbooks --db incidents.db --mode hybrid \
  --query "pods restarting" --kind Deployment --namespace shop \
  --name checkout -o table

# Hybrid search by meaning with a local embedding model
k8g docs search --path ./runbooks --db incidents.db --mode hybrid \
  --query "container out of memory" -o table \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3`,
		Args: cobra.NoArgs,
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
				return json.NewEncoder(evidence.JSONWriter(out)).Encode(results)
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
			return json.NewEncoder(evidence.JSONWriter(out)).Encode(outcome)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Runbook directory, exactly as given to 'docs index'")
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite incidents database the runbooks were indexed into")
	cmd.Flags().StringVar(&query, "query", "", "What to search for, in plain words (at most 512 bytes)")
	cmd.Flags().IntVar(&limit, "limit", 5, "Most documents (lexical) or passages (hybrid) to return (at most 20)")
	cmd.Flags().StringVar(&mode, "mode", "lexical", "Search mode: lexical (whole documents by keyword) or hybrid (passages, links, meaning)")
	cmd.Flags().IntVar(&maxPerDocument, "max-per-document", 2, "Most passages from one runbook (1 to 20); hybrid mode only")
	cmd.Flags().StringVar(&kind, "kind", "", "Kind of a resource whose runbooks rank higher, with --name; hybrid mode only")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Namespace of the --kind/--name resource; hybrid mode only")
	cmd.Flags().StringVar(&name, "name", "", "Name of the --kind resource; hybrid mode only")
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
