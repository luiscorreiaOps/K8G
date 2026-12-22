package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/genericwebhook"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

func runbookDocsCommand(out, errOut io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "docs", Short: "Index and search explicitly selected local Markdown runbooks"}
	cmd.AddCommand(runbookDocsIndexCommand(out), runbookDocsSearchCommand(out), runbookDocsFindEntityCommand(out), runbookDocsReindexWebhookSecretCommand(out), runbookDocsReindexWebhookServeCommand(out, errOut))
	return cmd
}

// reindexRunbookDocs loads root and atomically replaces its collection in
// dbPath. It is shared by "docs index" and "docs reindex-webhook-serve" so
// both apply the same bounds and entity-link extraction.
func reindexRunbookDocs(ctx context.Context, root, dbPath string) (collectionID string, documents int, err error) {
	collectionID, docs, err := runbookdocs.Load(root)
	if err != nil {
		return "", 0, err
	}
	store, err := incidentstore.Open(dbPath)
	if err != nil {
		return "", 0, err
	}
	defer store.Close()
	stored := make([]incidentstore.RunbookDocument, 0, len(docs))
	for _, d := range docs {
		tokens := make([]string, 0, len(d.EntityLinks))
		for _, link := range d.EntityLinks {
			tokens = append(tokens, link.Token())
		}
		stored = append(stored, incidentstore.RunbookDocument{ID: d.ID, Path: d.Path, Title: d.Title, ContentHash: d.ContentHash, Content: d.Content, EntityLinks: tokens})
	}
	if err := store.ReplaceRunbookDocuments(ctx, collectionID, stored); err != nil {
		return "", 0, err
	}
	return collectionID, len(docs), nil
}

func runbookDocsIndexCommand(out io.Writer) *cobra.Command {
	var root, dbPath string
	cmd := &cobra.Command{
		Use:   "index",
		Short: "Replace one local Markdown runbook collection in the incidents database",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if root == "" || dbPath == "" {
				return fail(2, "docs index requires --path and --db")
			}
			collectionID, documents, err := reindexRunbookDocs(cmd.Context(), root, dbPath)
			if err != nil {
				return fail(1, "cannot index Markdown collection: "+err.Error())
			}
			return json.NewEncoder(out).Encode(struct {
				CollectionID string `json:"collectionID"`
				Documents    int    `json:"documents"`
			}{collectionID, documents})
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Local directory containing trusted-to-index Markdown reference files")
	cmd.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database; indexed Markdown content is stored here")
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
				return fail(1, "cannot open incidents database: "+err.Error())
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

func runbookDocsSearchCommand(out io.Writer) *cobra.Command {
	var root, dbPath, query string
	var limit int
	cmd := &cobra.Command{
		Use:   "search",
		Short: "Search one previously indexed local Markdown collection",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if root == "" || dbPath == "" || query == "" {
				return fail(2, "docs search requires --path, --db and --query")
			}
			collectionID, err := runbookdocs.CollectionID(root)
			if err != nil {
				return fail(2, "invalid Markdown collection path: "+err.Error())
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+err.Error())
			}
			defer store.Close()
			results, err := store.SearchRunbookDocuments(cmd.Context(), collectionID, query, limit)
			if err != nil {
				return fail(1, "cannot search indexed runbooks: "+err.Error())
			}
			return json.NewEncoder(out).Encode(results)
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Same local collection directory passed to 'docs index'")
	cmd.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database")
	cmd.Flags().StringVar(&query, "query", "", "Terms to search for in indexed Markdown")
	cmd.Flags().IntVar(&limit, "limit", 5, "Maximum ranked documents to return (capped at 20)")
	return cmd
}
