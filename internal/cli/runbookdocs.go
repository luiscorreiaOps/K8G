package cli

import (
	"encoding/json"
	"io"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

func runbookDocsCommand(out io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "docs", Short: "Index and search explicitly selected local Markdown runbooks"}
	cmd.AddCommand(runbookDocsIndexCommand(out), runbookDocsSearchCommand(out))
	return cmd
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
			collectionID, docs, err := runbookdocs.Load(root)
			if err != nil {
				return fail(2, "cannot load Markdown collection: "+err.Error())
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+err.Error())
			}
			defer store.Close()
			stored := make([]incidentstore.RunbookDocument, 0, len(docs))
			for _, d := range docs {
				stored = append(stored, incidentstore.RunbookDocument{ID: d.ID, Path: d.Path, Title: d.Title, ContentHash: d.ContentHash, Content: d.Content})
			}
			if err := store.ReplaceRunbookDocuments(cmd.Context(), collectionID, stored); err != nil {
				return fail(1, "cannot replace indexed runbooks: "+err.Error())
			}
			return json.NewEncoder(out).Encode(struct {
				CollectionID string `json:"collectionID"`
				Documents    int    `json:"documents"`
			}{collectionID, len(docs)})
		},
	}
	cmd.Flags().StringVar(&root, "path", "", "Local directory containing trusted-to-index Markdown reference files")
	cmd.Flags().StringVar(&dbPath, "db", "", "Explicit local SQLite incidents database; indexed Markdown content is stored here")
	return cmd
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
