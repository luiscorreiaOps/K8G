package incidentstore

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/rag"
)

// RunbookDocument is bounded local Markdown selected explicitly by the
// operator. Content is retained as untrusted reference data and is never
// interpreted as a command or executable policy.
type RunbookDocument struct {
	ID, Path, Title, ContentHash, Content string
	// EntityLinks holds "Kind/Namespace/Name" tokens (Namespace may be
	// empty) found in Content; see runbookdocs.ExtractEntityLinks.
	EntityLinks []string
}

// entityLinksBlob renders a document's EntityLinks as one delimited, bounded
// string suitable for an exact-token LIKE match (see
// FindRunbookDocumentsByEntity), without depending on a JSON1 SQLite build.
func entityLinksBlob(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	return "\n" + strings.Join(tokens, "\n") + "\n"
}

type RunbookSearchResult struct {
	ID, Path, Title, Snippet string
	Score                    int
}

// ReplaceRunbookDocuments atomically replaces one explicit local collection.
// This prevents stale files from remaining searchable after an index refresh.
// It also clears the collection's retrieval chunks; use
// ReplaceRunbookCollection to store chunks with the documents.
func (s *Store) ReplaceRunbookDocuments(ctx context.Context, collectionID string, docs []RunbookDocument) error {
	return s.ReplaceRunbookCollection(ctx, collectionID, docs, nil)
}

// ReplaceRunbookCollection atomically replaces one collection's documents
// and retrieval chunks, and drops embeddings whose chunk no longer exists.
// Embeddings of unchanged chunks are kept so a reindex re-embeds only what
// changed.
func (s *Store) ReplaceRunbookCollection(ctx context.Context, collectionID string, docs []RunbookDocument, chunks []RunbookChunk) error {
	if len(collectionID) != 64 || len(docs) > 500 {
		return errors.New("incidentstore: invalid runbook collection or document count")
	}
	total := 0
	seen := make(map[string]bool, len(docs))
	for _, d := range docs {
		if len(d.ID) != 64 || len(d.ContentHash) != 64 || d.Path == "" || d.Title == "" || len(d.Content) > 256<<10 || seen[d.ID] {
			return errors.New("incidentstore: invalid or duplicate runbook document")
		}
		if len(d.EntityLinks) > 64 {
			return errors.New("incidentstore: runbook document exceeds 64 entity links")
		}
		for _, token := range d.EntityLinks {
			if token == "" || len(token) > 512 || strings.ContainsAny(token, "\n") {
				return errors.New("incidentstore: invalid runbook entity link token")
			}
		}
		seen[d.ID] = true
		total += len(d.Content)
		if total > 10<<20 {
			return errors.New("incidentstore: runbook collection exceeds 10 MiB")
		}
	}
	if err := validateRunbookChunks(chunks, seen); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM runbook_documents WHERE collection_id=?`, collectionID); err != nil {
		return err
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	for _, d := range docs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO runbook_documents(collection_id,document_id,relative_path,title,content_hash,content,indexed_at,entity_links) VALUES(?,?,?,?,?,?,?,?)`, collectionID, d.ID, d.Path, d.Title, d.ContentHash, d.Content, stamp, entityLinksBlob(d.EntityLinks)); err != nil {
			return err
		}
	}
	if err := replaceRunbookChunks(ctx, tx, collectionID, chunks); err != nil {
		return err
	}
	return tx.Commit()
}

// SearchRunbookDocuments ranks a bounded collection by local term frequency;
// it does not use embeddings, network services or execute document content.
func (s *Store) SearchRunbookDocuments(ctx context.Context, collectionID, query string, limit int) ([]RunbookSearchResult, error) {
	query = strings.TrimSpace(query)
	if len(collectionID) != 64 || query == "" || len(query) > 512 {
		return nil, errors.New("incidentstore: collection ID and search query are required")
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT document_id,relative_path,title,content FROM runbook_documents WHERE collection_id=? ORDER BY relative_path LIMIT 500`, collectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	terms := strings.Fields(strings.ToLower(query))
	if len(terms) > 32 {
		return nil, errors.New("incidentstore: runbook search query exceeds 32 terms")
	}
	var ranked []RunbookSearchResult
	for rows.Next() {
		var id, path, title, content string
		if err := rows.Scan(&id, &path, &title, &content); err != nil {
			return nil, err
		}
		score := 0
		lowerTitle, lowerContent := strings.ToLower(title), strings.ToLower(content)
		for _, term := range terms {
			if len(term) < 2 {
				continue
			}
			score += 3 * strings.Count(lowerTitle, term)
			count := strings.Count(lowerContent, term)
			score += count
		}
		if score == 0 {
			continue
		}
		ranked = append(ranked, safeRunbookResult(id, path, title, runbookSnippet(content, terms), score))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Score == ranked[j].Score {
			return ranked[i].Path < ranked[j].Path
		}
		return ranked[i].Score > ranked[j].Score
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked, nil
}

// FindRunbookDocumentsByEntity returns documents whose entity links name
// the given Kind/Name, with or without a namespace (authors often omit
// it). Namespace-qualified matches rank first, then by path.
func (s *Store) FindRunbookDocumentsByEntity(ctx context.Context, collectionID, kind, namespace, name string, limit int) ([]RunbookSearchResult, error) {
	if len(collectionID) != 64 || kind == "" || name == "" {
		return nil, errors.New("incidentstore: collection ID, kind and name are required")
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	qualified := "\n" + kind + "/" + namespace + "/" + name + "\n"
	bare := "\n" + kind + "//" + name + "\n"
	// The arguments are escaped so a '%' or '_' in them matches itself
	// rather than any text: a name of "%" must not match every link.
	rows, err := s.db.QueryContext(ctx, `SELECT document_id,relative_path,title,content,entity_links FROM runbook_documents WHERE collection_id=? AND (entity_links LIKE '%'||?||'%' ESCAPE '\' OR entity_links LIKE '%'||?||'%' ESCAPE '\') ORDER BY relative_path LIMIT 500`, collectionID, escapeLike(qualified), escapeLike(bare))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ranked []RunbookSearchResult
	for rows.Next() {
		var id, path, title, content, links string
		if err := rows.Scan(&id, &path, &title, &content, &links); err != nil {
			return nil, err
		}
		score := 1
		if strings.Contains(links, qualified) {
			score = 2
		}
		ranked = append(ranked, safeRunbookResult(id, path, title, runbookSnippet(content, []string{name}), score))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Score == ranked[j].Score {
			return ranked[i].Path < ranked[j].Path
		}
		return ranked[i].Score > ranked[j].Score
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked, nil
}

// likeEscaper escapes LIKE's wildcards and its escape character for a
// pattern declared with ESCAPE '\'.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func escapeLike(s string) string { return likeEscaper.Replace(s) }

// safeRunbookResult is a lexical search result as prompts, MCP clients and
// terminals receive it, cleaned like a hybrid passage (rag.Snippet): runbook
// text is untrusted, so control and format characters are removed and
// secret shapes redacted before it leaves the store.
func safeRunbookResult(id, path, title, snippet string, score int) RunbookSearchResult {
	return RunbookSearchResult{ID: id, Path: rag.Snippet(path, 200), Title: rag.Snippet(title, 200), Snippet: rag.Snippet(snippet, rag.MaxSnippetRunes), Score: score}
}

func runbookSnippet(content string, terms []string) string {
	runes := []rune(content)
	folded := make([]rune, len(runes))
	for i, r := range runes {
		folded[i] = unicode.ToLower(r)
	}
	position := 0
	for _, term := range terms {
		needle := []rune(term)
		for i := 0; len(needle) > 0 && i+len(needle) <= len(folded); i++ {
			match := true
			for j, r := range needle {
				if folded[i+j] != unicode.ToLower(r) {
					match = false
					break
				}
			}
			if match {
				position = i
				start := max(0, position-100)
				end := min(len(runes), start+400)
				return string(runes[start:end])
			}
		}
	}
	return string(runes[:min(len(runes), 400)])
}
