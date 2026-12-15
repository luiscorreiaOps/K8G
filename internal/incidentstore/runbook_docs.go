package incidentstore

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode"
)

// RunbookDocument is bounded local Markdown selected explicitly by the
// operator. Content is retained as untrusted reference data and is never
// interpreted as a command or executable policy.
type RunbookDocument struct {
	ID, Path, Title, ContentHash, Content string
}

type RunbookSearchResult struct {
	ID, Path, Title, Snippet string
	Score                    int
}

// ReplaceRunbookDocuments atomically replaces one explicit local collection.
// This prevents stale files from remaining searchable after an index refresh.
func (s *Store) ReplaceRunbookDocuments(ctx context.Context, collectionID string, docs []RunbookDocument) error {
	if len(collectionID) != 64 || len(docs) > 500 {
		return errors.New("incidentstore: invalid runbook collection or document count")
	}
	total := 0
	seen := make(map[string]bool, len(docs))
	for _, d := range docs {
		if len(d.ID) != 64 || len(d.ContentHash) != 64 || d.Path == "" || d.Title == "" || len(d.Content) > 256<<10 || seen[d.ID] {
			return errors.New("incidentstore: invalid or duplicate runbook document")
		}
		seen[d.ID] = true
		total += len(d.Content)
		if total > 10<<20 {
			return errors.New("incidentstore: runbook collection exceeds 10 MiB")
		}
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
		if _, err := tx.ExecContext(ctx, `INSERT INTO runbook_documents(collection_id,document_id,relative_path,title,content_hash,content,indexed_at) VALUES(?,?,?,?,?,?,?)`, collectionID, d.ID, d.Path, d.Title, d.ContentHash, d.Content, stamp); err != nil {
			return err
		}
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
		snippet := runbookSnippet(content, terms)
		ranked = append(ranked, RunbookSearchResult{ID: id, Path: path, Title: title, Snippet: snippet, Score: score})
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
