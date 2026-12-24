package incidentstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
)

// Retrieval storage bounds. MaxRunbookChunks matches rag.MaxChunks.
const (
	MaxRunbookChunks     = 20000
	maxRunbookChunkBytes = 16 << 10
	maxHeadingPathBytes  = 2048
	// MaxEmbeddingDimensions matches rag.MaxDimensions.
	MaxEmbeddingDimensions = 8192
	maxEmbeddingModelBytes = 128
)

// RunbookChunk is one retrieval passage of an indexed runbook document.
// Path and Title are filled from the owning document when read back.
type RunbookChunk struct {
	ID          string
	DocumentID  string
	Ordinal     int
	HeadingPath []string
	Content     string
	ContentHash string
	Path, Title string
}

// RunbookEmbedding is one stored vector for a chunk and model. Vector is
// little-endian float32 (see rag.EncodeVector) with Dimensions values.
type RunbookEmbedding struct {
	ChunkID     string
	ContentHash string
	Dimensions  int
	Vector      []byte
}

// EmbeddingModelStat summarizes the stored embeddings of one model.
type EmbeddingModelStat struct {
	Model      string `json:"model"`
	Dimensions int    `json:"dimensions"`
	Chunks     int    `json:"chunks"`
}

func validateRunbookChunks(chunks []RunbookChunk, documents map[string]bool) error {
	if len(chunks) > MaxRunbookChunks {
		return errors.New("incidentstore: runbook collection exceeds the chunk limit")
	}
	type key struct {
		doc     string
		ordinal int
	}
	seen := make(map[key]bool, len(chunks))
	for _, c := range chunks {
		k := key{c.DocumentID, c.Ordinal}
		if len(c.ID) != 64 || len(c.ContentHash) != 64 || !documents[c.DocumentID] || c.Ordinal < 0 || seen[k] {
			return errors.New("incidentstore: invalid or duplicate runbook chunk")
		}
		if c.Content == "" || len(c.Content) > maxRunbookChunkBytes {
			return errors.New("incidentstore: runbook chunk content out of bounds")
		}
		heading := strings.Join(c.HeadingPath, "\n")
		if len(heading) > maxHeadingPathBytes {
			return errors.New("incidentstore: runbook chunk heading path out of bounds")
		}
		for _, h := range c.HeadingPath {
			if h == "" || strings.Contains(h, "\n") {
				return errors.New("incidentstore: invalid runbook chunk heading")
			}
		}
		seen[k] = true
	}
	return nil
}

func replaceRunbookChunks(ctx context.Context, tx *sql.Tx, collectionID string, chunks []RunbookChunk) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM rag_chunks WHERE collection_id=?`, collectionID); err != nil {
		return err
	}
	for _, c := range chunks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO rag_chunks(collection_id,document_id,ordinal,chunk_id,heading_path,content,content_hash) VALUES(?,?,?,?,?,?,?)`, collectionID, c.DocumentID, c.Ordinal, c.ID, strings.Join(c.HeadingPath, "\n"), c.Content, c.ContentHash); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM rag_embeddings WHERE collection_id=? AND chunk_id NOT IN (SELECT chunk_id FROM rag_chunks WHERE collection_id=?)`, collectionID, collectionID)
	return err
}

// RunbookChunks returns a collection's chunks ordered by document path and
// ordinal, with each chunk's document path and title.
func (s *Store) RunbookChunks(ctx context.Context, collectionID string) ([]RunbookChunk, error) {
	if len(collectionID) != 64 {
		return nil, errors.New("incidentstore: invalid runbook collection")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.chunk_id,c.document_id,c.ordinal,c.heading_path,c.content,c.content_hash,d.relative_path,d.title FROM rag_chunks c JOIN runbook_documents d ON d.collection_id=c.collection_id AND d.document_id=c.document_id WHERE c.collection_id=? ORDER BY d.relative_path, c.ordinal LIMIT ?`, collectionID, MaxRunbookChunks)
	if err != nil {
		return nil, err
	}
	var out []RunbookChunk
	err = eachRow(rows, func() error {
		var c RunbookChunk
		var heading string
		if err := rows.Scan(&c.ID, &c.DocumentID, &c.Ordinal, &heading, &c.Content, &c.ContentHash, &c.Path, &c.Title); err != nil {
			return err
		}
		if heading != "" {
			c.HeadingPath = strings.Split(heading, "\n")
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

// RunbookEmbeddings returns the stored embeddings of one model for a
// collection, keyed by chunk ID.
func (s *Store) RunbookEmbeddings(ctx context.Context, collectionID, model string) (map[string]RunbookEmbedding, error) {
	if len(collectionID) != 64 || model == "" || len(model) > maxEmbeddingModelBytes {
		return nil, errors.New("incidentstore: invalid collection or embedding model")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT chunk_id,content_hash,dimensions,vector FROM rag_embeddings WHERE collection_id=? AND model=? LIMIT ?`, collectionID, model, MaxRunbookChunks)
	if err != nil {
		return nil, err
	}
	out := make(map[string]RunbookEmbedding)
	err = eachRow(rows, func() error {
		var e RunbookEmbedding
		if err := rows.Scan(&e.ChunkID, &e.ContentHash, &e.Dimensions, &e.Vector); err != nil {
			return err
		}
		out[e.ChunkID] = e
		return nil
	})
	return out, err
}

// RunbookEmbeddingModels lists the embedding models stored for a
// collection, one row per model and dimension count.
func (s *Store) RunbookEmbeddingModels(ctx context.Context, collectionID string) ([]EmbeddingModelStat, error) {
	if len(collectionID) != 64 {
		return nil, errors.New("incidentstore: invalid runbook collection")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT model,dimensions,COUNT(*) FROM rag_embeddings WHERE collection_id=? GROUP BY model,dimensions ORDER BY model,dimensions LIMIT 64`, collectionID)
	if err != nil {
		return nil, err
	}
	var out []EmbeddingModelStat
	err = eachRow(rows, func() error {
		var m EmbeddingModelStat
		if err := rows.Scan(&m.Model, &m.Dimensions, &m.Chunks); err != nil {
			return err
		}
		out = append(out, m)
		return nil
	})
	return out, err
}

// UpsertRunbookEmbeddings stores vectors for chunks of a collection under
// one model. Every row must reference an existing chunk with the same
// content hash, so a vector can never be attached to text it was not
// computed from.
func (s *Store) UpsertRunbookEmbeddings(ctx context.Context, collectionID, model string, embeddings []RunbookEmbedding) error {
	if len(collectionID) != 64 || model == "" || len(model) > maxEmbeddingModelBytes || len(embeddings) > MaxRunbookChunks {
		return errors.New("incidentstore: invalid collection, embedding model or batch")
	}
	for _, e := range embeddings {
		if len(e.ChunkID) != 64 || len(e.ContentHash) != 64 || e.Dimensions <= 0 || e.Dimensions > MaxEmbeddingDimensions || len(e.Vector) != 4*e.Dimensions {
			return errors.New("incidentstore: invalid runbook embedding")
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	for _, e := range embeddings {
		var present int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM rag_chunks WHERE collection_id=? AND chunk_id=? AND content_hash=?`, collectionID, e.ChunkID, e.ContentHash).Scan(&present); err != nil {
			return err
		}
		if present == 0 {
			return errors.New("incidentstore: embedding references an unknown or changed chunk")
		}
		if _, err := tx.ExecContext(ctx, `REPLACE INTO rag_embeddings(collection_id,chunk_id,model,content_hash,dimensions,vector,embedded_at) VALUES(?,?,?,?,?,?,?)`, collectionID, e.ChunkID, model, e.ContentHash, e.Dimensions, e.Vector, stamp); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteRunbookEmbeddings removes a collection's embeddings except those
// of keepModel with keepDimensions vectors. An empty keepModel removes all.
func (s *Store) DeleteRunbookEmbeddings(ctx context.Context, collectionID, keepModel string, keepDimensions int) (int64, error) {
	if len(collectionID) != 64 {
		return 0, errors.New("incidentstore: invalid runbook collection")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM rag_embeddings WHERE collection_id=? AND NOT (model=? AND dimensions=?)`, collectionID, keepModel, keepDimensions)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// IncidentDigest is the retrieval record of one past incident: resource
// identity, rule IDs, severity, lifecycle, remediation operations with
// their outcome and the runbooks investigations used. It deliberately
// carries no evidence, labels or annotations. The one piece of free text
// is OperatorNote, the operator's own sanitized resolution note: it is
// shown with the incident but never part of the retrieval text, so it
// does not change which incidents match.
type IncidentDigest struct {
	ID           string
	Kind         string
	Namespace    string
	Name         string
	Severity     string
	Lifecycle    string
	Occurrences  int
	LastSeen     time.Time
	Rules        []string
	Remediations []RemediationOutcome
	Runbooks     []string
	// OperatorNote is LatestOperatorNotes' entry for the incident, if any.
	OperatorNote *domain.OperatorNote
}

// RemediationOutcome is one remediation attempt's operation and status.
type RemediationOutcome struct {
	Operation string
	Status    string
}

// Digest bounds keep one record small and the scan bounded.
const (
	MaxIncidentDigests            = 1000
	maxDigestRules                = 16
	maxDigestRemediations         = 4
	maxDigestRunbooks             = 2
	maxDigestIdentifierBytes      = 253
	maxDigestInvestigationsLoaded = 2000
)

// IncidentDigests returns retrieval records for the most recently seen
// incidents of one cluster and namespace scope (the scope Upsert stored
// them under), newest first.
func (s *Store) IncidentDigests(ctx context.Context, cluster, namespace string, limit int) ([]IncidentDigest, error) {
	if limit <= 0 || limit > MaxIncidentDigests {
		limit = MaxIncidentDigests
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,resource_kind,resource_name,severity,lifecycle,occurrences,last_seen,data FROM incidents WHERE cluster=? AND namespace=? ORDER BY last_seen DESC LIMIT ?`, cluster, namespace, limit)
	if err != nil {
		return nil, err
	}
	var out []IncidentDigest
	index := make(map[string]int)
	err = eachRow(rows, func() error {
		var d IncidentDigest
		var lastSeen, data string
		if err := rows.Scan(&d.ID, &d.Kind, &d.Name, &d.Severity, &d.Lifecycle, &d.Occurrences, &lastSeen, &data); err != nil {
			return err
		}
		if t, err := time.Parse(time.RFC3339Nano, lastSeen); err == nil {
			d.LastSeen = t
		}
		// Only the namespace and rule IDs are read from the stored
		// payload; evidence references and the timeline are ignored.
		var payload struct {
			Resource struct {
				Namespace string `json:"namespace"`
			} `json:"resource"`
			Rules []string `json:"rules"`
		}
		if err := json.Unmarshal([]byte(data), &payload); err == nil {
			d.Namespace = boundedIdentifier(payload.Resource.Namespace)
			advisory := 0
			for _, r := range payload.Rules {
				// Rule IDs of external analyzers and local rules are
				// written outside K8G: digests feed model prompts and
				// embedding inputs, which advisory findings never reach.
				if runbook.Advisory(r) {
					advisory++
					continue
				}
				if len(d.Rules) == maxDigestRules {
					break
				}
				if r = boundedIdentifier(r); r != "" {
					d.Rules = append(d.Rules, r)
				}
			}
			if advisory > 0 && len(d.Rules) == 0 {
				// Opened by advisory findings alone: its resource and
				// severity come from them too.
				return nil
			}
		}
		d.Kind, d.Name = boundedIdentifier(d.Kind), boundedIdentifier(d.Name)
		index[d.ID] = len(out)
		out = append(out, d)
		return nil
	})
	if err != nil || len(out) == 0 {
		return out, err
	}
	ids := make([]string, 0, len(out))
	for _, d := range out {
		ids = append(ids, d.ID)
	}
	list, err := idList(ids)
	if err != nil {
		return nil, err
	}
	// The newest maxDigestRemediations per incident: a window per incident,
	// so one incident with many attempts cannot crowd out the others.
	remRows, err := s.db.QueryContext(ctx, `SELECT incident_id, operation, status FROM (
	SELECT incident_id, operation, status, ROW_NUMBER() OVER (PARTITION BY incident_id ORDER BY julianday(started_at) DESC, started_at DESC, plan_id DESC) AS n
	FROM remediations WHERE incident_id IN (SELECT value FROM json_each(?))
) WHERE n <= ? ORDER BY incident_id, n`, list, maxDigestRemediations)
	if err != nil {
		return nil, err
	}
	err = eachRow(remRows, func() error {
		var id, op, status string
		if err := remRows.Scan(&id, &op, &status); err != nil {
			return err
		}
		i, ok := index[id]
		if !ok || len(out[i].Remediations) == maxDigestRemediations {
			return nil
		}
		out[i].Remediations = append(out[i].Remediations, RemediationOutcome{Operation: boundedIdentifier(op), Status: boundedIdentifier(status)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	invRows, err := s.db.QueryContext(ctx, `SELECT incident_id,data FROM investigation_history WHERE incident_id IN (SELECT value FROM json_each(?)) ORDER BY started_at DESC LIMIT ?`, list, maxDigestInvestigationsLoaded)
	if err != nil {
		return nil, err
	}
	err = eachRow(invRows, func() error {
		var id, data string
		if err := invRows.Scan(&id, &data); err != nil {
			return err
		}
		i, ok := index[id]
		if !ok || len(out[i].Runbooks) == maxDigestRunbooks {
			return nil
		}
		var payload struct {
			RunbookID string `json:"runbookID"`
		}
		if json.Unmarshal([]byte(data), &payload) != nil {
			return nil
		}
		runbook := boundedIdentifier(payload.RunbookID)
		if runbook == "" {
			return nil
		}
		for _, existing := range out[i].Runbooks {
			if existing == runbook {
				return nil
			}
		}
		out[i].Runbooks = append(out[i].Runbooks, runbook)
		return nil
	})
	if err != nil {
		return nil, err
	}
	notes, err := s.LatestOperatorNotes(ctx, ids)
	if err != nil {
		return nil, err
	}
	for id, n := range notes {
		if i, ok := index[id]; ok {
			n := n
			out[i].OperatorNote = &n
		}
	}
	return out, nil
}

// boundedIdentifier keeps a stored identifier only when it is a short,
// single-line token; anything else is dropped rather than truncated.
func boundedIdentifier(s string) string {
	if len(s) > maxDigestIdentifierBytes || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	return s
}
