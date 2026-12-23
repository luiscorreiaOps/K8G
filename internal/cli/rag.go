package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/spf13/cobra"
)

const (
	// embedGroupSize is how many chunks are embedded and stored per step
	// while indexing, so an interrupted run keeps its progress.
	embedGroupSize = 256
	// maxCollectionVectorBytes bounds the vectors one collection may hold
	// (chunks x dimensions x 4 bytes); they are loaded whole per query.
	maxCollectionVectorBytes = 256 << 20
	// Similar-incident retrieval bounds for the investigate prompt.
	maxIncidentDigestsScanned = 500
	maxIncidentVectorCands    = 32
	maxSimilarIncidents       = 3
	maxAdvisorRunbooks        = 5
	queryEmbeddingTimeout     = 10 * time.Second
	indexEmbeddingTimeout     = 30 * time.Second
)

// embeddingFlags are the embedding endpoint options. They mirror the
// model endpoint options: loopback plain HTTP by default, an explicit
// HTTPS host allowlist with optional private CA, or a hosted provider with
// --embedding-allow-external. Without explicit flags, the embedding block
// of the selected --model-config profile applies.
type embeddingFlags struct {
	conn             connFlags
	setup            *modelSetup
	endpoint, model  string
	allowNonLoopback bool
	allowedHosts     []string
	tlsTrustFile     string
	batchSize        int
	timeout          time.Duration
}

func (f *embeddingFlags) register(cmd *cobra.Command, purpose string) {
	if f.setup == nil {
		f.setup = &modelSetup{}
	}
	f.setup.register(cmd)
	f.conn.register(cmd, "embedding", false)
	cmd.Flags().StringVar(&f.endpoint, "embedding-endpoint", "", "OpenAI-compatible embedding server origin ("+purpose+"), e.g. http://127.0.0.1:11434 for Ollama; same endpoint rules as --model-endpoint")
	cmd.Flags().StringVar(&f.model, "embedding-model", "", "Embedding model served by --embedding-endpoint, e.g. nomic-embed-text or bge-m3")
	cmd.Flags().BoolVar(&f.allowNonLoopback, "embedding-allow-nonloopback", false, "Allow --embedding-endpoint to be an on-premises HTTPS origin instead of a literal loopback one; requires --embedding-allowed-host naming it. Its requests still pass the egress guard like a hosted provider's")
	cmd.Flags().StringArrayVar(&f.allowedHosts, "embedding-allowed-host", nil, "Repeatable: an exact host:port --embedding-endpoint may be with --embedding-allow-nonloopback; no wildcards")
	cmd.Flags().StringVar(&f.tlsTrustFile, "embedding-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for a non-loopback --embedding-endpoint; requires --embedding-allow-nonloopback")
	cmd.Flags().IntVar(&f.batchSize, "embedding-batch-size", local.DefaultEmbeddingBatch, fmt.Sprintf("Inputs per embedding request (1-%d)", local.MaxEmbeddingBatch))
	cmd.Flags().DurationVar(&f.timeout, "embedding-timeout", 0, "Timeout of one embedding request (1s to 2m); 0 uses 10s for query embeddings and 30s per indexing batch. Raise it when a local server loads the embedding model on first use")
}

func (f *embeddingFlags) configured() bool {
	return f.endpoint != "" || f.model != "" || f.conn.provider != ""
}

// profileEmbedding returns the embedding block of the first selected
// --model-config profile that has one.
func (f *embeddingFlags) profileEmbedding() (*modelProfile, error) {
	if f.setup == nil || f.setup.configFile == "" {
		return nil, nil
	}
	selected, err := f.setup.selected()
	if err != nil {
		return nil, err
	}
	for i := range selected {
		if selected[i].Embedding != nil {
			return &selected[i], nil
		}
	}
	return nil, nil
}

// build returns nil without error when no embedding endpoint is configured.
func (f *embeddingFlags) build(timeout time.Duration) (*local.Embedder, error) {
	if f.timeout != 0 {
		if err := checkRequestTimeout("--embedding-timeout", f.timeout); err != nil {
			return nil, err
		}
		timeout = f.timeout
	}
	if !f.configured() {
		if f.allowNonLoopback || len(f.allowedHosts) > 0 || f.tlsTrustFile != "" || f.conn.set() {
			return nil, errors.New("embedding endpoint options require --embedding-endpoint and --embedding-model")
		}
		p, err := f.profileEmbedding()
		if err != nil || p == nil {
			return nil, err
		}
		return f.buildProfile(p, timeout)
	}
	if f.model == "" || (f.endpoint == "" && f.conn.provider == "") {
		return nil, errors.New("requires both --embedding-endpoint and --embedding-model, or neither")
	}
	if !f.allowNonLoopback && (len(f.allowedHosts) > 0 || f.tlsTrustFile != "") && !f.conn.allowExternal {
		return nil, errors.New("--embedding-allowed-host and --embedding-tls-trust-file require --embedding-allow-nonloopback")
	}
	if f.batchSize < 1 || f.batchSize > local.MaxEmbeddingBatch {
		return nil, fmt.Errorf("--embedding-batch-size must be between 1 and %d", local.MaxEmbeddingBatch)
	}
	policy, err := f.setup.egressPolicy()
	if err != nil {
		return nil, err
	}
	conn, err := resolveConnection(f.conn.spec(f.endpoint, f.allowNonLoopback, f.allowedHosts, f.tlsTrustFile), "embedding", policy)
	if err != nil {
		return nil, err
	}
	return f.finish(conn, f.model, timeout, f.batchSize)
}

func (f *embeddingFlags) finish(conn modelConnection, model string, timeout time.Duration, batch int) (*local.Embedder, error) {
	if !conn.embeddings {
		return nil, fmt.Errorf("provider %s has no embeddings API that K8G supports; configure a separate embedding endpoint (for example a local Ollama or an OpenAI-compatible provider)", conn.label)
	}
	g, err := f.setup.guardFor(conn)
	if err != nil {
		return nil, err
	}
	e := conn.embedder(model, timeout, batch, g)
	e.TimeoutSetting = "--embedding-timeout"
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return e, nil
}

// buildProfile builds the embedder of a profile's embedding block.
func (f *embeddingFlags) buildProfile(p *modelProfile, timeout time.Duration) (*local.Embedder, error) {
	policy, err := f.setup.egressPolicy()
	if err != nil {
		return nil, err
	}
	spec := p.Embedding.connectionSpec
	if spec.Provider == "" && spec.Endpoint == "" {
		spec = p.connectionSpec
		spec.ReasoningEffort = ""
	}
	conn, err := resolveConnection(spec, "embedding", policy)
	if err != nil {
		return nil, fmt.Errorf("model profile %s embedding: %w", p.Name, err)
	}
	batch := p.Embedding.BatchSize
	if batch == 0 {
		batch = local.DefaultEmbeddingBatch
	}
	return f.finish(conn, p.Embedding.Model, timeout, batch)
}

// textEmbedder is the part of local.Embedder retrieval needs; tests
// substitute a deterministic implementation.
type textEmbedder interface {
	Embed(ctx context.Context, inputs []string) ([][]float32, error)
}

// embeddingSource names an embedder and the model its vectors belong to.
type embeddingSource struct {
	embedder textEmbedder
	model    string
	// origin identifies the provider and endpoint serving model (see
	// embedderOrigin), so vectors from another server that uses the same
	// model name are never reused.
	origin string
}

// storeKey is the model column of the embeddings this source writes and
// reads: the model name and, when the origin is known, a short digest of
// it. Only the digest is stored, never the endpoint.
func (e *embeddingSource) storeKey() string {
	if e.origin == "" {
		return e.model
	}
	sum := sha256.Sum256([]byte(e.origin))
	return e.model + "@" + hex.EncodeToString(sum[:6])
}

// embedderOrigin is e's provider, endpoint and API version. The endpoint
// keeps only scheme, host and path: user info, query and fragment, which
// could carry credentials, are dropped.
func embedderOrigin(e local.Embedder) string {
	endpoint := ""
	if u, err := url.Parse(e.Endpoint); err == nil {
		endpoint = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.Path, "/")
	}
	return strings.Join([]string{"k8g.embedding-origin/v1", string(e.Provider), endpoint, e.APIVersion}, "\n")
}

func (e *embeddingSource) enabled() bool { return e != nil && e.embedder != nil && e.model != "" }

// guard returns the egress guard of a hosted embedder, or nil.
func (e *embeddingSource) guard() *local.EgressGuard {
	if e == nil {
		return nil
	}
	if emb, ok := e.embedder.(local.Embedder); ok {
		return emb.Guard
	}
	return nil
}

func sourceFrom(e *local.Embedder) *embeddingSource {
	if e == nil {
		return nil
	}
	return &embeddingSource{embedder: *e, model: e.Model, origin: embedderOrigin(*e)}
}

// indexSummary is the outcome of one collection index run.
type indexSummary struct {
	CollectionID string          `json:"collectionID"`
	Documents    int             `json:"documents"`
	Chunks       int             `json:"chunks,omitempty"`
	Embeddings   *embeddingStats `json:"embeddings,omitempty"`
}

type embeddingStats struct {
	Model      string `json:"model"`
	Dimensions int    `json:"dimensions"`
	Embedded   int    `json:"embedded"`
	Reused     int    `json:"reused"`
	Removed    int64  `json:"removed"`
}

// indexRunbookCollection loads root, replaces its documents and chunks in
// dbPath and, with an embedding source, embeds only the chunks whose
// stored vector is missing or was computed from different text.
func indexRunbookCollection(ctx context.Context, root, dbPath string, source *embeddingSource, log *logx.Logger) (indexSummary, error) {
	collectionID, docs, err := runbookdocs.Load(root)
	if err != nil {
		return indexSummary{}, err
	}
	stored := make([]incidentstore.RunbookDocument, 0, len(docs))
	var chunks []incidentstore.RunbookChunk
	for _, d := range docs {
		tokens := make([]string, 0, len(d.EntityLinks))
		for _, link := range d.EntityLinks {
			tokens = append(tokens, link.Token())
		}
		stored = append(stored, incidentstore.RunbookDocument{ID: d.ID, Path: d.Path, Title: d.Title, ContentHash: d.ContentHash, Content: d.Content, EntityLinks: tokens})
		for _, c := range rag.ChunkDocument(rag.SourceDocument{ID: d.ID, Path: d.Path, Title: d.Title, ContentHash: d.ContentHash, Content: d.Content}) {
			if len(chunks) >= rag.MaxChunks {
				return indexSummary{}, fmt.Errorf("collection exceeds %d retrieval chunks", rag.MaxChunks)
			}
			chunks = append(chunks, incidentstore.RunbookChunk{ID: c.ID, DocumentID: c.DocumentID, Ordinal: c.Ordinal, HeadingPath: c.HeadingPath, Content: c.Text, ContentHash: c.ContentHash, Path: c.Path, Title: c.Title})
		}
	}
	store, err := incidentstore.Open(dbPath)
	if err != nil {
		return indexSummary{}, err
	}
	defer store.Close()
	if err := store.ReplaceRunbookCollection(ctx, collectionID, stored, chunks); err != nil {
		return indexSummary{}, err
	}
	summary := indexSummary{CollectionID: collectionID, Documents: len(docs)}
	if !source.enabled() {
		return summary, nil
	}
	summary.Chunks = len(chunks)
	stats, err := embedRunbookChunks(ctx, store, collectionID, chunks, source, log)
	if err != nil {
		return indexSummary{}, err
	}
	summary.Embeddings = &stats
	return summary, nil
}

func embedRunbookChunks(ctx context.Context, store *incidentstore.Store, collectionID string, chunks []incidentstore.RunbookChunk, source *embeddingSource, log *logx.Logger) (embeddingStats, error) {
	stats := embeddingStats{Model: source.model}
	key := source.storeKey()
	existing, err := store.RunbookEmbeddings(ctx, collectionID, key)
	if err != nil {
		return stats, err
	}
	dims := 0
	for _, e := range existing {
		if dims == 0 {
			dims = e.Dimensions
		} else if e.Dimensions != dims {
			dims = -1
			break
		}
	}
	if dims < 0 {
		log.Warnf("stored embeddings for model %q have mixed dimensions; re-embedding the collection", source.model)
		if _, err := store.DeleteRunbookEmbeddings(ctx, collectionID, "", 0); err != nil {
			return stats, err
		}
		existing, dims = map[string]incidentstore.RunbookEmbedding{}, 0
	}
	pending := make([]incidentstore.RunbookChunk, 0)
	for _, c := range chunks {
		if e, ok := existing[c.ID]; ok && e.ContentHash == c.ContentHash {
			stats.Reused++
			continue
		}
		pending = append(pending, c)
	}
	if len(pending) > 0 {
		log.Infof("embedding %d of %d chunks with model %q (%d reused)", len(pending), len(chunks), source.model, stats.Reused)
	}
	restarted := false
	for start := 0; start < len(pending); start += embedGroupSize {
		group := pending[start:min(start+embedGroupSize, len(pending))]
		inputs := make([]string, len(group))
		for i, c := range group {
			inputs[i] = embeddingInput(ctx, toRAGChunk(c).SearchText())
		}
		vectors, err := source.embedder.Embed(ctx, inputs)
		if err != nil {
			return stats, fmt.Errorf("embedding failed after %d of %d chunks: %w", stats.Embedded, len(pending), err)
		}
		if len(vectors) != len(group) {
			return stats, errors.New("embedding returned a different number of vectors")
		}
		got := len(vectors[0])
		if dims != 0 && got != dims {
			if restarted || stats.Embedded > 0 {
				return stats, errors.New("embedding endpoint returned inconsistent dimensions across requests")
			}
			// Same model name, different vectors: the served model
			// changed, so no stored vector is comparable any more.
			restarted = true
			log.Warnf("model %q now returns %d dimensions instead of %d; re-embedding the collection", source.model, got, dims)
			if _, err := store.DeleteRunbookEmbeddings(ctx, collectionID, "", 0); err != nil {
				return stats, err
			}
			stats.Reused, stats.Embedded = 0, 0
			dims = got
			pending = append([]incidentstore.RunbookChunk(nil), chunks...)
			start = -embedGroupSize
			continue
		}
		dims = got
		if len(chunks)*dims*4 > maxCollectionVectorBytes {
			return stats, fmt.Errorf("refusing to store embeddings: %d chunks x %d dimensions exceeds the %d MiB vector limit; use a model with fewer dimensions or a smaller collection", len(chunks), dims, maxCollectionVectorBytes>>20)
		}
		rows := make([]incidentstore.RunbookEmbedding, len(group))
		for i, c := range group {
			rows[i] = incidentstore.RunbookEmbedding{ChunkID: c.ID, ContentHash: c.ContentHash, Dimensions: dims, Vector: rag.EncodeVector(vectors[i])}
		}
		if err := store.UpsertRunbookEmbeddings(ctx, collectionID, key, rows); err != nil {
			return stats, err
		}
		stats.Embedded += len(group)
		log.Debugf("embedded %d of %d chunks", stats.Embedded, len(pending))
	}
	stats.Dimensions = dims
	if dims > 0 {
		removed, err := store.DeleteRunbookEmbeddings(ctx, collectionID, key, dims)
		if err != nil {
			return stats, err
		}
		if removed > 0 {
			log.Infof("removed %d embeddings of other models; the collection now holds %q only", removed, source.model)
		}
		stats.Removed = removed
	}
	return stats, nil
}

// embeddingInput caps text at the embedder's per-input budget.
func embeddingInput(ctx context.Context, text string) string {
	if runes := []rune(text); len(runes) > local.MaxEmbeddingInputChars {
		logx.From(ctx).Named("rag").Debugf("embedding input truncated from %d to %d characters (the per-input limit)", len(runes), local.MaxEmbeddingInputChars)
		return string(runes[:local.MaxEmbeddingInputChars])
	}
	return text
}

func toRAGChunk(c incidentstore.RunbookChunk) rag.Chunk {
	return rag.Chunk{ID: c.ID, DocumentID: c.DocumentID, Path: c.Path, Title: c.Title, Ordinal: c.Ordinal, HeadingPath: c.HeadingPath, Text: c.Content, ContentHash: c.ContentHash}
}

// runbookIndex is a collection's chunks with their in-memory index.
type runbookIndex struct {
	index    *rag.Index
	chunks   []rag.Chunk
	embedded int
}

// loadRunbookIndex builds the hybrid index of a collection. With a source,
// chunks whose stored vector (under the source's storeKey) matches their
// current content hash carry it; a store with mixed dimensions for the
// key is treated as having no vectors.
func loadRunbookIndex(ctx context.Context, store *incidentstore.Store, collectionID string, source *embeddingSource, log *logx.Logger) (*runbookIndex, error) {
	stored, err := store.RunbookChunks(ctx, collectionID)
	if err != nil {
		return nil, err
	}
	var vectors map[string]incidentstore.RunbookEmbedding
	model := ""
	if source.enabled() {
		model = source.model
		if vectors, err = store.RunbookEmbeddings(ctx, collectionID, source.storeKey()); err != nil {
			return nil, err
		}
	}
	out := &runbookIndex{chunks: make([]rag.Chunk, len(stored))}
	items := make([]rag.Item, len(stored))
	dims := 0
	mixed := false
	for i, c := range stored {
		chunk := toRAGChunk(c)
		out.chunks[i] = chunk
		items[i] = rag.Item{ID: chunk.ID, Group: chunk.DocumentID, Text: chunk.SearchText()}
		e, ok := vectors[c.ID]
		if !ok || e.ContentHash != c.ContentHash {
			continue
		}
		v, err := rag.DecodeVector(e.Vector, e.Dimensions)
		if err != nil {
			continue
		}
		if dims == 0 {
			dims = len(v)
		} else if len(v) != dims {
			mixed = true
		}
		items[i].Vector = v
		out.embedded++
	}
	if mixed {
		log.WarnEvery("mixed-dimensions", "stored embeddings for model %q have mixed dimensions; reindex with 'k8g docs index --embedding-model %s'", model, model)
		for i := range items {
			items[i].Vector = nil
		}
		out.embedded = 0
	}
	if out.embedded > 0 && out.embedded < len(stored) {
		log.WarnEvery("partial-embeddings", "%d of %d chunks have no current embedding for %q, so vector search cannot find them; run 'k8g docs index --embedding-model %s'", len(stored)-out.embedded, len(stored), model, model)
	}
	if out.index, err = rag.NewIndex(items); err != nil {
		return nil, err
	}
	return out, nil
}

// hybridHit is one retrieved chunk with its citation and score breakdown.
type hybridHit struct {
	DocumentID string     `json:"documentID"`
	ChunkID    string     `json:"chunkID"`
	Path       string     `json:"path"`
	Title      string     `json:"title"`
	Citation   string     `json:"citation"`
	Snippet    string     `json:"snippet"`
	Score      rag.Result `json:"score"`
	headings   []string
}

// hybridOutcome describes one hybrid retrieval: which signals took part
// and why a signal was missing.
type hybridOutcome struct {
	Mode           string      `json:"mode"`
	VectorSearch   bool        `json:"vectorSearch"`
	EmbeddingModel string      `json:"embeddingModel,omitempty"`
	Chunks         int         `json:"chunks"`
	EmbeddedChunks int         `json:"embeddedChunks"`
	Fallback       string      `json:"fallback,omitempty"`
	Results        []hybridHit `json:"results"`
}

type entityRef struct{ kind, namespace, name string }

type hybridRequest struct {
	query       string
	vector      []float32
	entity      *entityRef
	limit       int
	maxPerGroup int
}

// search runs one hybrid query over the index. A nil vector or an index
// without vectors gives BM25 (plus entity boost) only.
func (ri *runbookIndex) search(ctx context.Context, store *incidentstore.Store, collectionID string, req hybridRequest) ([]hybridHit, error) {
	var boost []string
	if req.entity != nil {
		linked, err := store.FindRunbookDocumentsByEntity(ctx, collectionID, req.entity.kind, req.entity.namespace, req.entity.name, 20)
		if err != nil {
			return nil, err
		}
		for _, d := range linked {
			boost = append(boost, d.ID)
		}
	}
	results := ri.index.Search(rag.Query{Text: req.query, Vector: req.vector, BoostGroups: boost, Limit: req.limit, MaxPerGroup: req.maxPerGroup})
	hits := make([]hybridHit, 0, len(results))
	for _, r := range results {
		c := ri.chunks[r.Position]
		hits = append(hits, hybridHit{DocumentID: c.DocumentID, ChunkID: c.ID, Path: c.Path, Title: rag.Snippet(c.Title, 200), Citation: rag.Snippet(c.Citation(), 300), Snippet: rag.Snippet(c.Text, rag.MaxSnippetRunes), Score: r, headings: c.HeadingPath})
	}
	return hits, nil
}

// embedQuery embeds one query; failures are returned for the caller to log
// and fall back on.
func embedQuery(ctx context.Context, source *embeddingSource, query string) ([]float32, error) {
	vectors, err := source.embedder.Embed(ctx, []string{embeddingInput(ctx, query)})
	if err != nil {
		return nil, err
	}
	if len(vectors) != 1 {
		return nil, errors.New("embedding returned an unexpected number of vectors")
	}
	return vectors[0], nil
}

// hybridRunbookSearch is "docs search --mode hybrid": BM25 over chunks,
// fused with vector search when the source is configured and the
// collection has vectors for its model.
func hybridRunbookSearch(ctx context.Context, store *incidentstore.Store, collectionID, query string, source *embeddingSource, entity *entityRef, limit, maxPerGroup int, log *logx.Logger) (hybridOutcome, error) {
	model := ""
	if source.enabled() {
		model = source.model
	}
	ri, err := loadRunbookIndex(ctx, store, collectionID, source, log)
	if err != nil {
		return hybridOutcome{}, err
	}
	outcome := hybridOutcome{Mode: "hybrid", EmbeddingModel: model, Chunks: len(ri.chunks), EmbeddedChunks: ri.embedded}
	var vector []float32
	switch {
	case !source.enabled():
		outcome.Fallback = "no embedding endpoint configured; lexical retrieval only"
	case !ri.index.HasVectors():
		outcome.Fallback = "collection has no embeddings for this model; run 'k8g docs index' with --embedding-model"
	default:
		v, err := embedQuery(ctx, source, query)
		if err != nil {
			outcome.Fallback = "embedding endpoint failed; lexical retrieval only"
			embeddingFallback(log, err, "lexical retrieval only")
		} else if len(v) != ri.index.Dimensions() {
			outcome.Fallback = "query embedding dimensions differ from the indexed vectors; reindex the collection"
			log.WarnEvery("query-dimensions", "query embedding has %d dimensions but the collection has %d; using lexical retrieval only (reindex with 'k8g docs index --embedding-model %s')", len(v), ri.index.Dimensions(), model)
		} else {
			vector = v
			outcome.VectorSearch = true
		}
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > maxHybridResults {
		log.Debugf("returning at most %d results (asked for %d)", maxHybridResults, limit)
	}
	outcome.Results, err = ri.search(ctx, store, collectionID, hybridRequest{query: query, vector: vector, entity: entity, limit: min(limit, maxHybridResults), maxPerGroup: maxPerGroup})
	return outcome, err
}

// maxHybridResults bounds one hybrid search's results.
const maxHybridResults = 20

// embeddingFallback reports a failed query embedding and the retrieval
// used instead. A failure the model client already reported (an egress
// refusal or dry run) is not warned about again.
func embeddingFallback(log *logx.Logger, err error, instead string) {
	if logx.IsReported(err) {
		log.Debugf("query embedding not sent (%s); using %s", err, instead)
		return
	}
	log.WarnEvery("query-embedding", "query embedding failed (%s); using %s", err, instead)
}

// incidentRecordText renders a digest as the text both retrieval signals
// see. It holds identifiers only.
func incidentRecordText(d incidentstore.IncidentDigest) string {
	parts := []string{d.Kind, d.Namespace + "/" + d.Name, "severity", d.Severity, "lifecycle", d.Lifecycle}
	if len(d.Rules) > 0 {
		parts = append(parts, "rules")
		parts = append(parts, d.Rules...)
	}
	for _, r := range d.Remediations {
		parts = append(parts, "remediation", r.Operation+":"+r.Status)
	}
	if len(d.Runbooks) > 0 {
		parts = append(parts, "runbooks")
		parts = append(parts, d.Runbooks...)
	}
	return strings.Join(parts, " ")
}

// similarIncident is the prompt form of a retrieved past incident.
type similarIncident struct {
	Resource     string   `json:"resource"`
	Severity     string   `json:"severity,omitempty"`
	Lifecycle    string   `json:"lifecycle,omitempty"`
	Occurrences  int      `json:"occurrences,omitempty"`
	Rules        []string `json:"rules,omitempty"`
	Remediations []string `json:"remediations,omitempty"`
	LastSeen     string   `json:"lastSeen,omitempty"`
}

func toSimilarIncident(d incidentstore.IncidentDigest) similarIncident {
	s := similarIncident{Resource: d.Kind + "/" + d.Namespace + "/" + d.Name, Severity: d.Severity, Lifecycle: d.Lifecycle, Occurrences: d.Occurrences, Rules: d.Rules}
	for _, r := range d.Remediations {
		s.Remediations = append(s.Remediations, r.Operation+":"+r.Status)
	}
	if !d.LastSeen.IsZero() {
		s.LastSeen = d.LastSeen.UTC().Format("2006-01-02")
	}
	return s
}

// advisorRetrieval is the hybrid context for the investigate prompt.
type advisorRetrieval struct {
	runbooks  []incidentstore.RunbookSearchResult
	incidents []similarIncident
	// hybrid is false when the caller must use the lexical runbook path:
	// the collection has no vectors for the model or the embedding
	// endpoint failed. incidents may still be set (lexically) then.
	hybrid bool
}

// retrieveAdvisorContext retrieves runbook passages and similar past
// incidents for the investigated target. One embedding request covers the
// query and up to maxIncidentVectorCands incident records; the incident
// records are rebuilt from the incident tables on every call and never
// stored, so their vectors are not cached either.
func retrieveAdvisorContext(ctx context.Context, store *incidentstore.Store, collectionID string, source *embeddingSource, target domain.ResourceRef, findings []domain.Finding, cluster, namespace, currentIncident string, log *logx.Logger) (advisorRetrieval, error) {
	var out advisorRetrieval
	ri, err := loadRunbookIndex(ctx, store, collectionID, source, log)
	if err != nil {
		return out, err
	}
	if !ri.index.HasVectors() {
		log.WarnEvery("no-embeddings", "runbook collection has no embeddings for model %q; using lexical runbook retrieval (run 'k8g docs index --embedding-model %s')", source.model, source.model)
		return out, nil
	}
	query := advisorQuery(target, findings)
	digests, err := store.IncidentDigests(ctx, cluster, namespace, maxIncidentDigestsScanned)
	if err != nil {
		return out, err
	}
	logDigestCap(log, len(digests))
	filtered := digests[:0]
	for _, d := range digests {
		if d.ID != currentIncident {
			filtered = append(filtered, d)
		}
	}
	digests = filtered
	if g := source.guard(); g != nil {
		// Records of denied namespaces are neither embedded by the hosted
		// provider nor offered to the model; the rest are registered for
		// pseudonymization of the embedding inputs.
		allowed := digests[:0]
		for _, d := range digests {
			if g.NamespaceDenied(d.Namespace) {
				continue
			}
			g.RegisterNamespaces(d.Namespace)
			g.RegisterNames(d.Name)
			allowed = append(allowed, d)
		}
		digests = allowed
	}
	items := make([]rag.Item, len(digests))
	for i, d := range digests {
		items[i] = rag.Item{ID: d.ID, Group: d.ID, Text: incidentRecordText(d)}
	}
	candidates := incidentCandidates(items, query)
	inputs := []string{embeddingInput(ctx, query)}
	for _, pos := range candidates {
		inputs = append(inputs, embeddingInput(ctx, items[pos].Text))
	}
	vectors, embedErr := source.embedder.Embed(ctx, inputs)
	if embedErr == nil && (len(vectors) != len(inputs) || len(vectors[0]) != ri.index.Dimensions()) {
		embedErr = errors.New("embedding dimensions differ from the indexed vectors")
	}
	if embedErr != nil {
		embeddingFallback(log, embedErr, "lexical runbook and incident retrieval")
		out.incidents, err = rankIncidents(items, digests, query, nil)
		return out, err
	}
	for i, pos := range candidates {
		items[pos].Vector = vectors[i+1]
	}
	hits, err := ri.search(ctx, store, collectionID, hybridRequest{query: query, vector: vectors[0], entity: &entityRef{kind: target.Kind, namespace: target.Namespace, name: target.Name}, limit: maxAdvisorRunbooks, maxPerGroup: 1})
	if err != nil {
		return out, err
	}
	for _, h := range hits {
		out.runbooks = append(out.runbooks, incidentstore.RunbookSearchResult{ID: h.DocumentID, Path: h.Citation, Title: h.Title, Snippet: h.Snippet})
	}
	out.incidents, err = rankIncidents(items, digests, query, vectors[0])
	out.hybrid = true
	if err == nil {
		citations := make([]string, 0, len(out.runbooks))
		for _, r := range out.runbooks {
			citations = append(citations, r.Path)
		}
		log.Infof("hybrid retrieval (%s): %d runbook passage(s) %v, %d similar incident(s) from %d candidate(s)", source.model, len(out.runbooks), citations, len(out.incidents), len(digests))
	}
	return out, err
}

// logDigestCap notes when the similar-incident scan hit its bound.
func logDigestCap(log *logx.Logger, scanned int) {
	if scanned >= maxIncidentDigestsScanned {
		log.Debugf("similar-incident search scanned the %d most recent incidents (its limit); older ones are not considered", maxIncidentDigestsScanned)
	}
}

func rankIncidents(items []rag.Item, digests []incidentstore.IncidentDigest, query string, vector []float32) ([]similarIncident, error) {
	if len(items) == 0 {
		return nil, nil
	}
	index, err := rag.NewIndex(items)
	if err != nil {
		return nil, err
	}
	var out []similarIncident
	for _, r := range index.Search(rag.Query{Text: query, Vector: vector, Limit: maxSimilarIncidents, MaxPerGroup: 1}) {
		out = append(out, toSimilarIncident(digests[r.Position]))
	}
	return out, nil
}

// incidentCandidates picks the records whose vectors are computed per
// query: the best lexical matches and the most recent records, so a
// semantically similar incident with no shared term still has a chance.
func incidentCandidates(items []rag.Item, query string) []int {
	if len(items) == 0 {
		return nil
	}
	half := maxIncidentVectorCands / 2
	index, err := rag.NewIndex(items)
	if err != nil {
		return nil
	}
	seen := make(map[int]bool)
	var out []int
	for _, r := range index.Search(rag.Query{Text: query, Limit: half, MaxPerGroup: 1}) {
		seen[r.Position] = true
		out = append(out, r.Position)
	}
	for i := 0; i < len(items) && len(out) < maxIncidentVectorCands; i++ {
		if !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out
}

// advisorQuery is the retrieval query for an investigation: the target
// Kind and, for up to five findings, analyzer ID, Kind and severity, the
// same terms the lexical path uses.
func advisorQuery(target domain.ResourceRef, findings []domain.Finding) string {
	terms := []string{target.Kind}
	seen := map[string]bool{target.Kind: true}
	for i, f := range findings {
		if i == 5 {
			break
		}
		for _, t := range []string{f.Analyzer, f.Resource.Kind, f.Severity} {
			if t != "" && !seen[t] {
				seen[t] = true
				terms = append(terms, t)
			}
		}
	}
	return strings.Join(terms, " ")
}

// formatScore renders a score for table output.
func formatScore(v float64) string {
	if v == 0 {
		return "-"
	}
	return strconv.FormatFloat(v, 'f', 4, 64)
}

func formatRank(r int) string {
	if r == 0 {
		return "-"
	}
	return strconv.Itoa(r)
}
