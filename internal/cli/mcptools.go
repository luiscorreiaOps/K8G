package cli

import (
	"context"
	"errors"
	"math"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/rag"
)

// runbookToolConcurrency bounds concurrent search_runbooks calls per
// process: each one loads the collection's chunks and vectors (up to
// maxCollectionVectorBytes) into memory.
const runbookToolConcurrency = 2

// runbookToolSearcher serves the MCP/A2A search_runbooks tool over the
// operator's --runbooks-path collection in --incidents-db, with the same
// retrieval code as 'docs search --mode hybrid' and the same embedding
// client, endpoint policy and egress guard as the CLI. It only reads the
// database.
type runbookToolSearcher struct {
	store        *incidentstore.Store
	collectionID string
	source       *embeddingSource
	slots        chan struct{}
}

func newRunbookToolSearcher(store *incidentstore.Store, collectionID string, source *embeddingSource) *runbookToolSearcher {
	return &runbookToolSearcher{store: store, collectionID: collectionID, source: source, slots: make(chan struct{}, runbookToolConcurrency)}
}

func (s *runbookToolSearcher) search(ctx context.Context, req mcp.RunbookSearchRequest) (mcp.RunbookSearchResult, error) {
	out := mcp.RunbookSearchResult{Mode: "lexical", Passages: []mcp.RunbookPassage{}}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	log := logx.From(ctx).Named("mcp-tools")
	ri, err := loadRunbookIndex(ctx, s.store, s.collectionID, s.source, log)
	if err != nil {
		return out, err
	}
	if len(ri.chunks) == 0 {
		return out, mcp.ErrRunbooksNotIndexed
	}

	var digests []incidentstore.IncidentDigest
	if sc := req.IncidentScope; sc != nil {
		if digests, err = s.store.IncidentDigests(ctx, sc.Cluster, sc.Namespace, maxIncidentDigestsScanned); err != nil {
			return out, err
		}
		logDigestCap(log, len(digests))
	}
	items := make([]rag.Item, len(digests))
	for i, d := range digests {
		items[i] = rag.Item{ID: d.ID, Group: d.ID, Text: incidentRecordText(d)}
	}
	incidentQuery := req.Query
	var entity *entityRef
	if t := req.Target; t != nil {
		entity = &entityRef{kind: t.Kind, namespace: t.Namespace, name: t.Name}
		incidentQuery += " " + t.Kind + " " + t.Name
	}

	var vector []float32
	guard := s.source.guard()
	switch {
	case !s.source.enabled():
		out.Fallback = "no embedding model configured on this server; lexical retrieval only"
	case !ri.index.HasVectors():
		out.Fallback = "collection has no embeddings for this model; lexical retrieval only"
	case guard != nil && (req.Target != nil && guard.NamespaceDenied(req.Target.Namespace) || req.IncidentScope != nil && guard.NamespaceDenied(req.IncidentScope.Namespace)):
		// Nothing about a denied namespace reaches a hosted embedder.
		out.Fallback = "the model egress policy denies this namespace; lexical retrieval only"
	default:
		if guard != nil {
			// Registered identifiers are pseudonymized in the request.
			if t := req.Target; t != nil {
				guard.RegisterNamespaces(t.Namespace)
				guard.RegisterNames(t.Name)
			}
			for _, d := range digests {
				guard.RegisterNamespaces(d.Namespace)
				guard.RegisterNames(d.Name)
			}
		}
		// One request covers the query and the incident candidates, as
		// in retrieveAdvisorContext.
		candidates := incidentCandidates(items, incidentQuery)
		inputs := []string{embeddingInput(ctx, req.Query)}
		for _, pos := range candidates {
			inputs = append(inputs, embeddingInput(ctx, items[pos].Text))
		}
		vectors, embedErr := s.source.embedder.Embed(ctx, inputs)
		if embedErr == nil && (len(vectors) != len(inputs) || len(vectors[0]) != ri.index.Dimensions()) {
			embedErr = errors.New("embedding dimensions differ from the indexed vectors")
		}
		if embedErr != nil {
			out.Fallback = "embedding endpoint failed; lexical retrieval only"
			embeddingFallback(log, embedErr, "lexical retrieval only")
			break
		}
		vector = vectors[0]
		for i, pos := range candidates {
			items[pos].Vector = vectors[i+1]
		}
		out.Mode, out.EmbeddingModel = "hybrid", s.source.model
	}

	hits, err := ri.search(ctx, s.store, s.collectionID, hybridRequest{query: req.Query, vector: vector, entity: entity, limit: req.K, maxPerGroup: 2})
	if err != nil {
		return out, err
	}
	for _, h := range hits {
		out.Passages = append(out.Passages, mcp.RunbookPassage{
			Path:    rag.Snippet(h.Path, 200),
			Heading: rag.Snippet(strings.Join(h.headings, " > "), 200),
			Snippet: rag.Snippet(h.Snippet, mcp.MaxPassageRunes),
			Score:   math.Round(h.Score.Score*1e4) / 1e4,
			Signals: passageSignals(h.Score),
		})
	}
	similar, err := rankIncidents(items, digests, incidentQuery, vector)
	if err != nil {
		return out, err
	}
	for _, si := range similar {
		out.SimilarIncidents = append(out.SimilarIncidents, mcp.SimilarIncident(si))
	}
	return out, nil
}

func passageSignals(r rag.Result) []string {
	signals := []string{}
	if r.BM25Rank > 0 {
		signals = append(signals, "bm25")
	}
	if r.VectorRank > 0 {
		signals = append(signals, "vector")
	}
	if r.BoostRank > 0 {
		signals = append(signals, "entity")
	}
	return signals
}
